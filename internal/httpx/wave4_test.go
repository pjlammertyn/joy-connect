// SPDX-License-Identifier: MPL-2.0

package httpx

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func TestWave4CloneUnauthenticatedStripsAuth(t *testing.T) {
	var gotAuth string
	base := NewClient(ClientOptions{
		Egress: EgressPolicy{AllowedHosts: []string{"api.example.org", "cdn.example.org"}},
		Auth:   AuthConfig{Type: AuthBearer, Token: "super-secret"},
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			gotAuth = r.Header.Get("Authorization")
			rec := httptest.NewRecorder()
			_, _ = rec.WriteString("ok")
			return rec.Result(), nil
		}),
	})
	clone := base.CloneUnauthenticated()
	if _, err := clone.Do(context.Background(), http.MethodGet, "https://cdn.example.org/file.ndjson", nil, nil); err != nil {
		t.Fatalf("clone.Do: %v", err)
	}
	if gotAuth != "" {
		t.Fatalf("expected no Authorization header on unauthenticated clone, got %q", gotAuth)
	}
}

func TestWave4RedirectHeaderStrippingAndProxyDisabled(t *testing.T) {
	cDefault := NewClient(ClientOptions{
		Egress: EgressPolicy{AllowAnyPublic: true},
	})
	tr, ok := cDefault.HTTPClient().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", cDefault.HTTPClient().Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("expected ambient ProxyFromEnvironment to be disabled by default")
	}

	cProxy := NewClient(ClientOptions{
		Egress:      EgressPolicy{AllowAnyPublic: true},
		UseEnvProxy: true,
	})
	if cProxy.HTTPClient().Transport.(*http.Transport).Proxy == nil {
		t.Fatal("expected ProxyFromEnvironment enabled when UseEnvProxy=true")
	}

	var hopHeaders http.Header
	cRedir := NewClient(ClientOptions{
		Egress:       EgressPolicy{AllowAnyPublic: true},
		Auth:         AuthConfig{Type: AuthAPIKey, Name: "X-Custom-Key", Token: "k1"},
		MaxRedirects: 5,
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			switch {
			case r.URL.Scheme == "https" && r.URL.Host == "a.example.org":
				rec.Header().Set("Location", "http://a.example.org/downgrade")
				rec.WriteHeader(http.StatusFound)
				return rec.Result(), nil
			default:
				hopHeaders = r.Header.Clone()
				_, _ = rec.WriteString("done")
				return rec.Result(), nil
			}
		}),
	})
	_, err := cRedir.Do(context.Background(), http.MethodGet, "https://a.example.org/start", map[string]string{
		"Authorization":       "Bearer tok",
		"Proxy-Authorization": "Basic abc",
		"Cookie":              "sid=1",
		"X-Api-Key":           "ak",
	}, nil)
	if err != nil {
		t.Fatalf("redirect downgrade test failed: %v", err)
	}
	for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "X-Custom-Key"} {
		if v := hopHeaders.Get(h); v != "" {
			t.Fatalf("expected header %s stripped on https->http downgrade, got %q", h, v)
		}
	}
}

func TestWave4EgressAlwaysDeniesMetadataAndPrivateRanges(t *testing.T) {
	pPrivate := EgressPolicy{
		AllowPrivate: true,
		AllowedHosts: []string{"169.254.0.0/16", "100.100.100.200/32", "fd00:ec2::254/128"},
	}
	for _, ip := range []string{"169.254.0.1", "169.254.169.254", "100.100.100.200", "fd00:ec2::254"} {
		if err := pPrivate.ValidateIP(net.ParseIP(ip)); !errs.HasKind(err, errs.KindForbidden) {
			t.Fatalf("expected %s always denied even with AllowPrivate+CIDR, got %v", ip, err)
		}
	}

	pPublic := EgressPolicy{AllowPrivate: false}
	for _, ip := range []string{"100.64.0.1", "192.0.0.1", "198.18.0.1", "240.0.0.1", "fe80::1"} {
		if err := pPublic.ValidateIP(net.ParseIP(ip)); !errs.HasKind(err, errs.KindForbidden) {
			t.Fatalf("expected %s denied when !AllowPrivate, got %v", ip, err)
		}
	}

	// Default token client rejects private IP SSRF when HTTPClient is nil.
	auth := NewAuthenticator(AuthConfig{
		Type:     AuthOAuth2Client,
		TokenURL: "http://127.0.0.1:9999/token",
		ClientID: "c",
	})
	req := httptest.NewRequest(http.MethodGet, "https://api.example.org/x", nil)
	if err := auth.Apply(context.Background(), req, nil, false); err == nil {
		t.Fatal("expected default Authenticator token client to block loopback/private SSRF")
	}
}

func TestWave4VerifyHMACWebhookWithTimestamp(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	secret := []byte("whsec-123")
	body := []byte(`{"ok":true}`)
	ts := strconv.FormatInt(now.Unix(), 10)
	sig := SignHMACWithTimestamp(secret, ts, body)

	if !VerifyHMACWebhookWithTimestamp(secret, sig, ts, body, now, 5*time.Minute) {
		t.Fatal("expected valid timestamped HMAC signature")
	}
	// Stale timestamp (> 5m) rejected
	oldTS := strconv.FormatInt(now.Add(-6*time.Minute).Unix(), 10)
	oldSig := SignHMACWithTimestamp(secret, oldTS, body)
	if VerifyHMACWebhookWithTimestamp(secret, oldSig, oldTS, body, now, 5*time.Minute) {
		t.Fatal("expected stale timestamp rejected")
	}
	// RFC3339 timestamp supported
	rfcTS := now.Add(2 * time.Minute).Format(time.RFC3339)
	rfcSig := SignHMACWithTimestamp(secret, rfcTS, body)
	if !VerifyHMACWebhookWithTimestamp(secret, rfcSig, rfcTS, body, now, 5*time.Minute) {
		t.Fatal("expected valid RFC3339 timestamped HMAC signature")
	}
	if VerifyHMACWebhookWithTimestamp(secret, sig, "not-a-ts", body, now, 5*time.Minute) {
		t.Fatal("expected malformed timestamp rejected")
	}
}
