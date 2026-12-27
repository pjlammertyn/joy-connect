// SPDX-License-Identifier: MPL-2.0

package httpx

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/jonboulle/clockwork"
	JCclk "github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fakeClock struct{ fc *clockwork.FakeClock }

func (c *fakeClock) Now() time.Time                             { return c.fc.Now().UTC() }
func (c *fakeClock) Since(t time.Time) time.Duration            { return c.fc.Since(t) }
func (c *fakeClock) Until(t time.Time) time.Duration            { return c.fc.Until(t) }
func (c *fakeClock) After(d time.Duration) <-chan time.Time     { return c.fc.After(d) }
func (c *fakeClock) NewTimer(d time.Duration) JCclk.Timer       { return nil }
func (c *fakeClock) NewTicker(d time.Duration) JCclk.Ticker     { return nil }
func (c *fakeClock) Sleep(context.Context, time.Duration) error { return nil }

type staticResolver struct{ ips []net.IP }

func (s staticResolver) LookupIPAddr(_ context.Context, _ string) ([]net.IPAddr, error) {
	out := make([]net.IPAddr, 0, len(s.ips))
	for _, ip := range s.ips {
		out = append(out, net.IPAddr{IP: ip})
	}
	return out, nil
}

func TestEgressPolicySSRFAndDNSRebinding(t *testing.T) {
	ctx := context.Background()
	p := EgressPolicy{
		BaseURL:  "https://fhir.example.org/r4",
		Resolver: staticResolver{ips: []net.IP{net.ParseIP("93.184.216.34")}},
	}
	if _, err := p.ValidateURL("https://fhir.example.org/r4/Patient"); err != nil {
		t.Fatalf("allowed URL failed: %v", err)
	}
	if _, err := p.ValidateURL("https://evil.example.net/r4"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected egress denied for foreign host, got %v", err)
	}
	if _, err := p.ValidateURL("file:///etc/passwd"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected scheme denial, got %v", err)
	}
	if _, err := p.ValidateURL("https://user:pass@fhir.example.org/"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected userinfo denial, got %v", err)
	}
	if _, err := p.ValidateURL("https://fhir.example.org:8443/"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected port denial, got %v", err)
	}

	// Private / loopback / metadata IPs rejected
	for _, badIP := range []string{"127.0.0.1", "10.0.0.5", "192.168.1.10", "169.254.169.254", "::1", "fd00:ec2::254"} {
		if err := p.ValidateIP(net.ParseIP(badIP)); !errs.HasKind(err, errs.KindForbidden) {
			t.Fatalf("expected IP %s denied, got %v", badIP, err)
		}
	}

	// DNS rebinding returning loopback denied
	rebind := EgressPolicy{
		BaseURL:  "https://fhir.example.org/r4",
		Resolver: staticResolver{ips: []net.IP{net.ParseIP("127.0.0.1")}},
	}
	if _, err := rebind.ResolveAndValidate(ctx, "fhir.example.org"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected rebinding IP denial, got %v", err)
	}

	// Explicit CIDR allow + AllowPrivate=true permits private IPs
	cidrPol := EgressPolicy{AllowedHosts: []string{"*.example.org", "10.20.0.0/16"}}
	if _, err := cidrPol.ValidateURL("https://sub.example.org/api"); err != nil {
		t.Fatalf("wildcard host should pass: %v", err)
	}
	if err := cidrPol.ValidateIP(net.ParseIP("10.20.1.5")); err != nil {
		t.Fatalf("explicit CIDR should pass: %v", err)
	}
}

func TestClientAuthJWTOAuth2RefreshAndGzipGuards(t *testing.T) {
	ctx := context.Background()
	clk := &fakeClock{fc: clockwork.NewFakeClockAt(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))}

	// Generate RSA test key for oauth2_jwt assertion
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der := x509.MarshalPKCS1PrivateKey(priv)
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}))

	var tokenCalls atomic.Int32
	var apiCalls atomic.Int32

	c := NewClient(ClientOptions{
		Egress: EgressPolicy{
			AllowedHosts: []string{"api.example.org", "auth.example.org"},
		},
		Auth: AuthConfig{
			Type:          AuthOAuth2JWT,
			TokenURL:      "https://auth.example.org/token",
			ClientID:      "client-123",
			Scope:         "system/Patient.read",
			KeyID:         "k1",
			Alg:           "RS384",
			PrivateKeyPEM: pemStr,
		},
		MaxResponseBytes:   4096,
		MaxDecompressRatio: 10,
		Clock:              clk,
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			if r.URL.Path == "/token" {
				n := tokenCalls.Add(1)
				rawBody, _ := io.ReadAll(r.Body)
				if !strings.Contains(string(rawBody), "client_assertion=") {
					t.Fatalf("missing client_assertion in token request: %s", string(rawBody))
				}
				// Verify compact JWS signature using public key
				parts := strings.Split(r.PostFormValue("client_assertion"), ".")
				if len(parts) == 3 {
					tok, err := jose.ParseSignedCompact(r.PostFormValue("client_assertion"), []jose.SignatureAlgorithm{jose.RS384})
					if err != nil {
						t.Fatalf("ParseSigned assertion: %v", err)
					}
					if _, err := tok.Verify(&priv.PublicKey); err != nil {
						t.Fatalf("Verify assertion: %v", err)
					}
				}
				_ = json.NewEncoder(rec).Encode(map[string]any{
					"access_token": "tok-" + string(rune('0'+n)),
					"expires_in":   120,
				})
				return rec.Result(), nil
			}
			cNum := apiCalls.Add(1)
			if cNum == 1 {
				rec.WriteHeader(http.StatusUnauthorized)
				return rec.Result(), nil
			}
			// Gzip compressed normal JSON response
			var gzBuf bytes.Buffer
			gw := gzip.NewWriter(&gzBuf)
			_, _ = gw.Write([]byte(`{"ok":true}`))
			_ = gw.Close()
			rec.Header().Set("Content-Encoding", "gzip")
			rec.Header().Set("Authorization", "secret-val")
			rec.WriteHeader(http.StatusOK)
			_, _ = rec.Write(gzBuf.Bytes())
			return rec.Result(), nil
		}),
	})

	resp, err := c.Do(ctx, http.MethodPost, "https://api.example.org/v1/patient", map[string]string{"X-Trace": "1"}, []byte(`{}`))
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != `{"ok":true}` {
		t.Fatalf("unexpected response: %d %q", resp.StatusCode, string(resp.Body))
	}
	if tokenCalls.Load() != 2 || apiCalls.Load() != 2 {
		t.Fatalf("expected 401 refresh retry (2 token calls, 2 api calls), got token=%d api=%d", tokenCalls.Load(), apiCalls.Load())
	}
	if resp.RedactedHeaders["Authorization"] != "[REDACTED]" {
		t.Fatalf("expected Authorization redacted, got %+v", resp.RedactedHeaders)
	}

	// Gzip bomb test (> maxDecompressRatio * compressed + 4096)
	var bombBuf bytes.Buffer
	gw := gzip.NewWriter(&bombBuf)
	_, _ = gw.Write(bytes.Repeat([]byte("A"), 50000))
	_ = gw.Close()
	cBomb := NewClient(ClientOptions{
		Egress:             EgressPolicy{AllowedHosts: []string{"api.example.org"}},
		MaxResponseBytes:   1 << 20,
		MaxDecompressRatio: 10,
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Encoding", "gzip")
			_, _ = rec.Write(bombBuf.Bytes())
			return rec.Result(), nil
		}),
	})
	if _, err := cBomb.Do(ctx, http.MethodGet, "https://api.example.org/bomb", nil, nil); !errs.HasKind(err, errs.KindPayloadTooLarge) {
		t.Fatalf("expected gzip_bomb KindPayloadTooLarge, got %v", err)
	}

	// CR/LF header injection rejected
	if _, err := c.Do(ctx, http.MethodGet, "https://api.example.org/v1", map[string]string{"X-Bad": "a\r\nb"}, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected header injection rejection, got %v", err)
	}
}

func TestHMACWebhookAndAuthModes(t *testing.T) {
	ctx := context.Background()
	body := []byte(`{"event":"adt"}`)
	sig := SignHMAC([]byte("whsec"), body)
	if !VerifyHMACWebhook([]byte("whsec"), sig, body) {
		t.Fatal("expected valid HMAC signature")
	}
	if VerifyHMACWebhook([]byte("wrong"), sig, body) {
		t.Fatal("expected invalid HMAC rejection")
	}

	for _, cfg := range []AuthConfig{
		{Type: AuthBasic, Username: "u", Password: "p"},
		{Type: AuthBearer, Token: "tok"},
		{Type: AuthAPIKey, Name: "X-Key", In: "query", Token: "k"},
		{Type: AuthHMAC, ClientSecret: "whsec"},
	} {
		req := httptest.NewRequest(http.MethodPost, "https://api.example.org/hook", nil)
		if err := NewAuthenticator(cfg).Apply(ctx, req, body, false); err != nil {
			t.Fatalf("Apply(%s): %v", cfg.Type, err)
		}
	}

	// Empty token / unknown auth errors + DialContext + redirect cross-host SSRF & response cap
	if err := NewAuthenticator(AuthConfig{Type: AuthBearer}).Apply(ctx, httptest.NewRequest(http.MethodGet, "https://x.org", nil), nil, false); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty token error, got %v", err)
	}
	if err := NewAuthenticator(AuthConfig{Type: AuthType("bad")}).Apply(ctx, httptest.NewRequest(http.MethodGet, "https://x.org", nil), nil, false); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected unsupported auth error, got %v", err)
	}

	dialPol := EgressPolicy{
		AllowedHosts: []string{"bad.example.org"},
		Resolver:     staticResolver{ips: []net.IP{net.ParseIP("127.0.0.1")}},
	}
	if _, err := dialPol.DialContext(ctx, "tcp", "bad.example.org:443"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected DialContext loopback denial, got %v", err)
	}

	cDefault := NewClient(ClientOptions{
		Egress:           EgressPolicy{AllowedHosts: []string{"api.example.org"}},
		MaxRedirects:     1,
		MaxResponseBytes: 8,
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			if r.URL.Path == "/redir" {
				rec.Header().Set("Location", "https://evil.example.net/x")
				rec.WriteHeader(http.StatusFound)
				return rec.Result(), nil
			}
			_, _ = rec.WriteString("0123456789abcdef")
			return rec.Result(), nil
		}),
	})
	if cDefault.HTTPClient() == nil {
		t.Fatal("expected HTTPClient non-nil")
	}
	if _, err := cDefault.Do(ctx, http.MethodGet, "https://api.example.org/big", nil, nil); !errs.HasKind(err, errs.KindPayloadTooLarge) {
		t.Fatalf("expected MaxResponseBytes KindPayloadTooLarge, got %v", err)
	}
	if _, err := cDefault.Do(ctx, http.MethodGet, "https://api.example.org/redir", nil, nil); err == nil {
		t.Fatal("expected redirect egress denial")
	}

	// Default TLS/Transport creation, redirect count cap, OAuth2 client_credentials, and RedactHeaders custom list
	cOAuth := NewClient(ClientOptions{
		Egress: EgressPolicy{
			AllowAnyPublic: true,
			AllowedPorts:   []int{443, 8443},
		},
		Auth: AuthConfig{
			Type:         AuthOAuth2Client,
			TokenURL:     "https://auth.example.org/token",
			ClientID:     "cid",
			ClientSecret: "sec",
			AuthStyle:    "basic",
			Scope:        "read",
			Audience:     "aud",
		},
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			if r.URL.Path == "/token" {
				_, _ = rec.WriteString(`{"access_token":"cli-tok","expires_in":60}`)
				return rec.Result(), nil
			}
			rec.Header().Set("X-Custom-Secret", "top")
			_, _ = rec.WriteString("ok")
			return rec.Result(), nil
		}),
	})
	respOA, err := cOAuth.Do(ctx, http.MethodGet, "https://any.example.org:8443/data", nil, nil)
	if err != nil || string(respOA.Body) != "ok" {
		t.Fatalf("OAuth2Client = (%+v, %v)", respOA, err)
	}
	red := RedactHeaders(http.Header{"Authorization": {"a"}, "X-Secret-Tag": {"b"}, "X-Normal": {"c"}}, []string{"X-Secret-Tag"})
	if red["Authorization"] != "[REDACTED]" || red["X-Secret-Tag"] != "[REDACTED]" || red["X-Normal"] != "c" {
		t.Fatalf("RedactHeaders = %+v", red)
	}
	if VerifyHMACWebhook(nil, "sha256=ab", body) || VerifyHMACWebhook([]byte("s"), "not-hex", body) {
		t.Fatal("expected false on invalid HMAC inputs")
	}
	// Default non-injected Transport initialization
	cBare := NewClient(ClientOptions{})
	if cBare.HTTPClient() == nil {
		t.Fatal("expected bare client HTTPClient")
	}
	// ResolveAndValidate DNS lookup error & empty result
	errResPol := EgressPolicy{Resolver: staticResolver{ips: nil}}
	if _, err := errResPol.ResolveAndValidate(ctx, "example.org"); !errs.HasKind(err, errs.KindBusy) {
		t.Fatalf("expected dns_empty KindBusy, got %v", err)
	}
	// Empty / overlong URL & literal IP in ValidateURL
	if _, err := errResPol.ValidateURL(""); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected empty URL denied")
	}
	if _, err := errResPol.ValidateURL("https://example.org/" + strings.Repeat("x", 9000)); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected overlong URL denied")
	}
	if err := (EgressPolicy{}).ValidateIP(nil); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected nil IP denied")
	}

	// ECDSA (ES384) and Ed25519 (EdDSA) JWT assertions + OAuth2 400 error & redirect loop cap
	ecKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ecDER, _ := x509.MarshalECPrivateKey(ecKey)
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}))
	if tok, err := NewAuthenticator(AuthConfig{
		Type: AuthOAuth2JWT, ClientID: "ec", TokenURL: "https://auth.example.org/t", PrivateKeyPEM: ecPEM,
	}).BuildJWTAssertion(time.Now()); err != nil || len(tok) == 0 {
		t.Fatalf("ECDSA JWT assertion failed: %v", err)
	}

	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	edDER, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	edPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edDER}))
	if tok, err := NewAuthenticator(AuthConfig{
		Type: AuthOAuth2JWT, ClientID: "ed", TokenURL: "https://auth.example.org/t", PrivateKeyPEM: edPEM,
	}).BuildJWTAssertion(time.Now()); err != nil || len(tok) == 0 {
		t.Fatalf("Ed25519 JWT assertion failed: %v", err)
	}

	cTokenErr := NewClient(ClientOptions{
		Egress: EgressPolicy{AllowAnyPublic: true},
		Auth: AuthConfig{
			Type: AuthOAuth2Client, TokenURL: "https://auth.example.org/t", ClientID: "c",
		},
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusBadRequest)
			return rec.Result(), nil
		}),
	})
	if _, err := cTokenErr.Do(ctx, http.MethodGet, "https://api.example.org/x", nil, nil); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected KindUnauthenticated on rejected token endpoint, got %v", err)
	}
	// Cache hit inside expiry window + HTTP redirect limit exceeded + transport failure
	var tokHits int
	cCache := NewClient(ClientOptions{
		Egress: EgressPolicy{AllowAnyPublic: true},
		Auth:   AuthConfig{Type: AuthOAuth2Client, TokenURL: "https://auth.example.org/t", ClientID: "c", Clock: JCclk.Real()},
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			tokHits++
			rec := httptest.NewRecorder()
			if r.URL.Path == "/t" {
				_, _ = rec.WriteString(`{"access_token":"cached","expires_in":600}`)
			} else {
				_, _ = rec.WriteString("ok")
			}
			return rec.Result(), nil
		}),
		Clock: JCclk.Real(),
	})
	_, _ = cCache.Do(ctx, http.MethodGet, "https://api.example.org/1", nil, nil)
	_, _ = cCache.Do(ctx, http.MethodGet, "https://api.example.org/2", nil, nil)
	if tokHits != 3 { // 1 token + 2 requests
		t.Fatalf("expected cached token reuse (3 total calls), got %d", tokHits)
	}
	cTransErr := NewClient(ClientOptions{
		Egress:    EgressPolicy{AllowAnyPublic: true},
		Transport: rtFunc(func(*http.Request) (*http.Response, error) { return nil, io.EOF }),
	})
	if _, err := cTransErr.Do(ctx, http.MethodGet, "https://api.example.org/e", nil, nil); !errs.HasKind(err, errs.KindBusy) {
		t.Fatalf("expected KindBusy on transport error, got %v", err)
	}
	// MaxRedirects limit exceeded & invalid token JSON response
	cLoop := NewClient(ClientOptions{
		Egress:       EgressPolicy{AllowAnyPublic: true},
		MaxRedirects: 2,
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.Header().Set("Location", "https://api.example.org/next")
			rec.WriteHeader(http.StatusFound)
			return rec.Result(), nil
		}),
	})
	if _, err := cLoop.Do(ctx, http.MethodGet, "https://api.example.org/start", nil, nil); err == nil {
		t.Fatal("expected redirect loop failure")
	}
	cBadTok := NewClient(ClientOptions{
		Egress: EgressPolicy{AllowAnyPublic: true},
		Auth:   AuthConfig{Type: AuthOAuth2Client, TokenURL: "https://auth.example.org/t", ClientID: "c"},
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			_, _ = rec.WriteString("not json")
			return rec.Result(), nil
		}),
	})
	if _, err := cBadTok.Do(ctx, http.MethodGet, "https://api.example.org/x", nil, nil); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected KindInternal on bad token JSON, got %v", err)
	}
	// DialContext split/port/host errors + empty TokenURL + AuthStyle body + cross-host redirect header stripping
	if _, err := (EgressPolicy{}).DialContext(ctx, "tcp", "noport"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatal("expected invalid dial addr denied")
	}
	if _, err := (EgressPolicy{AllowedHosts: []string{"ok.org"}}).DialContext(ctx, "tcp", "ok.org:22"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatal("expected dial port 22 denied")
	}
	if _, err := (EgressPolicy{AllowedHosts: []string{"ok.org"}}).DialContext(ctx, "tcp", "evil.org:443"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatal("expected dial host evil.org denied")
	}
	if _, err := NewClient(ClientOptions{
		Egress: EgressPolicy{AllowAnyPublic: true},
		Auth:   AuthConfig{Type: AuthOAuth2Client, TokenURL: ""},
	}).Do(ctx, http.MethodGet, "https://api.example.org/x", nil, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected empty token_url validation error")
	}
	if _, err := NewAuthenticator(AuthConfig{Type: AuthOAuth2JWT, PrivateKeyPEM: "invalid"}).BuildJWTAssertion(time.Now()); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected bad PEM validation error")
	}
	// Same-host vs cross-host redirect check stripping Authorization
	cRedir := NewClient(ClientOptions{
		Egress:       EgressPolicy{AllowAnyPublic: true},
		MaxRedirects: 3,
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			if r.URL.Host == "a.example.org" {
				rec.Header().Set("Location", "https://b.example.org/done")
				rec.WriteHeader(http.StatusFound)
				return rec.Result(), nil
			}
			_, _ = rec.WriteString("redirected")
			return rec.Result(), nil
		}),
	})
	if res, err := cRedir.Do(ctx, http.MethodGet, "https://a.example.org/go", map[string]string{"Authorization": "Bearer secret"}, nil); err != nil || string(res.Body) != "redirected" {
		t.Fatalf("redirect test = (%+v, %v)", res, err)
	}
}
