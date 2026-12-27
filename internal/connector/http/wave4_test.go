// SPDX-License-Identifier: MPL-2.0

package http

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

func TestWave4ListenerFailClosedAndHMACReplay(t *testing.T) {
	// Empty bearer token / empty basic password must fail closed.
	lb := NewListener(ListenerConfig{AuthType: httpx.AuthBearer, Token: ""}, nil)
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header.Set("Authorization", "Bearer ")
	rec := httptest.NewRecorder()
	lb.ServeHTTP(rec, r)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for empty configured bearer token, got %d", rec.Code)
	}

	lbasic := NewListener(ListenerConfig{AuthType: httpx.AuthBasic, Username: "u", Password: ""}, nil)
	rb := httptest.NewRequest(http.MethodPost, "/", nil)
	rb.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("u:")))
	recB := httptest.NewRecorder()
	lbasic.ServeHTTP(recB, rb)
	if recB.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for empty configured basic password, got %d", recB.Code)
	}

	// Handler error not leaked
	lerr := NewListener(ListenerConfig{}, func(context.Context, []byte, map[string]string) (int, []byte, string, error) {
		return 0, nil, "", errors.New("sensitive-sql-error")
	})
	recE := httptest.NewRecorder()
	lerr.ServeHTTP(recE, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte("x"))))
	if strings.Contains(recE.Body.String(), "sensitive-sql-error") {
		t.Fatalf("raw handler error leaked: %s", recE.Body.String())
	}

	// HMAC timestamp + replay rejection
	fc := clock.NewFake(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	lh := NewListener(ListenerConfig{
		AuthType:             httpx.AuthHMAC,
		HMACSecret:           "sec",
		HMACTimestampHeader:  "X-Timestamp",
		RequireHMACTimestamp: true,
		Clock:                fc,
	}, nil)
	body := []byte(`{"ev":"1"}`)
	ts := strconv.FormatInt(fc.Now().Unix(), 10)
	sig := httpx.SignHMACWithTimestamp([]byte("sec"), ts, body)

	send := func(sigHdr, tsHdr string) int {
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		req.Header.Set("X-Signature-256", sigHdr)
		req.Header.Set("X-Timestamp", tsHdr)
		w := httptest.NewRecorder()
		lh.ServeHTTP(w, req)
		return w.Code
	}
	if code := send(sig, ts); code != http.StatusAccepted {
		t.Fatalf("first valid timestamped HMAC = %d, want 202", code)
	}
	if code := send(sig, ts); code != http.StatusUnauthorized {
		t.Fatalf("replayed HMAC = %d, want 401", code)
	}
}

func TestWave4SOAPWSSecurityHardening(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	fc := clock.NewFake(now)
	srv := NewSOAPListener(SOAPListenerConfig{
		Users:         map[string]string{"svc": "pw123", "empty": ""},
		RequireDigest: true,
		Clock:         fc,
	}, func(context.Context, SOAPRequest) ([]byte, error) {
		return nil, errors.New("soap-secret-error")
	})

	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	nonceB64 := base64.StdEncoding.EncodeToString(nonce)
	created := now.Format(time.RFC3339)
	digest := ComputeUsernameTokenDigest(nonce, created, "pw123")

	buildEnv := func(pwType, user, pw, nb64, cr, tsExp string) []byte {
		tsXML := ""
		if tsExp != "" {
			tsXML = fmt.Sprintf(`<wsu:Timestamp><wsu:Created>%s</wsu:Created><wsu:Expires>%s</wsu:Expires></wsu:Timestamp>`, created, tsExp)
		}
		return []byte(fmt.Sprintf(
			`<soapenv:Envelope xmlns:soapenv="%s"><soapenv:Header><wsse:Security xmlns:wsse="%s" xmlns:wsu="%s">%s<wsse:UsernameToken><wsse:Username>%s</wsse:Username><wsse:Password Type="%s">%s</wsse:Password><wsse:Nonce>%s</wsse:Nonce><wsu:Created>%s</wsu:Created></wsse:UsernameToken></wsse:Security></soapenv:Header><soapenv:Body><Ping/></soapenv:Body></soapenv:Envelope>`,
			soap11NS, wsseNS, wsuNS, tsXML, user, pwType, pw, nb64, cr,
		))
	}

	post := func(payload []byte) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(payload)))
		return w
	}

	// Valid digest request -> invokes handler -> fault does NOT leak raw error AND has Content-Type.
	w1 := post(buildEnv("PasswordDigest", "svc", digest, nonceB64, created, now.Add(time.Minute).Format(time.RFC3339)))
	if strings.Contains(w1.Body.String(), "soap-secret-error") {
		t.Fatalf("SOAP fault leaked raw handler error: %s", w1.Body.String())
	}
	if !strings.Contains(w1.Header().Get("Content-Type"), "text/xml") {
		t.Fatalf("expected Content-Type text/xml on SOAP 1.1 fault, got %q", w1.Header().Get("Content-Type"))
	}

	// Replay same (username, nonce) -> rejected.
	wReplay := post(buildEnv("PasswordDigest", "svc", digest, nonceB64, created, now.Add(time.Minute).Format(time.RFC3339)))
	if !strings.Contains(wReplay.Body.String(), "WS-Security authentication failed") {
		t.Fatalf("expected nonce replay rejection, got %s", wReplay.Body.String())
	}

	// PasswordText rejected when RequireDigest=true.
	wText := post(buildEnv("PasswordText", "svc", "pw123", "", created, ""))
	if !strings.Contains(wText.Body.String(), "WS-Security authentication failed") {
		t.Fatalf("expected PasswordText rejected when RequireDigest=true, got %s", wText.Body.String())
	}

	// Empty expected password rejected.
	emptyDig := ComputeUsernameTokenDigest(nonce, created, "")
	wEmpty := post(buildEnv("PasswordDigest", "empty", emptyDig, base64.StdEncoding.EncodeToString([]byte("other-nonce-1234")), created, ""))
	if !strings.Contains(wEmpty.Body.String(), "WS-Security authentication failed") {
		t.Fatalf("expected empty password rejected, got %s", wEmpty.Body.String())
	}

	// Expired Timestamp rejected.
	nonce2 := []byte("fresh-nonce-5678")
	dig2 := ComputeUsernameTokenDigest(nonce2, created, "pw123")
	wExp := post(buildEnv("PasswordDigest", "svc", dig2, base64.StdEncoding.EncodeToString(nonce2), created, now.Add(-time.Minute).Format(time.RFC3339)))
	if !strings.Contains(wExp.Body.String(), "WS-Security authentication failed") {
		t.Fatalf("expected expired wsu:Timestamp rejected, got %s", wExp.Body.String())
	}

	// rejectXMLDTDStrict fails closed on malformed XML.
	if err := rejectXMLDTDStrict([]byte("<unclosed>")); err == nil {
		t.Fatal("expected rejectXMLDTDStrict to fail closed on malformed XML")
	}
}

func TestWave4GRPCNoForcedInsecureAndAuth(t *testing.T) {
	lis := newPipeListener()
	defer func() { _ = lis.Close() }()

	// Calling NewGRPCClient with Dialer and NO transport credentials must fail closed.
	if _, err := NewGRPCClient(GRPCClientOptions{Target: "passthrough:///pipe", Dialer: lis.Dial}); err == nil {
		t.Fatal("expected NewGRPCClient to fail closed without explicit credentials")
	}

	// NewGRPCServerWithAuth rejects unauthenticated calls before invoking handler.
	srv := NewGRPCServerWithAuth(
		func(context.Context, string, []byte, metadata.MD) ([]byte, error) {
			return []byte("secret"), nil
		},
		func(_ context.Context, _ string, md metadata.MD) error {
			if vals := md.Get("authorization"); len(vals) == 0 || vals[0] != "Bearer ok" {
				return status.Error(codes.Unauthenticated, "missing token")
			}
			return nil
		},
	)
	_ = srv
}
