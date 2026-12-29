// SPDX-License-Identifier: MPL-2.0

package guibff

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/logging"
)

func testAssets() fstest.MapFS {
	return fstest.MapFS{
		"index.html":    &fstest.MapFile{Data: []byte("<!doctype html><html><body>Joy Connect</body></html>"), ModTime: time.Unix(1700000000, 0)},
		"assets/app.js": &fstest.MapFile{Data: []byte("console.log('joy-connect');"), ModTime: time.Unix(1700000000, 0)},
	}
}

type failingRoundTripper struct{}

func (failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("dial tcp: upstream down")
}

func TestIsRouteAllowedMatrixAndTraversal(t *testing.T) {
	// Viewer hard-blocks mutations on authoring/admin resources, allows GET and explicit safe POST/self-service
	viewerBlocked := []struct{ m, p string }{
		{http.MethodPost, "/api/v1/flows"},
		{http.MethodPut, "/api/v1/flows/f1"},
		{http.MethodPatch, "/api/v1/flows/f1"},
		{http.MethodDelete, "/api/v1/flows/f1"},
		{http.MethodPut, "/api/v1/flows/f1/ui"},
		{http.MethodPost, "/api/v1/flows/f1/rollback"},
		{http.MethodPost, "/api/v1/flows/f1/deploy"},
		{http.MethodPost, "/api/v1/import/flow"},
		{http.MethodPost, "/api/v1/flow-links"},
		{http.MethodDelete, "/api/v1/flow-links/l1"},
		{http.MethodPost, "/api/v1/libraries"},
		{http.MethodPost, "/api/v1/scripts/lint"},
		{http.MethodPost, "/api/v1/connections"},
		{http.MethodPut, "/api/v1/secrets/s1"},
		{http.MethodPost, "/api/v1/certificates"},
		{http.MethodGet, "/api/v1/audit"},
		{http.MethodPost, "/api/v1/audit/verify"},
		{http.MethodPost, "/api/v1/audit/export"},
		{http.MethodGet, "/api/v1/users"},
		{http.MethodPost, "/api/v1/users"},
		{http.MethodDelete, "/api/v1/users/u1"},
		{http.MethodGet, "/api/v1/users/u1/bindings"},
		{http.MethodPut, "/api/v1/users/u1/bindings"},
		{http.MethodPost, "/api/v1/users/u1/disable"},
		{http.MethodPost, "/api/v1/users/u1/enable"},
		{http.MethodPost, "/api/v1/users/u1/unlock"},
		{http.MethodPost, "/api/v1/users/u1/revoke-sessions"},
		{http.MethodPost, "/api/v1/users/u1/unknown"},
		{http.MethodGet, "/api/v1/roles"},
		{http.MethodPost, "/api/v1/roles"},
		{http.MethodGet, "/api/v1/sessions"},
		{http.MethodGet, "/api/v1/sessions/history"},
		{http.MethodDelete, "/api/v1/sessions/s1"},
		{http.MethodDelete, "/api/v1/tokens/t1"},
		{http.MethodPut, "/api/v1/system/settings"},
		{http.MethodPost, "/api/v1/flows/f1/debug/sessions"},
		{http.MethodPost, "/api/v1/debug/library-sessions"},
		{http.MethodGet, "/api/v1/debug/sessions/s1"},
		{http.MethodDelete, "/api/v1/debug/sessions/s1"},
		{http.MethodPut, "/api/v1/debug/sessions/s1/breakpoints"},
		{http.MethodPost, "/api/v1/debug/sessions/s1/command"},
		{http.MethodPost, "/api/v1/debug/sessions/s1/eval"},
	}
	for _, tc := range viewerBlocked {
		if IsRouteAllowed("viewer", tc.m, tc.p) {
			t.Errorf("viewer unexpectedly allowed %s %s", tc.m, tc.p)
		}
	}

	viewerAllowed := []struct{ m, p string }{
		{http.MethodGet, "/api/v1/flows"},
		{http.MethodGet, "/api/v1/flows/f1"},
		{http.MethodGet, "/api/v1/events"},
		{http.MethodGet, "/openapi.json"},
		{http.MethodGet, "/metrics"},
		{http.MethodPost, "/api/v1/auth/login"},
		{http.MethodPost, "/api/v1/auth/logout"},
		{http.MethodPost, "/api/v1/auth/webauthn/login/begin"},
		{http.MethodPost, "/api/v1/auth/webauthn/login/finish"},
		{http.MethodPost, "/api/v1/me/password"},
		{http.MethodGet, "/api/v1/me/sessions"},
		{http.MethodGet, "/api/v1/me/session-history"},
		{http.MethodDelete, "/api/v1/me/sessions/s1"},
		{http.MethodPost, "/api/v1/me/mfa/totp"},
		{http.MethodDelete, "/api/v1/me/mfa/totp"},
		{http.MethodGet, "/api/v1/me/webauthn/credentials"},
		{http.MethodPost, "/api/v1/me/webauthn/register/begin"},
		{http.MethodPost, "/api/v1/me/webauthn/register/finish"},
		{http.MethodDelete, "/api/v1/me/webauthn/credentials/c1"},
		{http.MethodPost, "/api/v1/me/webauthn/step-up/begin"},
		{http.MethodPost, "/api/v1/me/webauthn/step-up/finish"},
		{http.MethodPost, "/api/v1/me/tokens"},
		{http.MethodDelete, "/api/v1/me/tokens/t1"},
		{http.MethodPost, "/api/v1/flows/f1/messages/search"},
		{http.MethodPost, "/api/v1/flows/f1/messages/export"},
		{http.MethodPost, "/api/v1/flows/f1/messages/m1/resolve"},
	}
	for _, tc := range viewerAllowed {
		if !IsRouteAllowed("viewer", tc.m, tc.p) {
			t.Errorf("viewer unexpectedly blocked %s %s", tc.m, tc.p)
		}
	}

	// Designer blocks live messages and PHI blobs, allows authoring routes
	for _, tc := range []struct {
		m, p string
		want bool
	}{
		{http.MethodGet, "/api/v1/blobs/abc", false},
		{http.MethodGet, "/api/v1/flows/f1/messages", false},
		{http.MethodPost, "/api/v1/flows/f1/messages/search", false},
		{http.MethodPost, "/api/v1/flows", true},
		{http.MethodPut, "/api/v1/flows/f1/ui", true},
		{http.MethodPost, "/api/v1/users", true},
		{http.MethodGet, "/api/v1/audit", true},
		{http.MethodPost, "/api/v1/audit/verify", true},
		{http.MethodPost, "/api/v1/audit/export", true},
		{http.MethodGet, "/api/v1/sessions", true},
		{http.MethodDelete, "/api/v1/sessions/s1", true},
		{http.MethodPost, "/api/v1/flows/f1/debug/sessions", true},
		{http.MethodPost, "/api/v1/debug/library-sessions", true},
		{http.MethodGet, "/api/v1/debug/sessions/s1", true},
		{http.MethodPost, "/api/v1/debug/sessions/s1/command", true},
		{http.MethodPost, "/api/v1/debug/sessions/s1/eval", true},
	} {
		if got := IsRouteAllowed("designer", tc.m, tc.p); got != tc.want {
			t.Errorf("designer %s %s = %v, want %v", tc.m, tc.p, got, tc.want)
		}
	}

	// Traversal & invalid inputs
	for _, bad := range []string{"", "/api/v1/../secrets", "/assets/%2e%2e/key", "/assets/a\\b", "/api/v1/\x00"} {
		if IsRouteAllowed("designer", http.MethodGet, bad) {
			t.Errorf("expected unsafe path %q rejected", bad)
		}
	}
	if IsRouteAllowed("other-app", http.MethodGet, "/api/v1/flows") {
		t.Error("expected unknown app rejected")
	}
}

func TestBFFHandlerSPARoutingSecurityHeadersAndErrors(t *testing.T) {
	cfg := config.DefaultBFFConfig("viewer")
	cfg.Server.AllowPlaintextLoopback = true
	cfg.Server.Listen = "127.0.0.1:0"
	cfg.Engine.URL = "http://127.0.0.1:8443"

	h, err := NewHandler(Options{
		Config:            cfg,
		Assets:            testAssets(),
		UpstreamTransport: failingRoundTripper{},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// SPA index fallback on deep link + CSP + no-store
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/flows/f1/overview", nil)
	req.TLS = &tls.ConnectionState{}
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Joy Connect") {
		t.Fatalf("SPA fallback = (%d, %q)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("missing CSP or HSTS headers on TLS response")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("index.html Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}

	// Immutable asset caching + 404 on missing asset/file extension
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/app.js", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("/assets/app.js = %d Cache-Control=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/missing.js", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing asset = %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing extension path = %d, want 404", rec.Code)
	}

	// Health probes
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/livez", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /livez = %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/livez", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /livez = %d, want 405", rec.Code)
	}

	// Traversal blocked with 400
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/assets/%2e%2e/secret", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("traversal = %d, want 400", rec.Code)
	}

	// Blocked mutation returns 403; allowed GET against down upstream returns 502
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/flows", bytes.NewBufferString("{}")))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /api/v1/flows = %d, want 403", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/flows", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("upstream error = %d, want 503", rec.Code)
	}

	// Unsupported HTTP method on UI route
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/flows", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /flows UI = %d, want 405", rec.Code)
	}
}

func TestUpstreamTransportAndNewServerValidation(t *testing.T) {
	if _, err := NewUpstreamTransport(config.BFFEngineConfig{URL: "://bad"}); err == nil {
		t.Fatal("expected invalid URL error")
	}
	if _, err := NewUpstreamTransport(config.BFFEngineConfig{URL: "ftp://127.0.0.1:8443"}); err == nil {
		t.Fatal("expected invalid scheme error")
	}
	if _, err := NewUpstreamTransport(config.BFFEngineConfig{URL: "http://engine.example.org:8443"}); err == nil {
		t.Fatal("expected non-loopback http refusal")
	}
	if tr, err := NewUpstreamTransport(config.BFFEngineConfig{URL: "http://127.0.0.1:8443"}); err != nil || tr == nil {
		t.Fatalf("loopback http NewUpstreamTransport = (%v, %v)", tr, err)
	}
	if _, err := NewUpstreamTransport(config.BFFEngineConfig{
		URL: "https://127.0.0.1:8443",
		TLS: config.TLSConfig{CertFile: "only-cert.pem"},
	}); err == nil {
		t.Fatal("expected incomplete mTLS files error")
	}

	// Load valid certs generated via ephemeral test PKI
	dir := t.TempDir()
	pki := generateTestPKI(t, dir)
	tr, err := NewUpstreamTransport(config.BFFEngineConfig{
		URL:        "https://127.0.0.1:8443",
		ServerName: "engine.local",
		TLS: config.TLSConfig{
			CertFile:     pki.designerCert,
			KeyFile:      pki.designerKey,
			ClientCAFile: pki.caCert,
		},
	})
	if err != nil || len(tr.TLSClientConfig.Certificates) != 1 || tr.TLSClientConfig.RootCAs == nil {
		t.Fatalf("NewUpstreamTransport valid mTLS = (%v, %v)", tr, err)
	}

	// Bad CA PEM rejected
	badCA := filepath.Join(dir, "bad-ca.pem")
	_ = os.WriteFile(badCA, []byte("not a pem"), 0o600)
	if _, err := NewUpstreamTransport(config.BFFEngineConfig{
		URL: "https://127.0.0.1:8443",
		TLS: config.TLSConfig{ClientCAFile: badCA},
	}); err == nil {
		t.Fatal("expected bad CA PEM error")
	}

	// NewHandler / NewServer constructor validations
	cfg := config.DefaultBFFConfig("designer")
	cfg.Server.AllowPlaintextLoopback = true
	cfg.Server.Listen = "127.0.0.1:0"
	cfg.Engine.URL = "http://127.0.0.1:8443"

	if _, err := NewHandler(Options{Config: config.BFFConfig{App: "bad"}}); err == nil {
		t.Fatal("expected invalid app error")
	}
	if _, err := NewHandler(Options{Config: cfg}); err == nil {
		t.Fatal("expected nil assets error")
	}
	if _, err := NewHandler(Options{Config: cfg, Assets: fstest.MapFS{}}); err == nil {
		t.Fatal("expected missing index.html error")
	}

	srv, err := NewServer(Options{Config: cfg, Assets: testAssets()})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if srv.Handler() == nil {
		t.Fatal("Server.Handler() nil")
	}
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		// Inside Windows sandbox without TCP listen permission, skip TCP bind & test Serve with memPipeListener
		_ = cancel
		ln = newBFFMemListener()
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx, ln) }()
	cancel()
	if sErr := <-errCh; sErr != nil {
		t.Fatalf("Server.Serve shutdown error: %v", sErr)
	}
	var unused json.RawMessage
	_ = unused
}

type testPKIPaths struct {
	caCert       string
	engineCert   string
	engineKey    string
	designerCert string
	designerKey  string
	viewerCert   string
	viewerKey    string
	rogueCert    string
	rogueKey     string
}

func generateTestPKI(t *testing.T, dir string) testPKIPaths {
	t.Helper()
	caPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Hour)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Joy Connect Test CA"},
		NotBefore:             now,
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.crt")
	writePEMFile(t, caPath, "CERTIFICATE", caDER)

	issueLeaf := func(serial int64, cn string, isServer bool) (string, string) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now,
			NotAfter:     now.Add(48 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.DNSNames = []string{"localhost", "engine.local"}
			tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caPriv)
		if err != nil {
			t.Fatal(err)
		}
		keyBytes, err := x509.MarshalECPrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		cPath := filepath.Join(dir, cn+".crt")
		kPath := filepath.Join(dir, cn+".key")
		writePEMFile(t, cPath, "CERTIFICATE", der)
		writePEMFile(t, kPath, "EC PRIVATE KEY", keyBytes)
		return cPath, kPath
	}

	ec, ek := issueLeaf(2, "engine.local", true)
	dc, dk := issueLeaf(3, "joy-connect-designer", false)
	vc, vk := issueLeaf(4, "joy-connect-viewer", false)
	rc, rk := issueLeaf(5, "rogue-bff", false)
	return testPKIPaths{
		caCert:       caPath,
		engineCert:   ec,
		engineKey:    ek,
		designerCert: dc,
		designerKey:  dk,
		viewerCert:   vc,
		viewerKey:    vk,
		rogueCert:    rc,
		rogueKey:     rk,
	}
}

func writePEMFile(t *testing.T, p, pemType string, der []byte) {
	t.Helper()
	b := pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der})
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestBFFProxyRewritesSameOriginHeaderForCSRF(t *testing.T) {
	cfg := config.DefaultBFFConfig("designer")
	cfg.Server.AllowPlaintextLoopback = true
	cfg.Server.Listen = "127.0.0.1:0"
	cfg.Engine.URL = "http://127.0.0.1:8443"

	var captured *http.Request
	h, err := NewHandler(Options{
		Config: cfg,
		Assets: testAssets(),
		UpstreamTransport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			captured = r.Clone(r.Context())
			return &http.Response{
				StatusCode: http.StatusCreated,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"id":"flow-1"}`)),
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// Same-origin BFF request should have Origin rewritten to the upstream Host so CSRF passes.
	captured = nil
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8444/api/v1/flows", strings.NewReader(`{"name":"test"}`))
	req.Host = "127.0.0.1:8444"
	req.Header.Set("Origin", "http://127.0.0.1:8444")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("X-CSRF-Token", "test-csrf")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("same-origin status = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}
	if captured == nil || captured.Host != "127.0.0.1:8443" || captured.Header.Get("Origin") != "http://127.0.0.1:8443" {
		t.Fatalf("unexpected upstream request headers: host=%q origin=%q", captured.Host, captured.Header.Get("Origin"))
	}
	if err := auth.ValidateCSRF(captured, auth.Session{CSRFToken: "test-csrf"}, nil); err != nil {
		t.Fatalf("ValidateCSRF(same-origin): %v", err)
	}

	// Cross-origin request must preserve attacker Origin so upstream CSRF rejects it.
	captured = nil
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8444/api/v1/flows", strings.NewReader(`{"name":"test"}`))
	req.Host = "127.0.0.1:8444"
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("X-CSRF-Token", "test-csrf")
	h.ServeHTTP(rec, req)
	if captured == nil || captured.Header.Get("Origin") != "https://evil.example" {
		t.Fatalf("cross-origin Origin = %q, want https://evil.example", captured.Header.Get("Origin"))
	}
	if err := auth.ValidateCSRF(captured, auth.Session{CSRFToken: "test-csrf"}, nil); err == nil {
		t.Fatal("expected ValidateCSRF to reject cross-origin Origin")
	}

	// Null and non-HTTP(S) Origin headers must remain untouched and be rejected by ValidateCSRF.
	for _, badOrigin := range []string{"null", "javascript://127.0.0.1:8444"} {
		captured = nil
		rec = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8444/api/v1/flows", strings.NewReader(`{"name":"test"}`))
		req.Host = "127.0.0.1:8444"
		req.Header.Set("Origin", badOrigin)
		req.Header.Set("X-CSRF-Token", "test-csrf")
		h.ServeHTTP(rec, req)
		if captured == nil || captured.Header.Get("Origin") != badOrigin {
			t.Fatalf("bad Origin %q was rewritten to %q", badOrigin, captured.Header.Get("Origin"))
		}
		if err := auth.ValidateCSRF(captured, auth.Session{CSRFToken: "test-csrf"}, nil); err == nil {
			t.Fatalf("expected ValidateCSRF to reject Origin %q", badOrigin)
		}
	}

	if sameOriginMatchesHost("http://127.0.0.1:8444", "") {
		t.Fatal("expected sameOriginMatchesHost to return false for empty targetHost")
	}
}

func TestBFFRequestPolicyAndErrorLogging(t *testing.T) {
	var logBuf bytes.Buffer
	logger, err := logging.New(logging.Options{Level: "info", Format: "json", Output: &logBuf})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultBFFConfig("viewer")
	cfg.Engine.URL = "http://127.0.0.1:19999"

	var shouldFail bool
	tr := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if shouldFail {
			return nil, errors.New("dial refused")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			Request:    req,
		}, nil
	})
	h, err := NewHandler(Options{
		Config:            cfg,
		Assets:            testAssets(),
		UpstreamTransport: tr,
		Logger:            logger,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Proxied GET API request with sensitive query/cookie that must not appear in logs.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8445/api/v1/flows?token=CANARY_BFF_TOK", nil)
	req.Header.Set("Cookie", "jc_session=CANARY_BFF_COOKIE")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/flows = %d, want 200", rec.Code)
	}

	// 2. SPA route request.
	recSPA := httptest.NewRecorder()
	h.ServeHTTP(recSPA, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8445/flows", nil))
	if recSPA.Code != http.StatusOK {
		t.Fatalf("GET /flows = %d, want 200", recSPA.Code)
	}

	// 3. Viewer policy blocks mutating POST /api/v1/flows.
	recBlk := httptest.NewRecorder()
	h.ServeHTTP(recBlk, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8445/api/v1/flows", strings.NewReader(`{}`)))
	if recBlk.Code != http.StatusForbidden {
		t.Fatalf("POST /api/v1/flows = %d, want 403", recBlk.Code)
	}

	// 4. Upstream proxy failure logs error.
	shouldFail = true
	recErr := httptest.NewRecorder()
	h.ServeHTTP(recErr, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8445/api/v1/flows", nil))
	if recErr.Code != http.StatusServiceUnavailable {
		t.Fatalf("failed upstream = %d, want 503", recErr.Code)
	}

	out := logBuf.String()
	for _, want := range []string{
		`"msg":"bff request"`,
		`"kind":"api"`,
		`"kind":"spa"`,
		`"msg":"bff route blocked by policy"`,
		`"msg":"bff upstream proxy error"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %s in BFF logs, got:\n%s", want, out)
		}
	}
	for _, leak := range []string{"CANARY_BFF_TOK", "CANARY_BFF_COOKIE"} {
		if strings.Contains(out, leak) {
			t.Fatalf("secret %s leaked in BFF logs:\n%s", leak, out)
		}
	}
}
