// SPDX-License-Identifier: MPL-2.0

package guibff

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/config"
)

func TestSecurityHardeningPolicyAndProxy(t *testing.T) {
	// H-3: Designer blocks /search; Viewer allows /search and /messages/{mid}/nodes/{nid}/retry|resolve.
	if IsRouteAllowed("designer", http.MethodPost, "/api/v1/flows/f1/search") {
		t.Fatal("designer must block /api/v1/flows/f1/search")
	}
	if IsRouteAllowed("designer", http.MethodGet, "/api/v1/flows/f1/search/export") {
		t.Fatal("designer must block /api/v1/flows/f1/search/*")
	}
	for _, p := range []string{
		"/api/v1/flows/f1/search",
		"/api/v1/flows/f1/messages/1/nodes/n1/retry",
		"/api/v1/flows/f1/messages/1/nodes/n1/resolve",
	} {
		if !IsRouteAllowed("viewer", http.MethodPost, p) {
			t.Fatalf("viewer should allow POST %s", p)
		}
	}

	// Viewer must never expose raw flow YAML/config snapshots.
	if IsRouteAllowed("viewer", http.MethodGet, "/api/v1/flows/f1/export/yaml") {
		t.Fatal("viewer must block GET /api/v1/flows/f1/export/yaml")
	}
	if IsRouteAllowed("viewer", http.MethodGet, "/api/v1/flows/f1/export") {
		t.Fatal("viewer must block GET /api/v1/flows/f1/export")
	}
	if !IsRouteAllowed("designer", http.MethodGet, "/api/v1/flows/f1/export/yaml") {
		t.Fatal("designer should allow GET /api/v1/flows/f1/export/yaml")
	}
	if !IsRouteAllowed("viewer", http.MethodGet, "/api/v1/flows/f1/status") {
		t.Fatal("viewer should allow GET /api/v1/flows/f1/status")
	}

	// M-8: hasUnsafePath rejects encoded traversal variants.
	for _, bad := range []string{
		"/api/v1/.%2e/secrets",
		"/api/v1/%2e./secrets",
		"/api/v1/..%2fsecrets",
		"/api/v1/flows/a%2fb",
		"/api/v1/flows/a%2Fb",
	} {
		if IsRouteAllowed("designer", http.MethodGet, bad) {
			t.Fatalf("expected encoded unsafe path rejected: %q", bad)
		}
	}

	// H-1 & M-8: Proxy strips spoofed XFF, always sets X-Forwarded-Proto, enforces Origin scheme on TLS,
	// and re-applies BFF security headers via ModifyResponse.
	cfg := config.DefaultBFFConfig("designer")
	cfg.Server.AllowPlaintextLoopback = true
	cfg.Engine.URL = "http://127.0.0.1:8443"

	var captured *http.Request
	h, err := NewHandler(Options{
		Config: cfg,
		Assets: testAssets(),
		UpstreamTransport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			captured = r.Clone(r.Context())
			return &http.Response{
				StatusCode: http.StatusOK,
				Header: http.Header{
					"Content-Type":            {"application/json"},
					"Content-Security-Policy": {"default-src *"},
				},
				Body: io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "https://bff.local/api/v1/flows", strings.NewReader(`{}`))
	req.Host = "bff.local"
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 5.6.7.8")
	req.Header.Set("X-Forwarded-Proto", "http")
	req.Header.Set("Origin", "http://bff.local") // scheme downgrade on TLS must NOT be rewritten
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if captured == nil {
		t.Fatal("upstream was not called")
	}
	if xff := captured.Header.Get("X-Forwarded-For"); strings.Contains(xff, "1.2.3.4") || strings.Contains(xff, "5.6.7.8") {
		t.Fatalf("spoofed X-Forwarded-For leaked upstream: %q", xff)
	}
	if got := captured.Header.Get("X-Forwarded-Proto"); got != "https" {
		t.Fatalf("X-Forwarded-Proto = %q, want https", got)
	}
	if got := captured.Header.Get("Origin"); got != "http://bff.local" {
		t.Fatalf("downgraded http:// Origin on TLS was unexpectedly rewritten to %q", got)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != bffCSP {
		t.Fatalf("ModifyResponse did not restore BFF CSP: %q", got)
	}
	if got := rec.Header().Get("Strict-Transport-Security"); got == "" {
		t.Fatal("expected HSTS header on TLS proxied response")
	}
}
