// SPDX-License-Identifier: MPL-2.0

package mllpproxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/config"
)

func TestWave4AdminAuthAndSanitizedHealthError(t *testing.T) {
	cfg := config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{{
			Name:   "t1",
			Listen: "127.0.0.1:0",
			Target: "example.org:2575",
			Mode:   "mllp",
		}},
	}
	p, err := New(cfg, Options{
		AdminToken:   "admin-secret",
		AllowedCIDRs: []string{"127.0.0.0/8"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	p.Tunnels()[0].lastErr.Store("dial tcp 10.0.0.9:2575: secret internal detail")
	p.Tunnels()[0].listening.Store(true)

	h := p.AdminHandler()

	// Unauthenticated request rejected.
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without admin token, got %d", w1.Code)
	}

	// Authenticated request succeeds and sanitizes LastError.
	w2 := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Authorization", "Bearer admin-secret")
	h.ServeHTTP(w2, req)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 with admin token, got %d", w2.Code)
	}
	if strings.Contains(w2.Body.String(), "10.0.0.9") || strings.Contains(w2.Body.String(), "secret internal detail") {
		t.Fatalf("raw LastError leaked in /healthz: %s", w2.Body.String())
	}
	var payload struct {
		Tunnels []TunnelStatus `json:"tunnels"`
	}
	if err := json.Unmarshal(w2.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Tunnels[0].LastError != "error" {
		t.Fatalf("expected sanitized last_error='error', got %q", payload.Tunnels[0].LastError)
	}

	// Invalid CIDR rejected.
	if _, err := New(cfg, Options{AllowedCIDRs: []string{"not-a-cidr"}}); err == nil {
		t.Fatal("expected error for invalid AllowedCIDRs")
	}
}
