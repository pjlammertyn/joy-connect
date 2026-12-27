// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/engine"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
	"github.com/pjlammertyn/joy-connect/internal/telemetry"
)

func TestTracingMiddlewareAndHelpersCoverage(t *testing.T) {
	// Enabled telemetry provider backed by an httptest sink (no network).
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer sink.Close()

	tp, err := telemetry.NewProvider(telemetry.ProviderOptions{
		Config: config.OTelConfig{
			Enabled:        true,
			Protocol:       "http",
			Endpoint:       sink.URL,
			Insecure:       true,
			ServiceName:    "api-cov-test",
			SampleRatio:    1.0,
			ExportInterval: config.Duration(time.Hour),
		},
		HTTPClient: sink.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tp.Shutdown(context.Background()) }()

	rt := Route{Method: http.MethodGet, Pattern: "/api/v1/test"}
	deps := Dependencies{Telemetry: tp}

	// 1. Implicit 200 via Write + Flush + Unwrap + HTTPS scheme.
	hOK := wrapTracing(rt, deps, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if tw, ok := w.(*tracingResponseWriter); ok {
			if tw.Unwrap() == nil {
				t.Error("expected non-nil Unwrap()")
			}
			tw.Flush()
		}
		_, _ = w.Write([]byte("ok"))
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/test", nil)
	req.TLS = &tls.ConnectionState{}
	rec := httptest.NewRecorder()
	hOK.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("unexpected 200 response: %d %q", rec.Code, rec.Body.String())
	}

	// 2. Explicit 500 via WriteHeader marks span error.
	h500 := wrapTracing(rt, deps, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	rec500 := httptest.NewRecorder()
	h500.ServeHTTP(rec500, httptest.NewRequest(http.MethodGet, "/api/v1/test", nil))
	if rec500.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec500.Code)
	}

	// 3. No write at all defaults span status code to 200.
	hEmpty := wrapTracing(rt, deps, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	recEmpty := httptest.NewRecorder()
	hEmpty.ServeHTTP(recEmpty, httptest.NewRequest(http.MethodGet, "/api/v1/test", nil))

	// 4. statusRecorder.Flush delegates cleanly.
	sr := &statusRecorder{ResponseWriter: httptest.NewRecorder()}
	sr.Flush()

	// 5. parseTrustedPrefixes handles both CIDR and bare IP and ignores garbage.
	pfxs := parseTrustedPrefixes([]string{"10.0.0.0/8", "127.0.0.1", "not-an-ip"})
	if len(pfxs) != 2 {
		t.Fatalf("parseTrustedPrefixes = %d prefixes, want 2", len(pfxs))
	}

	// 6. isOriginAllowed rejects wildcard and blank, matches case-insensitively.
	if isOriginAllowed("https://evil.example", []string{"*", "", "https://app.example"}) {
		t.Fatal("wildcard must not match origin")
	}
	if !isOriginAllowed("https://APP.example", []string{"https://app.example"}) {
		t.Fatal("expected case-insensitive origin match")
	}

	// 7. fourEyesActionForRoute branches.
	if got := fourEyesActionForRoute(nil, rt); got != "" {
		t.Fatalf("nil eval must return empty, got %q", got)
	}
	eval, err := authz.NewEvaluator(nil, authz.PolicyConfig{
		FourEyes: []string{"custom.audit.action", string(authz.PermFlowDeploy)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := fourEyesActionForRoute(eval, Route{Permission: authz.PermFlowDeploy}); got != string(authz.PermFlowDeploy) {
		t.Fatalf("expected perm four-eyes match, got %q", got)
	}
	if got := fourEyesActionForRoute(eval, Route{AuditAction: "custom.audit.action"}); got != "custom.audit.action" {
		t.Fatalf("expected audit action four-eyes match, got %q", got)
	}
	if got := fourEyesActionForRoute(eval, Route{Permission: authz.PermFlowRead}); got != "" {
		t.Fatalf("expected no four-eyes match, got %q", got)
	}

	// 8. CheckStepUp, AuthFromContext, isSafeInlineImage, checkXMLContentType, checkYAMLContentType.
	if _, ok := AuthFromContext(context.Background()); ok {
		t.Fatal("expected AuthFromContext missing on empty context")
	}
	if err := CheckStepUp(context.Background(), "x"); err != nil {
		t.Fatalf("empty ctx CheckStepUp: %v", err)
	}
	for _, ct := range []string{"image/png", "image/jpeg", "image/gif", "image/webp"} {
		if !isSafeInlineImage(ct) {
			t.Errorf("expected %q to be safe inline image", ct)
		}
	}
	for _, ct := range []string{"image/svg+xml", "text/html", ""} {
		if isSafeInlineImage(ct) {
			t.Errorf("expected %q NOT to be safe inline image", ct)
		}
	}
	if err := checkYAMLContentType(""); err == nil {
		t.Fatal("expected error for empty YAML content type")
	}
	if err := checkYAMLContentType("application/yaml; charset=latin1"); err == nil {
		t.Fatal("expected error for non-utf8 YAML charset")
	}
	if err := checkYAMLContentType("text/plain"); err == nil {
		t.Fatal("expected error for non-YAML content type")
	}
	if err := checkYAMLContentType("application/yaml; charset=utf-8"); err != nil {
		t.Fatalf("expected valid YAML content type, got %v", err)
	}
	if err := checkXMLContentType(""); err == nil {
		t.Fatal("expected error for empty XML content type")
	}
	if err := checkXMLContentType("application/json"); err == nil {
		t.Fatal("expected error for non-XML content type")
	}
	if err := checkXMLContentType("application/xml; charset=latin1"); err == nil {
		t.Fatal("expected error for non-utf8 XML charset")
	}
	if err := checkXMLContentType("text/xml; charset=utf-8"); err != nil {
		t.Fatalf("expected valid text/xml, got %v", err)
	}

	// 9. hasAdminBinding branches.
	if !hasAdminBinding(authz.Principal{Bindings: []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}}}) {
		t.Fatal("expected global admin binding to match")
	}
	if !hasAdminBinding(authz.Principal{Bindings: []authz.Binding{{RoleName: "admin", ScopeKind: ""}}}) {
		t.Fatal("expected empty-scope admin binding to match")
	}
	if hasAdminBinding(authz.Principal{Bindings: []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGroup}}}) {
		t.Fatal("scoped admin must not match global admin")
	}
	if hasAdminBinding(authz.Principal{Bindings: []authz.Binding{{RoleName: "viewer", ScopeKind: authz.ScopeGlobal}}}) {
		t.Fatal("viewer must not match admin")
	}
}

func TestIdempotencyAndSSEHelpersCoverage(t *testing.T) {
	ctx := context.Background()

	// NewIdempotencyStore validation & defaults.
	if _, err := NewIdempotencyStore(nil, nil, 0); err == nil {
		t.Fatal("expected error for nil sqlite store")
	}
	clk := clock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "idemp.db"),
		Durability: sqlite.DurabilityNormal,
		ReaderPool: 2,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	st, err := NewIdempotencyStore(db, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	st.clk = clk

	// HashIdempotentRequest helper.
	h1 := HashIdempotentRequest(http.MethodPost, "/api/v1/flows", []byte(`{"a":1}`))
	h2 := HashIdempotentRequestWithQuery(http.MethodPost, "/api/v1/flows", "b=2&a=1", []byte(`{"a":1}`))
	if h1 == "" || h1 == h2 {
		t.Fatalf("unexpected hashes: %q vs %q", h1, h2)
	}

	// Save invalid key and Lookup invalid key.
	if err := st.Save(ctx, IdempotencyRecord{Key: " bad "}); err == nil {
		t.Fatal("expected invalid key error on Save")
	}
	if _, _, err := st.Lookup(ctx, "p1", "r1", "", h1); err == nil {
		t.Fatal("expected invalid key error on Lookup")
	}

	// Save with nil Headers, Lookup hit, conflict, expiry, and prune.
	if err := st.Save(ctx, IdempotencyRecord{
		PrincipalID: "p1", RouteID: "r1", Key: "key-1",
		RequestHash: h1, StatusCode: http.StatusCreated, Body: []byte(`{"ok":true}`),
	}); err != nil {
		t.Fatal(err)
	}
	rec, found, err := st.Lookup(ctx, "p1", "r1", "key-1", h1)
	if err != nil || !found || rec.StatusCode != http.StatusCreated {
		t.Fatalf("Lookup hit = (%+v, %v, %v)", rec, found, err)
	}
	if _, _, err := st.Lookup(ctx, "p1", "r1", "key-1", h2); err == nil {
		t.Fatal("expected conflict error for different request hash")
	}
	clk.Advance(25 * time.Hour)
	if _, found, err := st.Lookup(ctx, "p1", "r1", "key-1", h1); err != nil || found {
		t.Fatalf("expected expired miss, got (%v, %v)", found, err)
	}
	// Missing table lookup error.
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DROP TABLE idempotency_keys`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Lookup(ctx, "p1", "r1", "key-1", h1); err == nil {
		t.Fatal("expected lookup error on missing table")
	}
	if err := st.Save(ctx, IdempotencyRecord{PrincipalID: "p1", RouteID: "r1", Key: "key-2"}); err == nil {
		t.Fatal("expected save error on missing table")
	}
	if _, err := st.PruneExpired(ctx); err == nil {
		t.Fatal("expected prune error on missing table")
	}
	if err := ValidateIdempotencyKey(strings.Repeat("a", MaxIdempotencyKeyLen+1)); err == nil {
		t.Fatal("expected error for overly long idempotency key")
	}
	if actorTypeOrDefault("") != "user" || actorTypeOrDefault("service") != "service" {
		t.Fatal("unexpected actorTypeOrDefault output")
	}
	// wrapTracing with nil Telemetry passes through.
	wPassthrough := httptest.NewRecorder()
	wrapTracing(Route{Method: http.MethodGet, Pattern: "/api/v1/test"}, Dependencies{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(wPassthrough, httptest.NewRequest(http.MethodGet, "/api/v1/test", nil))
	if wPassthrough.Code != http.StatusNoContent {
		t.Fatalf("wrapTracing passthrough = %d, want 204", wPassthrough.Code)
	}

	// SSEHub SetValidator and canDeliver branches.
	hub := NewSSEHub(config.SSEConfig{}, nil, clk, time.Second)
	called := false
	hub.SetValidator(func(_, _, _ string) bool { called = true; return true })
	if hub.validatorFn == nil || !hub.validatorFn("", "", "") || !called {
		t.Fatal("expected validatorFn to be registered")
	}
	sub := &sseSub{
		principal: authz.Principal{ID: "u1"},
		topics:    map[string]struct{}{"flows": {}},
	}
	if hub.canDeliver(sub, SSEEvent{Topic: "flows", OwnerPrincipalID: "u2"}) {
		t.Fatal("expected owner mismatch to deny delivery")
	}
	if hub.canDeliver(sub, SSEEvent{Topic: "other"}) {
		t.Fatal("expected topic mismatch to deny delivery")
	}
	if !hub.canDeliver(sub, SSEEvent{Topic: "flows"}) {
		t.Fatal("expected delivery allowed when authz is nil")
	}
	eval, err := authz.NewEvaluator([]authz.Role{
		{Name: "reader", Permissions: []authz.Perm{authz.PermFlowRead}},
	}, authz.PolicyConfig{})
	if err != nil {
		t.Fatal(err)
	}
	hub2 := NewSSEHub(config.SSEConfig{}, eval, clk, time.Second)
	sub2 := &sseSub{
		principal: authz.Principal{ID: "u1", Bindings: []authz.Binding{{RoleName: "reader", ScopeKind: authz.ScopeGlobal}}},
		topics:    map[string]struct{}{"flows": {}},
	}
	// Empty ResourceKind defaults to Flow when FlowID set, Global when empty.
	if !hub2.canDeliver(sub2, SSEEvent{Topic: "flows", FlowID: "f1", RequiredPerm: authz.PermFlowRead}) {
		t.Fatal("expected flow-scoped delivery allowed")
	}
	if !hub2.canDeliver(sub2, SSEEvent{Topic: "flows", RequiredPerm: authz.PermFlowRead}) {
		t.Fatal("expected global delivery allowed")
	}
}

func TestAuditDebugWebAuthnAndMirthHandlersCoverage(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)

	// Registration nil checks.
	if err := RegisterAuditAndSystemInfoRoutes(nil, AuditRouteDeps{}); err == nil {
		t.Fatal("expected error for nil registry in RegisterAuditAndSystemInfoRoutes")
	}
	if err := RegisterPlatformRoutes(nil, PlatformRouteDeps{}); err == nil {
		t.Fatal("expected error for nil registry in RegisterPlatformRoutes")
	}

	// Build minimal registry for audit/system routes with nil Audit and nil Cluster.
	reg := NewRegistry()
	readyFail := false
	audDeps := AuditRouteDeps{
		ServerID: "node-cov",
		ReadyCheck: func(context.Context) error {
			if readyFail {
				return fmt.Errorf("db down")
			}
			return nil
		},
	}
	if err := RegisterAuditAndSystemInfoRoutes(reg, audDeps); err != nil {
		t.Fatal(err)
	}
	// Invoke handlers directly from registry.
	findHandler := func(method, pattern string) http.Handler {
		for _, rt := range reg.Routes() {
			if rt.Method == method && rt.Pattern == pattern {
				return rt.Handler
			}
		}
		t.Fatalf("route %s %s not found", method, pattern)
		return nil
	}

	// /api/v1/system/health with failing ReadyCheck.
	readyFail = true
	wHealth := httptest.NewRecorder()
	findHandler(http.MethodGet, "/api/v1/system/health").ServeHTTP(wHealth, httptest.NewRequest(http.MethodGet, "/api/v1/system/health", nil))
	if wHealth.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 health degraded, got %d", wHealth.Code)
	}
	// Audit endpoints with deps.Audit == nil return 503.
	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodGet, "/api/v1/audit"},
		{http.MethodPost, "/api/v1/audit/verify"},
		{http.MethodPost, "/api/v1/audit/export"},
	} {
		w := httptest.NewRecorder()
		findHandler(tc.method, tc.path).ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s with nil audit = %d, want 503", tc.method, tc.path, w.Code)
		}
	}
	// /api/v1/cluster/status with Cluster == nil and empty DBBackend defaults to "sqlite".
	wCluster := httptest.NewRecorder()
	findHandler(http.MethodGet, "/api/v1/cluster/status").ServeHTTP(wCluster, httptest.NewRequest(http.MethodGet, "/api/v1/cluster/status", nil))
	if wCluster.Code != http.StatusOK || !strings.Contains(wCluster.Body.String(), `"sqlite"`) {
		t.Fatalf("unexpected cluster status: %d %s", wCluster.Code, wCluster.Body.String())
	}

	// Now with real empty audit store (tests empty list, bad limit, bad export format, anonymous export, failing audit query).
	aud, err := audit.Open(ctx, audit.Options{DBPath: filepath.Join(tmp, "audit.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	reg2 := NewRegistry()
	if err := RegisterAuditAndSystemInfoRoutes(reg2, AuditRouteDeps{Audit: aud, ServerID: "n1"}); err != nil {
		t.Fatal(err)
	}
	find2 := func(method, pattern string) http.Handler {
		for _, rt := range reg2.Routes() {
			if rt.Method == method && rt.Pattern == pattern {
				return rt.Handler
			}
		}
		t.Fatalf("route %s %s not found", method, pattern)
		return nil
	}
	wList := httptest.NewRecorder()
	find2(http.MethodGet, "/api/v1/audit").ServeHTTP(wList, httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil))
	if wList.Code != http.StatusOK {
		t.Fatalf("empty audit list = %d %s", wList.Code, wList.Body.String())
	}
	wBadLim := httptest.NewRecorder()
	find2(http.MethodGet, "/api/v1/audit").ServeHTTP(wBadLim, httptest.NewRequest(http.MethodGet, "/api/v1/audit?limit=abc", nil))
	if wBadLim.Code != http.StatusBadRequest {
		t.Fatalf("bad limit = %d, want 400", wBadLim.Code)
	}
	reqVerBadCT := httptest.NewRequest(http.MethodPost, "/api/v1/audit/verify", bytes.NewBufferString(`{}`))
	reqVerBadCT.Header.Set("Content-Type", "text/plain")
	wVerBadCT := httptest.NewRecorder()
	find2(http.MethodPost, "/api/v1/audit/verify").ServeHTTP(wVerBadCT, reqVerBadCT)
	if wVerBadCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("verify bad ct = %d, want 415", wVerBadCT.Code)
	}
	reqVerBadJSON := httptest.NewRequest(http.MethodPost, "/api/v1/audit/verify", bytes.NewBufferString(`{bad`))
	reqVerBadJSON.Header.Set("Content-Type", "application/json")
	wVerBadJSON := httptest.NewRecorder()
	find2(http.MethodPost, "/api/v1/audit/verify").ServeHTTP(wVerBadJSON, reqVerBadJSON)
	if wVerBadJSON.Code != http.StatusBadRequest {
		t.Fatalf("verify bad json = %d, want 400", wVerBadJSON.Code)
	}
	reqExpBadCT := httptest.NewRequest(http.MethodPost, "/api/v1/audit/export", bytes.NewBufferString(`{}`))
	reqExpBadCT.Header.Set("Content-Type", "text/plain")
	wExpBadCT := httptest.NewRecorder()
	find2(http.MethodPost, "/api/v1/audit/export").ServeHTTP(wExpBadCT, reqExpBadCT)
	if wExpBadCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("export bad ct = %d, want 415", wExpBadCT.Code)
	}
	reqExpBadJSON := httptest.NewRequest(http.MethodPost, "/api/v1/audit/export", bytes.NewBufferString(`{bad`))
	reqExpBadJSON.Header.Set("Content-Type", "application/json")
	wExpBadJSON := httptest.NewRecorder()
	find2(http.MethodPost, "/api/v1/audit/export").ServeHTTP(wExpBadJSON, reqExpBadJSON)
	if wExpBadJSON.Code != http.StatusBadRequest {
		t.Fatalf("export bad json = %d, want 400", wExpBadJSON.Code)
	}
	wExpBad := httptest.NewRecorder()
	reqBadFmt := httptest.NewRequest(http.MethodPost, "/api/v1/audit/export", bytes.NewBufferString(`{"format":"xml"}`))
	reqBadFmt.Header.Set("Content-Type", "application/json")
	find2(http.MethodPost, "/api/v1/audit/export").ServeHTTP(wExpBad, reqBadFmt)
	if wExpBad.Code != http.StatusUnprocessableEntity && wExpBad.Code != http.StatusBadRequest {
		t.Fatalf("bad export format = %d %s", wExpBad.Code, wExpBad.Body.String())
	}
	wExpAnon := httptest.NewRecorder()
	reqAnon := httptest.NewRequest(http.MethodPost, "/api/v1/audit/export", bytes.NewBufferString(`{"format":"csv"}`))
	reqAnon.Header.Set("Content-Type", "application/json")
	find2(http.MethodPost, "/api/v1/audit/export").ServeHTTP(wExpAnon, reqAnon)
	if wExpAnon.Code != http.StatusOK {
		t.Fatalf("anonymous csv export = %d %s", wExpAnon.Code, wExpAnon.Body.String())
	}
	// Close audit store to hit error branches on query, verify, export, and system/health.
	_ = aud.Close()
	wQueryErr := httptest.NewRecorder()
	find2(http.MethodGet, "/api/v1/audit").ServeHTTP(wQueryErr, httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil))
	if wQueryErr.Code < 400 {
		t.Fatalf("expected error querying closed audit store, got %d", wQueryErr.Code)
	}
	wVerifyErr := httptest.NewRecorder()
	find2(http.MethodPost, "/api/v1/audit/verify").ServeHTTP(wVerifyErr, httptest.NewRequest(http.MethodPost, "/api/v1/audit/verify", nil))
	if wVerifyErr.Code < 400 {
		t.Fatalf("expected error verifying closed audit store, got %d", wVerifyErr.Code)
	}
	wExpErr := httptest.NewRecorder()
	find2(http.MethodPost, "/api/v1/audit/export").ServeHTTP(wExpErr, httptest.NewRequest(http.MethodPost, "/api/v1/audit/export", nil))
	if wExpErr.Code < 400 {
		t.Fatalf("expected error exporting closed audit store, got %d", wExpErr.Code)
	}
	wHealthErr := httptest.NewRecorder()
	find2(http.MethodGet, "/api/v1/system/health").ServeHTTP(wHealthErr, httptest.NewRequest(http.MethodGet, "/api/v1/system/health", nil))
	if wHealthErr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 health error with closed audit, got %d", wHealthErr.Code)
	}

	// WebAuthn routes with deps.Auth == nil cover fail-closed checks.
	regWA := NewRegistry()
	if err := registerWebAuthnRoutes(regWA, AuthRouteDeps{}, nil); err != nil {
		t.Fatal(err)
	}
	for _, rt := range regWA.Routes() {
		req := httptest.NewRequest(rt.Method, strings.ReplaceAll(rt.Pattern, "{id}", "c1"), nil)
		w := httptest.NewRecorder()
		rt.Handler.ServeHTTP(w, req)
		if w.Code != http.StatusInternalServerError && w.Code != http.StatusForbidden {
			t.Errorf("webauthn %s %s with nil Auth = %d, want 500 or 403", rt.Method, rt.Pattern, w.Code)
		}
	}

	// Debug routes: invalid JSON bodies & missing sessions.
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "dbg.db"), Durability: sqlite.DurabilityNormal, ReaderPool: 2, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	flowStore, _ := flows.NewStore(db, clk, idg, nil)
	liveStore, _ := livestore.New(db, clk, idg)
	mgr, err := engine.NewManager(engine.Options{Flows: flowStore, Live: liveStore, Script: script.NewEngine(script.EngineOptions{}), Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Shutdown(context.Background()) }()

	regDbg := NewRegistry()
	if err := registerDebugRoutes(regDbg, RuntimeRouteDeps{Flows: flowStore, Engine: mgr}); err != nil {
		t.Fatal(err)
	}
	for _, rt := range regDbg.Routes() {
		target := strings.ReplaceAll(strings.ReplaceAll(rt.Pattern, "{id}", "f1"), "{sid}", "missing-sid")
		req := httptest.NewRequest(rt.Method, target, bytes.NewBufferString("{bad"))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		rt.Handler.ServeHTTP(w, req)
		if w.Code < 400 {
			t.Errorf("debug %s %s expected 4xx, got %d", rt.Method, rt.Pattern, w.Code)
		}
	}

	// makeImportMirthHandler error branches: bad content-type, invalid XML, dry_run with invalid XML.
	hMirth := makeImportMirthHandler(FlowRouteDeps{Store: flowStore}, DefaultMaxBodyBytes)
	wNoCT := httptest.NewRecorder()
	hMirth.ServeHTTP(wNoCT, httptest.NewRequest(http.MethodPost, "/api/v1/flows/import/mirth", bytes.NewBufferString("<channel/>")))
	if wNoCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("mirth missing content-type = %d, want 415", wNoCT.Code)
	}
	reqBadXML := httptest.NewRequest(http.MethodPost, "/api/v1/flows/import/mirth?lang=lua&dry_run=true", bytes.NewBufferString("<not-mirth>"))
	reqBadXML.Header.Set("Content-Type", "application/xml")
	wBadXML := httptest.NewRecorder()
	hMirth.ServeHTTP(wBadXML, reqBadXML)
	if wBadXML.Code < 400 {
		t.Fatalf("mirth bad xml = %d, want 4xx", wBadXML.Code)
	}
	// Oversized body triggers readBoundedBody error path in makeImportMirthHandler.
	hMirthTiny := makeImportMirthHandler(FlowRouteDeps{Store: flowStore}, 4)
	reqTooBig := httptest.NewRequest(http.MethodPost, "/api/v1/flows/import/mirth", bytes.NewBufferString("<channel><id>12345</id></channel>"))
	reqTooBig.Header.Set("Content-Type", "application/xml")
	wTooBig := httptest.NewRecorder()
	hMirthTiny.ServeHTTP(wTooBig, reqTooBig)
	if wTooBig.Code != http.StatusRequestEntityTooLarge && wTooBig.Code < 400 {
		t.Fatalf("mirth oversized body = %d, want 413/4xx", wTooBig.Code)
	}
}
