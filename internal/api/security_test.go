// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ops"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestSecurityExtractClientIPAndIdempotencyQueryHash(t *testing.T) {
	trusted := parseTrustedPrefixes([]string{"10.0.0.0/8", "127.0.0.1/32"})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.5:12345"
	req.Header.Add("X-Forwarded-For", "203.0.113.99, bad-ip")
	req.Header.Add("X-Forwarded-For", "198.51.100.7, 10.0.0.2")
	if got := extractClientIP(req, trusted); got != "198.51.100.7" {
		t.Fatalf("extractClientIP = %q, want 198.51.100.7", got)
	}

	h1 := HashIdempotentRequestWithQuery(http.MethodPost, "/api/v1/import/flow", "mode=upsert&dry_run=false", []byte("a"))
	h2 := HashIdempotentRequestWithQuery(http.MethodPost, "/api/v1/import/flow", "dry_run=false&mode=upsert", []byte("a"))
	h3 := HashIdempotentRequestWithQuery(http.MethodPost, "/api/v1/import/flow", "dry_run=true&mode=upsert", []byte("a"))
	if h1 != h2 {
		t.Fatal("equivalent reordered query strings must hash identically")
	}
	if h1 == h3 {
		t.Fatal("distinct query strings must not collide in idempotency hash")
	}
}

func TestSecuritySSEDropAndNoPrivateClusterBridge(t *testing.T) {
	hub := NewSSEHub(config.SSEConfig{}, nil, clock.Real(), 15*time.Second)
	defer hub.Close()

	var pubCalls atomic.Int32
	hub.SetClusterPublisherWithMeta(func(ev SSEEvent, payloadJSON string) {
		pubCalls.Add(1)
	})
	hub.Publish(SSEEvent{Topic: "debug:s1", EventType: "paused", FlowID: "f1", OwnerPrincipalID: "u1", Data: map[string]string{"phi": "x"}})
	if pubCalls.Load() != 0 {
		t.Fatal("private OwnerPrincipalID event must never be forwarded to cluster publisher")
	}
	hub.Publish(SSEEvent{Topic: "flows", EventType: "flow.updated", FlowID: "f1", Data: map[string]string{"rev": "1"}})
	if pubCalls.Load() != 1 {
		t.Fatalf("non-private event should be published to cluster, got %d", pubCalls.Load())
	}

	subS, _, _, err := hub.subscribeWithMeta(authz.Principal{ID: "u1"}, "u1", "sess-hash-1", "", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	subT, _, _, err := hub.subscribeWithMeta(authz.Principal{ID: "u2"}, "u2", "", "tok-1", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n := hub.DropBySession("sess-hash-1"); n != 1 {
		t.Fatalf("DropBySession = %d, want 1", n)
	}
	if n := hub.DropByToken("tok-1"); n != 1 {
		t.Fatalf("DropByToken = %d, want 1", n)
	}
	if n := hub.DropByPrincipal("u1"); n != 1 {
		t.Fatalf("DropByPrincipal = %d, want 1", n)
	}
	hub.unsubscribe(subS)
	hub.unsubscribe(subT)
}

func TestSecurityBearerTokenSelfServiceLoginResponseAndNeverOK(t *testing.T) {
	h := newEndpointHarness(t, config.AuthConfig{MFA: "optional"}, authz.PolicyConfig{})
	ctx := context.Background()

	bt, _, _ := h.auth.EnsureBootstrapToken(ctx)
	admin, err := h.auth.CompleteBootstrap(ctx, bt, "secadmin", "Strong-SecAdmin-Pass-1!")
	if err != nil {
		t.Fatal(err)
	}
	rec := h.doJSON(t, http.MethodPost, "/api/v1/auth/login", LoginRequest{
		Username: "secadmin",
		Password: "Strong-SecAdmin-Pass-1!",
	}, nil, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login = %d %s", rec.Code, rec.Body.String())
	}
	var lr LoginResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &lr)
	if lr.SessionID != "" {
		t.Fatalf("LoginResponse.SessionID must be empty, got %q", lr.SessionID)
	}

	// API token must get 403 on interactive session/MFA/WebAuthn/logout endpoints.
	tok, err := h.auth.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID: admin.ID, Name: "api", Scopes: []authz.Perm{authz.PermFlowRead, authz.PermTokenOwn},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ m, p string }{
		{http.MethodGet, "/api/v1/me/sessions"},
		{http.MethodDelete, "/api/v1/me/sessions/abc"},
		{http.MethodPost, "/api/v1/me/password"},
		{http.MethodPost, "/api/v1/me/mfa/totp"},
		{http.MethodPost, "/api/v1/me/mfa/totp/confirm"},
		{http.MethodDelete, "/api/v1/me/mfa/totp"},
		{http.MethodPost, "/api/v1/me/mfa/recovery-codes"},
		{http.MethodGet, "/api/v1/me/webauthn/credentials"},
		{http.MethodPost, "/api/v1/me/webauthn/register/begin"},
		{http.MethodPost, "/api/v1/me/webauthn/register/finish"},
		{http.MethodDelete, "/api/v1/me/webauthn/credentials/c1"},
		{http.MethodPost, "/api/v1/auth/logout"},
	} {
		req := httptest.NewRequest(tc.m, tc.p, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tok.Plaintext)
		w := httptest.NewRecorder()
		h.handler.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatalf("Bearer token %s %s = %d, want 403 (%s)", tc.m, tc.p, w.Code, w.Body.String())
		}
	}

	// H-10: Token creation must not store plaintext tokens in idempotency_keys.
	recTok := h.doJSON(t, http.MethodPost, "/api/v1/me/tokens", CreateTokenRequest{
		Name: "idem-check", Scopes: []string{string(authz.PermFlowRead)},
	}, nil, "", tok.Plaintext, map[string]string{"Idempotency-Key": "secret-tok-key"})
	if recTok.Code != http.StatusCreated {
		t.Fatalf("meCreateToken = %d %s", recTok.Code, recTok.Body.String())
	}
	var idemCount int
	_ = h.db.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM idempotency_keys WHERE key = 'secret-tok-key'`).Scan(&idemCount)
	if idemCount != 0 {
		t.Fatal("meCreateToken must not persist plaintext token response in idempotency_keys")
	}

	// M-2: Self-service non-expiring token denied without token:any.
	u2, _ := h.auth.CreateUser(ctx, auth.CreateUserInput{Username: "dev1", Password: "Strong-Dev-Password-1!"})
	_ = h.authzStore.CreateRole(ctx, authz.Role{Name: "tok_own_only", Permissions: []authz.Perm{authz.PermFlowRead, authz.PermTokenOwn, authz.PermGUIDesigner}})
	_ = h.authzStore.PutBindings(ctx, u2.ID, []authz.Binding{{RoleName: "tok_own_only", ScopeKind: authz.ScopeGlobal}}, admin.ID)
	_ = h.authzEval.SetCustomRoles([]authz.Role{{Name: "tok_own_only", Permissions: []authz.Perm{authz.PermFlowRead, authz.PermTokenOwn, authz.PermGUIDesigner}}})
	u2Tok, _ := h.auth.CreateAPIToken(ctx, auth.CreateTokenInput{UserID: u2.ID, Name: "devtok", Scopes: []authz.Perm{authz.PermTokenOwn, authz.PermFlowRead}})
	neverRec := h.doJSON(t, http.MethodPost, "/api/v1/me/tokens", CreateTokenRequest{
		Name: "forever", Scopes: []string{string(authz.PermFlowRead)}, TTLDays: -1, NeverOK: true,
	}, nil, "", u2Tok.Plaintext, nil)
	if neverRec.Code != http.StatusForbidden {
		t.Fatalf("expected non-expiring self-service token denied without token:any, got %d %s", neverRec.Code, neverRec.Body.String())
	}

	// M-7: MustChangePassword session can only access /auth/me, /auth/logout, /me/password.
	u3, _ := h.auth.CreateUser(ctx, auth.CreateUserInput{Username: "forced", Password: "Forced-Password-2026!", MustChangePassword: true})
	_ = h.authzStore.PutBindings(ctx, u3.ID, []authz.Binding{{RoleName: "viewer", ScopeKind: authz.ScopeGlobal}}, admin.ID)
	lr3 := h.doJSON(t, http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "forced", Password: "Forced-Password-2026!"}, nil, "", "", nil)
	// Login defaults to designer app; viewer lacks designer -> use LoginDirect via CreateSession.
	_ = lr3
	forcedSess, _ := h.auth.CreateSession(ctx, u3.ID, auth.AppDesigner, "local", false, true, "127.0.0.1", "ua")
	forcedCk := auth.BuildSessionCookie(forcedSess.ID, time.Hour)
	if rMe := h.doJSON(t, http.MethodGet, "/api/v1/auth/me", nil, forcedCk, "", "", nil); rMe.Code != http.StatusOK {
		t.Fatalf("must_change_password GET /auth/me = %d, want 200", rMe.Code)
	}
	if rMFA := h.doJSON(t, http.MethodPost, "/api/v1/me/mfa/totp", nil, forcedCk, forcedSess.CSRFToken, "", nil); rMFA.Code != http.StatusForbidden {
		t.Fatalf("must_change_password POST /me/mfa/totp = %d, want 403", rMFA.Code)
	}
}

func TestSecurityCrossFlowLinkIDORWorkspaceAndBindingScopeEscalation(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "gui-sec.db"), Clock: clock.Real()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	flStore, err := flows.NewStore(db, clock.Real(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	fA, err := flStore.Create(ctx, flows.CreateInput{
		Name: "flow-a", Group: "alpha", Tags: []string{"t-alpha"},
		Definition: flows.Definition{Nodes: []flows.Node{{ID: "in1", Kind: flows.NodeInput, Type: "mllp"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	fB, err := flStore.Create(ctx, flows.CreateInput{
		Name: "flow-b", Group: "beta", Tags: []string{"t-beta"},
		Definition: flows.Definition{Nodes: []flows.Node{{ID: "in2", Kind: flows.NodeInput, Type: "mllp"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	eval, _ := authz.NewEvaluator([]authz.Role{
		{Name: "editor", Permissions: []authz.Perm{authz.PermFlowRead, authz.PermFlowWrite}},
	}, authz.PolicyConfig{})
	callerAlpha := authz.Principal{
		ID:       "u-alpha",
		Name:     "alpha",
		Type:     "user",
		Bindings: []authz.Binding{{RoleName: "editor", ScopeKind: authz.ScopeGroup, ScopeValue: "alpha"}},
	}

	// C-4: Cross-flow link creation to unauthorized target flow must fail.
	if _, err := createCrossFlowLinkAuthorized(ctx, flStore, eval, callerAlpha, CreateFlowLinkRequest{
		From: fA.ID, To: fB.ID, EnsureTargetReader: true,
	}, callerAlpha.ID); err == nil {
		t.Fatal("expected cross-flow link IDOR blocked when caller lacks write on target flow")
	}

	// H-6: Group-scoped caller cannot grant global or other-group bindings.
	if err := checkPermissionsSubsetForBinding(eval, callerAlpha, []authz.Perm{authz.PermFlowRead}, authz.Binding{ScopeKind: authz.ScopeGlobal}); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected global scope escalation blocked, got %v", err)
	}
	if err := checkPermissionsSubsetForBinding(eval, callerAlpha, []authz.Perm{authz.PermFlowRead}, authz.Binding{ScopeKind: authz.ScopeGroup, ScopeValue: "beta"}); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected other-group escalation blocked, got %v", err)
	}
	if err := checkPermissionsSubsetForBinding(eval, callerAlpha, []authz.Perm{authz.PermFlowRead}, authz.Binding{ScopeKind: authz.ScopeGroup, ScopeValue: "alpha"}); err != nil {
		t.Fatalf("expected same-group binding allowed, got %v", err)
	}

	// M-4: hasGlobalPerm must fail closed when evaluator is nil.
	req := httptest.NewRequest(http.MethodPut, "/api/v1/workspaces/w1", nil)
	if hasGlobalPerm(req, nil, authz.PermConfigWrite) {
		t.Fatal("hasGlobalPerm must fail closed when evaluator is nil")
	}

	// M-10: loadRelatedMessagesScoped filters out-of-scope flows.
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "_seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO live_messages(flow_id, message_id, source_node_id, correlation_id, status, received_at_ns)
				VALUES (?, 1, 'in1', 'corr-1', 'ok', 100), (?, 2, 'in2', 'corr-1', 'ok', 200)`,
				fA.ID, fB.ID)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := loadRelatedMessagesScoped(ctx, db, flStore, fA.ID, 1, eval.ScopeFilter(callerAlpha, authz.PermMessageReadMeta))
	if err != nil {
		t.Fatalf("loadRelatedMessagesScoped: %v", err)
	}
	if len(resp.Items) != 0 {
		t.Fatalf("expected 0 items when caller lacks message:read_meta, got %+v", resp.Items)
	}
	respA, err := loadRelatedMessagesScoped(ctx, db, flStore, fA.ID, 1, eval.ScopeFilter(callerAlpha, authz.PermFlowRead))
	if err != nil || len(respA.Items) != 1 || respA.Items[0].FlowID != fA.ID {
		t.Fatalf("expected only alpha flow visible in trace, got (%+v, %v)", respA, err)
	}
}

func TestSecurityFourEyesMiddlewareAndOIDCCookieHardening(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	db, _ := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "4eyes.db"), Clock: clock.Real()})
	defer func() { _ = db.Close() }()
	aud, _ := audit.Open(ctx, audit.Options{DBPath: filepath.Join(tmp, "4eyes-audit.db"), Clock: clock.Real()})
	defer func() { _ = aud.Close() }()
	var mk secrets.MasterKey
	mk.ID = 1
	ring, _ := secrets.NewKeyRing(mk)
	azStore, _ := authz.NewStore(db, clock.Real(), nil)
	roles, _ := azStore.ListRoles(ctx)
	eval, _ := authz.NewEvaluator(roles, authz.PolicyConfig{FourEyes: []string{"secret:write"}})
	authSvc, _ := auth.NewService(auth.Options{DB: db, Authz: azStore, KeyRing: ring, Audit: aud, Config: config.DefaultEngineConfig().Auth, Clock: clock.Real()})
	approvals, _ := ops.NewApprovalStore(db, clock.Real(), nil, aud)

	bt, _, _ := authSvc.EnsureBootstrapToken(ctx)
	admin, _ := authSvc.CompleteBootstrap(ctx, bt, "fe-admin", "Strong-FourEyes-Pass-1!")
	tok, _ := authSvc.CreateAPIToken(ctx, auth.CreateTokenInput{UserID: admin.ID, Name: "t", Scopes: []authz.Perm{authz.PermSecretWrite}})

	reg := NewRegistry()
	_ = reg.Register(Route{
		Method:       http.MethodPost,
		Pattern:      "/api/v1/test-secret",
		ID:           "testSecret",
		Permission:   authz.PermSecretWrite,
		ResourceKind: authz.ResourceConfig,
		Audit:        AuditSyncFailClosed,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
		}),
	})
	h, err := BuildHandler(reg, Dependencies{
		Auth: authSvc, Authz: eval, Audit: aud, Approvals: approvals, Clock: clock.Real(),
		APIConfig: config.DefaultEngineConfig().API,
	})
	if err != nil {
		t.Fatal(err)
	}

	body := []byte(`{"name":"k1"}`)
	// Missing X-Approval-Id -> 403.
	r1 := httptest.NewRequest(http.MethodPost, "/api/v1/test-secret", bytes.NewReader(body))
	r1.Header.Set("Authorization", "Bearer "+tok.Plaintext)
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, r1)
	if w1.Code != http.StatusForbidden {
		t.Fatalf("missing X-Approval-Id = %d, want 403 (%s)", w1.Code, w1.Body.String())
	}

	// Approved four-eyes request succeeds once, replay returns 409.
	ap, err := approvals.Create(ctx, ops.CreateApprovalInput{
		Action: "secret:write", ResourceKind: "config", PayloadJSON: string(body), RequestedBy: "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.Decide(ctx, ap.ID, "bob", true, "approved"); err != nil {
		t.Fatal(err)
	}
	r2 := httptest.NewRequest(http.MethodPost, "/api/v1/test-secret", bytes.NewReader(body))
	r2.Header.Set("Authorization", "Bearer "+tok.Plaintext)
	r2.Header.Set("X-Approval-Id", ap.ID)
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusOK {
		t.Fatalf("valid four-eyes request = %d, want 200 (%s)", w2.Code, w2.Body.String())
	}
	r3 := httptest.NewRequest(http.MethodPost, "/api/v1/test-secret", bytes.NewReader(body))
	r3.Header.Set("Authorization", "Bearer "+tok.Plaintext)
	r3.Header.Set("X-Approval-Id", ap.ID)
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, r3)
	if w3.Code != http.StatusConflict {
		t.Fatalf("replayed four-eyes request = %d, want 409 (%s)", w3.Code, w3.Body.String())
	}

	// M-5: OIDC state cookie uses __Host- prefix, Secure: true, ignores ?app= override, and clears on error.
	stubOIDC := &stubSecurityOIDC{}
	loginH := makeOIDCLoginHandler(AuthRouteDeps{
		OIDC: stubOIDC, KeyRing: ring, DefaultApp: auth.AppDesigner, Audit: aud,
	})
	lReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/login?app=viewer", nil)
	lRec := httptest.NewRecorder()
	loginH.ServeHTTP(lRec, lReq)
	var stateCk *http.Cookie
	for _, c := range lRec.Result().Cookies() {
		if c.Name == "__Host-joy_oidc_state" {
			stateCk = c
		}
	}
	if stateCk == nil || !stateCk.Secure || !stateCk.HttpOnly {
		t.Fatalf("expected Secure HttpOnly __Host-joy_oidc_state cookie, got %+v", stateCk)
	}
	opened, err := auth.OpenOIDCStateCookie(ring, stateCk.Value, time.Now().UTC())
	if err != nil || opened.App != auth.AppDesigner {
		t.Fatalf("?app=viewer override was NOT ignored: (%+v, %v)", opened, err)
	}

	cbH := makeOIDCCallbackHandler(AuthRouteDeps{
		OIDC: stubOIDC, KeyRing: ring, Auth: authSvc, Audit: aud,
	}, nil)
	cbReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=x&state="+url.QueryEscape("wrong"), nil)
	cbReq.AddCookie(stateCk)
	cbRec := httptest.NewRecorder()
	cbH.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusUnauthorized {
		t.Fatalf("bad OIDC state = %d, want 401", cbRec.Code)
	}
	var cleared bool
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == "__Host-joy_oidc_state" && c.MaxAge == -1 && c.Secure {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("expected __Host-joy_oidc_state cleared with Secure=true on callback error")
	}
	events, err := aud.Query(ctx, audit.QueryFilter{Action: "auth.oidc.callback"})
	if err != nil || len(events) == 0 {
		t.Fatalf("expected audit event for failed OIDC callback, got (%+v, %v)", events, err)
	}
}

type stubSecurityOIDC struct{}

func (*stubSecurityOIDC) StartURL(_ context.Context, state, nonce, _ string) (string, error) {
	return "https://idp.example/auth?state=" + state + "&nonce=" + nonce, nil
}
func (*stubSecurityOIDC) AuthenticateCallback(_ context.Context, _, _, _ string) (auth.ExternalIdentity, error) {
	return auth.ExternalIdentity{}, errs.New(errs.KindUnauthenticated, "bad_code", "bad")
}
