// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type endpointHarness struct {
	db         *sqlite.Store
	audit      *audit.Store
	authzStore *authz.Store
	authzEval  *authz.Evaluator
	auth       *auth.Service
	flows      *flows.Store
	sse        *SSEHub
	idem       *IdempotencyStore
	clk        *clock.Fake
	reg        *Registry
	handler    http.Handler
}

func newEndpointHarness(t *testing.T, authCfg config.AuthConfig, policyCfg authz.PolicyConfig) *endpointHarness {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 12, 11, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)

	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "control.db"),
		Durability: sqlite.DurabilityNormal,
		ReaderPool: 4,
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	aud, err := audit.Open(ctx, audit.Options{
		DBPath:     filepath.Join(tmp, "audit.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	azStore, err := authz.NewStore(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	if err := azStore.SeedBuiltInRoles(ctx); err != nil {
		t.Fatal(err)
	}
	eval, err := authz.NewEvaluator(nil, policyCfg)
	if err != nil {
		t.Fatal(err)
	}

	var mk secrets.MasterKey
	mk.ID = 1
	_, _ = rand.Read(mk.Key[:])
	kr, err := secrets.NewKeyRing(mk)
	if err != nil {
		t.Fatal(err)
	}

	if authCfg.Password.MinLength == 0 {
		authCfg.Password.MinLength = 12
	}
	authCfg.Local = true
	authSvc, err := auth.NewService(auth.Options{
		DB:             db,
		Authz:          azStore,
		KeyRing:        kr,
		Audit:          aud,
		Config:         authCfg,
		RateLimit:      config.RateLimitConfig{PerPrincipalPerMin: 600, Burst: 100, LoginPerIPPerMin: 50, LoginPerUserPerMin: 50},
		Clock:          clk,
		IDGen:          idg,
		Argon2Override: &auth.Argon2Params{MemoryKiB: 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32},
	})
	if err != nil {
		t.Fatal(err)
	}

	flStore, err := flows.NewStore(db, clk, idg, nil)
	if err != nil {
		t.Fatal(err)
	}
	idem, err := NewIdempotencyStore(db, clk, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mreg, err := metrics.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	hub := NewSSEHub(config.SSEConfig{}, eval, clk, 50*time.Millisecond)
	t.Cleanup(hub.Close)

	reg := NewRegistry()
	if err := RegisterSystemRoutes(reg, SystemRouteDeps{
		Metrics: mreg,
		OpenAPIInfo: OpenAPIInfo{
			Title:   "Joy Connect Test API",
			Version: "0.1.0-test",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterAuthRoutes(reg, AuthRouteDeps{
		Auth:       authSvc,
		Authz:      eval,
		AuthzStore: azStore,
		Audit:      aud,
		SSE:        hub,
		Clock:      clk,
		DefaultApp: auth.AppDesigner,
		TOTPIssuer: "Joy Connect Test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterFlowRoutes(reg, FlowRouteDeps{
		Store: flStore,
		Authz: eval,
		SSE:   hub,
	}); err != nil {
		t.Fatal(err)
	}

	handler, err := BuildHandler(reg, Dependencies{
		Auth:        authSvc,
		Authz:       eval,
		Audit:       aud,
		Idempotency: idem,
		Clock:       clk,
		IDGen:       idg,
		ExpectedApp: auth.AppDesigner,
		Version:     "test-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	return &endpointHarness{
		db:         db,
		audit:      aud,
		authzStore: azStore,
		authzEval:  eval,
		auth:       authSvc,
		flows:      flStore,
		sse:        hub,
		idem:       idem,
		clk:        clk,
		reg:        reg,
		handler:    handler,
	}
}

func (h *endpointHarness) doJSON(t *testing.T, method, path string, body any, cookie *http.Cookie, csrf, bearer string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func extractSessionCookie(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			return c
		}
	}
	return nil
}

func TestBootstrapLoginSelfServiceMFATokensAndAudit(t *testing.T) {
	h := newEndpointHarness(t, config.AuthConfig{MFA: "optional"}, authz.PolicyConfig{})
	ctx := context.Background()

	bootTok, created, err := h.auth.EnsureBootstrapToken(ctx)
	if err != nil || !created {
		t.Fatalf("EnsureBootstrapToken = (%v, %v)", created, err)
	}

	// Bootstrap initial admin
	rec := h.doJSON(t, http.MethodPost, "/api/v1/auth/bootstrap", BootstrapRequest{
		SetupToken: bootTok,
		Username:   "sysadmin",
		Password:   "SysAdmin-Strong-Pass-99!",
	}, nil, "", "", nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("bootstrap status = %d, want 201 (%s)", rec.Code, rec.Body.String())
	}

	// Login issues session cookie + CSRF token
	rec = h.doJSON(t, http.MethodPost, "/api/v1/auth/login", LoginRequest{
		Username: "sysadmin",
		Password: "SysAdmin-Strong-Pass-99!",
	}, nil, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d (%s)", rec.Code, rec.Body.String())
	}
	cookie := extractSessionCookie(rec)
	if cookie == nil || cookie.Value == "" {
		t.Fatal("missing session cookie on login")
	}
	var loginResp LoginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &loginResp); err != nil {
		t.Fatal(err)
	}
	if loginResp.CSRFToken == "" || len(loginResp.Permissions) == 0 {
		t.Fatalf("unexpected login response: %+v", loginResp)
	}

	// /auth/me returns principal + permissions
	rec = h.doJSON(t, http.MethodGet, "/api/v1/auth/me", nil, cookie, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /auth/me status = %d (%s)", rec.Code, rec.Body.String())
	}

	// State-changing cookie request without CSRF header -> 403
	rec = h.doJSON(t, http.MethodPost, "/api/v1/me/password", ChangePasswordRequest{
		CurrentPassword: "SysAdmin-Strong-Pass-99!",
		NewPassword:     "SysAdmin-New-Strong-Pass-100!",
	}, cookie, "", "", nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF token status = %d, want 403", rec.Code)
	}

	// Valid password change rotates session cookie & CSRF token
	rec = h.doJSON(t, http.MethodPost, "/api/v1/me/password", ChangePasswordRequest{
		CurrentPassword: "SysAdmin-Strong-Pass-99!",
		NewPassword:     "SysAdmin-New-Strong-Pass-100!",
	}, cookie, loginResp.CSRFToken, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("change password status = %d (%s)", rec.Code, rec.Body.String())
	}
	cookie = extractSessionCookie(rec)
	var chgResp ChangePasswordResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &chgResp)
	csrf := chgResp.CSRFToken
	if cookie == nil || csrf == "" {
		t.Fatal("expected rotated session cookie & CSRF token after password change")
	}

	// List & revoke extra session under /me/sessions
	extraSess, err := h.auth.CreateSession(ctx, loginResp.User.ID, auth.AppDesigner, "local", false, false, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	rec = h.doJSON(t, http.MethodGet, "/api/v1/me/sessions", nil, cookie, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /me/sessions = %d", rec.Code)
	}
	var sessList SessionsListResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &sessList)
	if len(sessList.Items) < 2 {
		t.Fatalf("expected >= 2 sessions, got %d", len(sessList.Items))
	}
	rec = h.doJSON(t, http.MethodDelete, "/api/v1/me/sessions/"+extraSess.HandleID, nil, cookie, csrf, "", nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /me/sessions/{id} = %d (%s)", rec.Code, rec.Body.String())
	}

	// Begin TOTP -> Confirm -> Regenerate Recovery Codes -> Disable TOTP
	rec = h.doJSON(t, http.MethodPost, "/api/v1/me/mfa/totp", nil, cookie, csrf, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /me/mfa/totp = %d (%s)", rec.Code, rec.Body.String())
	}
	var enr TOTPEnrollResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &enr)
	code, err := totp.GenerateCode(enr.Secret, h.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec = h.doJSON(t, http.MethodPost, "/api/v1/me/mfa/totp/confirm", TOTPConfirmRequest{Code: code}, cookie, csrf, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /me/mfa/totp/confirm = %d (%s)", rec.Code, rec.Body.String())
	}
	cookie = extractSessionCookie(rec)
	var rcResp RecoveryCodesResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &rcResp)
	csrf = rcResp.CSRFToken
	if len(rcResp.RecoveryCodes) != 10 {
		t.Fatalf("expected 10 recovery codes, got %d", len(rcResp.RecoveryCodes))
	}
	// Regenerating recovery codes without re-auth fails closed (403), succeeds with current password.
	if recNoAuth := h.doJSON(t, http.MethodPost, "/api/v1/me/mfa/recovery-codes", nil, cookie, csrf, "", nil); recNoAuth.Code != http.StatusForbidden {
		t.Fatalf("POST /me/mfa/recovery-codes without reauth = %d, want 403", recNoAuth.Code)
	}
	rec = h.doJSON(t, http.MethodPost, "/api/v1/me/mfa/recovery-codes", ReauthRequest{CurrentPassword: "SysAdmin-New-Strong-Pass-100!"}, cookie, csrf, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /me/mfa/recovery-codes = %d", rec.Code)
	}

	// Second login without TOTP code challenges MFA
	rec = h.doJSON(t, http.MethodPost, "/api/v1/auth/login", LoginRequest{
		Username: "sysadmin",
		Password: "SysAdmin-New-Strong-Pass-100!",
	}, nil, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("MFA challenge login = %d", rec.Code)
	}
	var chal LoginResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &chal)
	if !chal.MFARequired {
		t.Fatal("expected mfa_required=true on MFA-enabled account login without code")
	}

	if recNoAuth := h.doJSON(t, http.MethodDelete, "/api/v1/me/mfa/totp", nil, cookie, csrf, "", nil); recNoAuth.Code != http.StatusForbidden {
		t.Fatalf("DELETE /me/mfa/totp without reauth = %d, want 403", recNoAuth.Code)
	}
	rec = h.doJSON(t, http.MethodDelete, "/api/v1/me/mfa/totp", nil, cookie, csrf, "", map[string]string{"X-Current-Password": "SysAdmin-New-Strong-Pass-100!"})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /me/mfa/totp = %d (%s)", rec.Code, rec.Body.String())
	}

	// /me/tokens create, list, delete + idempotency replay
	rec = h.doJSON(t, http.MethodPost, "/api/v1/me/tokens", CreateTokenRequest{
		Name:   "cli-read",
		Scopes: []string{string(authz.PermFlowRead)},
	}, cookie, csrf, "", map[string]string{"Idempotency-Key": "tok-key-1"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /me/tokens = %d (%s)", rec.Code, rec.Body.String())
	}
	var ctResp CreateTokenResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &ctResp)

	rec = h.doJSON(t, http.MethodGet, "/api/v1/me/tokens", nil, cookie, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /me/tokens = %d", rec.Code)
	}
	rec = h.doJSON(t, http.MethodDelete, "/api/v1/me/tokens/"+ctResp.Token.ID, nil, cookie, csrf, "", nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /me/tokens/{id} = %d", rec.Code)
	}

	// Edge/error paths for auth & self-service handlers
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/me/sessions/missing-id", nil, cookie, csrf, "", nil); r.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing session = %d, want 404", r.Code)
	}
	// Ownership check on /me/sessions/{id} & /me/tokens/{id}
	otherU, _ := h.auth.CreateUser(ctx, auth.CreateUserInput{Username: "other-self", Password: "Other-Self-Password-9!"})
	otherSess, _ := h.auth.CreateSession(ctx, otherU.ID, auth.AppDesigner, "local", false, false, "127.0.0.1", "ua")
	otherTok, _ := h.auth.CreateAPIToken(ctx, auth.CreateTokenInput{UserID: otherU.ID, Name: "ot", Scopes: []authz.Perm{authz.PermFlowRead}})
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/me/sessions/"+otherSess.ID, nil, cookie, csrf, "", nil); r.Code != http.StatusNotFound {
		t.Fatalf("DELETE another user's session = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/me/tokens/"+otherTok.Token.ID, nil, cookie, csrf, "", nil); r.Code != http.StatusNotFound {
		t.Fatalf("DELETE another user's token = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "sysadmin", Password: "wrong"}, nil, "", "", nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("bad login = %d, want 401", r.Code)
	}
	// resolveRequestApp maps mTLS verified BFF leaf CN -> viewer
	reqTLS := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	reqTLS.TLS = &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{
			{Subject: pkix.Name{CommonName: "joy-connect-viewer"}},
		}},
	}
	if gotApp := resolveRequestApp(reqTLS, AuthRouteDeps{TrustedBFFCerts: []string{"joy-connect-viewer"}}); gotApp != auth.AppViewer {
		t.Fatalf("resolveRequestApp mTLS = %q, want viewer", gotApp)
	}

	// OIDC 501 stubs & logout
	for _, p := range []string{"/api/v1/auth/oidc/login", "/api/v1/auth/oidc/callback"} {
		r501 := h.doJSON(t, http.MethodGet, p, nil, nil, "", "", nil)
		if r501.Code != http.StatusNotImplemented {
			t.Fatalf("GET %s = %d, want 501", p, r501.Code)
		}
	}
	rec = h.doJSON(t, http.MethodPost, "/api/v1/auth/logout", nil, cookie, csrf, "", nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST /auth/logout = %d", rec.Code)
	}

	if err := h.audit.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	ver, err := h.audit.Verify(ctx, 1, nil)
	if err != nil || !ver.Valid {
		t.Fatalf("audit.Verify = (%+v, %v)", ver, err)
	}

	// Ensure no duplicate middleware-emitted "anonymous" events for bootstrap or login.
	bootEvents, err := h.audit.Query(ctx, audit.QueryFilter{Action: "auth.bootstrap", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(bootEvents) != 1 || bootEvents[0].ActorName != "sysadmin" || bootEvents[0].Outcome != audit.OutcomeSuccess {
		t.Fatalf("auth.bootstrap events = %+v, want 1 success event for sysadmin", bootEvents)
	}
	loginEvents, err := h.audit.Query(ctx, audit.QueryFilter{Action: "auth.login", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(loginEvents) != 2 {
		t.Fatalf("auth.login events = %d (%+v), want 2 (1 success, 1 denied)", len(loginEvents), loginEvents)
	}
	var loginSuccess, loginDenied int
	for _, ev := range loginEvents {
		if ev.ActorName != "sysadmin" || ev.ActorID == "" || ev.ActorID == "anonymous" || ev.ActorName == "anonymous" {
			t.Fatalf("unexpected auth.login actor attribution: %+v", ev)
		}
		if ev.Outcome == audit.OutcomeSuccess {
			loginSuccess++
		} else if ev.Outcome == audit.OutcomeDenied {
			loginDenied++
		}
	}
	if loginSuccess != 1 || loginDenied != 1 {
		t.Fatalf("auth.login outcomes = (success=%d, denied=%d), want (1, 1)", loginSuccess, loginDenied)
	}
}

func TestAdminUsersRolesBindingsTokensAndApprovalsStub(t *testing.T) {
	h := newEndpointHarness(t, config.AuthConfig{}, authz.PolicyConfig{})
	ctx := context.Background()

	// Create bootstrap admin and login with bearer token for admin calls
	bt, _, _ := h.auth.EnsureBootstrapToken(ctx)
	adm, err := h.auth.CompleteBootstrap(ctx, bt, "rootadm", "RootAdmin-Pass-2026!")
	if err != nil {
		t.Fatal(err)
	}
	allAdminScopes := []authz.Perm{
		authz.PermUserRead, authz.PermUserWrite, authz.PermRoleWrite,
		authz.PermTokenAny, authz.PermTokenOwn, authz.PermSessionRevokeAny, authz.PermGrantApprove,
		authz.PermFlowRead, authz.PermFlowWrite, authz.PermFlowDelete, authz.PermFlowDeploy,
		authz.PermSystemRead, authz.PermSystemAdmin,
	}
	admTok, err := h.auth.CreateAPIToken(ctx, auth.CreateTokenInput{UserID: adm.ID, Name: "adm", Scopes: allAdminScopes})
	if err != nil {
		t.Fatal(err)
	}

	// Deleting last active admin -> 409
	rec := h.doJSON(t, http.MethodDelete, "/api/v1/users/"+adm.ID, nil, nil, "", admTok.Plaintext, nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("delete last admin = %d, want 409 (%s)", rec.Code, rec.Body.String())
	}

	// Admin creates user-manager user, assigns limited custom role without system:admin
	rec = h.doJSON(t, http.MethodPost, "/api/v1/roles", UpsertRoleRequest{
		Name:        "user-mgr",
		Description: "Can manage non-admin users only",
		Permissions: []authz.Perm{authz.PermUserRead, authz.PermUserWrite, authz.PermRoleWrite, authz.PermTokenOwn},
	}, nil, "", admTok.Plaintext, nil)
	if rec.Code != http.StatusCreated || rec.Header().Get("ETag") == "" {
		t.Fatalf("POST /roles = %d (%s)", rec.Code, rec.Body.String())
	}

	// Update role missing If-Match -> 428, stale If-Match -> 412, matching If-Match -> 200
	rec = h.doJSON(t, http.MethodPut, "/api/v1/roles/user-mgr", UpsertRoleRequest{
		Permissions: []authz.Perm{authz.PermUserRead, authz.PermUserWrite, authz.PermRoleWrite, authz.PermTokenOwn},
	}, nil, "", admTok.Plaintext, nil)
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("PUT /roles missing If-Match = %d, want 428", rec.Code)
	}
	rec = h.doJSON(t, http.MethodPut, "/api/v1/roles/user-mgr", UpsertRoleRequest{
		Description: "Updated",
		Permissions: []authz.Perm{authz.PermUserRead, authz.PermUserWrite, authz.PermRoleWrite, authz.PermTokenOwn},
	}, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"1"`})
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"2"` {
		t.Fatalf("PUT /roles = %d, etag=%q (%s)", rec.Code, rec.Header().Get("ETag"), rec.Body.String())
	}

	// Create user via POST /api/v1/users, bind user-mgr, verify escalation refusal on PUT /users/{id}/bindings & POST /me/tokens
	rec = h.doJSON(t, http.MethodPost, "/api/v1/users", CreateUserRequest{
		Username: "bob-mgr",
		Password: "Bob-Manager-Passphrase-9!",
	}, nil, "", admTok.Plaintext, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /users = %d (%s)", rec.Code, rec.Body.String())
	}
	var bob auth.User
	_ = json.Unmarshal(rec.Body.Bytes(), &bob)

	rec = h.doJSON(t, http.MethodPut, "/api/v1/users/"+bob.ID+"/bindings", PutBindingsRequest{
		Bindings: []authz.Binding{{RoleName: "user-mgr", ScopeKind: authz.ScopeGlobal}},
	}, nil, "", admTok.Plaintext, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /users/{id}/bindings = %d (%s)", rec.Code, rec.Body.String())
	}

	bobTok, err := h.auth.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID: bob.ID,
		Name:   "bob-tok",
		Scopes: []authz.Perm{authz.PermUserRead, authz.PermUserWrite, authz.PermRoleWrite, authz.PermTokenOwn},
	})
	if err != nil {
		t.Fatal(err)
	}
	// bob CANNOT assign admin role to himself or another user -> 403 privilege_escalation!
	rec = h.doJSON(t, http.MethodPut, "/api/v1/users/"+bob.ID+"/bindings", PutBindingsRequest{
		Bindings: []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}},
	}, nil, "", bobTok.Plaintext, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("privilege escalation on bindings = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
	// bob CANNOT mint a token with system:admin -> 403!
	rec = h.doJSON(t, http.MethodPost, "/api/v1/me/tokens", CreateTokenRequest{
		Name:   "bad-tok",
		Scopes: []string{string(authz.PermSystemAdmin)},
	}, nil, "", bobTok.Plaintext, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("privilege escalation on /me/tokens = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}

	// Admin user operations: list, get, disable, enable, unlock, reset-password, revoke-sessions, admin tokens, revoke-all, delete
	if r := h.doJSON(t, http.MethodGet, "/api/v1/users", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /users = %d", r.Code)
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/users/"+bob.ID, nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /users/{id} = %d", r.Code)
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/users/"+bob.ID+"/bindings", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /users/{id}/bindings = %d", r.Code)
	}
	for _, postPath := range []string{"/disable", "/enable", "/unlock", "/revoke-sessions"} {
		if r := h.doJSON(t, http.MethodPost, "/api/v1/users/"+bob.ID+postPath, nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNoContent {
			t.Fatalf("POST %s = %d (%s)", postPath, r.Code, r.Body.String())
		}
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/users/"+bob.ID+"/reset-password", ResetPasswordRequest{
		NewPassword:        "Bob-Reset-Strong-Pass-2!",
		MustChangePassword: true,
	}, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNoContent {
		t.Fatalf("POST /reset-password = %d", r.Code)
	}

	// Admin tokens create/list/revoke & revoke-all
	rec = h.doJSON(t, http.MethodPost, "/api/v1/tokens", CreateTokenRequest{
		UserID: bob.ID,
		Name:   "svc-read",
		Scopes: []string{string(authz.PermUserRead)},
	}, nil, "", admTok.Plaintext, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /tokens = %d (%s)", rec.Code, rec.Body.String())
	}
	var admTokCreate CreateTokenResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &admTokCreate)
	if r := h.doJSON(t, http.MethodGet, "/api/v1/tokens?user_id="+bob.ID, nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /tokens = %d", r.Code)
	}
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/tokens/"+admTokCreate.Token.ID, nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE /tokens/{id} = %d", r.Code)
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/auth/me", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /auth/me = %d", r.Code)
	} else {
		var me MeResponse
		_ = json.Unmarshal(r.Body.Bytes(), &me)
		if !me.LocalAuthEnabled {
			t.Fatalf("expected local_auth_enabled=true on /auth/me, got %+v", me)
		}
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/me/session-history?limit=10&offset=0&sort_by=ts_ns&sort_dir=desc", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /me/session-history = %d (%s)", r.Code, r.Body.String())
	} else {
		var sr SessionHistoryResponse
		if err := json.Unmarshal(r.Body.Bytes(), &sr); err != nil || sr.Limit != 10 || sr.Offset != 0 {
			t.Fatalf("unexpected /me/session-history response: err=%v resp=%+v", err, sr)
		}
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/me/session-history?offset=-1", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("GET /me/session-history?offset=-1 = %d, want 400", r.Code)
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/sessions", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /sessions = %d (%s)", r.Code, r.Body.String())
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/sessions/history?limit=10", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /sessions/history = %d (%s)", r.Code, r.Body.String())
	}
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/sessions/missing-handle", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
		t.Fatalf("DELETE /sessions/missing-handle = %d, want 404", r.Code)
	}
	// Mint a second token to verify revoke-all counts and revokes active tokens
	if r := h.doJSON(t, http.MethodPost, "/api/v1/tokens", CreateTokenRequest{
		UserID: bob.ID,
		Name:   "svc-read-2",
		Scopes: []string{string(authz.PermUserRead)},
	}, nil, "", admTok.Plaintext, nil); r.Code != http.StatusCreated {
		t.Fatalf("POST /tokens(2) = %d", r.Code)
	}
	rec = h.doJSON(t, http.MethodPost, "/api/v1/users/"+bob.ID+"/revoke-all", nil, nil, "", admTok.Plaintext, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /revoke-all = %d (%s)", rec.Code, rec.Body.String())
	}
	var ra RevokeAllResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &ra)
	if !ra.SessionsRevoked || ra.TokensRevoked == 0 {
		t.Fatalf("expected SessionsRevoked & TokensRevoked > 0, got %+v", ra)
	}

	// Admin error branches (404/422)
	for _, p := range []string{"/api/v1/users/missing", "/api/v1/users/missing/bindings"} {
		if r := h.doJSON(t, http.MethodGet, p, nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", p, r.Code)
		}
	}
	for _, p := range []string{"/disable", "/enable", "/unlock", "/revoke-sessions", "/revoke-all"} {
		if r := h.doJSON(t, http.MethodPost, "/api/v1/users/missing"+p, nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
			t.Fatalf("POST /users/missing%s = %d, want 404", p, r.Code)
		}
	}
	if r := h.doJSON(t, http.MethodPut, "/api/v1/users/"+bob.ID+"/bindings", PutBindingsRequest{
		Bindings: []authz.Binding{{RoleName: "no-such-role", ScopeKind: authz.ScopeGlobal}},
	}, nil, "", admTok.Plaintext, nil); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown role binding = %d, want 422", r.Code)
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/roles/missing", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
		t.Fatalf("GET missing role = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodPut, "/api/v1/roles/missing", UpsertRoleRequest{Permissions: []authz.Perm{authz.PermUserRead}}, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"1"`}); r.Code != http.StatusNotFound {
		t.Fatalf("PUT missing role = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/roles/missing", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing role = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/tokens/missing", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing token = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/users/missing", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing user = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/users/missing/reset-password", ResetPasswordRequest{NewPassword: "Strong-Password-99!"}, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
		t.Fatalf("POST missing user reset-password = %d, want 404", r.Code)
	}
	// Duplicate role (409), privilege escalation creating/updating role via a non-admin role-manager (403)
	bobTok2, err := h.auth.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID: bob.ID,
		Name:   "bob-tok-2",
		Scopes: []authz.Perm{authz.PermUserRead, authz.PermUserWrite, authz.PermRoleWrite, authz.PermTokenOwn},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/roles", UpsertRoleRequest{Name: "user-mgr", Permissions: []authz.Perm{authz.PermUserRead}}, nil, "", admTok.Plaintext, nil); r.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /roles = %d, want 409", r.Code)
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/roles", UpsertRoleRequest{Name: "esc-role", Permissions: []authz.Perm{authz.PermSystemAdmin}}, nil, "", bobTok2.Plaintext, nil); r.Code != http.StatusForbidden {
		t.Fatalf("role create escalation = %d, want 403", r.Code)
	}
	if r := h.doJSON(t, http.MethodPut, "/api/v1/roles/user-mgr", UpsertRoleRequest{Permissions: []authz.Perm{authz.PermSystemAdmin}}, nil, "", bobTok2.Plaintext, map[string]string{"If-Match": `"2"`}); r.Code != http.StatusForbidden {
		t.Fatalf("role update escalation = %d, want 403", r.Code)
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/tokens", CreateTokenRequest{UserID: bob.ID, Name: "bad-scope", Scopes: []string{"system:admin"}}, nil, "", bobTok2.Plaintext, nil); r.Code != http.StatusForbidden && r.Code != http.StatusNotFound {
		t.Fatalf("bob POST /tokens = %d", r.Code)
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/tokens", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /tokens (all) = %d", r.Code)
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/tokens", CreateTokenRequest{UserID: "missing-u", Name: "t", Scopes: []string{"flow:read"}}, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
		t.Fatalf("POST /tokens missing user = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/users", CreateUserRequest{Username: "bob-mgr", Password: "Bob-Manager-Passphrase-9!"}, nil, "", admTok.Plaintext, nil); r.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /users = %d, want 409", r.Code)
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/users/"+bob.ID+"/reset-password", ResetPasswordRequest{NewPassword: "short"}, nil, "", admTok.Plaintext, nil); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("weak password reset = %d, want 422", r.Code)
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/roles", UpsertRoleRequest{Name: "bad*role", Permissions: []authz.Perm{authz.PermUserRead}}, nil, "", admTok.Plaintext, nil); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid role name = %d, want 422", r.Code)
	}
	if r := h.doJSON(t, http.MethodPut, "/api/v1/roles/user-mgr", UpsertRoleRequest{Permissions: []authz.Perm{"invalid:perm"}}, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"2"`}); r.Code != http.StatusForbidden && r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid role perm = %d", r.Code)
	}
	if err := RegisterAuthRoutes(nil, AuthRouteDeps{}); err == nil {
		t.Fatal("expected RegisterAuthRoutes(nil) error")
	}
	if err := RegisterFlowRoutes(nil, FlowRouteDeps{}); err == nil {
		t.Fatal("expected RegisterFlowRoutes(nil) error")
	}
	if err := RegisterFlowRoutes(NewRegistry(), FlowRouteDeps{}); err == nil {
		t.Fatal("expected RegisterFlowRoutes with nil store error")
	}
	// SSE unavailable branch (deps.SSE == nil)
	regNoSSE := NewRegistry()
	_ = RegisterAuthRoutes(regNoSSE, AuthRouteDeps{Auth: h.auth, Authz: h.authzEval, AuthzStore: h.authzStore})
	hNoSSE, _ := BuildHandler(regNoSSE, Dependencies{Auth: h.auth, Authz: h.authzEval, ExpectedApp: auth.AppDesigner})
	reqSSE := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil)
	reqSSE.Header.Set("Authorization", "Bearer "+admTok.Plaintext)
	recSSE := httptest.NewRecorder()
	hNoSSE.ServeHTTP(recSSE, reqSSE)
	if recSSE.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /events with nil SSE = %d, want 503", recSSE.Code)
	}

	// Roles list/get/delete & Approval 501 stubs
	if r := h.doJSON(t, http.MethodGet, "/api/v1/roles", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /roles = %d", r.Code)
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/roles/user-mgr", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /roles/{name} = %d", r.Code)
	}
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/users/"+bob.ID, nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE /users/{id} = %d", r.Code)
	}
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/roles/user-mgr", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE /roles/{name} = %d", r.Code)
	}
	for _, ap := range []struct{ m, p string }{
		{http.MethodGet, "/api/v1/approvals"},
		{http.MethodPost, "/api/v1/approvals/a1/approve"},
		{http.MethodPost, "/api/v1/approvals/a1/reject"},
	} {
		if r := h.doJSON(t, ap.m, ap.p, nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotImplemented {
			t.Fatalf("%s %s = %d, want 501", ap.m, ap.p, r.Code)
		}
	}
}

func TestFlowsRESTRevisionsUIRollbackYAMLAndOpenAPI(t *testing.T) {
	h := newEndpointHarness(t, config.AuthConfig{}, authz.PolicyConfig{})
	ctx := context.Background()

	bt, _, _ := h.auth.EnsureBootstrapToken(ctx)
	adm, _ := h.auth.CompleteBootstrap(ctx, bt, "flowadm", "FlowAdmin-Pass-2026!")
	admTok, err := h.auth.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID: adm.ID,
		Name:   "flow-adm",
		Scopes: []authz.Perm{
			authz.PermFlowRead, authz.PermFlowWrite, authz.PermFlowDelete,
			authz.PermFlowDeploy, authz.PermSystemRead, authz.PermTokenOwn,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	def1 := flows.Definition{
		Storage: flows.StorageConfig{Preset: flows.PresetProduction},
		Nodes: []flows.Node{
			{ID: "in", Kind: flows.NodeInput, Type: "mllp", Properties: json.RawMessage(`{"port":6661,"cert_ref":"${secret:mllp_tls}"}`)},
			{ID: "out", Kind: flows.NodeOutput, Type: "file"},
		},
		Edges: []flows.Edge{{From: "in", To: "out"}},
	}

	// Create two flows
	rec := h.doJSON(t, http.MethodPost, "/api/v1/flows", CreateFlowRequest{
		Name:       "alpha-flow",
		Enabled:    true,
		Group:      "adt",
		Tags:       []string{"adt", "prod"},
		Definition: def1,
		Comment:    "initial",
	}, nil, "", admTok.Plaintext, map[string]string{"Idempotency-Key": "fl-create-1"})
	if rec.Code != http.StatusCreated || rec.Header().Get("ETag") != `"1"` {
		t.Fatalf("POST /flows = %d, etag=%q (%s)", rec.Code, rec.Header().Get("ETag"), rec.Body.String())
	}
	var f1 flows.Flow
	_ = json.Unmarshal(rec.Body.Bytes(), &f1)

	rec = h.doJSON(t, http.MethodPost, "/api/v1/flows", CreateFlowRequest{
		Name:       "beta-flow",
		Enabled:    false,
		Group:      "lab",
		Tags:       []string{"lab"},
		Definition: def1,
	}, nil, "", admTok.Plaintext, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /flows(beta) = %d", rec.Code)
	}
	var f2 flows.Flow
	_ = json.Unmarshal(rec.Body.Bytes(), &f2)

	// /flows/validate (valid + cycle)
	rec = h.doJSON(t, http.MethodPost, "/api/v1/flows/validate", ValidateFlowRequest{Name: "cand", Definition: def1}, nil, "", admTok.Plaintext, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /flows/validate = %d", rec.Code)
	}
	var valOK ValidateFlowResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &valOK)
	if !valOK.Valid {
		t.Fatalf("expected valid=true, got %+v", valOK)
	}
	cycleDef := def1
	cycleDef.Edges = []flows.Edge{{From: "in", To: "out"}, {From: "out", To: "in"}}
	rec = h.doJSON(t, http.MethodPost, "/api/v1/flows/validate", ValidateFlowRequest{Name: "bad", Definition: cycleDef}, nil, "", admTok.Plaintext, nil)
	var valBad ValidateFlowResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &valBad)
	if valBad.Valid || len(valBad.Errors) == 0 {
		t.Fatalf("expected invalid DAG, got %+v", valBad)
	}

	// Cursor pagination across limit=1
	rec = h.doJSON(t, http.MethodGet, "/api/v1/flows?limit=1", nil, nil, "", admTok.Plaintext, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /flows = %d (%s)", rec.Code, rec.Body.String())
	}
	var page1 FlowsListResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &page1)
	if len(page1.Items) != 1 || page1.Items[0].Name != "alpha-flow" || page1.NextCursor == "" {
		t.Fatalf("unexpected page1: %+v", page1)
	}
	rec = h.doJSON(t, http.MethodGet, "/api/v1/flows?limit=1&cursor="+page1.NextCursor, nil, nil, "", admTok.Plaintext, nil)
	var page2 FlowsListResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &page2)
	if len(page2.Items) != 1 || page2.Items[0].Name != "beta-flow" || page2.NextCursor != "" {
		t.Fatalf("unexpected page2: %+v", page2)
	}

	// Scoped user sees ONLY f1 in GET /flows and receives 404 on GET /flows/{f2}
	scopedUser, err := h.auth.CreateUser(ctx, auth.CreateUserInput{Username: "scoped-u", PrincipalType: auth.PrincipalTypeService})
	if err != nil {
		t.Fatal(err)
	}
	_ = h.authzStore.PutBindings(ctx, scopedUser.ID, []authz.Binding{{RoleName: "viewer", ScopeKind: authz.ScopeFlows, FlowIDs: []string{f1.ID}}}, adm.ID)
	scTok, _ := h.auth.CreateAPIToken(ctx, auth.CreateTokenInput{UserID: scopedUser.ID, Name: "sc", Scopes: []authz.Perm{authz.PermFlowRead}})

	rec = h.doJSON(t, http.MethodGet, "/api/v1/flows", nil, nil, "", scTok.Plaintext, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("scoped GET /flows = %d (%s)", rec.Code, rec.Body.String())
	}
	var scPage FlowsListResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &scPage)
	if len(scPage.Items) != 1 || scPage.Items[0].ID != f1.ID {
		t.Fatalf("scoped list leaked flows: %+v", scPage.Items)
	}
	if r404 := h.doJSON(t, http.MethodGet, "/api/v1/flows/"+f2.ID, nil, nil, "", scTok.Plaintext, nil); r404.Code != http.StatusNotFound {
		t.Fatalf("out-of-scope GET /flows/{id} = %d, want 404", r404.Code)
	}

	// Optimistic locking on PUT /flows/{id}: 428, 412, 200
	def2 := def1
	def2.Storage.RetentionDays = 14
	if r428 := h.doJSON(t, http.MethodPut, "/api/v1/flows/"+f1.ID, CreateFlowRequest{Name: f1.Name, Definition: def2}, nil, "", admTok.Plaintext, nil); r428.Code != http.StatusPreconditionRequired {
		t.Fatalf("PUT missing If-Match = %d, want 428", r428.Code)
	}
	if r412 := h.doJSON(t, http.MethodPut, "/api/v1/flows/"+f1.ID, CreateFlowRequest{Name: f1.Name, Definition: def2}, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"99"`}); r412.Code != http.StatusPreconditionFailed {
		t.Fatalf("PUT stale If-Match = %d, want 412", r412.Code)
	}
	rec = h.doJSON(t, http.MethodPut, "/api/v1/flows/"+f1.ID, CreateFlowRequest{Name: f1.Name, Group: "adt", Tags: f1.Tags, Definition: def2, Comment: "v2"}, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"1"`})
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"2"` {
		t.Fatalf("PUT /flows/{id} = %d (%s)", rec.Code, rec.Body.String())
	}
	var f1v2 flows.Flow
	_ = json.Unmarshal(rec.Body.Bytes(), &f1v2)

	// PUT /flows/{id}/ui bumps ui_revision while keeping revision & definition_hash untouched
	rec = h.doJSON(t, http.MethodPut, "/api/v1/flows/"+f1.ID+"/ui", UpdateFlowUIRequest{
		UI: json.RawMessage(`{"nodes":{"in":{"x":10,"y":20}}}`),
	}, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"1"`})
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"2"` {
		t.Fatalf("PUT /flows/{id}/ui = %d (%s)", rec.Code, rec.Body.String())
	}
	var f1ui flows.Flow
	_ = json.Unmarshal(rec.Body.Bytes(), &f1ui)
	if f1ui.UIRevision != 2 || f1ui.Revision != 2 || f1ui.DefinitionHash != f1v2.DefinitionHash {
		t.Fatalf("UpdateUI violated revision/hash invariant: %+v", f1ui)
	}

	// Revisions + Rollback
	if r := h.doJSON(t, http.MethodGet, "/api/v1/flows/"+f1.ID+"/revisions", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /revisions = %d", r.Code)
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/flows/"+f1.ID+"/revisions/1", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /revisions/1 = %d", r.Code)
	}
	rec = h.doJSON(t, http.MethodPost, "/api/v1/flows/"+f1.ID+"/rollback", RollbackFlowRequest{TargetRevision: 1}, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"2"`})
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"3"` {
		t.Fatalf("POST /rollback = %d (%s)", rec.Code, rec.Body.String())
	}
	var f1rb flows.Flow
	_ = json.Unmarshal(rec.Body.Bytes(), &f1rb)
	if f1rb.DefinitionHash != f1.DefinitionHash {
		t.Fatal("rollback definition hash mismatch with revision 1")
	}

	// YAML Export & Import (upsert + clone)
	rec = h.doJSON(t, http.MethodGet, "/api/v1/export/flow/"+f1.ID, nil, nil, "", admTok.Plaintext, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "application/yaml") {
		t.Fatalf("GET /export/flow/{id} = %d, ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	exportedYAML := rec.Body.Bytes()
	reqUpsert := httptest.NewRequest(http.MethodPost, "/api/v1/import/flow?mode=upsert", bytes.NewReader(exportedYAML))
	reqUpsert.Header.Set("Content-Type", "application/yaml")
	reqUpsert.Header.Set("Authorization", "Bearer "+admTok.Plaintext)
	recUpsert := httptest.NewRecorder()
	h.handler.ServeHTTP(recUpsert, reqUpsert)
	if recUpsert.Code != http.StatusOK {
		t.Fatalf("POST /import/flow?mode=upsert = %d (%s)", recUpsert.Code, recUpsert.Body.String())
	}
	var f1Upsert flows.Flow
	_ = json.Unmarshal(recUpsert.Body.Bytes(), &f1Upsert)
	if f1Upsert.Revision != 3 {
		t.Fatalf("identical upsert revision = %d, want 3 (no empty revision)", f1Upsert.Revision)
	}
	clonedYAML := strings.Replace(string(exportedYAML), "name: alpha-flow", "name: gamma-flow", 1)
	reqClone := httptest.NewRequest(http.MethodPost, "/api/v1/import/flow", strings.NewReader(clonedYAML))
	reqClone.Header.Set("Content-Type", "application/yaml")
	reqClone.Header.Set("Authorization", "Bearer "+admTok.Plaintext)
	recClone := httptest.NewRecorder()
	h.handler.ServeHTTP(recClone, reqClone)
	if recClone.Code != http.StatusCreated {
		t.Fatalf("POST /import/flow create = %d (%s)", recClone.Code, recClone.Body.String())
	}

	// Flow query filters, cursor/limit/enabled errors, bad JSON/YAML, 404/400 revision/ui/rollback error paths
	if r := h.doJSON(t, http.MethodGet, "/api/v1/flows?tag=adt&group=adt&q=alpha&enabled=true", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("filtered GET /flows = %d", r.Code)
	}
	for _, badQuery := range []string{"/api/v1/flows?enabled=bogus", "/api/v1/flows?limit=999", "/api/v1/flows?cursor=tampered"} {
		if r := h.doJSON(t, http.MethodGet, badQuery, nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d, want 400", badQuery, r.Code)
		}
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/flows/missing/revisions/bad", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
		t.Fatalf("missing flow revisions = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/flows/"+f1.ID+"/revisions/abc", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("bad rev number = %d, want 400", r.Code)
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/flows/"+f1.ID+"/revisions/999", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
		t.Fatalf("missing rev number = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodPut, "/api/v1/flows/"+f1.ID+"/ui", UpdateFlowUIRequest{UI: json.RawMessage(`{}`)}, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"99"`}); r.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale UI ETag = %d, want 412", r.Code)
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/flows/"+f1.ID+"/rollback", RollbackFlowRequest{TargetRevision: 0}, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"3"`}); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("rollback target 0 = %d, want 422 (%s)", r.Code, r.Body.String())
	}
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/flows/missing", nil, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"1"`}); r.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing flow = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/flows/"+f1.ID, nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusPreconditionRequired {
		t.Fatalf("DELETE missing If-Match = %d, want 428", r.Code)
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/export/flow/missing", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
		t.Fatalf("GET export missing flow = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/flows/missing", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
		t.Fatalf("GET missing flow = %d, want 404", r.Code)
	}
	// Upsert on a brand-new flow creates it with 201
	newUpsertYAML := strings.Replace(string(exportedYAML), "name: alpha-flow", "name: delta-flow", 1)
	reqUpsertNew := httptest.NewRequest(http.MethodPost, "/api/v1/import/flow?mode=upsert", strings.NewReader(newUpsertYAML))
	reqUpsertNew.Header.Set("Content-Type", "application/yaml")
	reqUpsertNew.Header.Set("Authorization", "Bearer "+admTok.Plaintext)
	recUpsertNew := httptest.NewRecorder()
	h.handler.ServeHTTP(recUpsertNew, reqUpsertNew)
	if recUpsertNew.Code != http.StatusCreated {
		t.Fatalf("POST /import/flow?mode=upsert new = %d, want 201 (%s)", recUpsertNew.Code, recUpsertNew.Body.String())
	}
	// Bad JSON error paths across auth, users, roles, tokens, flows
	for _, tc := range []struct {
		m, p string
		hdr  map[string]string
	}{
		{http.MethodPost, "/api/v1/auth/bootstrap", nil},
		{http.MethodPost, "/api/v1/auth/login", nil},
		{http.MethodPost, "/api/v1/me/password", nil},
		{http.MethodPost, "/api/v1/me/mfa/totp/confirm", nil},
		{http.MethodPost, "/api/v1/me/tokens", nil},
		{http.MethodPost, "/api/v1/users", nil},
		{http.MethodPost, "/api/v1/users/" + f1.ID + "/reset-password", nil},
		{http.MethodPut, "/api/v1/users/" + f1.ID + "/bindings", nil},
		{http.MethodPost, "/api/v1/roles", nil},
		{http.MethodPost, "/api/v1/tokens", nil},
		{http.MethodPost, "/api/v1/flows", nil},
		{http.MethodPost, "/api/v1/flows/validate", nil},
		{http.MethodPut, "/api/v1/flows/" + f1.ID, map[string]string{"If-Match": `"4"`}},
		{http.MethodPut, "/api/v1/flows/" + f1.ID + "/ui", map[string]string{"If-Match": `"2"`}},
		{http.MethodPost, "/api/v1/flows/" + f1.ID + "/rollback", map[string]string{"If-Match": `"4"`}},
	} {
		req := httptest.NewRequest(tc.m, tc.p, strings.NewReader("{bad"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+admTok.Plaintext)
		for k, v := range tc.hdr {
			req.Header.Set(k, v)
		}
		recBad := httptest.NewRecorder()
		h.handler.ServeHTTP(recBad, req)
		if recBad.Code < 400 {
			t.Errorf("%s %s bad JSON = %d, want >= 400", tc.m, tc.p, recBad.Code)
		}
	}
	// Negative coverage across flows & self-service error paths
	if r := h.doJSON(t, http.MethodPost, "/api/v1/flows", CreateFlowRequest{Name: "", Definition: def1}, nil, "", admTok.Plaintext, nil); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("POST invalid flow = %d, want 422", r.Code)
	}
	if r := h.doJSON(t, http.MethodPut, "/api/v1/flows/missing", CreateFlowRequest{Name: "x", Definition: def1}, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"1"`}); r.Code != http.StatusNotFound {
		t.Fatalf("PUT missing flow = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodPut, "/api/v1/flows/"+f1.ID, CreateFlowRequest{Name: "", Definition: def1}, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"3"`}); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PUT invalid flow = %d, want 422", r.Code)
	}
	if r := h.doJSON(t, http.MethodPut, "/api/v1/flows/missing/ui", UpdateFlowUIRequest{UI: json.RawMessage(`{}`)}, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"1"`}); r.Code != http.StatusNotFound {
		t.Fatalf("PUT missing flow UI = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodPut, "/api/v1/flows/"+f1.ID+"/ui", UpdateFlowUIRequest{UI: json.RawMessage(`{}`)}, nil, "", admTok.Plaintext, nil); r.Code != http.StatusPreconditionRequired {
		t.Fatalf("PUT flow UI missing If-Match = %d, want 428", r.Code)
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/flows/missing/rollback", RollbackFlowRequest{TargetRevision: 1}, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"1"`}); r.Code != http.StatusNotFound {
		t.Fatalf("POST rollback missing flow = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/flows/"+f1.ID+"/rollback", RollbackFlowRequest{TargetRevision: 1}, nil, "", admTok.Plaintext, nil); r.Code != http.StatusPreconditionRequired {
		t.Fatalf("POST rollback missing If-Match = %d, want 428", r.Code)
	}
	// Duplicate import without ?mode=upsert -> 409
	reqDupYAML := httptest.NewRequest(http.MethodPost, "/api/v1/import/flow", bytes.NewReader(exportedYAML))
	reqDupYAML.Header.Set("Content-Type", "application/yaml")
	reqDupYAML.Header.Set("Authorization", "Bearer "+admTok.Plaintext)
	recDupYAML := httptest.NewRecorder()
	h.handler.ServeHTTP(recDupYAML, reqDupYAML)
	if recDupYAML.Code != http.StatusConflict {
		t.Fatalf("duplicate POST /import/flow = %d, want 409", recDupYAML.Code)
	}
	// DELETE missing token & recovery codes before MFA
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/me/tokens/missing", nil, nil, "", admTok.Plaintext, nil); r.Code != http.StatusNotFound {
		t.Fatalf("DELETE /me/tokens/missing = %d, want 404", r.Code)
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/me/tokens", CreateTokenRequest{Name: "t", Scopes: nil}, nil, "", admTok.Plaintext, nil); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("POST /me/tokens empty scopes = %d, want 422", r.Code)
	}
	// Trigger full recovery-codes conflict & confirm invalid TOTP with fresh session
	loginAdm := h.doJSON(t, http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "flowadm", Password: "FlowAdmin-Pass-2026!"}, nil, "", "", nil)
	if admCookie := extractSessionCookie(loginAdm); admCookie != nil {
		var lr LoginResponse
		_ = json.Unmarshal(loginAdm.Body.Bytes(), &lr)
		if r := h.doJSON(t, http.MethodPost, "/api/v1/me/mfa/recovery-codes", nil, admCookie, lr.CSRFToken, "", nil); r.Code != http.StatusConflict {
			t.Fatalf("POST recovery-codes before MFA = %d, want 409", r.Code)
		}
		if r := h.doJSON(t, http.MethodPost, "/api/v1/me/mfa/totp/confirm", TOTPConfirmRequest{Code: "000000"}, admCookie, lr.CSRFToken, "", nil); r.Code == http.StatusOK {
			t.Fatalf("confirm un-enrolled TOTP unexpectedly succeeded")
		}
	}

	if r := h.doJSON(t, http.MethodPost, "/api/v1/auth/bootstrap", BootstrapRequest{SetupToken: "bad-tok", Username: "x", Password: "Strong-Password-99!"}, nil, "", "", nil); r.Code != http.StatusConflict && r.Code != http.StatusUnauthorized {
		t.Fatalf("post-bootstrap attempt = %d", r.Code)
	}
	reqBadCT := httptest.NewRequest(http.MethodPost, "/api/v1/import/flow", strings.NewReader("kind: Flow"))
	reqBadCT.Header.Set("Content-Type", "text/plain")
	reqBadCT.Header.Set("Authorization", "Bearer "+admTok.Plaintext)
	recBadCT := httptest.NewRecorder()
	h.handler.ServeHTTP(recBadCT, reqBadCT)
	if recBadCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("import bad content-type = %d, want 415", recBadCT.Code)
	}
	reqBadYAML := httptest.NewRequest(http.MethodPost, "/api/v1/import/flow", strings.NewReader("apiVersion: v0\nkind: Other\n"))
	reqBadYAML.Header.Set("Content-Type", "application/yaml")
	reqBadYAML.Header.Set("Authorization", "Bearer "+admTok.Plaintext)
	recBadYAML := httptest.NewRecorder()
	h.handler.ServeHTTP(recBadYAML, reqBadYAML)
	if recBadYAML.Code != http.StatusUnprocessableEntity {
		t.Fatalf("import invalid YAML = %d, want 422", recBadYAML.Code)
	}

	// Live SSE stream via memListener
	ln := newMemListener()
	srv := &http.Server{Handler: h.handler}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close(); _ = ln.Close() }()

	sseClient := ln.httpClient(nil)
	sseClient.Timeout = 3 * time.Second
	sseCtx, cancelSSE := context.WithCancel(context.Background())
	defer cancelSSE()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, "http://mem/api/v1/events?topics=flows", nil)
	sseReq.Header.Set("Authorization", "Bearer "+admTok.Plaintext)
	sseResp, err := sseClient.Do(sseReq)
	if err != nil {
		t.Fatalf("GET /events: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /events status = %d", sseResp.StatusCode)
	}
	lineCh := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			lineCh <- sc.Text()
		}
	}()
	// Trigger delete event -> SSE subscriber receives flow.deleted
	if r := h.doJSON(t, http.MethodDelete, "/api/v1/flows/"+f2.ID, nil, nil, "", admTok.Plaintext, map[string]string{"If-Match": `"1"`}); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE /flows/{id} = %d (%s)", r.Code, r.Body.String())
	}
	deadline := time.After(2 * time.Second)
	sawEvent := false
	for !sawEvent {
		select {
		case lnText := <-lineCh:
			if strings.Contains(lnText, "flow.deleted") {
				sawEvent = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for SSE flow.deleted frame")
		}
	}
	cancelSSE()

	// Full OpenAPI + TypeScript validation over ALL registered routes (system + auth + users + flows)
	doc, err := GenerateOpenAPI(h.reg, OpenAPIInfo{Title: "Joy Connect API", Version: "0.1.0"})
	if err != nil {
		t.Fatalf("GenerateOpenAPI: %v", err)
	}
	if err := ValidateOpenAPI(doc); err != nil {
		t.Fatalf("ValidateOpenAPI: %v", err)
	}
	ts, err := GenerateTypeScript(h.reg)
	if err != nil {
		t.Fatalf("GenerateTypeScript: %v", err)
	}
	if !strings.Contains(ts, "export type ApiRouteId") || !strings.Contains(ts, `"createFlow"`) || !strings.Contains(ts, `"authLogin"`) {
		t.Fatal("generated TypeScript missing expected route IDs")
	}
}

func TestAuditAndSystemInfoEndpoints(t *testing.T) {
	if err := RegisterAuditAndSystemInfoRoutes(nil, AuditRouteDeps{}); err == nil {
		t.Fatal("expected error for nil registry")
	}

	h := newEndpointHarness(t, config.AuthConfig{}, authz.PolicyConfig{})
	readyErr := error(nil)
	if err := RegisterAuditAndSystemInfoRoutes(h.reg, AuditRouteDeps{
		Audit:      h.audit,
		ServerID:   "srv-test-01",
		ReadyCheck: func(context.Context) error { return readyErr },
	}); err != nil {
		t.Fatalf("RegisterAuditAndSystemInfoRoutes: %v", err)
	}
	handler, err := BuildHandler(h.reg, Dependencies{
		Auth:            h.auth,
		Authz:           h.authzEval,
		Audit:           h.audit,
		Idempotency:     h.idem,
		Clock:           h.clk,
		ExpectedApp:     auth.AppDesigner,
		TrustedBFFCerts: []string{"joy-connect-designer", "joy-connect-viewer"},
		Version:         "test-1",
	})
	if err != nil {
		t.Fatalf("BuildHandler: %v", err)
	}
	h.handler = handler

	bt, _, err := h.auth.EnsureBootstrapToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	adm, err := h.auth.CompleteBootstrap(context.Background(), bt, "admin-aud", "Sup3rS3cure#Pass1")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := h.auth.CreateAPIToken(context.Background(), auth.CreateTokenInput{
		UserID: adm.ID,
		Name:   "aud-tok",
		Scopes: []authz.Perm{authz.PermAuditRead, authz.PermAuditExport, authz.PermSystemRead, authz.PermFlowWrite},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Emit at least one flow event so audit store has records.
	def1 := flows.Definition{
		Storage: flows.StorageConfig{Preset: flows.PresetProduction},
		Nodes: []flows.Node{
			{ID: "in", Kind: flows.NodeInput, Type: "mllp"},
			{ID: "out", Kind: flows.NodeOutput, Type: "file"},
		},
		Edges: []flows.Edge{{From: "in", To: "out"}},
	}
	rec := h.doJSON(t, http.MethodPost, "/api/v1/flows", CreateFlowRequest{
		Name:       "audit-sample-flow",
		Definition: def1,
	}, nil, "", tok.Plaintext, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /flows = %d (%s)", rec.Code, rec.Body.String())
	}

	// GET /api/v1/audit (default ts_ns desc + filtered + paginated + sorted + invalid params)
	if r := h.doJSON(t, http.MethodGet, "/api/v1/audit", nil, nil, "", tok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /audit = %d (%s)", r.Code, r.Body.String())
	} else {
		var resp AuditListResponse
		if err := json.Unmarshal(r.Body.Bytes(), &resp); err != nil || len(resp.Items) < 2 {
			t.Fatalf("unexpected default audit list: err=%v len=%d", err, len(resp.Items))
		}
		if resp.Total < int64(len(resp.Items)) || resp.Limit != 100 || resp.Offset != 0 {
			t.Fatalf("unexpected audit pagination meta: total=%d limit=%d offset=%d", resp.Total, resp.Limit, resp.Offset)
		}
		if resp.Items[0].TsNs < resp.Items[1].TsNs || (resp.Items[0].TsNs == resp.Items[1].TsNs && resp.Items[0].ID < resp.Items[1].ID) {
			t.Fatalf("expected default audit order ts_ns DESC, got first=%+v second=%+v", resp.Items[0].ID, resp.Items[1].ID)
		}
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/audit?limit=1&offset=1&sort_by=id&sort_dir=asc", nil, nil, "", tok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /audit paged asc = %d (%s)", r.Code, r.Body.String())
	} else {
		var resp AuditListResponse
		if err := json.Unmarshal(r.Body.Bytes(), &resp); err != nil || len(resp.Items) != 1 || resp.Offset != 1 || resp.Limit != 1 || resp.Total < 2 {
			t.Fatalf("unexpected paged audit list: err=%v resp=%+v", err, resp)
		}
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/audit?limit=10&action=flow.create", nil, nil, "", tok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /audit?limit=10 = %d (%s)", r.Code, r.Body.String())
	} else {
		var resp AuditListResponse
		if err := json.Unmarshal(r.Body.Bytes(), &resp); err != nil || len(resp.Items) == 0 || resp.Total != int64(len(resp.Items)) {
			t.Fatalf("unexpected audit list: err=%v body=%s", err, r.Body.String())
		}
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/audit?q=flow.create", nil, nil, "", tok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /audit?q= = %d (%s)", r.Code, r.Body.String())
	} else {
		var resp AuditListResponse
		if err := json.Unmarshal(r.Body.Bytes(), &resp); err != nil || len(resp.Items) == 0 {
			t.Fatalf("unexpected search audit list: err=%v body=%s", err, r.Body.String())
		}
	}
	for _, bad := range []string{
		"/api/v1/audit?limit=0",
		"/api/v1/audit?limit=1001",
		"/api/v1/audit?limit=abc",
		"/api/v1/audit?offset=-1",
		"/api/v1/audit?offset=abc",
		"/api/v1/audit?sort_by=nope",
		"/api/v1/audit?sort_dir=up",
	} {
		if r := h.doJSON(t, http.MethodGet, bad, nil, nil, "", tok.Plaintext, nil); r.Code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d, want 400", bad, r.Code)
		}
	}

	// POST /api/v1/audit/verify (empty body, JSON body, bad CT, bad JSON)
	if r := h.doJSON(t, http.MethodPost, "/api/v1/audit/verify", nil, nil, "", tok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("POST /audit/verify (empty) = %d (%s)", r.Code, r.Body.String())
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/audit/verify", AuditVerifyRequest{FromID: 1}, nil, "", tok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("POST /audit/verify (json) = %d (%s)", r.Code, r.Body.String())
	}
	reqBadCT := httptest.NewRequest(http.MethodPost, "/api/v1/audit/verify", strings.NewReader(`{"from_id":1}`))
	reqBadCT.Header.Set("Authorization", "Bearer "+tok.Plaintext)
	reqBadCT.Header.Set("Content-Type", "text/plain")
	wBadCT := httptest.NewRecorder()
	h.handler.ServeHTTP(wBadCT, reqBadCT)
	if wBadCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("POST /audit/verify bad CT = %d, want 415", wBadCT.Code)
	}
	reqBadJSON := httptest.NewRequest(http.MethodPost, "/api/v1/audit/verify", strings.NewReader(`{`))
	reqBadJSON.Header.Set("Authorization", "Bearer "+tok.Plaintext)
	reqBadJSON.Header.Set("Content-Type", "application/json")
	wBadJSON := httptest.NewRecorder()
	h.handler.ServeHTTP(wBadJSON, reqBadJSON)
	if wBadJSON.Code != http.StatusBadRequest {
		t.Fatalf("POST /audit/verify bad JSON = %d, want 400", wBadJSON.Code)
	}

	// POST /api/v1/audit/export (NDJSON default, CSV, bad JSON, bad CT)
	if r := h.doJSON(t, http.MethodPost, "/api/v1/audit/export", nil, nil, "", tok.Plaintext, nil); r.Code != http.StatusOK || !strings.Contains(r.Header().Get("Content-Type"), "ndjson") {
		t.Fatalf("POST /audit/export ndjson = (%d, %q)", r.Code, r.Header().Get("Content-Type"))
	}
	if r := h.doJSON(t, http.MethodPost, "/api/v1/audit/export", AuditExportRequest{Format: "csv", Limit: 50}, nil, "", tok.Plaintext, nil); r.Code != http.StatusOK || !strings.Contains(r.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("POST /audit/export csv = (%d, %q)", r.Code, r.Header().Get("Content-Type"))
	}
	reqExpBadCT := httptest.NewRequest(http.MethodPost, "/api/v1/audit/export", strings.NewReader(`{"format":"csv"}`))
	reqExpBadCT.Header.Set("Authorization", "Bearer "+tok.Plaintext)
	reqExpBadCT.Header.Set("Content-Type", "text/plain")
	wExpBadCT := httptest.NewRecorder()
	h.handler.ServeHTTP(wExpBadCT, reqExpBadCT)
	if wExpBadCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("POST /audit/export bad CT = %d, want 415", wExpBadCT.Code)
	}

	// GET /api/v1/system/info & /api/v1/system/health
	if r := h.doJSON(t, http.MethodGet, "/api/v1/system/info", nil, nil, "", tok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /system/info = %d", r.Code)
	} else {
		var info SystemInfoResponse
		_ = json.Unmarshal(r.Body.Bytes(), &info)
		if info.Component != "joy-connect-engine" || info.ServerID != "srv-test-01" || info.GOOS != runtime.GOOS || info.GOARCH != runtime.GOARCH {
			t.Fatalf("unexpected /system/info response: %+v", info)
		}
	}
	if r := h.doJSON(t, http.MethodGet, "/api/v1/system/health", nil, nil, "", tok.Plaintext, nil); r.Code != http.StatusOK {
		t.Fatalf("GET /system/health healthy = %d (%s)", r.Code, r.Body.String())
	}
	readyErr = errors.New("sqlite down")
	if r := h.doJSON(t, http.MethodGet, "/api/v1/system/health", nil, nil, "", tok.Plaintext, nil); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /system/health degraded = %d, want 503", r.Code)
	}
	readyErr = nil

	// Unconfigured audit store branches return 503
	regNoAud := NewRegistry()
	_ = RegisterAuditAndSystemInfoRoutes(regNoAud, AuditRouteDeps{ServerID: "no-aud"})
	noAudHandler, err := BuildHandler(regNoAud, Dependencies{
		Auth:        h.auth,
		Authz:       h.authzEval,
		Clock:       h.clk,
		ExpectedApp: auth.AppDesigner,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		m, p     string
		wantCode int
	}{
		{http.MethodGet, "/api/v1/audit", http.StatusServiceUnavailable},
		{http.MethodPost, "/api/v1/audit/verify", http.StatusServiceUnavailable},
		{http.MethodPost, "/api/v1/audit/export", http.StatusServiceUnavailable},
		{http.MethodGet, "/api/v1/system/health", http.StatusOK},
	} {
		req := httptest.NewRequest(tc.m, tc.p, nil)
		req.Header.Set("Authorization", "Bearer "+tok.Plaintext)
		rec := httptest.NewRecorder()
		noAudHandler.ServeHTTP(rec, req)
		if rec.Code != tc.wantCode {
			t.Fatalf("nil audit %s %s = %d, want %d", tc.m, tc.p, rec.Code, tc.wantCode)
		}
		if tc.p == "/api/v1/system/health" {
			var hr SystemHealthResponse
			_ = json.Unmarshal(rec.Body.Bytes(), &hr)
			if hr.Audit != "unavailable" {
				t.Fatalf("nil audit health = %+v, want audit=unavailable", hr)
			}
		}
	}
}

func TestResolveRequestAppFromTLS(t *testing.T) {
	reqNoTLS := httptest.NewRequest(http.MethodGet, "/", nil)
	if got := resolveRequestAppFromTLS(reqNoTLS, []string{"joy-connect-designer"}, auth.AppDesigner); got != "untrusted" {
		t.Fatalf("no TLS with trustedCNs = %q, want untrusted", got)
	}
	if got := resolveRequestAppFromTLS(reqNoTLS, nil, auth.AppDesigner); got != auth.AppDesigner {
		t.Fatalf("no TLS without trustedCNs = %q, want %q", got, auth.AppDesigner)
	}
	reqWithCert := func(cn string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		leaf := &x509.Certificate{Subject: pkix.Name{CommonName: cn}}
		r.TLS = &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{leaf},
			VerifiedChains:   [][]*x509.Certificate{{leaf}},
		}
		return r
	}
	if got := resolveRequestAppFromTLS(reqWithCert("joy-connect-designer"), []string{"joy-connect-designer", "joy-connect-viewer"}, auth.AppViewer); got != auth.AppDesigner {
		t.Fatalf("designer CN = %q, want designer", got)
	}
	if got := resolveRequestAppFromTLS(reqWithCert("joy-connect-viewer"), []string{"joy-connect-designer", "joy-connect-viewer"}, auth.AppDesigner); got != auth.AppViewer {
		t.Fatalf("viewer CN = %q, want viewer", got)
	}
	if got := resolveRequestAppFromTLS(reqWithCert("rogue-bff"), []string{"joy-connect-designer"}, auth.AppDesigner); got != "untrusted" {
		t.Fatalf("untrusted CN = %q, want untrusted", got)
	}
	if got := resolveRequestAppFromTLS(reqWithCert("custom"), nil, auth.AppViewer); got != auth.AppViewer {
		t.Fatalf("empty allow-list = %q, want viewer", got)
	}
}

func TestCommittedOpenAPISpecUpToDate(t *testing.T) {
	h := newEndpointHarness(t, config.AuthConfig{}, authz.PolicyConfig{})
	if err := RegisterAuditAndSystemInfoRoutes(h.reg, AuditRouteDeps{
		Audit:    h.audit,
		ServerID: "joy-connect-openapi",
	}); err != nil {
		t.Fatalf("RegisterAuditAndSystemInfoRoutes: %v", err)
	}

	doc, err := GenerateOpenAPI(h.reg, OpenAPIInfo{Title: "Joy Connect Engine API", Version: "0.1.0"})
	if err != nil {
		t.Fatalf("GenerateOpenAPI: %v", err)
	}
	if err := ValidateOpenAPI(doc); err != nil {
		t.Fatalf("ValidateOpenAPI: %v", err)
	}
	raw := append(bytes.Clone(doc), '\n')

	specPath := filepath.Join("..", "..", "docs", "openapi.json")
	tsPath := filepath.Join("..", "..", "web", "packages", "core", "src", "api", "generated.ts")
	tsRaw, err := GenerateTypeScript(h.reg)
	if err != nil {
		t.Fatalf("GenerateTypeScript: %v", err)
	}

	if os.Getenv("UPDATE_OPENAPI") == "1" {
		if err := os.WriteFile(specPath, raw, 0o644); err != nil {
			t.Fatalf("write %s: %v", specPath, err)
		}
		if err := os.MkdirAll(filepath.Dir(tsPath), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(tsPath), err)
		}
		if err := os.WriteFile(tsPath, []byte(tsRaw), 0o644); err != nil {
			t.Fatalf("write %s: %v", tsPath, err)
		}
		return
	}
	committed, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read %s (run with UPDATE_OPENAPI=1 to generate): %v", specPath, err)
	}
	if err := ValidateOpenAPI(committed); err != nil {
		t.Fatalf("%s failed OpenAPI validation: %v", specPath, err)
	}
	if !bytes.Equal(bytes.ReplaceAll(committed, []byte("\r\n"), []byte("\n")), raw) {
		t.Fatalf("%s is out of date relative to registered M0 routes; run UPDATE_OPENAPI=1 go test ./internal/api -run TestCommittedOpenAPISpecUpToDate", specPath)
	}
	committedTS, err := os.ReadFile(tsPath)
	if err != nil {
		t.Fatalf("read %s (run with UPDATE_OPENAPI=1 to generate): %v", tsPath, err)
	}
	if strings.ReplaceAll(string(committedTS), "\r\n", "\n") != tsRaw {
		t.Fatalf("%s is out of date relative to registered M0 routes; run UPDATE_OPENAPI=1 go test ./internal/api -run TestCommittedOpenAPISpecUpToDate", tsPath)
	}
}

func TestAuditMiddlewareCapturesAndRedactsAPIParams(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 29, 11, 0, 0, 0, time.UTC))

	aud, err := audit.Open(ctx, audit.Options{
		DBPath:     filepath.Join(tmp, "audit.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = aud.Close() }()

	var lastBody []byte
	echoHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		lastBody = buf.Bytes()
		WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	routes := []Route{
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/flows/{id}/search",
			ID:           "auditTestSearch",
			ResourceKind: authz.ResourceMessage,
			Audit:        AuditSync,
			AuditAction:  "message.search",
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/me/password",
			ID:           "auditTestPassword",
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSync,
			AuditAction:  "auth.password_change",
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/users",
			ID:           "auditTestCreateUser",
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSync,
			AuditAction:  "user.create",
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/secrets",
			ID:           "auditTestSecret",
			ResourceKind: authz.ResourceConfig,
			Audit:        AuditSync,
			AuditAction:  "secret.put",
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/me/mfa/totp/confirm",
			ID:           "auditTestTOTP",
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSync,
			AuditAction:  "auth.totp_enroll_confirm",
		},
	}

	mux := http.NewServeMux()
	deps := Dependencies{Audit: aud, Clock: clk}
	for _, rt := range routes {
		mux.Handle(rt.Method+" "+rt.Pattern, wrapAudit(rt, deps, nil, echoHandler))
	}
	handler := mux

	sendJSON := func(target, body string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s = %d (%s)", target, rec.Code, rec.Body.String())
		}
	}

	// 1. Search body + query params + FlowID + redacted payload/token/password query.
	searchBody := `{"limit":50,"sort_by":"ts_ns","direction":"desc","preds":[{"field":"patient_id","op":"eq","values":[{"s":"MRN1"}]}],"payload":{"stage":"raw","contains":"PID"}}`
	sendJSON("/api/v1/flows/fl-42/search?limit=25&status=ERROR&token=CANARY_Q_TOK&password=CANARY_Q_PW", searchBody)
	if string(lastBody) != searchBody {
		t.Fatalf("handler received altered search body: %q", string(lastBody))
	}

	// 2. Password change & user create redact password fields completely.
	sendJSON("/api/v1/me/password", `{"current_password":"CANARY_CUR_PW","new_password":"CANARY_NEW_PW"}`)
	sendJSON("/api/v1/users", `{"username":"alice","password":"CANARY_USR_PW","principal_type":"user"}`)

	// 3. Secrets store keeps name/description, redacts value.
	sendJSON("/api/v1/secrets", `{"name":"sftp_key","value":"CANARY_SEC_VAL","description":"Prod SFTP"}`)

	// 4. TOTP confirm redacts code.
	sendJSON("/api/v1/me/mfa/totp/confirm", `{"code":"123456"}`)

	// 5. Large body (>64 KiB) sets params_truncated while delivering full body to handler.
	largePad := strings.Repeat("a", 70<<10)
	largeBody := `{"sort_by":"ts_ns","note":"` + largePad + `"}`
	sendJSON("/api/v1/flows/fl-42/search", largeBody)
	if len(lastBody) != len(largeBody) {
		t.Fatalf("large body len = %d, want %d", len(lastBody), len(largeBody))
	}

	recs, err := aud.Query(ctx, audit.QueryFilter{Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 6 {
		t.Fatalf("audit record count = %d, want 6", len(recs))
	}

	for _, canary := range []string{"CANARY_Q_TOK", "CANARY_Q_PW", "CANARY_CUR_PW", "CANARY_NEW_PW", "CANARY_USR_PW", "CANARY_SEC_VAL", "123456"} {
		for _, rec := range recs {
			if strings.Contains(rec.DetailJSON, canary) {
				t.Fatalf("audit record %d (%s) leaked sensitive canary %q: %s", rec.ID, rec.Action, canary, rec.DetailJSON)
			}
		}
	}

	decodeDetail := func(rec audit.Record) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal([]byte(rec.DetailJSON), &m); err != nil {
			t.Fatalf("unmarshal detail_json: %v (%s)", err, rec.DetailJSON)
		}
		return m
	}

	// Verify search event details + FlowID/TargetID.
	d0 := decodeDetail(recs[0])
	if recs[0].FlowID != "fl-42" || recs[0].TargetID != "fl-42" {
		t.Fatalf("search flow/target = (%q, %q), want (fl-42, fl-42)", recs[0].FlowID, recs[0].TargetID)
	}
	q0 := d0["query"].(map[string]any)
	if q0["limit"] != "25" || q0["status"] != "ERROR" || q0["token"] != "[REDACTED]" || q0["password"] != "[REDACTED]" {
		t.Fatalf("unexpected search query params: %+v", q0)
	}
	p0 := d0["params"].(map[string]any)
	if p0["sort_by"] != "ts_ns" || p0["direction"] != "desc" || p0["payload"] != "[REDACTED]" {
		t.Fatalf("unexpected search body params: %+v", p0)
	}

	// Verify password change & user create redactions.
	p1 := decodeDetail(recs[1])["params"].(map[string]any)
	if p1["current_password"] != "[REDACTED]" || p1["new_password"] != "[REDACTED]" {
		t.Fatalf("unexpected password change params: %+v", p1)
	}
	p2 := decodeDetail(recs[2])["params"].(map[string]any)
	if p2["username"] != "alice" || p2["password"] != "[REDACTED]" {
		t.Fatalf("unexpected create user params: %+v", p2)
	}

	// Verify secret.put preserves name/description and redacts value.
	p3 := decodeDetail(recs[3])["params"].(map[string]any)
	if p3["name"] != "sftp_key" || p3["description"] != "Prod SFTP" || p3["value"] != "[REDACTED]" {
		t.Fatalf("unexpected secret.put params: %+v", p3)
	}

	// Verify TOTP confirm redacts code.
	p4 := decodeDetail(recs[4])["params"].(map[string]any)
	if p4["code"] != "[REDACTED]" {
		t.Fatalf("unexpected TOTP confirm params: %+v", p4)
	}

	// Verify large body sets params_truncated.
	d5 := decodeDetail(recs[5])
	if d5["params_truncated"] != true {
		t.Fatalf("expected params_truncated=true for >64KiB body, got: %+v", d5)
	}
}
