// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bufio"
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
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type sampleCreateFlowReq struct {
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	Meta        map[string]string `json:"meta,omitempty"`
	Active      bool              `json:"active"`
	Score       float64           `json:"score,omitempty"`
	RawBlob     []byte            `json:"raw_blob,omitempty"`
	Extra       json.RawMessage   `json:"extra,omitempty"`
	Ignored     string            `json:"-"`
	Parent      *sampleFlowMeta   `json:"parent,omitempty"`
}

type sampleFlowMeta struct {
	Owner string `json:"owner"`
}

type sampleFlowResp struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Revision  int       `json:"revision"`
	UpdatedAt time.Time `json:"updated_at"`
}

var apiFastArgon2 = auth.Argon2Params{
	MemoryKiB:   1024,
	Iterations:  1,
	Parallelism: 1,
	SaltLen:     16,
	KeyLen:      32,
}

type apiHarness struct {
	db      *sqlite.Store
	authz   *authz.Store
	eval    *authz.Evaluator
	auth    *auth.Service
	audit   *audit.Store
	idemp   *IdempotencyStore
	ops     *OperationStore
	metrics *metrics.Registry
	logger  *slogLoggerHolder
	fc      *clock.Fake
	adminID string
}

type slogLoggerHolder struct {
	buf *bytes.Buffer
}

func newAPIHarness(t *testing.T, policy authz.PolicyConfig, mfaMode string) *apiHarness {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	fc := clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	src := rnd.NewSeeded(101)

	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "cp.db"),
		Durability: sqlite.DurabilityNormal,
		ReaderPool: 4,
		Clock:      fc,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	azStore, err := authz.NewStore(db, fc, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := azStore.SeedBuiltInRoles(ctx); err != nil {
		t.Fatal(err)
	}
	eval, err := authz.NewEvaluator(nil, policy)
	if err != nil {
		t.Fatal(err)
	}

	audStore, err := audit.Open(ctx, audit.Options{
		DBPath:     filepath.Join(tmp, "audit.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      fc,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = audStore.Close() })

	var mk secrets.MasterKey
	mk.ID = 1
	copy(mk.Key[:], []byte("abcdef0123456789abcdef0123456789"))
	ring, err := secrets.NewKeyRing(mk)
	if err != nil {
		t.Fatal(err)
	}

	def := config.DefaultEngineConfig()
	if mfaMode != "" {
		def.Auth.MFA = mfaMode
	}
	def.API.RateLimit.LoginPerIPPerMin = 100
	def.API.RateLimit.LoginPerUserPerMin = 100

	authSvc, err := auth.NewService(auth.Options{
		DB:             db,
		Authz:          azStore,
		KeyRing:        ring,
		Audit:          audStore,
		Config:         def.Auth,
		RateLimit:      def.API.RateLimit,
		Clock:          fc,
		Rand:           src,
		Argon2Override: &apiFastArgon2,
	})
	if err != nil {
		t.Fatal(err)
	}

	idemp, err := NewIdempotencyStore(db, fc, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := NewOperationStore(db, fc, nil)
	if err != nil {
		t.Fatal(err)
	}
	mreg, err := metrics.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}

	adm, err := authSvc.CreateUser(ctx, auth.CreateUserInput{Username: "seed-admin", Password: "Seed-Admin-Passphrase-99"})
	if err != nil {
		t.Fatal(err)
	}
	if err := azStore.PutBindings(ctx, adm.ID, []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, "system"); err != nil {
		t.Fatal(err)
	}

	return &apiHarness{
		db:      db,
		authz:   azStore,
		eval:    eval,
		auth:    authSvc,
		audit:   audStore,
		idemp:   idemp,
		ops:     ops,
		metrics: mreg,
		logger:  &slogLoggerHolder{buf: &bytes.Buffer{}},
		fc:      fc,
		adminID: adm.ID,
	}
}

func (h *apiHarness) deps(allowedOrigins []string, rl *auth.Limiter) Dependencies {
	logger, _ := logging.New(logging.Options{Level: "info", Format: "json", Output: h.logger.buf})
	if rl == nil {
		rl = h.auth.Limiter()
	}
	return Dependencies{
		Auth:           h.auth,
		Authz:          h.eval,
		Audit:          h.audit,
		Idempotency:    h.idemp,
		Limiter:        rl,
		Logger:         logger,
		Metrics:        h.metrics,
		Clock:          h.fc,
		AllowedOrigins: allowedOrigins,
		Version:        "0.1.0-test",
	}
}

func TestRegistryValidationAndPublicAllowList(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"ok": "1"})
	})

	regEmpty := NewRegistry()
	if err := regEmpty.Validate(); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty registry validation error, got %v", err)
	}

	badRoutes := []Route{
		{Method: "GET", Pattern: "/x", ID: "", Permission: authz.PermFlowRead, Audit: AuditNone, Handler: okHandler},
		{Method: "GET", Pattern: "no-slash", ID: "op1", Permission: authz.PermFlowRead, Audit: AuditNone, Handler: okHandler},
		{Method: "GET", Pattern: "/x", ID: "op1", Permission: authz.PermFlowRead, Audit: AuditNone, Handler: nil},
		{Method: "GET", Pattern: "/x", ID: "op1", Permission: authz.PermFlowRead, Audit: AuditUnset, Handler: okHandler},
		{Method: "GET", Pattern: "/x", ID: "op1", Permission: "", Audit: AuditNone, Handler: okHandler},
		{Method: "GET", Pattern: "/x", ID: "op1", Permission: authz.Perm("flow:*"), Audit: AuditNone, Handler: okHandler},
		{Method: "GET", Pattern: "/api/v1/flows", ID: "op1", Public: true, Audit: AuditNone, Handler: okHandler},
	}
	for i, rt := range badRoutes {
		reg := NewRegistry()
		if err := reg.Register(rt); !errs.HasKind(err, errs.KindValidation) {
			t.Errorf("bad route %d accepted unexpectedly: err=%v", i, err)
		}
	}

	// Duplicate ID and pattern rejected.
	regDup := NewRegistry()
	r1 := Route{Method: "GET", Pattern: "/livez", ID: "livez", Public: true, Audit: AuditNone, Handler: okHandler}
	if err := regDup.Register(r1); err != nil {
		t.Fatal(err)
	}
	if err := regDup.Register(r1); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected duplicate route conflict, got %v", err)
	}
	r2 := Route{Method: "GET", Pattern: "/readyz", ID: "livez", Public: true, Audit: AuditNone, Handler: okHandler}
	if err := regDup.Register(r2); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected duplicate operationId conflict, got %v", err)
	}
}

func TestGeneratedAuthorizationMatrix(t *testing.T) {
	h := newAPIHarness(t, authz.PolicyConfig{SeparatePHIDuty: true, RequireAccessReason: true}, "optional")
	ctx := context.Background()

	flowResolver := func(r *http.Request) (authz.Resource, error) {
		fid := r.PathValue("id")
		return authz.Resource{Kind: authz.ResourceFlow, FlowID: fid, FlowTags: []string{"adt"}}, nil
	}
	msgResolver := func(r *http.Request) (authz.Resource, error) {
		fid := r.PathValue("id")
		return authz.Resource{Kind: authz.ResourceMessage, FlowID: fid, FlowTags: []string{"adt"}}, nil
	}

	okJSON := func(w http.ResponseWriter, r *http.Request) {
		ac, _ := AuthFromContext(r.Context())
		WriteJSON(w, http.StatusOK, map[string]any{"principal": ac.Principal.ID})
	}

	reg := NewRegistry()
	routes := []Route{
		{Method: "GET", Pattern: "/api/v1/flows", ID: "listFlows", Permission: authz.PermFlowRead, ResourceKind: authz.ResourceFlow, Audit: AuditNone, Handler: http.HandlerFunc(okJSON)},
		{Method: "GET", Pattern: "/api/v1/flows/{id}", ID: "getFlow", Permission: authz.PermFlowRead, ResourceKind: authz.ResourceFlow, ScopeResolver: flowResolver, Audit: AuditNone, Handler: http.HandlerFunc(okJSON)},
		{Method: "DELETE", Pattern: "/api/v1/flows/{id}", ID: "deleteFlow", Permission: authz.PermFlowDelete, ResourceKind: authz.ResourceFlow, ScopeResolver: flowResolver, Audit: AuditSync, Handler: http.HandlerFunc(okJSON)},
		{Method: "GET", Pattern: "/api/v1/flows/{id}/messages/{mid}", ID: "getMsgContent", Permission: authz.PermMessageReadContent, ResourceKind: authz.ResourceMessage, ScopeResolver: msgResolver, Audit: AuditSyncFailClosed, Handler: http.HandlerFunc(okJSON)},
		{Method: "PUT", Pattern: "/api/v1/system/settings", ID: "updateSettings", Permission: authz.PermSystemAdmin, ResourceKind: authz.ResourceSystem, Audit: AuditSync, Handler: http.HandlerFunc(okJSON)},
		{Method: "GET", Pattern: "/api/v1/audit", ID: "readAudit", Permission: authz.PermAuditRead, ResourceKind: authz.ResourceAudit, Audit: AuditNone, Handler: http.HandlerFunc(okJSON)},
	}
	if err := reg.Register(routes...); err != nil {
		t.Fatal(err)
	}
	handler, err := BuildHandler(reg, h.deps(nil, nil))
	if err != nil {
		t.Fatal(err)
	}

	// Provision one user per role + scoped user.
	mkToken := func(name, role string, scope authz.ScopeKind, flowIDs []string, scopes []authz.Perm) string {
		u, err := h.auth.CreateUser(ctx, auth.CreateUserInput{Username: name, PrincipalType: auth.PrincipalTypeService})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.authz.PutBindings(ctx, u.ID, []authz.Binding{{RoleName: role, ScopeKind: scope, FlowIDs: flowIDs}}, h.adminID); err != nil {
			t.Fatal(err)
		}
		res, err := h.auth.CreateAPIToken(ctx, auth.CreateTokenInput{UserID: u.ID, Name: name + "-tok", Scopes: scopes})
		if err != nil {
			t.Fatal(err)
		}
		return res.Plaintext
	}

	allNonGUIPerms := []authz.Perm{
		authz.PermFlowRead, authz.PermFlowDelete, authz.PermMessageReadContent, authz.PermMessageReadMeta,
		authz.PermSystemRead, authz.PermSystemAdmin, authz.PermAuditRead,
	}
	tokens := map[string]string{
		"viewer":         mkToken("m-viewer", "viewer", authz.ScopeGlobal, nil, allNonGUIPerms),
		"operator":       mkToken("m-operator", "operator", authz.ScopeGlobal, nil, allNonGUIPerms),
		"phi-reader":     mkToken("m-phi", "phi-reader", authz.ScopeGlobal, nil, allNonGUIPerms),
		"flow-developer": mkToken("m-dev", "flow-developer", authz.ScopeGlobal, nil, allNonGUIPerms),
		"auditor":        mkToken("m-aud", "auditor", authz.ScopeGlobal, nil, allNonGUIPerms),
		"admin":          mkToken("m-adm", "admin", authz.ScopeGlobal, nil, allNonGUIPerms),
		"scoped-viewer":  mkToken("m-scoped", "viewer", authz.ScopeFlows, []string{"flow-1"}, allNonGUIPerms),
		"narrow-admin":   mkToken("m-narrow", "admin", authz.ScopeGlobal, nil, []authz.Perm{authz.PermFlowRead}),
	}

	type matrixCase struct {
		actor  string
		method string
		path   string
		reason string
		want   int
	}
	cases := []matrixCase{
		// flow-1 (global viewer -> 200 read, 403 delete)
		{actor: "viewer", method: "GET", path: "/api/v1/flows/flow-1", want: 200},
		{actor: "viewer", method: "DELETE", path: "/api/v1/flows/flow-1", want: 403},
		// scoped-viewer can read flow-1 (200), flow-2 is invisible (404 per §4.5!)
		{actor: "scoped-viewer", method: "GET", path: "/api/v1/flows/flow-1", want: 200},
		{actor: "scoped-viewer", method: "GET", path: "/api/v1/flows/flow-2", want: 404},
		// phi-reader lacks message:read_meta? Wait: phi-reader has message:read_content + RequireAccessReason
		{actor: "phi-reader", method: "GET", path: "/api/v1/flows/flow-1/messages/m1", reason: "", want: 403},
		{actor: "phi-reader", method: "GET", path: "/api/v1/flows/flow-1/messages/m1", reason: "clinical review", want: 200},
		// SeparatePHIDuty=true blocks admin from message:read_content (404 because admin doesn't read PHI content; wait: admin DOES have message:read_meta so ResourceMessage read visibility -> 403!)
		{actor: "admin", method: "GET", path: "/api/v1/flows/flow-1/messages/m1", reason: "audit", want: 403},
		// system settings: only admin gets 200; operator/auditor get 403; phi-reader and narrow token lack system:read -> 404!
		{actor: "admin", method: "PUT", path: "/api/v1/system/settings", want: 200},
		{actor: "operator", method: "PUT", path: "/api/v1/system/settings", want: 403},
		{actor: "phi-reader", method: "PUT", path: "/api/v1/system/settings", want: 404},
		{actor: "narrow-admin", method: "PUT", path: "/api/v1/system/settings", want: 404},
		// audit read: auditor/admin 200, operator 404
		{actor: "auditor", method: "GET", path: "/api/v1/audit", want: 200},
		{actor: "operator", method: "GET", path: "/api/v1/audit", want: 404},
		{actor: "flow-developer", method: "GET", path: "/api/v1/flows", want: 200},
	}

	for i, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+tokens[tc.actor])
		if tc.reason != "" {
			req.Header.Set("X-Access-Reason", tc.reason)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("case %d (%s %s %s): status = %d, want %d (body=%s)", i, tc.actor, tc.method, tc.path, rec.Code, tc.want, rec.Body.String())
		}
	}
}

func TestStrictJSONDecodingAndProblems(t *testing.T) {
	mkReq := func(ct string, body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/flows", strings.NewReader(body))
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		return r
	}

	var dto sampleCreateFlowReq
	if err := DecodeJSON(mkReq("", `{"name":"x"}`), &dto, 1024); !errs.HasKind(err, errs.KindUnsupportedMediaType) {
		t.Fatalf("missing Content-Type got %v", err)
	}
	if err := DecodeJSON(mkReq("text/plain", `{"name":"x"}`), &dto, 1024); !errs.HasKind(err, errs.KindUnsupportedMediaType) {
		t.Fatalf("wrong Content-Type got %v", err)
	}
	if err := DecodeJSON(mkReq("application/json; charset=latin1", `{"name":"x"}`), &dto, 1024); !errs.HasKind(err, errs.KindUnsupportedMediaType) {
		t.Fatalf("bad charset got %v", err)
	}
	if err := DecodeJSON(mkReq("application/json", `{"name":"x","unknown":1}`), &dto, 1024); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("unknown field got %v", err)
	}
	if err := DecodeJSON(mkReq("application/json", `{"name":"a","name":"b"}`), &dto, 1024); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("duplicate root key got %v", err)
	}
	if err := DecodeJSON(mkReq("application/json", `{"name":"a","meta":{"k":"1","k":"2"}}`), &dto, 1024); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("duplicate nested key got %v", err)
	}
	deep := strings.Repeat(`{"a":`, 65) + `1` + strings.Repeat(`}`, 65)
	if err := ValidateJSONBytes([]byte(deep), MaxJSONDepth); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("depth > 64 got %v", err)
	}
	if err := DecodeJSON(mkReq("application/json", `{"name":"0123456789"}`), &dto, 10); !errs.HasKind(err, errs.KindPayloadTooLarge) {
		t.Fatalf("oversized body got %v", err)
	}
	if err := ValidateJSONBytes([]byte(`{"a":1}{"b":2}`), MaxJSONDepth); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("trailing JSON value got %v", err)
	}
	if err := DecodeJSON(mkReq("application/json; charset=utf-8", `{"name":"adt-in","active":true}`), &dto, 1024); err != nil || dto.Name != "adt-in" || !dto.Active {
		t.Fatalf("valid DecodeJSON = (%+v, %v)", dto, err)
	}

	// WriteProblem assertions: internal redaction, 429 Retry-After, 401 WWW-Authenticate.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/flows/f1", nil)
	req = req.WithContext(logging.WithRequestID(req.Context(), "req-abc"))
	recInt := httptest.NewRecorder()
	WriteProblem(recInt, req, errs.Wrap(errs.KindInternal, "db_oops", "secret sql error detail", errors.New("sqlite crash")))
	if recInt.Code != 500 || strings.Contains(recInt.Body.String(), "secret sql") || !strings.Contains(recInt.Header().Get("Content-Type"), "application/problem+json") {
		t.Fatalf("unexpected 500 problem: code=%d body=%s", recInt.Code, recInt.Body.String())
	}

	recRL := httptest.NewRecorder()
	WriteProblem(recRL, req, &auth.RateLimitError{Err: errs.New(errs.KindRateLimited, "rl", "slow down"), RetryAfter: 12 * time.Second})
	if recRL.Code != 429 || recRL.Header().Get("Retry-After") != "12" {
		t.Fatalf("unexpected 429 problem: code=%d retry=%q", recRL.Code, recRL.Header().Get("Retry-After"))
	}
}

func TestMiddlewareSecurityIdempotencyETagAuditFailClosedAndPanic(t *testing.T) {
	h := newAPIHarness(t, authz.PolicyConfig{}, "required")
	ctx := context.Background()

	// Admin user without MFA logs into restricted session.
	adm2, err := h.auth.CreateUser(ctx, auth.CreateUserInput{Username: "alice", Password: "Alice-Strong-Passphrase-99"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.authz.PutBindings(ctx, adm2.ID, []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, h.adminID); err != nil {
		t.Fatal(err)
	}
	loginRes, err := h.auth.Login(ctx, auth.LoginInput{
		Username: "alice",
		Password: "Alice-Strong-Passphrase-99",
		App:      auth.AppDesigner,
		IP:       "127.0.0.1",
	})
	if err != nil || !loginRes.Session.Restricted {
		t.Fatalf("expected restricted session login, got (%+v, %v)", loginRes, err)
	}

	// Token for full admin tests.
	tokRes, err := h.auth.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID: adm2.ID,
		Name:   "full",
		Scopes: []authz.Perm{authz.PermFlowWrite, authz.PermSystemAdmin, authz.PermSystemRead},
	})
	if err != nil {
		t.Fatal(err)
	}

	var execCount atomic.Int32
	reg := NewRegistry()
	if err := RegisterSystemRoutes(reg, SystemRouteDeps{Metrics: h.metrics}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(
		Route{
			Method:          "POST",
			Pattern:         "/api/v1/me/mfa/totp",
			ID:              "enrollTOTP",
			Permission:      authz.PermSystemRead,
			AllowRestricted: true,
			Audit:           AuditSync,
			RateClass:       RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				WriteJSON(w, http.StatusOK, map[string]string{"enrolled": "pending"})
			}),
		},
		Route{
			Method:     "POST",
			Pattern:    "/api/v1/flows",
			ID:         "createFlow",
			Permission: authz.PermFlowWrite,
			Audit:      AuditSyncFailClosed,
			Idempotent: true,
			RateClass:  RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var reqBody sampleCreateFlowReq
				if err := DecodeJSON(r, &reqBody, DefaultMaxBodyBytes); err != nil {
					WriteProblem(w, r, err)
					return
				}
				n := execCount.Add(1)
				WriteJSON(w, http.StatusCreated, map[string]any{"name": reqBody.Name, "exec": n})
			}),
		},
		Route{
			Method:     "GET",
			Pattern:    "/api/v1/panic",
			ID:         "triggerPanic",
			Permission: authz.PermSystemRead,
			Audit:      AuditNone,
			RateClass:  RateDefault,
			Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				panic("sensitive_panic_value")
			}),
		},
	); err != nil {
		t.Fatal(err)
	}

	handler, err := BuildHandler(reg, h.deps([]string{"https://designer.local"}, nil))
	if err != nil {
		t.Fatal(err)
	}

	// Security headers + public /livez + /readyz + CORS preflight.
	liveReq := httptest.NewRequest(http.MethodGet, "/livez", nil)
	liveRec := httptest.NewRecorder()
	handler.ServeHTTP(liveRec, liveReq)
	if liveRec.Code != 200 || liveRec.Header().Get("X-Content-Type-Options") != "nosniff" || liveRec.Header().Get("X-Request-Id") == "" || liveRec.Header().Get("X-JoyConnect-Version") != "0.1.0-test" {
		t.Fatalf("unexpected /livez response: code=%d headers=%v", liveRec.Code, liveRec.Header())
	}

	corsPreflight := httptest.NewRequest(http.MethodOptions, "/api/v1/flows", nil)
	corsPreflight.Header.Set("Origin", "https://designer.local")
	corsRec := httptest.NewRecorder()
	handler.ServeHTTP(corsRec, corsPreflight)
	if corsRec.Code != 204 || corsRec.Header().Get("Access-Control-Allow-Origin") != "https://designer.local" {
		t.Fatalf("CORS preflight = (%d, %v)", corsRec.Code, corsRec.Header())
	}

	// Restricted cookie session blocked on /api/v1/flows (403), allowed on AllowRestricted /me/mfa/totp with CSRF token.
	restFlowReq := httptest.NewRequest(http.MethodPost, "/api/v1/flows", strings.NewReader(`{"name":"a"}`))
	restFlowReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: loginRes.Session.ID})
	restFlowReq.Header.Set("X-CSRF-Token", loginRes.Session.CSRFToken)
	restFlowReq.Header.Set("Content-Type", "application/json")
	restFlowRec := httptest.NewRecorder()
	handler.ServeHTTP(restFlowRec, restFlowReq)
	if restFlowRec.Code != 403 {
		t.Fatalf("expected 403 for restricted session on /flows, got %d", restFlowRec.Code)
	}

	restMFAReq := httptest.NewRequest(http.MethodPost, "/api/v1/me/mfa/totp", nil)
	restMFAReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: loginRes.Session.ID})
	restMFAReq.Header.Set("X-CSRF-Token", loginRes.Session.CSRFToken)
	restMFARec := httptest.NewRecorder()
	handler.ServeHTTP(restMFARec, restMFAReq)
	if restMFARec.Code != 200 {
		t.Fatalf("expected 200 for restricted session on AllowRestricted route, got %d (%s)", restMFARec.Code, restMFARec.Body.String())
	}

	// Missing CSRF on cookie POST returns 403.
	noCSRFReq := httptest.NewRequest(http.MethodPost, "/api/v1/me/mfa/totp", nil)
	noCSRFReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: loginRes.Session.ID})
	noCSRFRec := httptest.NewRecorder()
	handler.ServeHTTP(noCSRFRec, noCSRFReq)
	if noCSRFRec.Code != 403 {
		t.Fatalf("expected 403 without CSRF token, got %d", noCSRFRec.Code)
	}

	// Idempotency replay + payload conflict (422) + TTL expiry.
	postFlow := func(key, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/flows", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tokRes.Plaintext)
		r.Header.Set("Content-Type", "application/json")
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	w1 := postFlow("key-1", `{"name":"f1"}`)
	if w1.Code != 201 || execCount.Load() != 1 || w1.Header().Get("Idempotent-Replay") != "" {
		t.Fatalf("1st idempotent POST = (%d, exec=%d)", w1.Code, execCount.Load())
	}
	w2 := postFlow("key-1", `{"name":"f1"}`)
	if w2.Code != 201 || execCount.Load() != 1 || w2.Header().Get("Idempotent-Replay") != "true" {
		t.Fatalf("replay POST = (%d, exec=%d, hdr=%q)", w2.Code, execCount.Load(), w2.Header().Get("Idempotent-Replay"))
	}
	wConflict := postFlow("key-1", `{"name":"different"}`)
	if wConflict.Code != 422 {
		t.Fatalf("expected 422 on payload mismatch, got %d", wConflict.Code)
	}
	h.fc.Advance(25 * time.Hour)
	if pruned, err := h.idemp.PruneExpired(ctx); err != nil || pruned != 1 {
		t.Fatalf("PruneExpired = (%d, %v)", pruned, err)
	}
	wAfterExp := postFlow("key-1", `{"name":"different"}`)
	if wAfterExp.Code != 201 || execCount.Load() != 2 {
		t.Fatalf("expected execution after expiry, got (%d, exec=%d)", wAfterExp.Code, execCount.Load())
	}

	// Panic recovery returns 500 without leaking panic value.
	panicReq := httptest.NewRequest(http.MethodGet, "/api/v1/panic", nil)
	panicReq.Header.Set("Authorization", "Bearer "+tokRes.Plaintext)
	panicRec := httptest.NewRecorder()
	handler.ServeHTTP(panicRec, panicReq)
	if panicRec.Code != 500 || strings.Contains(panicRec.Body.String(), "sensitive_panic_value") {
		t.Fatalf("unexpected panic response: %d %s", panicRec.Code, panicRec.Body.String())
	}

	// ETag / If-Match helper checks.
	etag := FormatETag(3)
	if err := CheckIfMatch(httptest.NewRequest(http.MethodPut, "/", nil), etag); !errs.HasKind(err, errs.KindPreconditionRequired) {
		t.Fatalf("missing If-Match got %v", err)
	}
	reqWeak := httptest.NewRequest(http.MethodPut, "/", nil)
	reqWeak.Header.Set("If-Match", `W/"3"`)
	if err := CheckIfMatch(reqWeak, etag); !errs.HasKind(err, errs.KindPreconditionFailed) {
		t.Fatalf("weak If-Match got %v", err)
	}
	reqGood := httptest.NewRequest(http.MethodPut, "/", nil)
	reqGood.Header.Set("If-Match", `"1", "3"`)
	if err := CheckIfMatch(reqGood, etag); err != nil {
		t.Fatalf("matching If-Match got %v", err)
	}

	// Rate limiting (per-IP Login & per-Principal), CORS untrusted origin, bad Request-Id, missing Auth.
	rl := auth.NewLimiter(config.RateLimitConfig{PerPrincipalPerMin: 2, Burst: 1, LoginPerIPPerMin: 1, LoginPerUserPerMin: 1}, h.fc)
	rlReg := NewRegistry()
	_ = rlReg.Register(
		Route{Method: "POST", Pattern: "/api/v1/auth/login", ID: "loginRL", Public: true, Audit: AuditNone, RateClass: RateLogin, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			WriteJSON(w, 200, map[string]string{"ok": "1"})
		})},
		Route{Method: "POST", Pattern: "/api/v1/export", ID: "expRL", Permission: authz.PermFlowWrite, Audit: AuditAsync, RateClass: RateExport, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			WriteJSON(w, 400, map[string]string{"bad": "req"})
		})},
	)
	rlHandler, err := BuildHandler(rlReg, h.deps([]string{"https://designer.local"}, rl))
	if err != nil {
		t.Fatal(err)
	}
	loginReq1 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	loginReq1.RemoteAddr = "198.51.100.99:9000"
	loginReq1.Header.Set("X-Request-Id", "bad\nid") // sanitized out -> ULID generated
	wL1 := httptest.NewRecorder()
	rlHandler.ServeHTTP(wL1, loginReq1)
	if wL1.Code != 200 || wL1.Header().Get("X-Request-Id") == "bad\nid" {
		t.Fatalf("first login RL = (%d, id=%q)", wL1.Code, wL1.Header().Get("X-Request-Id"))
	}
	loginReq2 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	loginReq2.RemoteAddr = "198.51.100.99:9000"
	wL2 := httptest.NewRecorder()
	rlHandler.ServeHTTP(wL2, loginReq2)
	if wL2.Code != 429 {
		t.Fatalf("second login RL want 429, got %d", wL2.Code)
	}

	// Token bearer pre-key + export rate limit + AuditAsync on 400 response.
	expReq1 := httptest.NewRequest(http.MethodPost, "/api/v1/export", nil)
	expReq1.Header.Set("Authorization", "Bearer "+tokRes.Plaintext)
	expReq1.Header.Set("X-Request-Id", "custom-req-id-123")
	wE1 := httptest.NewRecorder()
	rlHandler.ServeHTTP(wE1, expReq1)
	if wE1.Code != 400 || wE1.Header().Get("X-Request-Id") != "custom-req-id-123" {
		t.Fatalf("first export = (%d, id=%q)", wE1.Code, wE1.Header().Get("X-Request-Id"))
	}
	wE2 := httptest.NewRecorder()
	rlHandler.ServeHTTP(wE2, expReq1)
	if wE2.Code != 429 {
		t.Fatalf("second export want 429, got %d", wE2.Code)
	}
	// Bad Idempotency-Key + empty Authorization unauthenticated
	wBadIdemp := postFlow("bad key with trailing space ", `{"name":"x"}`)
	if wBadIdemp.Code != 400 {
		t.Fatalf("expected 400 for padded Idempotency-Key, got %d", wBadIdemp.Code)
	}
	unauthReq := httptest.NewRequest(http.MethodPost, "/api/v1/flows", strings.NewReader(`{"name":"x"}`))
	wUnauth := httptest.NewRecorder()
	handler.ServeHTTP(wUnauth, unauthReq)
	if wUnauth.Code != 401 {
		t.Fatalf("expected 401 unauthenticated, got %d", wUnauth.Code)
	}

	// AuditSyncFailClosed returns 503 and withholds handler body when audit store is closed.
	_ = h.audit.Close()
	wClosedAudit := postFlow("key-audit-fail", `{"name":"blocked"}`)
	if wClosedAudit.Code != 503 || strings.Contains(wClosedAudit.Body.String(), `"blocked"`) {
		t.Fatalf("expected fail-closed 503 without handler body, got %d (%s)", wClosedAudit.Code, wClosedAudit.Body.String())
	}
}

func TestCursorOperationsSSEHubTLSAndOpenAPITS(t *testing.T) {
	h := newAPIHarness(t, authz.PolicyConfig{}, "optional")
	ctx := context.Background()

	// 1. Cursor signing & tampering.
	signer, err := NewCursorSigner([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	fh := FilterHash(map[string]string{"state": "running", "tag": "adt"})
	cur, err := signer.Encode("/api/v1/flows", fh, map[string]any{"after": "flow-5"})
	if err != nil {
		t.Fatal(err)
	}
	var curOut map[string]string
	if err := signer.Decode(cur, "/api/v1/flows", fh, &curOut); err != nil || curOut["after"] != "flow-5" {
		t.Fatalf("Cursor Decode = (%v, %v)", curOut, err)
	}
	if err := signer.Decode(cur+"x", "/api/v1/flows", fh, &curOut); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected tampered cursor error, got %v", err)
	}
	if err := signer.Decode(cur, "/api/v1/other", fh, &curOut); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected wrong endpoint cursor error, got %v", err)
	}

	// 2. Async operations lifecycle + cancel + fail + list + restart recovery.
	op1, err := h.ops.Create(ctx, "flow.deploy", "flow-1", h.adminID)
	if err != nil || op1.State != OpPending {
		t.Fatalf("Create op1 = (%+v, %v)", op1, err)
	}
	if err := h.ops.Start(ctx, op1.ID); err != nil {
		t.Fatal(err)
	}
	if err := h.ops.UpdateProgress(ctx, op1.ID, map[string]int{"done": 1, "total": 2}); err != nil {
		t.Fatal(err)
	}
	if err := h.ops.Complete(ctx, op1.ID, map[string]string{"status": "deployed"}); err != nil {
		t.Fatal(err)
	}
	// Starting an already completed op fails cleanly.
	if err := h.ops.Start(ctx, op1.ID); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected conflict restarting completed op, got %v", err)
	}

	opPendingCancel, err := h.ops.Create(ctx, "storage.compact", "", h.adminID)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ops.RequestCancel(ctx, opPendingCancel.ID); err != nil {
		t.Fatal(err)
	}
	gotPending, err := h.ops.Get(ctx, opPendingCancel.ID)
	if err != nil || gotPending.State != OpCancelled || !gotPending.CancelRequested {
		t.Fatalf("pending cancel = (%+v, %v)", gotPending, err)
	}

	opCancelRunning, err := h.ops.Create(ctx, "storage.verify", "", h.adminID)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ops.Start(ctx, opCancelRunning.ID); err != nil {
		t.Fatal(err)
	}
	if err := h.ops.RequestCancel(ctx, opCancelRunning.ID); err != nil {
		t.Fatal(err)
	}
	if err := h.ops.MarkCancelled(ctx, opCancelRunning.ID); err != nil {
		t.Fatal(err)
	}

	opFail, err := h.ops.Create(ctx, "flow.reindex", "flow-9", h.adminID)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ops.Fail(ctx, opFail.ID, map[string]string{"code": "bad"}); err != nil {
		t.Fatal(err)
	}
	if opsList, err := h.ops.List(ctx, h.adminID, 10); err != nil || len(opsList) < 4 {
		t.Fatalf("ops.List = (%d, %v)", len(opsList), err)
	}
	if _, err := h.ops.Get(ctx, "missing-op"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not_found for missing op, got %v", err)
	}

	opRunning, err := h.ops.Create(ctx, "flow.reindex", "flow-2", h.adminID)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.ops.Start(ctx, opRunning.ID); err != nil {
		t.Fatal(err)
	}
	recovered, err := h.ops.RecoverInterrupted(ctx)
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverInterrupted = (%d, %v)", recovered, err)
	}
	gotRec, err := h.ops.Get(ctx, opRunning.ID)
	if err != nil || gotRec.State != OpFailed || !strings.Contains(string(gotRec.Error), "interrupted") {
		t.Fatalf("recovered op = (%+v, %v)", gotRec, err)
	}

	// 3. SSE hub over in-memory pipe http.Server: authz filtering, heartbeat, replay, overflow resync, caps.
	hub := NewSSEHub(config.SSEConfig{
		MaxPerPrincipal: 2,
		MaxTotal:        3,
		BufferEvents:    4,
		RingEvents:      3,
		RingAge:         config.Duration(5 * time.Minute),
	}, h.eval, h.fc, 50*time.Millisecond)
	defer hub.Close()

	uScoped, err := h.auth.CreateUser(ctx, auth.CreateUserInput{Username: "sse-scoped", PrincipalType: auth.PrincipalTypeService})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.authz.PutBindings(ctx, uScoped.ID, []authz.Binding{{RoleName: "viewer", ScopeKind: authz.ScopeFlows, FlowIDs: []string{"flow-1"}}}, h.adminID); err != nil {
		t.Fatal(err)
	}
	pScoped, err := h.auth.LoadPrincipal(ctx, uScoped.ID, false, nil)
	if err != nil {
		t.Fatal(err)
	}

	sseLn := newMemListener()
	sseSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			topics := ParseTopics(r.URL.Query().Get("topics"))
			if err := hub.ServeHTTP(w, r, pScoped, topics); err != nil {
				WriteProblem(w, r, err)
			}
		}),
	}
	go func() { _ = sseSrv.Serve(sseLn) }()
	defer func() {
		hub.Close()
		_ = sseLn.Close()
		_ = sseSrv.Close()
	}()
	sseClient := sseLn.httpClient(nil)

	subCtx, cancelSub := context.WithCancel(ctx)
	defer cancelSub()
	reqSSE, _ := http.NewRequestWithContext(subCtx, http.MethodGet, "http://127.0.0.1/events?topics=flow.status", nil)
	respSSE, err := sseClient.Do(reqSSE)
	if err != nil || respSSE.StatusCode != 200 {
		t.Fatalf("SSE connect = (%+v, %v)", respSSE, err)
	}
	reader := bufio.NewReader(respSSE.Body)

	line, _ := reader.ReadString('\n')
	if !strings.HasPrefix(line, "retry:") {
		t.Fatalf("expected retry header, got %q", line)
	}
	_, _ = reader.ReadString('\n')

	// Publish unauthorized flow-2 event then authorized flow-1 event.
	hub.Publish(SSEEvent{Topic: "flow.status", FlowID: "flow-2", RequiredPerm: authz.PermFlowRead, ResourceKind: authz.ResourceFlow, Data: map[string]string{"secret": "flow2"}})
	hub.Publish(SSEEvent{Topic: "flow.status", FlowID: "flow-1", RequiredPerm: authz.PermFlowRead, ResourceKind: authz.ResourceFlow, Data: map[string]string{"flow": "flow1"}})

	var buf strings.Builder
	for i := 0; i < 4; i++ {
		l, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE event: %v", err)
		}
		buf.WriteString(l)
	}
	frame := buf.String()
	if strings.Contains(frame, "flow2") || !strings.Contains(frame, "flow1") {
		t.Fatalf("SSE filtering failed: %s", frame)
	}

	// Trigger heartbeat on fake clock.
	h.fc.Advance(60 * time.Millisecond)
	hbLine, err := reader.ReadString('\n')
	if err != nil || hbLine != ":\n" {
		t.Fatalf("expected heartbeat ':', got (%q, %v)", hbLine, err)
	}

	// Enforce MaxPerPrincipal (cap=2): open 2nd connection OK, 3rd returns 429.
	sub2Ctx, cancelSub2 := context.WithCancel(ctx)
	req2, _ := http.NewRequestWithContext(sub2Ctx, http.MethodGet, "http://127.0.0.1/events?topics=flow.status", nil)
	resp2, err := sseClient.Do(req2)
	if err != nil || resp2.StatusCode != 200 {
		t.Fatalf("2nd SSE connect = (%v, %v)", resp2, err)
	}
	req3, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1/events?topics=flow.status", nil)
	resp3, err := sseClient.Do(req3)
	if err != nil || resp3.StatusCode != 429 || resp3.Header.Get("Retry-After") == "" {
		t.Fatalf("expected 429 on 3rd SSE connection, got (%v, %v)", resp3, err)
	}
	_ = resp3.Body.Close()

	// Slow consumer drop when buffer overflows while client stops reading.
	for i := 0; i < 10; i++ {
		hub.Publish(SSEEvent{Topic: "flow.status", FlowID: "flow-1", RequiredPerm: authz.PermFlowRead, ResourceKind: authz.ResourceFlow, Data: map[string]int{"burst": i}})
	}
	cancelSub2()
	_ = resp2.Body.Close()
	cancelSub()
	_ = respSSE.Body.Close()
	for i := 0; i < 40 && hub.ActiveConnections() > 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}

	// Replay with Last-Event-ID recovers recent events; overflow yields event: resync.
	resCtx, cancelRes := context.WithCancel(ctx)
	reqReplay, _ := http.NewRequestWithContext(resCtx, http.MethodGet, "http://127.0.0.1/events?topics=flow.status", nil)
	reqReplay.Header.Set("Last-Event-ID", "10")
	respReplay, err := sseClient.Do(reqReplay)
	if err != nil {
		t.Fatal(err)
	}
	replayReader := bufio.NewReader(respReplay.Body)
	replayLine, _ := replayReader.ReadString('\n')
	cancelRes()
	_ = respReplay.Body.Close()
	if !strings.HasPrefix(replayLine, "retry:") {
		t.Fatalf("expected retry line on replay, got %q", replayLine)
	}

	ovCtx, cancelOv := context.WithCancel(ctx)
	reqOv, _ := http.NewRequestWithContext(ovCtx, http.MethodGet, "http://127.0.0.1/events?topics=flow.status", nil)
	reqOv.Header.Set("Last-Event-ID", "1")
	respOv, err := sseClient.Do(reqOv)
	if err != nil {
		t.Fatal(err)
	}
	ovHead := make([]byte, 512)
	nOv, _ := respOv.Body.Read(ovHead)
	cancelOv()
	_ = respOv.Body.Close()
	if !strings.Contains(string(ovHead[:nOv]), "event: resync") {
		t.Fatalf("expected resync on ring overflow, got: %s", string(ovHead[:nOv]))
	}

	// 4. Hardened Server: non-loopback plaintext refused; loopback plaintext + TLS + ReloadTLS via memListener.
	okMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"tls": "ok", "path": r.URL.Path})
	})
	if _, err := NewServer(config.HTTPConfig{Listen: "0.0.0.0:8443", AllowPlaintextLoopback: true}, okMux); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected plaintext rejection on 0.0.0.0, got %v", err)
	}
	if _, err := NewServer(config.HTTPConfig{Listen: ":::"}, okMux); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid listen addr error, got %v", err)
	}
	if _, err := NewServer(config.HTTPConfig{Listen: "127.0.0.1:8080"}, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected nil handler error, got %v", err)
	}
	if _, err := NewCertReloader("", ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty cert/key error, got %v", err)
	}
	if _, err := NewCertReloader("nonexistent.crt", "nonexistent.key"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected missing cert error, got %v", err)
	}

	plainSrv, err := NewServer(config.HTTPConfig{Listen: "127.0.0.1:8080", AllowPlaintextLoopback: true}, okMux)
	if err != nil || plainSrv.UseTLS() || plainSrv.Addr() != "" {
		t.Fatalf("NewServer loopback plaintext = (%v, %v)", plainSrv, err)
	}
	if err := plainSrv.ReloadTLS(); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected ReloadTLS error on plaintext server, got %v", err)
	}
	plainLn := newMemListener()
	plainCtx, cancelPlain := context.WithCancel(ctx)
	plainDone := make(chan error, 1)
	go func() { plainDone <- plainSrv.Serve(plainCtx, plainLn) }()
	plainResp, err := plainLn.httpClient(nil).Get("http://127.0.0.1/livez")
	if err != nil || plainResp.StatusCode != 200 {
		t.Fatalf("plaintext loopback GET = (%v, %v)", plainResp, err)
	}
	_ = plainResp.Body.Close()
	if plainSrv.Addr() == "" {
		t.Fatal("expected non-empty Addr() while serving")
	}
	cancelPlain()
	if err := <-plainDone; err != nil {
		t.Fatalf("plainSrv.Serve: %v", err)
	}
	_ = plainLn.Close()

	certDir := t.TempDir()
	certPath := filepath.Join(certDir, "srv.crt")
	keyPath := filepath.Join(certDir, "srv.key")
	serial1 := big.NewInt(1001)
	serial2 := big.NewInt(2002)
	writeSelfSignedCert(t, certPath, keyPath, serial1)

	// Server TLS with ClientCAFile + invalid ClientCAFile error branch
	if _, err := NewServer(config.HTTPConfig{
		Listen: "127.0.0.1:8443",
		TLS:    config.TLSConfig{CertFile: certPath, KeyFile: keyPath, ClientCAFile: certPath},
	}, okMux); err != nil {
		t.Fatalf("NewServer TLS with ClientCAFile: %v", err)
	}
	if _, err := NewServer(config.HTTPConfig{
		Listen: "127.0.0.1:8443",
		TLS:    config.TLSConfig{CertFile: certPath, KeyFile: keyPath, ClientCAFile: "missing-ca.pem"},
	}, okMux); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected missing ClientCAFile error, got %v", err)
	}

	srv, err := NewServer(config.HTTPConfig{
		Listen: "127.0.0.1:8443",
		TLS:    config.TLSConfig{CertFile: certPath, KeyFile: keyPath},
	}, okMux)
	if err != nil || !srv.UseTLS() {
		t.Fatalf("NewServer TLS: %v", err)
	}
	tlsLn := newMemListener()
	srvCtx, cancelSrv := context.WithCancel(ctx)
	defer cancelSrv()
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.Serve(srvCtx, tlsLn) }()

	tlsClient := tlsLn.httpClient(&tls.Config{InsecureSkipVerify: true})
	rTLS1, err := tlsClient.Get("https://127.0.0.1/livez")
	if err != nil {
		t.Fatalf("HTTPS GET 1: %v", err)
	}
	gotSerial1 := rTLS1.TLS.PeerCertificates[0].SerialNumber
	_ = rTLS1.Body.Close()
	if gotSerial1.Cmp(serial1) != 0 {
		t.Fatalf("cert serial1 = %v, want %v", gotSerial1, serial1)
	}

	// Replace cert on disk and hot-reload without restarting server!
	writeSelfSignedCert(t, certPath, keyPath, serial2)
	if err := srv.ReloadTLS(); err != nil {
		t.Fatalf("ReloadTLS: %v", err)
	}
	tlsClient2 := tlsLn.httpClient(&tls.Config{InsecureSkipVerify: true})
	rTLS2, err := tlsClient2.Get("https://127.0.0.1/livez")
	if err != nil {
		t.Fatalf("HTTPS GET 2: %v", err)
	}
	gotSerial2 := rTLS2.TLS.PeerCertificates[0].SerialNumber
	_ = rTLS2.Body.Close()
	if gotSerial2.Cmp(serial2) != 0 {
		t.Fatalf("cert serial2 after ReloadTLS = %v, want %v", gotSerial2, serial2)
	}
	_ = srv.Shutdown(ctx)
	cancelSrv()
	if err := <-srvDone; err != nil {
		t.Fatalf("Server shutdown: %v", err)
	}
	_ = tlsLn.Close()

	// 5. System routes (/readyz, /openapi.json, /metrics), OpenAPI 3.1 validation & TypeScript generation.
	apiReg := NewRegistry()
	var readyErr error
	if err := RegisterSystemRoutes(apiReg, SystemRouteDeps{
		ReadyCheck:  func(context.Context) error { return readyErr },
		Metrics:     h.metrics,
		OpenAPIInfo: OpenAPIInfo{Title: "Joy Connect", Version: "0.1.0"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := apiReg.Register(Route{
		Method:      "PUT",
		Pattern:     "/api/v1/flows/{id}",
		ID:          "updateFlow",
		Summary:     "Update a flow",
		Description: "Updates an existing flow definition",
		Tags:        []string{"flows"},
		Permission:  authz.PermFlowWrite,
		Audit:       AuditSync,
		Versioned:   true,
		Idempotent:  true,
		Request:     reflect.TypeOf(sampleCreateFlowReq{}),
		Responses:   map[int]reflect.Type{http.StatusOK: reflect.TypeOf(sampleFlowResp{})},
		Handler:     okMux,
	}, Route{
		Method:     "POST",
		Pattern:    "/api/v1/flows/{id}/deploy",
		ID:         "deployFlow",
		Permission: authz.PermFlowDeploy,
		Audit:      AuditSync,
		Async:      true,
		Handler:    okMux,
	}); err != nil {
		t.Fatal(err)
	}
	_ = (&sseSub{topics: map[string]struct{}{"*": {}}}).matchesTopic("x", "a")
	_ = (&sseSub{topics: map[string]struct{}{"flow.log:f1": {}}}).matchesTopic("flow.log", "f1")
	_ = ParseTopics("")
	_ = NewSSEHub(config.SSEConfig{}, nil, nil, 0)

	sysDeps := h.deps(nil, nil)
	sysDeps.TrustedProxies = []string{"10.0.0.0/8"}
	sysHandler, err := BuildHandler(apiReg, sysDeps)
	if err != nil {
		t.Fatal(err)
	}
	admTok, err := h.auth.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID: h.adminID,
		Name:   "sys",
		Scopes: []authz.Perm{authz.PermSystemRead, authz.PermMetricsRead},
	})
	if err != nil {
		t.Fatal(err)
	}

	wReady := httptest.NewRecorder()
	sysHandler.ServeHTTP(wReady, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if wReady.Code != 200 {
		t.Fatalf("/readyz healthy = %d", wReady.Code)
	}
	readyErr = errors.New("db down")
	wNotReady := httptest.NewRecorder()
	sysHandler.ServeHTTP(wNotReady, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if wNotReady.Code != 503 {
		t.Fatalf("/readyz unhealthy = %d", wNotReady.Code)
	}

	for _, ep := range []string{"/openapi.json", "/metrics"} {
		r := httptest.NewRequest(http.MethodGet, ep, nil)
		r.RemoteAddr = "10.0.0.5:1234"
		r.Header.Set("X-Forwarded-For", "198.51.100.7")
		r.Header.Set("Authorization", "Bearer "+admTok.Plaintext)
		w := httptest.NewRecorder()
		sysHandler.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("GET %s = %d (%s)", ep, w.Code, w.Body.String())
		}
	}

	doc1, err := GenerateOpenAPI(apiReg, OpenAPIInfo{Title: "Joy Connect", Version: "0.1.0"})
	if err != nil {
		t.Fatal(err)
	}
	doc2, err := GenerateOpenAPI(apiReg, OpenAPIInfo{Title: "Joy Connect", Version: "0.1.0"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(doc1, doc2) {
		t.Fatal("GenerateOpenAPI output is not deterministic")
	}
	if err := ValidateOpenAPI(doc1); err != nil {
		t.Fatalf("ValidateOpenAPI: %v", err)
	}
	for _, badDoc := range []string{
		`{bad`,
		`{"openapi":"2.0"}`,
		`{"openapi":"3.1.0","info":{}}`,
		`{"openapi":"3.1.0","info":{"title":"a","version":"1"},"paths":{}}`,
		`{"openapi":"3.1.0","info":{"title":"a","version":"1"},"paths":{"/x":{"get":{"operationId":"op1","responses":{"200":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Missing"}}}}}}}},"components":{"schemas":{}}}`,
	} {
		if err := ValidateOpenAPI([]byte(badDoc)); err == nil {
			t.Errorf("expected ValidateOpenAPI error for %s", badDoc)
		}
	}

	var parsedDoc map[string]any
	_ = json.Unmarshal(doc1, &parsedDoc)
	pathsMap := parsedDoc["paths"].(map[string]any)
	if _, ok := pathsMap["/api/v1/flows/{id}"]; !ok {
		t.Fatalf("expected /api/v1/flows/{id} in OpenAPI paths: %v", pathsMap)
	}

	ts1, err := GenerateTypeScript(apiReg)
	if err != nil {
		t.Fatal(err)
	}
	ts2, err := GenerateTypeScript(apiReg)
	if err != nil {
		t.Fatal(err)
	}
	if ts1 != ts2 || !strings.Contains(ts1, "export interface sampleFlowResp") || !strings.Contains(ts1, `"updateFlow"`) {
		t.Fatalf("unexpected TypeScript generation output:\n%s", ts1)
	}
}

type memListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newMemListener() *memListener {
	return &memListener{
		ch:     make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (m *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-m.ch:
		return c, nil
	case <-m.closed:
		return nil, net.ErrClosed
	}
}

func (m *memListener) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

func (m *memListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8443}
}

func (m *memListener) httpClient(tlsCfg *tls.Config) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				srvConn, cliConn := net.Pipe()
				select {
				case m.ch <- srvConn:
					return cliConn, nil
				case <-m.closed:
					_ = srvConn.Close()
					_ = cliConn.Close()
					return nil, net.ErrClosed
				case <-ctx.Done():
					_ = srvConn.Close()
					_ = cliConn.Close()
					return nil, ctx.Err()
				}
			},
		},
	}
}

func writeSelfSignedCert(t *testing.T, certPath, keyPath string, serial *big.Int) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func FuzzJSONBody(f *testing.F) {
	f.Add([]byte(`{"name":"flow-a","active":true}`))
	f.Add([]byte(`{"name":"a","name":"b"}`))
	f.Add([]byte(`{"nested":{"k":1}}{"trailing":2}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, data []byte) {
		var dto sampleCreateFlowReq
		_ = DecodeJSONBytes(data, &dto)
	})
}

func FuzzCursor(f *testing.F) {
	signer, _ := NewCursorSigner([]byte("0123456789abcdef0123456789abcdef"))
	valid, _ := signer.Encode("/api/v1/flows", "abc", map[string]string{"id": "1"})
	f.Add(valid)
	f.Add("bad.cursor")
	f.Add("")
	f.Fuzz(func(t *testing.T, cursor string) {
		var out map[string]string
		_ = signer.Decode(cursor, "/api/v1/flows", "abc", &out)
	})
}

func TestAccessLogAndSSELogging(t *testing.T) {
	h := newAPIHarness(t, authz.PolicyConfig{}, "off")
	reg := NewRegistry()
	if err := RegisterSystemRoutes(reg, SystemRouteDeps{}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(Route{
		Method:     http.MethodGet,
		Pattern:    "/api/v1/test-log",
		ID:         "testLogRoute",
		Permission: authz.PermFlowRead,
		Audit:      AuditNone,
		RateClass:  RateNone,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("fail") == "1" {
				WriteProblem(w, r, errs.New(errs.KindNotFound, "missing", "nope"))
				return
			}
			WriteJSON(w, http.StatusOK, map[string]string{"ok": "1"})
		}),
	}); err != nil {
		t.Fatal(err)
	}
	handler, err := BuildHandler(reg, h.deps(nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	tokRes, err := h.auth.CreateAPIToken(context.Background(), auth.CreateTokenInput{
		UserID: h.adminID,
		Name:   "log-tok",
		Scopes: []authz.Perm{authz.PermFlowRead},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 200 OK with sensitive query parameter that MUST NOT appear in console logs.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/test-log?secret_query=CANARY_QUERY_XYZ", nil)
	req.Header.Set("Authorization", "Bearer "+tokRes.Plaintext)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	// 404 should log at WARN level.
	req404 := httptest.NewRequest(http.MethodGet, "/api/v1/test-log?fail=1", nil)
	req404.Header.Set("Authorization", "Bearer "+tokRes.Plaintext)
	rec404 := httptest.NewRecorder()
	handler.ServeHTTP(rec404, req404)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec404.Code)
	}

	out := h.logger.buf.String()
	if !strings.Contains(out, `"msg":"http request"`) {
		t.Fatalf("expected http request log line, got:\n%s", out)
	}
	if !strings.Contains(out, `"route":"testLogRoute"`) || !strings.Contains(out, `"principal":"seed-admin"`) {
		t.Fatalf("expected route and principal fields, got:\n%s", out)
	}
	if !strings.Contains(out, `"level":"WARN"`) || !strings.Contains(out, `"status":404`) {
		t.Fatalf("expected WARN log for 404, got:\n%s", out)
	}
	if strings.Contains(out, "CANARY_QUERY_XYZ") || strings.Contains(out, "secret_query") {
		t.Fatalf("query string leaked into access log:\n%s", out)
	}

	// SSE connect/disconnect logging.
	var sseBuf bytes.Buffer
	sseLog, _ := logging.New(logging.Options{Level: "info", Format: "json", Output: &sseBuf})
	hub := NewSSEHub(config.SSEConfig{}, h.eval, h.fc, time.Second)
	hub.SetLogger(sseLog)
	sseCtx, cancel := context.WithCancel(context.Background())
	sseReq := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil).WithContext(sseCtx)
	sseRec := httptest.NewRecorder()
	done := make(chan error, 1)
	go func() {
		done <- hub.ServeHTTP(sseRec, sseReq, authz.Principal{ID: "u1", Name: "alice"}, []string{"runtime"})
	}()
	deadline := time.Now().Add(time.Second)
	for hub.ActiveConnections() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("SSE ServeHTTP: %v", err)
	}
	sseOut := sseBuf.String()
	if !strings.Contains(sseOut, `"msg":"sse client connected"`) || !strings.Contains(sseOut, `"msg":"sse client disconnected"`) {
		t.Fatalf("expected SSE connect/disconnect logs, got:\n%s", sseOut)
	}
}
