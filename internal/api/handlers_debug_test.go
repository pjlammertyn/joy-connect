// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/engine"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestDebugSessionRoutesOwnerIsolationAndPrivateSSE(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)

	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "dbg.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	aud, err := audit.Open(ctx, audit.Options{DBPath: filepath.Join(tmp, "aud.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	azStore, _ := authz.NewStore(db, clk, idg)
	_ = azStore.SeedBuiltInRoles(ctx)
	roles, _ := azStore.ListRoles(ctx)
	eval, _ := authz.NewEvaluator(roles, authz.PolicyConfig{})

	var mk secrets.MasterKey
	mk.ID = 1
	copy(mk.Key[:], []byte("0123456789abcdef0123456789abcdef"))
	kr, _ := secrets.NewKeyRing(mk)
	cfg := config.DefaultEngineConfig()
	cfg.Auth.MFA = "optional"
	cfg.API.RateLimit.LoginPerIPPerMin = 100
	cfg.API.RateLimit.LoginPerUserPerMin = 100
	authSvc, err := auth.NewService(auth.Options{
		DB: db, Authz: azStore, KeyRing: kr, Audit: aud,
		Config:         cfg.Auth,
		RateLimit:      cfg.API.RateLimit,
		Clock:          clk,
		IDGen:          idg,
		Argon2Override: &auth.Argon2Params{MemoryKiB: 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32},
	})
	if err != nil {
		t.Fatal(err)
	}

	flStore, _ := flows.NewStore(db, clk, idg, nil)
	liveStore, _ := livestore.New(db, clk, idg)
	lookups := script.NewLookupStore()
	scrEng := script.NewEngine(script.EngineOptions{Lookups: lookups})
	mgr, err := engine.NewManager(engine.Options{Flows: flStore, Live: liveStore, Script: scrEng, Lookups: lookups, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(ctx) })

	idem, _ := NewIdempotencyStore(db, clk, time.Hour)
	mreg, _ := metrics.NewRegistry()
	hub := NewSSEHub(config.SSEConfig{}, eval, clk, 50*time.Millisecond)
	t.Cleanup(hub.Close)

	reg := NewRegistry()
	_ = RegisterSystemRoutes(reg, SystemRouteDeps{Metrics: mreg, OpenAPIInfo: OpenAPIInfo{Title: "D", Version: "1"}})
	_ = RegisterAuthRoutes(reg, AuthRouteDeps{Auth: authSvc, Authz: eval, AuthzStore: azStore, Audit: aud, SSE: hub, Clock: clk, DefaultApp: auth.AppDesigner})
	_ = RegisterFlowRoutes(reg, FlowRouteDeps{Store: flStore, Authz: eval, SSE: hub})
	if err := RegisterRuntimeRoutes(reg, RuntimeRouteDeps{Flows: flStore, Live: liveStore, Engine: mgr, Authz: eval, Audit: aud, SSE: hub}); err != nil {
		t.Fatalf("RegisterRuntimeRoutes: %v", err)
	}

	handler, err := BuildHandler(reg, Dependencies{
		Auth: authSvc, Authz: eval, Audit: aud, Idempotency: idem, Metrics: mreg, Clock: clk, IDGen: idg,
		APIConfig: config.APIConfig{MaxBody: 1 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}

	bootTok, _, _ := authSvc.EnsureBootstrapToken(ctx)
	doRaw := func(cookie, csrf, method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	_ = doRaw("", "", http.MethodPost, "/api/v1/auth/bootstrap", map[string]any{
		"setup_token": bootTok, "username": "admin", "password": "AdminPassword123!",
	})

	login := func(user, pass string) (string, string) {
		rec := doRaw("", "", http.MethodPost, "/api/v1/auth/login", map[string]string{"username": user, "password": pass})
		if rec.Code != http.StatusOK {
			t.Fatalf("login %s = %d %s", user, rec.Code, rec.Body.String())
		}
		var out struct {
			CSRFToken string `json:"csrf_token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		var cookies []string
		for _, c := range rec.Result().Cookies() {
			cookies = append(cookies, c.Name+"="+c.Value)
		}
		return strings.Join(cookies, "; "), out.CSRFToken
	}
	adminCookie, adminCSRF := login("admin", "AdminPassword123!")

	// Create two flow-developer principals to verify session owner isolation (non-admin)
	dev1Res := doRaw(adminCookie, adminCSRF, http.MethodPost, "/api/v1/users", map[string]any{
		"username": "dev1", "principal_type": "user", "password": "Dev1Password123!",
	})
	var dev1User struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(dev1Res.Body.Bytes(), &dev1User)
	_ = doRaw(adminCookie, adminCSRF, http.MethodPut, "/api/v1/users/"+dev1User.ID+"/bindings", map[string]any{
		"bindings": []map[string]any{{"role_name": "flow-developer", "scope_kind": "global"}},
	})

	dev2Res := doRaw(adminCookie, adminCSRF, http.MethodPost, "/api/v1/users", map[string]any{
		"username": "dev2", "principal_type": "user", "password": "Dev2Password123!",
	})
	var dev2User struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(dev2Res.Body.Bytes(), &dev2User)
	_ = doRaw(adminCookie, adminCSRF, http.MethodPut, "/api/v1/users/"+dev2User.ID+"/bindings", map[string]any{
		"bindings": []map[string]any{{"role_name": "flow-developer", "scope_kind": "global"}},
	})

	dev1Cookie, dev1CSRF := login("dev1", "Dev1Password123!")
	dev2Cookie, dev2CSRF := login("dev2", "Dev2Password123!")

	fl, err := flStore.Create(ctx, flows.CreateInput{
		Name:    "http-debug-flow",
		Enabled: true,
		ActorID: dev1User.ID,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in1", Kind: flows.NodeInput, Type: "mllp-listener", InboundType: "hl7v2", OutboundType: "hl7v2"},
				{
					ID:           "tr1",
					Kind:         flows.NodeInternal,
					Type:         "noop",
					InboundType:  "hl7v2",
					OutboundType: "hl7v2",
					Transformer: &flows.ScriptSpec{Script: `function transform(msg, ctx)
  local pid = msg:get("PID.3.1")
  msg:set("PID.5.1", "DBG-" .. pid)
  return msg
end`},
				},
				{ID: "out1", Kind: flows.NodeOutput, Type: "noop"},
			},
			Edges: []flows.Edge{{From: "in1", To: "tr1"}, {From: "tr1", To: "out1"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Private SSE delivery check: dev2 must never receive dev1's debug events
	subDev2, _, _, err := hub.subscribe(authz.Principal{ID: dev2User.ID}, map[string]struct{}{"*": {}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer hub.unsubscribe(subDev2)

	// Start debug session as dev1 with breakpoint on tr1 line 3
	startRec := doRaw(dev1Cookie, dev1CSRF, http.MethodPost, "/api/v1/flows/"+fl.ID+"/debug/sessions", map[string]any{
		"inbound_type": "hl7v2",
		"payload":      "MSH|^~\\&|A|B|C|D|20261213100000||ADT^A01|1|P|2.5.1\rPID|1||42||Doe^Jane",
		"breakpoints": []map[string]any{
			{"scope": "node", "node_id": "tr1", "role": "transformer", "line": 3, "enabled": true},
		},
	})
	if startRec.Code != http.StatusCreated {
		t.Fatalf("start debug = %d %s", startRec.Code, startRec.Body.String())
	}
	var sess engine.DebugSessionView
	_ = json.Unmarshal(startRec.Body.Bytes(), &sess)
	if sess.State != "paused" || sess.Paused == nil || sess.Paused.Target.NodeID != "tr1" || sess.Paused.Target.Line != 3 {
		t.Fatalf("expected paused session on tr1:3, got %+v", sess)
	}

	// Dev2 cannot inspect, command, or eval dev1's debug session
	for _, tc := range []struct {
		m, p string
		b    any
	}{
		{http.MethodGet, "/api/v1/debug/sessions/" + sess.ID, nil},
		{http.MethodPost, "/api/v1/debug/sessions/" + sess.ID + "/eval", map[string]string{"expression": "pid"}},
		{http.MethodPost, "/api/v1/debug/sessions/" + sess.ID + "/command", map[string]string{"command": "continue"}},
	} {
		rec := doRaw(dev2Cookie, dev2CSRF, tc.m, tc.p, tc.b)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("dev2 %s %s = %d, want 403", tc.m, tc.p, rec.Code)
		}
	}

	// Ensure private SSE did not leak dev1's debug event to dev2
	select {
	case ev := <-subDev2.ch:
		t.Fatalf("dev2 received private debug SSE event: %+v", ev.event)
	default:
	}

	// Dev1 evaluates watch variable `pid`
	evalRec := doRaw(dev1Cookie, dev1CSRF, http.MethodPost, "/api/v1/debug/sessions/"+sess.ID+"/eval", map[string]string{
		"expression": `pid .. "-OK"`,
	})
	if evalRec.Code != http.StatusOK {
		t.Fatalf("eval = %d %s", evalRec.Code, evalRec.Body.String())
	}
	var evalOut script.EvalResult
	_ = json.Unmarshal(evalRec.Body.Bytes(), &evalOut)
	if evalOut.Value != "42-OK" {
		t.Fatalf("unexpected eval output: %+v", evalOut)
	}

	// Update breakpoints & continue to completion
	_ = doRaw(dev1Cookie, dev1CSRF, http.MethodPut, "/api/v1/debug/sessions/"+sess.ID+"/breakpoints", map[string]any{
		"breakpoints": []any{},
	})
	cmdRec := doRaw(dev1Cookie, dev1CSRF, http.MethodPost, "/api/v1/debug/sessions/"+sess.ID+"/command", map[string]string{
		"command": "continue",
	})
	if cmdRec.Code != http.StatusOK {
		t.Fatalf("continue = %d %s", cmdRec.Code, cmdRec.Body.String())
	}
	_ = json.Unmarshal(cmdRec.Body.Bytes(), &sess)
	if sess.State != "completed" || !strings.Contains(sess.FinalOutputs["out1"], "DBG-42") {
		t.Fatalf("expected completed DAG output DBG-42, got %+v", sess)
	}

	// Stop debug session (exercises DELETE route & debug.session.stop audit)
	delRec := doRaw(dev1Cookie, dev1CSRF, http.MethodDelete, "/api/v1/debug/sessions/"+sess.ID, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete debug session = %d %s", delRec.Code, delRec.Body.String())
	}

	// Start interactive library simulation/debug session with live code + breakpoint
	libRec := doRaw(dev1Cookie, dev1CSRF, http.MethodPost, "/api/v1/debug/library-sessions", map[string]any{
		"name":         "acme.helpers",
		"version":      "1.0.0",
		"code":         "local M = {}\nfunction M.greet(n)\n  local out = 'hi ' .. n\n  return out\nend\nreturn M",
		"harness_code": "local h = require('acme.helpers')\nreturn h.greet('jc')",
		"breakpoints": []map[string]any{
			{"scope": "library", "role": "acme.helpers", "line": 4, "enabled": true},
		},
	})
	if libRec.Code != http.StatusCreated {
		t.Fatalf("start library debug = %d %s", libRec.Code, libRec.Body.String())
	}
	var libSess engine.DebugSessionView
	_ = json.Unmarshal(libRec.Body.Bytes(), &libSess)
	if libSess.State != "paused" || libSess.Paused == nil || libSess.Paused.Target.Role != "acme.helpers" || libSess.Paused.Target.Line != 4 {
		t.Fatalf("expected paused library session at acme.helpers:4, got %+v", libSess)
	}
	libCont := doRaw(dev1Cookie, dev1CSRF, http.MethodPost, "/api/v1/debug/sessions/"+libSess.ID+"/command", map[string]string{
		"command": "continue",
	})
	if libCont.Code != http.StatusOK {
		t.Fatalf("library continue = %d %s", libCont.Code, libCont.Body.String())
	}
	_ = json.Unmarshal(libCont.Body.Bytes(), &libSess)
	if libSess.State != "completed" || !strings.Contains(libSess.FinalOutputs["result"], "hi jc") {
		t.Fatalf("expected completed library result containing 'hi jc', got %+v", libSess)
	}
}
