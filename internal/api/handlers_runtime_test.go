// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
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

func TestRuntimeRoutesEndToEndAndPHIGating(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)

	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "rt.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	aud, err := audit.Open(ctx, audit.Options{DBPath: filepath.Join(tmp, "aud.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	azStore, err := authz.NewStore(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	if err := azStore.SeedBuiltInRoles(ctx); err != nil {
		t.Fatal(err)
	}
	roles, err := azStore.ListRoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	eval, err := authz.NewEvaluator(roles, authz.PolicyConfig{})
	if err != nil {
		t.Fatal(err)
	}

	var mk secrets.MasterKey
	mk.ID = 1
	copy(mk.Key[:], []byte("0123456789abcdef0123456789abcdef"))
	kr, _ := secrets.NewKeyRing(mk)
	defCfg := config.DefaultEngineConfig()
	defCfg.Auth.MFA = "optional"
	defCfg.API.RateLimit.LoginPerIPPerMin = 100
	defCfg.API.RateLimit.LoginPerUserPerMin = 100
	authSvc, err := auth.NewService(auth.Options{
		DB: db, Authz: azStore, KeyRing: kr, Audit: aud,
		Config:         defCfg.Auth,
		RateLimit:      defCfg.API.RateLimit,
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
	t.Cleanup(func() { _ = mgr.Shutdown(context.Background()) })

	idem, _ := NewIdempotencyStore(db, clk, time.Hour)
	mreg, _ := metrics.NewRegistry()
	hub := NewSSEHub(config.SSEConfig{}, eval, clk, 50*time.Millisecond)
	t.Cleanup(hub.Close)

	reg := NewRegistry()
	_ = RegisterSystemRoutes(reg, SystemRouteDeps{Metrics: mreg, OpenAPIInfo: OpenAPIInfo{Title: "T", Version: "1"}})
	_ = RegisterAuthRoutes(reg, AuthRouteDeps{Auth: authSvc, Authz: eval, AuthzStore: azStore, Audit: aud, SSE: hub, Clock: clk, DefaultApp: auth.AppDesigner})
	_ = RegisterFlowRoutes(reg, FlowRouteDeps{Store: flStore, Authz: eval, IsDeployed: mgr.IsDeployed, SSE: hub})
	if err := RegisterRuntimeRoutes(reg, RuntimeRouteDeps{Flows: flStore, Live: liveStore, Engine: mgr, Authz: eval, Audit: aud, SSE: hub}); err != nil {
		t.Fatalf("RegisterRuntimeRoutes failed: %v", err)
	}

	handler, err := BuildHandler(reg, Dependencies{
		Auth: authSvc, Authz: eval, Audit: aud, Idempotency: idem, Metrics: mreg, Clock: clk, IDGen: idg,
		APIConfig: config.APIConfig{MaxBody: 1 << 20},
	})
	if err != nil {
		t.Fatalf("BuildHandler failed: %v", err)
	}

	// Bootstrap admin & create operator user without message:read_content permission
	bootTok, _, err := authSvc.EnsureBootstrapToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bootRes := httptest.NewRecorder()
	bootBody, _ := json.Marshal(map[string]any{"setup_token": bootTok, "username": "admin", "password": "AdminPassword123!"})
	bootReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/bootstrap", bytes.NewReader(bootBody))
	bootReq.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(bootRes, bootReq)
	if bootRes.Code != http.StatusCreated && bootRes.Code != http.StatusOK {
		t.Fatalf("bootstrap = %d %s", bootRes.Code, bootRes.Body.String())
	}

	login := func(user, pass string) (string, string) {
		rec := httptest.NewRecorder()
		body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
		loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(body))
		loginReq.Header.Set("Content-Type", "application/json")
		handler.ServeHTTP(rec, loginReq)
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

	doReq := func(cookie, csrf, method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Cookie", cookie)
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

	// Libraries + Lookups CRUD
	cLib := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/libraries", UpsertLibraryRequest{
		Name: "lib.rt", Description: "d", DraftCode: `local M = {}; M.v="1"; return M`,
	})
	if cLib.Code != http.StatusCreated {
		t.Fatalf("createLibrary = %d %s", cLib.Code, cLib.Body.String())
	}
	var lib livestore.Library
	_ = json.Unmarshal(cLib.Body.Bytes(), &lib)
	_ = doReq(adminCookie, adminCSRF, http.MethodPut, "/api/v1/libraries/"+lib.ID, UpsertLibraryRequest{Description: "d2", DraftCode: `local M={}; return M`})
	if pub := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/libraries/"+lib.ID+"/publish", nil); pub.Code != http.StatusOK {
		t.Fatalf("publishLibrary = %d %s", pub.Code, pub.Body.String())
	}
	if lsLib := doReq(adminCookie, adminCSRF, http.MethodGet, "/api/v1/libraries", nil); lsLib.Code != http.StatusOK {
		t.Fatalf("listLibraries = %d", lsLib.Code)
	}
	if upL := doReq(adminCookie, adminCSRF, http.MethodPut, "/api/v1/lookups/gmap", UpsertLookupRequest{
		Entries: map[string]string{"M": "Male"},
	}); upL.Code != http.StatusOK {
		t.Fatalf("upsertLookup = %d %s", upL.Code, upL.Body.String())
	}
	if gl := doReq(adminCookie, adminCSRF, http.MethodGet, "/api/v1/lookups", nil); gl.Code != http.StatusOK {
		t.Fatalf("listLookups = %d", gl.Code)
	}

	// Script Lint & Test endpoints
	lintRec := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/scripts/lint", ScriptLintRequest{
		Kind: script.KindTransformer,
		Code: `function transform(msg, ctx) os.execute("x") end`,
	})
	if lintRec.Code != http.StatusOK || !strings.Contains(lintRec.Body.String(), "L005") {
		t.Fatalf("lintScript = %d %s", lintRec.Code, lintRec.Body.String())
	}
	testRec := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/scripts/test", engine.DryRunRequest{
		Kind:         script.KindTransformer,
		Code:         `function transform(msg, ctx) msg:set("PID.5.1", "DRY") end`,
		InboundType:  "hl7v2",
		OutboundType: "hl7v2",
		Payload:      "MSH|^~\\&|A|B|C|D|2025||ADT^A01|1|P|2.5.1\rPID|1||99||Old\r",
	})
	if testRec.Code != http.StatusOK || !strings.Contains(testRec.Body.String(), "DRY") {
		t.Fatalf("testScript = %d %s", testRec.Code, testRec.Body.String())
	}

	// Create flow, deploy, start, pause, stop, undeploy, submit message, inspect & operator retry/resolve/reprocess
	fl, err := flStore.Create(ctx, flows.CreateInput{
		Name: "rtflow", Enabled: true, ActorID: "admin",
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetDevelopment},
			Nodes: []flows.Node{
				{ID: "in1", Kind: flows.NodeInput, Type: "memory", InboundType: "hl7v2"},
				{ID: "out1", Kind: flows.NodeOutput, Type: "memory", OutboundType: "hl7v2"},
			},
			Edges: []flows.Edge{{From: "in1", To: "out1"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, ep := range []string{"deploy", "start", "pause", "start"} {
		if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/"+fl.ID+"/"+ep, nil); r.Code != http.StatusOK {
			t.Fatalf("%s = %d %s", ep, r.Code, r.Body.String())
		}
	}
	if st := doReq(adminCookie, adminCSRF, http.MethodGet, "/api/v1/flows/"+fl.ID+"/status", nil); st.Code != http.StatusOK {
		t.Fatalf("status = %d", st.Code)
	}
	if allSt := doReq(adminCookie, "", http.MethodGet, "/api/v1/flows/status", nil); allSt.Code != http.StatusOK || !strings.Contains(allSt.Body.String(), fl.ID) {
		t.Fatalf("listFlowStatuses = %d %s", allSt.Code, allSt.Body.String())
	}

	sub, err := mgr.SubmitMessage(ctx, fl.ID, "in1", []byte("MSH|^~\\&|A|B|C|D|2025||ADT^A01|M1|P|2.5.1\rPID|1||PAT9\r"), nil)
	if err != nil {
		t.Fatal(err)
	}
	midStr := strconv.FormatInt(sub.MessageID, 10)

	if lst := doReq(adminCookie, adminCSRF, http.MethodGet, "/api/v1/flows/"+fl.ID+"/messages", nil); lst.Code != http.StatusOK || !strings.Contains(lst.Body.String(), "PAT9") {
		t.Fatalf("listMessages = %d %s", lst.Code, lst.Body.String())
	}
	// With include_content=true as admin -> 200 with payload AND audit record created
	detFull := doReq(adminCookie, adminCSRF, http.MethodGet, "/api/v1/flows/"+fl.ID+"/messages/"+midStr+"?include_content=true", nil)
	if detFull.Code != http.StatusOK || !strings.Contains(detFull.Body.String(), "PAT9") {
		t.Fatalf("getFlowMessage include_content = %d %s", detFull.Code, detFull.Body.String())
	}

	// Operator actions: retry node, resolve node, reprocess
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/"+fl.ID+"/messages/"+midStr+"/nodes/out1/retry", nil); r.Code != http.StatusNoContent {
		t.Fatalf("retry = %d %s", r.Code, r.Body.String())
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/"+fl.ID+"/messages/"+midStr+"/nodes/out1/resolve", nil); r.Code != http.StatusNoContent {
		t.Fatalf("resolve = %d %s", r.Code, r.Body.String())
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/"+fl.ID+"/messages/"+midStr+"/reprocess", nil); r.Code != http.StatusOK {
		t.Fatalf("reprocess = %d %s", r.Code, r.Body.String())
	}

	// Verify PHI-restricted user without message:read_content gets 200 meta-only, 403 on include_content=true
	if err := azStore.CreateRole(ctx, authz.Role{
		Name:        "meta_viewer",
		Description: "Can read message metadata only",
		Permissions: []authz.Perm{authz.PermGUIDesigner, authz.PermFlowRead, authz.PermMessageReadMeta},
	}); err != nil {
		t.Fatal(err)
	}
	metaUser, err := authSvc.CreateUser(ctx, auth.CreateUserInput{
		Username: "metaviewer", Password: "MetaPassword123!",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := azStore.PutBindings(ctx, metaUser.ID, []authz.Binding{{RoleName: "meta_viewer", ScopeKind: authz.ScopeGlobal}}, "admin"); err != nil {
		t.Fatal(err)
	}
	roles2, _ := azStore.ListRoles(ctx)
	if err := eval.SetCustomRoles(roles2); err != nil {
		t.Fatal(err)
	}
	metaCookie, _ := login("metaviewer", "MetaPassword123!")

	if r := doReq(metaCookie, "", http.MethodGet, "/api/v1/flows/"+fl.ID+"/messages/"+midStr, nil); r.Code != http.StatusOK {
		t.Fatalf("meta-only getFlowMessage should be 200, got %d %s", r.Code, r.Body.String())
	}
	if r := doReq(metaCookie, "", http.MethodGet, "/api/v1/flows/"+fl.ID+"/messages/"+midStr+"?include_content=true", nil); r.Code != http.StatusForbidden {
		t.Fatalf("meta-only include_content=true must be 403 Forbidden, got %d %s", r.Code, r.Body.String())
	}

	// Validation & error branches for runtime endpoints
	if r := doReq(adminCookie, "", http.MethodGet, "/api/v1/flows/"+fl.ID+"/messages/notanumber", nil); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid message id = %d, want 400", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/"+fl.ID+"/messages/bad/reprocess", nil); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid reprocess id = %d, want 400", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/"+fl.ID+"/messages/bad/nodes/out1/retry", nil); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid retry id = %d, want 400", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/"+fl.ID+"/messages/bad/nodes/out1/resolve", nil); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid resolve id = %d, want 400", r.Code)
	}
	if r := doReq(adminCookie, "", http.MethodGet, "/api/v1/flows/"+fl.ID+"/messages?status=SENT&message_type=ADT&meta_key=k&meta_value=v&after_id=10&limit=5", nil); r.Code != http.StatusOK {
		t.Fatalf("filtered list messages = %d %s", r.Code, r.Body.String())
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/scripts/lint", map[string]any{"kind": "transformer", "code": "bad("}); r.Code != http.StatusOK {
		t.Fatalf("lint bad code = %d %s", r.Code, r.Body.String())
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPut, "/api/v1/libraries/missing-id", UpsertLibraryRequest{Description: "x", DraftCode: "return {}"}); r.Code != http.StatusNotFound {
		t.Fatalf("update missing library = %d, want 404", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/libraries/missing-id/publish", nil); r.Code != http.StatusNotFound {
		t.Fatalf("publish missing library = %d, want 404", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodDelete, "/api/v1/libraries/missing-id", nil); r.Code != http.StatusNotFound {
		t.Fatalf("delete missing library = %d, want 404", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodDelete, "/api/v1/lookups/missing-lookup", nil); r.Code != http.StatusNotFound {
		t.Fatalf("delete missing lookup = %d, want 404", r.Code)
	}
	// Additional runtime error & validation coverage branches
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/missing-flow/deploy", nil); r.Code != http.StatusNotFound {
		t.Fatalf("deploy missing flow = %d, want 404", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/missing-flow/start", nil); r.Code != http.StatusNotFound {
		t.Fatalf("start missing flow = %d, want 404", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/missing-flow/pause", nil); r.Code != http.StatusNotFound {
		t.Fatalf("pause missing flow = %d, want 404", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/missing-flow/undeploy", nil); r.Code != http.StatusNotFound {
		t.Fatalf("undeploy missing flow = %d, want 404", r.Code)
	}
	if r := doReq(adminCookie, "", http.MethodGet, "/api/v1/flows/missing-flow/status", nil); r.Code != http.StatusNotFound {
		t.Fatalf("status missing flow = %d, want 404", r.Code)
	}
	if r := doReq(adminCookie, "", http.MethodGet, "/api/v1/flows/"+fl.ID+"/messages/99999", nil); r.Code != http.StatusNotFound {
		t.Fatalf("get missing message = %d, want 404", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/"+fl.ID+"/messages/99999/reprocess", nil); r.Code != http.StatusNotFound {
		t.Fatalf("reprocess missing message = %d, want 404", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/"+fl.ID+"/messages/99999/nodes/out1/retry", nil); r.Code != http.StatusNotFound {
		t.Fatalf("retry missing message = %d, want 404", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/"+fl.ID+"/messages/99999/nodes/out1/resolve", nil); r.Code != http.StatusNotFound {
		t.Fatalf("resolve missing message = %d, want 404", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/scripts/test", map[string]any{"kind": "transformer", "code": "bad("}); r.Code != http.StatusBadRequest && r.Code != http.StatusUnprocessableEntity && r.Code != http.StatusOK {
		t.Fatalf("test bad script unexpected code = %d", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/libraries", UpsertLibraryRequest{Name: "", DraftCode: ""}); r.Code != http.StatusBadRequest && r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("create invalid library = %d", r.Code)
	}
	// Query-param reason fallback + invalid JSON DecodeJSON branches + empty list branches
	if r := doReq(adminCookie, "", http.MethodGet, "/api/v1/flows/"+fl.ID+"/messages/"+midStr+"?include_content=1&reason=INC-42", nil); r.Code != http.StatusOK {
		t.Fatalf("getFlowMessage query reason = %d %s", r.Code, r.Body.String())
	}
	doRawBadJSON := func(method, path string) int {
		req := httptest.NewRequest(method, path, strings.NewReader("{bad-json"))
		req.Header.Set("Cookie", adminCookie)
		req.Header.Set("X-CSRF-Token", adminCSRF)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/scripts/lint"},
		{http.MethodPost, "/api/v1/scripts/test"},
		{http.MethodPost, "/api/v1/libraries"},
		{http.MethodPut, "/api/v1/libraries/" + lib.ID},
		{http.MethodPut, "/api/v1/lookups/gmap"},
	} {
		if code := doRawBadJSON(tc.method, tc.path); code != http.StatusBadRequest {
			t.Fatalf("%s %s bad JSON = %d, want 400", tc.method, tc.path, code)
		}
	}
	if r := doReq(adminCookie, "", http.MethodGet, "/api/v1/flows/missing-flow/messages", nil); r.Code != http.StatusNotFound && r.Code != http.StatusOK {
		t.Fatalf("list missing flow messages = %d", r.Code)
	}
	// RegisterRuntimeRoutes validation guard
	if err := RegisterRuntimeRoutes(NewRegistry(), RuntimeRouteDeps{}); err == nil {
		t.Fatalf("RegisterRuntimeRoutes(empty) should fail")
	}

	// Deployed-only filter: deployed flow appears while deployed, disappears after undeploy.
	if r := doReq(adminCookie, "", http.MethodGet, "/api/v1/flows?deployed=true", nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), fl.ID) {
		t.Fatalf("list flows deployed=true before undeploy = %d %s", r.Code, r.Body.String())
	}
	if r := doReq(adminCookie, "", http.MethodGet, "/api/v1/flows?deployed=invalid", nil); r.Code != http.StatusBadRequest {
		t.Fatalf("list flows deployed=invalid = %d, want 400", r.Code)
	}

	// Teardown & deletes
	_ = doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/"+fl.ID+"/stop", nil)
	_ = doReq(adminCookie, adminCSRF, http.MethodPost, "/api/v1/flows/"+fl.ID+"/undeploy", nil)
	if r := doReq(adminCookie, "", http.MethodGet, "/api/v1/flows?deployed=true", nil); r.Code != http.StatusOK || strings.Contains(r.Body.String(), fl.ID) {
		t.Fatalf("list flows deployed=true after undeploy = %d %s", r.Code, r.Body.String())
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodDelete, "/api/v1/lookups/gmap", nil); r.Code != http.StatusNoContent {
		t.Fatalf("deleteLookup = %d", r.Code)
	}
	if r := doReq(adminCookie, adminCSRF, http.MethodDelete, "/api/v1/libraries/"+lib.ID, nil); r.Code != http.StatusNoContent {
		t.Fatalf("deleteLibrary = %d", r.Code)
	}
}
