// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	"github.com/pjlammertyn/joy-connect/internal/msglog"
	"github.com/pjlammertyn/joy-connect/internal/ops"
	"github.com/pjlammertyn/joy-connect/internal/search"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type stubOIDCProvider struct {
	wantChallenge string
	identity      auth.ExternalIdentity
	startErr      error
}

func (s *stubOIDCProvider) StartURL(_ context.Context, state, nonce, codeChallenge string) (string, error) {
	if s.startErr != nil {
		return "", s.startErr
	}
	s.wantChallenge = codeChallenge
	return "https://idp.local/authorize?state=" + url.QueryEscape(state) + "&nonce=" + url.QueryEscape(nonce), nil
}

func (s *stubOIDCProvider) AuthenticateCallback(_ context.Context, code, codeVerifier, expectedNonce string) (auth.ExternalIdentity, error) {
	if code != "valid-code" || auth.PKCEChallengeS256(codeVerifier) != s.wantChallenge || expectedNonce == "" {
		return auth.ExternalIdentity{}, context.DeadlineExceeded
	}
	return s.identity, nil
}

func TestSearchOpsSecretsApprovalsAlertsAndOIDCRoutes(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)

	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "m5api.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	aud, err := audit.Open(ctx, audit.Options{DBPath: filepath.Join(tmp, "m5aud.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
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
	secStore, _ := secrets.NewStore(db, kr, clk, nil)

	defCfg := config.DefaultEngineConfig()
	defCfg.Auth.MFA = "optional"
	defCfg.Auth.OIDC.Enabled = true
	defCfg.Auth.OIDC.JIT = true
	defCfg.Auth.OIDC.DefaultRoles = []string{"admin"}
	defCfg.API.RateLimit.LoginPerIPPerMin = 100
	defCfg.API.RateLimit.LoginPerUserPerMin = 100

	authSvc, _ := auth.NewService(auth.Options{
		DB: db, Authz: azStore, KeyRing: kr, Audit: aud,
		Config: defCfg.Auth, RateLimit: defCfg.API.RateLimit, Clock: clk, IDGen: idg,
		Argon2Override: &auth.Argon2Params{MemoryKiB: 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32},
	})

	flStore, _ := flows.NewStore(db, clk, idg, nil)
	liveStore, _ := livestore.New(db, clk, idg)
	dataDir := filepath.Join(tmp, "msglog")
	cat, _ := msglog.NewCatalog(db, clk, dataDir)
	codec := msglog.NewParquetCodec()
	flusher, _ := msglog.NewFlusher(db, cat, codec, clk, idg)
	compactor, _ := msglog.NewCompactor(cat, codec, codec, clk, idg)
	searcher, _ := search.NewSearcher(db, cat, codec, kr)
	approvals, _ := ops.NewApprovalStore(db, clk, idg, aud)
	alerts, _ := ops.NewAlertStore(db, clk, idg, nil)

	mgr, _ := engine.NewManager(engine.Options{Flows: flStore, Live: liveStore, DB: db, Clock: clk})
	t.Cleanup(func() { _ = mgr.Shutdown(context.Background()) })

	idem, _ := NewIdempotencyStore(db, clk, time.Hour)
	mreg, _ := metrics.NewRegistry()
	hub := NewSSEHub(config.SSEConfig{}, eval, clk, 50*time.Millisecond)
	t.Cleanup(hub.Close)

	oidcStub := &stubOIDCProvider{
		identity: auth.ExternalIdentity{
			Source:     "oidc",
			ExternalID: "sub-oidc-1",
			Username:   "oidc-admin",
			Roles:      []string{"admin"},
		},
	}

	reg := NewRegistry()
	_ = RegisterSystemRoutes(reg, SystemRouteDeps{Metrics: mreg, OpenAPIInfo: OpenAPIInfo{Title: "T", Version: "1"}})
	_ = RegisterAuthRoutes(reg, AuthRouteDeps{
		Auth: authSvc, Authz: eval, AuthzStore: azStore, Audit: aud, SSE: hub, Clock: clk,
		DefaultApp: auth.AppDesigner, OIDC: oidcStub, OIDCConfig: defCfg.Auth.OIDC, KeyRing: kr, Approvals: approvals,
	})
	_ = RegisterFlowRoutes(reg, FlowRouteDeps{Store: flStore, Authz: eval, SSE: hub})
	_ = RegisterRuntimeRoutes(reg, RuntimeRouteDeps{Flows: flStore, Live: liveStore, Searcher: searcher, Engine: mgr, Authz: eval, Audit: aud, SSE: hub})
	if err := RegisterSearchOpsRoutes(reg, SearchOpsRouteDeps{
		Flows: flStore, Catalog: cat, Flusher: flusher, Compactor: compactor, Reader: codec,
		Searcher: searcher, Secrets: secStore, KeyRing: kr, Approvals: approvals, Alerts: alerts,
		Authz: eval, Audit: aud, SSE: hub, ServerID: "srv-1",
	}); err != nil {
		t.Fatalf("RegisterSearchOpsRoutes: %v", err)
	}

	handler, err := BuildHandler(reg, Dependencies{
		Auth: authSvc, Authz: eval, Audit: aud, Idempotency: idem, Metrics: mreg, Clock: clk, IDGen: idg,
		APIConfig: config.APIConfig{MaxBody: 1 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Bootstrap + create two users (admin1, admin2) and viewer-only user
	bt, _, err := authSvc.EnsureBootstrapToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	adm1, err := authSvc.CompleteBootstrap(ctx, bt, "adm1", "StrongPass-2026-1!")
	if err != nil {
		t.Fatal(err)
	}
	adm2, err := authSvc.CreateUser(ctx, auth.CreateUserInput{Username: "adm2", Password: "StrongPass-2026-2!", CreatedBy: adm1.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := azStore.PutBindings(ctx, adm2.ID, []authz.Binding{{PrincipalID: adm2.ID, RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, adm1.ID); err != nil {
		t.Fatal(err)
	}
	metaUsr, err := authSvc.CreateUser(ctx, auth.CreateUserInput{Username: "metausr", Password: "StrongPass-2026-3!", CreatedBy: adm1.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := azStore.PutBindings(ctx, metaUsr.ID, []authz.Binding{{PrincipalID: metaUsr.ID, RoleName: "viewer", ScopeKind: authz.ScopeGlobal}}, adm1.ID); err != nil {
		t.Fatal(err)
	}

	allAdminScopes := []authz.Perm{
		authz.PermFlowRead, authz.PermFlowWrite, authz.PermFlowDeploy, authz.PermMessageReadMeta,
		authz.PermMessageReadContent, authz.PermMessageErase, authz.PermStorageAdmin,
		authz.PermConfigRead, authz.PermSecretWrite, authz.PermGrantApprove,
		authz.PermAlertRead, authz.PermAlertWrite,
	}
	tok1, err := authSvc.CreateAPIToken(ctx, auth.CreateTokenInput{UserID: adm1.ID, Name: "t1", Scopes: allAdminScopes, CreatedBy: adm1.ID})
	if err != nil {
		t.Fatal(err)
	}
	tok2, err := authSvc.CreateAPIToken(ctx, auth.CreateTokenInput{UserID: adm2.ID, Name: "t2", Scopes: allAdminScopes, CreatedBy: adm1.ID})
	if err != nil {
		t.Fatal(err)
	}
	tokMeta, err := authSvc.CreateAPIToken(ctx, auth.CreateTokenInput{UserID: metaUsr.ID, Name: "tm", Scopes: []authz.Perm{authz.PermMessageReadMeta}, CreatedBy: adm1.ID})
	if err != nil {
		t.Fatal(err)
	}

	call := func(tok, method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 2. OIDC login + callback
	oidcStart := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/login?app=designer", nil)
	recStart := httptest.NewRecorder()
	handler.ServeHTTP(recStart, oidcStart)
	if recStart.Code != http.StatusFound {
		t.Fatalf("OIDC login = %d %s", recStart.Code, recStart.Body.String())
	}
	loc, _ := url.Parse(recStart.Header().Get("Location"))
	stateVal := loc.Query().Get("state")
	oidcCB := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=valid-code&state="+url.QueryEscape(stateVal), nil)
	for _, ck := range recStart.Result().Cookies() {
		oidcCB.AddCookie(ck)
	}
	recCB := httptest.NewRecorder()
	handler.ServeHTTP(recCB, oidcCB)
	if recCB.Code != http.StatusOK || !strings.Contains(recCB.Body.String(), "oidc-admin") {
		t.Fatalf("OIDC callback = %d %s", recCB.Code, recCB.Body.String())
	}

	// 3. Flow + Schema + Submit + Unified Search + Flush + Parquet Search + Tombstone + Compact + Rescan
	fl, _ := flStore.Create(ctx, flows.CreateInput{
		Name: "m5flow", Enabled: true, ActorID: adm1.ID,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in1", Kind: flows.NodeInput, Type: "memory", InboundType: "hl7v2"},
				{ID: "out1", Kind: flows.NodeOutput, Type: "memory", OutboundType: "hl7v2", Queue: &flows.QueueConfig{Mode: "never"}},
			},
			Edges: []flows.Edge{{From: "in1", To: "out1"}},
		},
	})
	_, _ = mgr.DeployFlow(ctx, fl.ID)
	sub, err := mgr.SubmitMessage(ctx, fl.ID, "in1", []byte("MSH|^~\\&|A|B|C|D|2025||ADT^A01|1|P|2.5.1\rPID|1||PAT_M5\r"), nil)
	if err != nil {
		t.Fatal(err)
	}

	if r := call(tok1.Plaintext, http.MethodPut, "/api/v1/flows/"+fl.ID+"/schema", UpsertSchemaRequest{
		Fields: []msglog.FieldDef{{Name: "mrn", Type: msglog.FieldString}},
	}); r.Code != http.StatusOK {
		t.Fatalf("PUT schema = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodGet, "/api/v1/flows/"+fl.ID+"/schema", nil); r.Code != http.StatusOK {
		t.Fatalf("GET schema = %d", r.Code)
	}

	// Viewer without message:read_content MUST be denied 403 on payload search (single and multi-stage), allowed on metadata-only search
	if r := call(tokMeta.Plaintext, http.MethodPost, "/api/v1/flows/"+fl.ID+"/search", search.Query{
		Payload: &search.PayloadPred{Stage: "raw", Contains: "PAT_M5"},
	}); r.Code != http.StatusForbidden {
		t.Fatalf("payload search without perm = %d, want 403", r.Code)
	}
	if r := call(tokMeta.Plaintext, http.MethodPost, "/api/v1/flows/"+fl.ID+"/search", search.Query{
		Payloads: []search.PayloadPred{{Stage: "raw", Contains: "PAT_M5"}},
	}); r.Code != http.StatusForbidden {
		t.Fatalf("multi-stage payloads search without perm = %d, want 403", r.Code)
	}
	if r := call(tokMeta.Plaintext, http.MethodPost, "/api/v1/flows/"+fl.ID+"/search", search.Query{Limit: 10}); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"source":"live"`) {
		t.Fatalf("metadata live search = %d %s", r.Code, r.Body.String())
	}

	// Flush live -> Parquet, verify storage/files, search archive, tombstone, compact, retention, reindex, rescan
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/storage/flush", StorageFlushRequest{FlowID: fl.ID}); r.Code != http.StatusOK {
		t.Fatalf("storage flush = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodGet, "/api/v1/storage/files?flow_id="+fl.ID, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), ".parquet") {
		t.Fatalf("storage files = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/flows/"+fl.ID+"/search", search.Query{
		Payload: &search.PayloadPred{Stage: "raw", Contains: "PAT_M5"},
	}); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"source":"archive"`) {
		t.Fatalf("archive payload search = %d %s", r.Code, r.Body.String())
	}
	// Archived message detail fallback: metadata-only user allowed without content, blocked with content; admin allowed with content.
	msgPath := "/api/v1/flows/" + fl.ID + "/messages/" + strconv.FormatInt(sub.MessageID, 10)
	if r := call(tokMeta.Plaintext, http.MethodGet, msgPath+"?include_content=false", nil); r.Code != http.StatusOK || strings.Contains(r.Body.String(), `"content"`) || strings.Contains(r.Body.String(), "MSH|") || !strings.Contains(r.Body.String(), `"envelope"`) {
		t.Fatalf("archived message detail (meta) = %d %s", r.Code, r.Body.String())
	}
	if r := call(tokMeta.Plaintext, http.MethodGet, msgPath+"?include_content=true&reason=inc-1", nil); r.Code != http.StatusForbidden {
		t.Fatalf("archived message detail (meta user, include_content=true) = %d, want 403", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodGet, msgPath+"?include_content=true&reason=inc-1", nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "PAT_M5") || !strings.Contains(r.Body.String(), `"RAW"`) {
		t.Fatalf("archived message detail (include_content=true) = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/flows/"+fl.ID+"/messages/"+strconv.FormatInt(sub.MessageID, 10)+"/tombstone", TombstoneRequest{Reason: "gdpr"}); r.Code != http.StatusOK {
		t.Fatalf("tombstone = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/storage/reindex", StorageReindexRequest{FlowID: fl.ID}); r.Code != http.StatusOK {
		t.Fatalf("reindex = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/storage/rescan", StorageReindexRequest{FlowID: fl.ID}); r.Code != http.StatusOK {
		t.Fatalf("rescan = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/storage/compact", StorageCompactRequest{FlowID: fl.ID}); r.Code != http.StatusOK {
		t.Fatalf("compact = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/storage/retention", StorageRetentionRequest{FlowID: fl.ID, RetentionDays: 30}); r.Code != http.StatusOK {
		t.Fatalf("retention = %d %s", r.Code, r.Body.String())
	}

	// 4. Secrets CRUD (plaintext value NEVER returned)
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/secrets", PutSecretRequest{Name: "sftp_pass", Value: "SUPER_SECRET_VALUE", Description: "d"}); r.Code != http.StatusCreated {
		t.Fatalf("POST secret = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodGet, "/api/v1/secrets", nil); r.Code != http.StatusOK || strings.Contains(r.Body.String(), "SUPER_SECRET_VALUE") || !strings.Contains(r.Body.String(), "sftp_pass") {
		t.Fatalf("GET secrets = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodDelete, "/api/v1/secrets/sftp_pass", nil); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE secret = %d", r.Code)
	}

	// 5. Four-eyes Approvals: create by adm1 -> self-approve 403 -> approve by adm2 200
	apCreate := call(tok1.Plaintext, http.MethodPost, "/api/v1/approvals", CreateApprovalRequestBody{Action: "library:publish", ResourceKind: "library", ResourceID: "lib1", Reason: "release"})
	if apCreate.Code != http.StatusCreated {
		t.Fatalf("POST approvals = %d %s", apCreate.Code, apCreate.Body.String())
	}
	var apObj ops.ApprovalRequest
	_ = json.Unmarshal(apCreate.Body.Bytes(), &apObj)
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/approvals/"+apObj.ID+"/approve", map[string]string{"note": "self"}); r.Code != http.StatusForbidden {
		t.Fatalf("self approve = %d, want 403", r.Code)
	}
	if r := call(tok2.Plaintext, http.MethodPost, "/api/v1/approvals/"+apObj.ID+"/approve", map[string]string{"note": "ok"}); r.Code != http.StatusOK {
		t.Fatalf("second-person approve = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok2.Plaintext, http.MethodGet, "/api/v1/approvals", nil); r.Code != http.StatusOK {
		t.Fatalf("GET approvals = %d", r.Code)
	}

	// 6. Alert rules & events & ack
	arCreate := call(tok1.Plaintext, http.MethodPost, "/api/v1/alerts/rules", ops.CreateRuleInput{Name: "err_spike", FlowID: fl.ID, ConditionType: ops.CondErrorCount, Threshold: 1})
	if arCreate.Code != http.StatusCreated {
		t.Fatalf("POST alert rule = %d %s", arCreate.Code, arCreate.Body.String())
	}
	var rule ops.AlertRule
	_ = json.Unmarshal(arCreate.Body.Bytes(), &rule)
	_, _ = alerts.Evaluate(ctx, ops.AlertMetricsSnapshot{ErrorCounts: map[string]int64{fl.ID: 2}})
	evList := call(tok1.Plaintext, http.MethodGet, "/api/v1/alerts/events?status=open", nil)
	if evList.Code != http.StatusOK || !strings.Contains(evList.Body.String(), "err_spike") {
		t.Fatalf("GET alert events = %d %s", evList.Code, evList.Body.String())
	}
	var evResp struct{ Items []ops.AlertEvent }
	_ = json.Unmarshal(evList.Body.Bytes(), &evResp)
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/alerts/events/"+evResp.Items[0].ID+"/ack", nil); r.Code != http.StatusOK {
		t.Fatalf("POST ack = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodGet, "/api/v1/alerts/rules", nil); r.Code != http.StatusOK {
		t.Fatalf("GET alert rules = %d", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodDelete, "/api/v1/alerts/rules/"+rule.ID, nil); r.Code != http.StatusNoContent {
		t.Fatalf("DELETE alert rule = %d", r.Code)
	}

	// 7. Reject workflow + validation / error branches on happy-path router
	ap2 := call(tok1.Plaintext, http.MethodPost, "/api/v1/approvals", CreateApprovalRequestBody{Action: "flow:promote", Reason: "release2"})
	var apObj2 ops.ApprovalRequest
	_ = json.Unmarshal(ap2.Body.Bytes(), &apObj2)
	if r := call(tok2.Plaintext, http.MethodPost, "/api/v1/approvals/"+apObj2.ID+"/reject", map[string]string{"note": "no"}); r.Code != http.StatusOK {
		t.Fatalf("reject = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/secrets", PutSecretRequest{Name: "empty", Value: ""}); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("empty secret = %d, want 422", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/storage/flush", nil); r.Code != http.StatusOK {
		t.Fatalf("flush all flows = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/storage/rescan", nil); r.Code != http.StatusOK {
		t.Fatalf("rescan all flows = %d %s", r.Code, r.Body.String())
	}
	if r := call(tokMeta.Plaintext, http.MethodPost, "/api/v1/flows/"+fl.ID+"/search", search.Query{Project: []string{"raw"}}); r.Code != http.StatusForbidden {
		t.Fatalf("project raw without perm = %d, want 403", r.Code)
	}
	badJSONReq := httptest.NewRequest(http.MethodPost, "/api/v1/flows/"+fl.ID+"/search", strings.NewReader("{bad"))
	badJSONReq.Header.Set("Authorization", "Bearer "+tok1.Plaintext)
	badJSONReq.Header.Set("Content-Type", "application/json")
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badJSONReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON search = %d, want 400", badRec.Code)
	}
	if r := call(tok1.Plaintext, http.MethodDelete, "/api/v1/secrets/does-not-exist", nil); r.Code != http.StatusNotFound {
		t.Fatalf("delete missing secret = %d, want 404", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/alerts/events/missing-evt/ack", nil); r.Code != http.StatusNotFound {
		t.Fatalf("ack missing event = %d, want 404", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodDelete, "/api/v1/alerts/rules/missing-rule", nil); r.Code != http.StatusNotFound {
		t.Fatalf("delete missing rule = %d, want 404", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/approvals", CreateApprovalRequestBody{}); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid approval = %d, want 422", r.Code)
	}
	if r := call(tok2.Plaintext, http.MethodPost, "/api/v1/approvals/"+apObj.ID+"/approve", map[string]string{"note": "again"}); r.Code != http.StatusConflict {
		t.Fatalf("re-decide settled approval = %d, want 409 (%s)", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodGet, "/api/v1/auth/oidc/callback?code=x&state=wrong", nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("callback no cookie = %d", r.Code)
	}
	// OIDC callback with valid cookie + wrong state
	cbBadState := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=valid-code&state=wrong-state", nil)
	for _, ck := range recStart.Result().Cookies() {
		cbBadState.AddCookie(ck)
	}
	cbBadStateRec := httptest.NewRecorder()
	handler.ServeHTTP(cbBadStateRec, cbBadState)
	if cbBadStateRec.Code != http.StatusUnauthorized {
		t.Fatalf("callback state mismatch = %d, want 401", cbBadStateRec.Code)
	}
	// OIDC callback with valid cookie + matching state + bad code -> AuthenticateCallback error
	cbBadCode := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=bad-code&state="+url.QueryEscape(stateVal), nil)
	for _, ck := range recStart.Result().Cookies() {
		cbBadCode.AddCookie(ck)
	}
	cbBadCodeRec := httptest.NewRecorder()
	handler.ServeHTTP(cbBadCodeRec, cbBadCode)
	if cbBadCodeRec.Code == http.StatusOK {
		t.Fatalf("callback bad code unexpectedly succeeded")
	}
	// Invalid path/query validation errors across search/schema/storage/alerts/approvals
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/flows/"+fl.ID+"/messages/notanumber/tombstone", TombstoneRequest{Reason: "x"}); r.Code != http.StatusBadRequest {
		t.Fatalf("bad message id tombstone = %d, want 400", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/flows/"+fl.ID+"/search", search.Query{Cursor: "invalid-cursor!"}); r.Code == http.StatusOK {
		t.Fatalf("invalid cursor = %d", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodGet, "/api/v1/storage/files", nil); r.Code != http.StatusOK {
		t.Fatalf("list all storage files = %d", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodGet, "/api/v1/alerts/events?status=acked&flow_id="+fl.ID, nil); r.Code != http.StatusOK {
		t.Fatalf("list acked alerts = %d", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/storage/compact", StorageCompactRequest{FlowID: ""}); r.Code == http.StatusOK {
		t.Fatalf("compact empty flow = %d", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/storage/retention", StorageRetentionRequest{FlowID: fl.ID, RetentionDays: -5}); r.Code != http.StatusOK {
		t.Fatalf("retention negative days = %d", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/secrets", PutSecretRequest{Name: "bad/name", Value: "val"}); r.Code != http.StatusUnprocessableEntity && r.Code != http.StatusBadRequest {
		t.Fatalf("bad secret name = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/flows/nonexistent-flow/search", search.Query{Limit: 1}); r.Code == http.StatusOK {
		t.Fatalf("missing flow search = %d", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodGet, "/api/v1/flows/nonexistent-flow/schema", nil); r.Code == http.StatusOK {
		t.Fatalf("missing flow schema = %d", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/approvals/nonexistent-ap/approve", map[string]string{"note": "x"}); r.Code != http.StatusNotFound {
		t.Fatalf("approve missing = %d, want 404", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/approvals/nonexistent-ap/reject", map[string]string{"note": "x"}); r.Code != http.StatusNotFound {
		t.Fatalf("reject missing = %d, want 404", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/flows/"+fl.ID+"/messages/999999/tombstone", TombstoneRequest{Reason: "x"}); r.Code != http.StatusOK {
		t.Fatalf("tombstone 999999 = %d", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/flows/"+fl.ID+"/messages/0/tombstone", TombstoneRequest{Reason: "x"}); r.Code == http.StatusOK {
		t.Fatalf("zero id tombstone = %d", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodPut, "/api/v1/flows/"+fl.ID+"/schema", UpsertSchemaRequest{Fields: []msglog.FieldDef{{Name: "", Type: msglog.FieldString}}}); r.Code != http.StatusUnprocessableEntity && r.Code != http.StatusBadRequest {
		t.Fatalf("invalid schema field = %d %s", r.Code, r.Body.String())
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/storage/reindex", StorageReindexRequest{FlowID: ""}); r.Code == http.StatusOK {
		t.Fatalf("reindex empty flow = %d", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodPost, "/api/v1/alerts/rules", ops.CreateRuleInput{Name: ""}); r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("empty alert rule = %d, want 422", r.Code)
	}
	if r := call(tok1.Plaintext, http.MethodGet, "/api/v1/approvals?status=approved", nil); r.Code != http.StatusOK {
		t.Fatalf("list approved = %d", r.Code)
	}
	// OIDC callback missing state cookie & state mismatch
	cbNoCookie := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code=x&state=y", nil)
	cbNoCookieRec := httptest.NewRecorder()
	handler.ServeHTTP(cbNoCookieRec, cbNoCookie)
	if cbNoCookieRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing oidc cookie = %d, want 401", cbNoCookieRec.Code)
	}
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPut, "/api/v1/flows/" + fl.ID + "/schema", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/storage/compact", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/storage/retention", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/storage/reindex", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/storage/rescan", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/storage/flush", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/secrets", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/approvals", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/alerts/rules", `{bad`, http.StatusBadRequest},
		{http.MethodPost, "/api/v1/flows/" + fl.ID + "/messages/1/tombstone", `{bad`, http.StatusBadRequest},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+tok1.Plaintext)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s %s = %d, want %d (%s)", tc.method, tc.path, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Cover OIDC StartURL query app=viewer + StartURL failure path
	oidcViewer := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/login?app=viewer", nil)
	recV := httptest.NewRecorder()
	handler.ServeHTTP(recV, oidcViewer)
	if recV.Code != http.StatusFound {
		t.Fatalf("OIDC viewer login = %d", recV.Code)
	}
	oidcStub.startErr = context.Canceled
	recStartErr := httptest.NewRecorder()
	handler.ServeHTTP(recStartErr, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/login", nil))
	if recStartErr.Code == http.StatusFound {
		t.Fatalf("expected OIDC start error status, got %d", recStartErr.Code)
	}
	oidcStub.startErr = nil
}

func TestSearchOpsUnconfigured501Branches(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)
	db, _ := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "nil501.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	t.Cleanup(func() { _ = db.Close() })
	aud, _ := audit.Open(ctx, audit.Options{DBPath: filepath.Join(tmp, "nil501_aud.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	t.Cleanup(func() { _ = aud.Close() })
	azStore, _ := authz.NewStore(db, clk, idg)
	_ = azStore.SeedBuiltInRoles(ctx)
	roles, _ := azStore.ListRoles(ctx)
	eval, _ := authz.NewEvaluator(roles, authz.PolicyConfig{})
	authSvc, _ := auth.NewService(auth.Options{DB: db, Authz: azStore, Audit: aud, Config: config.DefaultEngineConfig().Auth, Clock: clk, IDGen: idg, Argon2Override: &auth.Argon2Params{MemoryKiB: 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32}})
	bt, _, _ := authSvc.EnsureBootstrapToken(ctx)
	adm, _ := authSvc.CompleteBootstrap(ctx, bt, "adm", "StrongPass-2026-1!")
	tok, _ := authSvc.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID: adm.ID, Name: "all", CreatedBy: adm.ID,
		Scopes: []authz.Perm{
			authz.PermFlowRead, authz.PermFlowWrite, authz.PermMessageReadMeta, authz.PermMessageErase,
			authz.PermStorageAdmin, authz.PermConfigRead, authz.PermSecretWrite, authz.PermGrantApprove,
			authz.PermAlertRead, authz.PermAlertWrite, authz.PermUserRead, authz.PermRoleWrite,
		},
	})
	idem, _ := NewIdempotencyStore(db, clk, time.Hour)
	mreg, _ := metrics.NewRegistry()
	hub := NewSSEHub(config.SSEConfig{}, eval, clk, 50*time.Millisecond)
	t.Cleanup(hub.Close)

	reg := NewRegistry()
	flStore, _ := flows.NewStore(db, clk, idg, nil)
	fl, _ := flStore.Create(ctx, flows.CreateInput{
		Name: "f501", ActorID: adm.ID,
		Definition: flows.Definition{Storage: flows.StorageConfig{Preset: flows.PresetDevelopment}},
	})
	_ = RegisterSystemRoutes(reg, SystemRouteDeps{Metrics: mreg, OpenAPIInfo: OpenAPIInfo{Title: "T", Version: "1"}})
	_ = RegisterAuthRoutes(reg, AuthRouteDeps{Auth: authSvc, Authz: eval, AuthzStore: azStore, Audit: aud, SSE: hub, Clock: clk})
	_ = RegisterSearchOpsRoutes(reg, SearchOpsRouteDeps{Flows: flStore, Authz: eval, Audit: aud, SSE: hub})
	h, err := BuildHandler(reg, Dependencies{Auth: authSvc, Authz: eval, Audit: aud, Idempotency: idem, Metrics: mreg, Clock: clk, IDGen: idg})
	if err != nil {
		t.Fatal(err)
	}

	checks := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/auth/oidc/login"},
		{http.MethodGet, "/api/v1/auth/oidc/callback"},
		{http.MethodGet, "/api/v1/approvals"},
		{http.MethodPost, "/api/v1/approvals/a1/approve"},
		{http.MethodPost, "/api/v1/approvals"},
		{http.MethodPost, "/api/v1/flows/" + fl.ID + "/search"},
		{http.MethodPost, "/api/v1/flows/" + fl.ID + "/messages/1/tombstone"},
		{http.MethodGet, "/api/v1/flows/" + fl.ID + "/schema"},
		{http.MethodPut, "/api/v1/flows/" + fl.ID + "/schema"},
		{http.MethodGet, "/api/v1/storage/files"},
		{http.MethodPost, "/api/v1/storage/flush"},
		{http.MethodPost, "/api/v1/storage/compact"},
		{http.MethodPost, "/api/v1/storage/retention"},
		{http.MethodPost, "/api/v1/storage/reindex"},
		{http.MethodPost, "/api/v1/storage/rescan"},
		{http.MethodGet, "/api/v1/secrets"},
		{http.MethodPost, "/api/v1/secrets"},
		{http.MethodDelete, "/api/v1/secrets/s1"},
		{http.MethodGet, "/api/v1/alerts/rules"},
		{http.MethodPost, "/api/v1/alerts/rules"},
		{http.MethodDelete, "/api/v1/alerts/rules/r1"},
		{http.MethodGet, "/api/v1/alerts/events"},
		{http.MethodPost, "/api/v1/alerts/events/e1/ack"},
	}
	for _, c := range checks {
		req := httptest.NewRequest(c.method, c.path, nil)
		req.Header.Set("Authorization", "Bearer "+tok.Plaintext)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotImplemented {
			t.Errorf("%s %s = %d, want 501 (%s)", c.method, c.path, rec.Code, rec.Body.String())
		}
	}

	// Verify projectsAnyPayload directly + 501 reject branch
	if projectsAnyPayload(nil) || projectsAnyPayload([]string{""}) || projectsAnyPayload([]string{"   "}) || projectsAnyPayload([]string{"status"}) || !projectsAnyPayload([]string{"ENCODED"}) {
		t.Fatalf("projectsAnyPayload unexpected result")
	}
	reqRej := httptest.NewRequest(http.MethodPost, "/api/v1/approvals/a1/reject", strings.NewReader(`{}`))
	reqRej.Header.Set("Authorization", "Bearer "+tok.Plaintext)
	reqRej.Header.Set("Content-Type", "application/json")
	recRej := httptest.NewRecorder()
	h.ServeHTTP(recRej, reqRej)
	if recRej.Code != http.StatusNotImplemented {
		t.Fatalf("POST reject 501 = %d, want 501", recRej.Code)
	}
}

func TestSearchEmptyProjectCannotBypassPHIAuthz(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)

	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "c1api.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	aud, err := audit.Open(ctx, audit.Options{DBPath: filepath.Join(tmp, "c1aud.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })

	azStore, _ := authz.NewStore(db, clk, idg)
	_ = azStore.SeedBuiltInRoles(ctx)
	roles, _ := azStore.ListRoles(ctx)
	eval, _ := authz.NewEvaluator(roles, authz.PolicyConfig{SeparatePHIDuty: true, RequireAccessReason: true})

	authSvc, _ := auth.NewService(auth.Options{
		DB: db, Authz: azStore, Audit: aud, Config: config.DefaultEngineConfig().Auth, Clock: clk, IDGen: idg,
		Argon2Override: &auth.Argon2Params{MemoryKiB: 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32},
	})
	bt, _, _ := authSvc.EnsureBootstrapToken(ctx)
	adm, err := authSvc.CompleteBootstrap(ctx, bt, "adm", "StrongPass-2026-1!")
	if err != nil {
		t.Fatal(err)
	}
	viewer, err := authSvc.CreateUser(ctx, auth.CreateUserInput{Username: "viewer1", Password: "StrongPass-2026-2!", CreatedBy: adm.ID})
	if err != nil {
		t.Fatal(err)
	}
	if err := azStore.PutBindings(ctx, viewer.ID, []authz.Binding{{PrincipalID: viewer.ID, RoleName: "viewer", ScopeKind: authz.ScopeGlobal}}, adm.ID); err != nil {
		t.Fatal(err)
	}

	tokAdm, err := authSvc.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID: adm.ID, Name: "adm-tok", CreatedBy: adm.ID,
		Scopes: []authz.Perm{authz.PermMessageReadMeta, authz.PermMessageReadContent},
	})
	if err != nil {
		t.Fatal(err)
	}
	tokViewer, err := authSvc.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID: viewer.ID, Name: "viewer-tok", CreatedBy: adm.ID,
		Scopes: []authz.Perm{authz.PermMessageReadMeta},
	})
	if err != nil {
		t.Fatal(err)
	}

	flStore, _ := flows.NewStore(db, clk, idg, nil)
	ls, _ := livestore.New(db, clk, idg)
	cat, _ := msglog.NewCatalog(db, clk, filepath.Join(tmp, "msglog"))
	codec := msglog.NewParquetCodec()
	flusher, _ := msglog.NewFlusher(db, cat, codec, clk, idg)
	searcher, _ := search.NewSearcher(db, cat, codec, nil)
	mgr, _ := engine.NewManager(engine.Options{Flows: flStore, Live: ls, DB: db, Clock: clk})
	t.Cleanup(func() { _ = mgr.Shutdown(context.Background()) })

	idem, _ := NewIdempotencyStore(db, clk, time.Hour)
	mreg, _ := metrics.NewRegistry()
	hub := NewSSEHub(config.SSEConfig{}, eval, clk, 50*time.Millisecond)
	t.Cleanup(hub.Close)

	reg := NewRegistry()
	if err := RegisterSearchOpsRoutes(reg, SearchOpsRouteDeps{
		Flows: flStore, Catalog: cat, Flusher: flusher, Reader: codec,
		Searcher: searcher, Authz: eval, Audit: aud, SSE: hub, ServerID: "srv-1",
	}); err != nil {
		t.Fatal(err)
	}
	handler, err := BuildHandler(reg, Dependencies{
		Auth: authSvc, Authz: eval, Audit: aud, Idempotency: idem, Metrics: mreg, Clock: clk, IDGen: idg,
		APIConfig: config.APIConfig{MaxBody: 1 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}

	fl, _ := flStore.Create(ctx, flows.CreateInput{
		Name: "c1flow", Enabled: true, ActorID: adm.ID,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in1", Kind: flows.NodeInput, Type: "memory", InboundType: "hl7v2"},
				{ID: "out1", Kind: flows.NodeOutput, Type: "memory", OutboundType: "hl7v2", Queue: &flows.QueueConfig{Mode: "never"}},
			},
			Edges: []flows.Edge{{From: "in1", To: "out1"}},
		},
	})
	_, _ = mgr.DeployFlow(ctx, fl.ID)
	if _, err := mgr.SubmitMessage(ctx, fl.ID, "in1", []byte("MSH|^~\\&|A|B|C|D|2025||ADT^A01|1|P|2.5.1\rPID|1||PAT_C1_ARCHIVE\r"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := flusher.FlushFlow(ctx, fl.ID, msglog.FlushOptions{Preset: flows.PresetProduction}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	if _, err := mgr.SubmitMessage(ctx, fl.ID, "in1", []byte("MSH|^~\\&|A|B|C|D|2025||ADT^A01|2|P|2.5.1\rPID|1||PAT_C1_LIVE\r"), nil); err != nil {
		t.Fatal(err)
	}

	postSearch := func(tok string, project []string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(search.Query{Project: project, Limit: 10})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/flows/"+fl.ID+"/search", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	for _, actor := range []struct {
		name, tok string
	}{
		{"viewer", tokViewer.Plaintext},
		{"separated_admin", tokAdm.Plaintext},
	} {
		for _, proj := range [][]string{{""}, {"   "}} {
			rec := postSearch(actor.tok, proj)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s project=%q: got %d (%s), want 200", actor.name, proj, rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			if strings.Contains(body, `"payloads"`) || strings.Contains(body, `MSH|`) {
				t.Fatalf("%s project=%q leaked PHI payload: %s", actor.name, proj, body)
			}
			var res search.Result
			if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if res.Stats.PayloadBytesDecompressed != 0 {
				t.Fatalf("%s project=%q decompressed %d payload bytes, want 0", actor.name, proj, res.Stats.PayloadBytesDecompressed)
			}
			if len(res.Rows) != 4 {
				t.Fatalf("%s project=%q returned %d rows, want 4 (in1+out1 for archive+live)", actor.name, proj, len(res.Rows))
			}
			var sawLive, sawArchive bool
			for _, h := range res.Rows {
				if h.Source == "live" {
					sawLive = true
				} else if h.Source == "archive" {
					sawArchive = true
				}
				if len(h.Payloads) != 0 {
					t.Fatalf("%s project=%q returned payloads %+v", actor.name, proj, h.Payloads)
				}
			}
			if !sawLive || !sawArchive {
				t.Fatalf("%s project=%q missing sources: live=%v archive=%v", actor.name, proj, sawLive, sawArchive)
			}
		}
		if rec := postSearch(actor.tok, []string{"", "raw"}); rec.Code != http.StatusForbidden {
			t.Fatalf("%s project=['','raw'] = %d, want 403 (%s)", actor.name, rec.Code, rec.Body.String())
		}
	}
}
