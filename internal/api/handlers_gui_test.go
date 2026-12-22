// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestGUIRoutesConnectorsWorkspacesFlowLinksTraceAndClientErrors(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)
	dir := t.TempDir()

	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(dir, "cp.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	aud, err := audit.Open(ctx, audit.Options{DBPath: filepath.Join(dir, "audit.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = aud.Close() }()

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
	authSvc, err := auth.NewService(auth.Options{
		DB:             db,
		Authz:          azStore,
		Audit:          aud,
		Config:         config.DefaultEngineConfig().Auth,
		RateLimit:      config.DefaultEngineConfig().API.RateLimit,
		Clock:          clk,
		IDGen:          idg,
		Argon2Override: &auth.Argon2Params{MemoryKiB: 8192, Iterations: 1, Parallelism: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	adminUser, err := authSvc.CreateUser(ctx, auth.CreateUserInput{
		Username: "guiadmin", Password: "AdminPassword!2026", CreatedBy: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := azStore.PutBindings(ctx, adminUser.ID, []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, "test"); err != nil {
		t.Fatal(err)
	}
	tok, err := authSvc.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID: adminUser.ID, Name: "gui-tok", CreatedBy: "test",
		Scopes: []authz.Perm{
			authz.PermFlowRead, authz.PermFlowWrite, authz.PermConfigWrite, authz.PermMessageReadMeta,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	flowStore, err := flows.NewStore(db, clk, idg, nil)
	if err != nil {
		t.Fatal(err)
	}
	liveStore, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}

	reg := NewRegistry()
	if err := RegisterGUIRoutes(reg, GUIRouteDeps{
		DB: db, Flows: flowStore, Live: liveStore, Authz: eval, Audit: aud,
		Clock: clk, IDGen: idg, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}); err != nil {
		t.Fatalf("RegisterGUIRoutes: %v", err)
	}
	if err := RegisterGUIRoutes(nil, GUIRouteDeps{}); err == nil {
		t.Fatal("expected error for nil registry")
	}

	h, err := BuildHandler(reg, Dependencies{
		Auth: authSvc, Authz: eval, Audit: aud, Clock: clk, IDGen: idg,
		APIConfig: config.DefaultEngineConfig().API, Version: "test",
	})
	if err != nil {
		t.Fatalf("BuildHandler: %v", err)
	}

	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, r)
		req.Header.Set("Authorization", "Bearer "+tok.Plaintext)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Connectors registry & schema lookup.
	cRec := doReq(http.MethodGet, "/api/v1/connectors?kind=output", nil)
	if cRec.Code != http.StatusOK || !bytes.Contains(cRec.Body.Bytes(), []byte("dicom-worklist")) {
		t.Fatalf("GET /connectors = %d %s", cRec.Code, cRec.Body.String())
	}
	if sRec := doReq(http.MethodGet, "/api/v1/connectors/fhir-sender/schema", nil); sRec.Code != http.StatusOK {
		t.Fatalf("GET /connectors/fhir-sender/schema = %d", sRec.Code)
	}
	if s404 := doReq(http.MethodGet, "/api/v1/connectors/nonexistent/schema", nil); s404.Code != http.StatusNotFound {
		t.Fatalf("missing connector = %d, want 404", s404.Code)
	}

	// 2. Workspaces CRUD.
	wCreate := doReq(http.MethodPost, "/api/v1/workspaces", UpsertWorkspaceRequest{
		Name: "Clinical Core", Shared: true, Layout: json.RawMessage(`{"nodes":{"f1":{"x":10,"y":20}}}`),
	})
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("POST /workspaces = %d %s", wCreate.Code, wCreate.Body.String())
	}
	var ws WorkspaceRecord
	_ = json.Unmarshal(wCreate.Body.Bytes(), &ws)
	if wList := doReq(http.MethodGet, "/api/v1/workspaces", nil); wList.Code != http.StatusOK || !bytes.Contains(wList.Body.Bytes(), []byte("Clinical Core")) {
		t.Fatalf("GET /workspaces = %d %s", wList.Code, wList.Body.String())
	}
	if wUpd := doReq(http.MethodPut, "/api/v1/workspaces/"+ws.ID, UpsertWorkspaceRequest{
		Name: "Clinical Core v2", Shared: true, Layout: json.RawMessage(`{"nodes":{}}`),
	}); wUpd.Code != http.StatusOK {
		t.Fatalf("PUT /workspaces = %d %s", wUpd.Code, wUpd.Body.String())
	}
	if wDel := doReq(http.MethodDelete, "/api/v1/workspaces/"+ws.ID, nil); wDel.Code != http.StatusNoContent {
		t.Fatalf("DELETE /workspaces = %d %s", wDel.Code, wDel.Body.String())
	}
	if wBad := doReq(http.MethodPost, "/api/v1/workspaces", UpsertWorkspaceRequest{Name: ""}); wBad.Code != http.StatusUnprocessableEntity {
		t.Fatalf("empty workspace name = %d, want 422", wBad.Code)
	}

	// 3. Transactional cross-flow links + cycle rejection + delete cleanup.
	flA, err := flowStore.Create(ctx, flows.CreateInput{
		Name: "adt-in", Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes:   []flows.Node{{ID: "in1", Kind: flows.NodeInput, Type: "mllp"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	flB, err := flowStore.Create(ctx, flows.CreateInput{
		Name: "billing-out", Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes:   []flows.Node{{ID: "out1", Kind: flows.NodeOutput, Type: "http-sender"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Missing flow-reader rejected when EnsureTargetReader=false.
	if rec := doReq(http.MethodPost, "/api/v1/flow-links", CreateFlowLinkRequest{From: flA.ID, To: flB.ID}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 without ensure_target_reader, got %d", rec.Code)
	}
	linkRec := doReq(http.MethodPost, "/api/v1/flow-links", CreateFlowLinkRequest{
		From: flA.ID, To: flB.ID, EnsureTargetReader: true,
	})
	if linkRec.Code != http.StatusCreated {
		t.Fatalf("POST /flow-links = %d %s", linkRec.Code, linkRec.Body.String())
	}
	var linkResp FlowLinkResponse
	_ = json.Unmarshal(linkRec.Body.Bytes(), &linkResp)
	if linkResp.FromRevision != 2 || linkResp.ToRevision != 2 {
		t.Fatalf("expected both flows bumped to rev 2, got %+v", linkResp)
	}
	// Reverse link B -> A creates a cycle -> rejected 422.
	if cycRec := doReq(http.MethodPost, "/api/v1/flow-links", CreateFlowLinkRequest{
		From: flB.ID, To: flA.ID, EnsureTargetReader: true,
	}); cycRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for cross-flow cycle, got %d", cycRec.Code)
	}
	// Delete link cleans both flows.
	if delRec := doReq(http.MethodDelete, "/api/v1/flow-links/"+linkResp.LinkID, nil); delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /flow-links = %d %s", delRec.Code, delRec.Body.String())
	}

	// 4. Client error telemetry sink.
	if errRec := doReq(http.MethodPost, "/api/v1/client-errors", ClientErrorRequest{
		App: "designer", Route: "/flows/f1", Code: "RENDER_ERR", Message: "sample non-phi error",
	}); errRec.Code != http.StatusAccepted {
		t.Fatalf("POST /client-errors = %d, want 202", errRec.Code)
	}

	// 5. Related messages (Flow Trace).
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO live_messages(flow_id, message_id, source_node_id, received_at_ns, status, correlation_id) VALUES (?, 1, 'in1', 100, 'SENT', 'corr-xyz'), (?, 2, 'flow-reader', 200, 'SENT', 'corr-xyz')`,
				flA.ID, flB.ID)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	relRec := doReq(http.MethodGet, "/api/v1/flows/"+flA.ID+"/messages/1/related", nil)
	if relRec.Code != http.StatusOK {
		t.Fatalf("GET related = %d %s", relRec.Code, relRec.Body.String())
	}
	var relResp RelatedMessagesResponse
	_ = json.Unmarshal(relRec.Body.Bytes(), &relResp)
	if relResp.CorrelationID != "corr-xyz" || len(relResp.Items) != 2 {
		t.Fatalf("unexpected related messages: %+v", relResp)
	}

	// Edge/error paths for GUI handlers coverage.
	if rec := doReq(http.MethodPut, "/api/v1/workspaces/nonexistent", UpsertWorkspaceRequest{Name: "x"}); rec.Code != http.StatusNotFound {
		t.Fatalf("PUT missing workspace = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/api/v1/workspaces/nonexistent", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing workspace = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/api/v1/flow-links/bad-id", nil); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("DELETE bad link id = %d, want 422", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/api/v1/flow-links/"+flA.ID+":missing-writer", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing link = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/flow-links", CreateFlowLinkRequest{From: flA.ID, To: flA.ID}); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("POST self-loop = %d, want 422", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/api/v1/flows/"+flA.ID+"/messages/999999/related", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("GET missing message trace = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/api/v1/flows/"+flA.ID+"/messages/notanint/related", nil); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("GET bad message id = %d, want 422", rec.Code)
	}
	badJSONReq := httptest.NewRequest(http.MethodPost, "/api/v1/client-errors", bytes.NewBufferString("{bad"))
	badJSONReq.Header.Set("Authorization", "Bearer "+tok.Plaintext)
	badJSONReq.Header.Set("Content-Type", "application/json")
	badJSONRec := httptest.NewRecorder()
	h.ServeHTTP(badJSONRec, badJSONReq)
	if badJSONRec.Code != http.StatusBadRequest {
		t.Fatalf("POST invalid client error JSON = %d, want 400", badJSONRec.Code)
	}

	// Non-admin user without config:write cannot create shared workspaces or modify another user's private workspace.
	privWsRec := doReq(http.MethodPost, "/api/v1/workspaces", UpsertWorkspaceRequest{Name: "Admin Private", Shared: false})
	if privWsRec.Code != http.StatusCreated {
		t.Fatalf("create private ws = %d", privWsRec.Code)
	}
	var privWs WorkspaceRecord
	_ = json.Unmarshal(privWsRec.Body.Bytes(), &privWs)

	opUser, err := authSvc.CreateUser(ctx, auth.CreateUserInput{Username: "guidev", Password: "OpPassword!2026", CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	_ = azStore.PutBindings(ctx, opUser.ID, []authz.Binding{{RoleName: "flow-developer", ScopeKind: authz.ScopeGlobal}}, "test")
	opTok, err := authSvc.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID: opUser.ID, Name: "op-tok", CreatedBy: "test",
		Scopes: []authz.Perm{authz.PermFlowRead, authz.PermFlowWrite, authz.PermMessageReadMeta},
	})
	if err != nil {
		t.Fatal(err)
	}
	doOpReq := func(method, path string, body any) *httptest.ResponseRecorder {
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, r)
		req.Header.Set("Authorization", "Bearer "+opTok.Plaintext)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := doOpReq(http.MethodPost, "/api/v1/workspaces", UpsertWorkspaceRequest{Name: "Shared", Shared: true}); rec.Code != http.StatusForbidden {
		t.Fatalf("op create shared ws = %d, want 403", rec.Code)
	}
	if rec := doOpReq(http.MethodPut, "/api/v1/workspaces/"+privWs.ID, UpsertWorkspaceRequest{Name: "Hijack", Shared: false}); rec.Code != http.StatusForbidden {
		t.Fatalf("op edit other's private ws = %d, want 403", rec.Code)
	}
	if rec := doOpReq(http.MethodDelete, "/api/v1/workspaces/"+privWs.ID, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("op delete other's private ws = %d, want 403", rec.Code)
	}

	// Nil DB/Flows branches for GUI routes.
	nilReg := NewRegistry()
	if err := RegisterGUIRoutes(nilReg, GUIRouteDeps{}); err != nil {
		t.Fatal(err)
	}
	hNil, err := BuildHandler(nilReg, Dependencies{
		Auth: authSvc, Authz: eval, Audit: aud, Clock: clk, IDGen: idg,
		APIConfig: config.DefaultEngineConfig().API, Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		m, p string
		b    any
	}{
		{http.MethodPost, "/api/v1/workspaces", UpsertWorkspaceRequest{Name: "x"}},
		{http.MethodPut, "/api/v1/workspaces/w1", UpsertWorkspaceRequest{Name: "x"}},
		{http.MethodDelete, "/api/v1/workspaces/w1", nil},
		{http.MethodPost, "/api/v1/flow-links", CreateFlowLinkRequest{From: "a", To: "b"}},
		{http.MethodDelete, "/api/v1/flow-links/a:b", nil},
		{http.MethodGet, "/api/v1/flows/f1/messages/1/related", nil},
	} {
		var r io.Reader
		if tc.b != nil {
			raw, _ := json.Marshal(tc.b)
			r = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(tc.m, tc.p, r)
		req.Header.Set("Authorization", "Bearer "+tok.Plaintext)
		if tc.b != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		hNil.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("%s %s with nil deps = %d, want 501", tc.m, tc.p, rec.Code)
		}
	}

	// Additional branches: empty correlation_id trace, operator deleting own private workspace, linking into existing flow-reader.
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed2",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO live_messages(flow_id, message_id, source_node_id, received_at_ns, status, correlation_id) VALUES (?, 99, 'in1', 300, 'SENT', '')`,
				flA.ID)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	emptyTrace := doReq(http.MethodGet, "/api/v1/flows/"+flA.ID+"/messages/99/related", nil)
	if emptyTrace.Code != http.StatusOK {
		t.Fatalf("empty correlation trace = %d", emptyTrace.Code)
	}
	opPriv := doOpReq(http.MethodPost, "/api/v1/workspaces", UpsertWorkspaceRequest{Name: "Op Own", Shared: false})
	if opPriv.Code != http.StatusCreated {
		t.Fatalf("op create private = %d", opPriv.Code)
	}
	var opWs WorkspaceRecord
	_ = json.Unmarshal(opPriv.Body.Bytes(), &opWs)
	if rec := doOpReq(http.MethodDelete, "/api/v1/workspaces/"+opWs.ID, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("op delete own private = %d, want 204", rec.Code)
	}
	// Link into flB when flB already has a flow-reader node, then missing target 404.
	l2 := doReq(http.MethodPost, "/api/v1/flow-links", CreateFlowLinkRequest{
		From: flA.ID, To: flB.ID, WriterNodeID: "custom-writer", AckMode: "processed", EnsureTargetReader: true,
	})
	if l2.Code != http.StatusCreated {
		t.Fatalf("create link 2 = %d", l2.Code)
	}
	if rec := doReq(http.MethodDelete, "/api/v1/flow-links/"+flA.ID+":custom-writer", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete custom-writer = %d", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/flow-links", CreateFlowLinkRequest{From: "missing", To: flB.ID}); rec.Code != http.StatusNotFound {
		t.Fatalf("missing source flow = %d, want 404", rec.Code)
	}
}
