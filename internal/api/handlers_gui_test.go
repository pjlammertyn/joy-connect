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
	allCRec := doReq(http.MethodGet, "/api/v1/connectors", nil)
	if allCRec.Code != http.StatusOK {
		t.Fatalf("GET /connectors = %d %s", allCRec.Code, allCRec.Body.String())
	}
	var allCResp ConnectorListResponse
	if err := json.Unmarshal(allCRec.Body.Bytes(), &allCResp); err != nil {
		t.Fatalf("decode /connectors: %v", err)
	}
	var foundMLLPIn *ConnectorDescriptor
	for i := range allCResp.Items {
		if allCResp.Items[i].Type == "mllp" && allCResp.Items[i].Kind == "input" {
			foundMLLPIn = &allCResp.Items[i]
			break
		}
	}
	if foundMLLPIn == nil {
		t.Fatalf("GET /connectors missing mllp input descriptor")
	}
	for _, wantField := range []string{"listen_address", "port", "tls.enabled", "ack_policy"} {
		found := false
		for _, f := range foundMLLPIn.Fields {
			if f.Name == wantField {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("GET /connectors mllp input missing field %q", wantField)
		}
	}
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

	// 1b. MLLP input & output descriptors default TLS on via radio button with plaintext warning and optional mTLS.
	assertMLLPTLSSchema := func(kind string, wantMTLSFields []string) {
		t.Helper()
		rec := doReq(http.MethodGet, "/api/v1/connectors/mllp/schema?kind="+kind, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /connectors/mllp/schema?kind=%s = %d %s", kind, rec.Code, rec.Body.String())
		}
		var desc ConnectorDescriptor
		if err := json.Unmarshal(rec.Body.Bytes(), &desc); err != nil {
			t.Fatalf("decode mllp %s schema: %v", kind, err)
		}
		tlsDef, ok := desc.Defaults["tls"].(map[string]any)
		if !ok || tlsDef["enabled"] != true {
			t.Fatalf("mllp %s defaults.tls.enabled = %#v, want true", kind, desc.Defaults["tls"])
		}
		fieldByName := make(map[string]ConnectorFieldSchema, len(desc.Fields))
		for _, f := range desc.Fields {
			fieldByName[f.Name] = f
		}
		en, ok := fieldByName["tls.enabled"]
		if !ok || en.Type != "radio" || en.Default != true {
			t.Fatalf("mllp %s tls.enabled = %+v, want radio default=true", kind, en)
		}
		hasFalseOpt := false
		for _, opt := range en.Options {
			if opt.Value == false {
				hasFalseOpt = true
			}
		}
		if !hasFalseOpt || en.WarningMessage == "" || len(en.WarningWhen) != 1 || len(en.WarningWhen[0].Values) != 1 || en.WarningWhen[0].Values[0] != false {
			t.Fatalf("mllp %s tls.enabled missing false option or security warning: %+v", kind, en)
		}
		for _, name := range wantMTLSFields {
			if _, ok := fieldByName[name]; !ok {
				t.Fatalf("mllp %s missing optional mTLS field %q", kind, name)
			}
		}
	}
	assertMLLPTLSSchema("input", []string{"tls.client_auth", "tls.client_ca_ref", "tls.allow_peers"})
	assertMLLPTLSSchema("output", []string{"tls.mtls_enabled", "tls.client_cert_ref", "tls.client_key_ref"})

	// 1c. Default data types and removal of misplaced properties.outbound_type on script connector.
	assertConnectorDefaults := func(typ, kind, wantIn, wantOut string) {
		t.Helper()
		rec := doReq(http.MethodGet, "/api/v1/connectors/"+typ+"/schema?kind="+kind, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /connectors/%s/schema?kind=%s = %d %s", typ, kind, rec.Code, rec.Body.String())
		}
		var desc ConnectorDescriptor
		if err := json.Unmarshal(rec.Body.Bytes(), &desc); err != nil {
			t.Fatalf("decode %s schema: %v", typ, err)
		}
		if desc.DefaultInboundType != wantIn || desc.DefaultOutboundType != wantOut {
			t.Fatalf("%s (%s) defaults = (%q, %q), want (%q, %q)", typ, kind, desc.DefaultInboundType, desc.DefaultOutboundType, wantIn, wantOut)
		}
		if typ == "script" {
			for _, f := range desc.Fields {
				if f.Name == "outbound_type" {
					t.Fatalf("script connector must not expose properties.outbound_type")
				}
			}
		}
	}
	assertConnectorDefaults("mllp", "input", "hl7v2", "")
	assertConnectorDefaults("mllp", "output", "", "hl7v2")
	assertConnectorDefaults("fhir-listener", "input", "fhir", "")
	assertConnectorDefaults("dicom-scp", "input", "dicom", "")
	assertConnectorDefaults("script", "internal", "", "")
	assertConnectorDefaults("db-reader", "input", "json", "")
	assertConnectorDefaults("db-writer", "output", "", "json")
	assertConnectorDefaults("smtp-sender", "output", "", "raw")
	assertConnectorDefaults("soap-listener", "input", "xml", "")
	assertConnectorDefaults("soap-sender", "output", "", "xml")
	assertConnectorDefaults("document-writer", "output", "", "raw")

	// 1e. Verify plaintext security warnings on DB, SMTP, HTTP, SOAP, and DICOM schemas.
	for _, tc := range []struct {
		typ   string
		kind  string
		field string
		val   any
	}{
		{"db-reader", "input", "encrypt", false},
		{"db-writer", "output", "encrypt", false},
		{"smtp-sender", "output", "encryption", "none"},
		{"http-listener", "input", "tls.enabled", false},
		{"soap-listener", "input", "tls.enabled", false},
		{"dicom-scp", "input", "tls.enabled", false},
		{"dicom-sender", "output", "tls.enabled", false},
	} {
		rec := doReq(http.MethodGet, "/api/v1/connectors/"+tc.typ+"/schema?kind="+tc.kind, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /connectors/%s/schema?kind=%s = %d", tc.typ, tc.kind, rec.Code)
		}
		var desc ConnectorDescriptor
		if err := json.Unmarshal(rec.Body.Bytes(), &desc); err != nil {
			t.Fatalf("decode %s: %v", tc.typ, err)
		}
		var found *ConnectorFieldSchema
		for i := range desc.Fields {
			if desc.Fields[i].Name == tc.field {
				found = &desc.Fields[i]
				break
			}
		}
		if found == nil || found.WarningMessage == "" || len(found.WarningWhen) == 0 {
			t.Fatalf("%s (%s) field %q missing security warning", tc.typ, tc.kind, tc.field)
		}
	}

	// 1d. Data types configuration catalog endpoint (/api/v1/datatypes).
	dtRec := doReq(http.MethodGet, "/api/v1/datatypes", nil)
	if dtRec.Code != http.StatusOK {
		t.Fatalf("GET /datatypes = %d %s", dtRec.Code, dtRec.Body.String())
	}
	var dtResp DataTypeListResponse
	if err := json.Unmarshal(dtRec.Body.Bytes(), &dtResp); err != nil {
		t.Fatalf("decode /datatypes: %v", err)
	}
	byType := make(map[string]DataTypeDescriptor, len(dtResp.Items))
	for _, d := range dtResp.Items {
		byType[d.Type] = d
	}
	for _, want := range []string{"hl7v2", "xml", "json", "fhir", "dicom", "raw"} {
		if _, ok := byType[want]; !ok {
			t.Fatalf("GET /datatypes missing %q", want)
		}
	}
	hasField := func(fields []ConnectorFieldSchema, name string) bool {
		for _, f := range fields {
			if f.Name == name {
				return true
			}
		}
		return false
	}
	for _, name := range []string{"convert_line_breaks", "segment_delimiter", "ack_mode", "batch_enabled"} {
		if !hasField(byType["hl7v2"].InboundFields, name) {
			t.Fatalf("hl7v2 inbound_fields missing %q", name)
		}
	}
	if hasField(byType["hl7v2"].InboundFields, "strict") {
		t.Fatal(`hl7v2 inbound_fields unexpectedly contains "strict"`)
	}
	if hasField(byType["hl7v2"].OutboundFields, "strict") {
		t.Fatal(`hl7v2 outbound_fields unexpectedly contains "strict"`)
	}
	for _, name := range []string{"strip_namespaces", "split_batch_by"} {
		if !hasField(byType["xml"].InboundFields, name) {
			t.Fatalf("xml inbound_fields missing %q", name)
		}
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

	// Install built-in demo flows via POST /api/v1/flows/demos (create then idempotent update).
	demo1 := doReq(http.MethodPost, "/api/v1/flows/demos", nil)
	if demo1.Code != http.StatusOK {
		t.Fatalf("installDemoFlows first call = %d body=%s", demo1.Code, demo1.Body.String())
	}
	var demoRes1 InstallDemosResponse
	if err := json.Unmarshal(demo1.Body.Bytes(), &demoRes1); err != nil {
		t.Fatalf("decode InstallDemosResponse: %v", err)
	}
	if len(demoRes1.Items) != 2 {
		t.Fatalf("expected 2 demo flows, got %d", len(demoRes1.Items))
	}
	if demoRes1.Items[0].Revision != 1 || demoRes1.Items[1].Revision != 1 {
		t.Fatalf("expected rev 1 on initial install, got %d, %d", demoRes1.Items[0].Revision, demoRes1.Items[1].Revision)
	}
	demo2 := doReq(http.MethodPost, "/api/v1/flows/demos", nil)
	if demo2.Code != http.StatusOK {
		t.Fatalf("installDemoFlows second call = %d body=%s", demo2.Code, demo2.Body.String())
	}
	var demoRes2 InstallDemosResponse
	if err := json.Unmarshal(demo2.Body.Bytes(), &demoRes2); err != nil {
		t.Fatalf("decode InstallDemosResponse 2: %v", err)
	}
	if len(demoRes2.Items) != 2 {
		t.Fatalf("expected 2 demo flows on update, got %d", len(demoRes2.Items))
	}
	if demoRes2.Items[0].ID != demoRes1.Items[0].ID || demoRes2.Items[0].Revision != 1 {
		t.Fatalf("expected idempotent update of flow 0, got id=%s rev=%d (want %s rev=1)",
			demoRes2.Items[0].ID, demoRes2.Items[0].Revision, demoRes1.Items[0].ID)
	}

	// Built-in "all" workspace: persist via PUT (admin + flow-developer without config:write), no duplicates in GET, reject DELETE.
	allUpd := doReq(http.MethodPut, "/api/v1/workspaces/all", UpsertWorkspaceRequest{
		Name: "Ignored", Shared: true, Layout: json.RawMessage(`{"nodes":{"f1":{"x":120,"y":60}}}`),
	})
	if allUpd.Code != http.StatusOK {
		t.Fatalf("PUT /workspaces/all (admin) = %d %s", allUpd.Code, allUpd.Body.String())
	}
	var allWs WorkspaceRecord
	_ = json.Unmarshal(allUpd.Body.Bytes(), &allWs)
	if allWs.ID != "all" || allWs.Name != "All flows" || !allWs.Shared || allWs.Revision != 2 {
		t.Fatalf("unexpected PUT /workspaces/all response: %+v", allWs)
	}
	allList := doReq(http.MethodGet, "/api/v1/workspaces", nil)
	if allList.Code != http.StatusOK {
		t.Fatalf("GET /workspaces = %d %s", allList.Code, allList.Body.String())
	}
	var listResp WorkspaceListResponse
	_ = json.Unmarshal(allList.Body.Bytes(), &listResp)
	allCount := 0
	var foundAll WorkspaceRecord
	for _, item := range listResp.Items {
		if item.ID == "all" {
			allCount++
			foundAll = item
		}
	}
	if allCount != 1 || !bytes.Contains(foundAll.Layout, []byte(`"x":120`)) {
		t.Fatalf("expected single persisted 'all' workspace, got count=%d item=%+v", allCount, foundAll)
	}
	allOpUpd := doOpReq(http.MethodPut, "/api/v1/workspaces/all", UpsertWorkspaceRequest{
		Name: "All flows", Shared: true, Layout: json.RawMessage(`{"nodes":{"f1":{"x":240,"y":80}}}`),
	})
	if allOpUpd.Code != http.StatusOK {
		t.Fatalf("PUT /workspaces/all (flow-developer) = %d %s", allOpUpd.Code, allOpUpd.Body.String())
	}
	if rec := doReq(http.MethodDelete, "/api/v1/workspaces/all", nil); rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("DELETE /workspaces/all = %d, want 422", rec.Code)
	}

	// Strict flow-writer -> flow-reader link semantics:
	// (a) Source without flow-writer rejected when ensure_target_reader=false even if target has flow-reader.
	srcNoWriter, err := flowStore.Create(ctx, flows.CreateInput{
		Name: "src-no-writer", Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes:   []flows.Node{{ID: "in1", Kind: flows.NodeInput, Type: "mllp"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	dstWithReader, err := flowStore.Create(ctx, flows.CreateInput{
		Name: "dst-with-reader", Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes:   []flows.Node{{ID: "reader-1", Kind: flows.NodeInput, Type: "flow-reader"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec := doReq(http.MethodPost, "/api/v1/flow-links", CreateFlowLinkRequest{
		From: srcNoWriter.ID, To: dstWithReader.ID, EnsureTargetReader: false,
	}); rec.Code != http.StatusUnprocessableEntity || !bytes.Contains(rec.Body.Bytes(), []byte("no flow-writer output node")) {
		t.Fatalf("expected 422 missing flow-writer detail, got %d %s", rec.Code, rec.Body.String())
	}
	// (b) Source with unwired flow-writer reuses that node in place (no duplicate) and DELETE clears target_flow_id keeping the node.
	srcWithWriter, err := flowStore.Create(ctx, flows.CreateInput{
		Name: "src-with-writer", Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in1", Kind: flows.NodeInput, Type: "mllp"},
				{ID: "fw-1", Name: "Out Flow", Kind: flows.NodeOutput, Type: "flow-writer", Properties: json.RawMessage(`{"ack_mode":"processed"}`)},
			},
			Edges: []flows.Edge{{From: "in1", To: "fw-1"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	reuseRec := doReq(http.MethodPost, "/api/v1/flow-links", CreateFlowLinkRequest{
		From: srcWithWriter.ID, To: dstWithReader.ID, EnsureTargetReader: false,
	})
	if reuseRec.Code != http.StatusCreated {
		t.Fatalf("POST /flow-links (reuse writer) = %d %s", reuseRec.Code, reuseRec.Body.String())
	}
	var reuseResp FlowLinkResponse
	_ = json.Unmarshal(reuseRec.Body.Bytes(), &reuseResp)
	if reuseResp.WriterNodeID != "fw-1" || reuseResp.TargetReaderID != "reader-1" {
		t.Fatalf("expected reused fw-1 -> reader-1, got %+v", reuseResp)
	}
	afterLink, err := flowStore.Get(ctx, srcWithWriter.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterLink.Definition.Nodes) != 2 || len(afterLink.Definition.Edges) != 1 {
		t.Fatalf("expected no duplicate writer node or edge, got %d nodes / %d edges", len(afterLink.Definition.Nodes), len(afterLink.Definition.Edges))
	}
	if rec := doReq(http.MethodDelete, "/api/v1/flow-links/"+reuseResp.LinkID, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE reused flow-link = %d %s", rec.Code, rec.Body.String())
	}
	afterDel, err := flowStore.Get(ctx, srcWithWriter.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterDel.Definition.Nodes) != 2 {
		t.Fatalf("expected flow-writer node preserved on delete, got %d nodes", len(afterDel.Definition.Nodes))
	}
	var wp map[string]any
	_ = json.Unmarshal(afterDel.Definition.Nodes[1].Properties, &wp)
	if wp["target_flow_id"] != "" || wp["target_node_id"] != "" {
		t.Fatalf("expected target_flow_id/target_node_id cleared, got %+v", wp)
	}
	if rec := doReq(http.MethodDelete, "/api/v1/flow-links/"+reuseResp.LinkID, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE already-unwired flow-link = %d, want 404", rec.Code)
	}
}
