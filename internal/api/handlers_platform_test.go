// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"database/sql"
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
	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	"github.com/pjlammertyn/joy-connect/internal/library"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestPlatformRoutesConnectionsGrantsLibrariesBlobsDICOM(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "api-plat.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO flows(id, name, definition_json, definition_hash, created_at_ns, updated_at_ns) VALUES ('f1', 'Flow 1', '{}', 'h', 1, 1)`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}

	azStore, err := authz.NewStore(db, clock.Real(), nil)
	if err != nil {
		t.Fatal(err)
	}
	roles, _ := azStore.ListRoles(ctx)
	eval, err := authz.NewEvaluator(roles, authz.PolicyConfig{RequireAccessReason: true})
	if err != nil {
		t.Fatal(err)
	}
	aud, _ := audit.Open(ctx, audit.Options{DBPath: filepath.Join(tmp, "audit.db")})
	defer func() { _ = aud.Close() }()

	var mk secrets.MasterKey
	mk.ID = 1
	ring, _ := secrets.NewKeyRing(mk)

	authSvc, _ := auth.NewService(auth.Options{
		DB:      db,
		Authz:   azStore,
		KeyRing: ring,
		Audit:   aud,
		Config:  config.DefaultEngineConfig().Auth,
		Clock:   clock.Real(),
	})

	blStore, _ := blob.NewStore(blob.StoreOptions{RootDir: tmp, DB: db})
	cnStore, _ := connections.NewStore(db, nil, nil)
	libStore, _ := library.NewStore(library.StoreOptions{DB: db})

	reg := NewRegistry()
	if err := RegisterSystemRoutes(reg, SystemRouteDeps{ReadyCheck: func(context.Context) error { return nil }}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterPlatformRoutes(reg, PlatformRouteDeps{
		Blobs:       blStore,
		Connections: cnStore,
		Libraries:   libStore,
		Authz:       eval,
		Audit:       aud,
	}); err != nil {
		t.Fatal(err)
	}

	idem, _ := NewIdempotencyStore(db, clock.Real(), time.Hour)
	mreg, _ := metrics.NewRegistry()
	handler, err := BuildHandler(reg, Dependencies{
		Auth:        authSvc,
		Authz:       eval,
		Audit:       aud,
		Idempotency: idem,
		Metrics:     mreg,
		Clock:       clock.Real(),
		APIConfig:   config.DefaultEngineConfig().API,
	})
	if err != nil {
		t.Fatal(err)
	}

	bt, _, err := authSvc.EnsureBootstrapToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	adminUser, err := authSvc.CompleteBootstrap(ctx, bt, "admin", "StrongPass-2026-1!")
	if err != nil {
		t.Fatal(err)
	}
	scopes := []authz.Perm{
		authz.PermConnectionRead, authz.PermConnectionWrite, authz.PermConnectionTest,
		authz.PermGrantApprove,
		authz.PermLibraryRead, authz.PermLibraryWrite, authz.PermLibraryPublish,
		authz.PermLibraryApprove, authz.PermLibraryDelete,
		authz.PermScriptTest, authz.PermMessageReadContent, authz.PermSystemRead,
	}
	tok, err := authSvc.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID:    adminUser.ID,
		Name:      "plat-test",
		Scopes:    scopes,
		CreatedBy: adminUser.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
		var rBody []byte
		if body != nil {
			rBody, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(rBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tok.Plaintext)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Connections CRUD + Test
	rec := doReq(http.MethodPost, "/api/v1/connections", map[string]any{
		"name":    "pacs_lab",
		"kind":    "dicom_ae",
		"enabled": true,
		"config":  map[string]any{"ae_title": "PACS", "host": "pacs.local"},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("createConnection = %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/connections", nil, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "pacs_lab") {
		t.Fatalf("listConnections = %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/api/v1/connections/pacs_lab/test", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("testConnection = %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodGet, "/api/v1/connections/pacs_lab", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("getConnection = %d", rec.Code)
	}
	if rec := doReq(http.MethodPut, "/api/v1/connections/pacs_lab", map[string]any{
		"kind": "dicom_ae", "enabled": true, "config": map[string]any{"ae_title": "PACS2", "host": "pacs2.local"},
	}, nil); rec.Code != http.StatusOK {
		t.Fatalf("updateConnection = %d %s", rec.Code, rec.Body.String())
	}

	// 2. Grants create + self-approval blocked (403) + distinct approver succeeds + delete
	approverUser, err := authSvc.CreateUser(ctx, auth.CreateUserInput{
		Username: "secadmin2",
		Password: "StrongApprover-2026-1!",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := azStore.PutBindings(ctx, approverUser.ID, []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, adminUser.ID); err != nil {
		t.Fatal(err)
	}
	approverTok, err := authSvc.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID:    approverUser.ID,
		Name:      "plat-approver",
		Scopes:    []authz.Perm{authz.PermGrantApprove},
		CreatedBy: adminUser.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	gRec := doReq(http.MethodPost, "/api/v1/grants", map[string]any{
		"flow_id":      "f1",
		"profile_name": "pacs_lab",
		"capabilities": []string{"c_echo"},
	}, nil)
	if gRec.Code != http.StatusCreated {
		t.Fatalf("requestGrant = %d %s", gRec.Code, gRec.Body.String())
	}
	var gObj connections.Grant
	_ = json.Unmarshal(gRec.Body.Bytes(), &gObj)
	if selfRec := doReq(http.MethodPost, "/api/v1/grants/"+gObj.ID+"/approve", nil, nil); selfRec.Code != http.StatusForbidden {
		t.Fatalf("self-approveGrant = %d, want 403 (%s)", selfRec.Code, selfRec.Body.String())
	}
	if appRec := doReq(http.MethodPost, "/api/v1/grants/"+gObj.ID+"/approve", nil, map[string]string{
		"Authorization": "Bearer " + approverTok.Plaintext,
	}); appRec.Code != http.StatusOK {
		t.Fatalf("approveGrant = %d %s", appRec.Code, appRec.Body.String())
	}
	if lRec := doReq(http.MethodGet, "/api/v1/grants?flow_id=f1", nil, nil); lRec.Code != http.StatusOK {
		t.Fatalf("listGrants = %d", lRec.Code)
	}

	// 3. Versioned libraries save, test (std.v2tofhir & user draft), publish, where-used, delete
	if lRec := doReq(http.MethodGet, "/api/v1/library-versions", nil, nil); lRec.Code != http.StatusOK || !strings.Contains(lRec.Body.String(), "std.v2tofhir") {
		t.Fatalf("listLibraryVersions = %d %s", lRec.Code, lRec.Body.String())
	}
	if sRec := doReq(http.MethodPost, "/api/v1/library-versions", map[string]any{
		"name":      "team.fmt",
		"version":   "1.0.0",
		"code":      `local M = {}; function M.hi() return "ok" end; return M`,
		"test_code": `local m = require("team.fmt"); assert(m.hi() == "ok")`,
	}, nil); sRec.Code != http.StatusOK {
		t.Fatalf("saveLibraryDraft = %d %s", sRec.Code, sRec.Body.String())
	}
	if tRec := doReq(http.MethodPost, "/api/v1/library-versions/team.fmt/1.0.0/test", map[string]any{}, nil); tRec.Code != http.StatusOK || !strings.Contains(tRec.Body.String(), `"passed":true`) {
		t.Fatalf("testLibraryVersion = %d %s", tRec.Code, tRec.Body.String())
	}
	if pRec := doReq(http.MethodPost, "/api/v1/library-versions/team.fmt/1.0.0/publish", nil, nil); pRec.Code != http.StatusOK {
		t.Fatalf("publishLibraryVersion = %d %s", pRec.Code, pRec.Body.String())
	}
	if wRec := doReq(http.MethodGet, "/api/v1/library-versions/team.fmt/where-used", nil, nil); wRec.Code != http.StatusOK {
		t.Fatalf("whereUsed = %d", wRec.Code)
	}

	// 4. Blobs download with reason check + Range request
	ref, lease, _ := blStore.Put(ctx, strings.NewReader("0123456789abcdef"), blob.PutOptions{Type: "application/pdf"})
	defer func() { _ = lease.Release(ctx) }()

	if bDeny := doReq(http.MethodGet, "/api/v1/blobs/"+ref.Hex(), nil, nil); bDeny.Code == http.StatusOK {
		t.Fatalf("expected missing X-Access-Reason denial, got 200")
	}
	bOK := doReq(http.MethodGet, "/api/v1/blobs/"+ref.Hex(), nil, map[string]string{
		"X-Access-Reason": "chart-review",
		"Range":           "bytes=2-5",
	})
	if bOK.Code != http.StatusPartialContent || bOK.Body.String() != "2345" {
		t.Fatalf("blob Range download = (%d, %q)", bOK.Code, bOK.Body.String())
	}

	// 5. DICOM conformance
	if dcRec := doReq(http.MethodGet, "/api/v1/dicom/conformance", nil, nil); dcRec.Code != http.StatusOK || !strings.Contains(dcRec.Body.String(), "JOY_CONNECT") {
		t.Fatalf("getDICOMConformance = %d %s", dcRec.Code, dcRec.Body.String())
	}

	// Cleanup routes
	_ = doReq(http.MethodDelete, "/api/v1/library-versions/team.fmt/1.0.0", nil, nil)
	if dRec := doReq(http.MethodPost, "/api/v1/library-versions", map[string]any{
		"name":    "team.delall",
		"version": "1.0.0",
		"code":    `local M = {}; return M`,
	}, nil); dRec.Code != http.StatusOK {
		t.Fatalf("saveLibraryDraft delall = %d %s", dRec.Code, dRec.Body.String())
	}
	if delAll := doReq(http.MethodDelete, "/api/v1/library-versions/team.delall", nil, nil); delAll.Code != http.StatusNoContent {
		t.Fatalf("deleteLibraryAllVersions = %d %s", delAll.Code, delAll.Body.String())
	}
	_ = doReq(http.MethodDelete, "/api/v1/grants/"+gObj.ID, nil, nil)
	_ = doReq(http.MethodDelete, "/api/v1/connections/pacs_lab", nil, nil)

	// Cover nil-store 501 fallback branches & invalid blob hash
	if rec := doReq(http.MethodGet, "/api/v1/blobs/not-hex", nil, map[string]string{"X-Access-Reason": "r"}); rec.Code == http.StatusOK {
		t.Fatalf("expected invalid blob hash error, got 200")
	}
	nilReg := NewRegistry()
	_ = RegisterPlatformRoutes(nilReg, PlatformRouteDeps{})
	nilH, _ := BuildHandler(nilReg, Dependencies{Auth: authSvc, Authz: eval, Audit: aud, Idempotency: idem, Metrics: mreg, Clock: clock.Real(), APIConfig: config.DefaultEngineConfig().API})
	for _, path := range []string{"/api/v1/connections", "/api/v1/grants", "/api/v1/library-versions", "/api/v1/blobs/" + ref.Hex()} {
		r501 := httptest.NewRequest(http.MethodGet, path, nil)
		r501.Header.Set("Authorization", "Bearer "+tok.Plaintext)
		r501.Header.Set("X-Access-Reason", "test")
		w501 := httptest.NewRecorder()
		nilH.ServeHTTP(w501, r501)
		if w501.Code != http.StatusNotImplemented {
			t.Fatalf("GET %s with nil stores = %d, want 501", path, w501.Code)
		}
	}
	// Cover POST / PUT / DELETE 501 & validation errors
	for _, tc := range []struct {
		m, p, b string
	}{
		{http.MethodPost, "/api/v1/connections", `{}`},
		{http.MethodGet, "/api/v1/connections/a", ``},
		{http.MethodPut, "/api/v1/connections/a", `{}`},
		{http.MethodDelete, "/api/v1/connections/a", ``},
		{http.MethodPost, "/api/v1/connections/a/test", ``},
		{http.MethodPost, "/api/v1/grants", `{}`},
		{http.MethodPost, "/api/v1/grants/g/approve", ``},
		{http.MethodDelete, "/api/v1/grants/g", ``},
		{http.MethodPost, "/api/v1/library-versions", `{}`},
		{http.MethodPost, "/api/v1/library-versions/a/1/publish", ``},
		{http.MethodPost, "/api/v1/library-versions/a/1/test", `{}`},
		{http.MethodGet, "/api/v1/library-versions/a/where-used", ``},
		{http.MethodDelete, "/api/v1/library-versions/a/1", ``},
	} {
		req501 := httptest.NewRequest(tc.m, tc.p, strings.NewReader(tc.b))
		req501.Header.Set("Authorization", "Bearer "+tok.Plaintext)
		req501.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		nilH.ServeHTTP(w, req501)
		if w.Code != http.StatusNotImplemented {
			t.Fatalf("%s %s = %d, want 501", tc.m, tc.p, w.Code)
		}
	}
	if recBad := doReq(http.MethodPost, "/api/v1/connections", map[string]any{"name": "BAD"}, nil); recBad.Code == http.StatusOK {
		t.Fatal("expected invalid connection error")
	}
	if rec404 := doReq(http.MethodGet, "/api/v1/connections/nonexistent", nil, nil); rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 nonexistent connection, got %d", rec404.Code)
	}
	if rec400 := doReq(http.MethodPost, "/api/v1/grants", map[string]any{"flow_id": ""}, nil); rec400.Code == http.StatusCreated {
		t.Fatal("expected invalid grant error")
	}
}
