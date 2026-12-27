// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestWave4BulkNoAuthLeakAndStatusURLValidation(t *testing.T) {
	var extAuthSeen atomic.Value
	extSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		extAuthSeen.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"resourceType":"Patient","id":"p1"}` + "\n"))
	}))
	defer extSrv.Close()

	var attackerHit atomic.Bool
	attackerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer attackerSrv.Close()

	var pollCount atomic.Int32
	fhirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/$export":
			w.Header().Set("Content-Location", r.Header.Get("X-Test-Status-URL"))
			w.WriteHeader(http.StatusAccepted)
		case "/status":
			pollCount.Add(1)
			_ = json.NewEncoder(w).Encode(BulkManifest{
				TransactionTime:     "2026-06-01T00:00:00Z",
				RequiresAccessToken: false,
				Output:              []BulkOutputFile{{Type: "Patient", URL: extSrv.URL + "/p.ndjson"}},
			})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer fhirSrv.Close()

	// 1. requiresAccessToken=false must NOT send Bearer token to external pre-signed URL.
	cli := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{AllowAnyPublic: true, AllowPrivate: true, AllowedPorts: []int{80, 443, portOf(fhirSrv.URL), portOf(extSrv.URL), portOf(attackerSrv.URL)}},
		Auth:   httpx.AuthConfig{Type: httpx.AuthBearer, Token: "fhir-secret-token"},
	})
	var curStatusURL string
	cli.HTTPClient().Transport = headerInjectRT{base: cli.HTTPClient().Transport, hdr: "X-Test-Status-URL", val: &curStatusURL}

	curStatusURL = fhirSrv.URL + "/status"
	bc := NewBulkClient(cli, BulkConfig{BaseURL: fhirSrv.URL})
	res, err := bc.Run(context.Background(), BulkCheckpoint{}, nil, nil)
	if err != nil {
		t.Fatalf("BulkClient.Run failed: %v", err)
	}
	if res.FilesProcessed != 1 {
		t.Fatalf("expected 1 file processed, got %d", res.FilesProcessed)
	}
	if got, _ := extAuthSeen.Load().(string); got != "" {
		t.Fatalf("Bearer token leaked to unauthenticated bulk download URL: %q", got)
	}

	// 2. Cross-origin Content-Location statusURL rejected before polling or DELETE.
	curStatusURL = attackerSrv.URL + "/evil-status"
	if _, err := bc.Run(context.Background(), BulkCheckpoint{}, nil, nil); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected Forbidden for cross-origin Content-Location, got %v", err)
	}
	if attackerHit.Load() {
		t.Fatal("attacker Content-Location URL was polled or deleted")
	}

	// 3. tokenAllowedForURL rejects https->http downgrade and mismatched port.
	strictBC := NewBulkClient(cli, BulkConfig{
		BaseURL:    "https://fhir.example.org/r4",
		TokenHosts: []string{"cdn.example.org"},
	})
	if strictBC.tokenAllowedForURL("http://fhir.example.org/r4/status") {
		t.Fatal("expected http downgrade rejected when BaseURL is https")
	}
	if strictBC.tokenAllowedForURL("https://fhir.example.org:8443/r4/status") {
		t.Fatal("expected mismatched port rejected")
	}
	if !strictBC.tokenAllowedForURL("https://cdn.example.org/export.ndjson") {
		t.Fatal("expected explicit https TokenHosts default port allowed")
	}
}

func TestWave4ListenerAuthIDAndPollerSameOrigin(t *testing.T) {
	// Auth fail-closed when token empty
	lEmpty := NewListener(ListenerConfig{AuthType: httpx.AuthBearer}, nil, nil)
	req := httptest.NewRequest(http.MethodPost, "/Patient", bytes.NewReader([]byte(`{"resourceType":"Patient"}`)))
	req.Header.Set("Authorization", "Bearer ")
	rec := httptest.NewRecorder()
	lEmpty.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when bearer token empty, got %d", rec.Code)
	}

	// Invalid doc.ID() rejected & handler error not leaked
	l := NewListener(ListenerConfig{BasePath: "/fhir"}, nil, func(context.Context, string, []byte) error {
		return errors.New("secret-internal-db-dsn")
	})
	recErr := httptest.NewRecorder()
	l.ServeHTTP(recErr, httptest.NewRequest(http.MethodPost, "/fhir/Patient", strings.NewReader(`{"resourceType":"Patient","id":"valid-1"}`)))
	if strings.Contains(recErr.Body.String(), "secret-internal-db-dsn") {
		t.Fatalf("raw handler error leaked: %s", recErr.Body.String())
	}

	lOK := NewListener(ListenerConfig{BasePath: "/fhir"}, nil, nil)
	recBadID := httptest.NewRecorder()
	lOK.ServeHTTP(recBadID, httptest.NewRequest(http.MethodPost, "/fhir/Patient", strings.NewReader(`{"resourceType":"Patient","id":"../evil"}`)))
	if recBadID.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid FHIR id, got %d", recBadID.Code)
	}

	// Poller rejects cross-origin link[next]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"resourceType": "Bundle",
			"link":         []map[string]string{{"relation": "next", "url": "https://evil.example.net/Patient?page=2"}},
		})
	}))
	defer srv.Close()
	pc := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{AllowAnyPublic: true, AllowPrivate: true, AllowedPorts: []int{portOf(srv.URL)}},
	})
	poller := NewPoller(pc, PollerConfig{BaseURL: srv.URL, ResourceType: "Patient"})
	if _, err := poller.PollOnce(context.Background()); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected Forbidden on cross-origin next link, got %v", err)
	}
}

func TestWave4LuaPropagatesContextAndSecretError(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "fhir-w4.db"),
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
			_, err := tx.ExecContext(ctx, `INSERT INTO flows(id, name, definition_json, definition_hash, created_at_ns, updated_at_ns) VALUES ('flow-1', 'F', '{}', 'h', 1, 1)`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	cStore, _ := connections.NewStore(db, nil, nil)
	_, _ = cStore.UpsertProfile(ctx, connections.Profile{
		Name:    "p",
		Kind:    connections.KindFHIR,
		Enabled: true,
		Config: map[string]any{
			"base_url": "https://fhir.example.org/r4",
			"auth":     map[string]any{"type": "bearer", "token_ref": "secret:missing_tok"},
		},
	})
	g, _ := cStore.UpsertGrant(ctx, "flow-1", "p", []string{"read"})
	_, _ = cStore.ApproveGrant(ctx, g.ID, "admin")

	type ctxKey struct{}
	var seenCtxVal any

	L := lua.NewState()
	defer L.Close()
	L.SetContext(context.WithValue(ctx, ctxKey{}, "propagated"))

	inst := NewLuaInstaller(LuaDeps{
		Connections: cStore,
		SecretResolver: func(rctx context.Context, _ string) (string, error) {
			seenCtxVal = rctx.Value(ctxKey{})
			return "", errors.New("secret boom")
		},
	})
	env := L.NewTable()
	inst(L, env, "flow-1", modules.NewCallBudget(true, clock.Real()))
	L.SetGlobal("env", env)
	if err := L.DoString(`v, err = env.fhir.read("p", "Patient", "1"); assert(v == nil and string.find(err, "secret boom") ~= nil)`); err != nil {
		t.Fatalf("lua read secret propagation check failed: %v", err)
	}
	if seenCtxVal != "propagated" {
		t.Fatalf("expected L.Context() propagated to SecretResolver, got %v", seenCtxVal)
	}
}

type headerInjectRT struct {
	base http.RoundTripper
	hdr  string
	val  *string
}

func (h headerInjectRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r2 := r.Clone(r.Context())
	if h.val != nil && *h.val != "" {
		r2.Header.Set(h.hdr, *h.val)
	}
	return h.base.RoundTrip(r2)
}

func portOf(rawURL string) int {
	idx := strings.LastIndex(rawURL, ":")
	if idx < 0 {
		return 80
	}
	p := 0
	for _, ch := range rawURL[idx+1:] {
		if ch < '0' || ch > '9' {
			break
		}
		p = p*10 + int(ch-'0')
	}
	return p
}
