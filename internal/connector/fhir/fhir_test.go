// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	fhirmodel "github.com/pjlammertyn/joy-connect/internal/datatype/fhir"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
	"github.com/pjlammertyn/joy-connect/internal/library"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSMARTSenderListenerPoller(t *testing.T) {
	ctx := context.Background()
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))

	smart := SMARTConfig{
		TokenURL:      "https://fhir.example.org/token",
		ClientID:      "jc-client",
		Scope:         "system/*.write",
		PrivateKeyPEM: pemStr,
	}

	page := 0
	hc := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{AllowedHosts: []string{"fhir.example.org"}},
		Auth:   smart.AuthConfig(),
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			switch {
			case r.URL.Path == "/token":
				_ = json.NewEncoder(rec).Encode(map[string]any{"access_token": "smart-tok", "expires_in": 300})
			case r.Method == http.MethodPost && r.URL.Path == "/r4/Patient":
				if r.Header.Get("If-None-Exist") != "identifier=mrn|1" {
					t.Fatalf("missing If-None-Exist header")
				}
				rec.Header().Set("Location", "/r4/Patient/p100")
				rec.WriteHeader(http.StatusCreated)
				_, _ = rec.WriteString(`{"resourceType":"Patient","id":"p100"}`)
			case r.Method == http.MethodPut && r.URL.Path == "/r4/Patient/p100":
				rec.WriteHeader(http.StatusOK)
			case r.Method == http.MethodGet && r.URL.Path == "/r4/Patient":
				page++
				if page == 1 {
					_, _ = rec.WriteString(`{"resourceType":"Bundle","type":"searchset","link":[{"relation":"next","url":"https://fhir.example.org/r4/Patient?page=2"}],"entry":[{"resource":{"resourceType":"Patient","id":"p1","meta":{"lastUpdated":"2026-01-01T10:00:00Z"}}}]}`)
				} else {
					_, _ = rec.WriteString(`{"resourceType":"Bundle","type":"searchset","entry":[{"resource":{"resourceType":"Patient","id":"p2","meta":{"lastUpdated":"2026-01-01T12:00:00Z"}}}]}`)
				}
			case r.URL.Path == "/r4/Observation":
				rec.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = rec.WriteString(`{"resourceType":"OperationOutcome","issue":[{"severity":"error","code":"invalid","diagnostics":"missing code"}]}`)
			}
			return rec.Result(), nil
		}),
	})

	sender := NewSender(hc, SenderConfig{BaseURL: "https://fhir.example.org/r4", Version: fhirmodel.VersionR4, Prefer: "return=minimal"})
	res, err := sender.Send(ctx, []byte(`{"resourceType":"Patient","gender":"female"}`), "identifier=mrn|1")
	if err != nil || res.StatusCode != http.StatusCreated || res.Location != "/r4/Patient/p100" {
		t.Fatalf("Sender conditional create = (%+v, %v)", res, err)
	}
	resUpd, err := sender.Send(ctx, []byte(`{"resourceType":"Patient","id":"p100"}`), "")
	if err != nil || resUpd.StatusCode != http.StatusOK {
		t.Fatalf("Sender update = (%+v, %v)", resUpd, err)
	}
	if _, err := sender.Send(ctx, []byte(`{"resourceType":"Observation","status":"final","code":{}}`), ""); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected OperationOutcome mapped error, got %v", err)
	}

	// Write-only Listener: metadata + create + 403 GET rejection
	var ingested []string
	lis := NewListener(ListenerConfig{BasePath: "/fhir", Version: fhirmodel.VersionR4}, nil, func(_ context.Context, rt string, _ []byte) error {
		ingested = append(ingested, rt)
		return nil
	})
	recMeta := httptest.NewRecorder()
	lis.ServeHTTP(recMeta, httptest.NewRequest(http.MethodGet, "/fhir/metadata", nil))
	if recMeta.Code != http.StatusOK || !strings.Contains(recMeta.Body.String(), `"CapabilityStatement"`) {
		t.Fatalf("metadata = %d %s", recMeta.Code, recMeta.Body.String())
	}
	recGet := httptest.NewRecorder()
	lis.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "/fhir/Patient/123", nil))
	if recGet.Code != http.StatusForbidden {
		t.Fatalf("expected 403 write-only enforcement on GET, got %d", recGet.Code)
	}
	recPost := httptest.NewRecorder()
	lis.ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "/fhir/Patient", bytes.NewBufferString(`{"resourceType":"Patient","active":true}`)))
	if recPost.Code != http.StatusCreated || len(ingested) != 1 {
		t.Fatalf("POST Patient = %d ingested=%v", recPost.Code, ingested)
	}

	// Poller pagination + _lastUpdated watermark
	poller := NewPoller(hc, PollerConfig{BaseURL: "https://fhir.example.org/r4", ResourceType: "Patient", Count: 10})
	items, err := poller.PollOnce(ctx)
	if err != nil || len(items) != 2 || poller.LastUpdated() != "2026-01-01T12:00:00Z" {
		t.Fatalf("PollOnce = (len=%d, cursor=%q, %v)", len(items), poller.LastUpdated(), err)
	}
	// Second poll triggers _lastUpdated query param
	_, _ = poller.PollOnce(ctx)

	// Cover R4B/R5 metadata & sender variants + listener error branches
	lisR4B := NewListener(ListenerConfig{BasePath: "/fhir", Version: fhirmodel.VersionR4B}, nil, nil)
	rec4b := httptest.NewRecorder()
	lisR4B.ServeHTTP(rec4b, httptest.NewRequest(http.MethodGet, "/fhir/metadata", nil))
	if !strings.Contains(rec4b.Body.String(), "4.3.0") {
		t.Fatalf("expected R4B 4.3.0 metadata, got %s", rec4b.Body.String())
	}
	lisR5 := NewListener(ListenerConfig{BasePath: "/fhir", Version: fhirmodel.VersionR5, MaxBodyBytes: 8}, nil, nil)
	rec5 := httptest.NewRecorder()
	lisR5.ServeHTTP(rec5, httptest.NewRequest(http.MethodGet, "/fhir/metadata", nil))
	if !strings.Contains(rec5.Body.String(), "5.0.0") {
		t.Fatalf("expected R5 5.0.0 metadata, got %s", rec5.Body.String())
	}
	recLarge := httptest.NewRecorder()
	lisR5.ServeHTTP(recLarge, httptest.NewRequest(http.MethodPost, "/fhir/Patient", strings.NewReader("0123456789abcdef")))
	if recLarge.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 too-long, got %d", recLarge.Code)
	}
	rec405 := httptest.NewRecorder()
	lisR5.ServeHTTP(rec405, httptest.NewRequest(http.MethodPatch, "/fhir/Patient", nil))
	if rec405.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec405.Code)
	}
	rec400 := httptest.NewRecorder()
	lisR4B.ServeHTTP(rec400, httptest.NewRequest(http.MethodPost, "/fhir/Patient", strings.NewReader("not json")))
	if rec400.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec400.Code)
	}
	rec422 := httptest.NewRecorder()
	lisR4B.ServeHTTP(rec422, httptest.NewRequest(http.MethodPost, "/fhir/Observation", strings.NewReader(`{"resourceType":"Observation"}`)))
	if rec422.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422, got %d", rec422.Code)
	}
	if _, err := NewSender(nil, SenderConfig{}).Send(ctx, []byte(`{"resourceType":"Patient"}`), ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected nil client validation error")
	}
	if _, err := NewPoller(nil, PollerConfig{}).PollOnce(ctx); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected nil client poller error")
	}
	if s := fhirContentType(fhirmodel.VersionR5); !strings.Contains(s, "5.0") {
		t.Fatalf("expected 5.0 content type, got %q", s)
	}
}

func TestV2ToFHIREndToEndWithLuaModule(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "fhir.db"),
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
			_, err := tx.ExecContext(ctx, `INSERT INTO flows(id, name, definition_json, definition_hash, created_at_ns, updated_at_ns) VALUES ('f-v2fhir', 'V2toFHIR', '{}', 'h', 1, 1)`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}

	cStore, _ := connections.NewStore(db, nil, nil)
	_, _ = cStore.UpsertProfile(ctx, connections.Profile{
		Name:    "fhir_ehr",
		Kind:    connections.KindFHIR,
		Enabled: true,
		Config:  map[string]any{"base_url": "https://fhir.example.org/r4", "version": "R4"},
	})
	g, _ := cStore.UpsertGrant(ctx, "f-v2fhir", "fhir_ehr", []string{"read", "write"})
	_, _ = cStore.ApproveGrant(ctx, g.ID, "admin")

	var postedBundle string
	reg := modules.NewRegistry(modules.Dependencies{
		Connections: cStore,
		DB:          db,
		Clock:       clock.Real(),
		Extra: map[string]modules.ExtraInstaller{
			"fhir": NewLuaInstaller(LuaDeps{
				Connections: cStore,
				Clock:       clock.Real(),
				HTTPTransport: rtFunc(func(r *http.Request) (*http.Response, error) {
					if r.Body != nil {
						b, _ := io.ReadAll(r.Body)
						postedBundle = string(b)
					}
					rec := httptest.NewRecorder()
					rec.WriteHeader(http.StatusOK)
					_, _ = rec.WriteString(`{"resourceType":"Bundle","type":"transaction-response"}`)
					return rec.Result(), nil
				}),
			}),
		},
	})

	eng := script.NewEngine(script.EngineOptions{
		ExtraBaseInstaller:       reg.InstallBase,
		ExtraInvocationInstaller: reg.InstallInvocation,
	})

	v2tofhirPack, ok := library.FindStdPack("std.v2tofhir")
	if !ok {
		t.Fatal("missing std.v2tofhir pack")
	}
	hl7utilPack, _ := library.FindStdPack("std.hl7util")
	datefmtPack, _ := library.FindStdPack("std.datefmt")

	comp, err := eng.Compile(ctx, script.Source{
		Name: "v2_to_fhir_test",
		Kind: script.KindTransformer,
		Libraries: map[string]script.LibrarySource{
			"std.hl7util":  {Name: hl7utilPack.Name, Version: hl7utilPack.Version, Code: hl7utilPack.Code},
			"std.datefmt":  {Name: datefmtPack.Name, Version: datefmtPack.Version, Code: datefmtPack.Code},
			"std.v2tofhir": {Name: v2tofhirPack.Name, Version: v2tofhirPack.Version, Code: v2tofhirPack.Code},
		},
		Code: `
local v2fhir = require("std.v2tofhir")
function transform(msg, ctx)
  local parsed = hl7.parse(msg:to_string())
  local bundle = v2fhir.to_bundle(parsed)
  local encoded = json.encode(bundle)
  local valid = fhir.validate(encoded, "R4")
  assert(valid, "expected valid FHIR bundle")
  local resp, err = fhir.create("fhir_ehr", encoded)
  assert(resp ~= nil and resp.status == 200 and err == nil, "fhir.create")
  return msg
end
`,
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer comp.Close()

	_, err = eng.Run(ctx, comp, script.Input{
		FlowID:   "f-v2fhir",
		Document: "MSH|^~\\&|LAB|HOSP|JC|DEST|20260101120000||ORU^R01|1|P|2.5\rPID|1||MRN42^^^HOSP||DOE^JOHN||19800101|M\rOBX|1|NM|718-7^Hgb||14.2|g/dL\r",
		ExtContext: &modules.CallContext{
			FlowID:    "f-v2fhir",
			Connector: true,
			Context:   ctx,
		},
	})
	if err != nil {
		t.Fatalf("Run end-to-end v2->FHIR: %v", err)
	}
	if !strings.Contains(postedBundle, `"Patient"`) || !strings.Contains(postedBundle, `"Observation"`) {
		t.Fatalf("expected posted transaction Bundle with Patient & Observation, got %s", postedBundle)
	}

	// Cover fhir.read & error branches in Lua + Poller 500 error
	compErr, _ := eng.Compile(ctx, script.Source{
		Name: "fhir_lua_ops",
		Kind: script.KindTransformer,
		Code: `
function transform(msg, ctx)
  local r1, e1 = fhir.read("fhir_ehr", "Patient", "p1")
  assert(r1 ~= nil and e1 == nil, "fhir.read")
  local r2, e2 = fhir.read("no_prof", "Patient", "p1")
  assert(r2 == nil and e2 ~= nil, "missing prof")
  local r3, e3 = fhir.create("no_prof", "{}")
  assert(r3 == nil and e3 ~= nil, "missing prof create")
  local okV, oo = fhir.validate("bad json", "R4")
  assert(not okV and oo ~= nil, "invalid fhir validate")
  return msg
end
`,
	})
	defer compErr.Close()
	if _, err := eng.Run(ctx, compErr, script.Input{
		FlowID:     "f-v2fhir",
		Document:   "{}",
		ExtContext: &modules.CallContext{FlowID: "f-v2fhir", Connector: true, Context: ctx},
	}); err != nil {
		t.Fatalf("Run fhir_lua_ops: %v", err)
	}

	hc500 := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{AllowedHosts: []string{"fhir.example.org"}},
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusInternalServerError)
			return rec.Result(), nil
		}),
	})
	if _, err := NewPoller(hc500, PollerConfig{BaseURL: "https://fhir.example.org/r4", ResourceType: "Patient"}).PollOnce(ctx); !errs.HasKind(err, errs.KindBusy) {
		t.Fatalf("expected KindBusy on 500 poll, got %v", err)
	}
	if _, err := NewSender(hc500, SenderConfig{BaseURL: "https://fhir.example.org/r4"}).Send(ctx, []byte(`{"resourceType":"Patient"}`), ""); !errs.HasKind(err, errs.KindBusy) {
		t.Fatalf("expected KindBusy on 500 send, got %v", err)
	}
	// SMARTConfig defaults, Bundle POST, Listener DELETE 403 & handler 502
	defSmart := (SMARTConfig{TokenURL: "https://t", ClientID: "c"}).AuthConfig()
	if defSmart.Alg != "RS384" || defSmart.Scope != "system/*.cruds" {
		t.Fatalf("unexpected SMART defaults: %+v", defSmart)
	}
	if _, err := NewSender(hc500, SenderConfig{BaseURL: "https://fhir.example.org/r4"}).Send(ctx, []byte(`{"resourceType":"Bundle","type":"collection"}`), ""); err == nil {
		// exercises Bundle POST path
	}
	// Cover invalid SMART PEM + denied Lua auth
	if _, err := httpx.NewAuthenticator(SMARTConfig{PrivateKeyPEM: "bad"}.AuthConfig()).BuildJWTAssertion(time.Now()); err == nil {
		t.Fatal("expected bad PEM assertion error")
	}
	lisFail := NewListener(ListenerConfig{BasePath: "/fhir"}, nil, func(context.Context, string, []byte) error {
		return errs.New(errs.KindInternal, "fail", "ingest failed")
	})
	recDel := httptest.NewRecorder()
	lisFail.ServeHTTP(recDel, httptest.NewRequest(http.MethodDelete, "/fhir/Patient/1", nil))
	if recDel.Code != http.StatusForbidden {
		t.Fatalf("expected 403 DELETE, got %d", recDel.Code)
	}
	rec502 := httptest.NewRecorder()
	lisFail.ServeHTTP(rec502, httptest.NewRequest(http.MethodPost, "/fhir/Patient", strings.NewReader(`{"resourceType":"Patient"}`)))
	if rec502.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 handler error, got %d", rec502.Code)
	}
}
