// SPDX-License-Identifier: MPL-2.0

package guibff

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/pjlammertyn/joy-connect/internal/api"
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

type bffMemListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newBFFMemListener() *bffMemListener {
	return &bffMemListener{
		ch:     make(chan net.Conn, 32),
		closed: make(chan struct{}),
	}
}

func (m *bffMemListener) Accept() (net.Conn, error) {
	select {
	case c := <-m.ch:
		return c, nil
	case <-m.closed:
		return nil, net.ErrClosed
	}
}

func (m *bffMemListener) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

func (m *bffMemListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8443}
}

func (m *bffMemListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	sConn, cConn := net.Pipe()
	select {
	case m.ch <- sConn:
		return cConn, nil
	case <-m.closed:
		_ = sConn.Close()
		_ = cConn.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = sConn.Close()
		_ = cConn.Close()
		return nil, ctx.Err()
	}
}

func TestWalkingSkeletonM0EndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	pkiDir := filepath.Join(tmp, "pki")
	if err := os.MkdirAll(pkiDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pki := generateTestPKI(t, pkiDir)
	clk := clock.NewFake(time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)

	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "cp.db"),
		Durability: sqlite.DurabilityNormal,
		ReaderPool: 4,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	aud, err := audit.Open(ctx, audit.Options{
		DBPath:     filepath.Join(tmp, "audit.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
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
	eval, err := authz.NewEvaluator(nil, authz.PolicyConfig{})
	if err != nil {
		t.Fatal(err)
	}

	var mk secrets.MasterKey
	mk.ID = 1
	_, _ = rand.Read(mk.Key[:])
	ring, err := secrets.NewKeyRing(mk)
	if err != nil {
		t.Fatal(err)
	}

	authCfg := config.DefaultEngineConfig().Auth
	authCfg.Password.MinLength = 12
	authCfg.MFA = "optional"
	authSvc, err := auth.NewService(auth.Options{
		DB:             db,
		Authz:          azStore,
		KeyRing:        ring,
		Audit:          aud,
		Config:         authCfg,
		RateLimit:      config.RateLimitConfig{PerPrincipalPerMin: 600, Burst: 100, LoginPerIPPerMin: 100, LoginPerUserPerMin: 100},
		Clock:          clk,
		IDGen:          idg,
		Argon2Override: &auth.Argon2Params{MemoryKiB: 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32},
	})
	if err != nil {
		t.Fatal(err)
	}

	bootTok, created, err := authSvc.EnsureBootstrapToken(ctx)
	if err != nil || !created {
		t.Fatalf("EnsureBootstrapToken: %v", err)
	}

	flStore, err := flows.NewStore(db, clk, idg, nil)
	if err != nil {
		t.Fatal(err)
	}
	idem, err := api.NewIdempotencyStore(db, clk, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mreg, err := metrics.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	hub := api.NewSSEHub(config.SSEConfig{}, eval, clk, 50*time.Millisecond)
	t.Cleanup(hub.Close)

	reg := api.NewRegistry()
	trustedCNs := []string{"joy-connect-designer", "joy-connect-viewer"}
	if err := api.RegisterSystemRoutes(reg, api.SystemRouteDeps{
		ReadyCheck:  func(c context.Context) error { return db.Reader().PingContext(c) },
		Metrics:     mreg,
		OpenAPIInfo: api.OpenAPIInfo{Title: "Joy Connect API", Version: "0.1.0"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := api.RegisterAuthRoutes(reg, api.AuthRouteDeps{
		Auth:            authSvc,
		Authz:           eval,
		AuthzStore:      azStore,
		Audit:           aud,
		SSE:             hub,
		Clock:           clk,
		TrustedBFFCerts: trustedCNs,
		TOTPIssuer:      "Joy Connect",
	}); err != nil {
		t.Fatal(err)
	}
	if err := api.RegisterFlowRoutes(reg, api.FlowRouteDeps{
		Store: flStore,
		Authz: eval,
		SSE:   hub,
	}); err != nil {
		t.Fatal(err)
	}
	if err := api.RegisterAuditAndSystemInfoRoutes(reg, api.AuditRouteDeps{
		Audit:      aud,
		ReadyCheck: func(c context.Context) error { return db.Reader().PingContext(c) },
		ServerID:   "node-e2e",
	}); err != nil {
		t.Fatal(err)
	}

	engineHandler, err := api.BuildHandler(reg, api.Dependencies{
		Auth:            authSvc,
		Authz:           eval,
		Audit:           aud,
		Idempotency:     idem,
		Metrics:         mreg,
		Clock:           clk,
		IDGen:           idg,
		TrustedBFFCerts: trustedCNs,
		Version:         "e2e-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	engineLn := newBFFMemListener()
	engineSrv, err := api.NewServer(config.HTTPConfig{
		Listen: "127.0.0.1:8443",
		TLS: config.TLSConfig{
			CertFile:     pki.engineCert,
			KeyFile:      pki.engineKey,
			ClientCAFile: pki.caCert,
		},
	}, engineHandler)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = engineSrv.Serve(ctx, engineLn) }()

	// Build Designer, Viewer, and Untrusted (rogue) mTLS transports over engineLn.DialContext
	mkBFFHandler := func(app, certFile, keyFile string) http.Handler {
		cfg := config.DefaultBFFConfig(app)
		cfg.Engine = config.BFFEngineConfig{
			URL:        "https://engine.local:8443",
			ServerName: "engine.local",
			TLS: config.TLSConfig{
				CertFile:     certFile,
				KeyFile:      keyFile,
				ClientCAFile: pki.caCert,
			},
		}
		tr, err := NewUpstreamTransport(cfg.Engine)
		if err != nil {
			t.Fatal(err)
		}
		tr.DialContext = engineLn.DialContext
		h, err := NewHandler(Options{
			Config:            cfg,
			Assets:            testAssets(),
			UpstreamTransport: tr,
		})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	designerH := mkBFFHandler("designer", pki.designerCert, pki.designerKey)
	viewerH := mkBFFHandler("viewer", pki.viewerCert, pki.viewerKey)
	rogueH := mkBFFHandler("designer", pki.rogueCert, pki.rogueKey)

	doJSON := func(h http.Handler, method, reqPath string, body any, cookie *http.Cookie, csrf, bearer string, hdrs map[string]string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, "https://bff.local"+reqPath, &buf)
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		for k, v := range hdrs {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	cookieFrom := func(rec *httptest.ResponseRecorder) *http.Cookie {
		for _, c := range rec.Result().Cookies() {
			if c.Name == auth.SessionCookieName {
				return c
			}
		}
		return nil
	}

	// 1. Bootstrap -> admin login via Designer BFF -> TOTP enrollment -> /auth/me
	if rec := doJSON(designerH, http.MethodPost, "/api/v1/auth/bootstrap", api.BootstrapRequest{
		SetupToken: bootTok, Username: "adm", Password: "Admin-Strong-Password-99!",
	}, nil, "", "", nil); rec.Code != http.StatusCreated {
		t.Fatalf("bootstrap = %d (%s)", rec.Code, rec.Body.String())
	}

	loginRec := doJSON(designerH, http.MethodPost, "/api/v1/auth/login", api.LoginRequest{
		Username: "adm", Password: "Admin-Strong-Password-99!",
	}, nil, "", "", nil)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("admin login via Designer BFF = %d (%s)", loginRec.Code, loginRec.Body.String())
	}
	admCookie := cookieFrom(loginRec)
	var admLR api.LoginResponse
	_ = json.Unmarshal(loginRec.Body.Bytes(), &admLR)
	if admLR.App != auth.AppDesigner {
		t.Fatalf("mTLS BFF app = %q, want designer", admLR.App)
	}

	enrRec := doJSON(designerH, http.MethodPost, "/api/v1/me/mfa/totp", nil, admCookie, admLR.CSRFToken, "", nil)
	var enr api.TOTPEnrollResponse
	_ = json.Unmarshal(enrRec.Body.Bytes(), &enr)
	totpCode, _ := totp.GenerateCode(enr.Secret, clk.Now())
	confRec := doJSON(designerH, http.MethodPost, "/api/v1/me/mfa/totp/confirm", api.TOTPConfirmRequest{Code: totpCode}, admCookie, admLR.CSRFToken, "", nil)
	if confRec.Code != http.StatusOK {
		t.Fatalf("confirm TOTP = %d (%s)", confRec.Code, confRec.Body.String())
	}
	admCookie = cookieFrom(confRec)
	var rc api.RecoveryCodesResponse
	_ = json.Unmarshal(confRec.Body.Bytes(), &rc)
	admCSRF := rc.CSRFToken

	// 2. Create dev1 (scoped flow-developer tag:dev), ops1 (operator), aud1 (auditor)
	createBoundUser := func(username, pass, role string, scope authz.ScopeKind, scopeVal string) auth.User {
		uRec := doJSON(designerH, http.MethodPost, "/api/v1/users", api.CreateUserRequest{Username: username, Password: pass}, admCookie, admCSRF, "", nil)
		if uRec.Code != http.StatusCreated {
			t.Fatalf("create %s = %d (%s)", username, uRec.Code, uRec.Body.String())
		}
		var u auth.User
		_ = json.Unmarshal(uRec.Body.Bytes(), &u)
		bRec := doJSON(designerH, http.MethodPut, "/api/v1/users/"+u.ID+"/bindings", api.PutBindingsRequest{
			Bindings: []authz.Binding{{RoleName: role, ScopeKind: scope, ScopeValue: scopeVal}},
		}, admCookie, admCSRF, "", nil)
		if bRec.Code != http.StatusOK {
			t.Fatalf("bind %s = %d (%s)", username, bRec.Code, bRec.Body.String())
		}
		return u
	}
	createBoundUser("dev1", "Dev1-Strong-Password-99!", "flow-developer", authz.ScopeTag, "dev")
	createBoundUser("ops1", "Ops1-Strong-Password-99!", "operator", authz.ScopeGlobal, "")
	createBoundUser("aud1", "Aud1-Strong-Password-99!", "auditor", authz.ScopeGlobal, "")

	// 3. dev1 logs into Designer -> creates adt-test (tag dev) -> out-of-scope tag denied -> 412 conflict -> update -> UI update -> YAML export & clone
	devLogin := doJSON(designerH, http.MethodPost, "/api/v1/auth/login", api.LoginRequest{Username: "dev1", Password: "Dev1-Strong-Password-99!"}, nil, "", "", nil)
	if devLogin.Code != http.StatusOK {
		t.Fatalf("dev1 login = %d (%s)", devLogin.Code, devLogin.Body.String())
	}
	devCookie := cookieFrom(devLogin)
	var devLR api.LoginResponse
	_ = json.Unmarshal(devLogin.Body.Bytes(), &devLR)

	def1 := flows.Definition{
		Storage: flows.StorageConfig{Preset: flows.PresetProduction},
		Nodes: []flows.Node{
			{ID: "in", Kind: flows.NodeInput, Type: "mllp"},
			{ID: "out", Kind: flows.NodeOutput, Type: "file"},
		},
		Edges: []flows.Edge{{From: "in", To: "out"}},
	}
	if deniedRec := doJSON(designerH, http.MethodPost, "/api/v1/flows", api.CreateFlowRequest{
		Name: "prod-denied", Group: "adt", Tags: []string{"prod"}, Definition: def1,
	}, devCookie, devLR.CSRFToken, "", nil); deniedRec.Code != http.StatusNotFound {
		t.Fatalf("out-of-scope dev1 POST /flows(prod) = %d, want 404 (%s)", deniedRec.Code, deniedRec.Body.String())
	}
	fRec := doJSON(designerH, http.MethodPost, "/api/v1/flows", api.CreateFlowRequest{
		Name: "adt-test", Group: "adt", Tags: []string{"dev"}, Definition: def1, Comment: "v1",
	}, devCookie, devLR.CSRFToken, "", nil)
	if fRec.Code != http.StatusCreated {
		t.Fatalf("dev1 POST /flows = %d (%s)", fRec.Code, fRec.Body.String())
	}
	var adtFlow flows.Flow
	_ = json.Unmarshal(fRec.Body.Bytes(), &adtFlow)

	if cRec := doJSON(designerH, http.MethodPut, "/api/v1/flows/"+adtFlow.ID, api.CreateFlowRequest{
		Name: "adt-test", Tags: []string{"dev"}, Definition: def1,
	}, devCookie, devLR.CSRFToken, "", map[string]string{"If-Match": `"99"`}); cRec.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale If-Match = %d, want 412", cRec.Code)
	}
	def2 := def1
	def2.Storage.RetentionDays = 7
	if uRec := doJSON(designerH, http.MethodPut, "/api/v1/flows/"+adtFlow.ID, api.CreateFlowRequest{
		Name: "adt-test", Group: "adt", Tags: []string{"dev"}, Definition: def2, Comment: "v2",
	}, devCookie, devLR.CSRFToken, "", map[string]string{"If-Match": `"1"`}); uRec.Code != http.StatusOK {
		t.Fatalf("dev1 PUT /flows = %d (%s)", uRec.Code, uRec.Body.String())
	}
	if uiRec := doJSON(designerH, http.MethodPut, "/api/v1/flows/"+adtFlow.ID+"/ui", api.UpdateFlowUIRequest{
		UI: json.RawMessage(`{"zoom":1.5}`),
	}, devCookie, devLR.CSRFToken, "", map[string]string{"If-Match": `"1"`}); uiRec.Code != http.StatusOK {
		t.Fatalf("dev1 PUT /flows/ui = %d (%s)", uiRec.Code, uiRec.Body.String())
	}

	expRec := doJSON(designerH, http.MethodGet, "/api/v1/export/flow/"+adtFlow.ID, nil, devCookie, "", "", nil)
	if expRec.Code != http.StatusOK {
		t.Fatalf("export flow = %d", expRec.Code)
	}
	cloneYAML := strings.Replace(expRec.Body.String(), "name: adt-test", "name: adt-clone", 1)
	impReq := httptest.NewRequest(http.MethodPost, "https://bff.local/api/v1/import/flow", strings.NewReader(cloneYAML))
	impReq.Header.Set("Content-Type", "application/yaml")
	impReq.Header.Set("X-CSRF-Token", devLR.CSRFToken)
	impReq.AddCookie(devCookie)
	impRec := httptest.NewRecorder()
	designerH.ServeHTTP(impRec, impReq)
	if impRec.Code != http.StatusCreated {
		t.Fatalf("import cloned flow = %d (%s)", impRec.Code, impRec.Body.String())
	}

	// 4. dev1 lacks gui:viewer -> denied 403 logging into Viewer BFF; Designer blocks /blobs
	if denyRec := doJSON(viewerH, http.MethodPost, "/api/v1/auth/login", api.LoginRequest{Username: "dev1", Password: "Dev1-Strong-Password-99!"}, nil, "", "", nil); denyRec.Code != http.StatusForbidden {
		t.Fatalf("dev1 viewer login = %d, want 403 (%s)", denyRec.Code, denyRec.Body.String())
	}
	if dBlob := doJSON(designerH, http.MethodGet, "/api/v1/blobs/abc", nil, devCookie, "", "", nil); dBlob.Code != http.StatusForbidden {
		t.Fatalf("designer /blobs = %d, want 403", dBlob.Code)
	}

	// 5. ops1 logs into Viewer BFF -> cross-app cookie replay onto Designer -> 403 app_mismatch; Viewer blocks POST /flows; live SSE receives rollback!
	opsLogin := doJSON(viewerH, http.MethodPost, "/api/v1/auth/login", api.LoginRequest{Username: "ops1", Password: "Ops1-Strong-Password-99!"}, nil, "", "", nil)
	if opsLogin.Code != http.StatusOK {
		t.Fatalf("ops1 viewer login = %d (%s)", opsLogin.Code, opsLogin.Body.String())
	}
	opsCookie := cookieFrom(opsLogin)
	var opsLR api.LoginResponse
	_ = json.Unmarshal(opsLogin.Body.Bytes(), &opsLR)
	if opsLR.App != auth.AppViewer {
		t.Fatalf("ops1 app = %q, want viewer", opsLR.App)
	}
	if replayRec := doJSON(designerH, http.MethodGet, "/api/v1/flows", nil, opsCookie, "", "", nil); replayRec.Code != http.StatusForbidden {
		t.Fatalf("cross-app replay on Designer BFF = %d, want 403 (%s)", replayRec.Code, replayRec.Body.String())
	}
	if blockMut := doJSON(viewerH, http.MethodPost, "/api/v1/flows", map[string]any{}, opsCookie, opsLR.CSRFToken, "", nil); blockMut.Code != http.StatusForbidden {
		t.Fatalf("Viewer BFF mutation = %d, want 403", blockMut.Code)
	}

	// Untrusted mTLS CN certificate is rejected by Engine even on Designer BFF handler
	if rogueRec := doJSON(rogueH, http.MethodPost, "/api/v1/auth/login", api.LoginRequest{Username: "ops1", Password: "Ops1-Strong-Password-99!"}, nil, "", "", nil); rogueRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("untrusted CN mTLS login = %d, want 422 invalid app (%s)", rogueRec.Code, rogueRec.Body.String())
	}

	// Serve Viewer BFF over a memListener to verify real end-to-end SSE streaming
	viewerLn := newBFFMemListener()
	viewerSrv := &http.Server{Handler: viewerH}
	go func() { _ = viewerSrv.Serve(viewerLn) }()
	defer func() { _ = viewerSrv.Close(); _ = viewerLn.Close() }()

	jar, _ := cookiejar.New(nil)
	sseClient := &http.Client{
		Jar:       jar,
		Timeout:   4 * time.Second,
		Transport: &http.Transport{DialContext: viewerLn.DialContext},
	}
	sseReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://viewer.mem/api/v1/events?topics=flows", nil)
	sseReq.AddCookie(opsCookie)
	sseResp, err := sseClient.Do(sseReq)
	if err != nil {
		t.Fatalf("SSE through Viewer BFF: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d", sseResp.StatusCode)
	}
	lineCh := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			lineCh <- sc.Text()
		}
	}()

	// Trigger rollback as admin on Designer BFF -> ops1 receives live event on Viewer BFF SSE
	rbRec := doJSON(designerH, http.MethodPost, "/api/v1/flows/"+adtFlow.ID+"/rollback", api.RollbackFlowRequest{TargetRevision: 1}, admCookie, admCSRF, "", map[string]string{"If-Match": `"2"`})
	if rbRec.Code != http.StatusOK {
		t.Fatalf("admin rollback = %d (%s)", rbRec.Code, rbRec.Body.String())
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case ln := <-lineCh:
			if strings.Contains(ln, "flow.rolled_back") {
				goto sseDone
			}
		case <-deadline:
			t.Fatal("timed out waiting for SSE flow.rolled_back through Viewer BFF")
		}
	}
sseDone:

	// 6. Audit endpoints are hard-blocked in Viewer BFF and served in Designer BFF.
	audLogin := doJSON(viewerH, http.MethodPost, "/api/v1/auth/login", api.LoginRequest{Username: "aud1", Password: "Aud1-Strong-Password-99!"}, nil, "", "", nil)
	audCookie := cookieFrom(audLogin)
	var audLR api.LoginResponse
	_ = json.Unmarshal(audLogin.Body.Bytes(), &audLR)

	if qRec := doJSON(viewerH, http.MethodGet, "/api/v1/audit?limit=10", nil, audCookie, "", "", nil); qRec.Code != http.StatusForbidden {
		t.Fatalf("Viewer GET /audit = %d, want 403 (%s)", qRec.Code, qRec.Body.String())
	}
	if verRec := doJSON(viewerH, http.MethodPost, "/api/v1/audit/verify", api.AuditVerifyRequest{FromID: 1}, audCookie, audLR.CSRFToken, "", nil); verRec.Code != http.StatusForbidden {
		t.Fatalf("Viewer POST /audit/verify = %d, want 403 (%s)", verRec.Code, verRec.Body.String())
	}
	if expRec := doJSON(viewerH, http.MethodPost, "/api/v1/audit/export", api.AuditExportRequest{Format: "ndjson", Limit: 5}, audCookie, audLR.CSRFToken, "", nil); expRec.Code != http.StatusForbidden {
		t.Fatalf("Viewer POST /audit/export = %d, want 403 (%s)", expRec.Code, expRec.Body.String())
	}

	if qRec := doJSON(designerH, http.MethodGet, "/api/v1/audit?limit=10", nil, admCookie, "", "", nil); qRec.Code != http.StatusOK {
		t.Fatalf("Designer GET /audit = %d (%s)", qRec.Code, qRec.Body.String())
	}
	verRec := doJSON(designerH, http.MethodPost, "/api/v1/audit/verify", api.AuditVerifyRequest{FromID: 1}, admCookie, admCSRF, "", nil)
	if verRec.Code != http.StatusOK {
		t.Fatalf("Designer POST /audit/verify = %d (%s)", verRec.Code, verRec.Body.String())
	}
	var vr audit.VerifyReport
	_ = json.Unmarshal(verRec.Body.Bytes(), &vr)
	if !vr.Valid || vr.VerifiedEvents == 0 {
		t.Fatalf("unexpected audit verify report: %+v", vr)
	}
	expAudRec := doJSON(designerH, http.MethodPost, "/api/v1/audit/export", api.AuditExportRequest{Format: "ndjson", Limit: 5}, admCookie, admCSRF, "", nil)
	if expAudRec.Code != http.StatusOK || !strings.Contains(expAudRec.Header().Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("Designer POST /audit/export = %d ct=%q", expAudRec.Code, expAudRec.Header().Get("Content-Type"))
	}

	// 7. Metrics, system/info, system/health, and OpenAPI validation
	admTok, err := authSvc.CreateAPIToken(ctx, auth.CreateTokenInput{
		UserID: admLR.User.ID, Name: "scrape", Scopes: []authz.Perm{authz.PermMetricsRead, authz.PermSystemRead},
	})
	if err != nil {
		t.Fatal(err)
	}
	if mRec := doJSON(viewerH, http.MethodGet, "/metrics", nil, nil, "", admTok.Plaintext, nil); mRec.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d", mRec.Code)
	}
	if siRec := doJSON(viewerH, http.MethodGet, "/api/v1/system/info", nil, nil, "", admTok.Plaintext, nil); siRec.Code != http.StatusOK {
		t.Fatalf("GET /system/info = %d (%s)", siRec.Code, siRec.Body.String())
	}
	if shRec := doJSON(viewerH, http.MethodGet, "/api/v1/system/health", nil, nil, "", admTok.Plaintext, nil); shRec.Code != http.StatusOK {
		t.Fatalf("GET /system/health = %d (%s)", shRec.Code, shRec.Body.String())
	}
	oaRec := doJSON(viewerH, http.MethodGet, "/openapi.json", nil, nil, "", admTok.Plaintext, nil)
	if oaRec.Code != http.StatusOK {
		t.Fatalf("GET /openapi.json = %d", oaRec.Code)
	}
	oaBytes, _ := io.ReadAll(oaRec.Result().Body)
	if err := api.ValidateOpenAPI(oaBytes); err != nil {
		t.Fatalf("ValidateOpenAPI: %v", err)
	}
}
