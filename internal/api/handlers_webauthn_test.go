// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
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
	"github.com/pjlammertyn/joy-connect/internal/engine"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/ops"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type apiVirtualAuthnr struct {
	priv      *ecdsa.PrivateKey
	credID    []byte
	signCount uint32
}

func newAPIVirtualAuthnr(t *testing.T) *apiVirtualAuthnr {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cid := make([]byte, 32)
	_, _ = rand.Read(cid)
	return &apiVirtualAuthnr{priv: priv, credID: cid}
}

func (a *apiVirtualAuthnr) attestation(t *testing.T, rpID, origin, challenge string) json.RawMessage {
	t.Helper()
	rawPub, err := a.priv.PublicKey.Bytes()
	if err != nil || len(rawPub) != 65 {
		t.Fatalf("encode P-256 public key: len=%d err=%v", len(rawPub), err)
	}
	xBytes, yBytes := rawPub[1:33], rawPub[33:65]
	cose := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, xBytes...)
	cose = append(cose, 0x22, 0x58, 0x20)
	cose = append(cose, yBytes...)

	clientData, _ := json.Marshal(map[string]any{"type": "webauthn.create", "challenge": challenge, "origin": origin})
	rpHash := sha256.Sum256([]byte(rpID))
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, 0x45) // UP|UV|AT
	authData = append(authData, 0, 0, 0, 0)
	authData = append(authData, make([]byte, 16)...)
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(a.credID)))
	authData = append(authData, idLen[:]...)
	authData = append(authData, a.credID...)
	authData = append(authData, cose...)

	attObj := []byte{0xa3}
	attObj = append(attObj, 0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e')
	attObj = append(attObj, 0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa0)
	attObj = append(attObj, 0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a')
	if len(authData) < 256 {
		attObj = append(attObj, 0x58, byte(len(authData)))
	} else {
		attObj = append(attObj, 0x59, byte(len(authData)>>8), byte(len(authData)))
	}
	attObj = append(attObj, authData...)

	b64ID := base64.RawURLEncoding.EncodeToString(a.credID)
	raw, _ := json.Marshal(map[string]any{
		"id":    b64ID,
		"rawId": b64ID,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
		},
	})
	return raw
}

func (a *apiVirtualAuthnr) assertion(t *testing.T, rpID, origin, challenge string, userHandle []byte, uv bool) json.RawMessage {
	t.Helper()
	a.signCount++
	clientData, _ := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": origin})
	rpHash := sha256.Sum256([]byte(rpID))
	flags := byte(0x01)
	if uv {
		flags |= 0x04
	}
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], a.signCount)
	authData = append(authData, cnt[:]...)

	cHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte(nil), authData...), cHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b64ID := base64.RawURLEncoding.EncodeToString(a.credID)
	resp := map[string]any{
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
		"signature":         base64.RawURLEncoding.EncodeToString(sig),
	}
	if len(userHandle) > 0 {
		resp["userHandle"] = base64.RawURLEncoding.EncodeToString(userHandle)
	}
	raw, _ := json.Marshal(map[string]any{
		"id":       b64ID,
		"rawId":    b64ID,
		"type":     "public-key",
		"response": resp,
	})
	return raw
}

func TestWebAuthnRoutesAndStepUpEnforcement(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)

	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "cp.db"), Durability: sqlite.DurabilityNormal, ReaderPool: 4, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	aud, err := audit.Open(ctx, audit.Options{DBPath: filepath.Join(tmp, "audit.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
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
	roles, _ := azStore.ListRoles(ctx)
	eval, _ := authz.NewEvaluator(roles, authz.PolicyConfig{})

	var mk secrets.MasterKey
	mk.ID = 1
	copy(mk.Key[:], []byte("0123456789abcdef0123456789abcdef"))
	kr, _ := secrets.NewKeyRing(mk)
	secStore, err := secrets.NewStore(db, kr, clk, nil)
	if err != nil {
		t.Fatal(err)
	}
	approvals, _ := ops.NewApprovalStore(db, clk, idg, aud)
	flowStore, _ := flows.NewStore(db, clk, idg, nil)
	liveStore, _ := livestore.New(db, clk, idg)
	scrEng := script.NewEngine(script.EngineOptions{})
	mgr, err := engine.NewManager(engine.Options{Flows: flowStore, Live: liveStore, Script: scrEng, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(context.Background()) })

	def := config.DefaultEngineConfig()
	def.Auth.WebAuthn = config.WebAuthnConfig{
		Enabled:          true,
		RPDisplayName:    "Joy Connect",
		RPID:             "joy.local",
		RPOrigins:        []string{"https://joy.local"},
		UserVerification: "preferred",
		StepUpRequired:   []string{"message:read_content", "secrets:write", "approvals"},
		StepUpTTL:        config.Duration(5 * time.Minute),
	}

	authSvc, err := auth.NewService(auth.Options{
		DB: db, Authz: azStore, KeyRing: kr, Audit: aud, Config: def.Auth, RateLimit: def.API.RateLimit,
		Clock: clk, IDGen: idg, Argon2Override: &auth.Argon2Params{MemoryKiB: 1024, Iterations: 1, Parallelism: 1, SaltLen: 16, KeyLen: 32},
	})
	if err != nil {
		t.Fatal(err)
	}

	u1, err := authSvc.CreateUser(ctx, auth.CreateUserInput{Username: "alice", Password: "Alice-Strong-Pass-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	u2, err := authSvc.CreateUser(ctx, auth.CreateUserInput{Username: "bob", Password: "Bob-Strong-Pass-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	_ = azStore.PutBindings(ctx, u1.ID, []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, "test")
	_ = azStore.PutBindings(ctx, u2.ID, []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, "test")

	// Seed a flow, a live message, and a pending four-eyes approval from u2 so u1 can approve it.
	fl, err := flowStore.Create(ctx, flows.CreateInput{
		Name: "adt-stepup", Enabled: true, ActorID: u1.ID,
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
	if _, err := mgr.DeployFlow(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.StartFlow(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}
	inb, err := mgr.SubmitMessage(ctx, fl.ID, "in1", []byte("MSH|^~\\&|A|B|C|D|2026||ADT^A01|1|P|2.5\rPID|1||PAT1\r"), nil)
	if err != nil {
		t.Fatal(err)
	}
	ap, err := approvals.Create(ctx, ops.CreateApprovalInput{Action: "library:publish", ResourceKind: "library", ResourceID: "lib1", Reason: "release", RequestedBy: u2.ID})
	if err != nil {
		t.Fatal(err)
	}

	reg := NewRegistry()
	_ = RegisterSystemRoutes(reg, SystemRouteDeps{ReadyCheck: func(context.Context) error { return nil }})
	if err := RegisterAuthRoutes(reg, AuthRouteDeps{
		Auth: authSvc, Authz: eval, AuthzStore: azStore, Audit: aud, Clock: clk, DefaultApp: auth.AppDesigner, Approvals: approvals,
	}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterRuntimeRoutes(reg, RuntimeRouteDeps{
		Flows: flowStore, Live: liveStore, Engine: mgr, Authz: eval, Audit: aud,
	}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterSearchOpsRoutes(reg, SearchOpsRouteDeps{
		Flows: flowStore, Secrets: secStore, KeyRing: kr, Approvals: approvals, Authz: eval, Audit: aud,
	}); err != nil {
		t.Fatal(err)
	}
	handler, err := BuildHandler(reg, Dependencies{Auth: authSvc, Authz: eval, Audit: aud, Clock: clk, IDGen: idg, ExpectedApp: auth.AppDesigner})
	if err != nil {
		t.Fatal(err)
	}

	call := func(sessCookie *http.Cookie, csrf, method, path string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, "https://joy.local"+path, rdr)
		req.Host = "joy.local"
		req.Header.Set("Content-Type", "application/json")
		if sessCookie != nil {
			req.AddCookie(sessCookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Password login -> session without step-up.
	loginRec := call(nil, "", http.MethodPost, "/api/v1/auth/login", LoginRequest{Username: "alice", Password: "Alice-Strong-Pass-2026!"})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login = %d %s", loginRec.Code, loginRec.Body.String())
	}
	var loginResp LoginResponse
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginResp)
	sessCookie := loginRec.Result().Cookies()[0]
	csrf := loginResp.CSRFToken

	// Register passkey via API.
	regBeginRec := call(sessCookie, csrf, http.MethodPost, "/api/v1/me/webauthn/register/begin", nil)
	if regBeginRec.Code != http.StatusOK {
		t.Fatalf("register/begin = %d %s", regBeginRec.Code, regBeginRec.Body.String())
	}
	var regBegin auth.WebAuthnBeginResponse
	_ = json.Unmarshal(regBeginRec.Body.Bytes(), &regBegin)
	optB, _ := json.Marshal(regBegin.Options)
	var optParsed struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(optB, &optParsed)

	authnr := newAPIVirtualAuthnr(t)
	regFinishRec := call(sessCookie, csrf, http.MethodPost, "/api/v1/me/webauthn/register/finish", WebAuthnFinishRequest{
		ChallengeID: regBegin.ChallengeID,
		Label:       "Laptop Passkey",
		Credential:  authnr.attestation(t, "joy.local", "https://joy.local", optParsed.PublicKey.Challenge),
	})
	if regFinishRec.Code != http.StatusCreated {
		t.Fatalf("register/finish = %d %s", regFinishRec.Code, regFinishRec.Body.String())
	}

	// Before step-up: secrets:write, message:read_content, and approvals/approve must return 403 step_up_required!
	if r := call(sessCookie, csrf, http.MethodPost, "/api/v1/secrets", PutSecretRequest{Name: "k1", Value: "v1"}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 before step-up for secrets:write, got %d %s", r.Code, r.Body.String())
	}
	if r := call(sessCookie, csrf, http.MethodGet, "/api/v1/flows/"+fl.ID+"/messages/"+strconvFormat(inb.MessageID)+"?include_content=true", nil); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 before step-up for message:read_content, got %d %s", r.Code, r.Body.String())
	}
	if r := call(sessCookie, csrf, http.MethodPost, "/api/v1/approvals/"+ap.ID+"/approve", map[string]string{"note": "ok"}); r.Code != http.StatusForbidden {
		t.Fatalf("expected 403 before step-up for approvals, got %d %s", r.Code, r.Body.String())
	}

	// Perform uv=required step-up ceremony.
	suBeginRec := call(sessCookie, csrf, http.MethodPost, "/api/v1/me/webauthn/step-up/begin", nil)
	if suBeginRec.Code != http.StatusOK {
		t.Fatalf("step-up/begin = %d %s", suBeginRec.Code, suBeginRec.Body.String())
	}
	var suBegin auth.WebAuthnBeginResponse
	_ = json.Unmarshal(suBeginRec.Body.Bytes(), &suBegin)
	suOptB, _ := json.Marshal(suBegin.Options)
	_ = json.Unmarshal(suOptB, &optParsed)

	suFinishRec := call(sessCookie, csrf, http.MethodPost, "/api/v1/me/webauthn/step-up/finish", WebAuthnFinishRequest{
		ChallengeID: suBegin.ChallengeID,
		Credential:  authnr.assertion(t, "joy.local", "https://joy.local", optParsed.PublicKey.Challenge, nil, true),
	})
	if suFinishRec.Code != http.StatusOK {
		t.Fatalf("step-up/finish = %d %s", suFinishRec.Code, suFinishRec.Body.String())
	}
	var suResp WebAuthnStepUpResponse
	_ = json.Unmarshal(suFinishRec.Body.Bytes(), &suResp)
	sessCookie = suFinishRec.Result().Cookies()[0]
	csrf = suResp.CSRFToken

	// Now all three protected operations succeed!
	if r := call(sessCookie, csrf, http.MethodPost, "/api/v1/secrets", PutSecretRequest{Name: "k1", Value: "v1"}); r.Code != http.StatusCreated {
		t.Fatalf("secrets:write after step-up = %d %s", r.Code, r.Body.String())
	}
	if r := call(sessCookie, csrf, http.MethodGet, "/api/v1/flows/"+fl.ID+"/messages/"+strconvFormat(inb.MessageID)+"?include_content=true", nil); r.Code != http.StatusOK {
		t.Fatalf("message:read_content after step-up = %d %s", r.Code, r.Body.String())
	}
	if r := call(sessCookie, csrf, http.MethodPost, "/api/v1/approvals/"+ap.ID+"/approve", map[string]string{"note": "ok"}); r.Code != http.StatusOK {
		t.Fatalf("approvals after step-up = %d %s", r.Code, r.Body.String())
	}

	// Passkey login endpoint works too.
	waBeginRec := call(nil, "", http.MethodPost, "/api/v1/auth/webauthn/login/begin", WebAuthnLoginBeginRequest{})
	if waBeginRec.Code != http.StatusOK {
		t.Fatalf("webauthn/login/begin = %d %s", waBeginRec.Code, waBeginRec.Body.String())
	}
	var waBegin auth.WebAuthnBeginResponse
	_ = json.Unmarshal(waBeginRec.Body.Bytes(), &waBegin)
	waOptB, _ := json.Marshal(waBegin.Options)
	_ = json.Unmarshal(waOptB, &optParsed)

	waFinishRec := call(nil, "", http.MethodPost, "/api/v1/auth/webauthn/login/finish", WebAuthnFinishRequest{
		ChallengeID: waBegin.ChallengeID,
		Credential:  authnr.assertion(t, "joy.local", "https://joy.local", optParsed.PublicKey.Challenge, []byte(u1.ID), true),
	})
	if waFinishRec.Code != http.StatusOK {
		t.Fatalf("webauthn/login/finish = %d %s", waFinishRec.Code, waFinishRec.Body.String())
	}

	waEvents, err := aud.Query(ctx, audit.QueryFilter{Action: "auth.webauthn.login", Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(waEvents) != 1 || waEvents[0].ActorID != u1.ID || waEvents[0].ActorName != "alice" || waEvents[0].Outcome != audit.OutcomeSuccess {
		t.Fatalf("auth.webauthn.login events = %+v, want 1 success event for alice (%s)", waEvents, u1.ID)
	}
}

func strconvFormat(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
