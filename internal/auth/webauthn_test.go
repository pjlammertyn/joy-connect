// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

type testVirtualAuthenticator struct {
	priv           *ecdsa.PrivateKey
	credID         []byte
	aaguid         [16]byte
	signCount      uint32
	backupEligible bool
}

func newTestVirtualAuthenticator(t *testing.T) *testVirtualAuthenticator {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatal(err)
	}
	return &testVirtualAuthenticator{
		priv:   priv,
		credID: credID,
		aaguid: [16]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10},
	}
}

func (a *testVirtualAuthenticator) cosePublicKey() []byte {
	rawPub, err := a.priv.PublicKey.Bytes()
	if err != nil || len(rawPub) != 65 {
		panic("encode P-256 public key failed")
	}
	xBytes := rawPub[1:33]
	yBytes := rawPub[33:65]

	// CBOR map(5): {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
	var out []byte
	out = append(out, 0xa5)
	out = append(out, 0x01, 0x02)       // 1: 2
	out = append(out, 0x03, 0x26)       // 3: -7 (negint 6 -> -1-6 = -7)
	out = append(out, 0x20, 0x01)       // -1: 1
	out = append(out, 0x21, 0x58, 0x20) // -2: bstr(32)
	out = append(out, xBytes...)
	out = append(out, 0x22, 0x58, 0x20) // -3: bstr(32)
	out = append(out, yBytes...)
	return out
}

func (a *testVirtualAuthenticator) attestationJSON(t *testing.T, rpID, origin, challenge string, uv, rk bool) []byte {
	t.Helper()
	clientData, _ := json.Marshal(map[string]any{
		"type":        "webauthn.create",
		"challenge":   challenge,
		"origin":      origin,
		"crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rpID))
	flags := byte(0x01 | 0x40) // UP + AT
	if uv {
		flags |= 0x04
	}
	if rk {
		a.backupEligible = true
		flags |= 0x08 | 0x10 // BE + BS
	} else {
		a.backupEligible = false
	}
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], a.signCount)
	authData = append(authData, cnt[:]...)
	authData = append(authData, a.aaguid[:]...)
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(a.credID)))
	authData = append(authData, idLen[:]...)
	authData = append(authData, a.credID...)
	authData = append(authData, a.cosePublicKey()...)

	// CBOR map(3): {"fmt": "none", "attStmt": {}, "authData": bstr}
	var attObj []byte
	attObj = append(attObj, 0xa3)
	attObj = append(attObj, encodeCBORText("fmt")...)
	attObj = append(attObj, encodeCBORText("none")...)
	attObj = append(attObj, encodeCBORText("attStmt")...)
	attObj = append(attObj, 0xa0) // {}
	attObj = append(attObj, encodeCBORText("authData")...)
	attObj = append(attObj, encodeCBORBytes(authData)...)

	b64ID := base64.RawURLEncoding.EncodeToString(a.credID)
	payload, _ := json.Marshal(map[string]any{
		"id":    b64ID,
		"rawId": b64ID,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"transports":        []string{"internal", "usb"},
		},
		"clientExtensionResults": map[string]any{
			"credProps": map[string]any{"rk": rk},
		},
	})
	return payload
}

func (a *testVirtualAuthenticator) assertionJSON(t *testing.T, rpID, origin, challenge string, userHandle []byte, uv bool, nextCount uint32) []byte {
	t.Helper()
	a.signCount = nextCount
	clientData, _ := json.Marshal(map[string]any{
		"type":        "webauthn.get",
		"challenge":   challenge,
		"origin":      origin,
		"crossOrigin": false,
	})
	rpHash := sha256.Sum256([]byte(rpID))
	flags := byte(0x01) // UP
	if uv {
		flags |= 0x04
	}
	if a.backupEligible {
		flags |= 0x08 | 0x10
	}
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], a.signCount)
	authData = append(authData, cnt[:]...)

	cHash := sha256.Sum256(clientData)
	signed := append(append([]byte(nil), authData...), cHash[:]...)
	digest := sha256.Sum256(signed)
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
	payload, _ := json.Marshal(map[string]any{
		"id":       b64ID,
		"rawId":    b64ID,
		"type":     "public-key",
		"response": resp,
	})
	return payload
}

func encodeCBORText(s string) []byte {
	return encodeCBORMajor(0x60, []byte(s))
}

func encodeCBORBytes(b []byte) []byte {
	return encodeCBORMajor(0x40, b)
}

func encodeCBORMajor(major byte, b []byte) []byte {
	n := len(b)
	var out []byte
	switch {
	case n < 24:
		out = append(out, major|byte(n))
	case n < 256:
		out = append(out, major|24, byte(n))
	default:
		out = append(out, major|25, byte(n>>8), byte(n))
	}
	return append(out, b...)
}

func extractChallenge(t *testing.T, begin WebAuthnBeginResponse) string {
	t.Helper()
	b, err := json.Marshal(begin.Options)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.PublicKey.Challenge == "" {
		t.Fatalf("missing challenge in %s", string(b))
	}
	return doc.PublicKey.Challenge
}

func TestWebAuthnRegistrationLoginCloneDetectionAndStepUp(t *testing.T) {
	const rpID = "joy.local"
	const origin = "https://joy.local"

	h := newTestHarness(t, func(authCfg *config.AuthConfig, rl *config.RateLimitConfig) {
		authCfg.WebAuthn = config.WebAuthnConfig{
			Enabled:          true,
			RPDisplayName:    "Joy Connect",
			RPID:             rpID,
			RPOrigins:        []string{origin},
			UserVerification: "preferred",
			StepUpRequired:   []string{"message:read_content", "secrets:write", "approvals"},
			StepUpTTL:        config.Duration(5 * time.Minute),
		}
		rl.LoginPerIPPerMin = 100
		rl.LoginPerUserPerMin = 100
	})
	ctx := context.Background()

	u, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "passkey_user", Password: "Strong-Password-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.authz.PutBindings(ctx, u.ID, []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, "system"); err != nil {
		t.Fatal(err)
	}

	authnr := newTestVirtualAuthenticator(t)

	// 1. Register credential (origin mismatch rejected first, then valid origin succeeds).
	regBeginBad, err := h.svc.BeginWebAuthnRegistration(ctx, u.ID)
	if err != nil {
		t.Fatalf("BeginWebAuthnRegistration: %v", err)
	}
	badOriginAtt := authnr.attestationJSON(t, rpID, "https://evil.example", extractChallenge(t, regBeginBad), true, true)
	if _, err := h.svc.FinishWebAuthnRegistration(ctx, u.ID, regBeginBad.ChallengeID, "YubiKey", badOriginAtt, "10.0.0.1"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected unauthenticated for wrong origin, got %v", err)
	}

	regBegin, err := h.svc.BeginWebAuthnRegistration(ctx, u.ID)
	if err != nil {
		t.Fatalf("BeginWebAuthnRegistration 2: %v", err)
	}
	goodAtt := authnr.attestationJSON(t, rpID, origin, extractChallenge(t, regBegin), true, true)
	credView, err := h.svc.FinishWebAuthnRegistration(ctx, u.ID, regBegin.ChallengeID, "YubiKey 5", goodAtt, "10.0.0.1")
	if err != nil {
		t.Fatalf("FinishWebAuthnRegistration: %v", err)
	}
	if credView.Name != "YubiKey 5" || !credView.Discoverable || credView.CloneWarning {
		t.Fatalf("unexpected credential view: %+v", credView)
	}
	list, err := h.svc.ListWebAuthnCredentials(ctx, u.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListWebAuthnCredentials = (%d, %v)", len(list), err)
	}

	// 2. Discoverable (usernameless) login with signCount=10 succeeds.
	loginBegin, err := h.svc.BeginWebAuthnLogin(ctx, "")
	if err != nil {
		t.Fatalf("BeginWebAuthnLogin discoverable: %v", err)
	}
	assert1 := authnr.assertionJSON(t, rpID, origin, extractChallenge(t, loginBegin), []byte(u.ID), false, 10)
	res1, err := h.svc.FinishWebAuthnLogin(ctx, loginBegin.ChallengeID, AppDesigner, "10.0.0.2", "TestBrowser", assert1)
	if err != nil || res1.Session == nil || res1.Session.AuthMethod != "webauthn" {
		t.Fatalf("FinishWebAuthnLogin discoverable = (%+v, %v)", res1, err)
	}
	// Since uv=false on login, StepUpAt is nil and CheckStepUp blocks sensitive operations.
	if err := h.svc.CheckStepUp(res1.Session, "message:read_content"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected step_up_required before uv=required assertion, got %v", err)
	}

	// 3. Step-up ceremony: uv=0 fails, uv=1 with signCount=11 succeeds and unlocks CheckStepUp.
	stepBegin1, err := h.svc.BeginWebAuthnStepUp(ctx, u.ID)
	if err != nil {
		t.Fatalf("BeginWebAuthnStepUp: %v", err)
	}
	noUVAssert := authnr.assertionJSON(t, rpID, origin, extractChallenge(t, stepBegin1), []byte(u.ID), false, 11)
	if _, err := h.svc.FinishWebAuthnStepUp(ctx, u.ID, res1.Session.ID, stepBegin1.ChallengeID, "10.0.0.2", noUVAssert); !errs.HasKind(err, errs.KindUnauthenticated) && !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected uv=required failure when uv=0, got %v", err)
	}

	stepBegin2, err := h.svc.BeginWebAuthnStepUp(ctx, u.ID)
	if err != nil {
		t.Fatalf("BeginWebAuthnStepUp 2: %v", err)
	}
	uvAssert := authnr.assertionJSON(t, rpID, origin, extractChallenge(t, stepBegin2), []byte(u.ID), true, 12)
	rotSess, err := h.svc.FinishWebAuthnStepUp(ctx, u.ID, res1.Session.ID, stepBegin2.ChallengeID, "10.0.0.2", uvAssert)
	if err != nil || rotSess == nil || rotSess.StepUpAt == nil {
		t.Fatalf("FinishWebAuthnStepUp = (%+v, %v)", rotSess, err)
	}
	for _, act := range []string{"message:read_content", "secrets:write", "approvals"} {
		if err := h.svc.CheckStepUp(rotSess, act); err != nil {
			t.Fatalf("CheckStepUp(%s) failed after step-up: %v", act, err)
		}
	}
	// Expiry of StepUpTTL rejects again.
	h.fc.Advance(6 * time.Minute)
	if err := h.svc.CheckStepUp(rotSess, "secrets:write"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected step_up_expired after 6m, got %v", err)
	}

	// 4. Sign-count clone detection: RP-ID mismatch check + signCount=12 (<= stored 12) triggers clone_warning.
	wrongRPBegin, err := h.svc.BeginWebAuthnLogin(ctx, u.Username)
	if err != nil {
		t.Fatalf("BeginWebAuthnLogin username: %v", err)
	}
	wrongRPAssert := authnr.assertionJSON(t, "evil.local", origin, extractChallenge(t, wrongRPBegin), nil, true, 13)
	if _, err := h.svc.FinishWebAuthnLogin(ctx, wrongRPBegin.ChallengeID, AppDesigner, "10.0.0.3", "UA", wrongRPAssert); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected RP-ID mismatch failure, got %v", err)
	}

	cloneBegin, err := h.svc.BeginWebAuthnLogin(ctx, u.Username)
	if err != nil {
		t.Fatalf("BeginWebAuthnLogin clone: %v", err)
	}
	cloneAssert := authnr.assertionJSON(t, rpID, origin, extractChallenge(t, cloneBegin), nil, true, 12)
	if _, err := h.svc.FinishWebAuthnLogin(ctx, cloneBegin.ChallengeID, AppDesigner, "10.0.0.3", "UA", cloneAssert); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected webauthn_clone_detected 403, got %v", err)
	}
	afterClone, _ := h.svc.ListWebAuthnCredentials(ctx, u.ID)
	if len(afterClone) != 1 || !afterClone[0].CloneWarning {
		t.Fatalf("expected clone_warning=true persisted, got %+v", afterClone)
	}

	// 5. Credential deletion + audit log hash chain integrity check.
	if err := h.svc.DeleteWebAuthnCredential(ctx, u.ID, credView.ID, "10.0.0.3"); err != nil {
		t.Fatalf("DeleteWebAuthnCredential: %v", err)
	}
	rep, err := h.audit.Verify(ctx, 1, nil)
	if err != nil || !rep.Valid {
		t.Fatalf("audit verify = (%+v, %v)", rep, err)
	}
}
