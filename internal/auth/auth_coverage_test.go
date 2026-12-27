// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type failingAuthRand struct{}

func (failingAuthRand) Read([]byte) (int, error)  { return 0, fmt.Errorf("no entropy") }
func (failingAuthRand) Bytes(int) ([]byte, error) { return nil, fmt.Errorf("no entropy") }
func (failingAuthRand) Uint64() (uint64, error)   { return 0, fmt.Errorf("no entropy") }
func (failingAuthRand) Float64() (float64, error) { return 0, fmt.Errorf("no entropy") }

func TestPasswordStepUpAndSessionHandlesCoverage(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, func(authCfg *config.AuthConfig, rl *config.RateLimitConfig) {
		authCfg.WebAuthn.StepUpTTL = 0 // exercise default 5m TTL branch
	})

	u, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "cov_user", Password: "Strong-Password-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.authz.PutBindings(ctx, u.ID, []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, "system"); err != nil {
		t.Fatal(err)
	}

	// VerifyCurrentPassword: valid, wrong, empty, missing user, service account.
	ok, err := h.svc.VerifyCurrentPassword(ctx, u.ID, "Strong-Password-2026!")
	if err != nil || !ok {
		t.Fatalf("VerifyCurrentPassword valid = (%v, %v)", ok, err)
	}
	ok, err = h.svc.VerifyCurrentPassword(ctx, u.ID, "Wrong-Password-2026!")
	if err != nil || ok {
		t.Fatalf("VerifyCurrentPassword wrong = (%v, %v)", ok, err)
	}
	ok, err = h.svc.VerifyCurrentPassword(ctx, u.ID, "")
	if err != nil || ok {
		t.Fatalf("VerifyCurrentPassword empty = (%v, %v)", ok, err)
	}
	if _, err := h.svc.VerifyCurrentPassword(ctx, "missing-user-id", "pw"); err == nil {
		t.Fatal("expected error for missing user")
	}
	svcUser, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "cov_svc", PrincipalType: PrincipalTypeService})
	if err != nil {
		t.Fatal(err)
	}
	ok, err = h.svc.VerifyCurrentPassword(ctx, svcUser.ID, "anything")
	if err != nil || ok {
		t.Fatalf("VerifyCurrentPassword service = (%v, %v)", ok, err)
	}

	// HasFreshStepUp branches.
	var nilSvc *Service
	if nilSvc.HasFreshStepUp(&Session{}) {
		t.Fatal("nil service must return false")
	}
	if h.svc.HasFreshStepUp(nil) {
		t.Fatal("nil session must return false")
	}
	if h.svc.HasFreshStepUp(&Session{}) {
		t.Fatal("nil StepUpAt must return false")
	}
	now := h.svc.clk.Now().UTC()
	if !h.svc.HasFreshStepUp(&Session{StepUpAt: &now}) {
		t.Fatal("fresh StepUpAt must return true")
	}
	old := now.Add(-10 * time.Minute)
	if h.svc.HasFreshStepUp(&Session{StepUpAt: &old}) {
		t.Fatal("expired StepUpAt must return false")
	}

	// GetSessionByHandle and RevokeSessionByHandle (including StepUpAt and empty handle_id fallback).
	sess, err := h.svc.createSessionWithStepUp(ctx, u.ID, AppDesigner, "webauthn", true, false, &now, "127.0.0.1", "TestUA")
	if err != nil {
		t.Fatal(err)
	}
	got, err := h.svc.GetSessionByHandle(ctx, u.ID, sess.HandleID)
	if err != nil {
		t.Fatalf("GetSessionByHandle: %v", err)
	}
	if got.ID != sess.HandleID || got.StepUpAt == nil || !got.MFASatisfied {
		t.Fatalf("unexpected session from GetSessionByHandle: %+v", got)
	}
	if _, err := h.svc.GetSessionByHandle(ctx, u.ID, "nonexistent-handle"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}

	// Fallback when handle_id == '' matches stored id.
	var storedID string
	if err := h.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if err := tx.QueryRowContext(ctx, `SELECT id FROM sessions WHERE handle_id = ?`, sess.HandleID).Scan(&storedID); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE sessions SET handle_id = '' WHERE id = ?`, storedID)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	gotFallback, err := h.svc.GetSessionByHandle(ctx, u.ID, storedID)
	if err != nil || gotFallback.HandleID != storedID {
		t.Fatalf("GetSessionByHandle fallback = (%+v, %v)", gotFallback, err)
	}
	if err := h.svc.RevokeSessionByHandle(ctx, u.ID, storedID); err != nil {
		t.Fatalf("RevokeSessionByHandle: %v", err)
	}
	if err := h.svc.RevokeSessionByHandle(ctx, u.ID, storedID); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not found on second revoke, got %v", err)
	}

	// createSessionWithStepUp invalid app validation.
	if _, err := h.svc.createSessionWithStepUp(ctx, u.ID, "bad-app", "password", false, false, nil, "127.0.0.1", "ua"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for bad app, got %v", err)
	}

	// minInt coverage in ratelimit.go.
	if minInt(2, 5) != 2 || minInt(7, 3) != 3 {
		t.Fatal("minInt returned unexpected value")
	}
}

func TestBootstrapAndOIDCAndExternalCoverage(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, nil)

	// Bootstrap validation errors.
	if _, err := h.svc.CompleteBootstrap(ctx, "tok", "   ", "Strong-Password-2026!"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for empty username, got %v", err)
	}
	if _, err := h.svc.CompleteBootstrap(ctx, "   ", "admin1", "Strong-Password-2026!"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected unauthenticated for empty token, got %v", err)
	}
	if _, err := h.svc.CompleteBootstrap(ctx, "tok", "admin1", "short"); err == nil {
		t.Fatal("expected weak password validation error")
	}

	// Fresh bootstrap token issuance and completion, then re-calling EnsureBootstrapToken returns created=false.
	tok, created, err := h.svc.EnsureBootstrapToken(ctx)
	if err != nil || !created || tok == "" {
		t.Fatalf("EnsureBootstrapToken = (%q, %v, %v)", tok, created, err)
	}
	if _, err := h.svc.CompleteBootstrap(ctx, tok, "boot_admin", "Strong-Password-2026!"); err != nil {
		t.Fatalf("CompleteBootstrap: %v", err)
	}
	tok2, created2, err := h.svc.EnsureBootstrapToken(ctx)
	if err != nil || created2 || tok2 != "" {
		t.Fatalf("EnsureBootstrapToken after admin exists = (%q, %v, %v)", tok2, created2, err)
	}

	// oidcClaimsIndicateMFA branches.
	if !oidcClaimsIndicateMFA(map[string]any{"amr": []any{"pwd", "totp"}}, "") {
		t.Fatal("expected amr totp to indicate MFA")
	}
	if oidcClaimsIndicateMFA(map[string]any{"amr": []any{"pwd"}}, "urn:example:loa1") {
		t.Fatal("expected pwd + loa1 not to indicate MFA")
	}
	if !oidcClaimsIndicateMFA(nil, "urn:nist:aal2") {
		t.Fatal("expected aal2 acr to indicate MFA")
	}

	// GeneratePKCEVerifier with nil src and failing src.
	v, err := GeneratePKCEVerifier(nil)
	if err != nil || len(v) < 40 {
		t.Fatalf("GeneratePKCEVerifier(nil) = (%q, %v)", v, err)
	}
	if _, err := GeneratePKCEVerifier(failingAuthRand{}); err == nil {
		t.Fatal("expected GeneratePKCEVerifier error on failing entropy")
	}

	// SealOIDCStateCookie and OpenOIDCStateCookie error branches.
	var mk secrets.MasterKey
	mk.ID = 1
	copy(mk.Key[:], []byte("01234567890123456789012345678901"))
	ring, err := secrets.NewKeyRing(mk)
	if err != nil {
		t.Fatal(err)
	}
	var mk2 secrets.MasterKey
	mk2.ID = 2
	copy(mk2.Key[:], []byte("abcdefghijklmnopqrstuvwxyz012345"))
	otherRing, err := secrets.NewKeyRing(mk2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SealOIDCStateCookie(nil, nil, OIDCStatePayload{State: "s"}); err == nil {
		t.Fatal("expected nil ring error")
	}
	if _, err := SealOIDCStateCookie(ring, failingAuthRand{}, OIDCStatePayload{State: "s"}); err == nil {
		t.Fatal("expected failing entropy error")
	}
	sealed, err := SealOIDCStateCookie(ring, nil, OIDCStatePayload{State: "s", Nonce: "n", ExpiresAtNs: time.Now().Add(time.Minute).UnixNano()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenOIDCStateCookie(otherRing, sealed, time.Now()); err == nil {
		t.Fatal("expected decryption failure with wrong ring")
	}
	if _, err := OpenOIDCStateCookie(ring, "!!!bad-base64!!!", time.Now()); err == nil {
		t.Fatal("expected base64 error")
	}
	if _, err := OpenOIDCStateCookie(ring, base64.RawURLEncoding.EncodeToString([]byte("not-json")), time.Now()); err == nil {
		t.Fatal("expected invalid envelope JSON error")
	}

	// LoginExternal validation + auth_source mismatch + syncExternalRoleBindings stale revocation.
	if _, err := h.svc.LoginExternal(ctx, ExternalIdentity{Source: "oidc", ExternalID: "sub1"}, "invalid-app", "127.0.0.1", "ua", true, []string{"admin"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid app validation error, got %v", err)
	}
	if _, err := h.svc.LoginExternal(ctx, ExternalIdentity{Source: "oidc"}, AppDesigner, "127.0.0.1", "ua", true, []string{"admin"}); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected invalid external identity error, got %v", err)
	}
	// Conflict with local boot_admin account.
	if _, err := h.svc.LoginExternal(ctx, ExternalIdentity{Source: "oidc", ExternalID: "sub-admin", Username: "boot_admin"}, AppDesigner, "127.0.0.1", "ua", true, []string{"admin"}); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected auth_source_mismatch conflict, got %v", err)
	}
	// Username empty falls back to ExternalID; sync adds admin + ignores unknown role, then second sync revokes admin? (add viewer/operator)
	extRes, err := h.svc.LoginExternal(ctx, ExternalIdentity{
		Source:     "oidc",
		ExternalID: "ext-user-1",
		Roles:      []string{"admin", "no_such_role"},
	}, AppDesigner, "127.0.0.1", "ua", true, nil)
	if err != nil {
		t.Fatalf("LoginExternal initial: %v", err)
	}
	// Sync again keeping admin (hasBinding > 0 path).
	if err := h.svc.syncExternalRoleBindings(ctx, extRes.User.ID, []string{"admin", "no_such_role"}, "oidc"); err != nil {
		t.Fatalf("syncExternalRoleBindings keep: %v", err)
	}
	// Sync with empty role list revokes previously synced admin binding.
	if err := h.svc.syncExternalRoleBindings(ctx, extRes.User.ID, nil, "oidc"); err != nil {
		t.Fatalf("syncExternalRoleBindings revoke: %v", err)
	}
	bindings, err := h.authz.ListBindings(ctx, extRes.User.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(bindings) != 0 {
		t.Fatalf("expected stale synced bindings to be revoked, got %+v", bindings)
	}
}

func TestWebAuthnErrorPathsCoverage(t *testing.T) {
	ctx := context.Background()

	// 1. Disabled WebAuthn service paths.
	disabledH := newTestHarness(t, func(authCfg *config.AuthConfig, rl *config.RateLimitConfig) {
		authCfg.WebAuthn.Enabled = false
	})
	if disabledH.svc.RequiresStepUp("secrets:write") {
		t.Fatal("disabled WebAuthn must not require step-up")
	}
	if err := disabledH.svc.CheckStepUp(nil, "secrets:write"); err != nil {
		t.Fatalf("disabled CheckStepUp should return nil, got %v", err)
	}
	if _, err := disabledH.svc.BeginWebAuthnRegistration(ctx, "u1"); !errs.HasKind(err, errs.KindNotImplemented) {
		t.Fatalf("expected NotImplemented, got %v", err)
	}
	if _, err := disabledH.svc.FinishWebAuthnRegistration(ctx, "u1", "c1", "k", nil, "127.0.0.1"); !errs.HasKind(err, errs.KindNotImplemented) {
		t.Fatalf("expected NotImplemented, got %v", err)
	}
	if _, err := disabledH.svc.BeginWebAuthnLogin(ctx, ""); !errs.HasKind(err, errs.KindNotImplemented) {
		t.Fatalf("expected NotImplemented, got %v", err)
	}
	if _, err := disabledH.svc.FinishWebAuthnLogin(ctx, "c1", AppDesigner, "127.0.0.1", "ua", nil); !errs.HasKind(err, errs.KindNotImplemented) {
		t.Fatalf("expected NotImplemented, got %v", err)
	}
	if _, err := disabledH.svc.BeginWebAuthnStepUp(ctx, "u1"); !errs.HasKind(err, errs.KindNotImplemented) {
		t.Fatalf("expected NotImplemented, got %v", err)
	}
	if _, err := disabledH.svc.FinishWebAuthnStepUp(ctx, "u1", "s1", "c1", "127.0.0.1", nil); !errs.HasKind(err, errs.KindNotImplemented) {
		t.Fatalf("expected NotImplemented, got %v", err)
	}

	// 2. Init error WebAuthn config (empty RPID / invalid origin).
	badMgr := newWebAuthnManager(config.WebAuthnConfig{Enabled: true, RPID: "", RPOrigins: nil})
	if badMgr.initErr == nil {
		t.Fatal("expected initErr for empty RPID/RPOrigins")
	}
	disabledH.svc.webauthn = badMgr
	if _, err := disabledH.svc.requireWebAuthn(); err == nil {
		t.Fatal("expected requireWebAuthn init failure")
	}

	// 3. Enabled WebAuthn error branches and delete flow.
	const rpID = "joy.local"
	const origin = "https://joy.local"
	h := newTestHarness(t, func(authCfg *config.AuthConfig, rl *config.RateLimitConfig) {
		authCfg.WebAuthn = config.WebAuthnConfig{
			Enabled:          true,
			RPDisplayName:    "Joy Connect",
			RPID:             rpID,
			RPOrigins:        []string{origin},
			UserVerification: "preferred",
			StepUpRequired:   []string{"secrets:write"},
			StepUpTTL:        0, // exercise default 5m TTL
		}
		rl.LoginPerIPPerMin = 100
		rl.LoginPerUserPerMin = 100
	})

	if h.svc.RequiresStepUp("   ") {
		t.Fatal("empty action must not require step-up")
	}
	if h.svc.RequiresStepUp("other:action") {
		t.Fatal("unconfigured action must not require step-up")
	}
	if err := h.svc.CheckStepUp(&Session{}, "secrets:write"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected step_up_required, got %v", err)
	}
	expired := h.svc.clk.Now().UTC().Add(-10 * time.Minute)
	if err := h.svc.CheckStepUp(&Session{StepUpAt: &expired}, "secrets:write"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected step_up_expired, got %v", err)
	}

	// popChallenge unknown, wrong purpose, and expired.
	if _, err := h.svc.webauthn.popChallenge("missing", "login", h.svc.clk.Now().UTC()); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected invalid_webauthn_challenge, got %v", err)
	}

	u, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "wa_cov", Password: "Strong-Password-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.authz.PutBindings(ctx, u.ID, []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, "system"); err != nil {
		t.Fatal(err)
	}

	// Missing user / user with no credentials.
	if _, err := h.svc.BeginWebAuthnRegistration(ctx, "no-such-user"); err == nil {
		t.Fatal("expected error for missing user registration")
	}
	if _, err := h.svc.BeginWebAuthnLogin(ctx, "no-such-user"); err == nil {
		t.Fatal("expected error for missing user login")
	}
	if _, err := h.svc.BeginWebAuthnLogin(ctx, u.Username); err == nil {
		t.Fatal("expected error for user with no passkeys")
	}
	if _, err := h.svc.BeginWebAuthnStepUp(ctx, "no-such-user"); err == nil {
		t.Fatal("expected error for missing user step-up")
	}
	if _, err := h.svc.BeginWebAuthnStepUp(ctx, u.ID); err == nil {
		t.Fatal("expected error for user step-up with no passkeys")
	}

	// Invalid app / challenge / JSON payload paths.
	if _, err := h.svc.FinishWebAuthnLogin(ctx, "cid", "bad-app", "127.0.0.1", "ua", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for bad app, got %v", err)
	}
	if _, err := h.svc.FinishWebAuthnLogin(ctx, "bad-cid", AppDesigner, "127.0.0.1", "ua", nil); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected invalid challenge error, got %v", err)
	}
	if _, err := h.svc.FinishWebAuthnRegistration(ctx, u.ID, "bad-cid", "k", nil, "127.0.0.1"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected invalid challenge error, got %v", err)
	}
	if _, err := h.svc.FinishWebAuthnStepUp(ctx, u.ID, "", "bad-cid", "127.0.0.1", nil); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected invalid challenge error, got %v", err)
	}

	// Register a real virtual authenticator, test invalid payloads & mismatched purpose & uv=true login & step-up without sessionID & delete.
	authnr := newTestVirtualAuthenticator(t)
	regBegin, err := h.svc.BeginWebAuthnRegistration(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.FinishWebAuthnRegistration(ctx, u.ID, regBegin.ChallengeID, "bad", []byte("{invalid"), "127.0.0.1"); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected bad request for invalid attestation JSON, got %v", err)
	}

	// Register validly.
	regBegin2, err := h.svc.BeginWebAuthnRegistration(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Wrong purpose pop fails.
	if _, err := h.svc.webauthn.popChallenge(regBegin2.ChallengeID, "login", h.svc.clk.Now().UTC()); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected expired/mismatched challenge error, got %v", err)
	}
	regBegin3, err := h.svc.BeginWebAuthnRegistration(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	att := authnr.attestationJSON(t, rpID, origin, extractChallenge(t, regBegin3), true, true)
	cv, err := h.svc.FinishWebAuthnRegistration(ctx, u.ID, regBegin3.ChallengeID, "Key1", att, "10.0.0.1")
	if err != nil {
		t.Fatalf("FinishWebAuthnRegistration: %v", err)
	}

	// Non-discoverable login with username & invalid assertion JSON.
	loginBegin, err := h.svc.BeginWebAuthnLogin(ctx, u.Username)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.FinishWebAuthnLogin(ctx, loginBegin.ChallengeID, AppDesigner, "10.0.0.1", "ua", []byte("{bad")); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected bad request for invalid assertion JSON, got %v", err)
	}

	// Login with uv=true sets StepUpAt.
	loginBegin2, err := h.svc.BeginWebAuthnLogin(ctx, u.Username)
	if err != nil {
		t.Fatal(err)
	}
	assertUV := authnr.assertionJSON(t, rpID, origin, extractChallenge(t, loginBegin2), []byte(u.ID), true, 1)
	res, err := h.svc.FinishWebAuthnLogin(ctx, loginBegin2.ChallengeID, AppDesigner, "10.0.0.2", "ua", assertUV)
	if err != nil || res.Session == nil || res.Session.StepUpAt == nil {
		t.Fatalf("expected login with uv=true to set StepUpAt: (%+v, %v)", res, err)
	}

	// StepUp user mismatch, invalid assertion JSON, and step-up with empty sessionID.
	suMismatch, err := h.svc.BeginWebAuthnStepUp(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.FinishWebAuthnStepUp(ctx, "other-user", "", suMismatch.ChallengeID, "10.0.0.1", nil); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected forbidden for step-up user mismatch, got %v", err)
	}
	suBegin, err := h.svc.BeginWebAuthnStepUp(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.FinishWebAuthnStepUp(ctx, u.ID, "", suBegin.ChallengeID, "10.0.0.1", []byte("{bad")); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected bad request for invalid step-up JSON, got %v", err)
	}
	suBegin2, err := h.svc.BeginWebAuthnStepUp(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	assertSU := authnr.assertionJSON(t, rpID, origin, extractChallenge(t, suBegin2), []byte(u.ID), true, 2)
	if upd, err := h.svc.FinishWebAuthnStepUp(ctx, u.ID, "", suBegin2.ChallengeID, "10.0.0.2", assertSU); err != nil || upd != nil {
		t.Fatalf("FinishWebAuthnStepUp empty sessionID = (%+v, %v)", upd, err)
	}

	// Delete nonexistent and existing credential.
	if err := h.svc.DeleteWebAuthnCredential(ctx, u.ID, "missing-cred", "10.0.0.1"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not found deleting missing cred, got %v", err)
	}
	if err := h.svc.DeleteWebAuthnCredential(ctx, u.ID, cv.ID, "10.0.0.1"); err != nil {
		t.Fatalf("DeleteWebAuthnCredential: %v", err)
	}
}

func TestAuthAdditionalCoverage(t *testing.T) {
	ctx := context.Background()
	const rpID = "joy.local"
	const origin = "https://joy.local"
	h := newTestHarness(t, func(authCfg *config.AuthConfig, rl *config.RateLimitConfig) {
		authCfg.WebAuthn = config.WebAuthnConfig{
			Enabled:          true,
			RPDisplayName:    "Joy Connect",
			RPID:             rpID,
			RPOrigins:        []string{origin},
			UserVerification: "preferred",
			StepUpRequired:   []string{"secrets:write"},
			StepUpTTL:        config.Duration(5 * time.Minute),
		}
		rl.LoginPerIPPerMin = 100
		rl.LoginPerUserPerMin = 100
	})

	u, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "extra_cov", Password: "Strong-Password-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.authz.PutBindings(ctx, u.ID, []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, "system"); err != nil {
		t.Fatal(err)
	}

	// Session with StepUpAt > 0 exercises stepUpNs > 0 branches in ValidateSession, RotateSession, GetSession, ListSessions.
	now := h.svc.clk.Now().UTC()
	sess, err := h.svc.createSessionWithStepUp(ctx, u.ID, AppDesigner, "webauthn", true, false, &now, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.svc.AuthenticateSession(ctx, sess.ID, AppDesigner); err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}
	if _, err := h.svc.GetSession(ctx, sess.ID); err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if list, err := h.svc.ListSessions(ctx, u.ID); err != nil || len(list) == 0 || list[0].StepUpAt == nil {
		t.Fatalf("ListSessions = (%+v, %v)", list, err)
	}
	if _, err := h.svc.RotateSession(ctx, sess.ID, nil); err != nil {
		t.Fatalf("RotateSession: %v", err)
	}

	// API token last_used_at_ns > 0 branch in ListAPITokens.
	tokRes, err := h.svc.CreateAPIToken(ctx, CreateTokenInput{UserID: u.ID, Name: "cov-tok", Scopes: []authz.Perm{authz.PermFlowRead}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.svc.AuthenticateAPIToken(ctx, "Bearer "+tokRes.Plaintext, "127.0.0.1"); err != nil {
		t.Fatalf("AuthenticateAPIToken: %v", err)
	}
	if toks, err := h.svc.ListAPITokens(ctx, u.ID); err != nil || len(toks) == 0 || toks[0].LastUsedAt == nil {
		t.Fatalf("ListAPITokens = (%+v, %v)", toks, err)
	}

	// Service error branches: DeleteUser missing, SetUserStatus invalid/missing, ResetPassword service, RegenerateRecoveryCodes w/o MFA, ConfirmTOTP w/o pending.
	if err := h.svc.DeleteUser(ctx, "no-such-user", u.ID); err == nil {
		t.Fatal("expected DeleteUser error for missing user")
	}
	if err := h.svc.SetUserStatusWithActor(ctx, u.ID, "bogus", u.ID, ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid status error, got %v", err)
	}
	if err := h.svc.SetUserStatusWithActor(ctx, "no-such-user", StatusDisabled, u.ID, ""); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not found status error, got %v", err)
	}
	svcU, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "extra_svc", PrincipalType: PrincipalTypeService})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.svc.ResetPassword(ctx, svcU.ID, "Strong-Password-2026!", false, u.ID); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error resetting service password, got %v", err)
	}
	if _, err := h.svc.RegenerateRecoveryCodes(ctx, u.ID); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected conflict regenerating codes without MFA, got %v", err)
	}
	if _, _, err := h.svc.ConfirmTOTPEnrollment(ctx, u.ID, "123456", ""); err == nil {
		t.Fatal("expected error confirming TOTP without enrollment")
	}

	// CompleteBootstrap conflict when admin already exists.
	if _, err := h.svc.CompleteBootstrap(ctx, "tok", "admin2", "Strong-Password-2026!"); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected bootstrap_disabled conflict, got %v", err)
	}

	// WebAuthn: register 1 cred, call BeginWebAuthnRegistration again (exclusion list),
	// fail step-up with uv=false, fail discoverable assertion (unknown user branch),
	// and fail login with missing GUI permission after removing admin binding.
	authnr := newTestVirtualAuthenticator(t)
	reg1, err := h.svc.BeginWebAuthnRegistration(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	att1 := authnr.attestationJSON(t, rpID, origin, extractChallenge(t, reg1), true, true)
	if _, err := h.svc.FinishWebAuthnRegistration(ctx, u.ID, reg1.ChallengeID, "Key1", att1, "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	// Second registration populates excludeCredentials loop.
	if _, err := h.svc.BeginWebAuthnRegistration(ctx, u.ID); err != nil {
		t.Fatalf("BeginWebAuthnRegistration with existing cred: %v", err)
	}
	// Step-up with uv=false must be denied.
	su, err := h.svc.BeginWebAuthnStepUp(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	assertNoUV := authnr.assertionJSON(t, rpID, origin, extractChallenge(t, su), []byte(u.ID), false, 1)
	if _, err := h.svc.FinishWebAuthnStepUp(ctx, u.ID, "", su.ChallengeID, "10.0.0.1", assertNoUV); !errs.HasKind(err, errs.KindForbidden) && !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected forbidden or unauthenticated for uv=false step-up, got %v", err)
	}
	// Discoverable login with wrong origin / unknown cred hits verifyAssertion unknown actor fallback.
	lbBad, err := h.svc.BeginWebAuthnLogin(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	unreg := newTestVirtualAuthenticator(t)
	badAssert := unreg.assertionJSON(t, rpID, origin, extractChallenge(t, lbBad), []byte("missing-uid"), true, 1)
	if _, err := h.svc.FinishWebAuthnLogin(ctx, lbBad.ChallengeID, AppDesigner, "10.0.0.1", "ua", badAssert); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected unauthenticated for unknown credential, got %v", err)
	}
	// Remove bindings so WebAuthn login fails checkAppAccess.
	if err := h.authz.PutBindings(ctx, u.ID, nil, "system"); err != nil {
		t.Fatal(err)
	}
	lbNoPerm, err := h.svc.BeginWebAuthnLogin(ctx, u.Username)
	if err != nil {
		t.Fatal(err)
	}
	okAssert := authnr.assertionJSON(t, rpID, origin, extractChallenge(t, lbNoPerm), []byte(u.ID), true, 2)
	if _, err := h.svc.FinishWebAuthnLogin(ctx, lbNoPerm.ChallengeID, AppDesigner, "10.0.0.1", "ua", okAssert); err == nil {
		t.Fatal("expected checkAppAccess denial for user without bindings")
	}

	// LDAP failure path in Login when LDAP is enabled with unreachable address.
	ldapH := newTestHarness(t, func(authCfg *config.AuthConfig, rl *config.RateLimitConfig) {
		authCfg.LDAP = config.LDAPConfig{
			Enabled:                true,
			URL:                    "ldap://127.0.0.1:1",
			InsecureAllowPlaintext: true,
			IUnderstand:            true,
			UserBaseDN:             "dc=example,dc=com",
			UserFilter:             "(uid={{username}})",
			Timeout:                config.Duration(500 * time.Millisecond),
		}
		rl.LoginPerIPPerMin = 100
		rl.LoginPerUserPerMin = 100
	})
	if _, err := ldapH.svc.Login(ctx, LoginInput{Username: "ldap_u", Password: "Wrong-Password-2026!", IP: "127.0.0.1"}); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected unauthenticated for failed LDAP login, got %v", err)
	}

	// Deterministic DB error branches in auth/service.go, external.go, and webauthn.go via a dedicated throwaway harness.
	errH := newTestHarness(t, func(authCfg *config.AuthConfig, rl *config.RateLimitConfig) {
		authCfg.WebAuthn = config.WebAuthnConfig{
			Enabled:       true,
			RPDisplayName: "Joy Connect",
			RPID:          rpID,
			RPOrigins:     []string{origin},
		}
	})
	// Expired bootstrap token path.
	expTok, created, err := errH.svc.EnsureBootstrapToken(ctx)
	if err != nil || !created {
		t.Fatalf("EnsureBootstrapToken: %v", err)
	}
	if err := errH.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE bootstrap_tokens SET expires_at_ns = 1`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := errH.svc.CompleteBootstrap(ctx, expTok, "exp_admin", "Strong-Password-2026!"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected expired bootstrap token error, got %v", err)
	}
	// Wrong bootstrap token path.
	if _, err := errH.svc.CompleteBootstrap(ctx, "wrong-token", "exp_admin", "Strong-Password-2026!"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected invalid bootstrap token error, got %v", err)
	}
	// Corrupt bootstrap_tokens table to cover EnsureBootstrapToken/CompleteBootstrap DB errors.
	if err := errH.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `DROP TABLE bootstrap_tokens`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DROP TABLE user_webauthn_credentials`); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DROP TABLE sessions`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := errH.svc.EnsureBootstrapToken(ctx); err == nil {
		t.Fatal("expected EnsureBootstrapToken DB error")
	}
	if _, err := errH.svc.CompleteBootstrap(ctx, "tok", "adm", "Strong-Password-2026!"); err == nil {
		t.Fatal("expected CompleteBootstrap DB error")
	}
	if _, err := errH.svc.ListSessions(ctx, "u1"); err == nil {
		t.Fatal("expected ListSessions DB error")
	}
	if _, err := errH.svc.GetSessionByHandle(ctx, "u1", "h1"); err == nil {
		t.Fatal("expected GetSessionByHandle DB error")
	}
	if err := errH.svc.RevokeSessionByHandle(ctx, "u1", "h1"); err == nil {
		t.Fatal("expected RevokeSessionByHandle DB error")
	}
	if err := errH.svc.DeleteWebAuthnCredential(ctx, "u1", "c1", "127.0.0.1"); err == nil {
		t.Fatal("expected DeleteWebAuthnCredential DB error")
	}
	if _, err := errH.svc.loadUserWebAuthnCreds(ctx, "u1"); err == nil {
		t.Fatal("expected loadUserWebAuthnCreds DB error")
	}
	// Drop role_bindings to cover syncExternalRoleBindings/hasActiveAdminTx errors.
	if err := errH.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DROP TABLE role_bindings`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := errH.svc.syncExternalRoleBindings(ctx, "u1", []string{"admin"}, "oidc"); err == nil {
		t.Fatal("expected syncExternalRoleBindings DB error")
	}
	if err := errH.svc.DeleteUser(ctx, "u1", "actor"); err == nil {
		t.Fatal("expected DeleteUser DB error")
	}
	if _, _, err := errH.svc.EnsureBootstrapToken(ctx); err == nil {
		t.Fatal("expected EnsureBootstrapToken hasActiveAdmin error")
	}

	// EnsureBootstrapToken returns (\"\", false, nil) when admin already exists in tx? Covered via existing user test.
	// Also cover BeginWebAuthnRegistration DB error via dropped user_webauthn_credentials on a valid user.
	u2, err := errH.svc.CreateUser(ctx, CreateUserInput{Username: "err_wa", Password: "Strong-Password-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := errH.svc.BeginWebAuthnRegistration(ctx, u2.ID); err == nil {
		t.Fatal("expected BeginWebAuthnRegistration DB error")
	}
	if _, err := errH.svc.BeginWebAuthnStepUp(ctx, u2.ID); err == nil {
		t.Fatal("expected BeginWebAuthnStepUp DB error")
	}
}
