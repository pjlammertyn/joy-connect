// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
	"github.com/pquerna/otp/totp"
)

func TestSecurityHardeningSessionsMFAExternalAndLockout(t *testing.T) {
	h := newTestHarness(t, func(authCfg *config.AuthConfig, rl *config.RateLimitConfig) {
		authCfg.MFA = "required_for_roles:admin"
		authCfg.Lockout.Threshold = 3
		rl.LoginPerIPPerMin = 100
		rl.LoginPerUserPerMin = 100
	})
	ctx := context.Background()

	// Seed admin user and role bindings.
	bt, _, err := h.svc.EnsureBootstrapToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := h.svc.CompleteBootstrap(ctx, bt, "localadmin", "Strong-Admin-Pass-2026!")
	if err != nil {
		t.Fatal(err)
	}

	// C-2: Session raw token is hashed in DB and never returned by ListSessions.
	lr, err := h.svc.Login(ctx, LoginInput{Username: "localadmin", Password: "Strong-Admin-Pass-2026!", App: AppDesigner, IP: "10.0.0.1"})
	if err != nil || lr.Session == nil {
		t.Fatalf("login = (%+v, %v)", lr, err)
	}
	var rawMatch int
	if err := h.db.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE id = ? OR token_hash = ?`, lr.Session.ID, lr.Session.ID).Scan(&rawMatch); err != nil {
		t.Fatal(err)
	}
	if rawMatch != 0 {
		t.Fatal("raw session token must never be stored in sessions table")
	}
	var storedHash string
	if err := h.db.Reader().QueryRowContext(ctx, `SELECT token_hash FROM sessions WHERE handle_id = ?`, lr.Session.HandleID).Scan(&storedHash); err != nil {
		t.Fatalf("expected session row indexed by handle_id: %v", err)
	}
	if storedHash != sessionTokenHash(lr.Session.ID) {
		t.Fatalf("stored token_hash mismatch")
	}
	listed, err := h.svc.ListSessions(ctx, admin.ID)
	if err != nil || len(listed) != 1 || listed[0].ID != lr.Session.HandleID || listed[0].ID == lr.Session.ID {
		t.Fatalf("ListSessions leaked raw token or wrong handle: %+v err=%v", listed, err)
	}

	// C-2: BeginTOTPEnrollment must not overwrite active mfa_secret_enc before confirmation.
	enr, err := h.svc.BeginTOTPEnrollment(ctx, admin.ID, "Joy")
	if err != nil {
		t.Fatal(err)
	}
	var activeLen, pendingLen sql.NullInt64
	_ = h.db.Reader().QueryRowContext(ctx, `SELECT LENGTH(mfa_secret_enc), LENGTH(mfa_pending_secret_enc) FROM users WHERE id = ?`, admin.ID).Scan(&activeLen, &pendingLen)
	if activeLen.Int64 != 0 || pendingLen.Int64 == 0 {
		t.Fatalf("expected pending TOTP secret only, got active=%v pending=%v", activeLen, pendingLen)
	}
	code, err := totp.GenerateCode(enr.Secret, h.fc.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.svc.ConfirmTOTPEnrollment(ctx, admin.ID, code, lr.Session.ID); err != nil {
		t.Fatalf("ConfirmTOTPEnrollment: %v", err)
	}
	var beforeEnc []byte
	_ = h.db.Reader().QueryRowContext(ctx, `SELECT mfa_secret_enc FROM users WHERE id = ?`, admin.ID).Scan(&beforeEnc)
	if _, err := h.svc.BeginTOTPEnrollment(ctx, admin.ID, "Joy"); err != nil {
		t.Fatal(err)
	}
	var afterEnc []byte
	_ = h.db.Reader().QueryRowContext(ctx, `SELECT mfa_secret_enc FROM users WHERE id = ?`, admin.ID).Scan(&afterEnc)
	if string(beforeEnc) != string(afterEnc) {
		t.Fatal("BeginTOTPEnrollment overwrote active mfa_secret_enc before confirmation")
	}

	// M-3: Failed TOTP attempts accumulate toward lockout (password-only challenge does not reset failed_attempts).
	for i := 0; i < 3; i++ {
		if _, err := h.svc.Login(ctx, LoginInput{Username: "localadmin", Password: "Strong-Admin-Pass-2026!", App: AppDesigner, IP: "10.0.0.1"}); err != nil {
			t.Fatalf("mfa challenge %d err=%v", i, err)
		}
		if _, err := h.svc.Login(ctx, LoginInput{Username: "localadmin", Password: "Strong-Admin-Pass-2026!", TOTPCode: "000000", App: AppDesigner, IP: "10.0.0.1"}); !errs.HasKind(err, errs.KindUnauthenticated) {
			t.Fatalf("bad totp %d err=%v", i, err)
		}
	}
	uLocked, err := h.svc.GetUser(ctx, admin.ID)
	if err != nil || uLocked.LockedUntil == nil {
		t.Fatalf("expected account locked after 3 bad TOTP attempts, got %+v err=%v", uLocked, err)
	}

	// M-3: Atomic TOTP replay guard rejects same/older step.
	h.fc.Advance(60 * time.Second)
	if err := h.svc.UnlockUserWithActor(ctx, admin.ID, admin.ID, admin.Username); err != nil {
		t.Fatal(err)
	}
	nowStep := h.fc.Now().Unix() / 30
	if err := h.svc.finalizeLoginState(ctx, admin.ID, nowStep, h.fc.Now().UnixNano()); err != nil {
		t.Fatalf("first finalize step failed: %v", err)
	}
	if err := h.svc.finalizeLoginState(ctx, admin.ID, nowStep, h.fc.Now().UnixNano()); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected TOTP replay rejection, got %v", err)
	}

	// C-3: External login must NOT take over local accounts by username collision.
	if _, err := h.svc.LoginExternal(ctx, ExternalIdentity{
		Source:     "oidc",
		ExternalID: "https://evil.idp|sub-1",
		Username:   "localadmin",
		Roles:      []string{"admin"},
	}, AppDesigner, "10.0.0.2", "ua", true, nil); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected auth_source_mismatch for local account takeover, got %v", err)
	}

	// H-7: Role sync revokes removed roles (including empty list) and respects MFASatisfied.
	extRes, err := h.svc.LoginExternal(ctx, ExternalIdentity{
		Source:       "oidc",
		ExternalID:   "https://idp.ok|u-ext",
		Username:     "ext-alice",
		Roles:        []string{"admin"},
		MFASatisfied: false,
	}, AppDesigner, "10.0.0.3", "ua", true, nil)
	if err != nil {
		t.Fatalf("LoginExternal initial: %v", err)
	}
	if !extRes.Session.Restricted || extRes.Session.MFASatisfied {
		t.Fatalf("expected restricted session when MFASatisfied=false for admin role, got %+v", extRes.Session)
	}
	// Remove admin role -> should revoke synced binding and fail GUI access check.
	if _, err := h.svc.LoginExternal(ctx, ExternalIdentity{
		Source:       "oidc",
		ExternalID:   "https://idp.ok|u-ext",
		Username:     "ext-alice",
		Roles:        nil,
		MFASatisfied: true,
	}, AppDesigner, "10.0.0.3", "ua", true, nil); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected revoked roles to deny access, got %v", err)
	}
	bindings, err := h.authz.ListBindings(ctx, extRes.User.ID)
	if err != nil || len(bindings) != 0 {
		t.Fatalf("expected synced bindings deleted on empty role list, got %+v err=%v", bindings, err)
	}

	// M-7: MustChangePassword forces restricted session flag.
	tmpUser, err := h.svc.CreateUser(ctx, CreateUserInput{
		Username:           "tempuser",
		Password:           "Temp-Passphrase-2026!",
		MustChangePassword: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO role_bindings(id, principal_id, role_name, scope_kind, scope_value, created_at_ns, created_by) VALUES ('b-tmp', ?, 'viewer', 'global', '', 1, 'test')`, tmpUser.ID)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	tmpLR, err := h.svc.Login(ctx, LoginInput{Username: "tempuser", Password: "Temp-Passphrase-2026!", App: AppViewer, IP: "10.0.0.4"})
	if err != nil || !tmpLR.Session.Restricted {
		t.Fatalf("expected restricted session for must_change_password, got (%+v, %v)", tmpLR, err)
	}
	authSess, _, err := h.svc.AuthenticateSession(ctx, tmpLR.Session.ID, AppViewer)
	if err != nil || !authSess.MustChangePassword || !authSess.Restricted {
		t.Fatalf("AuthenticateSession must propagate MustChangePassword=true, got %+v err=%v", authSess, err)
	}

	// L-3: WebAuthn challenge map stays bounded.
	mgr := newWebAuthnManager(config.WebAuthnConfig{})
	baseExp := time.Now().Add(5 * time.Minute)
	for i := 0; i < maxWebAuthnChallenges+25; i++ {
		mgr.putChallenge(string(rune('a'+(i%26)))+time.Duration(i).String(), webauthnChallenge{
			purpose:   "login",
			expiresAt: baseExp.Add(time.Duration(i) * time.Millisecond),
		})
	}
	if len(mgr.challenges) > maxWebAuthnChallenges {
		t.Fatalf("challenges map grew past cap: %d > %d", len(mgr.challenges), maxWebAuthnChallenges)
	}
}
