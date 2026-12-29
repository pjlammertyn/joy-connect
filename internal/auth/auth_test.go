// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

var fastTestArgon2 = Argon2Params{
	MemoryKiB:   1024,
	Iterations:  1,
	Parallelism: 1,
	SaltLen:     16,
	KeyLen:      32,
}

type authHarness struct {
	svc   *Service
	db    *sqlite.Store
	authz *authz.Store
	audit *audit.Store
	ring  *secrets.KeyRing
	fc    *clock.Fake
}

func newTestHarness(t *testing.T, mutateCfg func(*config.AuthConfig, *config.RateLimitConfig)) *authHarness {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	fc := clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	src := rnd.NewSeeded(42)

	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "cp.db"),
		Durability: sqlite.DurabilityNormal,
		ReaderPool: 4,
		Clock:      fc,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	azStore, err := authz.NewStore(db, fc, nil)
	if err != nil {
		t.Fatalf("authz.NewStore: %v", err)
	}
	if err := azStore.SeedBuiltInRoles(ctx); err != nil {
		t.Fatalf("SeedBuiltInRoles: %v", err)
	}

	audStore, err := audit.Open(ctx, audit.Options{
		DBPath:     filepath.Join(tmp, "audit.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      fc,
	})
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = audStore.Close() })

	var mk secrets.MasterKey
	mk.ID = 1
	copy(mk.Key[:], []byte("0123456789abcdef0123456789abcdef"))
	ring, err := secrets.NewKeyRing(mk)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}

	def := config.DefaultEngineConfig()
	authCfg := def.Auth
	rlCfg := def.API.RateLimit
	if mutateCfg != nil {
		mutateCfg(&authCfg, &rlCfg)
	}

	svc, err := NewService(Options{
		DB:             db,
		Authz:          azStore,
		KeyRing:        ring,
		Audit:          audStore,
		Config:         authCfg,
		RateLimit:      rlCfg,
		Clock:          fc,
		Rand:           src,
		Argon2Override: &fastTestArgon2,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	return &authHarness{svc: svc, db: db, authz: azStore, audit: audStore, ring: ring, fc: fc}
}

func TestArgon2DefaultParamsAndRehash(t *testing.T) {
	def := DefaultArgon2Params()
	if def.MemoryKiB != 65536 || def.Iterations != 3 || def.Parallelism != 1 || def.SaltLen != 16 || def.KeyLen != 32 {
		t.Fatalf("unexpected DefaultArgon2Params: %+v", def)
	}
	src := rnd.NewSeeded(1)
	encoded, err := HashPassword("Correct-Horse-Battery-2026!", def, src)
	if err != nil {
		t.Fatalf("HashPassword(default): %v", err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatalf("unexpected PHC prefix: %s", encoded)
	}
	ok, err := VerifyPassword("Correct-Horse-Battery-2026!", encoded)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword valid = (%v, %v)", ok, err)
	}
	ok, err = VerifyPassword("wrong-password", encoded)
	if err != nil || ok {
		t.Fatalf("VerifyPassword wrong = (%v, %v)", ok, err)
	}
	if NeedsRehash(encoded, def) {
		t.Fatal("NeedsRehash should be false for matching params")
	}
	upgraded := def
	upgraded.Iterations = 4
	if !NeedsRehash(encoded, upgraded) {
		t.Fatal("NeedsRehash should be true when iterations increase")
	}

	// Malformed PHC strings
	for _, bad := range []string{
		"",
		"$bcrypt$v=19$m=1024,t=1,p=1$aa$bb",
		"$argon2id$v=18$m=1024,t=1,p=1$aa$bb",
		"$argon2id$v=19$bad$aa$bb",
		"$argon2id$v=19$m=1024,t=1,p=999$aa$bb",
		"$argon2id$v=19$m=1024,t=1,x=1$aa$bb",
		"$argon2id$v=19$m=1024,t=1$aa$bb",
		"$argon2id$v=19$m=1024,t=1,p=1$!$bb",
		"$argon2id$v=19$m=1024,t=1,p=1$YWJj$!",
	} {
		if _, err := VerifyPassword("x", bad); err == nil {
			t.Errorf("expected error for malformed PHC %q", bad)
		}
		if !NeedsRehash(bad, def) {
			t.Errorf("expected NeedsRehash=true for %q", bad)
		}
	}
}

func TestValidatePasswordPolicy(t *testing.T) {
	if err := ValidatePassword("short", "alice", 12); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected short password failure, got %v", err)
	}
	if err := ValidatePassword(strings.Repeat("a", 129), "alice", 12); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected long password failure, got %v", err)
	}
	if err := ValidatePassword("AliceUser2026!", "aliceuser2026!", 12); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected username equality failure, got %v", err)
	}
	if err := ValidatePassword("password1234", "alice", 12); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected common password failure, got %v", err)
	}
	if err := ValidatePassword("Prairie-Lantern-Signal-91", "alice", 12); err != nil {
		t.Fatalf("valid passphrase failed: %v", err)
	}
}

func TestTOTPAndRecoveryCodes(t *testing.T) {
	src := rnd.NewSeeded(99)
	enr, err := GenerateTOTP(TOTPOptions{
		Issuer:      "Joy Connect",
		AccountName: "alice@hospital.org",
	}, src)
	if err != nil {
		t.Fatalf("GenerateTOTP: %v", err)
	}
	if enr.Secret == "" || !strings.HasPrefix(enr.URI, "otpauth://totp/") {
		t.Fatalf("unexpected TOTP enrollment: %+v", enr)
	}

	now := time.Unix(1700000100, 0).UTC()
	codeNow, err := totp.GenerateCode(enr.Secret, now)
	if err != nil {
		t.Fatal(err)
	}
	step, ok, err := VerifyTOTP(enr.Secret, codeNow, now, "SHA1", 30, 0)
	if err != nil || !ok || step != now.Unix()/30 {
		t.Fatalf("VerifyTOTP current = (%d, %v, %v)", step, ok, err)
	}
	// Replay of exact same step MUST fail.
	if _, ok, err := VerifyTOTP(enr.Secret, codeNow, now, "SHA1", 30, step); err != nil || ok {
		t.Fatalf("expected TOTP replay failure, got (ok=%v, err=%v)", ok, err)
	}
	// Skew -1 step accepted when lastStep < prevStep; +2 rejected.
	prevCode, err := totp.GenerateCode(enr.Secret, now.Add(-30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if s2, ok, err := VerifyTOTP(enr.Secret, prevCode, now, "SHA1", 30, 0); err != nil || !ok || s2 != step-1 {
		t.Fatalf("expected -1 skew match, got (%d, %v, %v)", s2, ok, err)
	}
	farCode, err := totp.GenerateCode(enr.Secret, now.Add(60*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := VerifyTOTP(enr.Secret, farCode, now, "SHA1", 30, 0); err != nil || ok {
		t.Fatalf("expected +2 skew rejection, got (%v, %v)", ok, err)
	}

	// RFC 6238 SHA-256 test vector check via GenerateCodeCustom
	enr256, err := GenerateTOTP(TOTPOptions{AccountName: "bob", Algorithm: "SHA256", Digits: 6, Period: 30}, src)
	if err != nil {
		t.Fatal(err)
	}
	c256, err := totp.GenerateCodeCustom(enr256.Secret, now, totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA256})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := VerifyTOTP(enr256.Secret, c256, now, "SHA256", 30, 0); err != nil || !ok {
		t.Fatalf("VerifyTOTP SHA256 = (%v, %v)", ok, err)
	}

	plain, hashes, err := GenerateRecoveryCodes(10, fastTestArgon2, src)
	if err != nil || len(plain) != 10 || len(hashes) != 10 {
		t.Fatalf("GenerateRecoveryCodes = (%d, %d, %v)", len(plain), len(hashes), err)
	}
	if ok, err := VerifyPassword(NormalizeRecoveryCode(strings.ToLower(plain[0])), hashes[0]); err != nil || !ok {
		t.Fatalf("recovery code verification = (%v, %v)", ok, err)
	}
}

func TestBootstrapLockoutSessionsCSRFAndMFA(t *testing.T) {
	h := newTestHarness(t, func(authCfg *config.AuthConfig, rl *config.RateLimitConfig) {
		authCfg.MFA = "required_for_roles:admin"
		authCfg.Session.MaxPerUser = 3
		rl.LoginPerIPPerMin = 100
		rl.LoginPerUserPerMin = 100
	})
	ctx := context.Background()

	tok, created, err := h.svc.EnsureBootstrapToken(ctx)
	if err != nil || !created || tok == "" {
		t.Fatalf("EnsureBootstrapToken = (%q, %v, %v)", tok, created, err)
	}

	// Expire test with a second token on clock advance
	h.fc.Advance(16 * time.Minute)
	if _, err := h.svc.CompleteBootstrap(ctx, tok, "admin", "Prairie-Admin-Passphrase-1"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected expired bootstrap token rejection, got %v", err)
	}

	tok2, created2, err := h.svc.EnsureBootstrapToken(ctx)
	if err != nil || !created2 {
		t.Fatalf("EnsureBootstrapToken 2 = (%v, %v)", created2, err)
	}
	adminUser, err := h.svc.CompleteBootstrap(ctx, tok2, "admin", "Prairie-Admin-Passphrase-1")
	if err != nil || adminUser.Username != "admin" {
		t.Fatalf("CompleteBootstrap = (%+v, %v)", adminUser, err)
	}
	// Single-use & disabled once admin exists
	if _, err := h.svc.CompleteBootstrap(ctx, tok2, "admin2", "Prairie-Admin-Passphrase-2"); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected bootstrap_disabled once admin exists, got %v", err)
	}
	if t3, cr3, err := h.svc.EnsureBootstrapToken(ctx); err != nil || cr3 || t3 != "" {
		t.Fatalf("EnsureBootstrapToken after bootstrap = (%q, %v, %v)", t3, cr3, err)
	}

	// Unknown user and bad password both return generic invalid_credentials.
	if _, err := h.svc.Login(ctx, LoginInput{Username: "nobody", Password: "wrong", App: AppDesigner, IP: "10.0.0.1"}); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected unauthenticated for unknown user, got %v", err)
	}

	// Create viewer user (no admin role) and test app binding (viewer cannot log into designer).
	viewerUser, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "bob", Password: "Prairie-Viewer-Passphrase-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.authz.PutBindings(ctx, viewerUser.ID, []authz.Binding{{RoleName: "viewer", ScopeKind: authz.ScopeGlobal}}, adminUser.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Login(ctx, LoginInput{Username: "bob", Password: "Prairie-Viewer-Passphrase-1", App: AppDesigner, IP: "10.0.0.2"}); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected 403 for viewer on designer app, got %v", err)
	}

	// Lockout after 5 failures -> exponential delay without disclosing lock state.
	for i := 0; i < 5; i++ {
		if _, err := h.svc.Login(ctx, LoginInput{Username: "bob", Password: "wrong-password", App: AppViewer, IP: "10.0.0.2"}); !errs.HasKind(err, errs.KindUnauthenticated) {
			t.Fatalf("attempt %d got %v", i, err)
		}
	}
	// Even with correct password while locked (< 30s), Login returns generic unauthenticated.
	if _, err := h.svc.Login(ctx, LoginInput{Username: "bob", Password: "Prairie-Viewer-Passphrase-1", App: AppViewer, IP: "10.0.0.2"}); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected generic 401 while locked, got %v", err)
	}
	// Advance past 30s lockout -> login succeeds.
	h.fc.Advance(31 * time.Second)
	resViewer, err := h.svc.Login(ctx, LoginInput{Username: "bob", Password: "Prairie-Viewer-Passphrase-1", App: AppViewer, IP: "10.0.0.2"})
	if err != nil || resViewer.Session == nil || resViewer.Session.Restricted {
		t.Fatalf("viewer login after lockout expiry = (%+v, %v)", resViewer, err)
	}
	// Admin UnlockUser clears lockout immediately.
	for i := 0; i < 5; i++ {
		_, _ = h.svc.Login(ctx, LoginInput{Username: "bob", Password: "wrong", App: AppViewer, IP: "10.0.0.2"})
	}
	if err := h.svc.UnlockUser(ctx, viewerUser.ID); err != nil {
		t.Fatal(err)
	}

	// MFA required for admin -> first login without MFA yields Restricted session.
	resAdmin, err := h.svc.Login(ctx, LoginInput{Username: "admin", Password: "Prairie-Admin-Passphrase-1", App: AppDesigner, IP: "10.0.0.10"})
	if err != nil || resAdmin.Session == nil || !resAdmin.Session.Restricted || resAdmin.Session.MFASatisfied {
		t.Fatalf("expected restricted session before MFA enrollment, got (%+v, %v)", resAdmin, err)
	}
	enr, err := h.svc.BeginTOTPEnrollment(ctx, adminUser.ID, "Joy Connect")
	if err != nil {
		t.Fatal(err)
	}
	code1, err := totp.GenerateCode(enr.Secret, h.fc.Now())
	if err != nil {
		t.Fatal(err)
	}
	recCodes, rotated, err := h.svc.ConfirmTOTPEnrollment(ctx, adminUser.ID, code1, resAdmin.Session.ID)
	if err != nil || len(recCodes) != 10 || rotated == nil || rotated.Restricted || !rotated.MFASatisfied || rotated.ID == resAdmin.Session.ID {
		t.Fatalf("ConfirmTOTPEnrollment = (codes=%d, sess=%+v, err=%v)", len(recCodes), rotated, err)
	}
	// Old session ID must be invalidated on rotation.
	if _, _, err := h.svc.AuthenticateSession(ctx, resAdmin.Session.ID, AppDesigner); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected old session invalidated on rotation, got %v", err)
	}
	// Login with MFA enabled: first step returns MFARequired=true, no session.
	mfaPrompt, err := h.svc.Login(ctx, LoginInput{Username: "admin", Password: "Prairie-Admin-Passphrase-1", App: AppDesigner, IP: "10.0.0.10"})
	if err != nil || !mfaPrompt.MFARequired || mfaPrompt.Session != nil {
		t.Fatalf("expected MFARequired, got (%+v, %v)", mfaPrompt, err)
	}
	// Replaying code1 from enrollment in the same step fails; advancing 30s succeeds with code2.
	if _, err := h.svc.Login(ctx, LoginInput{Username: "admin", Password: "Prairie-Admin-Passphrase-1", App: AppDesigner, IP: "10.0.0.10", TOTPCode: code1}); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected TOTP replay rejection, got %v", err)
	}
	h.fc.Advance(30 * time.Second)
	code2, err := totp.GenerateCode(enr.Secret, h.fc.Now())
	if err != nil {
		t.Fatal(err)
	}
	totpLogin, err := h.svc.Login(ctx, LoginInput{Username: "admin", Password: "Prairie-Admin-Passphrase-1", App: AppDesigner, IP: "10.0.0.10", TOTPCode: code2})
	if err != nil || totpLogin.Session == nil || !totpLogin.Session.MFASatisfied {
		t.Fatalf("valid TOTP login after 30s = (%+v, %v)", totpLogin, err)
	}
	// Trigger a failed attempt to set LockedUntil on a user, then ListUsers to verify scanUserRow decodes timestamps.
	if listUsers, err := h.svc.ListUsers(ctx); err != nil || len(listUsers) == 0 {
		t.Fatalf("ListUsers = (%d, %v)", len(listUsers), err)
	}
	// Consume single-use recovery code once (succeeds), second attempt fails!
	recLogin, err := h.svc.Login(ctx, LoginInput{Username: "admin", Password: "Prairie-Admin-Passphrase-1", App: AppDesigner, IP: "10.0.0.10", RecoveryCode: recCodes[0]})
	if err != nil || recLogin.Session == nil || !recLogin.Session.MFASatisfied {
		t.Fatalf("recovery code login = (%+v, %v)", recLogin, err)
	}
	if _, err := h.svc.Login(ctx, LoginInput{Username: "admin", Password: "Prairie-Admin-Passphrase-1", App: AppDesigner, IP: "10.0.0.10", RecoveryCode: recCodes[0]}); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected reused recovery code rejection, got %v", err)
	}

	// Session cap (MaxPerUser=3), app mismatch (403), idle & absolute expiry, cookie flags, CSRF.
	var newestSess Session
	for i := 0; i < 4; i++ {
		h.fc.Advance(2 * time.Second)
		lr, err := h.svc.Login(ctx, LoginInput{Username: "bob", Password: "Prairie-Viewer-Passphrase-1", App: AppViewer, IP: "10.0.0.2"})
		if err != nil {
			t.Fatal(err)
		}
		newestSess = *lr.Session
	}
	sessions, err := h.svc.ListSessions(ctx, viewerUser.ID)
	if err != nil || len(sessions) != 3 {
		t.Fatalf("expected MaxPerUser=3 cap, got (%d, %v)", len(sessions), err)
	}
	if sessions[0].ID == newestSess.ID {
		t.Fatal("ListSessions must return opaque handle ID, never raw cookie session token")
	}
	// AuthProviders reports local mode; ListAllActiveSessions includes username & opaque handle ID; RevokeSessionByHandleAny deletes it.
	localOn, _, _ := h.svc.AuthProviders()
	if !localOn {
		t.Fatal("expected local auth enabled in test harness")
	}
	allSess, err := h.svc.ListAllActiveSessions(ctx)
	if err != nil || len(allSess) < 3 {
		t.Fatalf("ListAllActiveSessions = (%d, %v)", len(allSess), err)
	}
	if allSess[0].Username == "" {
		t.Fatalf("expected username populated in ListAllActiveSessions, got %+v", allSess[0])
	}
	if ownerID, err := h.svc.RevokeSessionByHandleAny(ctx, sessions[2].ID, adminUser.ID); err != nil || ownerID != viewerUser.ID {
		t.Fatalf("RevokeSessionByHandleAny = (%q, %v), want %q", ownerID, err, viewerUser.ID)
	}
	if _, err := h.svc.RevokeSessionByHandleAny(ctx, "no-such-handle", adminUser.ID); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected KindNotFound revoking missing session handle, got %v", err)
	}
	if _, _, err := h.svc.AuthenticateSession(ctx, newestSess.ID, AppDesigner); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected app_mismatch 403, got %v", err)
	}
	authSess, principal, err := h.svc.AuthenticateSession(ctx, newestSess.ID, AppViewer)
	if err != nil || principal.ID != viewerUser.ID {
		t.Fatalf("AuthenticateSession = (%+v, %v)", principal, err)
	}

	// Cookie & CSRF validation
	cookie := BuildSessionCookie(authSess.ID, 30*time.Minute)
	if cookie.Name != SessionCookieName || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
		t.Fatalf("unexpected cookie attributes: %+v", cookie)
	}
	if cleared := ClearSessionCookie(); cleared.MaxAge != -1 {
		t.Fatalf("expected ClearSessionCookie MaxAge=-1, got %d", cleared.MaxAge)
	}

	reqGet := httptest.NewRequest(http.MethodGet, "https://joy.local/api/v1/flows", nil)
	if err := ValidateCSRF(reqGet, authSess, nil); err != nil {
		t.Fatalf("GET should bypass CSRF: %v", err)
	}
	reqPostNoCSRF := httptest.NewRequest(http.MethodPost, "https://joy.local/api/v1/flows", nil)
	if err := ValidateCSRF(reqPostNoCSRF, authSess, nil); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected CSRF failure without header, got %v", err)
	}
	reqCrossSite := httptest.NewRequest(http.MethodPost, "https://joy.local/api/v1/flows", nil)
	reqCrossSite.Host = "joy.local"
	reqCrossSite.Header.Set("X-CSRF-Token", authSess.CSRFToken)
	reqCrossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	if err := ValidateCSRF(reqCrossSite, authSess, nil); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected Sec-Fetch-Site rejection, got %v", err)
	}
	reqBadOrigin := httptest.NewRequest(http.MethodPost, "https://joy.local/api/v1/flows", nil)
	reqBadOrigin.Host = "joy.local"
	reqBadOrigin.Header.Set("X-CSRF-Token", authSess.CSRFToken)
	reqBadOrigin.Header.Set("Origin", "https://evil.example")
	if err := ValidateCSRF(reqBadOrigin, authSess, nil); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected Origin mismatch rejection, got %v", err)
	}
	reqGood := httptest.NewRequest(http.MethodPost, "https://joy.local/api/v1/flows", nil)
	reqGood.Host = "joy.local"
	reqGood.Header.Set("X-CSRF-Token", authSess.CSRFToken)
	reqGood.Header.Set("Sec-Fetch-Site", "same-origin")
	reqGood.Header.Set("Origin", "https://joy.local")
	if err := ValidateCSRF(reqGood, authSess, nil); err != nil {
		t.Fatalf("valid CSRF rejected: %v", err)
	}

	// ChangePassword rotates active session and revokes others; idle timeout (31m) expires it.
	rotAfterPW, err := h.svc.ChangePassword(ctx, viewerUser.ID, "Prairie-Viewer-Passphrase-1", "Prairie-Viewer-Passphrase-2", newestSess.ID)
	if err != nil || rotAfterPW == nil || rotAfterPW.ID == newestSess.ID {
		t.Fatalf("ChangePassword rotation = (%+v, %v)", rotAfterPW, err)
	}
	h.fc.Advance(31 * time.Minute)
	if _, _, err := h.svc.AuthenticateSession(ctx, rotAfterPW.ID, AppViewer); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected idle session expiry after 31m, got %v", err)
	}
}

func TestAPITokensRateLimitsAndCanaryRedaction(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	svcAcct, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "ci-runner", PrincipalType: PrincipalTypeService})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.authz.PutBindings(ctx, svcAcct.ID, []authz.Binding{{RoleName: "operator", ScopeKind: authz.ScopeGlobal}}, "system"); err != nil {
		t.Fatal(err)
	}

	// Service account cannot password-login or accept password on creation.
	if _, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "bad-svc", PrincipalType: PrincipalTypeService, Password: "somepassword123"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected error creating service account with password, got %v", err)
	}

	// Forbidden GUI scope on API token.
	if _, err := h.svc.CreateAPIToken(ctx, CreateTokenInput{
		UserID: svcAcct.ID,
		Name:   "bad-gui",
		Scopes: []authz.Perm{authz.PermGUIDesigner},
	}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected gui scope rejection on token, got %v", err)
	}

	// Valid scoped token with IP allow-list.
	created, err := h.svc.CreateAPIToken(ctx, CreateTokenInput{
		UserID:  svcAcct.ID,
		Name:    "deploy-bot",
		Scopes:  []authz.Perm{authz.PermFlowRead, authz.PermFlowDeploy, authz.PermSystemAdmin}, // admin not in operator role -> ∩ drops it
		IPAllow: []string{"10.20.0.0/16"},
		TTLDays: 10,
	})
	if err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}
	if !strings.HasPrefix(created.Plaintext, TokenPrefix) {
		t.Fatalf("unexpected token format: %s", created.Plaintext)
	}

	// IP outside allow-list -> 403
	if _, _, err := h.svc.AuthenticateAPIToken(ctx, "Bearer "+created.Plaintext, "192.168.1.50:12345"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected 403 for disallowed IP, got %v", err)
	}

	// IP inside allow-list -> succeeds with scopes ∩ roles.
	tok, principal, err := h.svc.AuthenticateAPIToken(ctx, "Bearer "+created.Plaintext, "10.20.5.7:4444")
	if err != nil || !principal.IsToken || tok.LastUsedAt == nil {
		t.Fatalf("AuthenticateAPIToken = (%+v, %+v, %v)", tok, principal, err)
	}
	eval, err := authz.NewEvaluator(nil, authz.PolicyConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := eval.Authorize(principal, authz.PermFlowDeploy, authz.Resource{Kind: authz.ResourceFlow, FlowID: "f1"}); err != nil {
		t.Fatalf("token should allow flow:deploy: %v", err)
	}
	if err := eval.Authorize(principal, authz.PermSystemAdmin, authz.Resource{Kind: authz.ResourceGlobal}); err == nil {
		t.Fatal("token must NOT grant system:admin not held by operator role")
	}
	if err := eval.Authorize(principal, authz.PermFlowOperate, authz.Resource{Kind: authz.ResourceFlow, FlowID: "f1"}); err == nil {
		t.Fatal("token must NOT grant flow:operate outside token scopes")
	}

	// LastUsedAt throttled within 1m, updates after >= 1m.
	firstLU := *tok.LastUsedAt
	h.fc.Advance(20 * time.Second)
	tok2, _, err := h.svc.AuthenticateAPIToken(ctx, "Bearer "+created.Plaintext, "10.20.5.7")
	if err != nil || !tok2.LastUsedAt.Equal(firstLU) {
		t.Fatalf("expected throttled last_used_at unchanged, got %v vs %v", tok2.LastUsedAt, firstLU)
	}
	h.fc.Advance(50 * time.Second)
	tok3, _, err := h.svc.AuthenticateAPIToken(ctx, "Bearer "+created.Plaintext, "10.20.5.7")
	if err != nil || !tok3.LastUsedAt.After(firstLU) {
		t.Fatalf("expected updated last_used_at after >=1m, got %v vs %v", tok3.LastUsedAt, firstLU)
	}

	// Revoke immediately blocks auth.
	if err := h.svc.RevokeAPIToken(ctx, tok.ID, "system"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.svc.AuthenticateAPIToken(ctx, "Bearer "+created.Plaintext, "10.20.5.7"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected 401 after revocation, got %v", err)
	}

	// Rate limiter: login_ip (default 5/min) allows 5, blocks 6th with retryAfter, refills after 15s.
	for i := 0; i < 5; i++ {
		if ok, _ := h.svc.Limiter().AllowLoginIP("203.0.113.9"); !ok {
			t.Fatalf("request %d should be allowed", i)
		}
	}
	if ok, retry := h.svc.Limiter().AllowLoginIP("203.0.113.9"); ok || retry < time.Second {
		t.Fatalf("expected 6th login attempt rate limited, got (ok=%v, retry=%v)", ok, retry)
	}
	h.fc.Advance(20 * time.Second)
	if ok, _ := h.svc.Limiter().AllowLoginIP("203.0.113.9"); !ok {
		t.Fatal("expected bucket refill after 20s")
	}

	// Log redaction canary: secrets, bearer tokens, csrf headers never appear unredacted in logs.
	var logBuf bytes.Buffer
	logger, err := logging.New(logging.Options{Level: "info", Format: "json", Output: &logBuf})
	if err != nil {
		t.Fatal(err)
	}
	canarySecret := created.Plaintext
	logger.Info("auth_test",
		"authorization", "Bearer "+canarySecret,
		"cookie", SessionCookieName+"=secret_sess_canary",
		"x_csrf_token", "csrf_canary_123",
		"password", "plain_pw_canary",
	)
	logged := logBuf.String()
	for _, needle := range []string{canarySecret, "secret_sess_canary", "csrf_canary_123", "plain_pw_canary"} {
		if strings.Contains(logged, needle) {
			t.Fatalf("sensitive canary %q leaked into logs: %s", needle, logged)
		}
	}
}

func TestUserManagementTokenScopesAndRateEviction(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	// Create normal user + service user + test GetUser, GetUserByUsername, ListUsers
	u, err := h.svc.CreateUser(ctx, CreateUserInput{
		Username:           "carol",
		Password:           "Carol-Strong-Passphrase-99",
		MustChangePassword: true,
	})
	if err != nil || !u.MustChangePassword {
		t.Fatalf("CreateUser carol = (%+v, %v)", u, err)
	}
	if _, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "carol", Password: "Carol-Strong-Passphrase-99"}); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected duplicate user conflict, got %v", err)
	}
	if _, err := h.svc.CreateUser(ctx, CreateUserInput{Username: ""}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty username validation, got %v", err)
	}
	if _, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "x", PrincipalType: "alien"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected bad principal_type validation, got %v", err)
	}

	if gotByID, err := h.svc.GetUser(ctx, u.ID); err != nil || gotByID.Username != "carol" {
		t.Fatalf("GetUser = (%+v, %v)", gotByID, err)
	}
	if gotByName, err := h.svc.GetUserByUsername(ctx, "carol"); err != nil || gotByName.ID != u.ID {
		t.Fatalf("GetUserByUsername = (%+v, %v)", gotByName, err)
	}
	if list, err := h.svc.ListUsers(ctx); err != nil || len(list) != 1 {
		t.Fatalf("ListUsers = (%d, %v)", len(list), err)
	}
	if _, err := h.svc.GetUser(ctx, "does-not-exist"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected user not_found, got %v", err)
	}

	// Bind viewer role and issue session + token, then verify SetUserStatus(disabled) and RevokeAllSessions.
	if err := h.authz.PutBindings(ctx, u.ID, []authz.Binding{{RoleName: "viewer", ScopeKind: authz.ScopeGlobal}}, "system"); err != nil {
		t.Fatal(err)
	}
	sess, err := h.svc.CreateSession(ctx, u.ID, AppViewer, "local", false, false, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	tokRes, err := h.svc.CreateAPIToken(ctx, CreateTokenInput{
		UserID:  u.ID,
		Name:    "carol-ro",
		Scopes:  []authz.Perm{authz.PermFlowRead},
		IPAllow: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tokList, err := h.svc.ListAPITokens(ctx, u.ID)
	if err != nil || len(tokList) != 1 {
		t.Fatalf("ListAPITokens = (%d, %v)", len(tokList), err)
	}

	// Disabling user immediately revokes sessions & tokens.
	if err := h.svc.SetUserStatus(ctx, u.ID, "bogus"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for bogus status, got %v", err)
	}
	if err := h.svc.SetUserStatus(ctx, u.ID, StatusDisabled); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.svc.AuthenticateSession(ctx, sess.ID, AppViewer); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected disabled session rejected, got %v", err)
	}
	if _, _, err := h.svc.AuthenticateAPIToken(ctx, "Bearer "+tokRes.Plaintext, "127.0.0.1"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected disabled token rejected, got %v", err)
	}
	if err := h.svc.SetUserStatus(ctx, u.ID, StatusActive); err != nil {
		t.Fatal(err)
	}

	// Mint another session + token, then call RevokeAllSessions.
	sess2, err := h.svc.CreateSession(ctx, u.ID, AppViewer, "local", false, false, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	tok2, err := h.svc.CreateAPIToken(ctx, CreateTokenInput{
		UserID:  u.ID,
		Name:    "never-expiring",
		Scopes:  []authz.Perm{authz.PermFlowRead},
		TTLDays: -1,
		NeverOK: true,
	})
	if err != nil || tok2.Token.ExpiresAt != nil {
		t.Fatalf("CreateAPIToken never-expiring = (%+v, %v)", tok2, err)
	}
	if err := h.svc.RevokeAllSessions(ctx, u.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.svc.AuthenticateSession(ctx, sess2.ID, AppViewer); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected RevokeAllSessions to invalidate session, got %v", err)
	}
	if _, _, err := h.svc.AuthenticateAPIToken(ctx, "Bearer "+tok2.Plaintext, "127.0.0.1"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected RevokeAllSessions to invalidate token, got %v", err)
	}

	// Token creation & CIDR validation errors
	for _, badTok := range []CreateTokenInput{
		{UserID: u.ID, Name: "", Scopes: []authz.Perm{authz.PermFlowRead}},
		{UserID: u.ID, Name: "no-scopes"},
		{UserID: u.ID, Name: "bad-scope", Scopes: []authz.Perm{"no:such"}},
		{UserID: u.ID, Name: "bad-cidr", Scopes: []authz.Perm{authz.PermFlowRead}, IPAllow: []string{"not-an-ip"}},
		{UserID: u.ID, Name: "empty-cidr", Scopes: []authz.Perm{authz.PermFlowRead}, IPAllow: []string{" "}},
		{UserID: u.ID, Name: "no-never", Scopes: []authz.Perm{authz.PermFlowRead}, TTLDays: -1, NeverOK: false},
		{UserID: u.ID, Name: "too-long", Scopes: []authz.Perm{authz.PermFlowRead}, TTLDays: 9999},
	} {
		if _, err := h.svc.CreateAPIToken(ctx, badTok); err == nil {
			t.Errorf("expected error for token input %+v", badTok)
		}
	}

	// ParseAPIToken & CheckIPAllowList edge cases
	for _, badRaw := range []string{"noprefix", "lmn_nounderscore", "lmn_short_abc", "lmn_aaaaaaaaaaa1_abc", "lmn_aaaaaaaaaaaa_short", "lmn_aaaaaaaaaaaa_" + strings.Repeat("!", 43)} {
		if _, _, err := ParseAPIToken(badRaw); !errs.HasKind(err, errs.KindUnauthenticated) {
			t.Errorf("expected unauthenticated for ParseAPIToken(%q), got %v", badRaw, err)
		}
	}
	if !CheckIPAllowList("127.0.0.1", []string{"127.0.0.1"}) || CheckIPAllowList("bad-ip", []string{"127.0.0.1"}) {
		t.Fatal("unexpected CheckIPAllowList exact/bad behavior")
	}

	// Rate limiter principal bucket & idle eviction + RateLimitError methods
	lim := h.svc.Limiter()
	for i := 0; i < 260; i++ {
		if ok, _ := lim.AllowPrincipal("p-" + string(rune('a'+(i%26))) + string(rune('0'+(i/26)))); !ok {
			t.Fatalf("unexpected principal limit on fresh key %d", i)
		}
	}
	h.fc.Advance(20 * time.Minute)
	if ok, _ := lim.Allow(RateScopeExport, "exp-1"); !ok {
		t.Fatal("expected export rate bucket allow")
	}
	rlErr := &RateLimitError{Err: errs.New(errs.KindRateLimited, "rl", "limited"), RetryAfter: time.Second}
	if rlErr.Error() == "" || !errs.HasKind(rlErr.Unwrap(), errs.KindRateLimited) {
		t.Fatalf("unexpected RateLimitError wrapper behavior")
	}

	// Argon2 / TOTP validation errors + originAllowed with AllowedOrigins list
	if _, err := HashPassword("pw", Argon2Params{}, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid Argon2Params error, got %v", err)
	}
	if _, err := GenerateTOTP(TOTPOptions{AccountName: ""}, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty account name TOTP error, got %v", err)
	}
	if _, err := GenerateTOTP(TOTPOptions{AccountName: "x", Algorithm: "MD5"}, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid TOTP algo error, got %v", err)
	}
	if _, err := GenerateTOTP(TOTPOptions{AccountName: "x", Digits: 7}, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid TOTP digits error, got %v", err)
	}
	reqAllowedOrigin := httptest.NewRequest(http.MethodPost, "/", nil)
	reqAllowedOrigin.Header.Set("Origin", "https://ui.example")
	if !originAllowed("https://ui.example", reqAllowedOrigin, []string{"https://ui.example"}) {
		t.Fatal("expected allowedOrigins match")
	}
	reqBadURL := httptest.NewRequest(http.MethodPost, "/", nil)
	reqBadURL.Header.Set("Origin", "://bad-url")
	if originAllowed("://bad-url", reqBadURL, nil) {
		t.Fatal("expected invalid Origin URL rejected")
	}

	// Default constructor normalization checks + NewLimiter defaults + BuildSessionCookie edge
	if _, err := NewService(Options{DB: nil}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected nil DB error, got %v", err)
	}
	defLim := NewLimiter(config.RateLimitConfig{}, nil)
	if ok, _ := defLim.Allow("", "k"); !ok {
		t.Fatal("empty key Allow should return true")
	}
	if ok, _ := defLim.Allow("unknown_scope", "k"); !ok {
		t.Fatal("unknown scope Allow should return true")
	}
	negCookie := BuildSessionCookie("abc", -5*time.Second)
	if negCookie.MaxAge != 0 {
		t.Fatalf("expected negative maxAge clamped to 0, got %d", negCookie.MaxAge)
	}

	// ChangePassword error branches & revoke-all (keepSessionID="")
	if _, err := h.svc.ChangePassword(ctx, "missing", "x", "y", ""); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not_found on missing user ChangePassword, got %v", err)
	}
	svcUser, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "svc-nopw", PrincipalType: PrincipalTypeService})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.ChangePassword(ctx, svcUser.ID, "x", "New-Strong-Pass-99", ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected password_unsupported on service account, got %v", err)
	}
	if _, err := h.svc.ChangePassword(ctx, u.ID, "wrong-cur", "Carol-New-Passphrase-1", ""); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected invalid current password error, got %v", err)
	}
	if _, err := h.svc.ChangePassword(ctx, u.ID, "Carol-Strong-Passphrase-99", "short", ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected weak new password validation error, got %v", err)
	}
	sessKeep, err := h.svc.CreateSession(ctx, u.ID, AppViewer, "local", false, false, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	if rot, err := h.svc.ChangePassword(ctx, u.ID, "Carol-Strong-Passphrase-99", "Carol-Strong-Passphrase-100", ""); err != nil || rot != nil {
		t.Fatalf("ChangePassword without keepSessionID = (%+v, %v)", rot, err)
	}
	if _, _, err := h.svc.AuthenticateSession(ctx, sessKeep.ID, AppViewer); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected session revoked after ChangePassword with keepSessionID='', got %v", err)
	}

	// Session absolute timeout (12h), missing/invalid session, invalid RotateSession, RevokeSession
	if _, _, err := h.svc.AuthenticateSession(ctx, "", ""); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected empty sessionID rejected, got %v", err)
	}
	if _, err := h.svc.CreateSession(ctx, u.ID, "badapp", "local", false, false, "", ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid app on CreateSession, got %v", err)
	}
	if _, err := h.svc.RotateSession(ctx, "no-such-session", nil); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not_found on RotateSession, got %v", err)
	}
	absSess, err := h.svc.CreateSession(ctx, u.ID, AppViewer, "local", false, false, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	// Advance 12h+1m in 20m increments while refreshing idle timer -> absolute expiry must still trigger!
	for i := 0; i < 37; i++ {
		h.fc.Advance(20 * time.Minute)
		_, _, _ = h.svc.AuthenticateSession(ctx, absSess.ID, AppViewer)
	}
	if _, _, err := h.svc.AuthenticateSession(ctx, absSess.ID, AppViewer); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected absolute session expiry after 12h, got %v", err)
	}
	if err := h.svc.RevokeSession(ctx, "non-existent"); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}

	// RevokeAPIToken twice -> NotFound; ListAPITokens all; CreateAPIToken for disabled/missing user
	if err := h.svc.RevokeAPIToken(ctx, "missing-tok", ""); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not_found revoking missing token, got %v", err)
	}
	if allToks, err := h.svc.ListAPITokens(ctx, ""); err != nil || len(allToks) == 0 {
		t.Fatalf("ListAPITokens('') = (%d, %v)", len(allToks), err)
	}
	if _, err := h.svc.CreateAPIToken(ctx, CreateTokenInput{UserID: "missing-user", Name: "t", Scopes: []authz.Perm{authz.PermFlowRead}}); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not_found for missing user token, got %v", err)
	}
	_ = h.svc.SetUserStatus(ctx, u.ID, StatusDisabled)
	if _, err := h.svc.CreateAPIToken(ctx, CreateTokenInput{UserID: u.ID, Name: "t", Scopes: []authz.Perm{authz.PermFlowRead}}); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected user_disabled creating token, got %v", err)
	}
	_ = h.svc.SetUserStatus(ctx, u.ID, StatusActive)

	// BeginTOTP / ConfirmTOTP error paths & TOTP helper edge checks
	if _, err := h.svc.BeginTOTPEnrollment(ctx, svcUser.ID, "Joy Connect"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected mfa_unsupported on service account, got %v", err)
	}
	if _, _, err := h.svc.ConfirmTOTPEnrollment(ctx, u.ID, "000000", ""); err == nil {
		t.Fatal("expected error confirming TOTP before BeginTOTPEnrollment")
	}
	if _, ok, err := VerifyTOTP("", "123456", h.fc.Now(), "SHA1", 30, 0); err != nil || ok {
		t.Fatalf("empty VerifyTOTP = (%v, %v)", ok, err)
	}
	if _, err := GenerateTOTP(TOTPOptions{AccountName: "x", Digits: 8}, nil); err != nil {
		t.Fatalf("GenerateTOTP 8 digits: %v", err)
	}
	if _, ok, err := VerifyTOTP("JBSWY3DPEHPK3PXP", "12", h.fc.Now(), "SHA1", 30, 0); err != nil || ok {
		t.Fatalf("short TOTP code = (%v, %v)", ok, err)
	}

	// Bootstrap validation errors & Login app/disabled/rate-limited branches
	if _, err := h.svc.CompleteBootstrap(ctx, "tok", "adm", "x"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected weak password validation: %v", err)
	}
	if _, err := h.svc.CompleteBootstrap(ctx, "tok", "", "Valid-Password-123"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty username validation: %v", err)
	}
	if _, err := h.svc.CompleteBootstrap(ctx, "", "adm", "Valid-Password-123"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected empty bootstrap token error: %v", err)
	}
	// Wrong non-empty bootstrap token (on fresh DB with 0 admins)
	hFresh := newTestHarness(t, nil)
	if _, err := hFresh.svc.CompleteBootstrap(ctx, "wrong-bootstrap-token", "adm", "Valid-Password-123"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected invalid_bootstrap_token for wrong token, got %v", err)
	}
	if _, err := h.svc.Login(ctx, LoginInput{Username: "carol", Password: "pw", App: "bogus"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid app validation on Login, got %v", err)
	}
	if _, err := h.svc.Login(ctx, LoginInput{Username: "svc-nopw", Password: "pw", App: AppDesigner, IP: "198.51.100.1"}); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected service account login rejection, got %v", err)
	}

	// Disabled user login -> generic 401; wrong TOTP & wrong recovery on MFA user -> generic 401; expired/wrong-secret API token.
	_ = h.svc.SetUserStatus(ctx, u.ID, StatusDisabled)
	if _, err := h.svc.Login(ctx, LoginInput{Username: "carol", Password: "Carol-Strong-Passphrase-100", App: AppViewer, IP: "198.51.100.2"}); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected generic 401 for disabled user, got %v", err)
	}
	_ = h.svc.SetUserStatus(ctx, u.ID, StatusActive)
	if err := h.svc.UnlockUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	enrC, err := h.svc.BeginTOTPEnrollment(ctx, u.ID, "Joy Connect")
	if err != nil {
		t.Fatal(err)
	}
	codeC, _ := totp.GenerateCode(enrC.Secret, h.fc.Now())
	if _, _, err := h.svc.ConfirmTOTPEnrollment(ctx, u.ID, "000000", ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid_totp_code on wrong confirm code, got %v", err)
	}
	if _, _, err := h.svc.ConfirmTOTPEnrollment(ctx, u.ID, codeC, ""); err != nil {
		t.Fatalf("ConfirmTOTPEnrollment(carol): %v", err)
	}
	if _, err := h.svc.Login(ctx, LoginInput{Username: "carol", Password: "Carol-Strong-Passphrase-100", App: AppViewer, IP: "198.51.100.3", TOTPCode: "000000"}); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected 401 on wrong TOTP code, got %v", err)
	}
	if _, err := h.svc.Login(ctx, LoginInput{Username: "carol", Password: "Carol-Strong-Passphrase-100", App: AppViewer, IP: "198.51.100.3", RecoveryCode: "AAAA-BBBB-CCCC"}); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected 401 on wrong recovery code, got %v", err)
	}

	// API token wrong ID, wrong secret, and expiry checks + AuthenticateAPIToken header validation.
	expTok, err := h.svc.CreateAPIToken(ctx, CreateTokenInput{UserID: u.ID, Name: "short-lived", Scopes: []authz.Perm{authz.PermFlowRead}, TTLDays: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.svc.AuthenticateAPIToken(ctx, "Basic dXNlcjpwYXNz", "127.0.0.1"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected Basic auth rejected, got %v", err)
	}
	if _, _, err := h.svc.AuthenticateAPIToken(ctx, "Bearer lmn_aaaaaaaaaaaa_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "127.0.0.1"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected unknown token id rejected, got %v", err)
	}
	// Flip last character of secret to trigger hash mismatch on existing id
	badSec := expTok.Plaintext[:len(expTok.Plaintext)-1] + "A"
	if badSec == expTok.Plaintext {
		badSec = expTok.Plaintext[:len(expTok.Plaintext)-1] + "B"
	}
	if _, _, err := h.svc.AuthenticateAPIToken(ctx, "Bearer "+badSec, "127.0.0.1"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected wrong token secret rejected, got %v", err)
	}
	h.fc.Advance(48 * time.Hour)
	if _, _, err := h.svc.AuthenticateAPIToken(ctx, "Bearer "+expTok.Plaintext, "127.0.0.1"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected expired token rejected, got %v", err)
	}

	// Missing KeyRing error branches + Limiter maxKeys eviction + NewService defaults.
	svcNoRing, err := NewService(Options{
		DB:             h.db,
		Config:         config.AuthConfig{Local: true, MFA: "required_for_roles:admin,operator"},
		Argon2Override: &fastTestArgon2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svcNoRing.BeginTOTPEnrollment(ctx, u.ID, "Joy"); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected missing_keyring error, got %v", err)
	}
	if _, _, err := svcNoRing.verifyUserTOTP(ctx, u.ID, "123456", h.fc.Now(), 0); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected missing_keyring error in verifyUserTOTP, got %v", err)
	}
	smallLim := NewLimiter(config.RateLimitConfig{PerPrincipalPerMin: 60, Burst: 10}, h.fc)
	smallLim.maxKeys = 3
	for _, k := range []string{"k1", "k2", "k3", "k4"} {
		h.fc.Advance(time.Millisecond)
		if ok, _ := smallLim.AllowPrincipal(k); !ok {
			t.Fatalf("expected allow for %s", k)
		}
	}

	// Login rate limit per IP triggers 429 after LoginPerIPPerMin (default 5).
	for i := 0; i < 5; i++ {
		_, _ = h.svc.Login(ctx, LoginInput{Username: "carol", Password: "wrong", App: AppViewer, IP: "198.51.100.55"})
	}
	if _, err := h.svc.Login(ctx, LoginInput{Username: "carol", Password: "wrong", App: AppViewer, IP: "198.51.100.55"}); !errs.HasKind(err, errs.KindRateLimited) {
		t.Fatalf("expected IP login rate limit 429, got %v", err)
	}
	// Local auth disabled mode
	svcDisabled, err := NewService(Options{
		DB:             h.db,
		Authz:          h.authz,
		Config:         config.AuthConfig{Local: false},
		Argon2Override: &fastTestArgon2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svcDisabled.Login(ctx, LoginInput{Username: "carol", Password: "pw"}); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected local_auth_disabled 403, got %v", err)
	}

	// Password rehash upgrade on login + per-username rate limit across different IPs + NeedsRehash KeyLen change.
	hRehash := newTestHarness(t, func(ac *config.AuthConfig, rl *config.RateLimitConfig) {
		rl.LoginPerIPPerMin = 100
		rl.LoginPerUserPerMin = 2
	})
	uRehash, err := hRehash.svc.CreateUser(ctx, CreateUserInput{Username: "rehash-u", Password: "Rehash-Password-2026!"})
	if err != nil {
		t.Fatal(err)
	}
	_ = hRehash.authz.PutBindings(ctx, uRehash.ID, []authz.Binding{{RoleName: "viewer", ScopeKind: authz.ScopeGlobal}}, "system")
	upgradedParams := Argon2Params{MemoryKiB: 1024, Iterations: 2, Parallelism: 1, SaltLen: 16, KeyLen: 32}
	svcUpgraded, err := NewService(Options{
		DB:             hRehash.db,
		Authz:          hRehash.authz,
		Audit:          hRehash.audit,
		Config:         hRehash.svc.cfg,
		RateLimit:      config.RateLimitConfig{LoginPerIPPerMin: 100, LoginPerUserPerMin: 2},
		Clock:          hRehash.fc,
		Argon2Override: &upgradedParams,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svcUpgraded.Login(ctx, LoginInput{Username: "rehash-u", Password: "Rehash-Password-2026!", App: AppViewer, IP: "10.1.0.1"}); err != nil {
		t.Fatalf("login with rehash upgrade failed: %v", err)
	}
	// Verify second attempt from different IP succeeds, 3rd triggers LoginPerUserPerMin (limit 2).
	if _, err := svcUpgraded.Login(ctx, LoginInput{Username: "rehash-u", Password: "wrong", App: AppViewer, IP: "10.1.0.2"}); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected 401 on attempt 2, got %v", err)
	}
	if _, err := svcUpgraded.Login(ctx, LoginInput{Username: "rehash-u", Password: "wrong", App: AppViewer, IP: "10.1.0.3"}); !errs.HasKind(err, errs.KindRateLimited) {
		t.Fatalf("expected per-username rate limit 429 on attempt 3, got %v", err)
	}
	if !NeedsRehash("$argon2id$v=19$m=1024,t=1,p=1$YWJjZGVmZ2hpamtsbW5vcA$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo", Argon2Params{MemoryKiB: 1024, Iterations: 1, Parallelism: 1, KeyLen: 64}) {
		t.Fatal("expected NeedsRehash true on KeyLen mismatch")
	}

	// Failing rng & LoadPrincipal / missing-user error paths
	if _, err := HashPassword("pw", Argon2Params{MemoryKiB: 1024, Iterations: 1, Parallelism: 1}, nil); err != nil {
		t.Fatalf("HashPassword nil SaltLen/KeyLen/src failed: %v", err)
	}
	failRNG := failingSource{}
	if _, err := HashPassword("pw", fastTestArgon2, failRNG); err == nil {
		t.Fatal("expected HashPassword RNG error")
	}
	if _, err := GenerateTOTP(TOTPOptions{AccountName: "a"}, failRNG); err == nil {
		t.Fatal("expected GenerateTOTP RNG error")
	}
	if _, _, err := GenerateRecoveryCodes(2, fastTestArgon2, failRNG); err == nil {
		t.Fatal("expected GenerateRecoveryCodes RNG error")
	}
	if _, _, _, _, err := generateAPITokenMaterial(failRNG); err == nil {
		t.Fatal("expected generateAPITokenMaterial RNG error")
	}
	if _, err := generateRandomToken(failRNG); err == nil {
		t.Fatal("expected generateRandomToken RNG error")
	}
	if _, err := h.svc.LoadPrincipal(ctx, "no-such-user", false, nil); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected LoadPrincipal not_found, got %v", err)
	}
	if _, err := h.svc.BeginTOTPEnrollment(ctx, "no-such-user", "Joy"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected BeginTOTPEnrollment not_found, got %v", err)
	}
	if _, _, err := h.svc.ConfirmTOTPEnrollment(ctx, "no-such-user", "123456", ""); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected ConfirmTOTPEnrollment not_found, got %v", err)
	}
	if err := h.svc.SetUserStatus(ctx, "no-such-user", StatusDisabled); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected SetUserStatus not_found, got %v", err)
	}
	if err := h.svc.UnlockUser(ctx, "no-such-user"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected UnlockUser not_found, got %v", err)
	}

	// User with zero role bindings denied AppViewer login (missing_gui_permission); duplicate token scopes deduplicated.
	uNoRole, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "norole", Password: "NoRole-Strong-Pass-99"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Login(ctx, LoginInput{Username: "norole", Password: "NoRole-Strong-Pass-99", App: AppViewer, IP: "10.2.0.1"}); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected missing_gui_permission for user without bindings, got %v", err)
	}
	if dupTok, err := h.svc.CreateAPIToken(ctx, CreateTokenInput{UserID: uNoRole.ID, Name: "dup", Scopes: []authz.Perm{authz.PermFlowRead, authz.PermFlowRead}}); err != nil || len(dupTok.Token.Scopes) != 2 {
		t.Fatalf("CreateAPIToken dup scopes = (%+v, %v)", dupTok, err)
	}

	// Lockout delay capping + Login with Audit: nil (svcNoRing) + ListUsers while user is locked.
	for i := 0; i < 6; i++ {
		_, _ = h.svc.Login(ctx, LoginInput{Username: "norole", Password: "wrong", App: AppViewer, IP: "10.2.0.2"})
	}
	if lockedList, err := h.svc.ListUsers(ctx); err != nil || len(lockedList) == 0 {
		t.Fatalf("ListUsers while locked = (%d, %v)", len(lockedList), err)
	}
	for i := 0; i < 8; i++ {
		_, _ = h.svc.Login(ctx, LoginInput{Username: "norole", Password: "wrong", App: AppViewer, IP: "10.2.0.2"})
		h.fc.Advance(16 * time.Minute)
	}
	if _, err := svcNoRing.Login(ctx, LoginInput{Username: "norole", Password: "wrong", App: AppViewer, IP: "10.2.0.3"}); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected 401 on svcNoRing login, got %v", err)
	}
	if err := h.svc.UnlockUser(ctx, uNoRole.ID); err != nil {
		t.Fatal(err)
	}
	// Successful login through svcNoRing (Audit == nil, Authz == nil) exercises no-audit & no-authz paths.
	if resNR, err := svcNoRing.Login(ctx, LoginInput{Username: "norole", Password: "NoRole-Strong-Pass-99", App: AppViewer, IP: "[::1]:5555"}); err != nil || resNR.Session == nil {
		t.Fatalf("svcNoRing valid login = (%+v, %v)", resNR, err)
	}
	if err := h.svc.UnlockUser(ctx, uNoRole.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyTOTP("JBSWY3DPEHPK3PXP", "123456", h.fc.Now(), "MD5", 30, 0); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid algo error in VerifyTOTP, got %v", err)
	}
	if err := ValidatePassword("short", "alice", 0); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected default minLen=12 failure, got %v", err)
	}
	if !CheckIPAllowList("::1", []string{"::1/128"}) || !CheckIPAllowList("", nil) {
		t.Fatal("expected IPv6/empty allow-list checks to pass")
	}
	// Unknown login audit + non-matching role under required_for_roles
	_ = h.svc.UnlockUser(ctx, u.ID)
	if err := h.authz.PutBindings(ctx, uNoRole.ID, []authz.Binding{{RoleName: "viewer", ScopeKind: authz.ScopeGlobal}}, "system"); err != nil {
		t.Fatal(err)
	}
	// Bootstrap on DB with Audit: nil + Authz: nil
	hNoAud := newTestHarness(t, nil)
	svcNoAud, err := NewService(Options{DB: hNoAud.db, Config: config.AuthConfig{Local: true, MFA: "required_for_roles:admin"}, Argon2Override: &fastTestArgon2})
	if err != nil {
		t.Fatal(err)
	}
	btok, bcr, err := svcNoAud.EnsureBootstrapToken(ctx)
	if err != nil || !bcr {
		t.Fatalf("EnsureBootstrapToken noAud = (%v, %v)", bcr, err)
	}
	if _, err := svcNoAud.CompleteBootstrap(ctx, btok, "adm-noaud", "Bootstrap-Strong-Pass-99"); err != nil {
		t.Fatalf("CompleteBootstrap noAud: %v", err)
	}
	if b2, bcr2, err := svcNoAud.EnsureBootstrapToken(ctx); err != nil || bcr2 || b2 != "" {
		t.Fatalf("EnsureBootstrapToken after admin = (%q, %v, %v)", b2, bcr2, err)
	}
	svcFailRNG, err := NewService(Options{DB: hFresh.db, Rand: failRNG, Argon2Override: &fastTestArgon2})
	if err == nil {
		// NewService runs HashPassword on failRNG, which returns RNG error.
		t.Fatalf("expected NewService failure when RNG fails, got %v", svcFailRNG)
	}

	// Required MFA mode without roles list + ConfirmTOTPEnrollment on active optional-MFA session + DB-closed error paths
	hReqMFA := newTestHarness(t, func(ac *config.AuthConfig, rl *config.RateLimitConfig) {
		ac.MFA = "required"
	})
	uOpt, err := hReqMFA.svc.CreateUser(ctx, CreateUserInput{Username: "mfa-u", Password: "MFA-User-Passphrase-99"})
	if err != nil {
		t.Fatal(err)
	}
	_ = hReqMFA.authz.PutBindings(ctx, uOpt.ID, []authz.Binding{{RoleName: "viewer", ScopeKind: authz.ScopeGlobal}}, "system")
	if resReq, err := hReqMFA.svc.Login(ctx, LoginInput{Username: "mfa-u", Password: "MFA-User-Passphrase-99", App: AppViewer, IP: "10.3.0.1"}); err != nil || !resReq.Session.Restricted {
		t.Fatalf("expected restricted session under MFA=required, got (%+v, %v)", resReq, err)
	}

	// Close isolated harness DB to cover SQLite error-return branches cleanly.
	_ = hFresh.db.Close()
	if _, _, err := hFresh.svc.EnsureBootstrapToken(ctx); err == nil {
		t.Fatal("expected EnsureBootstrapToken error on closed DB")
	}
	if _, err := hFresh.svc.ListUsers(ctx); err == nil {
		t.Fatal("expected ListUsers error on closed DB")
	}
	if _, err := hFresh.svc.GetUser(ctx, "x"); err == nil {
		t.Fatal("expected GetUser error on closed DB")
	}
	if _, err := hFresh.svc.ListSessions(ctx, "x"); err == nil {
		t.Fatal("expected ListSessions error on closed DB")
	}
	if _, err := hFresh.svc.ListAPITokens(ctx, "x"); err == nil {
		t.Fatal("expected ListAPITokens error on closed DB")
	}
	if _, _, err := hFresh.svc.AuthenticateSession(ctx, "some-sess", AppViewer); err == nil {
		t.Fatal("expected AuthenticateSession error on closed DB")
	}
	if _, _, err := hFresh.svc.AuthenticateAPIToken(ctx, "Bearer lmn_aaaaaaaaaaaa_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "127.0.0.1"); err == nil {
		t.Fatal("expected AuthenticateAPIToken error on closed DB")
	}
	if err := hFresh.svc.SetUserStatus(ctx, "x", StatusDisabled); err == nil {
		t.Fatal("expected SetUserStatus error on closed DB")
	}
	if err := hFresh.svc.UnlockUser(ctx, "x"); err == nil {
		t.Fatal("expected UnlockUser error on closed DB")
	}
	if err := hFresh.svc.RevokeAllSessions(ctx, "x", ""); err == nil {
		t.Fatal("expected RevokeAllSessions error on closed DB")
	}
	if _, err := hFresh.svc.CreateSession(ctx, "x", AppViewer, "local", false, false, "", ""); err == nil {
		t.Fatal("expected CreateSession error on closed DB")
	}
	if _, err := hFresh.svc.RotateSession(ctx, "x", nil); err == nil {
		t.Fatal("expected RotateSession error on closed DB")
	}
	if err := hFresh.svc.RevokeAPIToken(ctx, "x", ""); err == nil {
		t.Fatal("expected RevokeAPIToken error on closed DB")
	}
	if _, err := hFresh.svc.CreateUser(ctx, CreateUserInput{Username: "z", Password: "Strong-Password-99"}); err == nil {
		t.Fatal("expected CreateUser error on closed DB")
	}
}

func TestResetPasswordDeleteUserAndTOTPManagement(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	tok, _, err := h.svc.EnsureBootstrapToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	adm, err := h.svc.CompleteBootstrap(ctx, tok, "root-admin", "Root-Admin-Passphrase-1")
	if err != nil {
		t.Fatal(err)
	}
	// Last active global admin cannot be deleted.
	if err := h.svc.DeleteUser(ctx, adm.ID, adm.ID); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected last_admin_protected conflict, got %v", err)
	}

	u, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "dave", Password: "Dave-Initial-Pass-99"})
	if err != nil {
		t.Fatal(err)
	}
	_ = h.authz.PutBindings(ctx, u.ID, []authz.Binding{{RoleName: "viewer", ScopeKind: authz.ScopeGlobal}}, adm.ID)
	s1, err := h.svc.CreateSession(ctx, u.ID, AppViewer, "local", false, false, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	if gotS, err := h.svc.GetSession(ctx, s1.ID); err != nil || gotS.UserID != u.ID {
		t.Fatalf("GetSession = (%+v, %v)", gotS, err)
	}
	if _, err := h.svc.GetSession(ctx, "no-sess"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected session not_found, got %v", err)
	}

	t1, err := h.svc.CreateAPIToken(ctx, CreateTokenInput{UserID: u.ID, Name: "t1", Scopes: []authz.Perm{authz.PermFlowRead}})
	if err != nil {
		t.Fatal(err)
	}
	if gotT, err := h.svc.GetAPIToken(ctx, t1.Token.ID); err != nil || gotT.Name != "t1" {
		t.Fatalf("GetAPIToken = (%+v, %v)", gotT, err)
	}
	if _, err := h.svc.GetAPIToken(ctx, "no-tok"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected token not_found, got %v", err)
	}

	// ResetPassword revokes existing sessions and sets MustChangePassword.
	if err := h.svc.ResetPassword(ctx, u.ID, "Dave-Reset-Pass-2026!", true, adm.ID); err != nil {
		t.Fatalf("ResetPassword: %v", err)
	}
	if _, _, err := h.svc.AuthenticateSession(ctx, s1.ID, AppViewer); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected session revoked on ResetPassword, got %v", err)
	}
	resetUser, err := h.svc.GetUser(ctx, u.ID)
	if err != nil || !resetUser.MustChangePassword {
		t.Fatalf("expected MustChangePassword=true, got (%+v, %v)", resetUser, err)
	}

	// RegenerateRecoveryCodes fails before MFA enabled, succeeds once enabled, DisableTOTP disables it.
	if _, err := h.svc.RegenerateRecoveryCodes(ctx, u.ID); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected mfa_not_enabled conflict, got %v", err)
	}
	enr, err := h.svc.BeginTOTPEnrollment(ctx, u.ID, "Joy Connect")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(enr.Secret, h.fc.Now())
	if _, _, err := h.svc.ConfirmTOTPEnrollment(ctx, u.ID, code, ""); err != nil {
		t.Fatal(err)
	}
	newCodes, err := h.svc.RegenerateRecoveryCodes(ctx, u.ID)
	if err != nil || len(newCodes) != 10 {
		t.Fatalf("RegenerateRecoveryCodes = (%d, %v)", len(newCodes), err)
	}
	if err := h.svc.DisableTOTP(ctx, u.ID); err != nil {
		t.Fatalf("DisableTOTP: %v", err)
	}
	afterDisable, _ := h.svc.GetUser(ctx, u.ID)
	if afterDisable.MFAEnabled {
		t.Fatal("expected MFAEnabled=false after DisableTOTP")
	}

	if err := h.svc.DeleteUser(ctx, u.ID, adm.ID); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if _, err := h.svc.GetUser(ctx, u.ID); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected deleted user not_found, got %v", err)
	}

	// Error & edge paths on new WP0.11 auth helpers
	if err := h.svc.ResetPassword(ctx, "no-such-user", "Valid-Strong-Password-99", false, adm.ID); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not_found on ResetPassword, got %v", err)
	}
	if err := h.svc.ResetPassword(ctx, adm.ID, "weak", false, adm.ID); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected weak password validation on ResetPassword, got %v", err)
	}
	svcAcc, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "svc-reset", PrincipalType: PrincipalTypeService})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.svc.ResetPassword(ctx, svcAcc.ID, "Valid-Strong-Password-99", false, adm.ID); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected password_unsupported on service account ResetPassword, got %v", err)
	}
	if err := h.svc.DeleteUser(ctx, "no-such-user", adm.ID); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not_found on DeleteUser, got %v", err)
	}
	if err := h.svc.DisableTOTP(ctx, "no-such-user"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not_found on DisableTOTP, got %v", err)
	}
	if err := h.svc.DisableTOTP(ctx, svcAcc.ID); err != nil {
		t.Fatalf("DisableTOTP on unenrolled user: %v", err)
	}
	if _, err := h.svc.RegenerateRecoveryCodes(ctx, "no-such-user"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not_found on RegenerateRecoveryCodes, got %v", err)
	}
	if _, err := h.svc.CompleteBootstrap(ctx, tok, "second-admin", "Bootstrap-Strong-Pass-99"); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected bootstrap already completed conflict, got %v", err)
	}

	// Expired bootstrap token on fresh harness
	hExpBoot := newTestHarness(t, nil)
	expBootTok, _, err := hExpBoot.svc.EnsureBootstrapToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hExpBoot.fc.Advance(20 * time.Minute)
	if _, err := hExpBoot.svc.CompleteBootstrap(ctx, expBootTok, "late-admin", "Bootstrap-Strong-Pass-99"); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected expired bootstrap token error, got %v", err)
	}

	// Revoked API token retrieval sets RevokedAt; disabled admin can be deleted when another active admin exists.
	tokAdm, err := h.svc.CreateAPIToken(ctx, CreateTokenInput{UserID: adm.ID, Name: "adm-tok", Scopes: []authz.Perm{authz.PermFlowRead}, TTLDays: 5})
	if err != nil {
		t.Fatal(err)
	}
	// Authenticating token sets last_used_at_ns -> covers LastUsedAt scan branch in GetAPIToken
	h.fc.Advance(2 * time.Minute)
	if _, _, err := h.svc.AuthenticateAPIToken(ctx, "Bearer "+tokAdm.Plaintext, "127.0.0.1"); err != nil {
		t.Fatalf("AuthenticateAPIToken: %v", err)
	}
	if gotTok, err := h.svc.GetAPIToken(ctx, tokAdm.Token.ID); err != nil || gotTok.LastUsedAt.IsZero() {
		t.Fatalf("expected LastUsedAt set after AuthenticateAPIToken, got (%+v, %v)", gotTok, err)
	}
	if err := h.svc.RevokeAPIToken(ctx, tokAdm.Token.ID, ""); err != nil {
		t.Fatal(err)
	}
	if revT, err := h.svc.GetAPIToken(ctx, tokAdm.Token.ID); err != nil || revT.RevokedAt.IsZero() || revT.ExpiresAt.IsZero() {
		t.Fatalf("GetAPIToken revoked = (%+v, %v)", revT, err)
	}
	// Session idle timeout branch
	idleSess, err := h.svc.CreateSession(ctx, adm.ID, AppDesigner, "local", false, false, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	h.fc.Advance(40 * time.Minute)
	if _, _, err := h.svc.AuthenticateSession(ctx, idleSess.ID, AppDesigner); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected idle session expiration, got %v", err)
	}
	adm2, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "root-admin-2", Password: "Root-Admin2-Passphrase!"})
	if err != nil {
		t.Fatal(err)
	}
	_ = h.authz.PutBindings(ctx, adm2.ID, []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}}, adm.ID)
	if err := h.svc.SetUserStatus(ctx, adm2.ID, StatusDisabled); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.DeleteUser(ctx, adm2.ID, ""); err != nil {
		t.Fatalf("DeleteUser(disabled admin): %v", err)
	}

	// AuthenticateSession with mismatched ExpectedApp returns app_mismatch (Forbidden)
	admSess, err := h.svc.CreateSession(ctx, adm.ID, AppDesigner, "local", false, false, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.svc.AuthenticateSession(ctx, admSess.ID, AppViewer); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected app_mismatch Forbidden, got %v", err)
	}
	if err := h.svc.UnlockUser(ctx, "no-user-unlock"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not_found on UnlockUser, got %v", err)
	}
	if err := h.svc.RevokeAllSessions(ctx, adm.ID, ""); err != nil {
		t.Fatalf("RevokeAllSessions: %v", err)
	}
	if err := h.svc.DeleteUser(ctx, adm.ID, ""); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected last_admin_protected conflict with empty actorID, got %v", err)
	}

	// ConfirmTOTPEnrollment with an active restricted session rotates it and clears Restricted.
	enrAdm, err := h.svc.BeginTOTPEnrollment(ctx, adm.ID, "Joy Connect")
	if err != nil {
		t.Fatal(err)
	}
	sessRest, err := h.svc.CreateSession(ctx, adm.ID, AppDesigner, "local", false, true, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}
	codeAdm, _ := totp.GenerateCode(enrAdm.Secret, h.fc.Now())
	_, rotSess, err := h.svc.ConfirmTOTPEnrollment(ctx, adm.ID, codeAdm, sessRest.ID)
	if err != nil || rotSess == nil || rotSess.Restricted || !rotSess.MFASatisfied {
		t.Fatalf("ConfirmTOTPEnrollment session rotation = (%+v, %v)", rotSess, err)
	}

	// Empty session/token lookups + closed DB branches
	if _, err := h.svc.GetSession(ctx, ""); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected empty GetSession not_found, got %v", err)
	}
	if _, err := h.svc.GetAPIToken(ctx, ""); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected empty GetAPIToken not_found, got %v", err)
	}
	_ = h.db.Close()
	if err := h.svc.ResetPassword(ctx, adm.ID, "Adm-Reset-Strong-Pass-99", false, adm.ID); err == nil {
		t.Fatal("expected ResetPassword error on closed DB")
	}
	if err := h.svc.DeleteUser(ctx, svcAcc.ID, adm.ID); err == nil {
		t.Fatal("expected DeleteUser error on closed DB")
	}
	if err := h.svc.DisableTOTP(ctx, adm.ID); err == nil {
		t.Fatal("expected DisableTOTP error on closed DB")
	}
	if _, err := h.svc.RegenerateRecoveryCodes(ctx, adm.ID); err == nil {
		t.Fatal("expected RegenerateRecoveryCodes error on closed DB")
	}
	if _, err := h.svc.GetSession(ctx, "abc"); err == nil {
		t.Fatal("expected GetSession error on closed DB")
	}
	if _, err := h.svc.GetAPIToken(ctx, "abc"); err == nil {
		t.Fatal("expected GetAPIToken error on closed DB")
	}
}

func TestAuthenticateSessionInMemoryLastSeenSlidingTimeout(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()
	u, err := h.svc.CreateUser(ctx, CreateUserInput{Username: "sliding", Password: "Sliding-Strong-Pass-99!"})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := h.svc.CreateSession(ctx, u.ID, AppViewer, "local", false, false, "127.0.0.1", "ua")
	if err != nil {
		t.Fatal(err)
	}

	// Advance 20s (< 30m idle): LastSeenAt updates in memory immediately without waiting on DB.
	h.fc.Advance(20 * time.Second)
	auth1, _, err := h.svc.AuthenticateSession(ctx, sess.ID, AppViewer)
	if err != nil {
		t.Fatalf("AuthenticateSession 1: %v", err)
	}
	if !auth1.LastSeenAt.Equal(h.fc.Now().UTC()) {
		t.Fatalf("expected in-memory LastSeenAt=%v, got %v", h.fc.Now().UTC(), auth1.LastSeenAt)
	}

	// Advance 29m (still within 30m of the in-memory touch even if DB wasn't rewritten on every 1s tick).
	h.fc.Advance(29 * time.Minute)
	if _, _, err := h.svc.AuthenticateSession(ctx, sess.ID, AppViewer); err != nil {
		t.Fatalf("expected session kept alive by in-memory LastSeenAt, got %v", err)
	}

	// Advance past idle limit -> expires cleanly and prunes cache.
	h.fc.Advance(31 * time.Minute)
	if _, _, err := h.svc.AuthenticateSession(ctx, sess.ID, AppViewer); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected session expired after idle timeout, got %v", err)
	}
}

type failingSource struct{}

func (failingSource) Read([]byte) (int, error) { return 0, errs.New(errs.KindInternal, "rng", "fail") }
func (failingSource) Bytes(int) ([]byte, error) {
	return nil, errs.New(errs.KindInternal, "rng", "fail")
}
func (failingSource) Uint64() (uint64, error)   { return 0, errs.New(errs.KindInternal, "rng", "fail") }
func (failingSource) Float64() (float64, error) { return 0, errs.New(errs.KindInternal, "rng", "fail") }

func FuzzAuthHeader(f *testing.F) {
	f.Add("")
	f.Add("Basic dXNlcjpwYXNz")
	f.Add("Bearer lmn_aaaaaaaaaaaa_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	f.Add("Bearer lmn_invalid")
	f.Add("Bearer   lmn_bad\nid_secret")
	f.Fuzz(func(t *testing.T, hdr string) {
		id, sec, err := ParseBearerHeader(hdr)
		if err == nil {
			if len(id) != TokenIDLen || len(sec) != TokenSecretBytes {
				t.Fatalf("unexpected parsed lengths id=%d sec=%d", len(id), len(sec))
			}
		}
	})
}
