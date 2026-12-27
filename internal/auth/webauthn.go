// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

const (
	webauthnChallengeTTL  = 5 * time.Minute
	maxWebAuthnChallenges = 4096
)

// WebAuthnCredentialView is the API-safe summary of a registered passkey/security key.
type WebAuthnCredentialView struct {
	ID             string     `json:"id"`
	UserID         string     `json:"user_id"`
	Name           string     `json:"name"`
	CredentialID   string     `json:"credential_id"`
	AttestationTyp string     `json:"attestation_type"`
	AAGUID         string     `json:"aaguid"`
	SignCount      uint32     `json:"sign_count"`
	Transports     []string   `json:"transports"`
	BackupEligible bool       `json:"backup_eligible"`
	BackupState    bool       `json:"backup_state"`
	Discoverable   bool       `json:"discoverable"`
	CloneWarning   bool       `json:"clone_warning"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
}

// WebAuthnBeginResponse wraps public-key creation/request options with a single-use challenge ID.
type WebAuthnBeginResponse struct {
	ChallengeID string `json:"challenge_id"`
	Options     any    `json:"options"`
}

type storedWebAuthnCred struct {
	rowID          string
	userID         string
	name           string
	credentialID   []byte
	publicKeyCOSE  []byte
	attestationTyp string
	aaguid         []byte
	signCount      uint32
	transports     []protocol.AuthenticatorTransport
	backupEligible bool
	backupState    bool
	discoverable   bool
	cloneWarning   bool
	createdAt      time.Time
	lastUsedAt     *time.Time
}

func (c storedWebAuthnCred) toWebAuthn() webauthn.Credential {
	return webauthn.Credential{
		ID:              c.credentialID,
		PublicKey:       c.publicKeyCOSE,
		AttestationType: c.attestationTyp,
		Transport:       c.transports,
		Flags: webauthn.CredentialFlags{
			BackupEligible: c.backupEligible,
			BackupState:    c.backupState,
		},
		Authenticator: webauthn.Authenticator{
			AAGUID:    c.aaguid,
			SignCount: c.signCount,
		},
	}
}

func (c storedWebAuthnCred) toView() WebAuthnCredentialView {
	transports := make([]string, len(c.transports))
	for i, t := range c.transports {
		transports[i] = string(t)
	}
	return WebAuthnCredentialView{
		ID:             c.rowID,
		UserID:         c.userID,
		Name:           c.name,
		CredentialID:   base64.RawURLEncoding.EncodeToString(c.credentialID),
		AttestationTyp: c.attestationTyp,
		AAGUID:         fmt.Sprintf("%x", c.aaguid),
		SignCount:      c.signCount,
		Transports:     transports,
		BackupEligible: c.backupEligible,
		BackupState:    c.backupState,
		Discoverable:   c.discoverable,
		CloneWarning:   c.cloneWarning,
		CreatedAt:      c.createdAt,
		LastUsedAt:     c.lastUsedAt,
	}
}

type webauthnUserAdapter struct {
	user  User
	creds []webauthn.Credential
}

func (u webauthnUserAdapter) WebAuthnID() []byte                         { return []byte(u.user.ID) }
func (u webauthnUserAdapter) WebAuthnName() string                       { return u.user.Username }
func (u webauthnUserAdapter) WebAuthnDisplayName() string                { return u.user.Username }
func (u webauthnUserAdapter) WebAuthnCredentials() []webauthn.Credential { return u.creds }

type webauthnChallenge struct {
	purpose   string // "register" | "login" | "step_up"
	userID    string
	session   webauthn.SessionData
	expiresAt time.Time
}

type webauthnManager struct {
	cfg        config.WebAuthnConfig
	wa         *webauthn.WebAuthn
	initErr    error
	mu         sync.Mutex
	challenges map[string]webauthnChallenge
}

func newWebAuthnManager(cfg config.WebAuthnConfig) *webauthnManager {
	mgr := &webauthnManager{
		cfg:        cfg,
		challenges: make(map[string]webauthnChallenge),
	}
	if !cfg.Enabled {
		return mgr
	}
	uv := protocol.VerificationPreferred
	switch strings.ToLower(strings.TrimSpace(cfg.UserVerification)) {
	case "required":
		uv = protocol.VerificationRequired
	case "discouraged":
		uv = protocol.VerificationDiscouraged
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: cfg.RPDisplayName,
		RPID:          cfg.RPID,
		RPOrigins:     cfg.RPOrigins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: uv,
		},
		AttestationPreference: protocol.PreferNoAttestation,
	})
	mgr.wa = wa
	mgr.initErr = err
	return mgr
}

func (m *webauthnManager) putChallenge(id string, ch webauthnChallenge) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := ch.expiresAt.Add(-webauthnChallengeTTL)
	for k, v := range m.challenges {
		if now.After(v.expiresAt) {
			delete(m.challenges, k)
		}
	}
	for len(m.challenges) >= maxWebAuthnChallenges {
		var oldestKey string
		var oldestExp time.Time
		for k, v := range m.challenges {
			if oldestKey == "" || v.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = v.expiresAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(m.challenges, oldestKey)
	}
	m.challenges[id] = ch
}

func (m *webauthnManager) popChallenge(id, expectedPurpose string, now time.Time) (webauthnChallenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, ok := m.challenges[id]
	if !ok {
		return webauthnChallenge{}, errs.New(errs.KindUnauthenticated, "invalid_webauthn_challenge", "unknown or expired WebAuthn challenge")
	}
	delete(m.challenges, id)
	if ch.purpose != expectedPurpose || now.After(ch.expiresAt) {
		return webauthnChallenge{}, errs.New(errs.KindUnauthenticated, "expired_webauthn_challenge", "WebAuthn challenge expired or mismatched")
	}
	return ch, nil
}

func (s *Service) requireWebAuthn() (*webauthn.WebAuthn, error) {
	if s.webauthn == nil || !s.webauthn.cfg.Enabled {
		return nil, errs.New(errs.KindNotImplemented, "webauthn_disabled", "WebAuthn authentication is not enabled")
	}
	if s.webauthn.initErr != nil || s.webauthn.wa == nil {
		return nil, errs.Wrap(errs.KindInternal, "webauthn_init_failed", "WebAuthn Relying Party configuration error", s.webauthn.initErr)
	}
	return s.webauthn.wa, nil
}

// WebAuthnEnabled reports whether WebAuthn / FIDO2 passkey authentication is active.
func (s *Service) WebAuthnEnabled() bool {
	return s.webauthn != nil && s.webauthn.cfg.Enabled && s.webauthn.wa != nil
}

// RequiresStepUp reports whether action is configured in auth.webauthn.step_up_required.
func (s *Service) RequiresStepUp(action string) bool {
	if s == nil || !s.WebAuthnEnabled() {
		return false
	}
	want := strings.TrimSpace(action)
	if want == "" {
		return false
	}
	for _, a := range s.cfg.WebAuthn.StepUpRequired {
		if strings.EqualFold(strings.TrimSpace(a), want) {
			return true
		}
	}
	return false
}

// CheckStepUp enforces an active uv=required WebAuthn step-up assertion when action is configured in auth.webauthn.step_up_required.
func (s *Service) CheckStepUp(sess *Session, action string) error {
	if !s.RequiresStepUp(action) {
		return nil
	}
	if sess == nil || sess.StepUpAt == nil {
		return errs.New(errs.KindForbidden, "step_up_required", fmt.Sprintf("fresh uv=required WebAuthn step-up assertion is required for %s", action))
	}
	ttl := time.Duration(s.cfg.WebAuthn.StepUpTTL)
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	now := s.clk.Now().UTC()
	if now.Sub(sess.StepUpAt.UTC()) > ttl {
		return errs.New(errs.KindForbidden, "step_up_expired", fmt.Sprintf("WebAuthn step-up assertion expired for %s", action))
	}
	return nil
}

// BeginWebAuthnRegistration starts a passkey/FIDO2 registration ceremony for userID.
func (s *Service) BeginWebAuthnRegistration(ctx context.Context, userID string) (WebAuthnBeginResponse, error) {
	wa, err := s.requireWebAuthn()
	if err != nil {
		return WebAuthnBeginResponse{}, err
	}
	u, _, _, err := s.lookupUser(ctx, "id = ?", userID)
	if err != nil {
		return WebAuthnBeginResponse{}, err
	}
	if u.Status != StatusActive || u.PrincipalType == PrincipalTypeService {
		return WebAuthnBeginResponse{}, errs.New(errs.KindForbidden, "webauthn_unsupported", "passkeys are only available to active interactive users")
	}
	creds, err := s.loadUserWebAuthnCreds(ctx, userID)
	if err != nil {
		return WebAuthnBeginResponse{}, err
	}
	waCreds := make([]webauthn.Credential, len(creds))
	exclusions := make([]protocol.CredentialDescriptor, len(creds))
	for i, c := range creds {
		wc := c.toWebAuthn()
		waCreds[i] = wc
		exclusions[i] = wc.Descriptor()
	}

	adapter := webauthnUserAdapter{user: u, creds: waCreds}
	opts := []webauthn.RegistrationOption{
		webauthn.WithExtensions(webauthn.WithExtensionInputs(protocol.AuthenticationExtensions{CredProps: true})),
	}
	if len(exclusions) > 0 {
		opts = append(opts, webauthn.WithExclusions(exclusions))
	}
	creation, sessData, err := wa.BeginRegistration(adapter, opts...)
	if err != nil {
		return WebAuthnBeginResponse{}, errs.Wrap(errs.KindInternal, "webauthn_begin_register_failed", "begin WebAuthn registration", err)
	}

	cid, err := generateRandomToken(s.rnd)
	if err != nil {
		return WebAuthnBeginResponse{}, err
	}
	s.webauthn.putChallenge(cid, webauthnChallenge{
		purpose:   "register",
		userID:    userID,
		session:   *sessData,
		expiresAt: s.clk.Now().UTC().Add(webauthnChallengeTTL),
	})
	return WebAuthnBeginResponse{ChallengeID: cid, Options: creation}, nil
}

// FinishWebAuthnRegistration verifies the authenticator creation response and stores the credential.
func (s *Service) FinishWebAuthnRegistration(ctx context.Context, userID, challengeID, label string, rawCredential []byte, ip string) (WebAuthnCredentialView, error) {
	wa, err := s.requireWebAuthn()
	if err != nil {
		return WebAuthnCredentialView{}, err
	}
	ch, err := s.webauthn.popChallenge(challengeID, "register", s.clk.Now().UTC())
	if err != nil {
		return WebAuthnCredentialView{}, err
	}
	if ch.userID != userID {
		return WebAuthnCredentialView{}, errs.New(errs.KindForbidden, "webauthn_user_mismatch", "challenge does not belong to caller")
	}
	u, _, _, err := s.lookupUser(ctx, "id = ?", userID)
	if err != nil {
		return WebAuthnCredentialView{}, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(rawCredential)
	if err != nil {
		return WebAuthnCredentialView{}, errs.Wrap(errs.KindBadRequest, "webauthn_invalid_response", "invalid WebAuthn registration payload", err)
	}
	existing, err := s.loadUserWebAuthnCreds(ctx, userID)
	if err != nil {
		return WebAuthnCredentialView{}, err
	}
	waCreds := make([]webauthn.Credential, len(existing))
	for i, c := range existing {
		waCreds[i] = c.toWebAuthn()
	}
	cred, err := wa.CreateCredential(webauthnUserAdapter{user: u, creds: waCreds}, ch.session, parsed)
	if err != nil {
		_ = s.recordSync(ctx, audit.NewAuthEvent("user", u.ID, u.Username, normalizeIP(ip), "", "auth.webauthn.register", audit.OutcomeDenied, map[string]any{"reason": err.Error()}))
		return WebAuthnCredentialView{}, errs.Wrap(errs.KindUnauthenticated, "webauthn_verification_failed", "WebAuthn registration verification failed", err)
	}

	rowID, err := s.idg.New()
	if err != nil {
		return WebAuthnCredentialView{}, err
	}
	name := strings.TrimSpace(label)
	if name == "" {
		name = "Passkey"
	}
	transportsJSON, _ := json.Marshal(cred.Transport)
	discoverable := cred.Extensions.RK != nil && *cred.Extensions.RK
	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()

	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, execErr := tx.ExecContext(ctx, `
				INSERT INTO user_webauthn_credentials(
					id, user_id, name, credential_id, public_key_cose, attestation_type, aaguid,
					sign_count, transports_json, backup_eligible, backup_state, discoverable,
					clone_warning, created_at_ns, last_used_at_ns
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0)
			`, rowID.String(), userID, name, cred.ID, cred.PublicKey, cred.AttestationType, cred.Authenticator.AAGUID,
				int64(cred.Authenticator.SignCount), string(transportsJSON),
				boolToInt(cred.Flags.BackupEligible), boolToInt(cred.Flags.BackupState), boolToInt(discoverable), nowNs)
			return execErr
		},
	})
	if err != nil {
		return WebAuthnCredentialView{}, errs.Wrap(errs.KindConflict, "webauthn_credential_exists", "store WebAuthn credential", err)
	}

	if err := s.recordSync(ctx, audit.NewAuthEvent("user", u.ID, u.Username, normalizeIP(ip), "", "auth.webauthn.register", audit.OutcomeSuccess, map[string]any{
		"credential_row_id": rowID.String(),
		"name":              name,
		"discoverable":      discoverable,
	})); err != nil {
		return WebAuthnCredentialView{}, err
	}

	stored := storedWebAuthnCred{
		rowID:          rowID.String(),
		userID:         userID,
		name:           name,
		credentialID:   cred.ID,
		publicKeyCOSE:  cred.PublicKey,
		attestationTyp: cred.AttestationType,
		aaguid:         cred.Authenticator.AAGUID,
		signCount:      cred.Authenticator.SignCount,
		transports:     cred.Transport,
		backupEligible: cred.Flags.BackupEligible,
		backupState:    cred.Flags.BackupState,
		discoverable:   discoverable,
		createdAt:      now,
	}
	return stored.toView(), nil
}

// ListWebAuthnCredentials lists registered WebAuthn passkeys/security keys owned by userID.
func (s *Service) ListWebAuthnCredentials(ctx context.Context, userID string) ([]WebAuthnCredentialView, error) {
	creds, err := s.loadUserWebAuthnCreds(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]WebAuthnCredentialView, len(creds))
	for i, c := range creds {
		out[i] = c.toView()
	}
	return out, nil
}

// DeleteWebAuthnCredential removes a registered credential owned by userID.
func (s *Service) DeleteWebAuthnCredential(ctx context.Context, userID, rowID, ip string) error {
	var deleted bool
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM user_webauthn_credentials WHERE id = ? AND user_id = ?`, rowID, userID)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			deleted = n > 0
			return nil
		},
	})
	if err != nil {
		return err
	}
	if !deleted {
		return errs.New(errs.KindNotFound, "webauthn_credential_not_found", "WebAuthn credential not found")
	}
	return s.recordSync(ctx, audit.NewAuthEvent("user", userID, userID, normalizeIP(ip), "", "auth.webauthn.delete", audit.OutcomeSuccess, map[string]any{"credential_row_id": rowID}))
}

// BeginWebAuthnLogin begins a WebAuthn assertion ceremony (discoverable if username == "").
func (s *Service) BeginWebAuthnLogin(ctx context.Context, username string) (WebAuthnBeginResponse, error) {
	wa, err := s.requireWebAuthn()
	if err != nil {
		return WebAuthnBeginResponse{}, err
	}

	var assertion *protocol.CredentialAssertion
	var sessData *webauthn.SessionData
	var userID string

	trimmed := strings.TrimSpace(username)
	if trimmed == "" {
		assertion, sessData, err = wa.BeginDiscoverableLogin()
		if err != nil {
			return WebAuthnBeginResponse{}, errs.Wrap(errs.KindInternal, "webauthn_begin_login_failed", "begin discoverable WebAuthn login", err)
		}
	} else {
		u, _, _, lErr := s.lookupUser(ctx, "username = ?", trimmed)
		if lErr != nil || u.Status != StatusActive || u.PrincipalType == PrincipalTypeService {
			return WebAuthnBeginResponse{}, errs.New(errs.KindUnauthenticated, "invalid_credentials", "no WebAuthn passkeys available for user")
		}
		creds, cErr := s.loadUserWebAuthnCreds(ctx, u.ID)
		if cErr != nil || len(creds) == 0 {
			return WebAuthnBeginResponse{}, errs.New(errs.KindUnauthenticated, "invalid_credentials", "no WebAuthn passkeys available for user")
		}
		waCreds := make([]webauthn.Credential, len(creds))
		for i, c := range creds {
			waCreds[i] = c.toWebAuthn()
		}
		userID = u.ID
		assertion, sessData, err = wa.BeginLogin(webauthnUserAdapter{user: u, creds: waCreds})
		if err != nil {
			return WebAuthnBeginResponse{}, errs.Wrap(errs.KindInternal, "webauthn_begin_login_failed", "begin WebAuthn login", err)
		}
	}

	cid, err := generateRandomToken(s.rnd)
	if err != nil {
		return WebAuthnBeginResponse{}, err
	}
	s.webauthn.putChallenge(cid, webauthnChallenge{
		purpose:   "login",
		userID:    userID,
		session:   *sessData,
		expiresAt: s.clk.Now().UTC().Add(webauthnChallengeTTL),
	})
	return WebAuthnBeginResponse{ChallengeID: cid, Options: assertion}, nil
}

// FinishWebAuthnLogin verifies an assertion, checks sign-count cloning, enforces GUI access, and issues a Session.
func (s *Service) FinishWebAuthnLogin(ctx context.Context, challengeID, app, ip, userAgent string, rawAssertion []byte) (LoginResult, error) {
	wa, err := s.requireWebAuthn()
	if err != nil {
		return LoginResult{}, err
	}
	if app == "" {
		app = AppDesigner
	}
	if !validApp(app) {
		return LoginResult{}, errs.Validation("invalid application identifier", errs.FieldError{
			Pointer: "/app", Code: "invalid", Message: "app must be designer or viewer",
		})
	}
	if normIP := normalizeIP(ip); normIP != "" {
		if ok, retry := s.limiter.AllowLoginIP(normIP); !ok {
			return LoginResult{}, &RateLimitError{
				Err:        errs.New(errs.KindRateLimited, "rate_limited", "too many login attempts from this IP"),
				RetryAfter: retry,
			}
		}
	}

	ch, err := s.webauthn.popChallenge(challengeID, "login", s.clk.Now().UTC())
	if err != nil {
		return LoginResult{}, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(rawAssertion)
	if err != nil {
		return LoginResult{}, errs.Wrap(errs.KindBadRequest, "webauthn_invalid_assertion", "invalid WebAuthn assertion payload", err)
	}

	u, storedCred, cred, err := s.verifyAssertion(ctx, wa, ch, parsed, ip)
	if err != nil {
		return LoginResult{}, err
	}

	if err := s.checkAppAccess(ctx, u.ID, app); err != nil {
		_ = s.recordLoginAudit(ctx, u.ID, u.Username, ip, "", audit.OutcomeDenied, "missing_gui_permission")
		return LoginResult{}, err
	}

	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	if err := s.finalizeLoginState(ctx, u.ID, 0, nowNs); err != nil {
		return LoginResult{}, err
	}
	userVerified := parsed.Response.AuthenticatorData.Flags.HasUserVerified()
	var stepUpAt *time.Time
	if userVerified {
		t := now
		stepUpAt = &t
	}
	sess, err := s.createSessionWithStepUp(ctx, u.ID, app, "webauthn", userVerified, false, stepUpAt, normalizeIP(ip), userAgent)
	if err != nil {
		return LoginResult{}, err
	}
	if err := s.recordSync(ctx, audit.NewAuthEvent("user", u.ID, u.Username, normalizeIP(ip), "", "auth.webauthn.login", audit.OutcomeSuccess, map[string]any{
		"credential_row_id": storedCred.rowID,
		"user_verified":     userVerified,
		"sign_count":        cred.Authenticator.SignCount,
	})); err != nil {
		return LoginResult{}, err
	}
	t := now
	u.LastLoginAt = &t
	return LoginResult{
		User:      u,
		Session:   &sess,
		CSRFToken: sess.CSRFToken,
	}, nil
}

// BeginWebAuthnStepUp begins a uv=required step-up assertion ceremony for an authenticated user.
func (s *Service) BeginWebAuthnStepUp(ctx context.Context, userID string) (WebAuthnBeginResponse, error) {
	wa, err := s.requireWebAuthn()
	if err != nil {
		return WebAuthnBeginResponse{}, err
	}
	u, _, _, err := s.lookupUser(ctx, "id = ?", userID)
	if err != nil {
		return WebAuthnBeginResponse{}, err
	}
	creds, err := s.loadUserWebAuthnCreds(ctx, userID)
	if err != nil {
		return WebAuthnBeginResponse{}, err
	}
	if len(creds) == 0 {
		return WebAuthnBeginResponse{}, errs.New(errs.KindConflict, "webauthn_no_credentials", "no WebAuthn credentials registered for user")
	}
	waCreds := make([]webauthn.Credential, len(creds))
	for i, c := range creds {
		waCreds[i] = c.toWebAuthn()
	}
	assertion, sessData, err := wa.BeginLogin(
		webauthnUserAdapter{user: u, creds: waCreds},
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		return WebAuthnBeginResponse{}, errs.Wrap(errs.KindInternal, "webauthn_begin_step_up_failed", "begin WebAuthn step-up", err)
	}
	cid, err := generateRandomToken(s.rnd)
	if err != nil {
		return WebAuthnBeginResponse{}, err
	}
	s.webauthn.putChallenge(cid, webauthnChallenge{
		purpose:   "step_up",
		userID:    userID,
		session:   *sessData,
		expiresAt: s.clk.Now().UTC().Add(webauthnChallengeTTL),
	})
	return WebAuthnBeginResponse{ChallengeID: cid, Options: assertion}, nil
}

// FinishWebAuthnStepUp verifies a uv=required assertion and updates the current session's step_up_at_ns.
func (s *Service) FinishWebAuthnStepUp(ctx context.Context, userID, sessionID, challengeID, ip string, rawAssertion []byte) (*Session, error) {
	wa, err := s.requireWebAuthn()
	if err != nil {
		return nil, err
	}
	ch, err := s.webauthn.popChallenge(challengeID, "step_up", s.clk.Now().UTC())
	if err != nil {
		return nil, err
	}
	if ch.userID != userID {
		return nil, errs.New(errs.KindForbidden, "webauthn_user_mismatch", "step-up challenge does not belong to caller")
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(rawAssertion)
	if err != nil {
		return nil, errs.Wrap(errs.KindBadRequest, "webauthn_invalid_assertion", "invalid WebAuthn step-up assertion payload", err)
	}
	u, storedCred, cred, err := s.verifyAssertion(ctx, wa, ch, parsed, ip)
	if err != nil {
		return nil, err
	}
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		_ = s.recordSync(ctx, audit.NewAuthEvent("user", u.ID, u.Username, normalizeIP(ip), "", "auth.webauthn.step_up", audit.OutcomeDenied, map[string]any{"reason": "uv_not_verified"}))
		return nil, errs.New(errs.KindForbidden, "webauthn_uv_required", "authenticator user verification (UV) is required for step-up")
	}

	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	var updated *Session
	if sessionID != "" {
		rot, err := s.RotateSession(ctx, sessionID, func(sess *Session) {
			t := now
			sess.StepUpAt = &t
			sess.MFASatisfied = true
		})
		if err != nil {
			return nil, err
		}
		updated = &rot
	}
	_ = nowNs
	if err := s.recordSync(ctx, audit.NewAuthEvent("user", u.ID, u.Username, normalizeIP(ip), "", "auth.webauthn.step_up", audit.OutcomeSuccess, map[string]any{
		"credential_row_id": storedCred.rowID,
		"sign_count":        cred.Authenticator.SignCount,
	})); err != nil {
		return nil, err
	}
	return updated, nil
}

func (s *Service) verifyAssertion(ctx context.Context, wa *webauthn.WebAuthn, ch webauthnChallenge, parsed *protocol.ParsedCredentialAssertionData, ip string) (User, storedWebAuthnCred, *webauthn.Credential, error) {
	var matchedCred storedWebAuthnCred
	var u User
	var cred *webauthn.Credential
	var err error

	if ch.userID != "" {
		u, _, _, err = s.lookupUser(ctx, "id = ?", ch.userID)
		if err != nil {
			return User{}, storedWebAuthnCred{}, nil, errs.New(errs.KindUnauthenticated, "invalid_credentials", "user not found")
		}
		if u.Status != StatusActive || u.PrincipalType == PrincipalTypeService {
			return User{}, storedWebAuthnCred{}, nil, errs.New(errs.KindUnauthenticated, "user_disabled", "user account is disabled")
		}
		creds, lErr := s.loadUserWebAuthnCreds(ctx, u.ID)
		if lErr != nil {
			return User{}, storedWebAuthnCred{}, nil, lErr
		}
		waCreds := make([]webauthn.Credential, len(creds))
		for i, c := range creds {
			waCreds[i] = c.toWebAuthn()
			if string(c.credentialID) == string(parsed.RawID) {
				matchedCred = c
			}
		}
		cred, err = wa.ValidateLogin(webauthnUserAdapter{user: u, creds: waCreds}, ch.session, parsed)
	} else {
		var waUser webauthn.User
		waUser, cred, err = wa.ValidatePasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
			foundCred, fErr := s.loadWebAuthnCredByCredID(ctx, rawID)
			if fErr != nil {
				return nil, fErr
			}
			if len(userHandle) > 0 && string(userHandle) != foundCred.userID {
				return nil, errs.New(errs.KindUnauthenticated, "webauthn_handle_mismatch", "credential user handle mismatch")
			}
			foundUser, _, _, uErr := s.lookupUser(ctx, "id = ?", foundCred.userID)
			if uErr != nil || foundUser.Status != StatusActive || foundUser.PrincipalType == PrincipalTypeService {
				return nil, errs.New(errs.KindUnauthenticated, "user_disabled", "user account is disabled or missing")
			}
			allCreds, aErr := s.loadUserWebAuthnCreds(ctx, foundUser.ID)
			if aErr != nil {
				return nil, aErr
			}
			waCreds := make([]webauthn.Credential, len(allCreds))
			for i, c := range allCreds {
				waCreds[i] = c.toWebAuthn()
			}
			u = foundUser
			matchedCred = foundCred
			return webauthnUserAdapter{user: foundUser, creds: waCreds}, nil
		}, ch.session, parsed)
		_ = waUser
	}

	if err != nil {
		actorID := u.ID
		actorName := u.Username
		if actorID == "" {
			actorID = "unknown"
			actorName = "unknown"
		}
		_ = s.recordSync(ctx, audit.NewAuthEvent("user", actorID, actorName, normalizeIP(ip), "", "auth.webauthn.verify", audit.OutcomeDenied, map[string]any{"reason": err.Error()}))
		return User{}, storedWebAuthnCred{}, nil, errs.Wrap(errs.KindUnauthenticated, "webauthn_verification_failed", "WebAuthn assertion verification failed", err)
	}

	if matchedCred.cloneWarning || cred.Authenticator.CloneWarning || (matchedCred.signCount > 0 && cred.Authenticator.SignCount <= matchedCred.signCount) {
		_ = s.markWebAuthnCloneWarning(ctx, matchedCred.rowID)
		_ = s.recordSync(ctx, audit.NewAuthEvent("user", u.ID, u.Username, normalizeIP(ip), "", "auth.webauthn.clone_detected", audit.OutcomeDenied, map[string]any{
			"credential_row_id": matchedCred.rowID,
			"stored_sign_count": matchedCred.signCount,
			"got_sign_count":    cred.Authenticator.SignCount,
		}))
		return User{}, storedWebAuthnCred{}, nil, errs.New(errs.KindForbidden, "webauthn_clone_detected", "authenticator sign-count clone detected; credential blocked")
	}

	nowNs := s.clk.Now().UTC().UnixNano()
	if err := s.updateWebAuthnUsage(ctx, matchedCred.rowID, cred.Authenticator.SignCount, cred.Flags.BackupState, nowNs); err != nil {
		return User{}, storedWebAuthnCred{}, nil, err
	}
	return u, matchedCred, cred, nil
}

func (s *Service) markWebAuthnCloneWarning(ctx context.Context, rowID string) error {
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE user_webauthn_credentials SET clone_warning = 1 WHERE id = ?`, rowID)
			return err
		},
	})
}

func (s *Service) updateWebAuthnUsage(ctx context.Context, rowID string, signCount uint32, backupState bool, nowNs int64) error {
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				UPDATE user_webauthn_credentials
				SET sign_count = ?, backup_state = ?, last_used_at_ns = ?
				WHERE id = ?
			`, int64(signCount), boolToInt(backupState), nowNs, rowID)
			return err
		},
	})
}

func (s *Service) loadUserWebAuthnCreds(ctx context.Context, userID string) ([]storedWebAuthnCred, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT id, user_id, name, credential_id, public_key_cose, attestation_type, aaguid,
		       sign_count, transports_json, backup_eligible, backup_state, discoverable,
		       clone_warning, created_at_ns, last_used_at_ns
		FROM user_webauthn_credentials
		WHERE user_id = ?
		ORDER BY created_at_ns ASC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []storedWebAuthnCred
	for rows.Next() {
		c, err := scanWebAuthnCred(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Service) loadWebAuthnCredByCredID(ctx context.Context, credID []byte) (storedWebAuthnCred, error) {
	row := s.db.Reader().QueryRowContext(ctx, `
		SELECT id, user_id, name, credential_id, public_key_cose, attestation_type, aaguid,
		       sign_count, transports_json, backup_eligible, backup_state, discoverable,
		       clone_warning, created_at_ns, last_used_at_ns
		FROM user_webauthn_credentials
		WHERE credential_id = ?
	`, credID)
	c, err := scanWebAuthnCred(row)
	if err == sql.ErrNoRows {
		return storedWebAuthnCred{}, errs.New(errs.KindUnauthenticated, "unknown_webauthn_credential", "WebAuthn credential not found")
	}
	return c, err
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanWebAuthnCred(r rowScanner) (storedWebAuthnCred, error) {
	var c storedWebAuthnCred
	var signCnt, crNs, lastNs int64
	var transportsJSON string
	var bElig, bState, disc, cloneW int
	if err := r.Scan(
		&c.rowID, &c.userID, &c.name, &c.credentialID, &c.publicKeyCOSE, &c.attestationTyp, &c.aaguid,
		&signCnt, &transportsJSON, &bElig, &bState, &disc, &cloneW, &crNs, &lastNs,
	); err != nil {
		return storedWebAuthnCred{}, err
	}
	if signCnt < 0 || signCnt > math.MaxUint32 {
		return storedWebAuthnCred{}, fmt.Errorf("invalid webauthn sign_count %d", signCnt)
	}
	c.signCount = uint32(signCnt)
	c.backupEligible = bElig != 0
	c.backupState = bState != 0
	c.discoverable = disc != 0
	c.cloneWarning = cloneW != 0
	c.createdAt = time.Unix(0, crNs).UTC()
	if lastNs > 0 {
		t := time.Unix(0, lastNs).UTC()
		c.lastUsedAt = &t
	}
	_ = json.Unmarshal([]byte(transportsJSON), &c.transports)
	return c, nil
}
