// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

const (
	PrincipalTypeUser    = "user"
	PrincipalTypeService = "service"

	StatusActive   = "active"
	StatusDisabled = "disabled"

	bootstrapTokenTTL  = 15 * time.Minute
	lastUsedThrottle   = time.Minute
	totpDefaultPeriod  = 30
	defaultRecoveryCnt = 10
)

// OIDCProvider defines the M5 extension point for external OIDC authentication (api.md §3.6).
type OIDCProvider interface {
	StartURL(ctx context.Context, state, nonce, codeChallenge string) (string, error)
	AuthenticateCallback(ctx context.Context, code, codeVerifier, expectedNonce string) (ExternalIdentity, error)
}

// LDAPProvider defines the M5 extension point for LDAP/AD authentication (api.md §3.7).
type LDAPProvider interface {
	Authenticate(ctx context.Context, username, password string) (ExternalIdentity, error)
}

// ExternalIdentity describes an identity returned by an external IdP (M5).
type ExternalIdentity struct {
	Source       string
	ExternalID   string
	Username     string
	Roles        []string
	Groups       []string
	MFASatisfied bool
}

// Options configures the authentication Service.
type Options struct {
	DB               *sqlite.Store
	Authz            *authz.Store
	KeyRing          *secrets.KeyRing
	Audit            *audit.Store
	Config           config.AuthConfig
	RateLimit        config.RateLimitConfig
	RequiredMFARoles []string
	LDAP             LDAPProvider
	Clock            clock.Clock
	Rand             rnd.Source
	IDGen            *ids.Generator
	Argon2Override   *Argon2Params // optional override (tests)
}

// User describes a control-plane user or service account.
type User struct {
	ID                 string     `json:"id"`
	Username           string     `json:"username"`
	PrincipalType      string     `json:"principal_type"`
	AuthSource         string     `json:"auth_source"`
	ExternalID         string     `json:"external_id,omitempty"`
	Status             string     `json:"status"`
	MustChangePassword bool       `json:"must_change_password"`
	MFAEnabled         bool       `json:"mfa_enabled"`
	FailedAttempts     int        `json:"failed_attempts"`
	LockedUntil        *time.Time `json:"locked_until,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	LastLoginAt        *time.Time `json:"last_login_at,omitempty"`
}

// CreateUserInput requests creation of a local user or service account.
type CreateUserInput struct {
	Username           string
	PrincipalType      string // "user" (default) or "service"
	Password           string
	MustChangePassword bool
	CreatedBy          string
}

// LoginInput supplies credentials and client metadata for local login.
type LoginInput struct {
	Username     string
	Password     string
	App          string // "designer" or "viewer"
	IP           string
	UserAgent    string
	TOTPCode     string
	RecoveryCode string
	RequestID    string
}

// LoginResult returns the outcome of Login. When MFARequired is true, no Session is issued yet.
type LoginResult struct {
	User        User     `json:"user"`
	Session     *Session `json:"session,omitempty"`
	MFARequired bool     `json:"mfa_required,omitempty"`
	CSRFToken   string   `json:"csrf_token,omitempty"`
}

// RateLimitError carries RetryAfter duration on HTTP 429 rate-limit rejections.
type RateLimitError struct {
	Err        error
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string { return e.Err.Error() }
func (e *RateLimitError) Unwrap() error { return e.Err }

type lastSeenEntry struct {
	userID  string
	ts      int64
	flushed int64
}

// Service manages local authentication, sessions, API tokens, TOTP MFA, lockout, and rate limiting.
type Service struct {
	db               *sqlite.Store
	authz            *authz.Store
	keyRing          *secrets.KeyRing
	audit            *audit.Store
	cfg              config.AuthConfig
	requiredMFARoles map[string]struct{}
	ldap             LDAPProvider
	clk              clock.Clock
	rnd              rnd.Source
	idg              *ids.Generator
	argon2           Argon2Params
	dummyHash        string
	limiter          *Limiter
	mfaMode          string
	webauthn         *webauthnManager

	lastSeenMu sync.Mutex
	lastSeen   map[string]lastSeenEntry
}

// NewService constructs a Service and precomputes a dummy Argon2id hash for constant-time unknown-user logins.
func NewService(opts Options) (*Service, error) {
	if opts.DB == nil {
		return nil, errs.New(errs.KindValidation, "nil_sqlite_store", "sqlite store must not be nil")
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.Real()
	}
	src := opts.Rand
	if src == nil {
		src = rnd.Crypto()
	}
	idg := opts.IDGen
	if idg == nil {
		idg = ids.NewGenerator(clk, src)
	}

	cfg := normalizeAuthConfig(opts.Config)
	argonParams := Argon2ParamsFromConfig(cfg.Password.Argon2)
	if opts.Argon2Override != nil {
		argonParams = *opts.Argon2Override
	}

	dummyHash, err := HashPassword("dummy-timing-equalization-secret", argonParams, src)
	if err != nil {
		return nil, err
	}

	mode, extraRoles := parseMFAMode(cfg.MFA)
	reqRoles := make(map[string]struct{}, len(opts.RequiredMFARoles)+len(extraRoles))
	for _, r := range extraRoles {
		reqRoles[r] = struct{}{}
	}
	for _, r := range opts.RequiredMFARoles {
		if r = strings.TrimSpace(r); r != "" {
			reqRoles[r] = struct{}{}
		}
	}

	return &Service{
		db:               opts.DB,
		authz:            opts.Authz,
		keyRing:          opts.KeyRing,
		audit:            opts.Audit,
		cfg:              cfg,
		requiredMFARoles: reqRoles,
		ldap:             opts.LDAP,
		clk:              clk,
		rnd:              src,
		idg:              idg,
		argon2:           argonParams,
		dummyHash:        dummyHash,
		limiter:          NewLimiter(opts.RateLimit, clk),
		mfaMode:          mode,
		webauthn:         newWebAuthnManager(cfg.WebAuthn),
		lastSeen:         make(map[string]lastSeenEntry),
	}, nil
}

// Limiter returns the service's rate limiter for middleware wiring.
func (s *Service) Limiter() *Limiter {
	return s.limiter
}

// AuthProviders reports which authentication providers are active for this engine instance.
func (s *Service) AuthProviders() (localEnabled, oidcEnabled, ldapEnabled bool) {
	return s.cfg.Local, s.cfg.OIDC.Enabled, s.cfg.LDAP.Enabled || s.ldap != nil
}

// SessionWithUser attaches the owning username to an active Session record.
type SessionWithUser struct {
	Session
	Username string `json:"username"`
}

// EnsureBootstrapToken creates a one-time 256-bit setup token (15m TTL) if zero active admins exist.
func (s *Service) EnsureBootstrapToken(ctx context.Context) (string, bool, error) {
	hasAdmin, err := s.hasActiveAdmin(ctx)
	if err != nil {
		return "", false, err
	}
	if hasAdmin {
		return "", false, nil
	}

	rawToken, err := generateRandomToken(s.rnd)
	if err != nil {
		return "", false, errs.Wrap(errs.KindInternal, "bootstrap_rng_failed", "encode bootstrap token", err)
	}
	sum := sha256.Sum256([]byte(rawToken))
	now := s.clk.Now().UnixNano()
	exp := s.clk.Now().Add(bootstrapTokenTTL).UnixNano()

	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			adminNow, err := hasActiveAdminTx(ctx, tx)
			if err != nil {
				return err
			}
			if adminNow {
				return errs.New(errs.KindConflict, "admin_exists", "admin user already exists")
			}
			_, err = tx.ExecContext(ctx, `
				INSERT INTO bootstrap_tokens(token_hash, expires_at_ns, used_at_ns, created_at_ns)
				VALUES(?, ?, 0, ?)
			`, sum[:], exp, now)
			return err
		},
	})
	if err != nil {
		if errs.HasKind(err, errs.KindConflict) {
			return "", false, nil
		}
		return "", false, err
	}
	return rawToken, true, nil
}

// CompleteBootstrap consumes rawToken to create the first active admin user.
func (s *Service) CompleteBootstrap(ctx context.Context, rawToken, username, password string) (User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return User{}, errs.Validation("username must not be empty", errs.FieldError{
			Pointer: "/username", Code: "required", Message: "username must not be empty",
		})
	}
	if strings.TrimSpace(rawToken) == "" {
		return User{}, errs.New(errs.KindUnauthenticated, "invalid_bootstrap_token", "invalid bootstrap token")
	}
	if err := ValidatePassword(password, username, s.cfg.Password.MinLength); err != nil {
		return User{}, err
	}

	pwHash, err := HashPassword(password, s.argon2, s.rnd)
	if err != nil {
		return User{}, err
	}
	userID, err := s.idg.New()
	if err != nil {
		return User{}, errs.Wrap(errs.KindInternal, "id_gen_failed", "generate user id", err)
	}
	bindingID, err := s.idg.New()
	if err != nil {
		return User{}, errs.Wrap(errs.KindInternal, "id_gen_failed", "generate binding id", err)
	}

	if s.authz != nil {
		if err := s.authz.SeedBuiltInRoles(ctx); err != nil {
			return User{}, err
		}
	}

	tokenSum := sha256.Sum256([]byte(strings.TrimSpace(rawToken)))
	nowTime := s.clk.Now().UTC()
	nowNs := nowTime.UnixNano()
	var created User

	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			adminExists, err := hasActiveAdminTx(ctx, tx)
			if err != nil {
				return err
			}
			if adminExists {
				return errs.New(errs.KindConflict, "bootstrap_disabled", "bootstrap is disabled because an admin already exists")
			}

			var expNs, usedNs int64
			err = tx.QueryRowContext(ctx, `
				SELECT expires_at_ns, used_at_ns FROM bootstrap_tokens WHERE token_hash = ?
			`, tokenSum[:]).Scan(&expNs, &usedNs)
			if err == sql.ErrNoRows || usedNs != 0 || nowNs > expNs {
				return errs.New(errs.KindUnauthenticated, "invalid_bootstrap_token", "invalid or expired bootstrap token")
			}
			if err != nil {
				return err
			}

			if err := ensureAdminRoleTx(ctx, tx, nowNs); err != nil {
				return err
			}

			if _, err := tx.ExecContext(ctx, `
				INSERT INTO users(
					id, username, principal_type, auth_source, external_id, password_hash,
					status, must_change_password, mfa_enabled, mfa_totp_last_step,
					failed_attempts, locked_until_ns, created_at_ns, updated_at_ns, last_login_ns
				) VALUES (?, ?, 'user', 'local', '', ?, 'active', 0, 0, 0, 0, 0, ?, ?, 0)
			`, userID.String(), username, pwHash, nowNs, nowNs); err != nil {
				return errs.Wrap(errs.KindConflict, "user_exists", "create bootstrap admin user", err)
			}

			if _, err := tx.ExecContext(ctx, `
				INSERT INTO role_bindings(id, principal_id, role_name, scope_kind, scope_value, created_at_ns, created_by)
				VALUES (?, ?, 'admin', 'global', '', ?, 'bootstrap')
			`, bindingID.String(), userID.String(), nowNs); err != nil {
				return err
			}

			if _, err := tx.ExecContext(ctx, `
				UPDATE bootstrap_tokens SET used_at_ns = ? WHERE token_hash = ?
			`, nowNs, tokenSum[:]); err != nil {
				return err
			}

			created = User{
				ID:            userID.String(),
				Username:      username,
				PrincipalType: PrincipalTypeUser,
				AuthSource:    "local",
				Status:        StatusActive,
				CreatedAt:     nowTime,
				UpdatedAt:     nowTime,
			}
			return nil
		},
	})
	if err != nil {
		return User{}, err
	}

	if err := s.recordSync(ctx, audit.NewAuthEvent("system", created.ID, created.Username, "", "", "auth.bootstrap", audit.OutcomeSuccess, nil)); err != nil {
		return User{}, err
	}
	return created, nil
}

// CreateUser creates a local interactive user or non-interactive service account.
func (s *Service) CreateUser(ctx context.Context, in CreateUserInput) (User, error) {
	username := strings.TrimSpace(in.Username)
	if username == "" {
		return User{}, errs.Validation("username must not be empty", errs.FieldError{
			Pointer: "/username", Code: "required", Message: "username must not be empty",
		})
	}
	ptype := strings.TrimSpace(in.PrincipalType)
	if ptype == "" {
		ptype = PrincipalTypeUser
	}
	if ptype != PrincipalTypeUser && ptype != PrincipalTypeService {
		return User{}, errs.Validation("invalid principal_type", errs.FieldError{
			Pointer: "/principal_type", Code: "invalid", Message: "principal_type must be user or service",
		})
	}

	var pwHash string
	if ptype == PrincipalTypeService {
		if in.Password != "" {
			return User{}, errs.Validation("service accounts cannot have passwords", errs.FieldError{
				Pointer: "/password", Code: "forbidden_for_service", Message: "service accounts authenticate via API tokens only",
			})
		}
	} else {
		if err := ValidatePassword(in.Password, username, s.cfg.Password.MinLength); err != nil {
			return User{}, err
		}
		var err error
		pwHash, err = HashPassword(in.Password, s.argon2, s.rnd)
		if err != nil {
			return User{}, err
		}
	}

	id, err := s.idg.New()
	if err != nil {
		return User{}, errs.Wrap(errs.KindInternal, "id_gen_failed", "generate user id", err)
	}
	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	mustChg := 0
	if in.MustChangePassword {
		mustChg = 1
	}

	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var exists int
			if qErr := tx.QueryRowContext(ctx, `SELECT 1 FROM users WHERE username = ?`, username).Scan(&exists); qErr == nil {
				return errs.New(errs.KindConflict, "user_exists", fmt.Sprintf("user %q already exists", username))
			}
			_, execErr := tx.ExecContext(ctx, `
				INSERT INTO users(
					id, username, principal_type, auth_source, external_id, password_hash,
					status, must_change_password, mfa_enabled, mfa_totp_last_step,
					failed_attempts, locked_until_ns, created_at_ns, updated_at_ns, last_login_ns
				) VALUES (?, ?, ?, 'local', '', ?, 'active', ?, 0, 0, 0, 0, ?, ?, 0)
			`, id.String(), username, ptype, pwHash, mustChg, nowNs, nowNs)
			return execErr
		},
	})
	if err != nil {
		return User{}, err
	}

	u := User{
		ID:                 id.String(),
		Username:           username,
		PrincipalType:      ptype,
		AuthSource:         "local",
		Status:             StatusActive,
		MustChangePassword: in.MustChangePassword,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := s.recordSync(ctx, audit.NewUserRoleEvent("user", actorOrSystem(in.CreatedBy), actorOrSystem(in.CreatedBy), "", "", "user.create", "user", u.ID, audit.OutcomeSuccess, map[string]any{"principal_type": ptype})); err != nil {
		return User{}, err
	}
	return u, nil
}

// GetUser fetches a user by ID.
func (s *Service) GetUser(ctx context.Context, id string) (User, error) {
	u, _, _, err := s.lookupUser(ctx, "id = ?", id)
	return u, err
}

// GetUserByUsername fetches a user by username.
func (s *Service) GetUserByUsername(ctx context.Context, username string) (User, error) {
	u, _, _, err := s.lookupUser(ctx, "username = ?", strings.TrimSpace(username))
	return u, err
}

// ListUsers lists all users and service accounts ordered by username.
func (s *Service) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT id, username, principal_type, auth_source, external_id, status,
		       must_change_password, mfa_enabled, failed_attempts, locked_until_ns,
		       created_at_ns, updated_at_ns, last_login_ns
		FROM users ORDER BY username ASC
	`)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "list_users_failed", "list users", err)
	}
	defer rows.Close()

	var out []User
	for rows.Next() {
		u, err := scanUserRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetUserStatus enables or disables a user. Disabling immediately deletes sessions and revokes API tokens.
func (s *Service) SetUserStatus(ctx context.Context, userID, status string) error {
	return s.SetUserStatusWithActor(ctx, userID, status, "system", "system")
}

// SetUserStatusWithActor enables or disables a user while attributing the audit record to actorID/actorName.
func (s *Service) SetUserStatusWithActor(ctx context.Context, userID, status, actorID, actorName string) error {
	if status != StatusActive && status != StatusDisabled {
		return errs.Validation("invalid user status", errs.FieldError{
			Pointer: "/status", Code: "invalid", Message: "status must be active or disabled",
		})
	}
	nowNs := s.clk.Now().UnixNano()
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `UPDATE users SET status = ?, updated_at_ns = ? WHERE id = ?`, status, nowNs, userID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errs.New(errs.KindNotFound, "user_not_found", "user not found")
			}
			if status == StatusDisabled {
				if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked_at_ns = ? WHERE user_id = ? AND revoked_at_ns = 0`, nowNs, userID); err != nil {
					return err
				}
			}
			return nil
		},
	})
	if err != nil {
		return err
	}
	aID := actorOrSystem(actorID)
	aName := strings.TrimSpace(actorName)
	if aName == "" {
		aName = aID
	}
	aType := "user"
	if aID == "system" {
		aType = "system"
	}
	return s.recordSync(ctx, audit.NewUserRoleEvent(aType, aID, aName, "", "", "user.status", "user", userID, audit.OutcomeSuccess, map[string]any{"status": status}))
}

// UnlockUser clears lockout counters for userID.
func (s *Service) UnlockUser(ctx context.Context, userID string) error {
	return s.UnlockUserWithActor(ctx, userID, "system", "system")
}

// UnlockUserWithActor clears lockout counters for userID while attributing the audit record to actorID/actorName.
func (s *Service) UnlockUserWithActor(ctx context.Context, userID, actorID, actorName string) error {
	nowNs := s.clk.Now().UnixNano()
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `
				UPDATE users SET failed_attempts = 0, locked_until_ns = 0, updated_at_ns = ? WHERE id = ?
			`, nowNs, userID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errs.New(errs.KindNotFound, "user_not_found", "user not found")
			}
			return nil
		},
	})
	if err != nil {
		return err
	}
	aID := actorOrSystem(actorID)
	aName := strings.TrimSpace(actorName)
	if aName == "" {
		aName = aID
	}
	aType := "user"
	if aID == "system" {
		aType = "system"
	}
	return s.recordSync(ctx, audit.NewUserRoleEvent(aType, aID, aName, "", "", "user.unlock", "user", userID, audit.OutcomeSuccess, nil))
}

// VerifyCurrentPassword checks whether password matches userID's stored Argon2id password hash.
func (s *Service) VerifyCurrentPassword(ctx context.Context, userID, password string) (bool, error) {
	u, pwHash, _, err := s.lookupUser(ctx, "id = ?", userID)
	if err != nil {
		return false, err
	}
	if u.PrincipalType == PrincipalTypeService || pwHash == "" || password == "" {
		return false, nil
	}
	return VerifyPassword(password, pwHash)
}

// HasFreshStepUp reports whether sess carries a step-up verification within the configured TTL.
func (s *Service) HasFreshStepUp(sess *Session) bool {
	if s == nil || sess == nil || sess.StepUpAt == nil {
		return false
	}
	ttl := time.Duration(s.cfg.WebAuthn.StepUpTTL)
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return s.clk.Now().UTC().Sub(sess.StepUpAt.UTC()) <= ttl
}

// ChangePassword verifies currentPassword, updates the hash, revokes other sessions, and rotates keepSessionID.
func (s *Service) ChangePassword(ctx context.Context, userID, currentPassword, newPassword, keepSessionID string) (*Session, error) {
	u, pwHash, _, err := s.lookupUser(ctx, "id = ?", userID)
	if err != nil {
		return nil, err
	}
	if u.PrincipalType == PrincipalTypeService || pwHash == "" {
		return nil, errs.New(errs.KindValidation, "password_unsupported", "password change not supported for service account")
	}
	ok, err := VerifyPassword(currentPassword, pwHash)
	if err != nil || !ok {
		return nil, errs.New(errs.KindUnauthenticated, "invalid_credentials", "current password is incorrect")
	}
	if err := ValidatePassword(newPassword, u.Username, s.cfg.Password.MinLength); err != nil {
		return nil, err
	}
	newHash, err := HashPassword(newPassword, s.argon2, s.rnd)
	if err != nil {
		return nil, err
	}

	nowNs := s.clk.Now().UnixNano()
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `
				UPDATE users SET password_hash = ?, must_change_password = 0, updated_at_ns = ? WHERE id = ?
			`, newHash, nowNs, userID); err != nil {
				return err
			}
			if keepSessionID != "" {
				keepHash := sessionTokenHash(keepSessionID)
				_, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND NOT (token_hash = ? OR (token_hash = '' AND id = ?))`, userID, keepHash, keepSessionID)
			} else {
				_, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
			}
			return err
		},
	})
	if err != nil {
		return nil, err
	}

	var rotated *Session
	if keepSessionID != "" {
		stillNeedsMFA := !u.MFAEnabled && s.mfaRequiredForUser(ctx, userID)
		rs, err := s.RotateSession(ctx, keepSessionID, func(sess *Session) {
			sess.Restricted = stillNeedsMFA
		})
		if err != nil {
			return nil, err
		}
		rotated = &rs
	}
	if err := s.recordSync(ctx, audit.NewAuthEvent("user", u.ID, u.Username, "", "", "auth.password_change", audit.OutcomeSuccess, nil)); err != nil {
		return nil, err
	}
	return rotated, nil
}

// ResetPassword sets a new temporary or permanent password for userID, invalidating all active sessions.
func (s *Service) ResetPassword(ctx context.Context, userID, newPassword string, mustChange bool, actorID string) error {
	u, _, _, err := s.lookupUser(ctx, "id = ?", userID)
	if err != nil {
		return err
	}
	if u.PrincipalType == PrincipalTypeService {
		return errs.New(errs.KindValidation, "password_unsupported", "service accounts do not use passwords")
	}
	if err := ValidatePassword(newPassword, u.Username, s.cfg.Password.MinLength); err != nil {
		return err
	}
	newHash, err := HashPassword(newPassword, s.argon2, s.rnd)
	if err != nil {
		return err
	}

	nowNs := s.clk.Now().UnixNano()
	mustInt := boolToInt(mustChange)
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `
				UPDATE users
				SET password_hash = ?, must_change_password = ?, failed_attempts = 0, locked_until_ns = 0, updated_at_ns = ?
				WHERE id = ?
			`, newHash, mustInt, nowNs, userID); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
			return err
		},
	})
	if err != nil {
		return err
	}
	return s.recordSync(ctx, audit.NewUserRoleEvent("user", actorOrSystem(actorID), actorOrSystem(actorID), "", "", "user.reset_password", "user", userID, audit.OutcomeSuccess, map[string]any{"must_change_password": mustChange}))
}

// DeleteUser removes a user unless it is the last active global administrator.
func (s *Service) DeleteUser(ctx context.Context, userID, actorID string) error {
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var status string
			err := tx.QueryRowContext(ctx, `SELECT status FROM users WHERE id = ?`, userID).Scan(&status)
			if err == sql.ErrNoRows {
				return errs.New(errs.KindNotFound, "user_not_found", "user not found")
			}
			if err != nil {
				return err
			}
			if status == StatusActive {
				var isGlobalAdmin int
				if err := tx.QueryRowContext(ctx, `
					SELECT COUNT(*) FROM role_bindings
					WHERE principal_id = ? AND role_name = 'admin' AND scope_kind = 'global'
				`, userID).Scan(&isGlobalAdmin); err != nil {
					return err
				}
				if isGlobalAdmin > 0 {
					var otherAdmins int
					if err := tx.QueryRowContext(ctx, `
						SELECT COUNT(*) FROM role_bindings rb
						JOIN users u ON u.id = rb.principal_id
						WHERE rb.role_name = 'admin' AND rb.scope_kind = 'global' AND u.status = 'active' AND u.id <> ?
					`, userID).Scan(&otherAdmins); err != nil {
						return err
					}
					if otherAdmins == 0 {
						return errs.New(errs.KindConflict, "last_admin_protected", "cannot delete the last active global administrator")
					}
				}
			}
			res, err := tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, userID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errs.New(errs.KindNotFound, "user_not_found", "user not found")
			}
			return nil
		},
	})
	if err != nil {
		return err
	}
	s.pruneLastSeenByUser(userID)
	return s.recordSync(ctx, audit.NewUserRoleEvent("user", actorOrSystem(actorID), actorOrSystem(actorID), "", "", "user.delete", "user", userID, audit.OutcomeSuccess, nil))
}

// Login authenticates a local user, enforces rate limits/lockout/timing equalization/MFA, and issues an app-bound Session.
func (s *Service) Login(ctx context.Context, in LoginInput) (LoginResult, error) {
	if !s.cfg.Local {
		return LoginResult{}, errs.New(errs.KindForbidden, "local_auth_disabled", "local authentication is disabled")
	}
	if in.App == "" {
		in.App = AppDesigner
	}
	if !validApp(in.App) {
		return LoginResult{}, errs.Validation("invalid application identifier", errs.FieldError{
			Pointer: "/app", Code: "invalid", Message: "app must be designer or viewer",
		})
	}

	if ip := normalizeIP(in.IP); ip != "" {
		if ok, retry := s.limiter.AllowLoginIP(ip); !ok {
			return LoginResult{}, &RateLimitError{
				Err:        errs.New(errs.KindRateLimited, "rate_limited", "too many login attempts from this IP"),
				RetryAfter: retry,
			}
		}
	}
	username := strings.TrimSpace(in.Username)
	if username != "" {
		if ok, retry := s.limiter.AllowLoginUser(strings.ToLower(username)); !ok {
			return LoginResult{}, &RateLimitError{
				Err:        errs.New(errs.KindRateLimited, "rate_limited", "too many login attempts for username"),
				RetryAfter: retry,
			}
		}
	}

	u, pwHash, lastStep, err := s.lookupUser(ctx, "username = ?", username)
	if (err != nil || u.AuthSource == "ldap") && s.ldap != nil && s.cfg.LDAP.Enabled {
		extID, lErr := s.ldap.Authenticate(ctx, username, in.Password)
		if lErr == nil {
			return s.LoginExternal(ctx, extID, in.App, in.IP, in.UserAgent, s.cfg.LDAP.JIT, s.cfg.LDAP.DefaultRoles)
		}
		_, _ = VerifyPassword(in.Password, s.dummyHash)
		_ = s.recordLoginAudit(ctx, u.ID, username, in.IP, in.RequestID, audit.OutcomeDenied, "ldap_failed")
		return LoginResult{}, errs.New(errs.KindUnauthenticated, "invalid_credentials", "invalid credentials")
	}
	if err != nil || u.Status != StatusActive || u.PrincipalType == PrincipalTypeService || pwHash == "" {
		// Equalize response timing with a dummy Argon2id verification.
		_, _ = VerifyPassword(in.Password, s.dummyHash)
		_ = s.recordLoginAudit(ctx, u.ID, username, in.IP, in.RequestID, audit.OutcomeDenied, "unknown_or_disabled")
		return LoginResult{}, errs.New(errs.KindUnauthenticated, "invalid_credentials", "invalid credentials")
	}

	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	if u.LockedUntil != nil && now.Before(*u.LockedUntil) {
		// Still equalize work and do NOT disclose lock status to caller.
		_, _ = VerifyPassword(in.Password, s.dummyHash)
		_ = s.recordLoginAudit(ctx, u.ID, u.Username, in.IP, in.RequestID, audit.OutcomeDenied, "account_locked")
		return LoginResult{}, errs.New(errs.KindUnauthenticated, "invalid_credentials", "invalid credentials")
	}

	matched, verErr := VerifyPassword(in.Password, pwHash)
	if verErr != nil || !matched {
		s.recordFailedAttempt(ctx, u.ID, u.FailedAttempts+1, now)
		_ = s.recordLoginAudit(ctx, u.ID, u.Username, in.IP, in.RequestID, audit.OutcomeDenied, "bad_password")
		return LoginResult{}, errs.New(errs.KindUnauthenticated, "invalid_credentials", "invalid credentials")
	}

	// Optional transparent Argon2id upgrade when cost parameters increase.
	// Do NOT reset failed_attempts until all authentication factors succeed (M-3).
	var upgradedHash string
	if NeedsRehash(pwHash, s.argon2) {
		if h, hErr := HashPassword(in.Password, s.argon2, s.rnd); hErr == nil {
			upgradedHash = h
		}
	}

	mfaSatisfied := false
	var newTOTPStep int64
	if u.MFAEnabled {
		if strings.TrimSpace(in.TOTPCode) == "" && strings.TrimSpace(in.RecoveryCode) == "" {
			return LoginResult{User: u, MFARequired: true}, nil
		}
		if strings.TrimSpace(in.TOTPCode) != "" {
			step, ok, err := s.verifyUserTOTP(ctx, u.ID, in.TOTPCode, now, lastStep)
			if err != nil {
				return LoginResult{}, err
			}
			if !ok {
				s.recordFailedAttempt(ctx, u.ID, u.FailedAttempts+1, now)
				_ = s.recordLoginAudit(ctx, u.ID, u.Username, in.IP, in.RequestID, audit.OutcomeDenied, "bad_totp")
				return LoginResult{}, errs.New(errs.KindUnauthenticated, "invalid_credentials", "invalid credentials")
			}
			mfaSatisfied = true
			newTOTPStep = step
		} else {
			ok, err := s.consumeRecoveryCode(ctx, u.ID, in.RecoveryCode, nowNs)
			if err != nil {
				return LoginResult{}, err
			}
			if !ok {
				s.recordFailedAttempt(ctx, u.ID, u.FailedAttempts+1, now)
				_ = s.recordLoginAudit(ctx, u.ID, u.Username, in.IP, in.RequestID, audit.OutcomeDenied, "bad_recovery_code")
				return LoginResult{}, errs.New(errs.KindUnauthenticated, "invalid_credentials", "invalid credentials")
			}
			mfaSatisfied = true
		}
	}

	// Enforce GUI app access permission if authz roles are configured.
	if err := s.checkAppAccess(ctx, u.ID, in.App); err != nil {
		_ = s.recordLoginAudit(ctx, u.ID, u.Username, in.IP, in.RequestID, audit.OutcomeDenied, "missing_gui_permission")
		return LoginResult{}, err
	}

	restricted := u.MustChangePassword || (!u.MFAEnabled && s.mfaRequiredForUser(ctx, u.ID))

	if err := s.finalizeLoginStateWithHash(ctx, u.ID, newTOTPStep, upgradedHash, nowNs); err != nil {
		return LoginResult{}, err
	}

	sess, err := s.CreateSession(ctx, u.ID, in.App, "local", mfaSatisfied, restricted, normalizeIP(in.IP), in.UserAgent)
	if err != nil {
		return LoginResult{}, err
	}

	loginReason := "local"
	if s.cfg.LDAP.Enabled && s.cfg.BreakglassAdmin != "" && strings.EqualFold(u.Username, s.cfg.BreakglassAdmin) {
		loginReason = "breakglass_local"
	}
	if err := s.recordLoginAudit(ctx, u.ID, u.Username, in.IP, in.RequestID, audit.OutcomeSuccess, loginReason); err != nil {
		return LoginResult{}, err
	}
	u.FailedAttempts = 0
	u.LockedUntil = nil
	t := now
	u.LastLoginAt = &t
	return LoginResult{
		User:      u,
		Session:   &sess,
		CSRFToken: sess.CSRFToken,
	}, nil
}

// BeginTOTPEnrollment generates an encrypted pending TOTP secret for userID.
func (s *Service) BeginTOTPEnrollment(ctx context.Context, userID, issuer string) (TOTPEnrollment, error) {
	if s.keyRing == nil {
		return TOTPEnrollment{}, errs.New(errs.KindInternal, "missing_keyring", "secret keyring is required for MFA enrollment")
	}
	u, _, _, err := s.lookupUser(ctx, "id = ?", userID)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	if u.PrincipalType == PrincipalTypeService {
		return TOTPEnrollment{}, errs.New(errs.KindValidation, "mfa_unsupported", "service accounts do not use TOTP MFA")
	}

	enrollment, err := GenerateTOTP(TOTPOptions{
		Issuer:      issuer,
		AccountName: u.Username,
		Period:      totpDefaultPeriod,
	}, s.rnd)
	if err != nil {
		return TOTPEnrollment{}, err
	}

	env, err := secrets.Encrypt(totpSecretName(userID), []byte(enrollment.Secret), s.keyRing.Active(), s.rnd)
	if err != nil {
		return TOTPEnrollment{}, err
	}
	encJSON, err := json.Marshal(env)
	if err != nil {
		return TOTPEnrollment{}, err
	}

	nowNs := s.clk.Now().UnixNano()
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				UPDATE users SET mfa_pending_secret_enc = ?, updated_at_ns = ? WHERE id = ?
			`, encJSON, nowNs, userID)
			return err
		},
	})
	if err != nil {
		return TOTPEnrollment{}, err
	}
	return enrollment, nil
}

// ConfirmTOTPEnrollment activates TOTP after verifying code against mfa_pending_secret_enc,
// generates 10 recovery codes, and rotates sessionID.
func (s *Service) ConfirmTOTPEnrollment(ctx context.Context, userID, code, sessionID string) ([]string, *Session, error) {
	u, _, lastStep, err := s.lookupUser(ctx, "id = ?", userID)
	if err != nil {
		return nil, nil, err
	}
	step, ok, err := s.verifyUserTOTPPending(ctx, userID, code, s.clk.Now().UTC(), lastStep)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, errs.New(errs.KindValidation, "invalid_totp_code", "invalid TOTP verification code")
	}

	plainCodes, hashes, err := GenerateRecoveryCodes(defaultRecoveryCnt, s.argon2, s.rnd)
	if err != nil {
		return nil, nil, err
	}
	codeIDs := make([]string, len(plainCodes))
	for i := range plainCodes {
		uid, err := s.idg.New()
		if err != nil {
			return nil, nil, err
		}
		codeIDs[i] = uid.String()
	}

	nowNs := s.clk.Now().UnixNano()
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `
				UPDATE users
				SET mfa_secret_enc = mfa_pending_secret_enc, mfa_pending_secret_enc = NULL,
				    mfa_enabled = 1, mfa_totp_last_step = ?, updated_at_ns = ?
				WHERE id = ? AND mfa_pending_secret_enc IS NOT NULL
			`, step, nowNs, userID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return errs.New(errs.KindValidation, "invalid_totp_code", "no pending TOTP enrollment found")
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID); err != nil {
				return err
			}
			for i := range hashes {
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO user_recovery_codes(id, user_id, code_hash, used_at_ns, created_at_ns)
					VALUES (?, ?, ?, 0, ?)
				`, codeIDs[i], userID, hashes[i], nowNs); err != nil {
					return err
				}
			}
			return nil
		},
	})
	if err != nil {
		return nil, nil, err
	}

	var rotated *Session
	if sessionID != "" {
		rs, err := s.RotateSession(ctx, sessionID, func(sess *Session) {
			sess.MFASatisfied = true
			sess.Restricted = u.MustChangePassword
		})
		if err != nil {
			return nil, nil, err
		}
		rotated = &rs
	}
	if err := s.recordSync(ctx, audit.NewAuthEvent("user", userID, userID, "", "", "auth.mfa.enroll", audit.OutcomeSuccess, nil)); err != nil {
		return nil, nil, err
	}
	return plainCodes, rotated, nil
}

// DisableTOTP clears TOTP enrollment and deletes recovery codes for userID.
func (s *Service) DisableTOTP(ctx context.Context, userID string) error {
	nowNs := s.clk.Now().UnixNano()
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `
				UPDATE users SET mfa_enabled = 0, mfa_secret_enc = NULL, mfa_pending_secret_enc = NULL, mfa_totp_last_step = 0, updated_at_ns = ?
				WHERE id = ?
			`, nowNs, userID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errs.New(errs.KindNotFound, "user_not_found", "user not found")
			}
			_, err = tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID)
			return err
		},
	})
	if err != nil {
		return err
	}
	return s.recordSync(ctx, audit.NewAuthEvent("user", userID, userID, "", "", "auth.mfa.disable", audit.OutcomeSuccess, nil))
}

// RegenerateRecoveryCodes replaces existing recovery codes with 10 fresh codes when TOTP is enabled.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, userID string) ([]string, error) {
	u, _, _, err := s.lookupUser(ctx, "id = ?", userID)
	if err != nil {
		return nil, err
	}
	if !u.MFAEnabled {
		return nil, errs.New(errs.KindConflict, "mfa_not_enabled", "TOTP MFA must be enabled before regenerating recovery codes")
	}

	plainCodes, hashes, err := GenerateRecoveryCodes(defaultRecoveryCnt, s.argon2, s.rnd)
	if err != nil {
		return nil, err
	}
	codeIDs := make([]string, len(plainCodes))
	for i := range plainCodes {
		uid, err := s.idg.New()
		if err != nil {
			return nil, err
		}
		codeIDs[i] = uid.String()
	}

	nowNs := s.clk.Now().UnixNano()
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = ?`, userID); err != nil {
				return err
			}
			for i := range hashes {
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO user_recovery_codes(id, user_id, code_hash, used_at_ns, created_at_ns)
					VALUES (?, ?, ?, 0, ?)
				`, codeIDs[i], userID, hashes[i], nowNs); err != nil {
					return err
				}
			}
			return nil
		},
	})
	if err != nil {
		return nil, err
	}
	if err := s.recordSync(ctx, audit.NewAuthEvent("user", userID, u.Username, "", "", "auth.mfa.recovery_regenerate", audit.OutcomeSuccess, nil)); err != nil {
		return nil, err
	}
	return plainCodes, nil
}

// CreateSession inserts a new server-side session and enforces max_per_user by evicting the oldest sessions.
func (s *Service) CreateSession(ctx context.Context, userID, app, authMethod string, mfaSatisfied, restricted bool, ip, userAgent string) (Session, error) {
	return s.createSessionWithStepUp(ctx, userID, app, authMethod, mfaSatisfied, restricted, nil, ip, userAgent)
}

func sessionTokenHash(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

func (s *Service) createSessionWithStepUp(ctx context.Context, userID, app, authMethod string, mfaSatisfied, restricted bool, stepUpAt *time.Time, ip, userAgent string) (Session, error) {
	if !validApp(app) {
		return Session{}, errs.New(errs.KindValidation, "invalid_app", "app must be designer or viewer")
	}
	sessID, err := generateRandomToken(s.rnd)
	if err != nil {
		return Session{}, err
	}
	handleUID, err := s.idg.New()
	if err != nil {
		return Session{}, err
	}
	handleID := handleUID.String()
	tokHash := sessionTokenHash(sessID)
	csrfTok, err := generateRandomToken(s.rnd)
	if err != nil {
		return Session{}, err
	}
	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	expires := now.Add(time.Duration(s.cfg.Session.Absolute))
	expNs := expires.UnixNano()
	mfaInt := boolToInt(mfaSatisfied)
	resInt := boolToInt(restricted)
	var stepUpNs int64
	if stepUpAt != nil {
		t := stepUpAt.UTC()
		stepUpAt = &t
		stepUpNs = t.UnixNano()
	}

	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO sessions(
					id, handle_id, token_hash, user_id, app, csrf_token, auth_method, mfa_satisfied, restricted,
					ip, user_agent, created_at_ns, last_seen_ns, expires_at_ns, step_up_at_ns
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, tokHash, handleID, tokHash, userID, app, csrfTok, authMethod, mfaInt, resInt, ip, userAgent, nowNs, nowNs, expNs, stepUpNs); err != nil {
				return err
			}
			// Evict oldest sessions above cap (keep max_per_user newest).
			if capLimit := s.cfg.Session.MaxPerUser; capLimit > 0 {
				_, err = tx.ExecContext(ctx, `
					DELETE FROM sessions
					WHERE user_id = ?
					  AND id NOT IN (
						SELECT id FROM sessions WHERE user_id = ?
						ORDER BY created_at_ns DESC, id DESC LIMIT ?
					  )
				`, userID, userID, capLimit)
				return err
			}
			return nil
		},
	})
	if err != nil {
		return Session{}, err
	}
	return Session{
		ID:           sessID,
		HandleID:     handleID,
		UserID:       userID,
		App:          app,
		CSRFToken:    csrfTok,
		AuthMethod:   authMethod,
		MFASatisfied: mfaSatisfied,
		Restricted:   restricted,
		IP:           ip,
		UserAgent:    userAgent,
		CreatedAt:    now,
		LastSeenAt:   now,
		ExpiresAt:    expires,
		StepUpAt:     stepUpAt,
	}, nil
}

// AuthenticateSession validates a cookie session against idle/absolute timeouts, app binding, and active user status.
func (s *Service) AuthenticateSession(ctx context.Context, sessionID, expectedApp string) (Session, authz.Principal, error) {
	if strings.TrimSpace(sessionID) == "" {
		return Session{}, authz.Principal{}, errs.New(errs.KindUnauthenticated, "missing_session", "session cookie missing")
	}
	tokHash := sessionTokenHash(sessionID)

	var sess Session
	var storedID, handleID string
	var mfaInt, resInt, mustChg int
	var createdNs, lastSeenNs, expNs, stepUpNs int64
	var userStatus string
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT s.id, s.handle_id, s.user_id, s.app, s.csrf_token, s.auth_method, s.mfa_satisfied, s.restricted,
		       s.ip, s.user_agent, s.created_at_ns, s.last_seen_ns, s.expires_at_ns, s.step_up_at_ns, u.status, u.must_change_password
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = ? OR (s.token_hash = '' AND s.id = ?)
	`, tokHash, sessionID).Scan(
		&storedID, &handleID, &sess.UserID, &sess.App, &sess.CSRFToken, &sess.AuthMethod, &mfaInt, &resInt,
		&sess.IP, &sess.UserAgent, &createdNs, &lastSeenNs, &expNs, &stepUpNs, &userStatus, &mustChg,
	)
	if err == sql.ErrNoRows || userStatus != StatusActive {
		return Session{}, authz.Principal{}, errs.New(errs.KindUnauthenticated, "invalid_session", "invalid or expired session")
	}
	if err != nil {
		return Session{}, authz.Principal{}, errs.Wrap(errs.KindInternal, "session_lookup_failed", "query session", err)
	}

	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	s.lastSeenMu.Lock()
	cached := s.lastSeen[storedID]
	if cached.ts > lastSeenNs {
		lastSeenNs = cached.ts
	}
	s.lastSeenMu.Unlock()

	sess.ID = sessionID
	if handleID != "" {
		sess.HandleID = handleID
	} else {
		sess.HandleID = storedID
	}
	sess.MFASatisfied = mfaInt != 0
	sess.MustChangePassword = mustChg != 0
	sess.Restricted = resInt != 0 || sess.MustChangePassword
	sess.CreatedAt = time.Unix(0, createdNs).UTC()
	sess.LastSeenAt = time.Unix(0, lastSeenNs).UTC()
	sess.ExpiresAt = time.Unix(0, expNs).UTC()
	if stepUpNs > 0 {
		t := time.Unix(0, stepUpNs).UTC()
		sess.StepUpAt = &t
	}

	idleMax := time.Duration(s.cfg.Session.Idle)
	if now.After(sess.ExpiresAt) || (idleMax > 0 && now.Sub(sess.LastSeenAt) > idleMax) {
		_ = s.RevokeSession(ctx, sess.ID)
		return Session{}, authz.Principal{}, errs.New(errs.KindUnauthenticated, "session_expired", "session expired")
	}

	if expectedApp != "" && sess.App != expectedApp {
		return Session{}, authz.Principal{}, errs.New(errs.KindForbidden, "app_mismatch", fmt.Sprintf("session belongs to %s, not %s", sess.App, expectedApp))
	}

	if now.Sub(sess.LastSeenAt) >= time.Second {
		flushInterval := 30 * time.Second
		if idleMax > 0 && idleMax/4 < flushInterval {
			flushInterval = idleMax / 4
			if flushInterval < time.Second {
				flushInterval = time.Second
			}
		}
		var shouldFlush bool
		s.lastSeenMu.Lock()
		ent := s.lastSeen[storedID]
		ent.userID = sess.UserID
		if nowNs > ent.ts {
			ent.ts = nowNs
		}
		if ent.flushed == 0 || nowNs-ent.flushed >= flushInterval.Nanoseconds() {
			ent.flushed = nowNs
			shouldFlush = true
		}
		s.lastSeen[storedID] = ent
		s.lastSeenMu.Unlock()
		sess.LastSeenAt = now
		if shouldFlush {
			db := s.db
			baseCtx := context.WithoutCancel(ctx)
			go func(parent context.Context, id string, ts int64) {
				fCtx, cancel := context.WithTimeout(parent, 2*time.Second)
				defer cancel()
				_ = db.Submit(fCtx, sqlite.Unit{
					Flow: "_auth",
					Prio: sqlite.PrioLow,
					Fn: func(ctx context.Context, tx *sql.Tx) error {
						_, err := tx.ExecContext(ctx, `UPDATE sessions SET last_seen_ns = ? WHERE id = ?`, ts, id)
						return err
					},
				})
			}(baseCtx, storedID, nowNs)
		}
	}

	principal, err := s.LoadPrincipal(ctx, sess.UserID, false, nil)
	if err != nil {
		return Session{}, authz.Principal{}, err
	}
	return sess, principal, nil
}

// RotateSession replaces oldID with a freshly generated session token, handle ID, and CSRF token (preserving expiration).
func (s *Service) RotateSession(ctx context.Context, oldID string, mutate func(*Session)) (Session, error) {
	newID, err := generateRandomToken(s.rnd)
	if err != nil {
		return Session{}, err
	}
	newHandleUID, err := s.idg.New()
	if err != nil {
		return Session{}, err
	}
	newHandleID := newHandleUID.String()
	newTokHash := sessionTokenHash(newID)
	oldTokHash := sessionTokenHash(oldID)
	newCSRF, err := generateRandomToken(s.rnd)
	if err != nil {
		return Session{}, err
	}
	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	var rotated Session

	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var storedID string
			var mfaInt, resInt int
			var createdNs, expNs, stepUpNs int64
			err := tx.QueryRowContext(ctx, `
				SELECT id, user_id, app, auth_method, mfa_satisfied, restricted, ip, user_agent, created_at_ns, expires_at_ns, step_up_at_ns
				FROM sessions WHERE token_hash = ? OR (token_hash = '' AND id = ?)
			`, oldTokHash, oldID).Scan(
				&storedID, &rotated.UserID, &rotated.App, &rotated.AuthMethod, &mfaInt, &resInt,
				&rotated.IP, &rotated.UserAgent, &createdNs, &expNs, &stepUpNs,
			)
			if err == sql.ErrNoRows {
				return errs.New(errs.KindNotFound, "session_not_found", "session not found")
			}
			if err != nil {
				return err
			}
			rotated.ID = newID
			rotated.HandleID = newHandleID
			rotated.CSRFToken = newCSRF
			rotated.MFASatisfied = mfaInt != 0
			rotated.Restricted = resInt != 0
			rotated.CreatedAt = time.Unix(0, createdNs).UTC()
			rotated.LastSeenAt = now
			rotated.ExpiresAt = time.Unix(0, expNs).UTC()
			if stepUpNs > 0 {
				t := time.Unix(0, stepUpNs).UTC()
				rotated.StepUpAt = &t
			}
			if mutate != nil {
				mutate(&rotated)
			}
			var newStepUpNs int64
			if rotated.StepUpAt != nil {
				newStepUpNs = rotated.StepUpAt.UTC().UnixNano()
			}

			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, storedID); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `
				INSERT INTO sessions(
					id, handle_id, token_hash, user_id, app, csrf_token, auth_method, mfa_satisfied, restricted,
					ip, user_agent, created_at_ns, last_seen_ns, expires_at_ns, step_up_at_ns
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, newTokHash, newHandleID, newTokHash, rotated.UserID, rotated.App, rotated.CSRFToken, rotated.AuthMethod,
				boolToInt(rotated.MFASatisfied), boolToInt(rotated.Restricted),
				rotated.IP, rotated.UserAgent, createdNs, nowNs, expNs, newStepUpNs)
			return err
		},
	})
	if err != nil {
		return Session{}, err
	}
	return rotated, nil
}

// GetSession returns session metadata by raw session token (or legacy ID) without sliding last_seen_ns.
func (s *Service) GetSession(ctx context.Context, sessionID string) (Session, error) {
	tokHash := sessionTokenHash(sessionID)
	var sess Session
	var storedID, handleID string
	var mfaInt, resInt int
	var cr, ls, ex, stepUpNs int64
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT id, handle_id, user_id, app, csrf_token, auth_method, mfa_satisfied, restricted, ip, user_agent, created_at_ns, last_seen_ns, expires_at_ns, step_up_at_ns
		FROM sessions WHERE token_hash = ? OR (token_hash = '' AND id = ?)
	`, tokHash, sessionID).Scan(&storedID, &handleID, &sess.UserID, &sess.App, &sess.CSRFToken, &sess.AuthMethod, &mfaInt, &resInt, &sess.IP, &sess.UserAgent, &cr, &ls, &ex, &stepUpNs)
	if err == sql.ErrNoRows {
		return Session{}, errs.New(errs.KindNotFound, "session_not_found", "session not found")
	}
	if err != nil {
		return Session{}, err
	}
	if handleID != "" {
		sess.HandleID = handleID
	} else {
		sess.HandleID = storedID
	}
	sess.ID = sessionID
	sess.MFASatisfied = mfaInt != 0
	sess.Restricted = resInt != 0
	sess.CreatedAt = time.Unix(0, cr).UTC()
	sess.LastSeenAt = time.Unix(0, ls).UTC()
	sess.ExpiresAt = time.Unix(0, ex).UTC()
	if stepUpNs > 0 {
		t := time.Unix(0, stepUpNs).UTC()
		sess.StepUpAt = &t
	}
	return sess, nil
}

// GetSessionByHandle returns session metadata for userID matching opaque handleID (never exposes raw token or hash).
func (s *Service) GetSessionByHandle(ctx context.Context, userID, handleID string) (Session, error) {
	var sess Session
	var storedID, storedHandle string
	var mfaInt, resInt int
	var cr, ls, ex, stepUpNs int64
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT id, handle_id, user_id, app, auth_method, mfa_satisfied, restricted, ip, user_agent, created_at_ns, last_seen_ns, expires_at_ns, step_up_at_ns
		FROM sessions WHERE user_id = ? AND (handle_id = ? OR (handle_id = '' AND id = ?))
	`, userID, handleID, handleID).Scan(&storedID, &storedHandle, &sess.UserID, &sess.App, &sess.AuthMethod, &mfaInt, &resInt, &sess.IP, &sess.UserAgent, &cr, &ls, &ex, &stepUpNs)
	if err == sql.ErrNoRows {
		return Session{}, errs.New(errs.KindNotFound, "session_not_found", "session not found")
	}
	if err != nil {
		return Session{}, err
	}
	if storedHandle == "" {
		storedHandle = storedID
	}
	sess.ID = storedHandle
	sess.HandleID = storedHandle
	sess.MFASatisfied = mfaInt != 0
	sess.Restricted = resInt != 0
	sess.CreatedAt = time.Unix(0, cr).UTC()
	sess.LastSeenAt = time.Unix(0, ls).UTC()
	sess.ExpiresAt = time.Unix(0, ex).UTC()
	if stepUpNs > 0 {
		t := time.Unix(0, stepUpNs).UTC()
		sess.StepUpAt = &t
	}
	return sess, nil
}

// ListSessions returns active sessions for userID ordered newest first using opaque handle IDs (never raw cookie tokens).
func (s *Service) ListSessions(ctx context.Context, userID string) ([]Session, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT id, handle_id, user_id, app, auth_method, mfa_satisfied, restricted, ip, user_agent, created_at_ns, last_seen_ns, expires_at_ns, step_up_at_ns
		FROM sessions WHERE user_id = ? ORDER BY created_at_ns DESC
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		var sess Session
		var storedID, handleID string
		var mfaInt, resInt int
		var cr, ls, ex, stepUpNs int64
		if err := rows.Scan(&storedID, &handleID, &sess.UserID, &sess.App, &sess.AuthMethod, &mfaInt, &resInt, &sess.IP, &sess.UserAgent, &cr, &ls, &ex, &stepUpNs); err != nil {
			return nil, err
		}
		if handleID == "" {
			handleID = storedID
		}
		sess.ID = handleID
		sess.HandleID = handleID
		sess.MFASatisfied = mfaInt != 0
		sess.Restricted = resInt != 0
		sess.CreatedAt = time.Unix(0, cr).UTC()
		sess.LastSeenAt = time.Unix(0, ls).UTC()
		sess.ExpiresAt = time.Unix(0, ex).UTC()
		if stepUpNs > 0 {
			t := time.Unix(0, stepUpNs).UTC()
			sess.StepUpAt = &t
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// ListAllActiveSessions returns non-expired sessions across all users ordered by most recent activity.
// Always emits opaque handle IDs rather than raw cookie tokens.
func (s *Service) ListAllActiveSessions(ctx context.Context) ([]SessionWithUser, error) {
	nowNs := s.clk.Now().UTC().UnixNano()
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT s.id, s.handle_id, s.user_id, u.username, s.app, s.auth_method, s.mfa_satisfied, s.restricted,
		       s.ip, s.user_agent, s.created_at_ns, s.last_seen_ns, s.expires_at_ns, s.step_up_at_ns
		FROM sessions s
		JOIN users u ON s.user_id = u.id
		WHERE s.expires_at_ns > ?
		ORDER BY s.last_seen_ns DESC, s.created_at_ns DESC
	`, nowNs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionWithUser
	for rows.Next() {
		var row SessionWithUser
		var storedID, handleID string
		var mfaInt, resInt int
		var cr, ls, ex, stepUpNs int64
		if err := rows.Scan(
			&storedID, &handleID, &row.UserID, &row.Username, &row.App, &row.AuthMethod,
			&mfaInt, &resInt, &row.IP, &row.UserAgent, &cr, &ls, &ex, &stepUpNs,
		); err != nil {
			return nil, err
		}
		if handleID == "" {
			handleID = storedID
		}
		row.ID = handleID
		row.HandleID = handleID
		row.MFASatisfied = mfaInt != 0
		row.Restricted = resInt != 0
		row.CreatedAt = time.Unix(0, cr).UTC()
		row.LastSeenAt = time.Unix(0, ls).UTC()
		row.ExpiresAt = time.Unix(0, ex).UTC()
		if stepUpNs > 0 {
			t := time.Unix(0, stepUpNs).UTC()
			row.StepUpAt = &t
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// RevokeSessionByHandleAny deletes any user's session matching opaque handleID and records an audit event.
// Returns the owning userID so callers can drop SSE connections.
func (s *Service) RevokeSessionByHandleAny(ctx context.Context, handleID, actorID string) (string, error) {
	var ownerID string
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			qErr := tx.QueryRowContext(ctx,
				`SELECT user_id FROM sessions WHERE handle_id = ? OR (handle_id = '' AND id = ?) LIMIT 1`,
				handleID, handleID,
			).Scan(&ownerID)
			if qErr == sql.ErrNoRows {
				return errs.New(errs.KindNotFound, "session_not_found", "session not found")
			}
			if qErr != nil {
				return qErr
			}
			_, err := tx.ExecContext(ctx,
				`DELETE FROM sessions WHERE handle_id = ? OR (handle_id = '' AND id = ?)`,
				handleID, handleID,
			)
			return err
		},
	})
	if err != nil {
		return "", err
	}
	if err := s.recordSync(ctx, audit.NewUserRoleEvent("user", actorOrSystem(actorID), actorOrSystem(actorID), "", "", "auth.session_revoke", "user", ownerID, audit.OutcomeSuccess, map[string]any{"session_handle": handleID})); err != nil {
		return ownerID, err
	}
	return ownerID, nil
}

// RevokeSession deletes a single session by raw session token (or legacy ID).
func (s *Service) RevokeSession(ctx context.Context, sessionID string) error {
	tokHash := sessionTokenHash(sessionID)
	s.lastSeenMu.Lock()
	delete(s.lastSeen, tokHash)
	delete(s.lastSeen, sessionID)
	s.lastSeenMu.Unlock()
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ? OR (token_hash = '' AND id = ?)`, tokHash, sessionID)
			return err
		},
	})
}

// RevokeSessionByHandle deletes a single session owned by userID matching opaque handleID.
func (s *Service) RevokeSessionByHandle(ctx context.Context, userID, handleID string) error {
	var deleted bool
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND (handle_id = ? OR (handle_id = '' AND id = ?))`, userID, handleID, handleID)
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
		return errs.New(errs.KindNotFound, "session_not_found", "session not found")
	}
	return nil
}

// RevokeAllSessions immediately deletes all sessions AND revokes all API tokens for userID (offboarding).
func (s *Service) RevokeAllSessions(ctx context.Context, userID, actorID string) error {
	nowNs := s.clk.Now().UnixNano()
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked_at_ns = ? WHERE user_id = ? AND revoked_at_ns = 0`, nowNs, userID)
			return err
		},
	})
	if err != nil {
		return err
	}
	s.pruneLastSeenByUser(userID)
	return s.recordSync(ctx, audit.NewUserRoleEvent("user", actorOrSystem(actorID), actorOrSystem(actorID), "", "", "session.revoke_all", "user", userID, audit.OutcomeSuccess, nil))
}

func (s *Service) pruneLastSeenByUser(userID string) {
	if s == nil || userID == "" {
		return
	}
	s.lastSeenMu.Lock()
	for k, ent := range s.lastSeen {
		if ent.userID == userID {
			delete(s.lastSeen, k)
		}
	}
	s.lastSeenMu.Unlock()
}

// CreateAPIToken mints a scoped lmn_<id>_<secret> API token and persists sha256(secret).
func (s *Service) CreateAPIToken(ctx context.Context, in CreateTokenInput) (CreateTokenResult, error) {
	if strings.TrimSpace(in.Name) == "" {
		return CreateTokenResult{}, errs.Validation("token name must not be empty", errs.FieldError{
			Pointer: "/name", Code: "required", Message: "name must not be empty",
		})
	}
	if err := ValidateTokenScopes(in.Scopes); err != nil {
		return CreateTokenResult{}, err
	}
	if err := ValidateCIDRs(in.IPAllow); err != nil {
		return CreateTokenResult{}, err
	}
	u, _, _, err := s.lookupUser(ctx, "id = ?", in.UserID)
	if err != nil {
		return CreateTokenResult{}, err
	}
	if u.Status != StatusActive {
		return CreateTokenResult{}, errs.New(errs.KindConflict, "user_disabled", "cannot create token for disabled user")
	}

	ttlDays := in.TTLDays
	var expiresAt *time.Time
	var expNs int64
	now := s.clk.Now().UTC()
	if ttlDays < 0 {
		if !in.NeverOK {
			return CreateTokenResult{}, errs.New(errs.KindForbidden, "never_expiring_forbidden", "non-expiring tokens require administrator approval")
		}
	} else {
		if ttlDays == 0 {
			ttlDays = s.cfg.Token.DefaultDays
		}
		if s.cfg.Token.MaxDays > 0 && ttlDays > s.cfg.Token.MaxDays {
			return CreateTokenResult{}, errs.Validation("token TTL exceeds maximum allowed days", errs.FieldError{
				Pointer: "/ttl_days", Code: "out_of_range", Message: fmt.Sprintf("ttl_days must be <= %d", s.cfg.Token.MaxDays),
			})
		}
		exp := now.Add(time.Duration(ttlDays) * 24 * time.Hour)
		expiresAt = &exp
		expNs = exp.UnixNano()
	}

	id, secret, plaintext, secretHash, err := generateAPITokenMaterial(s.rnd)
	if err != nil {
		return CreateTokenResult{}, err
	}
	defer secrets.ZeroBytes(secret)

	scopesJSON, err := json.Marshal(in.Scopes)
	if err != nil {
		return CreateTokenResult{}, err
	}
	ipAllow := in.IPAllow
	if ipAllow == nil {
		ipAllow = []string{}
	}
	ipJSON, err := json.Marshal(ipAllow)
	if err != nil {
		return CreateTokenResult{}, err
	}

	nowNs := now.UnixNano()
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO api_tokens(
					id, user_id, name, secret_hash, scopes_json, ip_allow_json,
					expires_at_ns, last_used_ns, revoked_at_ns, created_at_ns, created_by
				) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?)
			`, id, in.UserID, in.Name, secretHash, string(scopesJSON), string(ipJSON), expNs, nowNs, in.CreatedBy)
			return err
		},
	})
	if err != nil {
		return CreateTokenResult{}, err
	}

	tok := APIToken{
		ID:        id,
		UserID:    in.UserID,
		Name:      in.Name,
		Scopes:    append([]authz.Perm(nil), in.Scopes...),
		IPAllow:   append([]string(nil), ipAllow...),
		ExpiresAt: expiresAt,
		CreatedAt: now,
		CreatedBy: in.CreatedBy,
	}
	if err := s.recordSync(ctx, audit.NewUserRoleEvent("user", actorOrSystem(in.CreatedBy), actorOrSystem(in.CreatedBy), "", "", "token.create", "api_token", id, audit.OutcomeSuccess, map[string]any{"never_expires": expiresAt == nil})); err != nil {
		return CreateTokenResult{}, err
	}
	return CreateTokenResult{Token: tok, Plaintext: plaintext}, nil
}

// AuthenticateAPIToken validates Authorization: Bearer lmn_... against hashed token state, expiry, IP allow-list, and active user status.
func (s *Service) AuthenticateAPIToken(ctx context.Context, bearerHeader, remoteIP string) (APIToken, authz.Principal, error) {
	id, secret, err := ParseBearerHeader(bearerHeader)
	if err != nil {
		return APIToken{}, authz.Principal{}, err
	}
	defer secrets.ZeroBytes(secret)

	var tok APIToken
	var storedHash []byte
	var scopesJSON, ipJSON string
	var expNs, lastUsedNs, revNs, createdNs int64
	var userStatus string
	err = s.db.Reader().QueryRowContext(ctx, `
		SELECT t.id, t.user_id, t.name, t.secret_hash, t.scopes_json, t.ip_allow_json,
		       t.expires_at_ns, t.last_used_ns, t.revoked_at_ns, t.created_at_ns, t.created_by,
		       u.status
		FROM api_tokens t
		JOIN users u ON u.id = t.user_id
		WHERE t.id = ?
	`, id).Scan(
		&tok.ID, &tok.UserID, &tok.Name, &storedHash, &scopesJSON, &ipJSON,
		&expNs, &lastUsedNs, &revNs, &createdNs, &tok.CreatedBy, &userStatus,
	)
	if err == sql.ErrNoRows || revNs != 0 || userStatus != StatusActive {
		return APIToken{}, authz.Principal{}, errs.New(errs.KindUnauthenticated, "invalid_token", "invalid or revoked API token")
	}
	if err != nil {
		return APIToken{}, authz.Principal{}, errs.Wrap(errs.KindInternal, "token_lookup_failed", "query api token", err)
	}

	gotHash := sha256.Sum256(secret)
	if !secrets.Equal(gotHash[:], storedHash) {
		return APIToken{}, authz.Principal{}, errs.New(errs.KindUnauthenticated, "invalid_token", "invalid or revoked API token")
	}

	now := s.clk.Now().UTC()
	if expNs > 0 {
		exp := time.Unix(0, expNs).UTC()
		tok.ExpiresAt = &exp
		if now.After(exp) {
			return APIToken{}, authz.Principal{}, errs.New(errs.KindUnauthenticated, "token_expired", "API token expired")
		}
	}
	if err := json.Unmarshal([]byte(scopesJSON), &tok.Scopes); err != nil {
		return APIToken{}, authz.Principal{}, errs.Wrap(errs.KindInternal, "token_decode_failed", "decode token scopes", err)
	}
	if err := json.Unmarshal([]byte(ipJSON), &tok.IPAllow); err != nil {
		return APIToken{}, authz.Principal{}, errs.Wrap(errs.KindInternal, "token_decode_failed", "decode token ip allow-list", err)
	}
	if !CheckIPAllowList(remoteIP, tok.IPAllow) {
		return APIToken{}, authz.Principal{}, errs.New(errs.KindForbidden, "ip_not_allowed", "client IP is not allowed for this API token")
	}

	tok.CreatedAt = time.Unix(0, createdNs).UTC()
	if lastUsedNs > 0 {
		lu := time.Unix(0, lastUsedNs).UTC()
		tok.LastUsedAt = &lu
	}

	// Throttle last_used_ns updates to at most once per minute (api.md §3.4).
	if lastUsedNs == 0 || now.Sub(time.Unix(0, lastUsedNs).UTC()) >= lastUsedThrottle {
		nowNs := now.UnixNano()
		_ = s.db.Submit(ctx, sqlite.Unit{
			Flow: "_auth",
			Prio: sqlite.PrioLow,
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `UPDATE api_tokens SET last_used_ns = ? WHERE id = ?`, nowNs, tok.ID)
				return err
			},
		})
		t := now
		tok.LastUsedAt = &t
	}

	principal, err := s.LoadPrincipal(ctx, tok.UserID, true, tok.Scopes)
	if err != nil {
		return APIToken{}, authz.Principal{}, err
	}
	return tok, principal, nil
}

// RevokeAPIToken immediately marks tokenID revoked.
func (s *Service) RevokeAPIToken(ctx context.Context, tokenID, actorID string) error {
	nowNs := s.clk.Now().UnixNano()
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `UPDATE api_tokens SET revoked_at_ns = ? WHERE id = ? AND revoked_at_ns = 0`, nowNs, tokenID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errs.New(errs.KindNotFound, "token_not_found", "API token not found or already revoked")
			}
			return nil
		},
	})
	if err != nil {
		return err
	}
	return s.recordSync(ctx, audit.NewUserRoleEvent("user", actorOrSystem(actorID), actorOrSystem(actorID), "", "", "token.revoke", "api_token", tokenID, audit.OutcomeSuccess, nil))
}

// GetAPIToken returns API token metadata by ID (without secret hash).
func (s *Service) GetAPIToken(ctx context.Context, tokenID string) (APIToken, error) {
	var tok APIToken
	var scopesJSON, ipJSON string
	var expNs, lastNs, revNs, crNs int64
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT id, user_id, name, scopes_json, ip_allow_json, expires_at_ns, last_used_ns, revoked_at_ns, created_at_ns, created_by
		FROM api_tokens WHERE id = ?
	`, tokenID).Scan(&tok.ID, &tok.UserID, &tok.Name, &scopesJSON, &ipJSON, &expNs, &lastNs, &revNs, &crNs, &tok.CreatedBy)
	if err == sql.ErrNoRows {
		return APIToken{}, errs.New(errs.KindNotFound, "token_not_found", "API token not found")
	}
	if err != nil {
		return APIToken{}, err
	}
	_ = json.Unmarshal([]byte(scopesJSON), &tok.Scopes)
	_ = json.Unmarshal([]byte(ipJSON), &tok.IPAllow)
	tok.CreatedAt = time.Unix(0, crNs).UTC()
	if expNs > 0 {
		t := time.Unix(0, expNs).UTC()
		tok.ExpiresAt = &t
	}
	if lastNs > 0 {
		t := time.Unix(0, lastNs).UTC()
		tok.LastUsedAt = &t
	}
	if revNs > 0 {
		t := time.Unix(0, revNs).UTC()
		tok.RevokedAt = &t
	}
	return tok, nil
}

// ListAPITokens lists API tokens owned by userID (all tokens if userID == "").
func (s *Service) ListAPITokens(ctx context.Context, userID string) ([]APIToken, error) {
	q := `SELECT id, user_id, name, scopes_json, ip_allow_json, expires_at_ns, last_used_ns, revoked_at_ns, created_at_ns, created_by FROM api_tokens`
	var args []any
	if userID != "" {
		q += ` WHERE user_id = ?`
		args = append(args, userID)
	}
	q += ` ORDER BY created_at_ns DESC`
	rows, err := s.db.Reader().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var tok APIToken
		var scopesJSON, ipJSON string
		var expNs, lastNs, revNs, crNs int64
		if err := rows.Scan(&tok.ID, &tok.UserID, &tok.Name, &scopesJSON, &ipJSON, &expNs, &lastNs, &revNs, &crNs, &tok.CreatedBy); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(scopesJSON), &tok.Scopes)
		_ = json.Unmarshal([]byte(ipJSON), &tok.IPAllow)
		tok.CreatedAt = time.Unix(0, crNs).UTC()
		if expNs > 0 {
			t := time.Unix(0, expNs).UTC()
			tok.ExpiresAt = &t
		}
		if lastNs > 0 {
			t := time.Unix(0, lastNs).UTC()
			tok.LastUsedAt = &t
		}
		if revNs > 0 {
			t := time.Unix(0, revNs).UTC()
			tok.RevokedAt = &t
		}
		out = append(out, tok)
	}
	return out, rows.Err()
}

// LoadPrincipal loads a Principal with current role bindings from SQLite for authz evaluation.
func (s *Service) LoadPrincipal(ctx context.Context, userID string, isToken bool, tokenScopes []authz.Perm) (authz.Principal, error) {
	u, _, _, err := s.lookupUser(ctx, "id = ?", userID)
	if err != nil {
		return authz.Principal{}, err
	}
	var bindings []authz.Binding
	if s.authz != nil {
		bindings, err = s.authz.ListBindings(ctx, u.ID)
		if err != nil {
			return authz.Principal{}, err
		}
	}
	return authz.Principal{
		ID:          u.ID,
		Name:        u.Username,
		Type:        u.PrincipalType,
		Bindings:    bindings,
		IsToken:     isToken,
		TokenScopes: append([]authz.Perm(nil), tokenScopes...),
	}, nil
}

func (s *Service) lookupUser(ctx context.Context, where string, args ...any) (User, string, int64, error) {
	var u User
	var pwHash string
	var lastStep int64
	var mustChg, mfaInt int
	var lockNs, crNs, upNs, lastLoginNs int64

	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT id, username, principal_type, auth_source, external_id, password_hash,
		       status, must_change_password, mfa_enabled, mfa_totp_last_step,
		       failed_attempts, locked_until_ns, created_at_ns, updated_at_ns, last_login_ns
		FROM users WHERE `+where, args...).Scan(
		&u.ID, &u.Username, &u.PrincipalType, &u.AuthSource, &u.ExternalID, &pwHash,
		&u.Status, &mustChg, &mfaInt, &lastStep,
		&u.FailedAttempts, &lockNs, &crNs, &upNs, &lastLoginNs,
	)
	if err == sql.ErrNoRows {
		return User{}, "", 0, errs.New(errs.KindNotFound, "user_not_found", "user not found")
	}
	if err != nil {
		return User{}, "", 0, errs.Wrap(errs.KindInternal, "user_lookup_failed", "query user", err)
	}
	u.MustChangePassword = mustChg != 0
	u.MFAEnabled = mfaInt != 0
	u.CreatedAt = time.Unix(0, crNs).UTC()
	u.UpdatedAt = time.Unix(0, upNs).UTC()
	if lockNs > 0 {
		t := time.Unix(0, lockNs).UTC()
		u.LockedUntil = &t
	}
	if lastLoginNs > 0 {
		t := time.Unix(0, lastLoginNs).UTC()
		u.LastLoginAt = &t
	}
	return u, pwHash, lastStep, nil
}

func (s *Service) verifyUserTOTP(ctx context.Context, userID, code string, now time.Time, lastStep int64) (int64, bool, error) {
	return s.verifyUserTOTPColumn(ctx, "mfa_secret_enc", userID, code, now, lastStep)
}

func (s *Service) verifyUserTOTPPending(ctx context.Context, userID, code string, now time.Time, lastStep int64) (int64, bool, error) {
	return s.verifyUserTOTPColumn(ctx, "mfa_pending_secret_enc", userID, code, now, lastStep)
}

func (s *Service) verifyUserTOTPColumn(ctx context.Context, col, userID, code string, now time.Time, lastStep int64) (int64, bool, error) {
	if s.keyRing == nil {
		return 0, false, errs.New(errs.KindInternal, "missing_keyring", "secret keyring is required for TOTP verification")
	}
	var rawEnc []byte
	if err := s.db.Reader().QueryRowContext(ctx, `SELECT `+col+` FROM users WHERE id = ?`, userID).Scan(&rawEnc); err != nil {
		return 0, false, err
	}
	if len(rawEnc) == 0 {
		return 0, false, nil
	}
	var env secrets.Envelope
	if err := json.Unmarshal(rawEnc, &env); err != nil {
		return 0, false, err
	}
	plain, err := secrets.Decrypt(totpSecretName(userID), env, s.keyRing)
	if err != nil {
		return 0, false, err
	}
	defer secrets.ZeroBytes(plain)
	return VerifyTOTP(string(plain), code, now, "SHA1", totpDefaultPeriod, lastStep)
}

func (s *Service) consumeRecoveryCode(ctx context.Context, userID, code string, nowNs int64) (bool, error) {
	normalized := NormalizeRecoveryCode(code)
	if normalized == "" {
		return false, nil
	}
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT id, code_hash FROM user_recovery_codes WHERE user_id = ? AND used_at_ns = 0
	`, userID)
	if err != nil {
		return false, err
	}
	type rcRow struct {
		id   string
		hash string
	}
	var candidates []rcRow
	for rows.Next() {
		var r rcRow
		if err := rows.Scan(&r.id, &r.hash); err != nil {
			_ = rows.Close()
			return false, err
		}
		candidates = append(candidates, r)
	}
	_ = rows.Close()

	for _, c := range candidates {
		ok, err := VerifyPassword(normalized, c.hash)
		if err != nil || !ok {
			continue
		}
		var consumed bool
		err = s.db.Submit(ctx, sqlite.Unit{
			Flow: "_auth",
			Prio: sqlite.PrioHigh,
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				res, err := tx.ExecContext(ctx, `
					UPDATE user_recovery_codes SET used_at_ns = ? WHERE id = ? AND used_at_ns = 0
				`, nowNs, c.id)
				if err != nil {
					return err
				}
				n, _ := res.RowsAffected()
				consumed = n == 1
				return nil
			},
		})
		return consumed, err
	}
	return false, nil
}

func (s *Service) recordFailedAttempt(ctx context.Context, userID string, nextCount int, now time.Time) {
	threshold := s.cfg.Lockout.Threshold
	if threshold <= 0 {
		threshold = 5
	}
	maxDelay := time.Duration(s.cfg.Lockout.MaxDelay)
	if maxDelay <= 0 {
		maxDelay = 15 * time.Minute
	}
	var lockedUntilNs int64
	if nextCount >= threshold {
		shift := nextCount - threshold
		if shift > 10 {
			shift = 10
		}
		delay := (30 * time.Second) << shift
		if delay > maxDelay {
			delay = maxDelay
		}
		lockedUntilNs = now.Add(delay).UnixNano()
	}
	nowNs := now.UnixNano()
	_ = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				UPDATE users SET failed_attempts = ?, locked_until_ns = ?, updated_at_ns = ? WHERE id = ?
			`, nextCount, lockedUntilNs, nowNs, userID)
			return err
		},
	})
}

func (s *Service) finalizeLoginState(ctx context.Context, userID string, totpStep, nowNs int64) error {
	return s.finalizeLoginStateWithHash(ctx, userID, totpStep, "", nowNs)
}

func (s *Service) finalizeLoginStateWithHash(ctx context.Context, userID string, totpStep int64, upgradedHash string, nowNs int64) error {
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if totpStep > 0 {
				var (
					res sql.Result
					err error
				)
				if upgradedHash != "" {
					res, err = tx.ExecContext(ctx, `
						UPDATE users
						SET password_hash = ?, failed_attempts = 0, locked_until_ns = 0,
						    mfa_totp_last_step = ?, last_login_ns = ?, updated_at_ns = ?
						WHERE id = ? AND mfa_totp_last_step < ?
					`, upgradedHash, totpStep, nowNs, nowNs, userID, totpStep)
				} else {
					res, err = tx.ExecContext(ctx, `
						UPDATE users
						SET failed_attempts = 0, locked_until_ns = 0,
						    mfa_totp_last_step = ?, last_login_ns = ?, updated_at_ns = ?
						WHERE id = ? AND mfa_totp_last_step < ?
					`, totpStep, nowNs, nowNs, userID, totpStep)
				}
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n != 1 {
					return errs.New(errs.KindUnauthenticated, "invalid_credentials", "TOTP code already used")
				}
				return nil
			}
			if upgradedHash != "" {
				_, err := tx.ExecContext(ctx, `
					UPDATE users
					SET password_hash = ?, failed_attempts = 0, locked_until_ns = 0,
					    last_login_ns = ?, updated_at_ns = ?
					WHERE id = ?
				`, upgradedHash, nowNs, nowNs, userID)
				return err
			}
			_, err := tx.ExecContext(ctx, `
				UPDATE users
				SET failed_attempts = 0, locked_until_ns = 0,
				    last_login_ns = ?, updated_at_ns = ?
				WHERE id = ?
			`, nowNs, nowNs, userID)
			return err
		},
	})
}

func (s *Service) checkAppAccess(ctx context.Context, userID, app string) error {
	if s.authz == nil {
		return nil
	}
	roles, err := s.authz.ListRoles(ctx)
	if err != nil {
		return err
	}
	eval, err := authz.NewEvaluator(roles, authz.PolicyConfig{})
	if err != nil {
		return err
	}
	bindings, err := s.authz.ListBindings(ctx, userID)
	if err != nil {
		return err
	}
	if len(bindings) == 0 {
		return errs.New(errs.KindForbidden, "missing_gui_permission", "principal has no assigned roles")
	}
	p := authz.Principal{ID: userID, Type: PrincipalTypeUser, Bindings: bindings}
	wantPerm := authz.PermGUIDesigner
	if app == AppViewer {
		wantPerm = authz.PermGUIViewer
	}
	if !eval.HoldsPermission(p, wantPerm) {
		return errs.New(errs.KindForbidden, "missing_gui_permission", fmt.Sprintf("missing %s permission", wantPerm))
	}
	return nil
}

func (s *Service) mfaRequiredForUser(ctx context.Context, userID string) bool {
	switch s.mfaMode {
	case "required":
		return true
	case "required_for_roles":
		if s.authz == nil || len(s.requiredMFARoles) == 0 {
			return false
		}
		bindings, err := s.authz.ListBindings(ctx, userID)
		if err != nil {
			return false
		}
		for _, b := range bindings {
			if _, ok := s.requiredMFARoles[b.RoleName]; ok {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func (s *Service) hasActiveAdmin(ctx context.Context) (bool, error) {
	var cnt int
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT COUNT(*) FROM role_bindings rb
		JOIN users u ON u.id = rb.principal_id
		WHERE rb.role_name = 'admin' AND rb.scope_kind = 'global' AND u.status = 'active'
	`).Scan(&cnt)
	if err != nil {
		return false, err
	}
	return cnt > 0, nil
}

func hasActiveAdminTx(ctx context.Context, tx *sql.Tx) (bool, error) {
	var cnt int
	err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM role_bindings rb
		JOIN users u ON u.id = rb.principal_id
		WHERE rb.role_name = 'admin' AND rb.scope_kind = 'global' AND u.status = 'active'
	`).Scan(&cnt)
	if err != nil {
		return false, err
	}
	return cnt > 0, nil
}

func ensureAdminRoleTx(ctx context.Context, tx *sql.Tx, nowNs int64) error {
	adminRole := authz.BuiltInRoles()["admin"]
	permsJSON, err := json.Marshal(adminRole.Permissions)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO roles(name, description, built_in, permissions_json, revision, created_at_ns, updated_at_ns)
		VALUES('admin', ?, 1, ?, 1, ?, ?)
		ON CONFLICT(name) DO NOTHING
	`, adminRole.Description, string(permsJSON), nowNs, nowNs)
	return err
}

func (s *Service) recordSync(ctx context.Context, ev audit.Event) error {
	if s.audit == nil {
		return nil
	}
	_, err := s.audit.RecordSync(ctx, ev)
	return err
}

func (s *Service) recordLoginAudit(ctx context.Context, userID, username, ip, reqID string, outcome audit.Outcome, reason string) error {
	if s.audit == nil {
		return nil
	}
	actorID := userID
	if actorID == "" {
		actorID = "unknown"
	}
	ev := audit.NewAuthEvent("user", actorID, username, normalizeIP(ip), reqID, "auth.login", outcome, map[string]any{
		"reason": reason,
	})
	_, err := s.audit.RecordSync(ctx, ev)
	return err
}

func scanUserRow(rows *sql.Rows) (User, error) {
	var u User
	var mustChg, mfaInt int
	var lockNs, crNs, upNs, lastLoginNs int64
	if err := rows.Scan(
		&u.ID, &u.Username, &u.PrincipalType, &u.AuthSource, &u.ExternalID, &u.Status,
		&mustChg, &mfaInt, &u.FailedAttempts, &lockNs, &crNs, &upNs, &lastLoginNs,
	); err != nil {
		return User{}, err
	}
	u.MustChangePassword = mustChg != 0
	u.MFAEnabled = mfaInt != 0
	u.CreatedAt = time.Unix(0, crNs).UTC()
	u.UpdatedAt = time.Unix(0, upNs).UTC()
	if lockNs > 0 {
		t := time.Unix(0, lockNs).UTC()
		u.LockedUntil = &t
	}
	if lastLoginNs > 0 {
		t := time.Unix(0, lastLoginNs).UTC()
		u.LastLoginAt = &t
	}
	return u, nil
}

func normalizeAuthConfig(cfg config.AuthConfig) config.AuthConfig {
	def := config.DefaultEngineConfig().Auth
	if cfg.Password.MinLength <= 0 {
		cfg.Password.MinLength = def.Password.MinLength
	}
	if cfg.Lockout.Threshold <= 0 {
		cfg.Lockout.Threshold = def.Lockout.Threshold
	}
	if cfg.Lockout.MaxDelay <= 0 {
		cfg.Lockout.MaxDelay = def.Lockout.MaxDelay
	}
	if cfg.Session.Idle <= 0 {
		cfg.Session.Idle = def.Session.Idle
	}
	if cfg.Session.Absolute <= 0 {
		cfg.Session.Absolute = def.Session.Absolute
	}
	if cfg.Session.MaxPerUser <= 0 {
		cfg.Session.MaxPerUser = def.Session.MaxPerUser
	}
	if cfg.Token.DefaultDays <= 0 {
		cfg.Token.DefaultDays = def.Token.DefaultDays
	}
	if cfg.Token.MaxDays <= 0 {
		cfg.Token.MaxDays = def.Token.MaxDays
	}
	if cfg.MFA == "" {
		cfg.MFA = def.MFA
	}
	if cfg.WebAuthn.RPDisplayName == "" {
		cfg.WebAuthn.RPDisplayName = def.WebAuthn.RPDisplayName
	}
	if cfg.WebAuthn.RPID == "" {
		cfg.WebAuthn.RPID = def.WebAuthn.RPID
	}
	if cfg.WebAuthn.UserVerification == "" {
		cfg.WebAuthn.UserVerification = def.WebAuthn.UserVerification
	}
	if cfg.WebAuthn.StepUpTTL <= 0 {
		cfg.WebAuthn.StepUpTTL = def.WebAuthn.StepUpTTL
	}
	return cfg
}

func parseMFAMode(raw string) (string, []string) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "required_for_roles:") {
		rest := strings.TrimPrefix(s, "required_for_roles:")
		var roles []string
		for _, r := range strings.Split(rest, ",") {
			if t := strings.TrimSpace(r); t != "" {
				roles = append(roles, t)
			}
		}
		return "required_for_roles", roles
	}
	return strings.ToLower(s), nil
}

func totpSecretName(userID string) string {
	return "mfa.totp." + userID
}

func normalizeIP(ip string) string {
	if addr, ok := parseRemoteAddr(ip); ok {
		return addr.String()
	}
	return strings.TrimSpace(ip)
}

func actorOrSystem(actorID string) string {
	if strings.TrimSpace(actorID) == "" {
		return "system"
	}
	return actorID
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
