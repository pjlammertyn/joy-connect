// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/ops"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
)

// AuthRouteDeps configures dependencies for WP0.11 auth, self-service, user, role, token, and approval routes.
type AuthRouteDeps struct {
	Auth            *auth.Service
	Authz           *authz.Evaluator
	AuthzStore      *authz.Store
	Audit           *audit.Store
	SSE             *SSEHub
	Clock           clock.Clock
	TrustedProxies  []string
	TrustedBFFCerts []string
	DefaultApp      string
	TOTPIssuer      string
	OIDC            auth.OIDCProvider
	OIDCConfig      config.OIDCConfig
	KeyRing         *secrets.KeyRing
	Approvals       *ops.ApprovalStore
}

// BootstrapRequest initializes the first global administrator using the startup setup token.
type BootstrapRequest struct {
	SetupToken string `json:"setup_token"`
	Username   string `json:"username"`
	Password   string `json:"password"`
}

// LoginRequest authenticates a local user with optional second-factor TOTP or recovery code.
type LoginRequest struct {
	Username     string `json:"username"`
	Password     string `json:"password"`
	TOTPCode     string `json:"totp_code,omitempty"`
	RecoveryCode string `json:"recovery_code,omitempty"`
}

// LoginResponse reports login state (either MFARequired challenge or active session + CSRF token).
// SessionID is intentionally never populated in HTTP JSON responses to protect HttpOnly session cookies (C-2).
type LoginResponse struct {
	User                   auth.User `json:"user"`
	SessionID              string    `json:"session_id,omitempty"`
	CSRFToken              string    `json:"csrf_token,omitempty"`
	App                    string    `json:"app,omitempty"`
	MFARequired            bool      `json:"mfa_required,omitempty"`
	Restricted             bool      `json:"restricted,omitempty"`
	PasswordChangeRequired bool      `json:"password_change_required,omitempty"`
	Permissions            []string  `json:"permissions,omitempty"`
}

// ReauthRequest carries an optional current password for sensitive self-service MFA/WebAuthn changes.
type ReauthRequest struct {
	CurrentPassword string `json:"current_password,omitempty"`
}

// MeResponse describes the authenticated principal and effective permissions.
type MeResponse struct {
	User             *auth.User      `json:"user,omitempty"`
	PrincipalID      string          `json:"principal_id"`
	Username         string          `json:"username"`
	Type             string          `json:"principal_type"`
	AuthMethod       string          `json:"auth_method"`
	Restricted       bool            `json:"restricted"`
	CSRFToken        string          `json:"csrf_token,omitempty"`
	Bindings         []authz.Binding `json:"bindings,omitempty"`
	Permissions      []string        `json:"permissions"`
	LocalAuthEnabled bool            `json:"local_auth_enabled"`
	OIDCEnabled      bool            `json:"oidc_enabled,omitempty"`
	LDAPEnabled      bool            `json:"ldap_enabled,omitempty"`
}

var sessionHistoryActions = []string{
	"auth.login",
	"auth.logout",
	"auth.session_revoke",
	"session.revoke_all",
	"auth.webauthn.login",
	"auth.oidc.login",
	"auth.ldap.login",
	"auth.bootstrap",
	"auth.password_change",
	"user.revoke_sessions",
	"user.revoke_all",
}

// SessionHistoryEntry represents an authentication or session lifecycle audit event.
type SessionHistoryEntry struct {
	ID             int64          `json:"id"`
	Timestamp      time.Time      `json:"timestamp"`
	ActorID        string         `json:"actor_id"`
	ActorName      string         `json:"actor_name"`
	Action         string         `json:"action"`
	Outcome        string         `json:"outcome"`
	IP             string         `json:"ip,omitempty"`
	UserAgentClass string         `json:"user_agent_class,omitempty"`
	Detail         map[string]any `json:"detail,omitempty"`
}

// SessionHistoryResponse wraps session lifecycle history entries.
type SessionHistoryResponse struct {
	Items  []SessionHistoryEntry `json:"items"`
	Total  int64                 `json:"total"`
	Limit  int                   `json:"limit"`
	Offset int                   `json:"offset"`
}

func parseSessionHistoryFilter(r *http.Request, defaultLimit int, actorID string) (audit.QueryFilter, error) {
	q := r.URL.Query()
	limit := defaultLimit
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 || n > 500 {
			return audit.QueryFilter{}, errs.New(errs.KindBadRequest, "invalid_limit", "limit must be between 1 and 500")
		}
		limit = n
	}
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return audit.QueryFilter{}, errs.New(errs.KindBadRequest, "invalid_offset", "offset must be a non-negative integer")
		}
		offset = n
	}
	sortBy := strings.TrimSpace(q.Get("sort_by"))
	if sortBy == "" {
		sortBy = "ts_ns"
	}
	sortDir := strings.TrimSpace(q.Get("sort_dir"))
	if sortDir == "" {
		sortDir = "desc"
	}
	return audit.QueryFilter{
		ActorID:     actorID,
		Actions:     sessionHistoryActions,
		Search:      strings.TrimSpace(q.Get("q")),
		SortBy:      sortBy,
		SortDir:     sortDir,
		NewestFirst: true,
		Limit:       limit,
		Offset:      offset,
	}, nil
}

func sessionHistoryFromAudit(recs []audit.Record) []SessionHistoryEntry {
	items := make([]SessionHistoryEntry, 0, len(recs))
	for _, rec := range recs {
		var detail map[string]any
		if strings.TrimSpace(rec.DetailJSON) != "" && rec.DetailJSON != "{}" {
			_ = json.Unmarshal([]byte(rec.DetailJSON), &detail)
		}
		items = append(items, SessionHistoryEntry{
			ID:             rec.ID,
			Timestamp:      time.Unix(0, rec.TsNs).UTC(),
			ActorID:        rec.ActorID,
			ActorName:      rec.ActorName,
			Action:         rec.Action,
			Outcome:        string(rec.Outcome),
			IP:             rec.IP,
			UserAgentClass: rec.UserAgentClass,
			Detail:         detail,
		})
	}
	return items
}

// ChangePasswordRequest changes the caller's own password.
type ChangePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// ChangePasswordResponse returns the rotated CSRF token when authenticated by cookie session.
type ChangePasswordResponse struct {
	CSRFToken string `json:"csrf_token,omitempty"`
}

// SessionView omits sensitive session internals when listing active sessions.
type SessionView struct {
	ID           string    `json:"id"`
	App          string    `json:"app"`
	AuthMethod   string    `json:"auth_method"`
	MFASatisfied bool      `json:"mfa_satisfied"`
	Restricted   bool      `json:"restricted"`
	IP           string    `json:"ip,omitempty"`
	UserAgent    string    `json:"user_agent,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	LastSeenAt   time.Time `json:"last_seen_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Current      bool      `json:"current"`
}

// SessionsListResponse lists active sessions for the current user.
type SessionsListResponse struct {
	Items []SessionView `json:"items"`
}

// TOTPEnrollResponse returns the one-time secret and otpauth URI during TOTP setup.
type TOTPEnrollResponse struct {
	Secret     string `json:"secret"`
	OtpauthURI string `json:"otpauth_uri"`
}

// TOTPConfirmRequest submits a live TOTP verification code to activate MFA.
type TOTPConfirmRequest struct {
	Code string `json:"code"`
}

// RecoveryCodesResponse returns single-use plaintext recovery codes once upon generation/rotation.
type RecoveryCodesResponse struct {
	RecoveryCodes []string `json:"recovery_codes"`
	CSRFToken     string   `json:"csrf_token,omitempty"`
}

// CreateTokenRequest requests a scoped API token.
type CreateTokenRequest struct {
	UserID  string   `json:"user_id,omitempty"`
	Name    string   `json:"name"`
	Scopes  []string `json:"scopes"`
	IPAllow []string `json:"ip_allow,omitempty"`
	TTLDays int      `json:"ttl_days,omitempty"`
	NeverOK bool     `json:"never_expires_ack,omitempty"`
}

// CreateTokenResponse wraps token metadata alongside the one-time plaintext secret.
type CreateTokenResponse struct {
	Token      auth.APIToken `json:"token"`
	TokenValue string        `json:"token_value"`
}

// TokenListResponse wraps persisted API token metadata records.
type TokenListResponse struct {
	Items []auth.APIToken `json:"items"`
}

// RegisterAuthRoutes registers authentication, self-service, user/role/token admin, SSE, and approval routes.
func RegisterAuthRoutes(reg *Registry, deps AuthRouteDeps) error {
	if reg == nil {
		return errs.New(errs.KindValidation, "nil_route_registry", "route registry must not be nil")
	}
	if deps.Clock == nil {
		deps.Clock = clock.Real()
	}
	if strings.TrimSpace(deps.DefaultApp) == "" {
		deps.DefaultApp = auth.AppDesigner
	}
	if strings.TrimSpace(deps.TOTPIssuer) == "" {
		deps.TOTPIssuer = "Joy Connect"
	}
	trustedPrefixes := parseTrustedPrefixes(deps.TrustedProxies)

	routes := []Route{
		{
			Method:      http.MethodPost,
			Pattern:     "/api/v1/auth/bootstrap",
			ID:          "authBootstrap",
			Summary:     "Complete initial admin setup using one-time bootstrap token",
			Tags:        []string{"auth"},
			Public:      true,
			Audit:       AuditNone, // Recorded synchronously fail-closed by auth.Service.CompleteBootstrap (and below on failure).
			RateClass:   RateLogin,
			Request:     reflect.TypeOf(BootstrapRequest{}),
			Responses:   map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(auth.User{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Auth == nil {
					WriteProblem(w, r, errs.New(errs.KindInternal, "missing_auth_service", "auth service is not configured"))
					return
				}
				var req BootstrapRequest
				if err := DecodeJSON(r, &req, 64<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				user, err := deps.Auth.CompleteBootstrap(r.Context(), req.SetupToken, req.Username, req.Password)
				if err != nil {
					if deps.Audit != nil {
						actorName := strings.TrimSpace(req.Username)
						if actorName == "" {
							actorName = "bootstrap"
						}
						_, _ = deps.Audit.RecordSync(r.Context(), audit.NewAuthEvent(
							"system",
							"bootstrap",
							actorName,
							extractClientIP(r, trustedPrefixes),
							logging.RequestID(r.Context()),
							"auth.bootstrap",
							audit.OutcomeDenied,
							map[string]any{"path": r.URL.Path},
						))
					}
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusCreated, user)
			}),
		},
		{
			Method:      http.MethodPost,
			Pattern:     "/api/v1/auth/login",
			ID:          "authLogin",
			Summary:     "Authenticate local user and issue cookie session",
			Tags:        []string{"auth"},
			Public:      true,
			Audit:       AuditNone, // Recorded synchronously by auth.Service.Login with real user attribution.
			RateClass:   RateLogin,
			Request:     reflect.TypeOf(LoginRequest{}),
			Responses:   map[int]reflect.Type{http.StatusOK: reflect.TypeOf(LoginResponse{})},
			Handler:     makeLoginHandler(deps, trustedPrefixes),
		},
		{
			Method:            http.MethodPost,
			Pattern:           "/api/v1/auth/logout",
			ID:                "authLogout",
			Summary:           "Revoke the current cookie session and clear cookie",
			Tags:              []string{"auth"},
			AuthenticatedOnly: true,
			AllowRestricted:   true,
			Audit:             AuditSync,
			AuditAction:       "auth.logout",
			RateClass:         RateDefault,
			Responses:         map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireSessionAuth(w, r, ac) {
					return
				}
				if ac.Session != nil && deps.Auth != nil {
					if err := deps.Auth.RevokeSession(r.Context(), ac.Session.ID); err != nil {
						WriteProblem(w, r, err)
						return
					}
					if deps.SSE != nil {
						deps.SSE.DropBySession(ac.Session.ID)
					}
					http.SetCookie(w, auth.ClearSessionCookie())
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:    http.MethodGet,
			Pattern:   "/api/v1/auth/oidc/login",
			ID:        "authOIDCLogin",
			Summary:   "Initiate OIDC Authorization Code + PKCE login (scheduled M5)",
			Tags:      []string{"auth"},
			Public:    true,
			Audit:     AuditNone,
			RateClass: RateLogin,
			Handler:   makeOIDCLoginHandler(deps),
		},
		{
			Method:    http.MethodGet,
			Pattern:   "/api/v1/auth/oidc/callback",
			ID:        "authOIDCCallback",
			Summary:   "Complete OIDC Authorization Code + PKCE callback (scheduled M5)",
			Tags:      []string{"auth"},
			Public:    true,
			Audit:     AuditNone,
			RateClass: RateLogin,
			Handler:   makeOIDCCallbackHandler(deps, trustedPrefixes),
		},
		{
			Method:            http.MethodGet,
			Pattern:           "/api/v1/auth/me",
			ID:                "authMe",
			Summary:           "Inspect authenticated principal and effective permissions",
			Tags:              []string{"auth"},
			AuthenticatedOnly: true,
			AllowRestricted:   true,
			Audit:             AuditNone,
			RateClass:         RateDefault,
			Responses:         map[int]reflect.Type{http.StatusOK: reflect.TypeOf(MeResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				var uPtr *auth.User
				if deps.Auth != nil {
					if u, err := deps.Auth.GetUser(r.Context(), ac.Principal.ID); err == nil {
						uPtr = &u
					}
				}
				csrf := ""
				if ac.Session != nil {
					csrf = ac.Session.CSRFToken
				}
				localOn, oidcOn, ldapOn := false, deps.OIDCConfig.Enabled || deps.OIDC != nil, false
				if deps.Auth != nil {
					var authOIDC bool
					localOn, authOIDC, ldapOn = deps.Auth.AuthProviders()
					oidcOn = oidcOn || authOIDC
				}
				WriteJSON(w, http.StatusOK, MeResponse{
					User:             uPtr,
					PrincipalID:      ac.Principal.ID,
					Username:         ac.Principal.Name,
					Type:             ac.Principal.Type,
					AuthMethod:       ac.AuthMethod,
					Restricted:       ac.Restricted,
					CSRFToken:        csrf,
					Bindings:         ac.Principal.Bindings,
					Permissions:      sortedEffectivePerms(deps.Authz, ac.Principal),
					LocalAuthEnabled: localOn,
					OIDCEnabled:      oidcOn,
					LDAPEnabled:      ldapOn,
				})
			}),
		},
		{
			Method:            http.MethodGet,
			Pattern:           "/api/v1/me/session-history",
			ID:                "meSessionHistory",
			Summary:           "List authentication and session history for the current user",
			Tags:              []string{"me"},
			AuthenticatedOnly: true,
			Audit:             AuditNone,
			RateClass:         RateDefault,
			Responses:         map[int]reflect.Type{http.StatusOK: reflect.TypeOf(SessionHistoryResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				filter, err := parseSessionHistoryFilter(r, 100, ac.Principal.ID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if deps.Audit == nil {
					WriteJSON(w, http.StatusOK, SessionHistoryResponse{Items: []SessionHistoryEntry{}, Total: 0, Limit: filter.Limit, Offset: filter.Offset})
					return
				}
				recs, err := deps.Audit.Query(r.Context(), filter)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				total, err := deps.Audit.Count(r.Context(), filter)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, SessionHistoryResponse{
					Items:  sessionHistoryFromAudit(recs),
					Total:  total,
					Limit:  filter.Limit,
					Offset: filter.Offset,
				})
			}),
		},
		{
			Method:            http.MethodPost,
			Pattern:           "/api/v1/me/password",
			ID:                "meChangePassword",
			Summary:           "Change current user's password and rotate session",
			Tags:              []string{"me"},
			AuthenticatedOnly: true,
			AllowRestricted:   true,
			Audit:             AuditSyncFailClosed,
			AuditAction:       "auth.password_change",
			RateClass:         RateDefault,
			Request:           reflect.TypeOf(ChangePasswordRequest{}),
			Responses:         map[int]reflect.Type{http.StatusOK: reflect.TypeOf(ChangePasswordResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireSessionAuth(w, r, ac) {
					return
				}
				var req ChangePasswordRequest
				if err := DecodeJSON(r, &req, 64<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				keepID := ""
				if ac.Session != nil {
					keepID = ac.Session.ID
				}
				rot, err := deps.Auth.ChangePassword(r.Context(), ac.Principal.ID, req.CurrentPassword, req.NewPassword, keepID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if deps.SSE != nil {
					deps.SSE.DropByPrincipal(ac.Principal.ID)
				}
				resp := ChangePasswordResponse{}
				if rot != nil {
					http.SetCookie(w, auth.BuildSessionCookie(rot.ID, sessionCookieMaxAge(*rot, deps.Clock)))
					resp.CSRFToken = rot.CSRFToken
				}
				WriteJSON(w, http.StatusOK, resp)
			}),
		},
		{
			Method:            http.MethodGet,
			Pattern:           "/api/v1/me/sessions",
			ID:                "meListSessions",
			Summary:           "List active sessions for current user",
			Tags:              []string{"me"},
			AuthenticatedOnly: true,
			Audit:             AuditNone,
			RateClass:         RateDefault,
			Responses:         map[int]reflect.Type{http.StatusOK: reflect.TypeOf(SessionsListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireSessionAuth(w, r, ac) {
					return
				}
				sessions, err := deps.Auth.ListSessions(r.Context(), ac.Principal.ID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				curHandle := ""
				if ac.Session != nil {
					curHandle = ac.Session.HandleID
				}
				items := make([]SessionView, 0, len(sessions))
				for _, s := range sessions {
					handle := s.HandleID
					if handle == "" {
						handle = s.ID
					}
					items = append(items, SessionView{
						ID:           handle,
						App:          s.App,
						AuthMethod:   s.AuthMethod,
						MFASatisfied: s.MFASatisfied,
						Restricted:   s.Restricted,
						IP:           s.IP,
						UserAgent:    s.UserAgent,
						CreatedAt:    s.CreatedAt,
						LastSeenAt:   s.LastSeenAt,
						ExpiresAt:    s.ExpiresAt,
						Current:      curHandle != "" && handle == curHandle,
					})
				}
				WriteJSON(w, http.StatusOK, SessionsListResponse{Items: items})
			}),
		},
		{
			Method:            http.MethodDelete,
			Pattern:           "/api/v1/me/sessions/{id}",
			ID:                "meRevokeSession",
			Summary:           "Revoke one of the current user's sessions",
			Tags:              []string{"me"},
			AuthenticatedOnly: true,
			Audit:             AuditSync,
			AuditAction:       "auth.session_revoke",
			RateClass:         RateDefault,
			Responses:         map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireSessionAuth(w, r, ac) {
					return
				}
				targetHandle := r.PathValue("id")
				if _, err := deps.Auth.GetSessionByHandle(r.Context(), ac.Principal.ID, targetHandle); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := deps.Auth.RevokeSessionByHandle(r.Context(), ac.Principal.ID, targetHandle); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if ac.Session != nil && (ac.Session.HandleID == targetHandle || ac.Session.ID == targetHandle) {
					if deps.SSE != nil {
						deps.SSE.DropBySession(ac.Session.ID)
					}
					http.SetCookie(w, auth.ClearSessionCookie())
				} else if deps.SSE != nil {
					deps.SSE.DropByPrincipal(ac.Principal.ID)
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:            http.MethodPost,
			Pattern:           "/api/v1/me/mfa/totp",
			ID:                "meBeginTOTP",
			Summary:           "Generate a pending TOTP secret and otpauth URI",
			Tags:              []string{"me", "mfa"},
			AuthenticatedOnly: true,
			AllowRestricted:   true,
			Audit:             AuditSyncFailClosed,
			AuditAction:       "auth.totp_enroll_begin",
			RateClass:         RateDefault,
			Responses:         map[int]reflect.Type{http.StatusOK: reflect.TypeOf(TOTPEnrollResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireSessionAuth(w, r, ac) {
					return
				}
				if u, err := deps.Auth.GetUser(r.Context(), ac.Principal.ID); err == nil && u.MFAEnabled {
					if err := requireReauthOrStepUp(r, deps.Auth, ac); err != nil {
						WriteProblem(w, r, err)
						return
					}
				}
				enr, err := deps.Auth.BeginTOTPEnrollment(r.Context(), ac.Principal.ID, deps.TOTPIssuer)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, TOTPEnrollResponse{
					Secret:     enr.Secret,
					OtpauthURI: enr.URI,
				})
			}),
		},
		{
			Method:            http.MethodPost,
			Pattern:           "/api/v1/me/mfa/totp/confirm",
			ID:                "meConfirmTOTP",
			Summary:           "Confirm TOTP enrollment and issue single-use recovery codes",
			Tags:              []string{"me", "mfa"},
			AuthenticatedOnly: true,
			AllowRestricted:   true,
			Audit:             AuditSyncFailClosed,
			AuditAction:       "auth.totp_enroll_confirm",
			RateClass:         RateDefault,
			Request:           reflect.TypeOf(TOTPConfirmRequest{}),
			Responses:         map[int]reflect.Type{http.StatusOK: reflect.TypeOf(RecoveryCodesResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireSessionAuth(w, r, ac) {
					return
				}
				var req TOTPConfirmRequest
				if err := DecodeJSON(r, &req, 16<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				curSessID := ""
				if ac.Session != nil {
					curSessID = ac.Session.ID
				}
				codes, rot, err := deps.Auth.ConfirmTOTPEnrollment(r.Context(), ac.Principal.ID, req.Code, curSessID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				resp := RecoveryCodesResponse{RecoveryCodes: codes}
				if rot != nil {
					http.SetCookie(w, auth.BuildSessionCookie(rot.ID, sessionCookieMaxAge(*rot, deps.Clock)))
					resp.CSRFToken = rot.CSRFToken
				}
				WriteJSON(w, http.StatusOK, resp)
			}),
		},
		{
			Method:            http.MethodDelete,
			Pattern:           "/api/v1/me/mfa/totp",
			ID:                "meDisableTOTP",
			Summary:           "Disable TOTP MFA for current user",
			Tags:              []string{"me", "mfa"},
			AuthenticatedOnly: true,
			Audit:             AuditSyncFailClosed,
			AuditAction:       "auth.totp_disable",
			RateClass:         RateDefault,
			Responses:         map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireSessionAuth(w, r, ac) {
					return
				}
				if err := requireReauthOrStepUp(r, deps.Auth, ac); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := deps.Auth.DisableTOTP(r.Context(), ac.Principal.ID); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:            http.MethodPost,
			Pattern:           "/api/v1/me/mfa/recovery-codes",
			ID:                "meRegenerateRecoveryCodes",
			Summary:           "Regenerate single-use MFA recovery codes",
			Tags:              []string{"me", "mfa"},
			AuthenticatedOnly: true,
			Audit:             AuditSyncFailClosed,
			AuditAction:       "auth.recovery_codes_regenerate",
			RateClass:         RateDefault,
			Responses:         map[int]reflect.Type{http.StatusOK: reflect.TypeOf(RecoveryCodesResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireSessionAuth(w, r, ac) {
					return
				}
				if u, err := deps.Auth.GetUser(r.Context(), ac.Principal.ID); err == nil && u.MFAEnabled {
					if err := requireReauthOrStepUp(r, deps.Auth, ac); err != nil {
						WriteProblem(w, r, err)
						return
					}
				}
				codes, err := deps.Auth.RegenerateRecoveryCodes(r.Context(), ac.Principal.ID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, RecoveryCodesResponse{RecoveryCodes: codes})
			}),
		},
		{
			Method:     http.MethodGet,
			Pattern:    "/api/v1/me/tokens",
			ID:         "meListTokens",
			Summary:    "List current user's API tokens",
			Tags:       []string{"me", "tokens"},
			Permission: authz.PermTokenOwn,
			Audit:      AuditNone,
			RateClass:  RateDefault,
			Responses:  map[int]reflect.Type{http.StatusOK: reflect.TypeOf(TokenListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				items, err := deps.Auth.ListAPITokens(r.Context(), ac.Principal.ID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if items == nil {
					items = []auth.APIToken{}
				}
				WriteJSON(w, http.StatusOK, TokenListResponse{Items: items})
			}),
		},
		{
			Method:      http.MethodPost,
			Pattern:     "/api/v1/me/tokens",
			ID:          "meCreateToken",
			Summary:     "Create an API token scoped to a subset of caller's permissions",
			Tags:        []string{"me", "tokens"},
			Permission:  authz.PermTokenOwn,
			Audit:       AuditSyncFailClosed,
			AuditAction: "token.create_own",
			RateClass:   RateDefault,
			Request:     reflect.TypeOf(CreateTokenRequest{}),
			Responses:   map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(CreateTokenResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				var req CreateTokenRequest
				if err := DecodeJSON(r, &req, 64<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				scopes, err := parseAndVerifyTokenScopes(deps.Authz, ac.Principal, req.Scopes)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				neverOK := req.NeverOK && deps.Authz != nil && deps.Authz.HoldsPermission(ac.Principal, authz.PermTokenAny)
				res, err := deps.Auth.CreateAPIToken(r.Context(), auth.CreateTokenInput{
					UserID:    ac.Principal.ID,
					Name:      req.Name,
					Scopes:    scopes,
					IPAllow:   req.IPAllow,
					TTLDays:   req.TTLDays,
					NeverOK:   neverOK,
					CreatedBy: ac.Principal.ID,
				})
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusCreated, CreateTokenResponse{Token: res.Token, TokenValue: res.Plaintext})
			}),
		},
		{
			Method:      http.MethodDelete,
			Pattern:     "/api/v1/me/tokens/{id}",
			ID:          "meRevokeToken",
			Summary:     "Revoke one of the current user's API tokens",
			Tags:        []string{"me", "tokens"},
			Permission:  authz.PermTokenOwn,
			Audit:       AuditSyncFailClosed,
			AuditAction: "token.revoke_own",
			RateClass:   RateDefault,
			Responses:   map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				tokID := r.PathValue("id")
				tok, err := deps.Auth.GetAPIToken(r.Context(), tokID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if tok.UserID != ac.Principal.ID {
					WriteProblem(w, r, errs.New(errs.KindNotFound, "token_not_found", "API token not found"))
					return
				}
				if err := deps.Auth.RevokeAPIToken(r.Context(), tokID, ac.Principal.ID); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if deps.SSE != nil {
					deps.SSE.DropByToken(tokID)
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:            http.MethodGet,
			Pattern:           "/api/v1/events",
			ID:                "streamEvents",
			Summary:           "Subscribe to permission-filtered Server-Sent Events stream",
			Tags:              []string{"events"},
			AuthenticatedOnly: true,
			Audit:             AuditNone,
			RateClass:         RateNone,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.SSE == nil {
					WriteProblem(w, r, errs.New(errs.KindBusy, "sse_unavailable", "event stream hub is not configured"))
					return
				}
				ac, _ := AuthFromContext(r.Context())
				topics := ParseTopics(r.URL.Query().Get("topics"))
				if err := deps.SSE.ServeHTTP(w, r, ac.Principal, topics); err != nil {
					WriteProblem(w, r, err)
				}
			}),
		},
	}

	if err := reg.Register(routes...); err != nil {
		return err
	}
	if err := registerWebAuthnRoutes(reg, deps, trustedPrefixes); err != nil {
		return err
	}
	return registerUserAndRoleRoutes(reg, deps)
}

func makeLoginHandler(deps AuthRouteDeps, trusted []netip.Prefix) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if deps.Auth == nil {
			WriteProblem(w, r, errs.New(errs.KindInternal, "missing_auth_service", "auth service is not configured"))
			return
		}
		var req LoginRequest
		if err := DecodeJSON(r, &req, 64<<10); err != nil {
			WriteProblem(w, r, err)
			return
		}
		app := resolveRequestApp(r, deps)
		res, err := deps.Auth.Login(r.Context(), auth.LoginInput{
			Username:     req.Username,
			Password:     req.Password,
			App:          app,
			IP:           extractClientIP(r, trusted),
			UserAgent:    r.UserAgent(),
			TOTPCode:     req.TOTPCode,
			RecoveryCode: req.RecoveryCode,
			RequestID:    logging.RequestID(r.Context()),
		})
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		if res.MFARequired {
			WriteJSON(w, http.StatusOK, LoginResponse{
				User:        res.User,
				MFARequired: true,
			})
			return
		}

		resp := LoginResponse{
			User:                   res.User,
			PasswordChangeRequired: res.User.MustChangePassword,
		}
		if res.Session != nil {
			http.SetCookie(w, auth.BuildSessionCookie(res.Session.ID, sessionCookieMaxAge(*res.Session, deps.Clock)))
			resp.CSRFToken = res.Session.CSRFToken
			resp.App = res.Session.App
			resp.Restricted = res.Session.Restricted
		}
		if deps.Authz != nil {
			if p, loadErr := deps.Auth.LoadPrincipal(r.Context(), res.User.ID, false, nil); loadErr == nil {
				resp.Permissions = sortedEffectivePerms(deps.Authz, p)
			}
		}
		WriteJSON(w, http.StatusOK, resp)
	})
}

func resolveRequestApp(r *http.Request, deps AuthRouteDeps) string {
	return resolveRequestAppFromTLS(r, deps.TrustedBFFCerts, deps.DefaultApp)
}

func resolveRequestAppFromTLS(r *http.Request, trustedCNs []string, fallbackApp string) string {
	hasChain := r != nil && r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0
	if !hasChain {
		if len(trustedCNs) > 0 {
			return "untrusted"
		}
		return fallbackApp
	}
	cn := r.TLS.VerifiedChains[0][0].Subject.CommonName
	if len(trustedCNs) > 0 && !stringSliceContains(trustedCNs, cn) {
		return "untrusted"
	}
	switch cn {
	case "joy-connect-viewer":
		return auth.AppViewer
	case "joy-connect-designer":
		return auth.AppDesigner
	}
	if len(trustedCNs) > 0 {
		return "untrusted"
	}
	return fallbackApp
}

func requireSessionAuth(w http.ResponseWriter, r *http.Request, ac AuthContext) bool {
	if ac.AuthMethod != "session" {
		WriteProblem(w, r, errs.New(errs.KindForbidden, "session_auth_required", "interactive cookie session is required for this endpoint"))
		return false
	}
	return true
}

func requireReauthOrStepUp(r *http.Request, authSvc *auth.Service, ac AuthContext) error {
	if authSvc == nil {
		return errs.New(errs.KindInternal, "missing_auth_service", "auth service is not configured")
	}
	if ac.Session != nil && authSvc.HasFreshStepUp(ac.Session) {
		return nil
	}
	pw := strings.TrimSpace(r.Header.Get("X-Current-Password"))
	if pw == "" && r.Body != nil && r.ContentLength != 0 {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
		if err == nil && len(bytes.TrimSpace(raw)) > 0 {
			r.Body = io.NopCloser(bytes.NewReader(raw))
			var reauth ReauthRequest
			if DecodeJSONBytes(raw, &reauth) == nil {
				pw = reauth.CurrentPassword
			}
		}
	}
	if pw != "" {
		ok, err := authSvc.VerifyCurrentPassword(r.Context(), ac.Principal.ID, pw)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		return errs.New(errs.KindUnauthenticated, "invalid_credentials", "current password is incorrect")
	}
	return errs.New(errs.KindForbidden, "reauth_required", "current password or fresh MFA step-up is required")
}

func sessionCookieMaxAge(sess auth.Session, clk clock.Clock) time.Duration {
	if clk == nil {
		clk = clock.Real()
	}
	d := sess.ExpiresAt.Sub(clk.Now().UTC())
	if d < 0 {
		return 0
	}
	return d
}

func sortedEffectivePerms(eval *authz.Evaluator, p authz.Principal) []string {
	if eval == nil {
		return []string{}
	}
	eff := eval.EffectivePermissions(p, authz.Resource{Kind: authz.ResourceGlobal})
	out := make([]string, 0, len(eff))
	for perm := range eff {
		out = append(out, string(perm))
	}
	sort.Strings(out)
	return out
}

func parseAndVerifyTokenScopes(eval *authz.Evaluator, caller authz.Principal, raw []string) ([]authz.Perm, error) {
	scopes := make([]authz.Perm, 0, len(raw))
	for _, s := range raw {
		p := authz.Perm(strings.TrimSpace(s))
		if p == "" {
			continue
		}
		scopes = append(scopes, p)
	}
	if err := auth.ValidateTokenScopes(scopes); err != nil {
		return nil, err
	}
	if eval != nil {
		for _, p := range scopes {
			if !eval.HoldsPermission(caller, p) {
				return nil, errs.New(errs.KindForbidden, "privilege_escalation", "cannot grant token scope not held by caller")
			}
		}
	}
	return scopes, nil
}

func stringSliceContains(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

const oidcStateCookieName = "__Host-joy_oidc_state"

func clearOIDCStateCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func recordOIDCAudit(r *http.Request, deps AuthRouteDeps, trusted []netip.Prefix, outcome audit.Outcome, reason string) {
	if deps.Audit == nil {
		return
	}
	_, _ = deps.Audit.RecordSync(r.Context(), audit.NewAuthEvent(
		"user", "unknown", "unknown",
		extractClientIP(r, trusted),
		"",
		"auth.oidc.callback",
		outcome,
		map[string]any{"reason": reason},
	))
}

func makeOIDCLoginHandler(deps AuthRouteDeps) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if deps.OIDC == nil || deps.KeyRing == nil {
			WriteProblem(w, r, errs.New(errs.KindNotImplemented, "oidc_not_implemented", "OIDC authentication is scheduled for M5"))
			return
		}
		state, err := auth.GeneratePKCEVerifier(nil)
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		nonce, err := auth.GeneratePKCEVerifier(nil)
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		verifier, err := auth.GeneratePKCEVerifier(nil)
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		app := resolveRequestApp(r, deps)
		if app == "untrusted" {
			WriteProblem(w, r, errs.New(errs.KindForbidden, "untrusted_bff", "client certificate is not trusted for OIDC login"))
			return
		}
		now := time.Now().UTC()
		if deps.Clock != nil {
			now = deps.Clock.Now().UTC()
		}
		sealed, err := auth.SealOIDCStateCookie(deps.KeyRing, nil, auth.OIDCStatePayload{
			State:        state,
			Nonce:        nonce,
			CodeVerifier: verifier,
			App:          app,
			ExpiresAtNs:  now.Add(10 * time.Minute).UnixNano(),
		})
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     oidcStateCookieName,
			Value:    sealed,
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   600,
		})
		urlStr, err := deps.OIDC.StartURL(r.Context(), state, nonce, auth.PKCEChallengeS256(verifier))
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		http.Redirect(w, r, urlStr, http.StatusFound)
	})
}

func makeOIDCCallbackHandler(deps AuthRouteDeps, trusted []netip.Prefix) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if deps.OIDC == nil || deps.KeyRing == nil || deps.Auth == nil {
			WriteProblem(w, r, errs.New(errs.KindNotImplemented, "oidc_not_implemented", "OIDC authentication is scheduled for M5"))
			return
		}
		ck, err := r.Cookie(oidcStateCookieName)
		if err != nil {
			clearOIDCStateCookie(w)
			recordOIDCAudit(r, deps, trusted, audit.OutcomeDenied, "missing_oidc_state")
			WriteProblem(w, r, errs.New(errs.KindUnauthenticated, "missing_oidc_state", "missing OIDC login state cookie"))
			return
		}
		now := time.Now().UTC()
		if deps.Clock != nil {
			now = deps.Clock.Now().UTC()
		}
		payload, err := auth.OpenOIDCStateCookie(deps.KeyRing, ck.Value, now)
		if err != nil {
			clearOIDCStateCookie(w)
			recordOIDCAudit(r, deps, trusted, audit.OutcomeDenied, "invalid_oidc_state")
			WriteProblem(w, r, err)
			return
		}
		qState := strings.TrimSpace(r.URL.Query().Get("state"))
		if qState == "" || subtle.ConstantTimeCompare([]byte(qState), []byte(payload.State)) != 1 {
			clearOIDCStateCookie(w)
			recordOIDCAudit(r, deps, trusted, audit.OutcomeDenied, "oidc_state_mismatch")
			WriteProblem(w, r, errs.New(errs.KindUnauthenticated, "oidc_state_mismatch", "OIDC state mismatch"))
			return
		}
		if len(deps.TrustedBFFCerts) > 0 {
			reqApp := resolveRequestApp(r, deps)
			if payload.App != reqApp {
				clearOIDCStateCookie(w)
				recordOIDCAudit(r, deps, trusted, audit.OutcomeDenied, "oidc_app_mismatch")
				WriteProblem(w, r, errs.New(errs.KindForbidden, "oidc_app_mismatch", "OIDC login app does not match client certificate"))
				return
			}
		}
		code := strings.TrimSpace(r.URL.Query().Get("code"))
		extID, err := deps.OIDC.AuthenticateCallback(r.Context(), code, payload.CodeVerifier, payload.Nonce)
		if err != nil {
			clearOIDCStateCookie(w)
			recordOIDCAudit(r, deps, trusted, audit.OutcomeDenied, "oidc_authenticate_failed")
			WriteProblem(w, r, err)
			return
		}
		res, err := deps.Auth.LoginExternal(r.Context(), extID, payload.App, extractClientIP(r, trusted), r.UserAgent(), deps.OIDCConfig.JIT, deps.OIDCConfig.DefaultRoles)
		if err != nil {
			clearOIDCStateCookie(w)
			recordOIDCAudit(r, deps, trusted, audit.OutcomeDenied, "oidc_login_failed")
			WriteProblem(w, r, err)
			return
		}
		clearOIDCStateCookie(w)
		resp := LoginResponse{User: res.User}
		if res.Session != nil {
			http.SetCookie(w, auth.BuildSessionCookie(res.Session.ID, sessionCookieMaxAge(*res.Session, deps.Clock)))
			resp.CSRFToken = res.Session.CSRFToken
			resp.App = res.Session.App
			resp.Restricted = res.Session.Restricted
		}
		if deps.Authz != nil {
			if p, loadErr := deps.Auth.LoadPrincipal(r.Context(), res.User.ID, false, nil); loadErr == nil {
				resp.Permissions = sortedEffectivePerms(deps.Authz, p)
			}
		}
		WriteJSON(w, http.StatusOK, resp)
	})
}
