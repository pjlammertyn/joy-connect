// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func requireAuthzStore(w http.ResponseWriter, r *http.Request, st *authz.Store) bool {
	if st == nil {
		WriteProblem(w, r, errs.New(errs.KindInternal, "missing_authz_store", "authorization store is not configured"))
		return false
	}
	return true
}

// UsersListResponse wraps control-plane users and service accounts.
type UsersListResponse struct {
	Items []auth.User `json:"items"`
}

// CreateUserRequest creates a local interactive user or non-interactive service account.
type CreateUserRequest struct {
	Username           string `json:"username"`
	PrincipalType      string `json:"principal_type,omitempty"`
	Password           string `json:"password,omitempty"`
	MustChangePassword bool   `json:"must_change_password,omitempty"`
}

// UserDetailResponse combines user metadata with assigned role bindings.
type UserDetailResponse struct {
	User     auth.User       `json:"user"`
	Bindings []authz.Binding `json:"bindings"`
}

// ResetPasswordRequest resets a local user's password by an administrator.
type ResetPasswordRequest struct {
	NewPassword        string `json:"new_password"`
	MustChangePassword bool   `json:"must_change_password,omitempty"`
}

// RevokeAllResponse reports session and API token revocation counts.
type RevokeAllResponse struct {
	SessionsRevoked bool `json:"sessions_revoked"`
	TokensRevoked   int  `json:"tokens_revoked"`
}

// AdminSessionView describes an active GUI session across all users without exposing raw tokens.
type AdminSessionView struct {
	ID           string    `json:"id"`
	UserID       string    `json:"user_id"`
	Username     string    `json:"username"`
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

// AdminSessionsListResponse wraps active GUI sessions across all users.
type AdminSessionsListResponse struct {
	Items []AdminSessionView `json:"items"`
}

// BindingsListResponse wraps a principal's RBAC role bindings.
type BindingsListResponse struct {
	Items []authz.Binding `json:"items"`
}

// PutBindingsRequest replaces the full set of RBAC role bindings for a principal.
type PutBindingsRequest struct {
	Bindings []authz.Binding `json:"bindings"`
}

// RolesListResponse wraps built-in and custom RBAC roles.
type RolesListResponse struct {
	Items []authz.Role `json:"items"`
}

// UpsertRoleRequest creates or replaces a custom RBAC role.
type UpsertRoleRequest struct {
	Name        string       `json:"name,omitempty"`
	Description string       `json:"description,omitempty"`
	Permissions []authz.Perm `json:"permissions"`
}

func registerUserAndRoleRoutes(reg *Registry, deps AuthRouteDeps) error {
	routes := []Route{
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/sessions",
			ID:           "listAllSessions",
			Summary:      "List active GUI sessions across all users",
			Tags:         []string{"users", "sessions"},
			Permission:   authz.PermUserRead,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(AdminSessionsListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				sessions, err := deps.Auth.ListAllActiveSessions(r.Context())
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				curHandle := ""
				if ac.Session != nil {
					curHandle = ac.Session.HandleID
				}
				items := make([]AdminSessionView, 0, len(sessions))
				for _, s := range sessions {
					handle := s.HandleID
					if handle == "" {
						handle = s.ID
					}
					items = append(items, AdminSessionView{
						ID:           handle,
						UserID:       s.UserID,
						Username:     s.Username,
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
				WriteJSON(w, http.StatusOK, AdminSessionsListResponse{Items: items})
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/sessions/history",
			ID:           "listSessionHistory",
			Summary:      "List authentication and session lifecycle history across all users",
			Tags:         []string{"users", "sessions"},
			Permission:   authz.PermUserRead,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(SessionHistoryResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Audit == nil {
					WriteJSON(w, http.StatusOK, SessionHistoryResponse{Items: []SessionHistoryEntry{}})
					return
				}
				limit := 200
				if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
					n, err := strconv.Atoi(raw)
					if err != nil || n <= 0 || n > 500 {
						WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_limit", "limit must be between 1 and 500"))
						return
					}
					limit = n
				}
				recs, err := deps.Audit.Query(r.Context(), audit.QueryFilter{
					Actions:     sessionHistoryActions,
					NewestFirst: true,
					Limit:       limit,
				})
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, SessionHistoryResponse{Items: sessionHistoryFromAudit(recs)})
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/sessions/{id}",
			ID:           "revokeAnySession",
			Summary:      "Revoke an active GUI session by handle ID",
			Tags:         []string{"users", "sessions"},
			Permission:   authz.PermSessionRevokeAny,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "auth.session_revoke",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				targetHandle := r.PathValue("id")
				ownerID, err := deps.Auth.RevokeSessionByHandleAny(r.Context(), targetHandle, ac.Principal.ID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if ac.Session != nil && (ac.Session.HandleID == targetHandle || ac.Session.ID == targetHandle) {
					if deps.SSE != nil {
						deps.SSE.DropBySession(ac.Session.ID)
					}
					http.SetCookie(w, auth.ClearSessionCookie())
				} else if deps.SSE != nil && ownerID != "" {
					deps.SSE.DropByPrincipal(ownerID)
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/users",
			ID:           "listUsers",
			Summary:      "List all control-plane users and service accounts",
			Tags:         []string{"users"},
			Permission:   authz.PermUserRead,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(UsersListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				items, err := deps.Auth.ListUsers(r.Context())
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if items == nil {
					items = []auth.User{}
				}
				WriteJSON(w, http.StatusOK, UsersListResponse{Items: items})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/users",
			ID:           "createUser",
			Summary:      "Create a local user or service account",
			Tags:         []string{"users"},
			Permission:   authz.PermUserWrite,
			ResourceKind: authz.ResourceUser,
			Idempotent:   true,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "user.create",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(CreateUserRequest{}),
			Responses:    map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(auth.User{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				var req CreateUserRequest
				if err := DecodeJSON(r, &req, 64<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				u, err := deps.Auth.CreateUser(r.Context(), auth.CreateUserInput{
					Username:           req.Username,
					PrincipalType:      req.PrincipalType,
					Password:           req.Password,
					MustChangePassword: req.MustChangePassword,
					CreatedBy:          ac.Principal.ID,
				})
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusCreated, u)
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/users/{id}",
			ID:           "getUser",
			Summary:      "Fetch a user and its RBAC role bindings",
			Tags:         []string{"users"},
			Permission:   authz.PermUserRead,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(UserDetailResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id := r.PathValue("id")
				u, err := deps.Auth.GetUser(r.Context(), id)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				var bindings []authz.Binding
				if deps.AuthzStore != nil {
					bindings, err = deps.AuthzStore.ListBindings(r.Context(), id)
					if err != nil {
						WriteProblem(w, r, err)
						return
					}
				}
				if bindings == nil {
					bindings = []authz.Binding{}
				}
				WriteJSON(w, http.StatusOK, UserDetailResponse{User: u, Bindings: bindings})
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/users/{id}",
			ID:           "deleteUser",
			Summary:      "Delete a user (refuses deleting last active global admin)",
			Tags:         []string{"users"},
			Permission:   authz.PermUserWrite,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "user.delete",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				targetID := r.PathValue("id")
				if err := deps.Auth.DeleteUser(r.Context(), targetID, ac.Principal.ID); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if deps.SSE != nil {
					deps.SSE.DropByPrincipal(targetID)
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/users/{id}/disable",
			ID:           "disableUser",
			Summary:      "Disable a user and revoke its active sessions and tokens",
			Tags:         []string{"users"},
			Permission:   authz.PermUserWrite,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "user.disable",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				targetID := r.PathValue("id")
				if err := deps.Auth.SetUserStatusWithActor(r.Context(), targetID, auth.StatusDisabled, ac.Principal.ID, ac.Principal.Name); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if deps.SSE != nil {
					deps.SSE.DropByPrincipal(targetID)
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/users/{id}/enable",
			ID:           "enableUser",
			Summary:      "Re-enable a disabled user",
			Tags:         []string{"users"},
			Permission:   authz.PermUserWrite,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "user.enable",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if err := deps.Auth.SetUserStatusWithActor(r.Context(), r.PathValue("id"), auth.StatusActive, ac.Principal.ID, ac.Principal.Name); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/users/{id}/unlock",
			ID:           "unlockUser",
			Summary:      "Clear failed-login lockout state for a user",
			Tags:         []string{"users"},
			Permission:   authz.PermUserWrite,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "user.unlock",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if err := deps.Auth.UnlockUserWithActor(r.Context(), r.PathValue("id"), ac.Principal.ID, ac.Principal.Name); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/users/{id}/reset-password",
			ID:           "resetUserPassword",
			Summary:      "Reset a local user's password and invalidate active sessions",
			Tags:         []string{"users"},
			Permission:   authz.PermUserWrite,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "user.reset_password",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(ResetPasswordRequest{}),
			Responses:    map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				var req ResetPasswordRequest
				if err := DecodeJSON(r, &req, 64<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := deps.Auth.ResetPassword(r.Context(), r.PathValue("id"), req.NewPassword, req.MustChangePassword, ac.Principal.ID); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/users/{id}/revoke-sessions",
			ID:           "revokeUserSessions",
			Summary:      "Revoke all active GUI sessions for a user",
			Tags:         []string{"users"},
			Permission:   authz.PermSessionRevokeAny,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "user.revoke_sessions",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				targetID := r.PathValue("id")
				if _, err := deps.Auth.GetUser(r.Context(), targetID); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := deps.Auth.RevokeAllSessions(r.Context(), targetID, ac.Principal.ID); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if deps.SSE != nil {
					deps.SSE.DropByPrincipal(targetID)
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/users/{id}/revoke-all",
			ID:           "revokeUserAll",
			Summary:      "Immediately revoke all active sessions and API tokens for a user",
			Tags:         []string{"users"},
			Permission:   authz.PermSessionRevokeAny,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "user.revoke_all",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(RevokeAllResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				targetID := r.PathValue("id")
				if _, err := deps.Auth.GetUser(r.Context(), targetID); err != nil {
					WriteProblem(w, r, err)
					return
				}
				tokens, err := deps.Auth.ListAPITokens(r.Context(), targetID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				activeTokens := 0
				for _, tok := range tokens {
					if tok.RevokedAt == nil {
						activeTokens++
					}
				}
				if err := deps.Auth.RevokeAllSessions(r.Context(), targetID, ac.Principal.ID); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if deps.SSE != nil {
					deps.SSE.DropByPrincipal(targetID)
				}
				WriteJSON(w, http.StatusOK, RevokeAllResponse{
					SessionsRevoked: true,
					TokensRevoked:   activeTokens,
				})
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/users/{id}/bindings",
			ID:           "getUserBindings",
			Summary:      "List RBAC role bindings assigned to a user or service account",
			Tags:         []string{"users", "rbac"},
			Permission:   authz.PermUserRead,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(BindingsListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetID := r.PathValue("id")
				if _, err := deps.Auth.GetUser(r.Context(), targetID); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if !requireAuthzStore(w, r, deps.AuthzStore) {
					return
				}
				items, err := deps.AuthzStore.ListBindings(r.Context(), targetID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if items == nil {
					items = []authz.Binding{}
				}
				WriteJSON(w, http.StatusOK, BindingsListResponse{Items: items})
			}),
		},
		{
			Method:       http.MethodPut,
			Pattern:      "/api/v1/users/{id}/bindings",
			ID:           "putUserBindings",
			Summary:      "Replace RBAC role bindings for a user with anti-escalation checks",
			Tags:         []string{"users", "rbac"},
			Permission:   authz.PermRoleWrite,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "user.bindings.replace",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(PutBindingsRequest{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(BindingsListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				targetID := r.PathValue("id")
				if _, err := deps.Auth.GetUser(r.Context(), targetID); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if !requireAuthzStore(w, r, deps.AuthzStore) {
					return
				}
				var req PutBindingsRequest
				if err := DecodeJSON(r, &req, 128<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				for _, b := range req.Bindings {
					role, err := deps.AuthzStore.GetRole(r.Context(), b.RoleName)
					if err != nil {
						if errs.HasKind(err, errs.KindNotFound) {
							WriteProblem(w, r, errs.Validation("unknown role in binding", errs.FieldError{
								Pointer: "/bindings", Code: "unknown_role", Message: err.Error(),
							}))
							return
						}
						WriteProblem(w, r, err)
						return
					}
					if err := checkPermissionsSubsetForBinding(deps.Authz, ac.Principal, role.Permissions, b); err != nil {
						WriteProblem(w, r, err)
						return
					}
				}
				if err := deps.AuthzStore.PutBindings(r.Context(), targetID, req.Bindings, ac.Principal.ID); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if deps.SSE != nil {
					deps.SSE.DropByPrincipal(targetID)
				}
				updated, err := deps.AuthzStore.ListBindings(r.Context(), targetID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if updated == nil {
					updated = []authz.Binding{}
				}
				WriteJSON(w, http.StatusOK, BindingsListResponse{Items: updated})
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/roles",
			ID:           "listRoles",
			Summary:      "List built-in and custom RBAC roles",
			Tags:         []string{"rbac"},
			Permission:   authz.PermUserRead,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(RolesListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !requireAuthzStore(w, r, deps.AuthzStore) {
					return
				}
				items, err := deps.AuthzStore.ListRoles(r.Context())
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if items == nil {
					items = []authz.Role{}
				}
				WriteJSON(w, http.StatusOK, RolesListResponse{Items: items})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/roles",
			ID:           "createRole",
			Summary:      "Create a custom RBAC role",
			Tags:         []string{"rbac"},
			Permission:   authz.PermRoleWrite,
			ResourceKind: authz.ResourceUser,
			Idempotent:   true,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "role.create",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(UpsertRoleRequest{}),
			Responses:    map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(authz.Role{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireAuthzStore(w, r, deps.AuthzStore) {
					return
				}
				var req UpsertRoleRequest
				if err := DecodeJSON(r, &req, 64<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := checkPermissionsSubset(deps.Authz, ac.Principal, req.Permissions); err != nil {
					WriteProblem(w, r, err)
					return
				}
				role := authz.Role{
					Name:        strings.TrimSpace(req.Name),
					Description: req.Description,
					Permissions: req.Permissions,
				}
				if err := deps.AuthzStore.CreateRole(r.Context(), role); err != nil {
					WriteProblem(w, r, err)
					return
				}
				created, err := deps.AuthzStore.GetRole(r.Context(), role.Name)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := reloadCustomRoles(r.Context(), deps); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.Header().Set("ETag", FormatETag(created.Revision))
				WriteJSON(w, http.StatusCreated, created)
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/roles/{name}",
			ID:           "getRole",
			Summary:      "Get an RBAC role by name",
			Tags:         []string{"rbac"},
			Permission:   authz.PermUserRead,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(authz.Role{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !requireAuthzStore(w, r, deps.AuthzStore) {
					return
				}
				role, err := deps.AuthzStore.GetRole(r.Context(), r.PathValue("name"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.Header().Set("ETag", FormatETag(role.Revision))
				WriteJSON(w, http.StatusOK, role)
			}),
		},
		{
			Method:       http.MethodPut,
			Pattern:      "/api/v1/roles/{name}",
			ID:           "updateRole",
			Summary:      "Update a custom RBAC role (requires If-Match ETag)",
			Tags:         []string{"rbac"},
			Permission:   authz.PermRoleWrite,
			ResourceKind: authz.ResourceUser,
			Versioned:    true,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "role.update",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(UpsertRoleRequest{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(authz.Role{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireAuthzStore(w, r, deps.AuthzStore) {
					return
				}
				name := r.PathValue("name")
				cur, err := deps.AuthzStore.GetRole(r.Context(), name)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := CheckIfMatch(r, FormatETag(cur.Revision)); err != nil {
					WriteProblem(w, r, err)
					return
				}
				var req UpsertRoleRequest
				if err := DecodeJSON(r, &req, 64<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := checkPermissionsSubset(deps.Authz, ac.Principal, req.Permissions); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := deps.AuthzStore.UpdateRole(r.Context(), authz.Role{
					Name:        name,
					Description: req.Description,
					Permissions: req.Permissions,
					Revision:    cur.Revision,
				}); err != nil {
					WriteProblem(w, r, err)
					return
				}
				updated, err := deps.AuthzStore.GetRole(r.Context(), name)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := reloadCustomRoles(r.Context(), deps); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.Header().Set("ETag", FormatETag(updated.Revision))
				WriteJSON(w, http.StatusOK, updated)
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/roles/{name}",
			ID:           "deleteRole",
			Summary:      "Delete a custom RBAC role",
			Tags:         []string{"rbac"},
			Permission:   authz.PermRoleWrite,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "role.delete",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !requireAuthzStore(w, r, deps.AuthzStore) {
					return
				}
				if err := deps.AuthzStore.DeleteRole(r.Context(), r.PathValue("name")); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := reloadCustomRoles(r.Context(), deps); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/tokens",
			ID:           "listAllTokens",
			Summary:      "List API tokens across all users or filtered by user_id",
			Tags:         []string{"tokens"},
			Permission:   authz.PermTokenAny,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(TokenListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				items, err := deps.Auth.ListAPITokens(r.Context(), strings.TrimSpace(r.URL.Query().Get("user_id")))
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
			Method:       http.MethodPost,
			Pattern:      "/api/v1/tokens",
			ID:           "createAdminToken",
			Summary:      "Create a scoped API token for a target user or service account",
			Tags:         []string{"tokens"},
			Permission:   authz.PermTokenAny,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "token.create_admin",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(CreateTokenRequest{}),
			Responses:    map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(CreateTokenResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				var req CreateTokenRequest
				if err := DecodeJSON(r, &req, 64<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				targetUserID := strings.TrimSpace(req.UserID)
				if targetUserID == "" {
					targetUserID = ac.Principal.ID
				}
				scopes, err := parseAndVerifyTokenScopes(deps.Authz, ac.Principal, req.Scopes)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				res, err := deps.Auth.CreateAPIToken(r.Context(), auth.CreateTokenInput{
					UserID:    targetUserID,
					Name:      req.Name,
					Scopes:    scopes,
					IPAllow:   req.IPAllow,
					TTLDays:   req.TTLDays,
					NeverOK:   req.NeverOK,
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
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/tokens/{id}",
			ID:           "revokeAdminToken",
			Summary:      "Revoke any API token by ID",
			Tags:         []string{"tokens"},
			Permission:   authz.PermTokenAny,
			ResourceKind: authz.ResourceUser,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "token.revoke_admin",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				tokID := r.PathValue("id")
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
			Method:     http.MethodGet,
			Pattern:    "/api/v1/approvals",
			ID:         "listApprovals",
			Summary:    "List pending four-eyes approval requests (scheduled M5)",
			Tags:       []string{"approvals"},
			Permission: authz.PermGrantApprove,
			Audit:      AuditNone,
			RateClass:  RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Approvals == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "approvals_not_implemented", "four-eyes approvals are scheduled for M5"))
					return
				}
				items, err := deps.Approvals.List(r.Context(), r.URL.Query().Get("status"), 100)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, map[string]any{"items": items})
			}),
		},
		{
			Method:      http.MethodPost,
			Pattern:     "/api/v1/approvals/{id}/approve",
			ID:          "approveRequest",
			Summary:     "Approve a pending four-eyes request (scheduled M5)",
			Tags:        []string{"approvals"},
			Permission:  authz.PermGrantApprove,
			Audit:       AuditSyncFailClosed,
			AuditAction: "approval.approve",
			RateClass:   RateDefault,
			Handler:     makeApprovalDecisionHandler(deps, true),
		},
		{
			Method:      http.MethodPost,
			Pattern:     "/api/v1/approvals/{id}/reject",
			ID:          "rejectRequest",
			Summary:     "Reject a pending four-eyes request (scheduled M5)",
			Tags:        []string{"approvals"},
			Permission:  authz.PermGrantApprove,
			Audit:       AuditSyncFailClosed,
			AuditAction: "approval.reject",
			RateClass:   RateDefault,
			Handler:     makeApprovalDecisionHandler(deps, false),
		},
	}

	return reg.Register(routes...)
}

func checkPermissionsSubset(eval *authz.Evaluator, caller authz.Principal, perms []authz.Perm) error {
	if eval == nil {
		return nil
	}
	for _, p := range perms {
		if !eval.HoldsPermission(caller, p) {
			return errs.New(errs.KindForbidden, "privilege_escalation", "cannot assign permission not held by caller")
		}
	}
	return nil
}

// checkPermissionsSubsetForBinding verifies caller's scope strictly subsumes the requested binding scope
// for every permission p granted by the role (H-6).
func checkPermissionsSubsetForBinding(eval *authz.Evaluator, caller authz.Principal, perms []authz.Perm, b authz.Binding) error {
	if eval == nil {
		return nil
	}
	scopeKind := b.ScopeKind
	if scopeKind == "" {
		scopeKind = authz.ScopeGlobal
	}
	for _, p := range perms {
		sf := eval.ScopeFilter(caller, p)
		switch scopeKind {
		case authz.ScopeGlobal:
			if !sf.Allows("__global_probe__", nil, "") {
				// Fallback: check global effective permissions explicitly for non-flow/global perms.
				eff := eval.EffectivePermissions(caller, authz.Resource{Kind: authz.ResourceGlobal})
				if _, ok := eff[p]; !ok {
					return errs.New(errs.KindForbidden, "privilege_escalation", "caller lacks global scope for permission "+string(p))
				}
			}
		case authz.ScopeFlows:
			ids := b.FlowIDs
			if len(ids) == 0 && b.ScopeValue != "" {
				for _, part := range strings.Split(b.ScopeValue, ",") {
					if s := strings.TrimSpace(part); s != "" {
						ids = append(ids, s)
					}
				}
			}
			for _, fid := range ids {
				if !sf.Allows(fid, nil, "") {
					return errs.New(errs.KindForbidden, "privilege_escalation", "caller lacks scope for requested flow binding")
				}
			}
		case authz.ScopeTag:
			if !sf.Allows("", []string{b.ScopeValue}, "") {
				return errs.New(errs.KindForbidden, "privilege_escalation", "caller lacks scope for requested tag binding")
			}
		case authz.ScopeGroup:
			if !sf.Allows("", nil, b.ScopeValue) {
				return errs.New(errs.KindForbidden, "privilege_escalation", "caller lacks scope for requested group binding")
			}
		default:
			return errs.New(errs.KindValidation, "invalid_scope_kind", "unsupported binding scope_kind")
		}
	}
	return nil
}

type approvalDecisionRequest struct {
	Note string `json:"note"`
}

func makeApprovalDecisionHandler(deps AuthRouteDeps, approve bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if deps.Approvals == nil {
			WriteProblem(w, r, errs.New(errs.KindNotImplemented, "approvals_not_implemented", "four-eyes approvals are scheduled for M5"))
			return
		}
		var body approvalDecisionRequest
		if r.ContentLength != 0 {
			if err := DecodeJSON(r, &body, DefaultMaxBodyBytes); err != nil {
				WriteProblem(w, r, err)
				return
			}
		}
		ac, _ := AuthFromContext(r.Context())
		req, err := deps.Approvals.Decide(r.Context(), r.PathValue("id"), ac.Principal.ID, approve, body.Note)
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		WriteJSON(w, http.StatusOK, req)
	})
}

func reloadCustomRoles(ctx context.Context, deps AuthRouteDeps) error {
	if deps.Authz == nil || deps.AuthzStore == nil {
		return nil
	}
	roles, err := deps.AuthzStore.ListRoles(ctx)
	if err != nil {
		return err
	}
	if err := deps.Authz.SetCustomRoles(roles); err != nil {
		return err
	}
	if deps.SSE != nil {
		deps.SSE.Publish(SSEEvent{
			Topic:        "roles",
			EventType:    "roles.reloaded",
			RequiredPerm: authz.PermUserRead,
			ResourceKind: authz.ResourceUser,
			Data:         map[string]any{"count": len(roles)},
		})
	}
	return nil
}
