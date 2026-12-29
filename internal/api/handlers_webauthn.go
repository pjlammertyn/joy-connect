// SPDX-License-Identifier: MPL-2.0

package api

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"reflect"

	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// WebAuthnLoginBeginRequest starts a passkey login ceremony (discoverable if username is empty).
type WebAuthnLoginBeginRequest struct {
	Username string `json:"username,omitempty"`
}

// WebAuthnFinishRequest completes a WebAuthn registration, login, or step-up ceremony.
type WebAuthnFinishRequest struct {
	ChallengeID string          `json:"challenge_id"`
	Label       string          `json:"label,omitempty"`
	Credential  json.RawMessage `json:"credential"`
}

// WebAuthnCredentialsListResponse lists passkeys registered to the current user.
type WebAuthnCredentialsListResponse struct {
	Items []auth.WebAuthnCredentialView `json:"items"`
}

// WebAuthnStepUpResponse returns the rotated CSRF token and step-up timestamp.
type WebAuthnStepUpResponse struct {
	CSRFToken string `json:"csrf_token,omitempty"`
	StepUpAt  string `json:"step_up_at,omitempty"`
}

func registerWebAuthnRoutes(reg *Registry, deps AuthRouteDeps, trusted []netip.Prefix) error {
	routes := []Route{
		{
			Method:    http.MethodPost,
			Pattern:   "/api/v1/auth/webauthn/login/begin",
			ID:        "authWebAuthnLoginBegin",
			Summary:   "Begin WebAuthn / FIDO2 passkey login ceremony",
			Tags:      []string{"auth", "webauthn"},
			Public:    true,
			Audit:     AuditNone,
			RateClass: RateLogin,
			Request:   reflect.TypeOf(WebAuthnLoginBeginRequest{}),
			Responses: map[int]reflect.Type{http.StatusOK: reflect.TypeOf(auth.WebAuthnBeginResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Auth == nil {
					WriteProblem(w, r, errs.New(errs.KindInternal, "missing_auth_service", "auth service is not configured"))
					return
				}
				var req WebAuthnLoginBeginRequest
				if r.ContentLength != 0 {
					if err := DecodeJSON(r, &req, 16<<10); err != nil {
						WriteProblem(w, r, err)
						return
					}
				}
				res, err := deps.Auth.BeginWebAuthnLogin(r.Context(), req.Username)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, res)
			}),
		},
		{
			Method:      http.MethodPost,
			Pattern:     "/api/v1/auth/webauthn/login/finish",
			ID:          "authWebAuthnLoginFinish",
			Summary:     "Finish WebAuthn / FIDO2 passkey login and issue cookie session",
			Tags:        []string{"auth", "webauthn"},
			Public:      true,
			Audit:       AuditNone, // Recorded synchronously by auth.Service.FinishWebAuthnLogin with real user attribution.
			RateClass:   RateLogin,
			Request:     reflect.TypeOf(WebAuthnFinishRequest{}),
			Responses:   map[int]reflect.Type{http.StatusOK: reflect.TypeOf(LoginResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Auth == nil {
					WriteProblem(w, r, errs.New(errs.KindInternal, "missing_auth_service", "auth service is not configured"))
					return
				}
				var req WebAuthnFinishRequest
				if err := DecodeJSON(r, &req, 128<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				app := resolveRequestApp(r, deps)
				res, err := deps.Auth.FinishWebAuthnLogin(r.Context(), req.ChallengeID, app, extractClientIP(r, trusted), r.UserAgent(), req.Credential)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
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
			}),
		},
		{
			Method:            http.MethodGet,
			Pattern:           "/api/v1/me/webauthn/credentials",
			ID:                "meListWebAuthnCredentials",
			Summary:           "List WebAuthn / FIDO2 credentials registered for current user",
			Tags:              []string{"me", "webauthn"},
			AuthenticatedOnly: true,
			AllowRestricted:   true,
			Audit:             AuditNone,
			RateClass:         RateDefault,
			Responses:         map[int]reflect.Type{http.StatusOK: reflect.TypeOf(WebAuthnCredentialsListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireSessionAuth(w, r, ac) {
					return
				}
				items, err := deps.Auth.ListWebAuthnCredentials(r.Context(), ac.Principal.ID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if items == nil {
					items = []auth.WebAuthnCredentialView{}
				}
				WriteJSON(w, http.StatusOK, WebAuthnCredentialsListResponse{Items: items})
			}),
		},
		{
			Method:            http.MethodPost,
			Pattern:           "/api/v1/me/webauthn/register/begin",
			ID:                "meBeginWebAuthnRegister",
			Summary:           "Begin WebAuthn / FIDO2 passkey registration for current user",
			Tags:              []string{"me", "webauthn"},
			AuthenticatedOnly: true,
			AllowRestricted:   true,
			Audit:             AuditNone,
			RateClass:         RateDefault,
			Responses:         map[int]reflect.Type{http.StatusOK: reflect.TypeOf(auth.WebAuthnBeginResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireSessionAuth(w, r, ac) {
					return
				}
				if u, err := deps.Auth.GetUser(r.Context(), ac.Principal.ID); err == nil {
					creds, _ := deps.Auth.ListWebAuthnCredentials(r.Context(), ac.Principal.ID)
					if u.MFAEnabled || len(creds) > 0 {
						if err := requireReauthOrStepUp(r, deps.Auth, ac); err != nil {
							WriteProblem(w, r, err)
							return
						}
					}
				}
				res, err := deps.Auth.BeginWebAuthnRegistration(r.Context(), ac.Principal.ID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, res)
			}),
		},
		{
			Method:            http.MethodPost,
			Pattern:           "/api/v1/me/webauthn/register/finish",
			ID:                "meFinishWebAuthnRegister",
			Summary:           "Complete WebAuthn / FIDO2 passkey registration",
			Tags:              []string{"me", "webauthn"},
			AuthenticatedOnly: true,
			AllowRestricted:   true,
			Audit:             AuditSyncFailClosed,
			AuditAction:       "auth.webauthn.register",
			RateClass:         RateDefault,
			Request:           reflect.TypeOf(WebAuthnFinishRequest{}),
			Responses:         map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(auth.WebAuthnCredentialView{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireSessionAuth(w, r, ac) {
					return
				}
				var req WebAuthnFinishRequest
				if err := DecodeJSON(r, &req, 128<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				cred, err := deps.Auth.FinishWebAuthnRegistration(r.Context(), ac.Principal.ID, req.ChallengeID, req.Label, req.Credential, extractClientIP(r, trusted))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusCreated, cred)
			}),
		},
		{
			Method:            http.MethodDelete,
			Pattern:           "/api/v1/me/webauthn/credentials/{id}",
			ID:                "meDeleteWebAuthnCredential",
			Summary:           "Delete one of current user's WebAuthn passkeys",
			Tags:              []string{"me", "webauthn"},
			AuthenticatedOnly: true,
			Audit:             AuditSyncFailClosed,
			AuditAction:       "auth.webauthn.delete",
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
				if err := deps.Auth.DeleteWebAuthnCredential(r.Context(), ac.Principal.ID, r.PathValue("id"), extractClientIP(r, trusted)); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:            http.MethodPost,
			Pattern:           "/api/v1/me/webauthn/step-up/begin",
			ID:                "meBeginWebAuthnStepUp",
			Summary:           "Begin uv=required WebAuthn step-up assertion for sensitive operations",
			Tags:              []string{"me", "webauthn"},
			AuthenticatedOnly: true,
			Audit:             AuditNone,
			RateClass:         RateDefault,
			Responses:         map[int]reflect.Type{http.StatusOK: reflect.TypeOf(auth.WebAuthnBeginResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireSessionAuth(w, r, ac) {
					return
				}
				res, err := deps.Auth.BeginWebAuthnStepUp(r.Context(), ac.Principal.ID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, res)
			}),
		},
		{
			Method:            http.MethodPost,
			Pattern:           "/api/v1/me/webauthn/step-up/finish",
			ID:                "meFinishWebAuthnStepUp",
			Summary:           "Finish uv=required WebAuthn step-up assertion and refresh session step-up timestamp",
			Tags:              []string{"me", "webauthn"},
			AuthenticatedOnly: true,
			Audit:             AuditSyncFailClosed,
			AuditAction:       "auth.webauthn.step_up",
			RateClass:         RateDefault,
			Request:           reflect.TypeOf(WebAuthnFinishRequest{}),
			Responses:         map[int]reflect.Type{http.StatusOK: reflect.TypeOf(WebAuthnStepUpResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				if !requireSessionAuth(w, r, ac) {
					return
				}
				var req WebAuthnFinishRequest
				if err := DecodeJSON(r, &req, 128<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				sessID := ""
				if ac.Session != nil {
					sessID = ac.Session.ID
				}
				rot, err := deps.Auth.FinishWebAuthnStepUp(r.Context(), ac.Principal.ID, sessID, req.ChallengeID, extractClientIP(r, trusted), req.Credential)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				resp := WebAuthnStepUpResponse{}
				if rot != nil {
					http.SetCookie(w, auth.BuildSessionCookie(rot.ID, sessionCookieMaxAge(*rot, deps.Clock)))
					resp.CSRFToken = rot.CSRFToken
					if rot.StepUpAt != nil {
						resp.StepUpAt = rot.StepUpAt.Format("2006-01-02T15:04:05.999999999Z07:00")
					}
				}
				WriteJSON(w, http.StatusOK, resp)
			}),
		},
	}
	return reg.Register(routes...)
}
