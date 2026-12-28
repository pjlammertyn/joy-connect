// SPDX-License-Identifier: MPL-2.0

package api

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// AuditPolicy specifies whether and how a route records audit events.
type AuditPolicy int

const (
	AuditUnset AuditPolicy = iota
	AuditNone
	AuditAsync
	AuditSync
	AuditSyncFailClosed
)

// RateClass selects the rate-limiting bucket profile applied to a route.
type RateClass string

const (
	RateDefault RateClass = "default"
	RateLogin   RateClass = "login"
	RateExport  RateClass = "export"
	RateNone    RateClass = "none"
)

// ScopeResolver extracts the target authz.Resource from an incoming request (e.g., flow ID / tags / group).
type ScopeResolver func(r *http.Request) (authz.Resource, error)

// Route declares an HTTP endpoint along with mandatory authorization, audit, and OpenAPI metadata (api.md §12).
type Route struct {
	Method            string
	Pattern           string
	ID                string
	Summary           string
	Description       string
	Tags              []string
	Public            bool
	AuthenticatedOnly bool
	AllowRestricted   bool
	Permission        authz.Perm
	ResourceKind      authz.ResourceKind
	ScopeResolver     ScopeResolver
	Audit             AuditPolicy
	AuditAction       string
	Idempotent        bool
	Versioned         bool
	Async             bool
	RateClass         RateClass
	Request           reflect.Type
	Responses         map[int]reflect.Type
	Handler           http.Handler
}

var publicRouteAllowList = map[string]struct{}{
	"GET /livez":                                {},
	"GET /readyz":                               {},
	"POST /api/v1/auth/login":                   {},
	"POST /api/v1/auth/bootstrap":               {},
	"GET /api/v1/auth/oidc/login":               {},
	"GET /api/v1/auth/oidc/callback":            {},
	"GET /api/v1/auth/oidc/{provider}/start":    {},
	"GET /api/v1/auth/oidc/{provider}/callback": {},
	"POST /api/v1/auth/webauthn/login/begin":    {},
	"POST /api/v1/auth/webauthn/login/finish":   {},
}

var authenticatedOnlyAllowList = map[string]struct{}{
	"POST /api/v1/auth/logout":                    {},
	"GET /api/v1/auth/me":                         {},
	"POST /api/v1/me/password":                    {},
	"GET /api/v1/me/sessions":                     {},
	"GET /api/v1/me/session-history":              {},
	"DELETE /api/v1/me/sessions/{id}":             {},
	"POST /api/v1/me/mfa/totp":                    {},
	"POST /api/v1/me/mfa/totp/confirm":            {},
	"DELETE /api/v1/me/mfa/totp":                  {},
	"POST /api/v1/me/mfa/recovery-codes":          {},
	"GET /api/v1/me/webauthn/credentials":         {},
	"POST /api/v1/me/webauthn/register/begin":     {},
	"POST /api/v1/me/webauthn/register/finish":    {},
	"DELETE /api/v1/me/webauthn/credentials/{id}": {},
	"POST /api/v1/me/webauthn/step-up/begin":      {},
	"POST /api/v1/me/webauthn/step-up/finish":     {},
	"GET /api/v1/events":                          {},
}

// Registry holds all API routes and enforces fail-closed startup registration invariants (api.md §1, §12).
type Registry struct {
	routes []Route
	byID   map[string]struct{}
	byKey  map[string]struct{}
}

// NewRegistry creates an empty Route Registry.
func NewRegistry() *Registry {
	return &Registry{
		byID:  make(map[string]struct{}),
		byKey: make(map[string]struct{}),
	}
}

// Register adds one or more routes to the registry after basic structural validation.
func (r *Registry) Register(routes ...Route) error {
	for _, rt := range routes {
		rt.Method = strings.ToUpper(strings.TrimSpace(rt.Method))
		rt.Pattern = strings.TrimSpace(rt.Pattern)
		if err := validateRoute(rt); err != nil {
			return err
		}
		key := rt.Method + " " + rt.Pattern
		if _, dup := r.byKey[key]; dup {
			return errs.New(errs.KindConflict, "duplicate_route_pattern", fmt.Sprintf("duplicate route %s", key))
		}
		if _, dup := r.byID[rt.ID]; dup {
			return errs.New(errs.KindConflict, "duplicate_route_id", fmt.Sprintf("duplicate route operationId %q", rt.ID))
		}
		r.byKey[key] = struct{}{}
		r.byID[rt.ID] = struct{}{}
		r.routes = append(r.routes, rt)
	}
	return nil
}

// Routes returns a copy of all registered routes in registration order.
func (r *Registry) Routes() []Route {
	out := make([]Route, len(r.routes))
	copy(out, r.routes)
	return out
}

// Validate re-checks all registered routes before the server starts listening.
func (r *Registry) Validate() error {
	if r == nil || len(r.routes) == 0 {
		return errs.New(errs.KindValidation, "empty_route_registry", "route registry must contain at least one route")
	}
	seenID := make(map[string]struct{}, len(r.routes))
	seenKey := make(map[string]struct{}, len(r.routes))
	for _, rt := range r.routes {
		if err := validateRoute(rt); err != nil {
			return err
		}
		if _, dup := seenID[rt.ID]; dup {
			return errs.New(errs.KindConflict, "duplicate_route_id", fmt.Sprintf("duplicate route operationId %q", rt.ID))
		}
		key := rt.Method + " " + rt.Pattern
		if _, dup := seenKey[key]; dup {
			return errs.New(errs.KindConflict, "duplicate_route_pattern", fmt.Sprintf("duplicate route %s", key))
		}
		seenID[rt.ID] = struct{}{}
		seenKey[key] = struct{}{}
	}
	return nil
}

func validateRoute(rt Route) error {
	if rt.Method == "" || rt.Pattern == "" {
		return errs.New(errs.KindValidation, "invalid_route_pattern", "route Method and Pattern must not be empty")
	}
	if !strings.HasPrefix(rt.Pattern, "/") {
		return errs.New(errs.KindValidation, "invalid_route_pattern", fmt.Sprintf("route Pattern %q must start with '/'", rt.Pattern))
	}
	if strings.TrimSpace(rt.ID) == "" {
		return errs.New(errs.KindValidation, "missing_route_id", fmt.Sprintf("route %s %s must declare an operation ID", rt.Method, rt.Pattern))
	}
	if rt.Handler == nil {
		return errs.New(errs.KindValidation, "missing_route_handler", fmt.Sprintf("route %s has nil Handler", rt.ID))
	}
	if rt.Audit == AuditUnset {
		return errs.New(errs.KindValidation, "missing_audit_policy", fmt.Sprintf("route %s (%s %s) must declare an explicit Audit policy", rt.ID, rt.Method, rt.Pattern))
	}
	key := rt.Method + " " + rt.Pattern
	if rt.Public && rt.AuthenticatedOnly {
		return errs.New(errs.KindValidation, "invalid_route_auth_mode", fmt.Sprintf("route %s cannot be both Public and AuthenticatedOnly", key))
	}
	if rt.Public {
		if _, allowed := publicRouteAllowList[key]; !allowed {
			return errs.New(errs.KindValidation, "public_route_forbidden", fmt.Sprintf("route %s is not on the public route allow-list", key))
		}
		return nil
	}
	if rt.AuthenticatedOnly {
		if _, allowed := authenticatedOnlyAllowList[key]; !allowed {
			return errs.New(errs.KindValidation, "authenticated_only_route_forbidden", fmt.Sprintf("route %s is not on the self-service authenticated-only allow-list", key))
		}
		return nil
	}
	if rt.Permission == "" || !authz.IsValidPerm(rt.Permission) {
		return errs.New(errs.KindValidation, "missing_route_permission", fmt.Sprintf("non-public route %s (%s) must declare a valid Permission", rt.ID, key))
	}
	return nil
}
