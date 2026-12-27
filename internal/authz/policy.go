// SPDX-License-Identifier: MPL-2.0

package authz

import (
	"fmt"
	"strings"
	"sync"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// ScopeKind identifies the resource scope of a role binding (api.md §4.3).
type ScopeKind string

const (
	ScopeGlobal ScopeKind = "global"
	ScopeFlows  ScopeKind = "flows"
	ScopeTag    ScopeKind = "tag"
	ScopeGroup  ScopeKind = "group"
)

// Valid reports whether k is a supported scope kind.
func (k ScopeKind) Valid() bool {
	return k == ScopeGlobal || k == ScopeFlows || k == ScopeTag || k == ScopeGroup
}

// Role is a named set of permissions (built-in or custom).
type Role struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	BuiltIn     bool   `json:"built_in"`
	Permissions []Perm `json:"permissions"`
	Revision    int    `json:"revision"`
}

// Binding associates a principal with a role within a scope.
type Binding struct {
	ID          string    `json:"id"`
	PrincipalID string    `json:"principal_id"`
	RoleName    string    `json:"role_name"`
	ScopeKind   ScopeKind `json:"scope_kind"`
	ScopeValue  string    `json:"scope_value,omitempty"` // tag name, group name, or comma-separated flow IDs
	FlowIDs     []string  `json:"flow_ids,omitempty"`    // populated when ScopeKind == ScopeFlows
}

// Principal represents an authenticated user or service account plus active token constraints.
type Principal struct {
	ID          string
	Name        string
	Type        string // "user" | "service" | "system"
	Bindings    []Binding
	IsToken     bool
	TokenScopes []Perm
}

// ResourceKind classifies the target of an authorization check for 404 vs 403 visibility (api.md §4.5).
type ResourceKind string

const (
	ResourceGlobal     ResourceKind = "global"
	ResourceFlow       ResourceKind = "flow"
	ResourceMessage    ResourceKind = "message"
	ResourceUser       ResourceKind = "user"
	ResourceConnection ResourceKind = "connection"
	ResourceLibrary    ResourceKind = "library"
	ResourceConfig     ResourceKind = "config"
	ResourceAlert      ResourceKind = "alert"
	ResourceAudit      ResourceKind = "audit"
	ResourceSystem     ResourceKind = "system"
)

// Resource identifies the target resource evaluated by Authorize.
type Resource struct {
	Kind      ResourceKind
	FlowID    string
	FlowTags  []string
	FlowGroup string
}

// PolicyConfig holds runtime authorization policies from [security] config (api.md §4.4).
type PolicyConfig struct {
	SeparatePHIDuty     bool
	RequireAccessReason bool
	FourEyes            []string
}

// Evaluator computes effective permissions and enforces RBAC and separation-of-duty policies.
type Evaluator struct {
	mu       sync.RWMutex
	roles    map[string]Role
	cfg      PolicyConfig
	fourEyes map[string]struct{}
}

// NewEvaluator constructs an Evaluator loaded with built-in roles plus validated customRoles.
func NewEvaluator(customRoles []Role, cfg PolicyConfig) (*Evaluator, error) {
	roles, err := buildRoleMap(customRoles)
	if err != nil {
		return nil, err
	}

	fe := make(map[string]struct{}, len(cfg.FourEyes))
	for _, act := range cfg.FourEyes {
		if act != "" {
			fe[act] = struct{}{}
		}
	}
	return &Evaluator{roles: roles, cfg: cfg, fourEyes: fe}, nil
}

// SetCustomRoles atomically replaces custom roles loaded in the evaluator while keeping built-ins intact.
func (e *Evaluator) SetCustomRoles(customRoles []Role) error {
	roles, err := buildRoleMap(customRoles)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.roles = roles
	e.mu.Unlock()
	return nil
}

func buildRoleMap(customRoles []Role) (map[string]Role, error) {
	roles := BuiltInRoles()
	for _, r := range customRoles {
		if r.Name == "" || strings.Contains(r.Name, "*") {
			return nil, errs.New(errs.KindValidation, "invalid_role_name", fmt.Sprintf("invalid role name %q", r.Name))
		}
		if _, isBuiltIn := roles[r.Name]; isBuiltIn {
			if r.BuiltIn {
				continue
			}
			return nil, errs.New(errs.KindConflict, "builtin_role_immutable", fmt.Sprintf("cannot override built-in role %q", r.Name))
		}
		for _, p := range r.Permissions {
			if !IsValidPerm(p) {
				return nil, errs.New(errs.KindValidation, "invalid_permission", fmt.Sprintf("invalid permission %q in role %q", p, r.Name))
			}
		}
		cp := r
		cp.BuiltIn = false
		cp.Permissions = append([]Perm(nil), r.Permissions...)
		roles[r.Name] = cp
	}
	return roles, nil
}

// EffectivePermissions computes the permission set granted to p on res.
func (e *Evaluator) EffectivePermissions(p Principal, res Resource) map[Perm]struct{} {
	e.mu.RLock()
	defer e.mu.RUnlock()

	eff := make(map[Perm]struct{})
	for _, b := range p.Bindings {
		role, ok := e.roles[b.RoleName]
		if !ok {
			continue
		}
		if !bindingMatchesResource(b, res) {
			continue
		}
		for _, perm := range role.Permissions {
			if b.ScopeKind != ScopeGlobal && IsGlobalOnlyPerm(perm) {
				continue
			}
			if e.cfg.SeparatePHIDuty && role.Name == "admin" && IsPHIContentPerm(perm) {
				continue
			}
			eff[perm] = struct{}{}
		}
	}

	if p.IsToken {
		allowed := make(map[Perm]struct{}, len(p.TokenScopes))
		for _, sp := range p.TokenScopes {
			if !IsForbiddenTokenScope(sp) {
				allowed[sp] = struct{}{}
			}
		}
		for perm := range eff {
			if _, ok := allowed[perm]; !ok {
				delete(eff, perm)
			}
		}
	}
	return eff
}

// Authorize checks whether p has perm on res, enforcing the 404 (invisible) vs 403 (forbidden) rule (api.md §4.5).
func (e *Evaluator) Authorize(p Principal, perm Perm, res Resource) error {
	if p.ID == "" {
		return errs.New(errs.KindUnauthenticated, "unauthenticated", "authentication required")
	}
	if !IsValidPerm(perm) {
		return errs.New(errs.KindValidation, "invalid_permission", fmt.Sprintf("unknown permission %q", perm))
	}
	if IsGlobalOnlyPerm(perm) && res.Kind == ResourceFlow {
		// Global-only permissions still evaluate against global bindings even if Flow context is passed.
	}

	eff := e.EffectivePermissions(p, res)
	if _, ok := eff[perm]; ok {
		return nil
	}

	if hasReadVisibility(eff, res.Kind) {
		return errs.New(errs.KindForbidden, "forbidden", fmt.Sprintf("missing permission %s", perm))
	}
	return errs.New(errs.KindNotFound, "not_found", "resource not found")
}

// CheckAccessReason enforces security.require_access_reason on PHI content access (api.md §4.4).
func (e *Evaluator) CheckAccessReason(perm Perm, reason string) error {
	if !e.cfg.RequireAccessReason || !IsPHIContentPerm(perm) {
		return nil
	}
	trimmed := strings.TrimSpace(reason)
	if trimmed == "" || len(trimmed) > 200 {
		return errs.New(errs.KindForbidden, "reason_required", "X-Access-Reason header (1..200 chars) is required for PHI content access")
	}
	return nil
}

// RequiresFourEyes reports whether action requires a second approver.
func (e *Evaluator) RequiresFourEyes(action string) bool {
	_, ok := e.fourEyes[action]
	return ok
}

// ValidateFourEyesApproval ensures the approver is distinct from the requester.
func (e *Evaluator) ValidateFourEyesApproval(requesterID, approverID string) error {
	if requesterID == "" || approverID == "" {
		return errs.New(errs.KindValidation, "invalid_principal", "requester and approver ids must be non-empty")
	}
	if requesterID == approverID {
		return errs.New(errs.KindForbidden, "self_approval_forbidden", "requester cannot approve their own four-eyes request")
	}
	return nil
}

// FlowScopeFilter filters flow list queries so out-of-scope flows are never disclosed.
type FlowScopeFilter struct {
	all     bool
	flowIDs map[string]struct{}
	tags    map[string]struct{}
	groups  map[string]struct{}
}

// AllFlowsScope returns a FlowScopeFilter matching every flow (for internal graph checks only).
func AllFlowsScope() FlowScopeFilter {
	return FlowScopeFilter{all: true}
}

// Allows reports whether a flow with the given id, tags, and group is visible under the filter.
func (f FlowScopeFilter) Allows(flowID string, tags []string, group string) bool {
	if f.all {
		return true
	}
	if _, ok := f.flowIDs[flowID]; ok {
		return true
	}
	if group != "" {
		if _, ok := f.groups[group]; ok {
			return true
		}
	}
	for _, t := range tags {
		if _, ok := f.tags[t]; ok {
			return true
		}
	}
	return false
}

// ScopeFilter builds a FlowScopeFilter for principals listing or querying flows under perm (e.g. flow:read).
func (e *Evaluator) ScopeFilter(p Principal, perm Perm) FlowScopeFilter {
	return e.scopeFilter(p, perm)
}

// HoldsPermission reports whether p holds perm under any global or scoped binding
// (respecting SeparatePHIDuty, IsGlobalOnlyPerm, and active API token scope intersection).
func (e *Evaluator) HoldsPermission(p Principal, perm Perm) bool {
	if p.ID == "" || !IsValidPerm(perm) {
		return false
	}
	sf := e.scopeFilter(p, perm)
	if sf.all || len(sf.flowIDs) > 0 || len(sf.tags) > 0 || len(sf.groups) > 0 {
		return true
	}
	eff := e.EffectivePermissions(p, Resource{Kind: ResourceGlobal})
	_, ok := eff[perm]
	return ok
}

func (e *Evaluator) scopeFilter(p Principal, perm Perm) FlowScopeFilter {
	filter := FlowScopeFilter{
		flowIDs: make(map[string]struct{}),
		tags:    make(map[string]struct{}),
		groups:  make(map[string]struct{}),
	}
	if p.ID == "" {
		return filter
	}

	var tokenSet map[Perm]struct{}
	if p.IsToken {
		tokenSet = make(map[Perm]struct{}, len(p.TokenScopes))
		for _, sp := range p.TokenScopes {
			if !IsForbiddenTokenScope(sp) {
				tokenSet[sp] = struct{}{}
			}
		}
		if _, ok := tokenSet[perm]; !ok {
			return filter
		}
	}

	for _, b := range p.Bindings {
		e.mu.RLock()
		role, ok := e.roles[b.RoleName]
		e.mu.RUnlock()
		if !ok {
			continue
		}
		if b.ScopeKind != ScopeGlobal && IsGlobalOnlyPerm(perm) {
			continue
		}
		if e.cfg.SeparatePHIDuty && role.Name == "admin" && IsPHIContentPerm(perm) {
			continue
		}
		if !roleHasPerm(role, perm) {
			continue
		}
		switch b.ScopeKind {
		case ScopeGlobal:
			filter.all = true
			return filter
		case ScopeFlows:
			for _, id := range bindingFlowIDs(b) {
				filter.flowIDs[id] = struct{}{}
			}
		case ScopeTag:
			if b.ScopeValue != "" {
				filter.tags[b.ScopeValue] = struct{}{}
			}
		case ScopeGroup:
			if b.ScopeValue != "" {
				filter.groups[b.ScopeValue] = struct{}{}
			}
		}
	}
	return filter
}

func bindingMatchesResource(b Binding, res Resource) bool {
	if b.ScopeKind == ScopeGlobal {
		return true
	}
	// Non-global bindings only apply to flow-owned resources (flows and messages).
	if res.Kind != ResourceFlow && res.Kind != ResourceMessage {
		return false
	}
	switch b.ScopeKind {
	case ScopeFlows:
		if res.FlowID == "" {
			return false
		}
		for _, id := range bindingFlowIDs(b) {
			if id == res.FlowID {
				return true
			}
		}
		return false
	case ScopeTag:
		if b.ScopeValue == "" {
			return false
		}
		for _, t := range res.FlowTags {
			if t == b.ScopeValue {
				return true
			}
		}
		return false
	case ScopeGroup:
		return b.ScopeValue != "" && res.FlowGroup == b.ScopeValue
	default:
		return false
	}
}

func bindingFlowIDs(b Binding) []string {
	if len(b.FlowIDs) > 0 {
		return b.FlowIDs
	}
	if b.ScopeValue == "" {
		return nil
	}
	parts := strings.Split(b.ScopeValue, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func roleHasPerm(r Role, perm Perm) bool {
	for _, p := range r.Permissions {
		if p == perm {
			return true
		}
	}
	return false
}

func hasReadVisibility(eff map[Perm]struct{}, kind ResourceKind) bool {
	has := func(p Perm) bool {
		_, ok := eff[p]
		return ok
	}
	switch kind {
	case ResourceFlow:
		return has(PermFlowRead)
	case ResourceMessage:
		return has(PermMessageReadMeta) || has(PermMessageReadContent)
	case ResourceUser:
		return has(PermUserRead)
	case ResourceConnection:
		return has(PermConnectionRead)
	case ResourceLibrary:
		return has(PermLibraryRead)
	case ResourceConfig:
		return has(PermConfigRead)
	case ResourceAlert:
		return has(PermAlertRead)
	case ResourceAudit:
		return has(PermAuditRead)
	case ResourceSystem:
		return has(PermSystemRead)
	default:
		return len(eff) > 0
	}
}
