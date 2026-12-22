// SPDX-License-Identifier: MPL-2.0

package authz

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestAuthorizeMatrixRolesScopesPermissionsResources(t *testing.T) {
	ev, err := NewEvaluator(nil, PolicyConfig{})
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}

	flowTarget := Resource{
		Kind:      ResourceFlow,
		FlowID:    "flow-adt",
		FlowTags:  []string{"adt", "dev"},
		FlowGroup: "clinical",
	}
	otherFlow := Resource{
		Kind:      ResourceFlow,
		FlowID:    "flow-lab",
		FlowTags:  []string{"lab", "prod"},
		FlowGroup: "diagnostics",
	}
	msgTarget := Resource{
		Kind:      ResourceMessage,
		FlowID:    "flow-adt",
		FlowTags:  []string{"adt", "dev"},
		FlowGroup: "clinical",
	}
	userRes := Resource{Kind: ResourceUser}
	auditRes := Resource{Kind: ResourceAudit}

	type expectation struct {
		perm Perm
		res  Resource
		want errs.Kind // empty means allowed (nil)
	}

	matrix := []struct {
		roleName string
		scope    Binding
		checks   []expectation
	}{
		{
			roleName: "viewer",
			scope:    Binding{RoleName: "viewer", ScopeKind: ScopeGlobal},
			checks: []expectation{
				{PermFlowRead, flowTarget, ""},
				{PermFlowWrite, flowTarget, errs.KindForbidden}, // visible flow -> 403
				{PermMessageReadMeta, msgTarget, ""},
				{PermMessageReadContent, msgTarget, errs.KindForbidden}, // visible message -> 403
				{PermUserWrite, userRes, errs.KindNotFound},             // user:read absent -> 404
				{PermAuditRead, auditRes, errs.KindNotFound},            // audit:read absent -> 404
			},
		},
		{
			roleName: "operator",
			scope:    Binding{RoleName: "operator", ScopeKind: ScopeTag, ScopeValue: "dev"},
			checks: []expectation{
				{PermFlowRead, flowTarget, ""},
				{PermFlowOperate, flowTarget, ""},
				{PermFlowDeploy, flowTarget, ""},
				{PermFlowWrite, flowTarget, errs.KindForbidden},
				{PermFlowRead, otherFlow, errs.KindNotFound},    // out of tag scope -> 404
				{PermFlowOperate, otherFlow, errs.KindNotFound}, // out of tag scope -> 404
				{PermMessageResolve, msgTarget, ""},
				{PermSystemRead, Resource{Kind: ResourceSystem}, errs.KindNotFound}, // global-only not granted by tag scope
			},
		},
		{
			roleName: "phi-reader",
			scope:    Binding{RoleName: "phi-reader", ScopeKind: ScopeGroup, ScopeValue: "clinical"},
			checks: []expectation{
				{PermMessageReadContent, msgTarget, ""},
				{PermMessageExport, msgTarget, ""},
				{PermMessageErase, msgTarget, errs.KindForbidden}, // message:read_content grants message visibility -> 403
				{PermMessageReadContent, Resource{Kind: ResourceMessage, FlowID: "flow-lab", FlowGroup: "diagnostics"}, errs.KindNotFound},
			},
		},
		{
			roleName: "flow-developer",
			scope:    Binding{RoleName: "flow-developer", ScopeKind: ScopeFlows, FlowIDs: []string{"flow-adt"}},
			checks: []expectation{
				{PermFlowRead, flowTarget, ""},
				{PermFlowWrite, flowTarget, ""},
				{PermScriptTest, flowTarget, ""},
				{PermFlowDeploy, flowTarget, errs.KindForbidden},
				{PermFlowRead, otherFlow, errs.KindNotFound},
				{PermConfigWrite, Resource{Kind: ResourceConfig}, errs.KindNotFound}, // global-only blocked on flow-scoped binding
			},
		},
		{
			roleName: "auditor",
			scope:    Binding{RoleName: "auditor", ScopeKind: ScopeGlobal},
			checks: []expectation{
				{PermAuditRead, auditRes, ""},
				{PermAuditExport, auditRes, ""},
				{PermUserRead, userRes, ""},
				{PermUserWrite, userRes, errs.KindForbidden}, // user:read gives visibility -> 403
				{PermMessageReadContent, msgTarget, errs.KindForbidden},
			},
		},
		{
			roleName: "admin",
			scope:    Binding{RoleName: "admin", ScopeKind: ScopeGlobal},
			checks: []expectation{
				{PermFlowWrite, flowTarget, ""},
				{PermMessageReadContent, msgTarget, ""},
				{PermUserWrite, userRes, ""},
				{PermAuditExport, auditRes, ""},
				{PermGUIDesigner, Resource{Kind: ResourceGlobal}, ""},
				{PermGUIViewer, Resource{Kind: ResourceGlobal}, ""},
			},
		},
	}

	for _, row := range matrix {
		p := Principal{ID: "u-" + row.roleName, Type: "user", Bindings: []Binding{row.scope}}
		for _, chk := range row.checks {
			err := ev.Authorize(p, chk.perm, chk.res)
			if chk.want == "" {
				if err != nil {
					t.Errorf("role %s (%s) perm %s: got %v, want nil", row.roleName, row.scope.ScopeKind, chk.perm, err)
				}
			} else {
				if err == nil || !errs.HasKind(err, chk.want) {
					t.Errorf("role %s (%s) perm %s: got %v, want kind %s", row.roleName, row.scope.ScopeKind, chk.perm, err, chk.want)
				}
			}
		}
	}

	// Non-global binding of admin must NEVER grant global-only permissions (escalation guard).
	scopedAdmin := Principal{
		ID:       "u-scoped-admin",
		Type:     "user",
		Bindings: []Binding{{RoleName: "admin", ScopeKind: ScopeTag, ScopeValue: "dev"}},
	}
	if err := ev.Authorize(scopedAdmin, PermUserWrite, userRes); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("scoped admin leaked user:write: %v", err)
	}
	if err := ev.Authorize(scopedAdmin, PermFlowWrite, flowTarget); err != nil {
		t.Fatalf("scoped admin denied flow:write on matching tag: %v", err)
	}
}

func TestPoliciesTokensScopeFilterAndMonotonicity(t *testing.T) {
	ev, err := NewEvaluator([]Role{
		{Name: "custom-ops", Permissions: []Perm{PermFlowRead, PermFlowOperate}},
	}, PolicyConfig{
		SeparatePHIDuty:     true,
		RequireAccessReason: true,
		FourEyes:            []string{"grant:approve", "message:erase"},
	})
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}

	msgRes := Resource{Kind: ResourceMessage, FlowID: "f1"}
	admin := Principal{
		ID:       "admin-1",
		Type:     "user",
		Bindings: []Binding{{RoleName: "admin", ScopeKind: ScopeGlobal}},
	}
	// separate_phi_duty removes message:read_content and message:export from admin.
	if err := ev.Authorize(admin, PermMessageReadContent, msgRes); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected 403 for admin under separate_phi_duty, got %v", err)
	}
	// Adding phi-reader restores it (monotonicity).
	adminPlusPHI := admin
	adminPlusPHI.Bindings = append(append([]Binding(nil), admin.Bindings...), Binding{RoleName: "phi-reader", ScopeKind: ScopeGlobal})
	if err := ev.Authorize(adminPlusPHI, PermMessageReadContent, msgRes); err != nil {
		t.Fatalf("expected nil with phi-reader binding added, got %v", err)
	}

	// Monotonicity across all permissions: union of bindings >= single binding.
	single := ev.EffectivePermissions(admin, msgRes)
	combined := ev.EffectivePermissions(adminPlusPHI, msgRes)
	for perm := range single {
		if _, ok := combined[perm]; !ok {
			t.Fatalf("monotonicity violated: permission %s disappeared after adding binding", perm)
		}
	}

	// Token scope intersection + forbidden gui:* scopes on tokens.
	tokenPrincipal := Principal{
		ID:          "svc-1",
		Type:        "service",
		Bindings:    []Binding{{RoleName: "admin", ScopeKind: ScopeGlobal}},
		IsToken:     true,
		TokenScopes: []Perm{PermFlowRead, PermGUIDesigner},
	}
	if err := ev.Authorize(tokenPrincipal, PermFlowRead, Resource{Kind: ResourceFlow, FlowID: "f1"}); err != nil {
		t.Fatalf("token flow:read failed: %v", err)
	}
	if err := ev.Authorize(tokenPrincipal, PermFlowWrite, Resource{Kind: ResourceFlow, FlowID: "f1"}); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected token flow:write 403, got %v", err)
	}
	if err := ev.Authorize(tokenPrincipal, PermGUIDesigner, Resource{Kind: ResourceGlobal}); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("token must never gain gui:designer: %v", err)
	}
	if _, ok := ev.EffectivePermissions(tokenPrincipal, Resource{Kind: ResourceGlobal})[PermGUIDesigner]; ok {
		t.Fatal("EffectivePermissions leaked gui:designer to token")
	}

	// RequireAccessReason & FourEyes checks.
	if err := ev.CheckAccessReason(PermMessageReadContent, ""); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected forbidden for empty access reason, got %v", err)
	}
	if err := ev.CheckAccessReason(PermMessageReadContent, "Investigating ticket INC-123"); err != nil {
		t.Fatalf("valid access reason failed: %v", err)
	}
	if !ev.RequiresFourEyes("grant:approve") || ev.RequiresFourEyes("flow:read") {
		t.Fatal("unexpected RequiresFourEyes results")
	}
	if err := ev.ValidateFourEyesApproval("u1", "u1"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected 403 for self-approval, got %v", err)
	}
	if err := ev.ValidateFourEyesApproval("u1", "u2"); err != nil {
		t.Fatalf("distinct approver failed: %v", err)
	}

	// ScopeFilter must never allow out-of-scope flows.
	scopedUser := Principal{
		ID:   "dev-1",
		Type: "user",
		Bindings: []Binding{
			{RoleName: "flow-developer", ScopeKind: ScopeTag, ScopeValue: "adt"},
			{RoleName: "custom-ops", ScopeKind: ScopeGroup, ScopeValue: "lab-grp"},
			{RoleName: "viewer", ScopeKind: ScopeFlows, ScopeValue: "f-explicit"},
		},
	}
	sf := ev.ScopeFilter(scopedUser, PermFlowRead)
	if !sf.Allows("f-any", []string{"adt"}, "") || !sf.Allows("f-any", nil, "lab-grp") || !sf.Allows("f-explicit", nil, "") {
		t.Fatal("ScopeFilter rejected in-scope flow")
	}
	if sf.Allows("f-secret", []string{"billing"}, "finance") {
		t.Fatal("ScopeFilter leaked out-of-scope flow")
	}
}

func TestInvalidCustomRolesAndWildcardRejection(t *testing.T) {
	if _, err := NewEvaluator([]Role{{Name: "wild*", Permissions: []Perm{PermFlowRead}}}, PolicyConfig{}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for wildcard role name, got %v", err)
	}
	if _, err := NewEvaluator([]Role{{Name: "star-perm", Permissions: []Perm{"*"}}}, PolicyConfig{}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for '*' permission, got %v", err)
	}
	if _, err := NewEvaluator([]Role{{Name: "viewer", Permissions: []Perm{PermFlowRead}}}, PolicyConfig{}); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected conflict overriding built-in role, got %v", err)
	}
}

func TestAuthzSQLiteStore(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "authz.db"),
		Durability: sqlite.DurabilityFull,
		ReaderPool: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	fc := clock.NewFake(time.Unix(1700000000, 0))
	st, err := NewStore(db, fc, ids.NewGenerator(fc, nil))
	if err != nil {
		t.Fatal(err)
	}

	if err := st.SeedBuiltInRoles(ctx); err != nil {
		t.Fatalf("SeedBuiltInRoles: %v", err)
	}
	roles, err := st.ListRoles(ctx)
	if err != nil || len(roles) != 6 {
		t.Fatalf("ListRoles = (%d, %v), want 6", len(roles), err)
	}

	// Custom role lifecycle
	custom := Role{Name: "ops-lite", Description: "lite ops", Permissions: []Perm{PermFlowRead, PermFlowOperate}}
	if err := st.CreateRole(ctx, custom); err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	if err := st.CreateRole(ctx, custom); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("duplicate CreateRole = %v, want conflict", err)
	}
	got, err := st.GetRole(ctx, "ops-lite")
	if err != nil || got.Revision != 1 || len(got.Permissions) != 2 {
		t.Fatalf("GetRole = (%+v, %v)", got, err)
	}

	custom.Description = "updated"
	custom.Revision = 1
	if err := st.UpdateRole(ctx, custom); err != nil {
		t.Fatalf("UpdateRole: %v", err)
	}
	if err := st.UpdateRole(ctx, custom); !errs.HasKind(err, errs.KindPreconditionFailed) {
		t.Fatalf("stale UpdateRole = %v, want precondition_failed", err)
	}

	// Built-in role cannot be mutated or deleted
	if err := st.UpdateRole(ctx, Role{Name: "viewer", Permissions: []Perm{PermFlowRead}}); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected conflict updating built-in role, got %v", err)
	}
	if err := st.DeleteRole(ctx, "viewer"); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected conflict deleting built-in role, got %v", err)
	}

	// Create a global-only custom role to verify non-global binding rejection.
	globalOnly := Role{Name: "sys-only", Permissions: []Perm{PermSystemAdmin}}
	if err := st.CreateRole(ctx, globalOnly); err != nil {
		t.Fatal(err)
	}

	// Insert a user row to satisfy foreign key on role_bindings.
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "_users",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO users(id, username, created_at_ns, updated_at_ns) VALUES('u1', 'alice', 1, 1)`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.PutBindings(ctx, "u1", []Binding{
		{RoleName: "sys-only", ScopeKind: ScopeTag, ScopeValue: "dev"},
	}, "admin"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error binding global-only role to tag scope, got %v", err)
	}

	if err := st.PutBindings(ctx, "u1", []Binding{
		{RoleName: "ops-lite", ScopeKind: ScopeFlows, FlowIDs: []string{"f1", "f2"}},
		{RoleName: "sys-only", ScopeKind: ScopeGlobal},
	}, "admin"); err != nil {
		t.Fatalf("PutBindings: %v", err)
	}

	bindings, err := st.ListBindings(ctx, "u1")
	if err != nil || len(bindings) != 2 {
		t.Fatalf("ListBindings = (%+v, %v)", bindings, err)
	}

	if err := st.DeleteRole(ctx, "ops-lite"); err != nil {
		t.Fatalf("DeleteRole: %v", err)
	}

	// Additional coverage for authz policy & store validation branches.
	ev, _ := NewEvaluator(nil, PolicyConfig{RequireAccessReason: true, FourEyes: []string{"grant:approve"}})
	if err := ev.Authorize(Principal{}, PermFlowRead, Resource{Kind: ResourceFlow}); !errs.HasKind(err, errs.KindUnauthenticated) {
		t.Fatalf("expected unauthenticated, got %v", err)
	}
	if err := ev.Authorize(Principal{ID: "u1"}, Perm("bad:perm"), Resource{Kind: ResourceFlow}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid permission error, got %v", err)
	}
	if err := ev.CheckAccessReason(PermMessageReadContent, string(make([]byte, 201))); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected reason_required for >200 chars, got %v", err)
	}
	if err := ev.ValidateFourEyesApproval("", "u2"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for empty requester, got %v", err)
	}
	// Visibility 403 checks across remaining resource kinds
	auditor := Principal{ID: "aud", Bindings: []Binding{{RoleName: "auditor", ScopeKind: ScopeGlobal}}}
	for _, tc := range []struct {
		perm Perm
		kind ResourceKind
	}{
		{PermConnectionWrite, ResourceConnection},
		{PermLibraryWrite, ResourceLibrary},
		{PermConfigWrite, ResourceConfig},
		{PermAlertWrite, ResourceAlert},
		{PermSystemAdmin, ResourceSystem},
	} {
		if err := ev.Authorize(auditor, tc.perm, Resource{Kind: tc.kind}); !errs.HasKind(err, errs.KindForbidden) {
			t.Errorf("auditor %s on %s = %v, want forbidden", tc.perm, tc.kind, err)
		}
	}
	// ScopeFilter global + token without perm
	if !ev.ScopeFilter(auditor, PermFlowRead).Allows("any", nil, "") {
		t.Fatal("global auditor ScopeFilter should allow all flows")
	}
	tokNoPerm := Principal{ID: "t1", IsToken: true, Bindings: auditor.Bindings, TokenScopes: []Perm{PermAlertRead}}
	if ev.ScopeFilter(tokNoPerm, PermFlowRead).Allows("any", nil, "") {
		t.Fatal("token without flow:read should not pass ScopeFilter")
	}

	if _, err := NewStore(nil, nil, nil); err == nil {
		t.Fatal("expected NewStore(nil) error")
	}
	if _, err := st.GetRole(ctx, "does-not-exist"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound, got %v", err)
	}
	if err := st.UpdateRole(ctx, Role{Name: "does-not-exist", Permissions: []Perm{PermFlowRead}}); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound on UpdateRole, got %v", err)
	}
	if err := st.DeleteRole(ctx, "does-not-exist"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound on DeleteRole, got %v", err)
	}
	if err := st.PutBindings(ctx, "", nil, "admin"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty principal error, got %v", err)
	}
	if err := st.PutBindings(ctx, "u1", []Binding{{RoleName: "viewer", ScopeKind: "bad"}}, "admin"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid scope kind error, got %v", err)
	}
	if err := st.PutBindings(ctx, "u1", []Binding{{RoleName: "viewer", ScopeKind: ScopeTag}}, "admin"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty scope value error, got %v", err)
	}
	if err := st.PutBindings(ctx, "u1", []Binding{{RoleName: "missing-role", ScopeKind: ScopeGlobal}}, "admin"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected unknown role error, got %v", err)
	}
	if err := st.CreateRole(ctx, Role{Name: "bad*", Permissions: []Perm{PermFlowRead}}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected wildcard role name error, got %v", err)
	}
	if err := st.CreateRole(ctx, Role{Name: "badperm", Permissions: []Perm{"flow:*"}}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected wildcard perm error, got %v", err)
	}
	if err := st.CreateRole(ctx, Role{Name: "viewer", Permissions: []Perm{PermFlowRead}}); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected conflict creating built-in role, got %v", err)
	}
	if err := st.UpdateRole(ctx, Role{Name: "bad*", Permissions: []Perm{PermFlowRead}}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation updating bad role name, got %v", err)
	}

	// Default nil clock/idg + closed DB error paths
	stDef, err := NewStore(db, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := stDef.GetRole(ctx, "viewer"); err == nil {
		t.Fatal("expected GetRole error on closed DB")
	}
	if _, err := stDef.ListRoles(ctx); err == nil {
		t.Fatal("expected ListRoles error on closed DB")
	}
	if _, err := stDef.ListBindings(ctx, "u1"); err == nil {
		t.Fatal("expected ListBindings error on closed DB")
	}
	if err := stDef.SeedBuiltInRoles(ctx); err == nil {
		t.Fatal("expected SeedBuiltInRoles error on closed DB")
	}
	if err := stDef.CreateRole(ctx, Role{Name: "x", Permissions: []Perm{PermFlowRead}}); err == nil {
		t.Fatal("expected CreateRole error on closed DB")
	}
	if err := stDef.UpdateRole(ctx, Role{Name: "x", Permissions: []Perm{PermFlowRead}}); err == nil {
		t.Fatal("expected UpdateRole error on closed DB")
	}
	if err := stDef.DeleteRole(ctx, "x"); err == nil {
		t.Fatal("expected DeleteRole error on closed DB")
	}
	if err := stDef.PutBindings(ctx, "u1", []Binding{{RoleName: "viewer", ScopeKind: ScopeGlobal}}, "admin"); err == nil {
		t.Fatal("expected PutBindings error on closed DB")
	}

	// Policy edge branches: ScopeFlows empty FlowID, ScopeTag empty ScopeValue, CheckAccessReason disabled
	evNoReason, _ := NewEvaluator(nil, PolicyConfig{RequireAccessReason: false})
	if err := evNoReason.CheckAccessReason(PermMessageReadContent, ""); err != nil {
		t.Fatalf("CheckAccessReason disabled should allow empty: %v", err)
	}
	if !bindingMatchesResource(Binding{ScopeKind: ScopeGlobal}, Resource{Kind: ResourceFlow}) {
		t.Fatal("ScopeGlobal should match")
	}
	if bindingMatchesResource(Binding{ScopeKind: ScopeFlows, ScopeValue: "f1"}, Resource{Kind: ResourceFlow, FlowID: ""}) {
		t.Fatal("ScopeFlows with empty target FlowID should not match")
	}
	if bindingMatchesResource(Binding{ScopeKind: ScopeTag, ScopeValue: ""}, Resource{Kind: ResourceFlow, FlowTags: []string{"a"}}) {
		t.Fatal("ScopeTag with empty ScopeValue should not match")
	}
	if bindingMatchesResource(Binding{ScopeKind: "invalid"}, Resource{Kind: ResourceFlow}) {
		t.Fatal("invalid ScopeKind should not match")
	}
	if len(bindingFlowIDs(Binding{ScopeKind: ScopeFlows})) != 0 {
		t.Fatal("expected empty bindingFlowIDs")
	}

	if err := ev.SetCustomRoles([]Role{{Name: "live-custom", Permissions: []Perm{PermFlowRead}}}); err != nil {
		t.Fatalf("SetCustomRoles valid: %v", err)
	}
	if err := ev.Authorize(Principal{ID: "p-live", Bindings: []Binding{{RoleName: "live-custom", ScopeKind: ScopeGlobal}}}, PermFlowRead, Resource{Kind: ResourceFlow}); err != nil {
		t.Fatalf("Authorize after SetCustomRoles: %v", err)
	}
	if err := ev.SetCustomRoles([]Role{{Name: "viewer", Permissions: []Perm{PermFlowRead}}}); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected conflict overriding built-in via SetCustomRoles, got %v", err)
	}
	if !ev.HoldsPermission(Principal{ID: "p-live", Bindings: []Binding{{RoleName: "live-custom", ScopeKind: ScopeFlows, FlowIDs: []string{"f1"}}}}, PermFlowRead) {
		t.Fatal("expected HoldsPermission true for scoped live-custom principal")
	}
	if ev.HoldsPermission(Principal{}, PermFlowRead) {
		t.Fatal("expected HoldsPermission false for empty principal")
	}
	scopedDev := Principal{
		ID:       "p-dev-tag",
		Bindings: []Binding{{RoleName: "flow-developer", ScopeKind: ScopeTag, ScopeValue: "dev"}},
	}
	if !ev.HoldsPermission(scopedDev, PermGUIDesigner) || ev.HoldsPermission(scopedDev, PermGUIViewer) {
		t.Fatalf("unexpected GUI HoldsPermission for scoped flow-developer")
	}
}
