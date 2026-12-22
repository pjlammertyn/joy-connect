// SPDX-License-Identifier: MPL-2.0

package authz

// Perm identifies a fine-grained RBAC permission (docs/spec/api.md §4.1).
type Perm string

const (
	// Flows
	PermFlowRead    Perm = "flow:read"
	PermFlowWrite   Perm = "flow:write"
	PermFlowDelete  Perm = "flow:delete"
	PermFlowDeploy  Perm = "flow:deploy"
	PermFlowOperate Perm = "flow:operate"

	// Messages
	PermMessageReadMeta    Perm = "message:read_meta"
	PermMessageReadContent Perm = "message:read_content"
	PermMessageReprocess   Perm = "message:reprocess"
	PermMessageResolve     Perm = "message:resolve"
	PermMessageExport      Perm = "message:export"
	PermMessageErase       Perm = "message:erase"

	// Scripts & Libraries
	PermScriptTest     Perm = "script:test"
	PermScriptLive     Perm = "script:live"
	PermLibraryRead    Perm = "library:read"
	PermLibraryWrite   Perm = "library:write"
	PermLibraryPublish Perm = "library:publish"
	PermLibraryApprove Perm = "library:approve"
	PermLibraryDelete  Perm = "library:delete"

	// Connections & Grants
	PermConnectionRead  Perm = "connection:read"
	PermConnectionWrite Perm = "connection:write"
	PermConnectionTest  Perm = "connection:test"
	PermGrantApprove    Perm = "grant:approve"

	// Configuration & Alerts
	PermConfigRead  Perm = "config:read"
	PermConfigWrite Perm = "config:write"
	PermAlertRead   Perm = "alert:read"
	PermAlertWrite  Perm = "alert:write"

	// GUI Modules
	PermGUIDesigner Perm = "gui:designer"
	PermGUIViewer   Perm = "gui:viewer"

	// Security & Administration
	PermUserRead         Perm = "user:read"
	PermUserWrite        Perm = "user:write"
	PermRoleWrite        Perm = "role:write"
	PermTokenOwn         Perm = "token:own"
	PermTokenAny         Perm = "token:any"
	PermSessionRevokeAny Perm = "session:revoke_any"
	PermAuditRead        Perm = "audit:read"
	PermAuditExport      Perm = "audit:export"
	PermSecretWrite      Perm = "secret:write"
	PermCertWrite        Perm = "cert:write"
	PermSystemRead       Perm = "system:read"
	PermSystemAdmin      Perm = "system:admin"
	PermStorageAdmin     Perm = "storage:admin"
	PermMetricsRead      Perm = "metrics:read"
	PermOperationReadAny Perm = "operation:read_any"
)

type permMeta struct {
	globalOnly       bool
	forbiddenOnToken bool
	phiContent       bool
}

var permRegistry = map[Perm]permMeta{
	PermFlowRead:           {},
	PermFlowWrite:          {},
	PermFlowDelete:         {},
	PermFlowDeploy:         {},
	PermFlowOperate:        {},
	PermMessageReadMeta:    {},
	PermMessageReadContent: {phiContent: true},
	PermMessageReprocess:   {},
	PermMessageResolve:     {},
	PermMessageExport:      {phiContent: true},
	PermMessageErase:       {},
	PermScriptTest:         {},
	PermScriptLive:         {},
	PermLibraryRead:        {},
	PermLibraryWrite:       {globalOnly: true},
	PermLibraryPublish:     {globalOnly: true},
	PermLibraryApprove:     {globalOnly: true},
	PermLibraryDelete:      {globalOnly: true},
	PermConnectionRead:     {},
	PermConnectionWrite:    {globalOnly: true},
	PermConnectionTest:     {},
	PermGrantApprove:       {globalOnly: true},
	PermConfigRead:         {globalOnly: true},
	PermConfigWrite:        {globalOnly: true},
	PermAlertRead:          {},
	PermAlertWrite:         {},
	PermGUIDesigner:        {forbiddenOnToken: true},
	PermGUIViewer:          {forbiddenOnToken: true},
	PermUserRead:           {globalOnly: true},
	PermUserWrite:          {globalOnly: true},
	PermRoleWrite:          {globalOnly: true},
	PermTokenOwn:           {globalOnly: true},
	PermTokenAny:           {globalOnly: true},
	PermSessionRevokeAny:   {globalOnly: true},
	PermAuditRead:          {globalOnly: true},
	PermAuditExport:        {globalOnly: true},
	PermSecretWrite:        {globalOnly: true},
	PermCertWrite:          {globalOnly: true},
	PermSystemRead:         {globalOnly: true},
	PermSystemAdmin:        {globalOnly: true},
	PermStorageAdmin:       {globalOnly: true},
	PermMetricsRead:        {globalOnly: true},
	PermOperationReadAny:   {globalOnly: true},
}

// AllPermissions returns a sorted slice of every valid permission.
func AllPermissions() []Perm {
	return []Perm{
		PermAlertRead, PermAlertWrite,
		PermAuditExport, PermAuditRead,
		PermCertWrite,
		PermConfigRead, PermConfigWrite,
		PermConnectionRead, PermConnectionTest, PermConnectionWrite,
		PermFlowDelete, PermFlowDeploy, PermFlowOperate, PermFlowRead, PermFlowWrite,
		PermGrantApprove,
		PermGUIDesigner, PermGUIViewer,
		PermLibraryApprove, PermLibraryDelete, PermLibraryPublish, PermLibraryRead, PermLibraryWrite,
		PermMessageErase, PermMessageExport, PermMessageReadContent, PermMessageReadMeta, PermMessageReprocess, PermMessageResolve,
		PermMetricsRead,
		PermOperationReadAny,
		PermRoleWrite,
		PermScriptLive, PermScriptTest,
		PermSecretWrite,
		PermSessionRevokeAny,
		PermStorageAdmin,
		PermSystemAdmin, PermSystemRead,
		PermTokenAny, PermTokenOwn,
		PermUserRead, PermUserWrite,
	}
}

// IsValidPerm reports whether p is a registered permission (wildcards rejected).
func IsValidPerm(p Perm) bool {
	_, ok := permRegistry[p]
	return ok
}

// IsGlobalOnlyPerm reports whether p can only be exercised through a global-scoped binding (api.md §4.3).
func IsGlobalOnlyPerm(p Perm) bool {
	m, ok := permRegistry[p]
	return ok && m.globalOnly
}

// IsForbiddenTokenScope reports whether p is barred from API token scopes (api.md §3.4).
func IsForbiddenTokenScope(p Perm) bool {
	m, ok := permRegistry[p]
	return ok && m.forbiddenOnToken
}

// IsPHIContentPerm reports whether p grants access to PHI payload content (api.md §4.4).
func IsPHIContentPerm(p Perm) bool {
	m, ok := permRegistry[p]
	return ok && m.phiContent
}

// BuiltInRoles returns fresh copies of the six immutable built-in roles (api.md §4.2).
func BuiltInRoles() map[string]Role {
	viewerPerms := []Perm{
		PermGUIViewer, PermFlowRead, PermMessageReadMeta, PermAlertRead, PermSystemRead,
	}
	operatorPerms := append(append([]Perm(nil), viewerPerms...),
		PermFlowOperate, PermFlowDeploy, PermMessageReprocess, PermMessageResolve, PermOperationReadAny,
	)
	phiReaderPerms := []Perm{
		PermGUIViewer, PermMessageReadContent, PermMessageExport,
	}
	flowDevPerms := []Perm{
		PermGUIDesigner, PermFlowRead, PermFlowWrite, PermScriptTest,
		PermLibraryRead, PermLibraryWrite, PermLibraryPublish,
		PermConnectionRead, PermConnectionTest, PermConfigRead, PermConfigWrite,
	}
	auditorPerms := []Perm{
		PermGUIViewer, PermAuditRead, PermAuditExport, PermFlowRead, PermMessageReadMeta,
		PermUserRead, PermConnectionRead, PermLibraryRead, PermConfigRead, PermAlertRead, PermSystemRead,
	}
	adminPerms := AllPermissions()

	return map[string]Role{
		"viewer": {
			Name:        "viewer",
			Description: "Read-only DAGs, message metadata, alerts, and system stats",
			BuiltIn:     true,
			Permissions: viewerPerms,
			Revision:    1,
		},
		"operator": {
			Name:        "operator",
			Description: "Viewer permissions plus flow deploy/operate and message reprocess/resolve",
			BuiltIn:     true,
			Permissions: operatorPerms,
			Revision:    1,
		},
		"phi-reader": {
			Name:        "phi-reader",
			Description: "Additive role granting PHI message content view and export",
			BuiltIn:     true,
			Permissions: phiReaderPerms,
			Revision:    1,
		},
		"flow-developer": {
			Name:        "flow-developer",
			Description: "Designer GUI, Flow DAG/script authoring, libraries, and config",
			BuiltIn:     true,
			Permissions: flowDevPerms,
			Revision:    1,
		},
		"auditor": {
			Name:        "auditor",
			Description: "Read-only system, flow, user, and audit log viewer/exporter",
			BuiltIn:     true,
			Permissions: auditorPerms,
			Revision:    1,
		},
		"admin": {
			Name:        "admin",
			Description: "Full administrative access (subject to separate_phi_duty policy)",
			BuiltIn:     true,
			Permissions: adminPerms,
			Revision:    1,
		},
	}
}
