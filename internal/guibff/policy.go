// SPDX-License-Identifier: MPL-2.0

package guibff

import (
	"path"
	"strings"
)

// IsRouteAllowed enforces hard BFF boundary policies between joy-connect-designer and joy-connect-viewer
// (SPEC §10, gui.md §3.1, m0-g0.md WP0.15).
func IsRouteAllowed(app, method, reqPath string) bool {
	if hasUnsafePath(reqPath) {
		return false
	}
	clean := path.Clean("/" + strings.TrimSpace(reqPath))
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		return false
	}

	// Health probes and static assets are always read-only GET/HEAD.
	if !isAPIProxyPath(clean) {
		return m == "GET" || m == "HEAD"
	}

	switch strings.ToLower(strings.TrimSpace(app)) {
	case "designer":
		return isDesignerAPIAllowed(clean)
	case "viewer":
		return isViewerAPIAllowed(m, clean)
	default:
		return false
	}
}

func isAPIProxyPath(cleanPath string) bool {
	return cleanPath == "/api" || strings.HasPrefix(cleanPath, "/api/") ||
		cleanPath == "/openapi.json" || cleanPath == "/metrics"
}

func isDesignerAPIAllowed(cleanPath string) bool {
	// Designer must never access live message payloads, search results, or PHI blobs (gui.md §3.1).
	if cleanPath == "/api/v1/blobs" || strings.HasPrefix(cleanPath, "/api/v1/blobs/") {
		return false
	}
	if strings.HasPrefix(cleanPath, "/api/v1/flows/") {
		rest := strings.TrimPrefix(cleanPath, "/api/v1/flows/")
		if _, afterFlow, ok := strings.Cut(rest, "/"); ok {
			if afterFlow == "messages" || strings.HasPrefix(afterFlow, "messages/") ||
				afterFlow == "search" || strings.HasPrefix(afterFlow, "search/") {
				return false
			}
		}
	}
	return true
}

func isDebugRoute(cleanPath string) bool {
	if cleanPath == "/api/v1/debug" || strings.HasPrefix(cleanPath, "/api/v1/debug/") {
		return true
	}
	if strings.HasPrefix(cleanPath, "/api/v1/flows/") {
		rest := strings.TrimPrefix(cleanPath, "/api/v1/flows/")
		if _, afterFlow, ok := strings.Cut(rest, "/"); ok {
			if afterFlow == "debug" || strings.HasPrefix(afterFlow, "debug/") {
				return true
			}
		}
	}
	return false
}

func isFlowExportRoute(cleanPath string) bool {
	if !strings.HasPrefix(cleanPath, "/api/v1/flows/") {
		return false
	}
	rest := strings.TrimPrefix(cleanPath, "/api/v1/flows/")
	_, afterFlow, ok := strings.Cut(rest, "/")
	return ok && (afterFlow == "export" || strings.HasPrefix(afterFlow, "export/"))
}

func isViewerBlockedAdminRoute(cleanPath string) bool {
	for _, pfx := range []string{"/api/v1/audit", "/api/v1/users", "/api/v1/roles", "/api/v1/sessions"} {
		if cleanPath == pfx || strings.HasPrefix(cleanPath, pfx+"/") {
			return true
		}
	}
	return false
}

func isViewerAPIAllowed(method, cleanPath string) bool {
	// Interactive Lua debugging and DAG simulation are Designer-only (SPEC §5.7, api.md §5.5).
	if isDebugRoute(cleanPath) {
		return false
	}
	// Viewer must never expose raw flow YAML/config snapshots.
	if isFlowExportRoute(cleanPath) {
		return false
	}
	// Audit trail, user/role management, and admin session management are Designer-only
	// to minimize Viewer's attack surface. Self-service /api/v1/me/* and /api/v1/auth/* stay allowed.
	if isViewerBlockedAdminRoute(cleanPath) {
		return false
	}
	// All other read-only API GET/HEAD routes (including /flows, /messages, /events, /metrics, /openapi.json)
	// are allowed through the Viewer BFF; Engine RBAC enforces permissions per user.
	if method == "GET" || method == "HEAD" {
		return true
	}

	// Self-service auth & session/MFA/token management
	if method == "POST" {
		switch cleanPath {
		case "/api/v1/auth/login",
			"/api/v1/auth/logout",
			"/api/v1/auth/webauthn/login/begin",
			"/api/v1/auth/webauthn/login/finish",
			"/api/v1/me/password",
			"/api/v1/me/mfa/totp",
			"/api/v1/me/mfa/totp/confirm",
			"/api/v1/me/mfa/recovery-codes",
			"/api/v1/me/webauthn/register/begin",
			"/api/v1/me/webauthn/register/finish",
			"/api/v1/me/webauthn/step-up/begin",
			"/api/v1/me/webauthn/step-up/finish",
			"/api/v1/me/tokens",
			"/api/v1/client-errors":
			return true
		}
		// Message browser operational actions in Viewer (POST only for search/export/reprocess/resolve)
		if isViewerMessageActionPOST(cleanPath) {
			return true
		}
		return false
	}

	if method == "DELETE" {
		switch cleanPath {
		case "/api/v1/me/mfa/totp":
			return true
		}
		if strings.HasPrefix(cleanPath, "/api/v1/me/sessions/") || strings.HasPrefix(cleanPath, "/api/v1/me/tokens/") || strings.HasPrefix(cleanPath, "/api/v1/me/webauthn/credentials/") {
			return true
		}
		return false
	}

	// All other mutating routes (flows, flow-links, libraries, scripts, connections, secrets,
	// certificates, users, roles, tokens, system settings, storage mutations) are hard-blocked.
	return false
}

func isViewerMessageActionPOST(cleanPath string) bool {
	if !strings.HasPrefix(cleanPath, "/api/v1/flows/") {
		return false
	}
	rest := strings.TrimPrefix(cleanPath, "/api/v1/flows/")
	_, afterFlow, ok := strings.Cut(rest, "/")
	if !ok {
		return false
	}
	switch afterFlow {
	case "search", "messages/search", "messages/export", "messages/reprocess":
		return true
	}
	if strings.HasPrefix(afterFlow, "messages/") {
		parts := strings.Split(strings.TrimPrefix(afterFlow, "messages/"), "/")
		if len(parts) == 2 && parts[0] != "" && (parts[1] == "reprocess" || parts[1] == "resolve") {
			return true
		}
		if len(parts) == 4 && parts[0] != "" && parts[1] == "nodes" && parts[2] != "" && (parts[3] == "retry" || parts[3] == "resolve") {
			return true
		}
	}
	return false
}

func hasUnsafePath(raw string) bool {
	if raw == "" || strings.ContainsRune(raw, '\\') || strings.ContainsRune(raw, 0) {
		return true
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "%2e%2e") ||
		strings.Contains(lower, ".%2e") ||
		strings.Contains(lower, "%2e.") ||
		strings.Contains(lower, "..%2f") ||
		strings.Contains(lower, "%2f") ||
		strings.Contains(lower, "%5c") ||
		strings.Contains(lower, "%00") {
		return true
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}
