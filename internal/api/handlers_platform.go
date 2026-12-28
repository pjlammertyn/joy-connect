// SPDX-License-Identifier: MPL-2.0

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/library"
	"github.com/pjlammertyn/joy-connect/internal/logging"
)

// PlatformRouteDeps configures M7–M9 connections, grants, versioned libraries, blobs, and DICOM conformance routes.
type PlatformRouteDeps struct {
	Blobs          *blob.Store
	Connections    *connections.Store
	Libraries      *library.Store
	Authz          *authz.Evaluator
	Audit          *audit.Store
	Prober         connections.Prober
	MaxBodySize    int64
	TrustedProxies []string
}

// ConnectionListResponse wraps connection profiles.
type ConnectionListResponse struct {
	Items []connections.Profile `json:"items"`
}

// GrantListResponse wraps flow connection grants.
type GrantListResponse struct {
	Items []connections.Grant `json:"items"`
}

// CreateGrantRequest creates or updates a flow connection grant.
type CreateGrantRequest struct {
	FlowID       string   `json:"flow_id"`
	ProfileName  string   `json:"profile_name"`
	Capabilities []string `json:"capabilities"`
}

// LibraryVersionsListResponse wraps versioned library packs and user drafts/releases.
type LibraryVersionsListResponse struct {
	Items []library.LibraryVersion `json:"items"`
}

// WhereUsedResponse wraps where-used references for a library.
type WhereUsedResponse struct {
	Items []library.WhereUsedRef `json:"items"`
}

// RunLibraryTestsRequest provides optional mock stubs for offline library tests.
type RunLibraryTestsRequest struct {
	Mocks map[string]any `json:"mocks,omitempty"`
}

// RegisterPlatformRoutes mounts M7–M9 connection profiles, grants, versioned libraries, blobs, and DICOM conformance endpoints.
func RegisterPlatformRoutes(reg *Registry, deps PlatformRouteDeps) error {
	if reg == nil {
		return errs.New(errs.KindValidation, "nil_route_registry", "route registry must not be nil")
	}
	maxBody := deps.MaxBodySize
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}

	routes := []Route{
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/connections",
			ID:           "listConnections",
			Summary:      "List connection profiles (secrets redacted)",
			Tags:         []string{"connections"},
			Permission:   authz.PermConnectionRead,
			ResourceKind: authz.ResourceConnection,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(ConnectionListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Connections == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "connections_not_configured", "connections store not configured"))
					return
				}
				items, err := deps.Connections.ListProfiles(r.Context())
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				redacted := make([]connections.Profile, len(items))
				for i, p := range items {
					redacted[i] = p.Redacted()
				}
				WriteJSON(w, http.StatusOK, ConnectionListResponse{Items: redacted})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/connections",
			ID:           "createConnection",
			Summary:      "Create or update a named connection profile",
			Tags:         []string{"connections"},
			Permission:   authz.PermConnectionWrite,
			ResourceKind: authz.ResourceConnection,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "connection.upsert",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(connections.Profile{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(connections.Profile{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Connections == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "connections_not_configured", "connections store not configured"))
					return
				}
				var p connections.Profile
				if err := DecodeJSON(r, &p, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if ac, ok := AuthFromContext(r.Context()); ok {
					p.UpdatedBy = ac.Principal.Name
				}
				stored, err := deps.Connections.UpsertProfile(r.Context(), p)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, stored.Redacted())
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/connections/{name}",
			ID:           "getConnection",
			Summary:      "Fetch a single connection profile",
			Tags:         []string{"connections"},
			Permission:   authz.PermConnectionRead,
			ResourceKind: authz.ResourceConnection,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(connections.Profile{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Connections == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "connections_not_configured", "connections store not configured"))
					return
				}
				p, err := deps.Connections.GetProfile(r.Context(), r.PathValue("name"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, p.Redacted())
			}),
		},
		{
			Method:       http.MethodPut,
			Pattern:      "/api/v1/connections/{name}",
			ID:           "updateConnection",
			Summary:      "Update a connection profile by name",
			Tags:         []string{"connections"},
			Permission:   authz.PermConnectionWrite,
			ResourceKind: authz.ResourceConnection,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "connection.update",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(connections.Profile{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(connections.Profile{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Connections == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "connections_not_configured", "connections store not configured"))
					return
				}
				var p connections.Profile
				if err := DecodeJSON(r, &p, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				p.Name = r.PathValue("name")
				if ac, ok := AuthFromContext(r.Context()); ok {
					p.UpdatedBy = ac.Principal.Name
				}
				stored, err := deps.Connections.UpsertProfile(r.Context(), p)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, stored.Redacted())
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/connections/{name}",
			ID:           "deleteConnection",
			Summary:      "Delete a connection profile",
			Tags:         []string{"connections"},
			Permission:   authz.PermConnectionWrite,
			ResourceKind: authz.ResourceConnection,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "connection.delete",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Connections == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "connections_not_configured", "connections store not configured"))
					return
				}
				if err := deps.Connections.DeleteProfile(r.Context(), r.PathValue("name")); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/connections/{name}/test",
			ID:           "testConnection",
			Summary:      "Probe a connection profile with safe minimal check",
			Tags:         []string{"connections"},
			Permission:   authz.PermConnectionTest,
			ResourceKind: authz.ResourceConnection,
			Audit:        AuditAsync,
			AuditAction:  "connection.test",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(connections.TestResult{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Connections == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "connections_not_configured", "connections store not configured"))
					return
				}
				res, err := deps.Connections.TestProfile(r.Context(), r.PathValue("name"), deps.Prober)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, res)
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/grants",
			ID:           "listGrants",
			Summary:      "List connection grants across flows",
			Tags:         []string{"connections", "grants"},
			Permission:   authz.PermConnectionRead,
			ResourceKind: authz.ResourceConnection,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(GrantListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Connections == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "connections_not_configured", "connections store not configured"))
					return
				}
				q := r.URL.Query()
				items, err := deps.Connections.ListGrants(r.Context(), q.Get("flow_id"), q.Get("profile_name"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, GrantListResponse{Items: items})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/grants",
			ID:           "requestGrant",
			Summary:      "Create or update a flow connection grant (starts pending approval)",
			Tags:         []string{"connections", "grants"},
			Permission:   authz.PermConnectionWrite,
			ResourceKind: authz.ResourceConnection,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "grant.request",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(CreateGrantRequest{}),
			Responses:    map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(connections.Grant{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Connections == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "connections_not_configured", "connections store not configured"))
					return
				}
				var req CreateGrantRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				requestedBy := ""
				if ac, ok := AuthFromContext(r.Context()); ok {
					requestedBy = ac.Principal.ID
				}
				g, err := deps.Connections.UpsertGrantBy(r.Context(), req.FlowID, req.ProfileName, req.Capabilities, requestedBy)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusCreated, g)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/grants/{id}/approve",
			ID:           "approveGrant",
			Summary:      "Admin-approve a flow connection grant",
			Tags:         []string{"connections", "grants"},
			Permission:   authz.PermGrantApprove,
			ResourceKind: authz.ResourceConnection,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "grant.approve",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(connections.Grant{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Connections == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "connections_not_configured", "connections store not configured"))
					return
				}
				approver := ""
				if ac, ok := AuthFromContext(r.Context()); ok {
					approver = ac.Principal.ID
				}
				if approver == "" {
					WriteProblem(w, r, errs.New(errs.KindForbidden, "conn.invalid_approver", "authenticated principal ID required to approve grant"))
					return
				}
				g, err := deps.Connections.ApproveGrant(r.Context(), r.PathValue("id"), approver)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, g)
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/grants/{id}",
			ID:           "deleteGrant",
			Summary:      "Revoke a flow connection grant",
			Tags:         []string{"connections", "grants"},
			Permission:   authz.PermGrantApprove,
			ResourceKind: authz.ResourceConnection,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "grant.delete",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Connections == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "connections_not_configured", "connections store not configured"))
					return
				}
				if err := deps.Connections.DeleteGrant(r.Context(), r.PathValue("id")); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/library-versions",
			ID:           "listLibraryVersions",
			Summary:      "List embedded std.* packs and versioned Lua libraries",
			Tags:         []string{"libraries"},
			Permission:   authz.PermLibraryRead,
			ResourceKind: authz.ResourceLibrary,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(LibraryVersionsListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Libraries == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "libraries_not_configured", "library store not configured"))
					return
				}
				q := r.URL.Query()
				includeDrafts := q.Get("include_drafts") != "false"
				items, err := deps.Libraries.List(r.Context(), q.Get("prefix"), includeDrafts)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, LibraryVersionsListResponse{Items: items})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/library-versions",
			ID:           "saveLibraryDraft",
			Summary:      "Create or update a draft version of a Lua library",
			Tags:         []string{"libraries"},
			Permission:   authz.PermLibraryWrite,
			ResourceKind: authz.ResourceLibrary,
			Audit:        AuditAsync,
			AuditAction:  "library_version.save",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(library.LibraryVersion{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(library.LibraryVersion{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Libraries == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "libraries_not_configured", "library store not configured"))
					return
				}
				var lv library.LibraryVersion
				if err := DecodeJSON(r, &lv, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if ac, ok := AuthFromContext(r.Context()); ok && ac.Principal.Name != "" {
					lv.CreatedBy = ac.Principal.Name
				}
				stored, err := deps.Libraries.SaveDraft(r.Context(), lv)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, stored)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/library-versions/{name}/{version}/publish",
			ID:           "publishLibraryVersion",
			Summary:      "Publish an immutable version of a Lua library",
			Tags:         []string{"libraries"},
			Permission:   authz.PermLibraryPublish,
			ResourceKind: authz.ResourceLibrary,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "library_version.publish",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(library.LibraryVersion{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Libraries == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "libraries_not_configured", "library store not configured"))
					return
				}
				approver := ""
				if ac, ok := AuthFromContext(r.Context()); ok {
					approver = ac.Principal.Name
				}
				pub, err := deps.Libraries.Publish(r.Context(), r.PathValue("name"), r.PathValue("version"), approver)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, pub)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/library-versions/{name}/{version}/test",
			ID:           "testLibraryVersion",
			Summary:      "Run offline unit tests for a library version",
			Tags:         []string{"libraries"},
			Permission:   authz.PermScriptTest,
			ResourceKind: authz.ResourceLibrary,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(RunLibraryTestsRequest{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(library.TestRunResult{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Libraries == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "libraries_not_configured", "library store not configured"))
					return
				}
				var req RunLibraryTestsRequest
				if r.ContentLength != 0 {
					_ = DecodeJSON(r, &req, maxBody)
				}
				res, err := library.RunLibraryTests(r.Context(), deps.Libraries, r.PathValue("name"), r.PathValue("version"), req.Mocks)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, res)
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/library-versions/{name}/where-used",
			ID:           "libraryWhereUsed",
			Summary:      "Find flows and peer libraries referencing name",
			Tags:         []string{"libraries"},
			Permission:   authz.PermLibraryRead,
			ResourceKind: authz.ResourceLibrary,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(WhereUsedResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Libraries == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "libraries_not_configured", "library store not configured"))
					return
				}
				items, err := deps.Libraries.WhereUsed(r.Context(), r.PathValue("name"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, WhereUsedResponse{Items: items})
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/library-versions/{name}/{version}",
			ID:           "deleteLibraryVersion",
			Summary:      "Delete a user library version",
			Tags:         []string{"libraries"},
			Permission:   authz.PermLibraryDelete,
			ResourceKind: authz.ResourceLibrary,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "library_version.delete",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Libraries == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "libraries_not_configured", "library store not configured"))
					return
				}
				if err := deps.Libraries.Delete(r.Context(), r.PathValue("name"), r.PathValue("version")); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/library-versions/{name}",
			ID:           "deleteLibraryAllVersions",
			Summary:      "Delete all versions of a user library",
			Tags:         []string{"libraries"},
			Permission:   authz.PermLibraryDelete,
			ResourceKind: authz.ResourceLibrary,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "library.delete",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Libraries == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "libraries_not_configured", "library store not configured"))
					return
				}
				if err := deps.Libraries.DeleteAll(r.Context(), r.PathValue("name")); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/blobs/{sha256}",
			ID:           "downloadBlob",
			Summary:      "Download content-addressed attachment (PHI audited, supports Range)",
			Tags:         []string{"blobs"},
			Permission:   authz.PermMessageReadContent,
			ResourceKind: authz.ResourceMessage,
			Audit:        AuditNone, // Recorded synchronously fail-closed before streaming below (M-6).
			AuditAction:  "blob.download",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Blobs == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "blobs_not_configured", "blob store not configured"))
					return
				}
				shaHex := strings.ToLower(strings.TrimSpace(r.PathValue("sha256")))
				rawHash, err := hex.DecodeString(shaHex)
				if err != nil || len(rawHash) != sha256.Size {
					WriteProblem(w, r, errs.New(errs.KindValidation, "blob.invalid_hash", "expected 64-char sha256 hex"))
					return
				}
				reason := strings.TrimSpace(r.Header.Get("X-Access-Reason"))
				if reason == "" {
					reason = strings.TrimSpace(r.URL.Query().Get("reason"))
				}
				if deps.Authz != nil {
					if err := deps.Authz.CheckAccessReason(authz.PermMessageReadContent, reason); err != nil {
						WriteProblem(w, r, err)
						return
					}
				}
				if deps.Audit != nil {
					ac, _ := AuthFromContext(r.Context())
					if _, aErr := deps.Audit.RecordSync(r.Context(), audit.Event{
						ActorType:  actorTypeOrDefault(ac.Principal.Type),
						ActorID:    ac.Principal.ID,
						ActorName:  ac.Principal.Name,
						IP:         extractClientIP(r, parseTrustedPrefixes(deps.TrustedProxies)),
						RequestID:  logging.RequestID(r.Context()),
						Action:     "blob.read_phi",
						TargetType: string(authz.ResourceMessage),
						TargetID:   shaHex,
						Outcome:    audit.OutcomeSuccess,
						Reason:     reason,
					}); aErr != nil {
						WriteProblem(w, r, aErr)
						return
					}
				}
				var ref blob.Ref
				copy(ref.SHA256[:], rawHash)
				info, err := deps.Blobs.Stat(r.Context(), ref)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				rc, err := deps.Blobs.Open(r.Context(), ref)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				defer func() { _ = rc.Close() }()

				ct := info.Ref.Type
				if ct == "" {
					ct = "application/octet-stream"
				}
				w.Header().Set("Content-Type", ct)
				if !isSafeInlineImage(ct) {
					w.Header().Set("Content-Disposition", `attachment; filename="`+shaHex+`.bin"`)
				}
				w.Header().Set("ETag", `"`+shaHex+`"`)
				http.ServeContent(w, r, shaHex, time.Unix(0, info.CreatedAtNs).UTC(), rc)
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/dicom/conformance",
			ID:           "getDICOMConformance",
			Summary:      "Return DICOM Conformance Statement metadata",
			Tags:         []string{"dicom"},
			Permission:   authz.PermSystemRead,
			ResourceKind: authz.ResourceSystem,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(dicomnet.ConformanceStatement{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				WriteJSON(w, http.StatusOK, dicomnet.DefaultConformanceStatement())
			}),
		},
	}

	return reg.Register(routes...)
}

func isSafeInlineImage(ct string) bool {
	switch strings.ToLower(strings.TrimSpace(ct)) {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
		return true
	default:
		return false
	}
}
