// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"reflect"
	"runtime"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/cluster"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/version"
)

const maxAuditExportLimit = 50000

// AuditRouteDeps configures dependencies for audit query/verify/export and system info/health routes.
type AuditRouteDeps struct {
	Audit          *audit.Store
	Cluster        *cluster.Coordinator
	DBBackend      string
	ReadyCheck     func(context.Context) error
	ServerID       string
	TrustedProxies []string
}

// AuditListResponse wraps audit query results.
type AuditListResponse struct {
	Items  []audit.Record `json:"items"`
	Total  int64          `json:"total"`
	Limit  int            `json:"limit"`
	Offset int            `json:"offset"`
}

// AuditVerifyRequest optionally starts chain verification at a given event ID and checks an external anchor.
type AuditVerifyRequest struct {
	FromID int64             `json:"from_id,omitempty"`
	Anchor *audit.HeadAnchor `json:"anchor,omitempty"`
}

// AuditExportRequest filters and encodes audit export output (`ndjson` or `csv`).
type AuditExportRequest struct {
	Action string `json:"action,omitempty"`
	FlowID string `json:"flow_id,omitempty"`
	Limit  int    `json:"limit,omitempty"`
	Format string `json:"format,omitempty"`
}

// SystemInfoResponse reports build metadata and configured node identifier.
type SystemInfoResponse struct {
	Component string `json:"component"`
	ServerID  string `json:"server_id,omitempty"`
	Version   string `json:"version"`
	Commit    string `json:"commit,omitempty"`
	BuildDate string `json:"build_date,omitempty"`
	GoVersion string `json:"go_version,omitempty"`
	GOOS      string `json:"goos,omitempty"`
	GOARCH    string `json:"goarch,omitempty"`
}

// SystemHealthResponse reports detailed control-plane and audit store status.
type SystemHealthResponse struct {
	Status  string `json:"status"`
	Backend string `json:"backend,omitempty"`
	SQLite  string `json:"sqlite"`
	Audit   string `json:"audit"`
}

// RegisterAuditAndSystemInfoRoutes registers /api/v1/audit*, /api/v1/system/info, and /api/v1/system/health.
func RegisterAuditAndSystemInfoRoutes(reg *Registry, deps AuditRouteDeps) error {
	if reg == nil {
		return errs.New(errs.KindValidation, "nil_route_registry", "route registry must not be nil")
	}

	routes := []Route{
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/audit",
			ID:           "queryAudit",
			Summary:      "Query hash-chained audit events",
			Tags:         []string{"audit"},
			Permission:   authz.PermAuditRead,
			ResourceKind: authz.ResourceAudit,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(AuditListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Audit == nil {
					WriteProblem(w, r, errs.New(errs.KindBusy, "audit_unavailable", "audit store is not configured"))
					return
				}
				q := r.URL.Query()
				limit := 100
				if rawLim := strings.TrimSpace(q.Get("limit")); rawLim != "" {
					n, err := strconv.Atoi(rawLim)
					if err != nil || n <= 0 || n > 1000 {
						WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_limit", "limit must be between 1 and 1000"))
						return
					}
					limit = n
				}
				offset := 0
				if rawOff := strings.TrimSpace(q.Get("offset")); rawOff != "" {
					n, err := strconv.Atoi(rawOff)
					if err != nil || n < 0 {
						WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_offset", "offset must be a non-negative integer"))
						return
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
				filter := audit.QueryFilter{
					Action:      strings.TrimSpace(q.Get("action")),
					FlowID:      strings.TrimSpace(q.Get("flow_id")),
					Search:      strings.TrimSpace(q.Get("q")),
					NewestFirst: true,
					SortBy:      sortBy,
					SortDir:     sortDir,
					Limit:       limit,
					Offset:      offset,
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
				if recs == nil {
					recs = []audit.Record{}
				}
				WriteJSON(w, http.StatusOK, AuditListResponse{
					Items:  recs,
					Total:  total,
					Limit:  limit,
					Offset: offset,
				})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/audit/verify",
			ID:           "verifyAuditChain",
			Summary:      "Verify tamper-evident SHA-256 audit hash chain integrity",
			Tags:         []string{"audit"},
			Permission:   authz.PermAuditRead,
			ResourceKind: authz.ResourceAudit,
			Audit:        AuditSync,
			AuditAction:  "audit.verify",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(AuditVerifyRequest{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(audit.VerifyReport{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Audit == nil {
					WriteProblem(w, r, errs.New(errs.KindBusy, "audit_unavailable", "audit store is not configured"))
					return
				}
				var req AuditVerifyRequest
				if r.ContentLength != 0 && r.Body != nil {
					raw, err := io.ReadAll(io.LimitReader(r.Body, 16<<10+1))
					if err != nil {
						WriteProblem(w, r, errs.Wrap(errs.KindBadRequest, "read_body_failed", "read body", err))
						return
					}
					if len(bytes.TrimSpace(raw)) > 0 {
						if err := checkJSONContentType(r.Header.Get("Content-Type")); err != nil {
							WriteProblem(w, r, err)
							return
						}
						if err := DecodeJSONBytes(raw, &req); err != nil {
							WriteProblem(w, r, err)
							return
						}
					}
				}
				if req.FromID <= 0 {
					req.FromID = 1
				}
				rep, err := deps.Audit.Verify(r.Context(), req.FromID, req.Anchor)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, rep)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/audit/export",
			ID:           "exportAudit",
			Summary:      "Export audit events in NDJSON or CSV format",
			Tags:         []string{"audit"},
			Permission:   authz.PermAuditExport,
			ResourceKind: authz.ResourceAudit,
			Audit:        AuditNone, // Recorded synchronously fail-closed before streaming below (M-6).
			AuditAction:  "audit.export",
			RateClass:    RateExport,
			Request:      reflect.TypeOf(AuditExportRequest{}),
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Audit == nil {
					WriteProblem(w, r, errs.New(errs.KindBusy, "audit_unavailable", "audit store is not configured"))
					return
				}
				var req AuditExportRequest
				if r.ContentLength != 0 && r.Body != nil {
					raw, err := io.ReadAll(io.LimitReader(r.Body, 16<<10+1))
					if err != nil {
						WriteProblem(w, r, errs.Wrap(errs.KindBadRequest, "read_body_failed", "read body", err))
						return
					}
					if len(bytes.TrimSpace(raw)) > 0 {
						if err := checkJSONContentType(r.Header.Get("Content-Type")); err != nil {
							WriteProblem(w, r, err)
							return
						}
						if err := DecodeJSONBytes(raw, &req); err != nil {
							WriteProblem(w, r, err)
							return
						}
					}
				}
				format := audit.ExportFormat(strings.ToLower(strings.TrimSpace(req.Format)))
				if format == "" {
					format = audit.FormatNDJSON
				}
				if format != audit.FormatNDJSON && format != audit.FormatCSV {
					WriteProblem(w, r, errs.New(errs.KindValidation, "invalid_export_format", "unsupported export format"))
					return
				}
				limit := req.Limit
				if limit <= 0 || limit > maxAuditExportLimit {
					limit = maxAuditExportLimit
				}
				ac, _ := AuthFromContext(r.Context())
				actorType := actorTypeOrDefault(ac.Principal.Type)
				actorID := ac.Principal.ID
				actorName := ac.Principal.Name
				if actorID == "" {
					actorType = "system"
					actorID = "anonymous"
					actorName = "anonymous"
				}
				if _, aErr := deps.Audit.RecordSync(r.Context(), audit.NewAuditExportEvent(
					actorType, actorID, actorName,
					extractClientIP(r, parseTrustedPrefixes(deps.TrustedProxies)),
					logging.RequestID(r.Context()),
					"audit.export",
					audit.OutcomeSuccess,
					map[string]any{"format": string(format), "limit": limit, "flow_id": req.FlowID, "action_filter": req.Action},
				)); aErr != nil {
					WriteProblem(w, r, aErr)
					return
				}
				ct := "application/x-ndjson; charset=utf-8"
				if format == audit.FormatCSV {
					ct = "text/csv; charset=utf-8"
				}
				w.Header().Set("Content-Type", ct)
				w.WriteHeader(http.StatusOK)
				_, _ = deps.Audit.Export(r.Context(), audit.QueryFilter{
					Action: req.Action,
					FlowID: req.FlowID,
					Limit:  limit,
				}, format, w)
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/system/info",
			ID:           "getSystemInfo",
			Summary:      "Return engine build metadata and configured node identifier",
			Tags:         []string{"system"},
			Permission:   authz.PermSystemRead,
			ResourceKind: authz.ResourceSystem,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(SystemInfoResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				info := version.Get("joy-connect-engine")
				WriteJSON(w, http.StatusOK, SystemInfoResponse{
					Component: info.Component,
					ServerID:  deps.ServerID,
					Version:   info.Version,
					Commit:    info.Commit,
					BuildDate: info.BuildDate,
					GoVersion: info.GoVersion,
					GOOS:      runtime.GOOS,
					GOARCH:    runtime.GOARCH,
				})
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/system/health",
			ID:           "getSystemHealth",
			Summary:      "Detailed health status of control-plane and audit databases",
			Tags:         []string{"system"},
			Permission:   authz.PermSystemRead,
			ResourceKind: authz.ResourceSystem,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(SystemHealthResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sqlStatus := "ok"
				status := "ok"
				code := http.StatusOK
				if deps.ReadyCheck != nil {
					if err := deps.ReadyCheck(r.Context()); err != nil {
						sqlStatus = "error"
						status = "degraded"
						code = http.StatusServiceUnavailable
					}
				}
				audStatus := "unavailable"
				if deps.Audit != nil {
					if _, err := deps.Audit.Query(r.Context(), audit.QueryFilter{Limit: 1}); err != nil {
						audStatus = "error"
						status = "degraded"
						code = http.StatusServiceUnavailable
					} else {
						audStatus = "ok"
					}
				}
				WriteJSON(w, code, SystemHealthResponse{
					Status:  status,
					Backend: deps.DBBackend,
					SQLite:  sqlStatus,
					Audit:   audStatus,
				})
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/cluster/status",
			ID:           "getClusterStatus",
			Summary:      "Return active/active cluster membership and held singleton leases",
			Tags:         []string{"system"},
			Permission:   authz.PermSystemRead,
			ResourceKind: authz.ResourceSystem,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(cluster.StatusReport{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Cluster == nil {
					backend := strings.TrimSpace(deps.DBBackend)
					if backend == "" {
						backend = "sqlite"
					}
					WriteJSON(w, http.StatusOK, cluster.StatusReport{
						Enabled: false,
						Backend: backend,
						NodeID:  deps.ServerID,
						Nodes:   []cluster.Node{},
						Leases:  []cluster.Lease{},
					})
					return
				}
				rep, err := deps.Cluster.Status(r.Context())
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if rep.Nodes == nil {
					rep.Nodes = []cluster.Node{}
				}
				if rep.Leases == nil {
					rep.Leases = []cluster.Lease{}
				}
				WriteJSON(w, http.StatusOK, rep)
			}),
		},
	}

	return reg.Register(routes...)
}
