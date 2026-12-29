// SPDX-License-Identifier: MPL-2.0

package api

import (
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/msglog"
	"github.com/pjlammertyn/joy-connect/internal/ops"
	"github.com/pjlammertyn/joy-connect/internal/search"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
)

// SearchOpsRouteDeps configures M3–M5 unified search, msglog/storage admin, secrets, approvals, and alerts routes.
type SearchOpsRouteDeps struct {
	Flows          *flows.Store
	Catalog        *msglog.Catalog
	Flusher        *msglog.Flusher
	Compactor      *msglog.Compactor
	Reader         msglog.Reader
	Searcher       *search.Searcher
	Secrets        *secrets.Store
	KeyRing        *secrets.KeyRing
	Approvals      *ops.ApprovalStore
	Alerts         *ops.AlertStore
	Authz          *authz.Evaluator
	Audit          *audit.Store
	SSE            *SSEHub
	MaxBodySize    int64
	ServerID       string
	TrustedProxies []string
}

// TombstoneRequest records an erasure tombstone on a flow message (or single node).
type TombstoneRequest struct {
	NodeID string `json:"node_id,omitempty"`
	Reason string `json:"reason"`
}

// UpsertSchemaRequest upserts typed Parquet metadata fields on a flow.
type UpsertSchemaRequest struct {
	Fields []msglog.FieldDef `json:"fields"`
}

// StorageFlushRequest triggers flush for one flow (or all flows if FlowID is empty).
type StorageFlushRequest struct {
	FlowID    string `json:"flow_id,omitempty"`
	BatchSize int    `json:"batch_size,omitempty"`
}

// StorageCompactRequest triggers compaction on flow_id.
type StorageCompactRequest struct {
	FlowID         string `json:"flow_id"`
	MaxSourceFiles int    `json:"max_source_files,omitempty"`
}

// StorageRetentionRequest triggers two-tier content/metadata retention cleanup on flow_id.
type StorageRetentionRequest struct {
	FlowID               string `json:"flow_id"`
	RetentionDays        int    `json:"retention_days"`
	ContentRetentionDays int    `json:"content_retention_days,omitempty"`
}

// StorageReindexRequest reindexes or rescans Parquet files for flow_id.
type StorageReindexRequest struct {
	FlowID        string   `json:"flow_id,omitempty"`
	TrigramStages []string `json:"trigram_stages,omitempty"`
}

// PutSecretRequest creates or updates a named encrypted secret (value is never returned by API).
type PutSecretRequest struct {
	Name        string `json:"name"`
	Value       string `json:"value"`
	Description string `json:"description,omitempty"`
}

// CreateApprovalRequestBody submits a pending four-eyes approval request.
type CreateApprovalRequestBody struct {
	Action       string `json:"action"`
	ResourceKind string `json:"resource_kind,omitempty"`
	ResourceID   string `json:"resource_id,omitempty"`
	PayloadJSON  string `json:"payload_json,omitempty"`
	Reason       string `json:"reason,omitempty"`
	TTLSeconds   int    `json:"ttl_seconds,omitempty"`
}

// RegisterSearchOpsRoutes mounts M3–M5 unified search, catalog/storage admin, secrets metadata,
// approval creation, and alerting endpoints.
func RegisterSearchOpsRoutes(reg *Registry, deps SearchOpsRouteDeps) error {
	if reg == nil {
		return errs.New(errs.KindValidation, "nil_route_registry", "route registry must not be nil")
	}
	maxBody := deps.MaxBodySize
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	resolver := flowScopeResolver(deps.Flows)

	routes := []Route{
		// --- M3 Unified Search, Schema & Tombstone ---
		{
			Method:        http.MethodPost,
			Pattern:       "/api/v1/flows/{id}/search",
			ID:            "searchFlowMessages",
			Summary:       "Unified live + Parquet archive message search",
			Tags:          []string{"messages", "search"},
			Permission:    authz.PermMessageReadMeta,
			ResourceKind:  authz.ResourceMessage,
			ScopeResolver: resolver,
			Audit:         AuditAsync,
			AuditAction:   "message.search",
			RateClass:     RateDefault,
			Request:       reflect.TypeOf(search.Query{}),
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(search.Result{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Searcher == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "search_not_configured", "unified searcher is not configured"))
					return
				}
				var q search.Query
				if err := DecodeJSON(r, &q, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				q.FlowID = r.PathValue("id")
				needsContent := q.Payload != nil || len(q.Payloads) > 0 || projectsAnyPayload(q.Project)
				if needsContent {
					ac, _ := AuthFromContext(r.Context())
					reason := strings.TrimSpace(r.Header.Get("X-Access-Reason"))
					if reason == "" {
						reason = strings.TrimSpace(r.URL.Query().Get("reason"))
					}
					if deps.Authz != nil {
						res, _ := resolver(r)
						res.Kind = authz.ResourceMessage
						if err := deps.Authz.Authorize(ac.Principal, authz.PermMessageReadContent, res); err != nil {
							WriteProblem(w, r, err)
							return
						}
						if err := deps.Authz.CheckAccessReason(authz.PermMessageReadContent, reason); err != nil {
							WriteProblem(w, r, err)
							return
						}
					}
					if err := CheckStepUp(r.Context(), "message:read_content"); err != nil {
						WriteProblem(w, r, err)
						return
					}
					if deps.Audit != nil {
						_, aErr := deps.Audit.RecordSync(r.Context(), audit.Event{
							ActorType:  actorTypeOrDefault(ac.Principal.Type),
							ActorID:    ac.Principal.ID,
							ActorName:  ac.Principal.Name,
							IP:         extractClientIP(r, parseTrustedPrefixes(deps.TrustedProxies)),
							RequestID:  logging.RequestID(r.Context()),
							Action:     "message.read_content",
							TargetType: string(authz.ResourceMessage),
							TargetID:   q.FlowID,
							FlowID:     q.FlowID,
							Outcome:    audit.OutcomeSuccess,
							Reason:     reason,
						})
						if aErr != nil {
							WriteProblem(w, r, aErr)
							return
						}
					}
				}
				if !needsContent {
					q.Payload = nil
					q.Payloads = nil
					q.Project = nil
				}
				out, err := deps.Searcher.Search(r.Context(), q)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, out)
			}),
		},
		{
			Method:        http.MethodPost,
			Pattern:       "/api/v1/flows/{id}/messages/{mid}/tombstone",
			ID:            "tombstoneMessage",
			Summary:       "Record an erasure tombstone masking a message from search until compaction purge",
			Tags:          []string{"messages", "storage"},
			Permission:    authz.PermMessageErase,
			ResourceKind:  authz.ResourceMessage,
			ScopeResolver: resolver,
			Audit:         AuditSyncFailClosed,
			AuditAction:   "message.tombstone",
			RateClass:     RateDefault,
			Request:       reflect.TypeOf(TombstoneRequest{}),
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Catalog == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "catalog_not_configured", "catalog is not configured"))
					return
				}
				mid, err := strconv.ParseInt(r.PathValue("mid"), 10, 64)
				if err != nil || mid <= 0 {
					WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_message_id", "message ID must be positive integer"))
					return
				}
				var req TombstoneRequest
				if r.ContentLength != 0 {
					if err := DecodeJSON(r, &req, maxBody); err != nil {
						WriteProblem(w, r, err)
						return
					}
				}
				if err := deps.Catalog.AddTombstone(r.Context(), r.PathValue("id"), mid, req.NodeID, req.Reason); err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, map[string]any{"tombstoned": true, "message_id": mid})
			}),
		},
		{
			Method:        http.MethodGet,
			Pattern:       "/api/v1/flows/{id}/schema",
			ID:            "getFlowSchema",
			Summary:       "Get typed Parquet metadata schema for a flow",
			Tags:          []string{"flows", "storage"},
			Permission:    authz.PermFlowRead,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Audit:         AuditNone,
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(msglog.Schema{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Catalog == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "catalog_not_configured", "catalog is not configured"))
					return
				}
				sc, err := deps.Catalog.GetSchema(r.Context(), r.PathValue("id"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, sc)
			}),
		},
		{
			Method:        http.MethodPut,
			Pattern:       "/api/v1/flows/{id}/schema",
			ID:            "putFlowSchema",
			Summary:       "Upsert append-only typed metadata schema columns for a flow",
			Tags:          []string{"flows", "storage"},
			Permission:    authz.PermFlowWrite,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Audit:         AuditSync,
			AuditAction:   "flow.schema.update",
			RateClass:     RateDefault,
			Request:       reflect.TypeOf(UpsertSchemaRequest{}),
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(msglog.Schema{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Catalog == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "catalog_not_configured", "catalog is not configured"))
					return
				}
				var req UpsertSchemaRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				sc, err := deps.Catalog.UpsertSchemaFields(r.Context(), r.PathValue("id"), req.Fields)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, sc)
			}),
		},

		// --- M3/M5 Storage Admin ---
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/storage/files",
			ID:           "listStorageFiles",
			Summary:      "List active archived Parquet files in catalog",
			Tags:         []string{"storage"},
			Permission:   authz.PermStorageAdmin,
			ResourceKind: authz.ResourceGlobal,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Catalog == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "catalog_not_configured", "catalog is not configured"))
					return
				}
				items, err := deps.Catalog.ListActiveFiles(r.Context(), strings.TrimSpace(r.URL.Query().Get("flow_id")))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if items == nil {
					items = []msglog.FileInfo{}
				}
				WriteJSON(w, http.StatusOK, map[string]any{"items": items})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/storage/flush",
			ID:           "triggerStorageFlush",
			Summary:      "Flush completed live messages into immutable Parquet archive files",
			Tags:         []string{"storage"},
			Permission:   authz.PermStorageAdmin,
			ResourceKind: authz.ResourceGlobal,
			Audit:        AuditSync,
			AuditAction:  "storage.flush",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Flusher == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "flusher_not_configured", "flusher is not configured"))
					return
				}
				var req StorageFlushRequest
				if r.ContentLength != 0 {
					if err := DecodeJSON(r, &req, maxBody); err != nil {
						WriteProblem(w, r, err)
						return
					}
				}
				fids := []string{strings.TrimSpace(req.FlowID)}
				if fids[0] == "" && deps.Flows != nil && deps.Authz != nil {
					ac, _ := AuthFromContext(r.Context())
					all, err := deps.Flows.List(r.Context(), flows.ListFilter{}, deps.Authz.ScopeFilter(ac.Principal, authz.PermFlowRead))
					if err != nil {
						WriteProblem(w, r, err)
						return
					}
					fids = make([]string, 0, len(all))
					for _, fl := range all {
						fids = append(fids, fl.ID)
					}
				}
				var results []msglog.FlushResult
				for _, fid := range fids {
					if fid == "" {
						continue
					}
					opts := msglog.FlushOptions{
						ServerID:  deps.ServerID,
						BatchSize: req.BatchSize,
						KeyRing:   deps.KeyRing,
					}
					if deps.Flows != nil {
						if fl, gErr := deps.Flows.Get(r.Context(), fid); gErr == nil {
							opts = msglog.FlushOptionsFromFlow(fl, deps.ServerID, 0, deps.KeyRing, req.BatchSize)
						}
					}
					res, err := deps.Flusher.FlushFlow(r.Context(), fid, opts)
					if err != nil {
						WriteProblem(w, r, err)
						return
					}
					results = append(results, res)
				}
				WriteJSON(w, http.StatusOK, map[string]any{"results": results})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/storage/compact",
			ID:           "triggerStorageCompact",
			Summary:      "Compact active Parquet files and purge tombstoned messages",
			Tags:         []string{"storage"},
			Permission:   authz.PermStorageAdmin,
			ResourceKind: authz.ResourceGlobal,
			Audit:        AuditSync,
			AuditAction:  "storage.compact",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Compactor == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "compactor_not_configured", "compactor is not configured"))
					return
				}
				var req StorageCompactRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				res, err := deps.Compactor.CompactFlow(r.Context(), strings.TrimSpace(req.FlowID), msglog.CompactOptions{
					MaxSourceFiles: req.MaxSourceFiles,
					KeyRing:        deps.KeyRing,
				})
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, res)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/storage/retention",
			ID:           "triggerStorageRetention",
			Summary:      "Enforce Parquet archive retention window on a flow",
			Tags:         []string{"storage"},
			Permission:   authz.PermStorageAdmin,
			ResourceKind: authz.ResourceGlobal,
			Audit:        AuditSync,
			AuditAction:  "storage.retention",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Compactor == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "compactor_not_configured", "compactor is not configured"))
					return
				}
				var req StorageRetentionRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if req.ContentRetentionDays > 0 && req.RetentionDays > 0 && req.ContentRetentionDays >= req.RetentionDays {
					WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_retention_window", "content_retention_days must be less than retention_days"))
					return
				}
				res, err := deps.Compactor.EnforceTwoTierRetention(
					r.Context(),
					strings.TrimSpace(req.FlowID),
					time.Duration(req.ContentRetentionDays)*24*time.Hour,
					time.Duration(req.RetentionDays)*24*time.Hour,
					deps.KeyRing,
				)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, res)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/storage/reindex",
			ID:           "triggerStorageReindex",
			Summary:      "Rebuild field and Bloom indexes for a flow's active Parquet files",
			Tags:         []string{"storage"},
			Permission:   authz.PermStorageAdmin,
			ResourceKind: authz.ResourceGlobal,
			Audit:        AuditSync,
			AuditAction:  "storage.reindex",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Compactor == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "compactor_not_configured", "compactor is not configured"))
					return
				}
				var req StorageReindexRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				n, err := deps.Compactor.ReindexFlow(r.Context(), strings.TrimSpace(req.FlowID), req.TrigramStages)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, map[string]any{"reindexed_files": n})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/storage/rescan",
			ID:           "triggerStorageRescan",
			Summary:      "Rescan data_dir Parquet files and rebuild catalog index",
			Tags:         []string{"storage"},
			Permission:   authz.PermStorageAdmin,
			ResourceKind: authz.ResourceGlobal,
			Audit:        AuditSync,
			AuditAction:  "storage.rescan",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Catalog == nil || deps.Reader == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "catalog_not_configured", "catalog/reader not configured"))
					return
				}
				var req StorageReindexRequest
				if r.ContentLength != 0 {
					if err := DecodeJSON(r, &req, maxBody); err != nil {
						WriteProblem(w, r, err)
						return
					}
				}
				n, err := deps.Catalog.RescanFiles(r.Context(), deps.Reader, strings.TrimSpace(req.FlowID), req.TrigramStages)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, map[string]any{"rescanned_files": n})
			}),
		},

		// --- M5 Secrets Metadata API (plaintext NEVER exposed) ---
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/secrets",
			ID:           "listSecrets",
			Summary:      "List configured secret names and envelope metadata (never returns secret values)",
			Tags:         []string{"secrets"},
			Permission:   authz.PermConfigRead,
			ResourceKind: authz.ResourceConfig,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Secrets == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "secrets_not_configured", "secrets store is not configured"))
					return
				}
				items, err := deps.Secrets.List(r.Context())
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if items == nil {
					items = []secrets.Metadata{}
				}
				WriteJSON(w, http.StatusOK, map[string]any{"items": items})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/secrets",
			ID:           "putSecret",
			Summary:      "Create or rotate an envelope-encrypted secret",
			Tags:         []string{"secrets"},
			Permission:   authz.PermSecretWrite,
			ResourceKind: authz.ResourceConfig,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "secret.put",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(PutSecretRequest{}),
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Secrets == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "secrets_not_configured", "secrets store is not configured"))
					return
				}
				var req PutSecretRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if strings.TrimSpace(req.Value) == "" {
					WriteProblem(w, r, errs.Validation("secret value is required", errs.FieldError{Pointer: "/value", Code: "required", Message: "value must not be empty"}))
					return
				}
				ac, _ := AuthFromContext(r.Context())
				if err := deps.Secrets.Put(r.Context(), req.Name, []byte(req.Value), req.Description, ac.Principal.ID); err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusCreated, map[string]any{"name": strings.TrimSpace(req.Name), "stored": true})
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/secrets/{name}",
			ID:           "deleteSecret",
			Summary:      "Delete a stored secret",
			Tags:         []string{"secrets"},
			Permission:   authz.PermSecretWrite,
			ResourceKind: authz.ResourceConfig,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "secret.delete",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Secrets == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "secrets_not_configured", "secrets store is not configured"))
					return
				}
				if err := deps.Secrets.Delete(r.Context(), r.PathValue("name")); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},

		// --- M5 Four-Eyes Approval Submission ---
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/approvals",
			ID:           "createApproval",
			Summary:      "Submit a four-eyes approval request for dual control",
			Tags:         []string{"approvals"},
			Permission:   authz.PermGrantApprove,
			ResourceKind: authz.ResourceGlobal,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "approval.create",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(CreateApprovalRequestBody{}),
			Responses:    map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(ops.ApprovalRequest{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Approvals == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "approvals_not_implemented", "approvals store is not configured"))
					return
				}
				var req CreateApprovalRequestBody
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				ac, _ := AuthFromContext(r.Context())
				out, err := deps.Approvals.Create(r.Context(), ops.CreateApprovalInput{
					Action:       req.Action,
					ResourceKind: req.ResourceKind,
					ResourceID:   req.ResourceID,
					PayloadJSON:  req.PayloadJSON,
					Reason:       req.Reason,
					RequestedBy:  ac.Principal.ID,
					TTL:          time.Duration(req.TTLSeconds) * time.Second,
				})
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusCreated, out)
			}),
		},

		// --- M5 Alert Rules & Events ---
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/alerts/rules",
			ID:           "listAlertRules",
			Summary:      "List configured operational alert rules",
			Tags:         []string{"alerts"},
			Permission:   authz.PermAlertRead,
			ResourceKind: authz.ResourceAlert,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Alerts == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "alerts_not_configured", "alerts store is not configured"))
					return
				}
				items, err := deps.Alerts.ListRules(r.Context())
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if items == nil {
					items = []ops.AlertRule{}
				}
				WriteJSON(w, http.StatusOK, map[string]any{"items": items})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/alerts/rules",
			ID:           "createAlertRule",
			Summary:      "Create an operational alert rule",
			Tags:         []string{"alerts"},
			Permission:   authz.PermAlertWrite,
			ResourceKind: authz.ResourceAlert,
			Audit:        AuditSync,
			AuditAction:  "alert.rule.create",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(ops.CreateRuleInput{}),
			Responses:    map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(ops.AlertRule{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Alerts == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "alerts_not_configured", "alerts store is not configured"))
					return
				}
				var req ops.CreateRuleInput
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				ac, _ := AuthFromContext(r.Context())
				req.CreatedBy = ac.Principal.ID
				rule, err := deps.Alerts.CreateRule(r.Context(), req)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusCreated, rule)
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/alerts/rules/{id}",
			ID:           "deleteAlertRule",
			Summary:      "Delete an operational alert rule",
			Tags:         []string{"alerts"},
			Permission:   authz.PermAlertWrite,
			ResourceKind: authz.ResourceAlert,
			Audit:        AuditSync,
			AuditAction:  "alert.rule.delete",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Alerts == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "alerts_not_configured", "alerts store is not configured"))
					return
				}
				if err := deps.Alerts.DeleteRule(r.Context(), r.PathValue("id")); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/alerts/events",
			ID:           "listAlertEvents",
			Summary:      "List fired operational alert events",
			Tags:         []string{"alerts"},
			Permission:   authz.PermAlertRead,
			ResourceKind: authz.ResourceAlert,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Alerts == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "alerts_not_configured", "alerts store is not configured"))
					return
				}
				q := r.URL.Query()
				items, err := deps.Alerts.ListEvents(r.Context(), q.Get("status"), q.Get("flow_id"), 100)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if items == nil {
					items = []ops.AlertEvent{}
				}
				WriteJSON(w, http.StatusOK, map[string]any{"items": items})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/alerts/events/{id}/ack",
			ID:           "ackAlertEvent",
			Summary:      "Acknowledge a fired operational alert event",
			Tags:         []string{"alerts"},
			Permission:   authz.PermAlertWrite,
			ResourceKind: authz.ResourceAlert,
			Audit:        AuditSync,
			AuditAction:  "alert.event.ack",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Alerts == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "alerts_not_configured", "alerts store is not configured"))
					return
				}
				ac, _ := AuthFromContext(r.Context())
				ev, err := deps.Alerts.AckEvent(r.Context(), r.PathValue("id"), ac.Principal.ID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, ev)
			}),
		},
	}

	return reg.Register(routes...)
}

func projectsAnyPayload(cols []string) bool {
	return len(search.RequestedPayloadStages(cols)) > 0
}
