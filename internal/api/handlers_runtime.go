// SPDX-License-Identifier: MPL-2.0

package api

import (
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/engine"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/search"
)

// RuntimeRouteDeps configures M1 + M2 runtime control, message browser, scripts, libraries, and lookup routes.
type RuntimeRouteDeps struct {
	Flows          *flows.Store
	Live           *livestore.Store
	Searcher       *search.Searcher
	Engine         *engine.Manager
	Authz          *authz.Evaluator
	Audit          *audit.Store
	SSE            *SSEHub
	MaxBodySize    int64
	TrustedProxies []string
}

// MessagesListResponse wraps live message search results.
type MessagesListResponse struct {
	Items []livestore.MessageSummary `json:"items"`
}

// ScriptLintRequest lints a candidate Lua or JavaScript script AST.
type ScriptLintRequest struct {
	Kind     script.Kind           `json:"kind"`
	Language string                `json:"language,omitempty"`
	Code     string                `json:"code"`
	Schema   script.MetadataSchema `json:"metadata_schema,omitempty"`
}

// ScriptLintResponse returns static diagnostics L001–L006.
type ScriptLintResponse struct {
	Valid    bool                 `json:"valid"`
	Findings []script.LintFinding `json:"findings"`
}

// LibrariesListResponse wraps code libraries.
type LibrariesListResponse struct {
	Items []livestore.Library `json:"items"`
}

// UpsertLibraryRequest creates or updates a draft library.
type UpsertLibraryRequest struct {
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	DraftCode   string `json:"draft_code"`
}

// LookupsListResponse wraps code-system lookup tables.
type LookupsListResponse struct {
	Items []livestore.LookupTable `json:"items"`
}

// UpsertLookupRequest creates or updates one lookup table.
type UpsertLookupRequest struct {
	Description string            `json:"description,omitempty"`
	Entries     map[string]string `json:"entries"`
}

// FlowStatusesListResponse wraps bulk in-memory runtime statuses across deployed flows.
type FlowStatusesListResponse struct {
	Items []engine.FlowRuntimeStatus `json:"items"`
}

// RegisterRuntimeRoutes registers M1 + M2 flow runtime, message browser, script sandbox, library, and lookup routes.
func RegisterRuntimeRoutes(reg *Registry, deps RuntimeRouteDeps) error {
	if reg == nil {
		return errs.New(errs.KindValidation, "nil_route_registry", "route registry must not be nil")
	}
	if deps.Flows == nil || deps.Live == nil || deps.Engine == nil {
		return errs.New(errs.KindValidation, "nil_runtime_deps", "flows, livestore, and engine dependencies are required")
	}
	maxBody := deps.MaxBodySize
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	resolver := flowScopeResolver(deps.Flows)

	routes := []Route{
		// --- Flow runtime control ---
		{
			Method:        http.MethodPost,
			Pattern:       "/api/v1/flows/{id}/deploy",
			ID:            "deployFlow",
			Summary:       "Deploy and compile a flow definition",
			Tags:          []string{"flows", "runtime"},
			Permission:    authz.PermFlowDeploy,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Audit:         AuditSync,
			AuditAction:   "flow.deploy",
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(engine.FlowRuntimeStatus{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				st, err := deps.Engine.DeployFlow(r.Context(), r.PathValue("id"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, st)
			}),
		},
		{
			Method:        http.MethodPost,
			Pattern:       "/api/v1/flows/{id}/undeploy",
			ID:            "undeployFlow",
			Summary:       "Undeploy a flow and release its runtime workers",
			Tags:          []string{"flows", "runtime"},
			Permission:    authz.PermFlowDeploy,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Audit:         AuditSync,
			AuditAction:   "flow.undeploy",
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := deps.Engine.UndeployFlow(r.Context(), r.PathValue("id")); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:        http.MethodPost,
			Pattern:       "/api/v1/flows/{id}/start",
			ID:            "startFlow",
			Summary:       "Start or resume a deployed flow",
			Tags:          []string{"flows", "runtime"},
			Permission:    authz.PermFlowOperate,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Audit:         AuditSync,
			AuditAction:   "flow.start",
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(engine.FlowRuntimeStatus{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				st, err := deps.Engine.StartFlow(r.Context(), r.PathValue("id"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, st)
			}),
		},
		{
			Method:        http.MethodPost,
			Pattern:       "/api/v1/flows/{id}/stop",
			ID:            "stopFlow",
			Summary:       "Gracefully stop a running flow",
			Tags:          []string{"flows", "runtime"},
			Permission:    authz.PermFlowOperate,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Audit:         AuditSync,
			AuditAction:   "flow.stop",
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(engine.FlowRuntimeStatus{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				st, err := deps.Engine.StopFlow(r.Context(), r.PathValue("id"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, st)
			}),
		},
		{
			Method:        http.MethodPost,
			Pattern:       "/api/v1/flows/{id}/pause",
			ID:            "pauseFlow",
			Summary:       "Pause destination workers and ingest processing on a flow",
			Tags:          []string{"flows", "runtime"},
			Permission:    authz.PermFlowOperate,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Audit:         AuditSync,
			AuditAction:   "flow.pause",
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(engine.FlowRuntimeStatus{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				st, err := deps.Engine.PauseFlow(r.Context(), r.PathValue("id"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, st)
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/flows/status",
			ID:           "listFlowStatuses",
			Summary:      "Fetch in-memory runtime status and counters for all deployed flows",
			Tags:         []string{"flows", "runtime"},
			Permission:   authz.PermFlowRead,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(FlowStatusesListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				entries := deps.Engine.AllDeployedStatuses(r.Context())
				items := make([]engine.FlowRuntimeStatus, 0, len(entries))
				ac, hasAuth := AuthFromContext(r.Context())
				for _, e := range entries {
					if deps.Authz != nil && hasAuth && e.Flow != nil {
						res := authz.Resource{
							Kind:      authz.ResourceFlow,
							FlowID:    e.Flow.ID,
							FlowGroup: e.Flow.Group,
							FlowTags:  e.Flow.Tags,
						}
						if err := deps.Authz.Authorize(ac.Principal, authz.PermFlowRead, res); err != nil {
							continue
						}
					}
					items = append(items, e.Status)
				}
				WriteJSON(w, http.StatusOK, FlowStatusesListResponse{Items: items})
			}),
		},
		{
			Method:        http.MethodGet,
			Pattern:       "/api/v1/flows/{id}/status",
			ID:            "getFlowStatus",
			Summary:       "Fetch runtime status and counters for a flow",
			Tags:          []string{"flows", "runtime"},
			Permission:    authz.PermFlowRead,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Audit:         AuditNone,
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(engine.FlowRuntimeStatus{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				st, err := deps.Engine.Status(r.Context(), r.PathValue("id"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, st)
			}),
		},

		// --- Live Message Browser & Operator Actions ---
		{
			Method:        http.MethodGet,
			Pattern:       "/api/v1/flows/{id}/messages",
			ID:            "listFlowMessages",
			Summary:       "Search live message envelopes and metadata for a flow",
			Tags:          []string{"messages"},
			Permission:    authz.PermMessageReadMeta,
			ResourceKind:  authz.ResourceMessage,
			ScopeResolver: resolver,
			Audit:         AuditNone,
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(MessagesListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				limit := 50
				if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
					n, err := strconv.Atoi(raw)
					if err != nil || n <= 0 || n > 200 {
						WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_limit", "limit must be between 1 and 200"))
						return
					}
					limit = n
				}
				var afterID int64
				if raw := strings.TrimSpace(q.Get("after_id")); raw != "" {
					n, err := strconv.ParseInt(raw, 10, 64)
					if err != nil || n < 0 {
						WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_after_id", "after_id must be a positive integer"))
						return
					}
					afterID = n
				}
				items, err := deps.Live.ListMessages(r.Context(), livestore.ListFilter{
					FlowID:      r.PathValue("id"),
					Status:      strings.TrimSpace(q.Get("status")),
					MessageType: strings.TrimSpace(q.Get("message_type")),
					MetaKey:     strings.TrimSpace(q.Get("meta_key")),
					MetaValue:   strings.TrimSpace(q.Get("meta_value")),
					AfterID:     afterID,
					Limit:       limit,
				})
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if items == nil {
					items = []livestore.MessageSummary{}
				}
				WriteJSON(w, http.StatusOK, MessagesListResponse{Items: items})
			}),
		},
		{
			Method:        http.MethodGet,
			Pattern:       "/api/v1/flows/{id}/messages/{mid}",
			ID:            "getFlowMessage",
			Summary:       "Inspect message node tree and (with message:read_content + audit) stage payloads",
			Tags:          []string{"messages"},
			Permission:    authz.PermMessageReadMeta,
			ResourceKind:  authz.ResourceMessage,
			ScopeResolver: resolver,
			Audit:         AuditNone,
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(livestore.MessageDetail{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				flowID := r.PathValue("id")
				mid, err := strconv.ParseInt(r.PathValue("mid"), 10, 64)
				if err != nil || mid <= 0 {
					WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_message_id", "message ID must be positive integer"))
					return
				}
				includeContent := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("include_content")), "true") ||
					strings.TrimSpace(r.URL.Query().Get("include_content")) == "1"
				if includeContent {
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
							TargetID:   fmt.Sprintf("%s/%d", flowID, mid),
							FlowID:     flowID,
							Outcome:    audit.OutcomeSuccess,
							Reason:     reason,
						})
						if aErr != nil {
							WriteProblem(w, r, aErr)
							return
						}
					}
				}
				det, err := deps.Live.GetMessageDetail(r.Context(), flowID, mid, includeContent)
				if err != nil && errs.HasKind(err, errs.KindNotFound) && deps.Searcher != nil {
					det, err = deps.Searcher.GetMessageDetail(r.Context(), flowID, mid, includeContent)
				}
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, det)
			}),
		},
		{
			Method:        http.MethodPost,
			Pattern:       "/api/v1/flows/{id}/messages/{mid}/reprocess",
			ID:            "reprocessFlowMessage",
			Summary:       "Reprocess a stored message from RAW through the current deployed Flow DAG",
			Tags:          []string{"messages"},
			Permission:    authz.PermMessageReprocess,
			ResourceKind:  authz.ResourceMessage,
			ScopeResolver: resolver,
			Audit:         AuditSync,
			AuditAction:   "message.reprocess",
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(engine.SubmitResult{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mid, err := strconv.ParseInt(r.PathValue("mid"), 10, 64)
				if err != nil || mid <= 0 {
					WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_message_id", "invalid message ID"))
					return
				}
				res, err := deps.Engine.ReprocessMessage(r.Context(), r.PathValue("id"), mid)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, res)
			}),
		},
		{
			Method:        http.MethodPost,
			Pattern:       "/api/v1/flows/{id}/messages/{mid}/nodes/{nid}/retry",
			ID:            "retryNodeMessage",
			Summary:       "Re-queue an output node delivery immediately",
			Tags:          []string{"messages"},
			Permission:    authz.PermMessageReprocess,
			ResourceKind:  authz.ResourceMessage,
			ScopeResolver: resolver,
			Audit:         AuditSync,
			AuditAction:   "message.node_retry",
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mid, err := strconv.ParseInt(r.PathValue("mid"), 10, 64)
				if err != nil || mid <= 0 {
					WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_message_id", "invalid message ID"))
					return
				}
				if err := deps.Live.RetryNode(r.Context(), r.PathValue("id"), mid, r.PathValue("nid")); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:        http.MethodPost,
			Pattern:       "/api/v1/flows/{id}/messages/{mid}/nodes/{nid}/resolve",
			ID:            "resolveNodeMessage",
			Summary:       "Mark a failed message node resolved",
			Tags:          []string{"messages"},
			Permission:    authz.PermMessageResolve,
			ResourceKind:  authz.ResourceMessage,
			ScopeResolver: resolver,
			Audit:         AuditSync,
			AuditAction:   "message.node_resolve",
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mid, err := strconv.ParseInt(r.PathValue("mid"), 10, 64)
				if err != nil || mid <= 0 {
					WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_message_id", "invalid message ID"))
					return
				}
				if err := deps.Live.ResolveNode(r.Context(), r.PathValue("id"), mid, r.PathValue("nid")); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},

		// --- Script Lint & Dry-Run Sandbox ---
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/scripts/lint",
			ID:           "lintScript",
			Summary:      "Run static AST linter checks L001–L006 on a Lua script",
			Tags:         []string{"scripts"},
			Permission:   authz.PermScriptTest,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(ScriptLintRequest{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(ScriptLintResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req ScriptLintRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				findings := script.LintWithLanguage(req.Kind, req.Language, req.Code, req.Schema)
				if findings == nil {
					findings = []script.LintFinding{}
				}
				valid := true
				for _, f := range findings {
					if f.Severity == script.SeverityError {
						valid = false
						break
					}
				}
				WriteJSON(w, http.StatusOK, ScriptLintResponse{Valid: valid, Findings: findings})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/scripts/test",
			ID:           "testScript",
			Summary:      "Execute a Lua script dry-run in an isolated sandbox VM",
			Tags:         []string{"scripts"},
			Permission:   authz.PermScriptTest,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(engine.DryRunRequest{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(engine.DryRunResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req engine.DryRunRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				res, _ := deps.Engine.DryRunScript(r.Context(), req)
				WriteJSON(w, http.StatusOK, res)
			}),
		},

		// --- Code Libraries ---
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/libraries",
			ID:           "listLibraries",
			Summary:      "List reusable versioned Lua code libraries",
			Tags:         []string{"libraries"},
			Permission:   authz.PermLibraryRead,
			ResourceKind: authz.ResourceLibrary,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(LibrariesListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				items, err := deps.Live.ListLibraries(r.Context())
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if items == nil {
					items = []livestore.Library{}
				}
				WriteJSON(w, http.StatusOK, LibrariesListResponse{Items: items})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/libraries",
			ID:           "createLibrary",
			Summary:      "Create a new Lua code library draft",
			Tags:         []string{"libraries"},
			Permission:   authz.PermLibraryWrite,
			ResourceKind: authz.ResourceLibrary,
			Audit:        AuditSync,
			AuditAction:  "library.create",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(UpsertLibraryRequest{}),
			Responses:    map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(livestore.Library{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req UpsertLibraryRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				lib, err := deps.Live.CreateLibrary(r.Context(), req.Name, req.Description, req.DraftCode)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusCreated, lib)
			}),
		},
		{
			Method:       http.MethodPut,
			Pattern:      "/api/v1/libraries/{id}",
			ID:           "updateLibrary",
			Summary:      "Save draft changes to a Lua code library",
			Tags:         []string{"libraries"},
			Permission:   authz.PermLibraryWrite,
			ResourceKind: authz.ResourceLibrary,
			Audit:        AuditSync,
			AuditAction:  "library.update",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(UpsertLibraryRequest{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(livestore.Library{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req UpsertLibraryRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				lib, err := deps.Live.UpdateLibrary(r.Context(), r.PathValue("id"), req.Description, req.DraftCode)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, lib)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/libraries/{id}/publish",
			ID:           "publishLibrary",
			Summary:      "Freeze current library draft into an immutable published revision",
			Tags:         []string{"libraries"},
			Permission:   authz.PermLibraryPublish,
			ResourceKind: authz.ResourceLibrary,
			Audit:        AuditSync,
			AuditAction:  "library.publish",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(livestore.Library{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				lib, err := deps.Live.PublishLibrary(r.Context(), r.PathValue("id"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, lib)
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/libraries/{id}",
			ID:           "deleteLibrary",
			Summary:      "Delete a Lua code library",
			Tags:         []string{"libraries"},
			Permission:   authz.PermLibraryDelete,
			ResourceKind: authz.ResourceLibrary,
			Audit:        AuditSync,
			AuditAction:  "library.delete",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := deps.Live.DeleteLibrary(r.Context(), r.PathValue("id")); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},

		// --- Lookup Tables ---
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/lookups",
			ID:           "listLookups",
			Summary:      "List hot-swappable lookup dictionaries",
			Tags:         []string{"lookups"},
			Permission:   authz.PermConfigRead,
			ResourceKind: authz.ResourceConfig,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(LookupsListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				items, err := deps.Live.ListLookupTables(r.Context())
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if items == nil {
					items = []livestore.LookupTable{}
				}
				WriteJSON(w, http.StatusOK, LookupsListResponse{Items: items})
			}),
		},
		{
			Method:       http.MethodPut,
			Pattern:      "/api/v1/lookups/{name}",
			ID:           "upsertLookup",
			Summary:      "Create or update a code-system lookup table and hot-swap running scripts",
			Tags:         []string{"lookups"},
			Permission:   authz.PermConfigWrite,
			ResourceKind: authz.ResourceConfig,
			Audit:        AuditSync,
			AuditAction:  "lookup.upsert",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(UpsertLookupRequest{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(livestore.LookupTable{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req UpsertLookupRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				lt, err := deps.Live.PutLookupTable(r.Context(), r.PathValue("name"), req.Description, req.Entries)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				_ = deps.Engine.ReloadLookups(r.Context())
				WriteJSON(w, http.StatusOK, lt)
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/lookups/{name}",
			ID:           "deleteLookup",
			Summary:      "Delete a lookup table and refresh active scripts",
			Tags:         []string{"lookups"},
			Permission:   authz.PermConfigWrite,
			ResourceKind: authz.ResourceConfig,
			Audit:        AuditSync,
			AuditAction:  "lookup.delete",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := deps.Live.DeleteLookupTable(r.Context(), r.PathValue("name")); err != nil {
					WriteProblem(w, r, err)
					return
				}
				_ = deps.Engine.ReloadLookups(r.Context())
				w.WriteHeader(http.StatusNoContent)
			}),
		},
	}

	if err := reg.Register(routes...); err != nil {
		return err
	}
	return registerDebugRoutes(reg, deps)
}
