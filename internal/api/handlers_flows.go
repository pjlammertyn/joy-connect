// SPDX-License-Identifier: MPL-2.0

package api

import (
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/flows/mirthimport"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
)

// FlowRouteDeps configures dependencies for Flow REST and YAML endpoints (api.md §5.3).
type FlowRouteDeps struct {
	Store       *flows.Store
	Authz       *authz.Evaluator
	ConnVal     flows.ConnectorValidator
	IsDeployed  func(flowID string) bool
	SSE         *SSEHub
	Cursor      *CursorSigner
	MaxBodySize int64
}

// CreateFlowRequest creates a new versioned Flow DAG definition.
type CreateFlowRequest struct {
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	Enabled     bool             `json:"enabled"`
	Group       string           `json:"group,omitempty"`
	Tags        []string         `json:"tags,omitempty"`
	Definition  flows.Definition `json:"spec"`
	UI          json.RawMessage  `json:"ui,omitempty"`
	Comment     string           `json:"comment,omitempty"`
}

// ValidateFlowRequest validates a candidate Flow DAG without persisting changes.
type ValidateFlowRequest struct {
	Name       string           `json:"name"`
	Definition flows.Definition `json:"spec"`
}

// ValidateFlowResponse reports DAG/connector/metadata validation errors.
type ValidateFlowResponse struct {
	Valid  bool              `json:"valid"`
	Errors []errs.FieldError `json:"errors,omitempty"`
}

// UpdateFlowUIRequest updates canvas layout metadata independently of flow execution revision.
type UpdateFlowUIRequest struct {
	UI json.RawMessage `json:"ui"`
}

// RollbackFlowRequest creates a new revision restoring a prior flow definition snapshot.
type RollbackFlowRequest struct {
	TargetRevision int    `json:"target_revision"`
	Comment        string `json:"comment,omitempty"`
}

// FlowsListResponse returns a scoped, cursor-paginated page of flows.
type FlowsListResponse struct {
	Items      []flows.Flow `json:"items"`
	NextCursor string       `json:"next_cursor,omitempty"`
}

// FlowRevisionsResponse returns revision snapshots ordered newest first.
type FlowRevisionsResponse struct {
	Items []flows.Revision `json:"items"`
}

// ImportMirthResponse returns the converted Flow YAML, migration report, and persisted Flow (unless dry_run=true).
type ImportMirthResponse struct {
	Flow      *flows.Flow                    `json:"flow,omitempty"`
	YAML      string                         `json:"yaml"`
	Report    mirthimport.MigrationReport    `json:"report"`
	Libraries []mirthimport.ExtractedLibrary `json:"libraries,omitempty"`
}

type flowPageCursor struct {
	AfterName string `json:"after_name"`
}

// RegisterFlowRoutes registers all Flow CRUD, validation, UI layout, revision, rollback, and YAML endpoints.
func RegisterFlowRoutes(reg *Registry, deps FlowRouteDeps) error {
	if reg == nil {
		return errs.New(errs.KindValidation, "nil_route_registry", "route registry must not be nil")
	}
	if deps.Store == nil {
		return errs.New(errs.KindValidation, "nil_flow_store", "flow store must not be nil")
	}
	maxBody := deps.MaxBodySize
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	signer := deps.Cursor
	if signer == nil {
		key, err := rnd.Crypto().Bytes(32)
		if err != nil {
			return errs.Wrap(errs.KindInternal, "cursor_key_failed", "generate flow cursor signing key", err)
		}
		signer, err = NewCursorSigner(key)
		if err != nil {
			return err
		}
	}

	resolver := flowScopeResolver(deps.Store)

	routes := []Route{
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/flows",
			ID:           "listFlows",
			Summary:      "List flows visible to caller's RBAC scope with optional filters and cursor pagination",
			Tags:         []string{"flows"},
			Permission:   authz.PermFlowRead,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(FlowsListResponse{})},
			Handler:      makeListFlowsHandler(deps.Store, signer, deps.IsDeployed),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/flows",
			ID:           "createFlow",
			Summary:      "Create a new Flow DAG definition (revision 1)",
			Tags:         []string{"flows"},
			Permission:   authz.PermFlowWrite,
			ResourceKind: authz.ResourceFlow,
			Idempotent:   true,
			Audit:        AuditSync,
			AuditAction:  "flow.create",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(CreateFlowRequest{}),
			Responses:    map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(flows.Flow{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				var req CreateFlowRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if deps.Authz != nil {
					targetRes := authz.Resource{Kind: authz.ResourceFlow, FlowGroup: req.Group, FlowTags: req.Tags}
					if err := deps.Authz.Authorize(ac.Principal, authz.PermFlowWrite, targetRes); err != nil {
						WriteProblem(w, r, err)
						return
					}
				}
				created, err := deps.Store.Create(r.Context(), flows.CreateInput{
					Name:        req.Name,
					Description: req.Description,
					Enabled:     req.Enabled,
					Group:       req.Group,
					Tags:        req.Tags,
					Definition:  req.Definition,
					UI:          req.UI,
					Comment:     req.Comment,
					ActorID:     ac.Principal.ID,
				})
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				publishFlowEvent(deps.SSE, "flow.created", created)
				w.Header().Set("ETag", FormatETag(created.Revision))
				w.Header().Set("X-UI-Revision", strconv.Itoa(created.UIRevision))
				w.Header().Set("Location", "/api/v1/flows/"+created.ID)
				WriteJSON(w, http.StatusCreated, created)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/flows/validate",
			ID:           "validateFlow",
			Summary:      "Validate a Flow DAG definition without saving changes",
			Tags:         []string{"flows"},
			Permission:   authz.PermFlowRead,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(ValidateFlowRequest{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(ValidateFlowResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req ValidateFlowRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				fieldErrs := flows.ValidateFlow(req.Name, req.Definition, deps.ConnVal)
				WriteJSON(w, http.StatusOK, ValidateFlowResponse{
					Valid:  len(fieldErrs) == 0,
					Errors: fieldErrs,
				})
			}),
		},
		{
			Method:        http.MethodGet,
			Pattern:       "/api/v1/flows/{id}",
			ID:            "getFlow",
			Summary:       "Fetch a single flow definition and layout metadata",
			Tags:          []string{"flows"},
			Permission:    authz.PermFlowRead,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Audit:         AuditNone,
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(flows.Flow{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				f, err := deps.Store.Get(r.Context(), r.PathValue("id"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.Header().Set("ETag", FormatETag(f.Revision))
				w.Header().Set("X-UI-Revision", strconv.Itoa(f.UIRevision))
				WriteJSON(w, http.StatusOK, f)
			}),
		},
		{
			Method:        http.MethodPut,
			Pattern:       "/api/v1/flows/{id}",
			ID:            "updateFlow",
			Summary:       "Update a Flow definition (creates new revision; requires If-Match ETag)",
			Tags:          []string{"flows"},
			Permission:    authz.PermFlowWrite,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Versioned:     true,
			Audit:         AuditSync,
			AuditAction:   "flow.update",
			RateClass:     RateDefault,
			Request:       reflect.TypeOf(CreateFlowRequest{}),
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(flows.Flow{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				id := r.PathValue("id")
				cur, err := deps.Store.Get(r.Context(), id)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := CheckIfMatch(r, FormatETag(cur.Revision)); err != nil {
					WriteProblem(w, r, err)
					return
				}
				var req CreateFlowRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if deps.Authz != nil {
					targetRes := authz.Resource{Kind: authz.ResourceFlow, FlowID: cur.ID, FlowGroup: req.Group, FlowTags: req.Tags}
					if err := deps.Authz.Authorize(ac.Principal, authz.PermFlowWrite, targetRes); err != nil {
						WriteProblem(w, r, err)
						return
					}
				}
				updated, err := deps.Store.Update(r.Context(), id, cur.Revision, flows.UpdateInput{
					Name:        req.Name,
					Description: req.Description,
					Enabled:     req.Enabled,
					Group:       req.Group,
					Tags:        req.Tags,
					Definition:  req.Definition,
					UI:          req.UI,
					Comment:     req.Comment,
					ActorID:     ac.Principal.ID,
				})
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				publishFlowEvent(deps.SSE, "flow.updated", updated)
				w.Header().Set("ETag", FormatETag(updated.Revision))
				w.Header().Set("X-UI-Revision", strconv.Itoa(updated.UIRevision))
				WriteJSON(w, http.StatusOK, updated)
			}),
		},
		{
			Method:        http.MethodDelete,
			Pattern:       "/api/v1/flows/{id}",
			ID:            "deleteFlow",
			Summary:       "Delete a Flow (requires If-Match ETag)",
			Tags:          []string{"flows"},
			Permission:    authz.PermFlowDelete,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Versioned:     true,
			Audit:         AuditSync,
			AuditAction:   "flow.delete",
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusNoContent: nil},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id := r.PathValue("id")
				cur, err := deps.Store.Get(r.Context(), id)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := CheckIfMatch(r, FormatETag(cur.Revision)); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := deps.Store.Delete(r.Context(), id, cur.Revision); err != nil {
					WriteProblem(w, r, err)
					return
				}
				publishFlowEvent(deps.SSE, "flow.deleted", cur)
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:        http.MethodPut,
			Pattern:       "/api/v1/flows/{id}/ui",
			ID:            "updateFlowUI",
			Summary:       "Update visual canvas UI positions without altering flow definition revision",
			Tags:          []string{"flows"},
			Permission:    authz.PermFlowWrite,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Versioned:     true,
			Audit:         AuditAsync,
			AuditAction:   "flow.ui_update",
			RateClass:     RateDefault,
			Request:       reflect.TypeOf(UpdateFlowUIRequest{}),
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(flows.Flow{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id := r.PathValue("id")
				cur, err := deps.Store.Get(r.Context(), id)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := CheckIfMatch(r, FormatETag(cur.UIRevision)); err != nil {
					WriteProblem(w, r, err)
					return
				}
				var req UpdateFlowUIRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				updated, err := deps.Store.UpdateUI(r.Context(), id, cur.UIRevision, req.UI)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.Header().Set("ETag", FormatETag(updated.UIRevision))
				w.Header().Set("X-UI-Revision", strconv.Itoa(updated.UIRevision))
				WriteJSON(w, http.StatusOK, updated)
			}),
		},
		{
			Method:        http.MethodGet,
			Pattern:       "/api/v1/flows/{id}/revisions",
			ID:            "listFlowRevisions",
			Summary:       "List historical definition revisions for a flow",
			Tags:          []string{"flows"},
			Permission:    authz.PermFlowRead,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Audit:         AuditNone,
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(FlowRevisionsResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				items, err := deps.Store.ListRevisions(r.Context(), r.PathValue("id"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if items == nil {
					items = []flows.Revision{}
				}
				WriteJSON(w, http.StatusOK, FlowRevisionsResponse{Items: items})
			}),
		},
		{
			Method:        http.MethodGet,
			Pattern:       "/api/v1/flows/{id}/revisions/{rev}",
			ID:            "getFlowRevision",
			Summary:       "Fetch a specific historical revision snapshot for a flow",
			Tags:          []string{"flows"},
			Permission:    authz.PermFlowRead,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Audit:         AuditNone,
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(flows.Revision{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				revNum, err := strconv.Atoi(r.PathValue("rev"))
				if err != nil || revNum <= 0 {
					WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_revision", "revision number must be a positive integer"))
					return
				}
				rev, err := deps.Store.GetRevision(r.Context(), r.PathValue("id"), revNum)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, rev)
			}),
		},
		{
			Method:        http.MethodPost,
			Pattern:       "/api/v1/flows/{id}/rollback",
			ID:            "rollbackFlow",
			Summary:       "Append a new revision restoring a prior flow definition snapshot",
			Tags:          []string{"flows"},
			Permission:    authz.PermFlowDeploy,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Versioned:     true,
			Audit:         AuditSync,
			AuditAction:   "flow.rollback",
			RateClass:     RateDefault,
			Request:       reflect.TypeOf(RollbackFlowRequest{}),
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(flows.Flow{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ac, _ := AuthFromContext(r.Context())
				id := r.PathValue("id")
				cur, err := deps.Store.Get(r.Context(), id)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				if err := CheckIfMatch(r, FormatETag(cur.Revision)); err != nil {
					WriteProblem(w, r, err)
					return
				}
				var req RollbackFlowRequest
				if err := DecodeJSON(r, &req, 16<<10); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if req.TargetRevision <= 0 {
					WriteProblem(w, r, errs.Validation("target_revision must be positive", errs.FieldError{
						Pointer: "/target_revision", Code: "invalid", Message: "target_revision must be >= 1",
					}))
					return
				}
				updated, err := deps.Store.Rollback(r.Context(), id, req.TargetRevision, cur.Revision, req.Comment, ac.Principal.ID)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				publishFlowEvent(deps.SSE, "flow.rolled_back", updated)
				w.Header().Set("ETag", FormatETag(updated.Revision))
				w.Header().Set("X-UI-Revision", strconv.Itoa(updated.UIRevision))
				WriteJSON(w, http.StatusOK, updated)
			}),
		},
		{
			Method:        http.MethodGet,
			Pattern:       "/api/v1/export/flow/{id}",
			ID:            "exportFlowYAML",
			Summary:       "Export a flow definition as GitOps-friendly YAML (secrets preserved as ${secret:name})",
			Tags:          []string{"flows", "gitops"},
			Permission:    authz.PermFlowRead,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Audit:         AuditSync,
			AuditAction:   "flow.export",
			RateClass:     RateExport,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				f, err := deps.Store.Get(r.Context(), r.PathValue("id"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				yml, err := flows.ExportYAML(f)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.Header().Set("ETag", FormatETag(f.Revision))
				w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", f.Name+".yaml"))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(yml) // #nosec G705 -- YAML attachment export with application/yaml Content-Type and nosniff
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/import/flow",
			ID:           "importFlowYAML",
			Summary:      "Import a GitOps Flow YAML document (create or optional ?mode=upsert)",
			Tags:         []string{"flows", "gitops"},
			Permission:   authz.PermFlowWrite,
			ResourceKind: authz.ResourceFlow,
			Idempotent:   true,
			Audit:        AuditSync,
			AuditAction:  "flow.import",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(flows.Flow{})},
			Handler:      makeImportFlowHandler(deps, maxBody),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/flows/import-mirth",
			ID:           "importMirthFlow",
			Summary:      "Convert a Mirth Connect channel XML export into a Flow definition and migration report (supports ?dry_run=true, ?language=js|lua, ?mode=upsert)",
			Tags:         []string{"flows", "gitops"},
			Permission:   authz.PermFlowWrite,
			ResourceKind: authz.ResourceFlow,
			Idempotent:   true,
			Audit:        AuditSync,
			AuditAction:  "flow.import_mirth",
			RateClass:    RateDefault,
			Responses: map[int]reflect.Type{
				http.StatusCreated: reflect.TypeOf(ImportMirthResponse{}),
				http.StatusOK:      reflect.TypeOf(ImportMirthResponse{}),
			},
			Handler: makeImportMirthHandler(deps, maxBody),
		},
	}

	return reg.Register(routes...)
}

func flowScopeResolver(store *flows.Store) ScopeResolver {
	return func(r *http.Request) (authz.Resource, error) {
		f, err := store.Get(r.Context(), r.PathValue("id"))
		if err != nil {
			return authz.Resource{}, err
		}
		return authz.Resource{
			Kind:      authz.ResourceFlow,
			FlowID:    f.ID,
			FlowTags:  f.Tags,
			FlowGroup: f.Group,
		}, nil
	}
}

func makeListFlowsHandler(store *flows.Store, signer *CursorSigner, isDeployed func(flowID string) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ac, _ := AuthFromContext(r.Context())
		q := r.URL.Query()
		tag := strings.TrimSpace(q.Get("tag"))
		group := strings.TrimSpace(q.Get("group"))
		query := strings.TrimSpace(q.Get("q"))
		if query == "" {
			query = strings.TrimSpace(q.Get("query"))
		}
		enabledParam := strings.TrimSpace(q.Get("enabled"))
		var wantEnabled *bool
		if enabledParam != "" {
			b, err := strconv.ParseBool(enabledParam)
			if err != nil {
				WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_filter", "enabled filter must be true or false"))
				return
			}
			wantEnabled = &b
		}
		deployedParam := strings.TrimSpace(q.Get("deployed"))
		var wantDeployed *bool
		if deployedParam != "" {
			b, err := strconv.ParseBool(deployedParam)
			if err != nil {
				WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_filter", "deployed filter must be true or false"))
				return
			}
			wantDeployed = &b
		}

		limit := 50
		if rawLim := strings.TrimSpace(q.Get("limit")); rawLim != "" {
			n, err := strconv.Atoi(rawLim)
			if err != nil || n <= 0 || n > 200 {
				WriteProblem(w, r, errs.New(errs.KindBadRequest, "invalid_limit", "limit must be between 1 and 200"))
				return
			}
			limit = n
		}

		fHash := FilterHash(map[string]string{
			"tag":      tag,
			"group":    group,
			"q":        query,
			"enabled":  enabledParam,
			"deployed": deployedParam,
		})
		var cur flowPageCursor
		if rawCur := strings.TrimSpace(q.Get("cursor")); rawCur != "" {
			if err := signer.Decode(rawCur, "listFlows", fHash, &cur); err != nil {
				WriteProblem(w, r, err)
				return
			}
		}

		all, err := store.List(r.Context(), flows.ListFilter{
			Tag:   tag,
			Group: group,
			Query: query,
		}, ac.ScopeFilter)
		if err != nil {
			WriteProblem(w, r, err)
			return
		}

		filtered := make([]flows.Flow, 0, len(all))
		for _, f := range all {
			if wantEnabled != nil && f.Enabled != *wantEnabled {
				continue
			}
			if wantDeployed != nil && isDeployed != nil && isDeployed(f.ID) != *wantDeployed {
				continue
			}
			if cur.AfterName != "" && f.Name <= cur.AfterName {
				continue
			}
			filtered = append(filtered, f)
		}

		var nextCursor string
		if len(filtered) > limit {
			page := filtered[:limit]
			nextCursor, err = signer.Encode("listFlows", fHash, flowPageCursor{AfterName: page[len(page)-1].Name})
			if err != nil {
				WriteProblem(w, r, err)
				return
			}
			filtered = page
		}

		WriteJSON(w, http.StatusOK, FlowsListResponse{
			Items:      filtered,
			NextCursor: nextCursor,
		})
	})
}

func makeImportFlowHandler(deps FlowRouteDeps, maxBody int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ac, _ := AuthFromContext(r.Context())
		if err := checkYAMLContentType(r.Header.Get("Content-Type")); err != nil {
			WriteProblem(w, r, err)
			return
		}
		raw, err := readBoundedBody(r.Body, maxBody)
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		inp, err := flows.ImportYAML(raw)
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		inp.ActorID = ac.Principal.ID
		if deps.Authz != nil {
			targetRes := authz.Resource{Kind: authz.ResourceFlow, FlowGroup: inp.Group, FlowTags: inp.Tags}
			if err := deps.Authz.Authorize(ac.Principal, authz.PermFlowWrite, targetRes); err != nil {
				WriteProblem(w, r, err)
				return
			}
		}

		if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("mode")), "upsert") {
			existing, getErr := deps.Store.GetByName(r.Context(), inp.Name)
			if getErr == nil {
				if deps.Authz != nil {
					res := authz.Resource{Kind: authz.ResourceFlow, FlowID: existing.ID, FlowTags: existing.Tags, FlowGroup: existing.Group}
					if err := deps.Authz.Authorize(ac.Principal, authz.PermFlowWrite, res); err != nil {
						WriteProblem(w, r, err)
						return
					}
				}
				updated, updErr := deps.Store.Update(r.Context(), existing.ID, existing.Revision, flows.UpdateInput{
					Name:        inp.Name,
					Description: inp.Description,
					Enabled:     inp.Enabled,
					Group:       inp.Group,
					Tags:        inp.Tags,
					Definition:  inp.Definition,
					UI:          inp.UI,
					Comment:     "YAML import upsert",
					ActorID:     ac.Principal.ID,
				})
				if updErr != nil {
					WriteProblem(w, r, updErr)
					return
				}
				publishFlowEvent(deps.SSE, "flow.updated", updated)
				w.Header().Set("ETag", FormatETag(updated.Revision))
				w.Header().Set("X-UI-Revision", strconv.Itoa(updated.UIRevision))
				WriteJSON(w, http.StatusOK, updated)
				return
			} else if !errs.HasKind(getErr, errs.KindNotFound) {
				WriteProblem(w, r, getErr)
				return
			}
		}

		created, err := deps.Store.Create(r.Context(), inp)
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		publishFlowEvent(deps.SSE, "flow.created", created)
		w.Header().Set("ETag", FormatETag(created.Revision))
		w.Header().Set("X-UI-Revision", strconv.Itoa(created.UIRevision))
		w.Header().Set("Location", "/api/v1/flows/"+created.ID)
		WriteJSON(w, http.StatusCreated, created)
	})
}

func checkYAMLContentType(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errs.New(errs.KindUnsupportedMediaType, "unsupported_media_type", "Content-Type header application/yaml is required")
	}
	mediaType, params, err := mime.ParseMediaType(trimmed)
	if err != nil || (mediaType != "application/yaml" && mediaType != "text/yaml" && mediaType != "application/x-yaml") {
		return errs.New(errs.KindUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/yaml")
	}
	if cs, ok := params["charset"]; ok && !strings.EqualFold(strings.TrimSpace(cs), "utf-8") {
		return errs.New(errs.KindUnsupportedMediaType, "unsupported_charset", "charset must be utf-8")
	}
	return nil
}

func checkXMLContentType(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errs.New(errs.KindUnsupportedMediaType, "unsupported_media_type", "Content-Type header application/xml or text/xml is required")
	}
	mediaType, params, err := mime.ParseMediaType(trimmed)
	if err != nil || (mediaType != "application/xml" && mediaType != "text/xml" && mediaType != "application/octet-stream") {
		return errs.New(errs.KindUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/xml or text/xml")
	}
	if cs, ok := params["charset"]; ok && !strings.EqualFold(strings.TrimSpace(cs), "utf-8") {
		return errs.New(errs.KindUnsupportedMediaType, "unsupported_charset", "charset must be utf-8")
	}
	return nil
}

func makeImportMirthHandler(deps FlowRouteDeps, maxBody int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ac, _ := AuthFromContext(r.Context())
		if err := checkXMLContentType(r.Header.Get("Content-Type")); err != nil {
			WriteProblem(w, r, err)
			return
		}
		raw, err := readBoundedBody(r.Body, maxBody)
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		q := r.URL.Query()
		lang := strings.TrimSpace(q.Get("language"))
		if lang == "" {
			lang = strings.TrimSpace(q.Get("lang"))
		}
		res, err := mirthimport.Convert(raw, mirthimport.ConvertOptions{
			TargetLanguage: lang,
		})
		if err != nil {
			WriteProblem(w, r, err)
			return
		}

		dryRun := strings.EqualFold(strings.TrimSpace(q.Get("dry_run")), "true") || strings.TrimSpace(q.Get("dry_run")) == "1"
		if dryRun {
			WriteJSON(w, http.StatusOK, ImportMirthResponse{
				YAML:      res.YAMLString,
				Report:    res.Report,
				Libraries: res.Libraries,
			})
			return
		}

		inp := res.Input
		inp.ActorID = ac.Principal.ID
		if deps.Authz != nil {
			targetRes := authz.Resource{Kind: authz.ResourceFlow, FlowGroup: inp.Group, FlowTags: inp.Tags}
			if err := deps.Authz.Authorize(ac.Principal, authz.PermFlowWrite, targetRes); err != nil {
				WriteProblem(w, r, err)
				return
			}
		}

		if strings.EqualFold(strings.TrimSpace(q.Get("mode")), "upsert") {
			existing, getErr := deps.Store.GetByName(r.Context(), inp.Name)
			if getErr == nil {
				if deps.Authz != nil {
					targetRes := authz.Resource{Kind: authz.ResourceFlow, FlowID: existing.ID, FlowTags: existing.Tags, FlowGroup: existing.Group}
					if err := deps.Authz.Authorize(ac.Principal, authz.PermFlowWrite, targetRes); err != nil {
						WriteProblem(w, r, err)
						return
					}
				}
				updated, updErr := deps.Store.Update(r.Context(), existing.ID, existing.Revision, flows.UpdateInput{
					Name:        inp.Name,
					Description: inp.Description,
					Enabled:     inp.Enabled,
					Group:       inp.Group,
					Tags:        inp.Tags,
					Definition:  inp.Definition,
					UI:          inp.UI,
					Comment:     "Mirth Connect XML import upsert",
					ActorID:     ac.Principal.ID,
				})
				if updErr != nil {
					WriteProblem(w, r, updErr)
					return
				}
				publishFlowEvent(deps.SSE, "flow.updated", updated)
				w.Header().Set("ETag", FormatETag(updated.Revision))
				w.Header().Set("X-UI-Revision", strconv.Itoa(updated.UIRevision))
				WriteJSON(w, http.StatusOK, ImportMirthResponse{
					Flow:      &updated,
					YAML:      res.YAMLString,
					Report:    res.Report,
					Libraries: res.Libraries,
				})
				return
			} else if !errs.HasKind(getErr, errs.KindNotFound) {
				WriteProblem(w, r, getErr)
				return
			}
		}

		created, err := deps.Store.Create(r.Context(), inp)
		if err != nil {
			WriteProblem(w, r, err)
			return
		}
		publishFlowEvent(deps.SSE, "flow.created", created)
		w.Header().Set("ETag", FormatETag(created.Revision))
		w.Header().Set("X-UI-Revision", strconv.Itoa(created.UIRevision))
		w.Header().Set("Location", "/api/v1/flows/"+created.ID)
		WriteJSON(w, http.StatusCreated, ImportMirthResponse{
			Flow:      &created,
			YAML:      res.YAMLString,
			Report:    res.Report,
			Libraries: res.Libraries,
		})
	})
}

func publishFlowEvent(hub *SSEHub, eventType string, f flows.Flow) {
	if hub == nil {
		return
	}
	hub.Publish(SSEEvent{
		Topic:        "flows",
		EventType:    eventType,
		FlowID:       f.ID,
		FlowTags:     f.Tags,
		FlowGroup:    f.Group,
		RequiredPerm: authz.PermFlowRead,
		ResourceKind: authz.ResourceFlow,
		Data: map[string]any{
			"flow_id":     f.ID,
			"name":        f.Name,
			"revision":    f.Revision,
			"ui_revision": f.UIRevision,
		},
	})
}
