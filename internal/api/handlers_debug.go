// SPDX-License-Identifier: MPL-2.0

package api

import (
	"net/http"
	"reflect"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/engine"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/script"
)

// DebugBreakpointsRequest updates cross-DAG breakpoints for an active debug session.
type DebugBreakpointsRequest struct {
	Breakpoints []script.BreakpointTarget `json:"breakpoints"`
}

// DebugCommandRequest issues an interactive stepping or execution control command.
type DebugCommandRequest struct {
	Command script.DebugCommand `json:"command"`
}

// DebugEvalRequest evaluates a watch expression inside the paused stack frame.
type DebugEvalRequest struct {
	Expression string `json:"expression"`
}

func registerDebugRoutes(reg *Registry, deps RuntimeRouteDeps) error {
	maxBody := deps.MaxBodySize
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	resolver := flowScopeResolver(deps.Flows)

	if deps.SSE != nil {
		deps.Engine.SetDebugEventHandler(func(sessionID, flowID, ownerID, eventType string, view engine.DebugSessionView) {
			rk := authz.ResourceFlow
			evFlowID := flowID
			if strings.HasPrefix(flowID, "library:") {
				rk = authz.ResourceGlobal
				evFlowID = ""
			}
			deps.SSE.Publish(SSEEvent{
				Topic:            "debug:" + sessionID,
				EventType:        eventType,
				FlowID:           evFlowID,
				OwnerPrincipalID: ownerID,
				RequiredPerm:     authz.PermScriptTest,
				ResourceKind:     rk,
				Data:             view,
			})
		})
	}

	routes := []Route{
		{
			Method:        http.MethodPost,
			Pattern:       "/api/v1/flows/{id}/debug/sessions",
			ID:            "startDebugSession",
			Summary:       "Start an isolated dry-run DAG simulation with interactive Lua debugging",
			Tags:          []string{"scripts", "debug"},
			Permission:    authz.PermScriptTest,
			ResourceKind:  authz.ResourceFlow,
			ScopeResolver: resolver,
			Audit:         AuditSync,
			AuditAction:   "debug.session.start",
			RateClass:     RateDefault,
			Request:       reflect.TypeOf(engine.StartDebugSessionRequest{}),
			Responses:     map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(engine.DebugSessionView{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req engine.StartDebugSessionRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				ac, _ := AuthFromContext(r.Context())
				req.FlowID = r.PathValue("id")
				req.OwnerID = ac.Principal.ID

				view, err := deps.Engine.StartDebugSession(r.Context(), req)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusCreated, view)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/debug/library-sessions",
			ID:           "startLibraryDebugSession",
			Summary:      "Start an isolated simulation with interactive Lua debugging for a library module",
			Tags:         []string{"libraries", "debug"},
			Permission:   authz.PermScriptTest,
			ResourceKind: authz.ResourceGlobal,
			Audit:        AuditSync,
			AuditAction:  "debug.library_session.start",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(engine.StartLibraryDebugSessionRequest{}),
			Responses:    map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(engine.DebugSessionView{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req engine.StartLibraryDebugSessionRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				ac, _ := AuthFromContext(r.Context())
				req.OwnerID = ac.Principal.ID

				view, err := deps.Engine.StartLibraryDebugSession(r.Context(), req)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusCreated, view)
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/debug/sessions/{sid}",
			ID:           "getDebugSession",
			Summary:      "Fetch current state of an interactive DAG debug session",
			Tags:         []string{"scripts", "debug"},
			Permission:   authz.PermScriptTest,
			ResourceKind: authz.ResourceGlobal,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(engine.DebugSessionView{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				view, err := authorizeDebugSession(r, deps.Engine, r.PathValue("sid"))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, view)
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/debug/sessions/{sid}",
			ID:           "stopDebugSession",
			Summary:      "Terminate an active DAG debug session",
			Tags:         []string{"scripts", "debug"},
			Permission:   authz.PermScriptTest,
			ResourceKind: authz.ResourceGlobal,
			Audit:        AuditSync,
			AuditAction:  "debug.session.stop",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(engine.DebugSessionView{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sid := r.PathValue("sid")
				if _, err := authorizeDebugSession(r, deps.Engine, sid); err != nil {
					WriteProblem(w, r, err)
					return
				}
				view, err := deps.Engine.StopDebugSession(sid)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, view)
			}),
		},
		{
			Method:       http.MethodPut,
			Pattern:      "/api/v1/debug/sessions/{sid}/breakpoints",
			ID:           "updateDebugBreakpoints",
			Summary:      "Replace cross-DAG breakpoints for an active debug session",
			Tags:         []string{"scripts", "debug"},
			Permission:   authz.PermScriptTest,
			ResourceKind: authz.ResourceGlobal,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(DebugBreakpointsRequest{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(engine.DebugSessionView{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sid := r.PathValue("sid")
				if _, err := authorizeDebugSession(r, deps.Engine, sid); err != nil {
					WriteProblem(w, r, err)
					return
				}
				var req DebugBreakpointsRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				view, err := deps.Engine.UpdateDebugBreakpoints(sid, req.Breakpoints)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, view)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/debug/sessions/{sid}/command",
			ID:           "sendDebugCommand",
			Summary:      "Send continue, step_over, step_into, step_out, pause, or stop command to debug session",
			Tags:         []string{"scripts", "debug"},
			Permission:   authz.PermScriptTest,
			ResourceKind: authz.ResourceGlobal,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(DebugCommandRequest{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(engine.DebugSessionView{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sid := r.PathValue("sid")
				if _, err := authorizeDebugSession(r, deps.Engine, sid); err != nil {
					WriteProblem(w, r, err)
					return
				}
				var req DebugCommandRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				view, err := deps.Engine.SendDebugCommand(sid, req.Command)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, view)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/debug/sessions/{sid}/eval",
			ID:           "evalDebugExpression",
			Summary:      "Evaluate a bounded read-only watch expression in the paused Lua frame",
			Tags:         []string{"scripts", "debug"},
			Permission:   authz.PermScriptTest,
			ResourceKind: authz.ResourceGlobal,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(DebugEvalRequest{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(script.EvalResult{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sid := r.PathValue("sid")
				if _, err := authorizeDebugSession(r, deps.Engine, sid); err != nil {
					WriteProblem(w, r, err)
					return
				}
				var req DebugEvalRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				res, err := deps.Engine.EvalDebugExpression(r.Context(), sid, req.Expression)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, res)
			}),
		},
	}

	return reg.Register(routes...)
}

func authorizeDebugSession(r *http.Request, mgr *engine.Manager, sid string) (engine.DebugSessionView, error) {
	view, err := mgr.GetDebugSession(sid)
	if err != nil {
		return engine.DebugSessionView{}, err
	}
	ac, _ := AuthFromContext(r.Context())
	if view.OwnerID != "" && view.OwnerID != ac.Principal.ID && !hasAdminBinding(ac.Principal) {
		return engine.DebugSessionView{}, errs.New(errs.KindForbidden, "debug_session_forbidden", "debug session belongs to another principal")
	}
	return view, nil
}

func hasAdminBinding(p authz.Principal) bool {
	for _, b := range p.Bindings {
		if b.RoleName == "admin" && (b.ScopeKind == "" || b.ScopeKind == authz.ScopeGlobal) {
			return true
		}
	}
	return false
}
