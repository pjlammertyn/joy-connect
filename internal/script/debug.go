// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	lua "github.com/yuin/gopher-lua"
	"github.com/yuin/gopher-lua/ast"
	"github.com/yuin/gopher-lua/parse"
)

const (
	dbgProbeGlobal    = "__jc_dbg_line"
	dbgMaxDepth       = 6
	dbgMaxValues      = 256
	dbgWatchTimeout   = 100 * time.Millisecond
	dbgEvalSentinel   = "__jc_watch"
	dbgPausedErrToken = "debug_stopped"
)

// KindScriptSource and KindScriptDest represent script connector entry points (`poll` / `send`).
const (
	KindScriptSource Kind = "script_source"
	KindScriptDest   Kind = "script_dest"
)

// DebugCommand controls execution when a debugged Lua VM hits a breakpoint or step boundary.
type DebugCommand string

const (
	CmdContinue DebugCommand = "continue"
	CmdStepOver DebugCommand = "step_over"
	CmdStepInto DebugCommand = "step_into"
	CmdStepOut  DebugCommand = "step_out"
	CmdPause    DebugCommand = "pause"
	CmdStop     DebugCommand = "stop"
)

// BreakpointTarget addresses a line inside any flow, node, edge, or library Lua chunk (docs/spec/script.md §16.1).
type BreakpointTarget struct {
	Scope     string `json:"scope"`               // "flow" | "node" | "edge" | "library"
	NodeID    string `json:"node_id,omitempty"`   // required when Scope == "node"
	EdgeFrom  string `json:"edge_from,omitempty"` // required when Scope == "edge"
	EdgeTo    string `json:"edge_to,omitempty"`   // required when Scope == "edge"
	Role      string `json:"role"`                // "filter"|"transformer"|"response_transformer"|"preprocess"|"postprocess"|"on_deploy"|"on_undeploy"|"build_ack"|"source"|"dest"|library name
	Line      int    `json:"line"`
	Condition string `json:"condition,omitempty"`
	Enabled   bool   `json:"enabled"`
}

// ChunkKey uniquely identifies this script chunk within a Flow DAG debug session.
func (b BreakpointTarget) ChunkKey() string {
	switch strings.TrimSpace(b.Scope) {
	case "node":
		return "node:" + strings.TrimSpace(b.NodeID) + ":" + strings.TrimSpace(b.Role)
	case "edge":
		return "edge:" + strings.TrimSpace(b.EdgeFrom) + "->" + strings.TrimSpace(b.EdgeTo) + ":" + strings.TrimSpace(b.Role)
	case "library":
		return "library:" + strings.TrimSpace(b.Role)
	default:
		return "flow:" + strings.TrimSpace(b.Role)
	}
}

func parseChunkKey(key string) BreakpointTarget {
	if strings.HasPrefix(key, "node:") {
		rest := strings.TrimPrefix(key, "node:")
		if nodeID, role, ok := strings.Cut(rest, ":"); ok {
			return BreakpointTarget{Scope: "node", NodeID: nodeID, Role: role, Enabled: true}
		}
	}
	if strings.HasPrefix(key, "edge:") {
		rest := strings.TrimPrefix(key, "edge:")
		if pair, role, ok := strings.Cut(rest, ":"); ok {
			if from, to, ok2 := strings.Cut(pair, "->"); ok2 {
				return BreakpointTarget{Scope: "edge", EdgeFrom: from, EdgeTo: to, Role: role, Enabled: true}
			}
		}
	}
	if strings.HasPrefix(key, "library:") {
		return BreakpointTarget{Scope: "library", Role: strings.TrimPrefix(key, "library:"), Enabled: true}
	}
	if strings.HasPrefix(key, "flow:") {
		return BreakpointTarget{Scope: "flow", Role: strings.TrimPrefix(key, "flow:"), Enabled: true}
	}
	return BreakpointTarget{Scope: "flow", Role: key, Enabled: true}
}

// DebugStackFrame captures one Lua stack frame at a paused breakpoint/step.
type DebugStackFrame struct {
	Level    int    `json:"level"`
	Function string `json:"function"`
	Source   string `json:"source"`
	Scope    string `json:"scope"`
	NodeID   string `json:"node_id,omitempty"`
	EdgeFrom string `json:"edge_from,omitempty"`
	EdgeTo   string `json:"edge_to,omitempty"`
	Role     string `json:"role"`
	Line     int    `json:"line"`
}

// DebugVariable captures one local or upvalue serialized with depth/count bounds.
type DebugVariable struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value any    `json:"value"`
}

// DebugPauseSnapshot captures the full VM and message inspection state when suspended.
type DebugPauseSnapshot struct {
	Target      BreakpointTarget  `json:"target"`
	CallStack   []DebugStackFrame `json:"call_stack"`
	Locals      []DebugVariable   `json:"locals"`
	Upvalues    []DebugVariable   `json:"upvalues"`
	FlowMap     map[string]any    `json:"flow_map,omitempty"`
	NodeMap     map[string]any    `json:"node_map,omitempty"`
	Metadata    map[string]any    `json:"metadata,omitempty"`
	Logs        []LogEntry        `json:"logs,omitempty"`
	MessageRaw  string            `json:"message_raw,omitempty"`
	MessageType string            `json:"message_type,omitempty"`
	Reason      string            `json:"reason,omitempty"`
}

// EvalResult returns the result or error of a read-only watch expression evaluation.
type EvalResult struct {
	Type  string `json:"type"`
	Value any    `json:"value,omitempty"`
	Error string `json:"error,omitempty"`
}

type evalRequest struct {
	expr string
	resp chan EvalResult
}

// DebugController coordinates breakpoints, stepping state, watch eval, and stop cancellation across an entire DAG simulation.
type DebugController struct {
	mu           sync.RWMutex
	breakpoints  map[string][]BreakpointTarget // key: ChunkKey()
	stepMode     DebugCommand
	pauseDepth   int
	pausedDepth  int
	stopOnEntry  bool
	pauseOnEntry bool
	loading      bool
	stopped      atomic.Bool
	cmdCh        chan DebugCommand
	evalCh       chan evalRequest
	onPause      func(DebugPauseSnapshot)
	remotePause  func(ctx context.Context, snap DebugPauseSnapshot, evalFn func(string) EvalResult) DebugCommand
}

// NewDebugController constructs a DebugController with optional initial breakpoints, stop-on-entry, and pause callback.
func NewDebugController(bps []BreakpointTarget, stopOnEntry bool, onPause func(DebugPauseSnapshot)) *DebugController {
	c := &DebugController{
		breakpoints: make(map[string][]BreakpointTarget),
		stepMode:    CmdContinue,
		stopOnEntry: stopOnEntry,
		cmdCh:       make(chan DebugCommand, 8),
		evalCh:      make(chan evalRequest),
		onPause:     onPause,
	}
	if stopOnEntry {
		c.stepMode = CmdStepInto
	}
	c.SetBreakpoints(bps)
	return c
}

// SetRemotePause registers an external pause handler (used by WASM / subprocess debug guests).
func (c *DebugController) SetRemotePause(fn func(ctx context.Context, snap DebugPauseSnapshot, evalFn func(string) EvalResult) DebugCommand) {
	c.mu.Lock()
	c.remotePause = fn
	c.mu.Unlock()
}

// RunPauseLoop blocks waiting on eval requests and commands on the host controller while
// forwarding pause notifications and eval requests through remoteEval/onPause.
func (c *DebugController) RunPauseLoop(ctx context.Context, snap DebugPauseSnapshot, remoteEval func(string) EvalResult) DebugCommand {
	c.mu.Lock()
	onPause := c.onPause
	c.mu.Unlock()
	if onPause != nil {
		onPause(snap)
	}
	for {
		select {
		case <-ctx.Done():
			return CmdStop
		case req := <-c.evalCh:
			if remoteEval != nil {
				req.resp <- remoteEval(req.expr)
			} else {
				req.resp <- EvalResult{Type: "error", Error: "remote eval unavailable"}
			}
		case cmd := <-c.cmdCh:
			if cmd == CmdPause {
				continue
			}
			return cmd
		}
	}
}

// SetBreakpoints atomically replaces all active breakpoints for the session.
func (c *DebugController) SetBreakpoints(bps []BreakpointTarget) {
	grouped := make(map[string][]BreakpointTarget)
	for _, bp := range bps {
		if bp.Line <= 0 {
			continue
		}
		key := bp.ChunkKey()
		grouped[key] = append(grouped[key], bp)
	}
	c.mu.Lock()
	c.breakpoints = grouped
	c.mu.Unlock()
}

// Breakpoints returns a defensive snapshot of all registered breakpoints.
func (c *DebugController) Breakpoints() []BreakpointTarget {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out []BreakpointTarget
	for _, list := range c.breakpoints {
		out = append(out, list...)
	}
	return out
}

func (c *DebugController) matchingBreakpoints(chunkKey string, line int) []BreakpointTarget {
	c.mu.RLock()
	defer c.mu.RUnlock()
	list := c.breakpoints[chunkKey]
	var out []BreakpointTarget
	for _, bp := range list {
		if bp.Enabled && bp.Line == line {
			out = append(out, bp)
		}
	}
	return out
}

func (c *DebugController) setLoading(v bool) {
	c.mu.Lock()
	c.loading = v
	c.mu.Unlock()
}

func (c *DebugController) onScriptEnter() {
	c.mu.Lock()
	c.loading = false
	if c.stopOnEntry || c.stepMode == CmdStepInto || c.stepMode == CmdStepOver || c.stepMode == CmdStepOut {
		c.pauseOnEntry = true
		c.stopOnEntry = false
	}
	c.mu.Unlock()
}

// SendCommand delivers an interactive step/continue/pause/stop command to the controller.
func (c *DebugController) SendCommand(cmd DebugCommand) error {
	switch cmd {
	case CmdContinue, CmdStepOver, CmdStepInto, CmdStepOut, CmdPause, CmdStop:
	default:
		return fmt.Errorf("unknown debug command %q", cmd)
	}
	if cmd == CmdStop {
		c.Stop()
		return nil
	}
	if cmd == CmdPause {
		c.mu.Lock()
		c.stepMode = CmdPause
		c.mu.Unlock()
		return nil
	}
	select {
	case c.cmdCh <- cmd:
	default:
		// Drain stale command and deliver latest user intent
		select {
		case <-c.cmdCh:
		default:
		}
		select {
		case c.cmdCh <- cmd:
		default:
		}
	}
	return nil
}

// Stop immediately requests termination of the running or paused debugged VM.
func (c *DebugController) Stop() {
	c.stopped.Store(true)
	select {
	case c.cmdCh <- CmdStop:
	default:
	}
}

// IsStopped returns true once CmdStop has been requested.
func (c *DebugController) IsStopped() bool {
	return c.stopped.Load()
}

// Eval evaluates expr inside the currently paused Lua stack frame with a 100ms cap.
func (c *DebugController) Eval(ctx context.Context, expr string) EvalResult {
	if c.stopped.Load() {
		return EvalResult{Type: "error", Error: "debug session stopped"}
	}
	req := evalRequest{
		expr: strings.TrimSpace(expr),
		resp: make(chan EvalResult, 1),
	}
	if req.expr == "" {
		return EvalResult{Type: "error", Error: "watch expression is empty"}
	}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()

	select {
	case c.evalCh <- req:
	case <-ctx.Done():
		return EvalResult{Type: "error", Error: ctx.Err().Error()}
	case <-timer.C:
		return EvalResult{Type: "error", Error: "session is not paused (eval timed out waiting for pause)"}
	}

	respTimer := time.NewTimer(2 * time.Second)
	defer respTimer.Stop()
	select {
	case res := <-req.resp:
		return res
	case <-ctx.Done():
		return EvalResult{Type: "error", Error: ctx.Err().Error()}
	case <-respTimer.C:
		return EvalResult{Type: "error", Error: "watch evaluation timed out"}
	}
}

// DebugRunRequest specifies a single chunk invocation inside an isolated debug VM.
type DebugRunRequest struct {
	Target     BreakpointTarget
	Source     Source
	Input      Input
	Controller *DebugController
}

func debugEntryName(src Source, target BreakpointTarget) (string, error) {
	switch src.Kind {
	case KindScriptSource:
		return "poll", nil
	case KindScriptDest:
		return "send", nil
	}
	switch target.Role {
	case "source":
		return "poll", nil
	case "dest":
		return "send", nil
	}
	return entryPointName(src.Kind)
}

func instrumentDebugProto(chunkKey, name, code string) (*lua.FunctionProto, error) {
	chunk, err := parse.Parse(strings.NewReader(code), name)
	if err != nil {
		line := 0
		var pe *parse.Error
		if errors.As(err, &pe) {
			line = pe.Pos.Line
		}
		return nil, &Error{Kind: ErrSyntax, Script: name, Line: line, Message: err.Error(), Cause: err}
	}
	instrumented := instrumentStmtList(chunkKey, chunk)
	proto, err := lua.Compile(instrumented, name)
	if err != nil {
		return nil, &Error{Kind: ErrSyntax, Script: name, Message: err.Error(), Cause: err}
	}
	return proto, nil
}

func makeDbgProbeStmt(chunkKey string, line int) ast.Stmt {
	strArg := &ast.StringExpr{Value: chunkKey}
	strArg.SetLine(line)
	lineArg := &ast.NumberExpr{Value: strconv.Itoa(line)}
	lineArg.SetLine(line)
	fnIdent := &ast.IdentExpr{Value: dbgProbeGlobal}
	fnIdent.SetLine(line)
	callExpr := &ast.FuncCallExpr{
		Func: fnIdent,
		Args: []ast.Expr{strArg, lineArg},
	}
	callExpr.SetLine(line)
	stmt := &ast.FuncCallStmt{Expr: callExpr}
	stmt.SetLine(line)
	return stmt
}

func instrumentStmtList(chunkKey string, stmts []ast.Stmt) []ast.Stmt {
	if len(stmts) == 0 {
		return nil
	}
	out := make([]ast.Stmt, 0, len(stmts)*2)
	for _, st := range stmts {
		switch s := st.(type) {
		case *ast.IfStmt:
			instrumentExpr(chunkKey, s.Condition)
			s.Then = instrumentStmtList(chunkKey, s.Then)
			s.Else = instrumentStmtList(chunkKey, s.Else)
		case *ast.WhileStmt:
			instrumentExpr(chunkKey, s.Condition)
			s.Stmts = instrumentStmtList(chunkKey, s.Stmts)
		case *ast.RepeatStmt:
			s.Stmts = instrumentStmtList(chunkKey, s.Stmts)
			instrumentExpr(chunkKey, s.Condition)
		case *ast.DoBlockStmt:
			s.Stmts = instrumentStmtList(chunkKey, s.Stmts)
		case *ast.NumberForStmt:
			instrumentExpr(chunkKey, s.Init)
			instrumentExpr(chunkKey, s.Limit)
			instrumentExpr(chunkKey, s.Step)
			s.Stmts = instrumentStmtList(chunkKey, s.Stmts)
		case *ast.GenericForStmt:
			for _, ex := range s.Exprs {
				instrumentExpr(chunkKey, ex)
			}
			s.Stmts = instrumentStmtList(chunkKey, s.Stmts)
		case *ast.FuncDefStmt:
			if s.Func != nil {
				s.Func.Stmts = instrumentStmtList(chunkKey, s.Func.Stmts)
			}
		case *ast.LocalAssignStmt:
			for _, ex := range s.Exprs {
				instrumentExpr(chunkKey, ex)
			}
		case *ast.AssignStmt:
			for _, lh := range s.Lhs {
				instrumentExpr(chunkKey, lh)
			}
			for _, rh := range s.Rhs {
				instrumentExpr(chunkKey, rh)
			}
		case *ast.FuncCallStmt:
			instrumentExpr(chunkKey, s.Expr)
		case *ast.ReturnStmt:
			for _, ex := range s.Exprs {
				instrumentExpr(chunkKey, ex)
			}
		}

		// Never emit probe before LabelStmt, and preserve exact statement line numbers
		_, isLabel := st.(*ast.LabelStmt)
		if !isLabel && st.Line() > 0 {
			out = append(out, makeDbgProbeStmt(chunkKey, st.Line()))
		}
		out = append(out, st)
	}
	return out
}

func instrumentExpr(chunkKey string, ex ast.Expr) {
	if ex == nil {
		return
	}
	switch e := ex.(type) {
	case *ast.FunctionExpr:
		e.Stmts = instrumentStmtList(chunkKey, e.Stmts)
	case *ast.FuncCallExpr:
		instrumentExpr(chunkKey, e.Func)
		instrumentExpr(chunkKey, e.Receiver)
		for _, a := range e.Args {
			instrumentExpr(chunkKey, a)
		}
	case *ast.AttrGetExpr:
		instrumentExpr(chunkKey, e.Object)
		instrumentExpr(chunkKey, e.Key)
	case *ast.LogicalOpExpr:
		instrumentExpr(chunkKey, e.Lhs)
		instrumentExpr(chunkKey, e.Rhs)
	case *ast.RelationalOpExpr:
		instrumentExpr(chunkKey, e.Lhs)
		instrumentExpr(chunkKey, e.Rhs)
	case *ast.ArithmeticOpExpr:
		instrumentExpr(chunkKey, e.Lhs)
		instrumentExpr(chunkKey, e.Rhs)
	case *ast.StringConcatOpExpr:
		instrumentExpr(chunkKey, e.Lhs)
		instrumentExpr(chunkKey, e.Rhs)
	case *ast.UnaryMinusOpExpr:
		instrumentExpr(chunkKey, e.Expr)
	case *ast.UnaryNotOpExpr:
		instrumentExpr(chunkKey, e.Expr)
	case *ast.UnaryLenOpExpr:
		instrumentExpr(chunkKey, e.Expr)
	case *ast.TableExpr:
		for _, f := range e.Fields {
			instrumentExpr(chunkKey, f.Key)
			instrumentExpr(chunkKey, f.Value)
		}
	}
}

// RunDebug compiles and executes one Lua script inside a dedicated single-use debug VM (never pooled).
func (e *Engine) RunDebug(ctx context.Context, req DebugRunRequest) (Output, error) {
	if req.Controller == nil {
		return Output{}, &Error{Kind: ErrInternal, Message: "nil debug controller"}
	}
	if e.sandboxErr != nil {
		return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: e.sandboxErr.Error(), Cause: e.sandboxErr}
	}
	if e.sandbox != nil {
		return e.sandbox.RunDebug(ctx, req)
	}
	if NormalizeLanguage(req.Source.Language) == LangJS {
		return e.runDebugJS(ctx, req)
	}
	entry, err := debugEntryName(req.Source, req.Target)
	if err != nil {
		return Output{}, &Error{Kind: ErrDeploy, Script: req.Source.Name, Message: err.Error(), Cause: err}
	}
	chunkKey := req.Target.ChunkKey()
	sourceName := req.Source.Name
	if sourceName == "" {
		sourceName = chunkKey
	}

	proto, err := instrumentDebugProto(chunkKey, sourceName, req.Source.Code)
	if err != nil {
		return Output{}, err
	}
	luaLibs := filterLibrariesForLanguage(req.Source.Libraries, LangLua)
	libProtos := make(map[string]*lua.FunctionProto, len(luaLibs))
	for libName, libSrc := range luaLibs {
		libKey := BreakpointTarget{Scope: "library", Role: libName}.ChunkKey()
		lp, lErr := instrumentDebugProto(libKey, libKey, libSrc.Code)
		if lErr != nil {
			return Output{}, lErr
		}
		libProtos[libName] = lp
	}

	lim := e.limits
	if req.Input.Limits != nil {
		lim = (*req.Input.Limits).withDefaults()
	}

	// Build a temporary Compiled descriptor (never placed in pool/cache)
	comp := &Compiled{
		engine:  e,
		source:  req.Source,
		proto:   proto,
		libs:    libProtos,
		entry:   entry,
		maxUses: 1,
	}

	// Create dedicated throwaway debug VM (production pooled VMs never receive __jc_dbg_line)
	L := lua.NewState(lua.Options{
		SkipOpenLibs:    true,
		CallStackSize:   lim.CallStackSize,
		RegistrySize:    4096,
		RegistryMaxSize: lim.RegistryMaxSize,
	})
	defer L.Close()

	// Setup same sandboxed VM via helper with injected base hook
	dbgSt := &runState{
		engine:       e,
		limits:       lim,
		input:        req.Input,
		flowMap:      cloneAnyMap(req.Input.FlowMap),
		connectorMap: cloneAnyMap(req.Input.ConnectorMap),
		metadata:     make(map[string]any),
	}

	vm := e.newSandboxDebugVM(comp, lim, L, func(base *lua.LTable) {
		base.RawSetString(dbgProbeGlobal, L.NewFunction(func(L *lua.LState) int {
			return e.handleDebugProbe(ctx, L, dbgSt, req.Controller)
		}))
	})

	// No short 5s timeout while paused interactively in debugger; cancellation honors ctx / Controller.Stop()
	L.SetContext(ctx)

	if req.Input.Cleanup == nil {
		req.Input.Cleanup = &CleanupList{}
	}
	defer req.Input.Cleanup.Run()

	env := e.newInvocationEnv(vm, comp, lim, dbgSt)
	if e.opts.ExtraInvocationInstaller != nil {
		e.opts.ExtraInvocationInstaller(L, env, req.Input)
	}

	var out Output
	var runErr error

	func() {
		defer func() {
			if rec := recover(); rec != nil {
				runErr = &Error{
					Kind:    ErrInternal,
					Script:  sourceName,
					Message: fmt.Sprintf("internal panic: %v", rec),
				}
			}
		}()

		req.Controller.setLoading(true)
		topFn := L.NewFunctionFromProto(proto)
		L.SetFEnv(topFn, env)
		if err := L.CallByParam(lua.P{Fn: topFn, NRet: 0, Protect: true}); err != nil {
			req.Controller.setLoading(false)
			runErr = e.classifyDebugErr(sourceName, err)
			return
		}
		req.Controller.onScriptEnter()

		entryVal := env.RawGetString(entry)
		entryFn, ok := entryVal.(*lua.LFunction)
		if !ok {
			runErr = &Error{
				Kind:    ErrRuntime,
				Script:  sourceName,
				Message: fmt.Sprintf("entry function %q not defined", entry),
			}
			return
		}

		doc := normalizeDocInput(req.Input.Document)
		ctxUD := newCtxUserdata(L, dbgSt)

		var args []lua.LValue
		switch {
		case req.Source.Kind == KindScriptSource || req.Target.Role == "source":
			pollCtx := env.RawGetString("_poll_ctx")
			if pollCtx == lua.LNil {
				pollCtx = ctxUD
			}
			args = []lua.LValue{pollCtx}
		case req.Source.Kind == KindScriptDest || req.Target.Role == "dest":
			args = []lua.LValue{newDocUserdata(L, dbgSt, doc, "", ""), ctxUD}
		case req.Source.Kind == KindFilter || req.Source.Kind == KindTransformer:
			args = []lua.LValue{newDocUserdata(L, dbgSt, doc, "", ""), ctxUD}
		case req.Source.Kind == KindResponseTransformer:
			args = []lua.LValue{newDocUserdata(L, dbgSt, doc, req.Input.RespStatus, req.Input.RespText), ctxUD}
		case req.Source.Kind == KindPreprocessor:
			args = []lua.LValue{lua.LString(req.Input.RawString), ctxUD}
		case req.Source.Kind == KindPostprocessor || req.Source.Kind == KindDeploy || req.Source.Kind == KindUndeploy:
			args = []lua.LValue{ctxUD}
		case req.Source.Kind == KindAckBuilder:
			args = []lua.LValue{newDocUserdata(L, dbgSt, doc, "", ""), ctxUD, lua.LString(req.Input.AckCode), lua.LString(req.Input.AckText)}
		default:
			args = []lua.LValue{newDocUserdata(L, dbgSt, doc, "", ""), ctxUD}
		}

		if err := L.CallByParam(lua.P{Fn: entryFn, NRet: 1, Protect: true}, args...); err != nil {
			runErr = e.classifyDebugErr(sourceName, err)
			return
		}

		ret := L.Get(-1)
		L.Pop(1)

		// Script source/dest return outcomes handled cleanly without breaking transformer contract
		if req.Source.Kind == KindScriptSource || req.Target.Role == "source" || req.Source.Kind == KindScriptDest || req.Target.Role == "dest" {
			if ret != lua.LNil {
				b, _ := json.Marshal(luaValToDebugAny(L, ret, 0, map[*lua.LTable]bool{}, new(int)))
				out.RawOutput = b
			}
			out.Document = doc
			out.Metadata = dbgSt.metadata
			out.FlowMap = dbgSt.flowMap
			out.ConnectorMap = dbgSt.connectorMap
			out.Logs = dbgSt.logs
			return
		}

		out, runErr = e.handleEntryReturn(L, dbgSt, req.Source, doc, ret)
		if runErr != nil {
			return
		}
		out.Metadata = dbgSt.metadata
		out.FlowMap = dbgSt.flowMap
		out.ConnectorMap = dbgSt.connectorMap
		out.Logs = dbgSt.logs
	}()

	return out, runErr
}

func (e *Engine) newSandboxDebugVM(comp *Compiled, lim Limits, L *lua.LState, hookInstaller func(base *lua.LTable)) *pooledVM {
	for _, lib := range []struct {
		name string
		fn   lua.LGFunction
	}{
		{lua.BaseLibName, lua.OpenBase},
		{lua.TabLibName, lua.OpenTable},
		{lua.StringLibName, lua.OpenString},
		{lua.MathLibName, lua.OpenMath},
		{lua.CoroutineLibName, lua.OpenCoroutine},
	} {
		L.Push(L.NewFunction(lib.fn))
		L.Push(lua.LString(lib.name))
		L.Call(1, 0)
	}

	g := L.Get(lua.GlobalsIndex).(*lua.LTable)
	for _, forbidden := range []string{
		"os", "io", "debug", "package", "require", "module",
		"dofile", "loadfile", "load", "loadstring", "print",
		"getfenv", "setfenv", "gcinfo", "newproxy",
	} {
		g.RawSetString(forbidden, lua.LNil)
	}
	g.RawSetString("collectgarbage", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LNumber(0))
		return 1
	}))

	strTbl := g.RawGetString("string").(*lua.LTable)
	strTbl.RawSetString("dump", lua.LNil)
	wrapBoundedStringLib(L, strTbl, lim)

	tabTbl := g.RawGetString("table").(*lua.LTable)
	wrapBoundedTableLib(L, tabTbl, lim)

	strMT := L.GetMetatable(lua.LString(""))
	if mtTbl, ok := strMT.(*lua.LTable); ok {
		mtTbl.RawSetString("__metatable", lua.LFalse)
		mtTbl.RawSetString("__newindex", L.NewFunction(func(L *lua.LState) int {
			L.RaiseError("read-only string metatable")
			return 0
		}))
	}

	e.installModules(L, g, lim)

	vm := &pooledVM{
		L:         L,
		base:      L.NewTable(),
		loadedLib: make(map[string]lua.LValue),
	}

	frozen := make(map[*lua.LTable]bool)
	origRawset := g.RawGetString("rawset")
	g.RawSetString("rawset", L.NewFunction(func(L *lua.LState) int {
		tbl := L.CheckTable(1)
		if frozen[tbl] {
			L.RaiseError("attempt to modify read-only table")
			return 0
		}
		L.Push(origRawset)
		L.Push(tbl)
		L.Push(L.Get(2))
		L.Push(L.Get(3))
		L.Call(3, 1)
		return 1
	}))

	vm.base.RawSetString("require", e.makeRequireFn(vm, comp, lim))

	allowedNames := []string{
		"_VERSION", "assert", "collectgarbage", "coroutine", "error",
		"getmetatable", "ipairs", "math", "next", "pairs",
		"pcall", "rawequal", "rawget", "rawset", "select", "setmetatable",
		"string", "table", "tonumber", "tostring", "type", "unpack", "xpcall",
		"json", "xml", "hl7", "convert", "time", "utf8",
		"base64", "hex", "hash", "uuid", "regexp", "lookup", "template",
	}
	for _, name := range allowedNames {
		vm.base.RawSetString(name, g.RawGetString(name))
	}
	if e.opts.ExtraBaseInstaller != nil {
		e.opts.ExtraBaseInstaller(L, vm.base)
	}
	if hookInstaller != nil {
		hookInstaller(vm.base)
	}
	seen := make(map[*lua.LTable]*lua.LTable)
	vm.base = freezeTableRecursive(L, vm.base, seen, frozen)
	return vm
}

func (e *Engine) classifyDebugErr(scriptName string, err error) *Error {
	if err != nil && strings.Contains(err.Error(), dbgPausedErrToken) {
		return &Error{Kind: ErrTimeout, Script: scriptName, Message: "debug session stopped", Cause: err}
	}
	return e.classifyLuaErr(scriptName, err)
}

func (ctrl *DebugController) checkProbe(chunkKey string, line, depth int, condEval func(string) EvalResult) (bool, string) {
	ctrl.mu.Lock()
	mode := ctrl.stepMode
	targetDepth := ctrl.pauseDepth
	pauseOnEntry := ctrl.pauseOnEntry
	loading := ctrl.loading
	if !loading && pauseOnEntry {
		ctrl.pauseOnEntry = false
	}
	ctrl.mu.Unlock()

	for _, bp := range ctrl.matchingBreakpoints(chunkKey, line) {
		if strings.TrimSpace(bp.Condition) == "" {
			return true, "breakpoint"
		}
		if condEval == nil {
			continue
		}
		condRes := condEval(bp.Condition)
		if condRes.Error == "" {
			if b, ok := condRes.Value.(bool); ok && b {
				return true, "conditional_breakpoint"
			}
			if condRes.Value != nil && condRes.Value != false && condRes.Type != "nil" {
				if _, isBool := condRes.Value.(bool); !isBool {
					return true, "conditional_breakpoint"
				}
			}
		}
	}

	if !loading {
		if pauseOnEntry {
			return true, "entry"
		}
		switch mode {
		case CmdPause:
			return true, "pause"
		case CmdStepInto:
			return true, "step"
		case CmdStepOver:
			if depth <= targetDepth {
				return true, "step"
			}
		case CmdStepOut:
			if depth < targetDepth {
				return true, "step"
			}
		}
	}
	return false, ""
}

func (ctrl *DebugController) waitForCommand(ctx context.Context, depth int, snap DebugPauseSnapshot, evalFn func(string) EvalResult) bool {
	ctrl.mu.Lock()
	ctrl.pausedDepth = depth
	remotePause := ctrl.remotePause
	ctrl.mu.Unlock()

	applyCmd := func(cmd DebugCommand) bool {
		switch cmd {
		case CmdContinue:
			ctrl.mu.Lock()
			ctrl.stepMode = CmdContinue
			ctrl.mu.Unlock()
			return true
		case CmdStepInto:
			ctrl.mu.Lock()
			ctrl.stepMode = CmdStepInto
			ctrl.mu.Unlock()
			return true
		case CmdStepOver:
			ctrl.mu.Lock()
			ctrl.stepMode = CmdStepOver
			ctrl.pauseDepth = depth
			ctrl.mu.Unlock()
			return true
		case CmdStepOut:
			ctrl.mu.Lock()
			ctrl.stepMode = CmdStepOut
			ctrl.pauseDepth = depth
			ctrl.mu.Unlock()
			return true
		default:
			ctrl.Stop()
			return false
		}
	}

	if remotePause != nil {
		return applyCmd(remotePause(ctx, snap, evalFn))
	}
	if ctrl.onPause != nil {
		ctrl.onPause(snap)
	}
	for {
		select {
		case <-ctx.Done():
			return false
		case req := <-ctrl.evalCh:
			if evalFn != nil {
				req.resp <- evalFn(req.expr)
			} else {
				req.resp <- EvalResult{Type: "error", Error: "eval unavailable"}
			}
		case cmd := <-ctrl.cmdCh:
			if cmd == CmdPause {
				continue
			}
			return applyCmd(cmd)
		}
	}
}

func (e *Engine) handleDebugProbe(ctx context.Context, L *lua.LState, st *runState, ctrl *DebugController) int {
	if ctx.Err() != nil || ctrl.IsStopped() {
		L.RaiseError(dbgPausedErrToken)
		return 0
	}
	chunkKey := L.CheckString(1)
	line := L.CheckInt(2)

	// Measure call depth above __jc_dbg_line (frame 0 is Go probe, frame 1+ is Lua call stack)
	depth := 0
	for lvl := 1; ; lvl++ {
		if _, ok := L.GetStack(lvl); !ok {
			break
		}
		depth++
	}

	shouldPause, pauseReason := ctrl.checkProbe(chunkKey, line, depth, func(expr string) EvalResult {
		return evalWatchInPausedFrame(ctx, L, expr)
	})
	if !shouldPause {
		return 0
	}

	snap := captureDebugSnapshot(L, st, chunkKey, line, pauseReason)
	if !ctrl.waitForCommand(ctx, depth, snap, func(expr string) EvalResult {
		return evalWatchInPausedFrame(ctx, L, expr)
	}) {
		L.RaiseError(dbgPausedErrToken)
		return 0
	}
	return 0
}

func captureDebugSnapshot(L *lua.LState, st *runState, chunkKey string, line int, reason string) DebugPauseSnapshot {
	target := parseChunkKey(chunkKey)
	target.Line = line
	target.Enabled = true

	var frames []DebugStackFrame
	for lvl := 1; lvl <= 32; lvl++ {
		dbg, ok := L.GetStack(lvl)
		if !ok {
			break
		}
		_, _ = L.GetInfo("Snl", dbg, nil)
		fnName := dbg.Name
		if fnName == "" {
			fnName = "<chunk>"
		}
		src := dbg.Source
		parsedSrc := parseChunkKey(src)
		curLine := dbg.CurrentLine
		if lvl == 1 && line > 0 {
			curLine = line
		}
		frames = append(frames, DebugStackFrame{
			Level:    lvl,
			Function: fnName,
			Source:   src,
			Scope:    parsedSrc.Scope,
			NodeID:   parsedSrc.NodeID,
			EdgeFrom: parsedSrc.EdgeFrom,
			EdgeTo:   parsedSrc.EdgeTo,
			Role:     parsedSrc.Role,
			Line:     curLine,
		})
	}

	locals, upvalues := collectFrameVars(L)

	var msgRaw, msgType string
	if doc, ok := st.input.Document.(interface {
		Serialize() ([]byte, error)
		Type() string
	}); ok {
		msgType = doc.Type()
		if b, err := doc.Serialize(); err == nil {
			if len(b) > 256*1024 {
				b = b[:256*1024]
			}
			msgRaw = string(b)
		}
	} else if st.input.RawString != "" {
		msgRaw = st.input.RawString
		msgType = st.input.InboundType
	}
	if msgType == "" {
		msgType = st.input.InboundType
	}

	logsCopy := make([]LogEntry, len(st.logs))
	copy(logsCopy, st.logs)

	return DebugPauseSnapshot{
		Target:      target,
		CallStack:   frames,
		Locals:      locals,
		Upvalues:    upvalues,
		FlowMap:     cloneAnyMap(st.flowMap),
		NodeMap:     cloneAnyMap(st.connectorMap),
		Metadata:    cloneAnyMap(st.metadata),
		Logs:        logsCopy,
		MessageRaw:  msgRaw,
		MessageType: msgType,
		Reason:      reason,
	}
}

func collectFrameVars(L *lua.LState) (locals []DebugVariable, upvalues []DebugVariable) {
	dbg, ok := L.GetStack(1)
	if !ok {
		return nil, nil
	}
	seen := make(map[*lua.LTable]bool)
	total := new(int)

	for i := 1; i <= dbgMaxValues; i++ {
		name, val := L.GetLocal(dbg, i)
		if name == "" {
			break
		}
		if strings.HasPrefix(name, "(") {
			continue
		}
		locals = append(locals, DebugVariable{
			Name:  name,
			Type:  val.Type().String(),
			Value: luaValToDebugAny(L, val, 0, seen, total),
		})
	}

	if fnVal, err := L.GetInfo("f", dbg, nil); err == nil {
		if lfn, ok := fnVal.(*lua.LFunction); ok {
			for i := 1; i <= dbgMaxValues; i++ {
				name, val := L.GetUpvalue(lfn, i)
				if name == "" {
					break
				}
				upvalues = append(upvalues, DebugVariable{
					Name:  name,
					Type:  val.Type().String(),
					Value: luaValToDebugAny(L, val, 0, seen, total),
				})
			}
		}
	}
	return locals, upvalues
}

func luaValToDebugAny(L *lua.LState, v lua.LValue, depth int, seen map[*lua.LTable]bool, count *int) any {
	if v == nil || v == lua.LNil {
		return nil
	}
	if *count >= dbgMaxValues {
		return "<truncated>"
	}
	*count++

	switch x := v.(type) {
	case lua.LBool:
		return bool(x)
	case lua.LNumber:
		return float64(x)
	case lua.LString:
		s := string(x)
		if len(s) > 4096 {
			return s[:4096] + "..."
		}
		return s
	case *lua.LTable:
		if depth >= dbgMaxDepth {
			return "<table>"
		}
		if seen[x] {
			return "<cycle>"
		}
		seen[x] = true
		defer delete(seen, x)

		maxN := x.MaxN()
		hasStrKey := false
		x.ForEach(func(k, _ lua.LValue) {
			if k.Type() != lua.LTNumber {
				hasStrKey = true
			}
		})
		if !hasStrKey && maxN > 0 {
			arr := make([]any, 0, min(maxN, dbgMaxValues))
			for i := 1; i <= maxN && *count < dbgMaxValues; i++ {
				arr = append(arr, luaValToDebugAny(L, x.RawGetInt(i), depth+1, seen, count))
			}
			return arr
		}
		m := make(map[string]any)
		x.ForEach(func(k, val lua.LValue) {
			if *count < dbgMaxValues {
				m[k.String()] = luaValToDebugAny(L, val, depth+1, seen, count)
			}
		})
		return m
	case *lua.LUserData:
		if doc, ok := unwrapDoc(x); ok {
			b, err := doc.Serialize()
			preview := ""
			if err == nil {
				preview = string(b)
				if len(preview) > 512 {
					preview = preview[:512] + "..."
				}
			}
			return map[string]any{
				"__userdata": "document",
				"data_type":  doc.Type(),
				"preview":    preview,
			}
		}
		return "<userdata>"
	case *lua.LFunction:
		return "<function>"
	default:
		return v.String()
	}
}

func evalWatchInPausedFrame(parentCtx context.Context, L *lua.LState, expr string) EvalResult {
	dbg, ok := L.GetStack(1)
	if !ok {
		return EvalResult{Type: "error", Error: "no active stack frame"}
	}

	evalScope := L.NewTable()
	var baseEnv lua.LValue = L.Get(lua.GlobalsIndex)
	if fnVal, err := L.GetInfo("f", dbg, nil); err == nil {
		if lfn, isFn := fnVal.(*lua.LFunction); isFn {
			if fe := L.GetFEnv(lfn); fe != nil && fe != lua.LNil {
				baseEnv = fe
			}
			for i := 1; i <= dbgMaxValues; i++ {
				name, val := L.GetUpvalue(lfn, i)
				if name == "" {
					break
				}
				if name != "" && !strings.HasPrefix(name, "(") {
					evalScope.RawSetString(name, val)
				}
			}
		}
	}
	// Locals shadow upvalues
	for i := 1; i <= dbgMaxValues; i++ {
		name, val := L.GetLocal(dbg, i)
		if name == "" {
			break
		}
		if !strings.HasPrefix(name, "(") {
			evalScope.RawSetString(name, val)
		}
	}

	// Build read-only proxy for watch evaluation
	readOnlyEnv := L.NewTable()
	mt := L.NewTable()
	mt.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		key := L.Get(2)
		if ks, ok := key.(lua.LString); ok {
			if v := evalScope.RawGetString(string(ks)); v != lua.LNil {
				L.Push(v)
				return 1
			}
		}
		if baseTbl, ok := baseEnv.(*lua.LTable); ok {
			L.Push(L.GetField(baseTbl, key.String()))
			return 1
		}
		L.Push(lua.LNil)
		return 1
	}))
	mt.RawSetString("__newindex", L.NewFunction(func(L *lua.LState) int {
		L.RaiseError("watch expression cannot mutate state")
		return 0
	}))
	mt.RawSetString("__metatable", lua.LFalse)
	L.SetMetatable(readOnlyEnv, mt)

	chunk, err := parse.Parse(strings.NewReader("return ("+expr+")"), dbgEvalSentinel)
	if err != nil {
		chunk, err = parse.Parse(strings.NewReader("return "+expr), dbgEvalSentinel)
		if err != nil {
			return EvalResult{Type: "error", Error: err.Error()}
		}
	}
	proto, err := lua.Compile(chunk, dbgEvalSentinel)
	if err != nil {
		return EvalResult{Type: "error", Error: err.Error()}
	}

	prevCtx := L.Context()
	watchCtx, cancel := context.WithTimeout(parentCtx, dbgWatchTimeout)
	defer cancel()
	L.SetContext(watchCtx)
	defer func() {
		if prevCtx != nil {
			L.SetContext(prevCtx)
		} else {
			L.SetContext(context.Background())
		}
	}()

	fn := L.NewFunctionFromProto(proto)
	L.SetFEnv(fn, readOnlyEnv)
	if err := L.CallByParam(lua.P{Fn: fn, NRet: 1, Protect: true}); err != nil {
		return EvalResult{Type: "error", Error: err.Error()}
	}
	val := L.Get(-1)
	L.Pop(1)

	seen := make(map[*lua.LTable]bool)
	return EvalResult{
		Type:  val.Type().String(),
		Value: luaValToDebugAny(L, val, 0, seen, new(int)),
	}
}
