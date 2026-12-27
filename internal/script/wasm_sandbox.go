//go:build !wasm

// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/script/wasmguest"
	"github.com/pjlammertyn/joy-connect/internal/script/wasmguestjs"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

const (
	SandboxInProcess  = "inprocess"
	SandboxWASM       = "wasm"
	SandboxSubprocess = "subprocess"

	defaultWasmMemMB = 64
	minWasmMemMB     = 24 // Go wasip1 reactor baseline + gopher-lua headroom
	wasmPageBytes    = 65536
)

var sharedWasmCompilationCache = wazero.NewCompilationCache()

type wasmInvCtxKey struct{}

type wasmInvocation struct {
	globalFlow    MapBackend
	global        MapBackend
	disableGlobal bool
	ctrl          *DebugController
	ctx           context.Context
	pendingEval   *evalRequest
}

type wasmInstance struct {
	mod   api.Module
	alloc api.Function
	free  api.Function
	jcRun api.Function
	uses  int
}

func (w *wasmInstance) close(ctx context.Context) {
	if w != nil && w.mod != nil {
		_ = w.mod.Close(ctx)
	}
}

type wasmSandbox struct {
	engine     *Engine
	rt         wazero.Runtime
	compiled   wazero.CompiledModule
	jsMu       sync.Mutex
	compiledJS wazero.CompiledModule
	modCfg     wazero.ModuleConfig
	pool       chan *wasmInstance
	sem        chan struct{}
	poolJS     chan *wasmInstance
	semJS      chan struct{}
	maxUses    int
	closed     atomic.Bool
}

func initSandbox(opts EngineOptions, e *Engine) (scriptSandbox, error) {
	switch strings.ToLower(strings.TrimSpace(opts.SandboxMode)) {
	case "", SandboxInProcess:
		return nil, nil
	case SandboxWASM:
		return newWasmSandbox(opts, e)
	case SandboxSubprocess:
		return newSubprocessSandbox(opts, e)
	default:
		return nil, fmt.Errorf("unknown script sandbox mode %q", opts.SandboxMode)
	}
}

func newWasmSandbox(opts EngineOptions, e *Engine) (*wasmSandbox, error) {
	memMB := opts.MaxMemoryMB
	if memMB <= 0 {
		memMB = defaultWasmMemMB
	}
	if memMB < minWasmMemMB {
		memMB = minWasmMemMB
	}
	pages := uint32((int64(memMB) * 1024 * 1024) / wasmPageBytes)
	if pages > 65536 {
		pages = 65536
	}

	ctx := context.Background()
	rCfg := wazero.NewRuntimeConfig().
		WithCompilationCache(sharedWasmCompilationCache).
		WithMemoryLimitPages(pages).
		WithCloseOnContextDone(true)
	rt := wazero.NewRuntimeWithConfig(ctx, rCfg)

	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("instantiate wasi_snapshot_preview1: %w", err)
	}

	if _, err := rt.NewHostModuleBuilder("jc_host").
		NewFunctionBuilder().
		WithFunc(wasmHostCall).
		Export("host_call").
		NewFunctionBuilder().
		WithFunc(wasmHostDbgPause).
		Export("host_dbg_pause").
		Instantiate(ctx); err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("instantiate jc_host: %w", err)
	}

	compiled, err := rt.CompileModule(ctx, wasmguest.GuestWASM)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("compile embedded guest.wasm: %w", err)
	}

	modCfg := wazero.NewModuleConfig().
		WithName("").
		WithStartFunctions("_initialize").
		WithRandSource(rand.Reader).
		WithSysWalltime().
		WithSysNanotime().
		WithSysNanosleep()

	maxVMs := e.poolOpts.MaxVMs
	if maxVMs <= 0 {
		maxVMs = 8
	}
	recycle := e.poolOpts.RecycleAfter
	if recycle <= 0 {
		recycle = 10_000
	}

	return &wasmSandbox{
		engine:   e,
		rt:       rt,
		compiled: compiled,
		modCfg:   modCfg,
		pool:     make(chan *wasmInstance, maxVMs),
		sem:      make(chan struct{}, maxVMs),
		poolJS:   make(chan *wasmInstance, maxVMs),
		semJS:    make(chan struct{}, maxVMs),
		maxUses:  recycle,
	}, nil
}

func (s *wasmSandbox) ensureJSCompiled(ctx context.Context, scriptName string) (wazero.CompiledModule, error) {
	s.jsMu.Lock()
	defer s.jsMu.Unlock()
	if s.compiledJS != nil {
		return s.compiledJS, nil
	}
	if len(wasmguestjs.GuestJSWASM) == 0 {
		return nil, &Error{
			Kind:    ErrDeploy,
			Script:  scriptName,
			Message: "JavaScript WASM guest is excluded from slim builds (rebuild with -tags js or use the default binary)",
		}
	}
	mod, err := s.rt.CompileModule(ctx, wasmguestjs.GuestJSWASM)
	if err != nil {
		return nil, fmt.Errorf("compile embedded guest_js.wasm: %w", err)
	}
	s.compiledJS = mod
	return s.compiledJS, nil
}

func (s *wasmSandbox) newInstanceFor(ctx context.Context, compiled wazero.CompiledModule, label string) (*wasmInstance, error) {
	mod, err := s.rt.InstantiateModule(ctx, compiled, s.modCfg)
	if err != nil {
		return nil, fmt.Errorf("instantiate %s: %w", label, err)
	}
	allocFn := mod.ExportedFunction("jc_alloc")
	freeFn := mod.ExportedFunction("jc_free")
	runFn := mod.ExportedFunction("jc_run")
	if allocFn == nil || freeFn == nil || runFn == nil {
		_ = mod.Close(ctx)
		return nil, fmt.Errorf("%s missing required exports (jc_alloc/jc_free/jc_run)", label)
	}
	return &wasmInstance{
		mod:   mod,
		alloc: allocFn,
		free:  freeFn,
		jcRun: runFn,
	}, nil
}

func (s *wasmSandbox) acquire(ctx context.Context, scriptName, lang string) (*wasmInstance, error) {
	if s.closed.Load() {
		return nil, &Error{Kind: ErrInternal, Script: scriptName, Message: "wasm sandbox is closed"}
	}
	isJS := NormalizeLanguage(lang) == LangJS
	sem := s.sem
	pool := s.pool
	compiled := s.compiled
	label := "guest.wasm"
	if isJS {
		sem = s.semJS
		pool = s.poolJS
		label = "guest_js.wasm"
		var err error
		compiled, err = s.ensureJSCompiled(context.Background(), scriptName)
		if err != nil {
			var se *Error
			if errors.As(err, &se) {
				return nil, se
			}
			return nil, &Error{Kind: ErrInternal, Script: scriptName, Message: err.Error(), Cause: err}
		}
	}

	waitTimer := time.NewTimer(s.engine.poolOpts.AcquireWait)
	defer waitTimer.Stop()

	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return nil, &Error{Kind: ErrTimeout, Script: scriptName, Message: "cancelled while waiting for WASM instance", Cause: ctx.Err()}
	case <-waitTimer.C:
		return nil, &Error{Kind: ErrBusy, Script: scriptName, Message: "WASM VM pool busy"}
	}

	select {
	case inst := <-pool:
		return inst, nil
	default:
		inst, err := s.newInstanceFor(context.Background(), compiled, label)
		if err != nil {
			<-sem
			return nil, &Error{Kind: ErrInternal, Script: scriptName, Message: err.Error(), Cause: err}
		}
		return inst, nil
	}
}

func (s *wasmSandbox) release(inst *wasmInstance, lang string, discard bool) {
	sem := s.sem
	pool := s.pool
	if NormalizeLanguage(lang) == LangJS {
		sem = s.semJS
		pool = s.poolJS
	}
	if inst != nil {
		inst.uses++
		if discard || inst.uses >= s.maxUses || s.closed.Load() {
			inst.close(context.Background())
		} else {
			select {
			case pool <- inst:
			default:
				inst.close(context.Background())
			}
		}
	}
	<-sem
}

func (s *wasmSandbox) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	for drained := false; !drained; {
		select {
		case inst := <-s.pool:
			inst.close(context.Background())
		default:
			drained = true
		}
	}
	for drained := false; !drained; {
		select {
		case inst := <-s.poolJS:
			inst.close(context.Background())
		default:
			drained = true
		}
	}
	if s.compiled != nil {
		_ = s.compiled.Close(context.Background())
	}
	s.jsMu.Lock()
	if s.compiledJS != nil {
		_ = s.compiledJS.Close(context.Background())
	}
	s.jsMu.Unlock()
	if s.rt != nil {
		return s.rt.Close(context.Background())
	}
	return nil
}

func (s *wasmSandbox) Run(ctx context.Context, comp *Compiled, in Input) (Output, error) {
	if comp == nil {
		return Output{}, &Error{Kind: ErrInternal, Message: "nil compiled script"}
	}
	lim := s.engine.limits
	if in.Limits != nil {
		lim = (*in.Limits).withDefaults()
	}

	inst, err := s.acquire(ctx, comp.source.Name, comp.source.Language)
	if err != nil {
		return Output{}, err
	}
	discard := false
	defer func() { s.release(inst, comp.source.Language, discard) }()

	req, err := buildWireRunRequest(s.engine, lim, in, comp.source, nil)
	if err != nil {
		return Output{}, &Error{Kind: ErrInternal, Script: comp.source.Name, Message: err.Error(), Cause: err}
	}

	runCtx, cancel := context.WithTimeout(ctx, lim.Timeout)
	defer cancel()

	inv := newWasmInvocation(runCtx, in, nil)
	out, callErr, trapped := s.invoke(runCtx, inst, req, inv, lim)
	if trapped {
		discard = true
	}
	return out, callErr
}

func (s *wasmSandbox) RunDebug(ctx context.Context, req DebugRunRequest) (Output, error) {
	if req.Controller == nil {
		return Output{}, &Error{Kind: ErrInternal, Message: "nil debug controller"}
	}
	lim := s.engine.limits
	if req.Input.Limits != nil {
		lim = (*req.Input.Limits).withDefaults()
	}
	if _, err := debugEntryName(req.Source, req.Target); err != nil {
		return Output{}, &Error{Kind: ErrDeploy, Script: req.Source.Name, Message: err.Error(), Cause: err}
	}

	// Dedicated single-use WASM reactor instance for interactive debug (never pooled).
	if s.closed.Load() {
		return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: "wasm sandbox is closed"}
	}
	sem := s.sem
	compiled := s.compiled
	label := "guest.wasm"
	if NormalizeLanguage(req.Source.Language) == LangJS {
		sem = s.semJS
		label = "guest_js.wasm"
		var cErr error
		compiled, cErr = s.ensureJSCompiled(context.Background(), req.Source.Name)
		if cErr != nil {
			var se *Error
			if errors.As(cErr, &se) {
				return Output{}, se
			}
			return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: cErr.Error(), Cause: cErr}
		}
	}
	waitTimer := time.NewTimer(s.engine.poolOpts.AcquireWait)
	defer waitTimer.Stop()
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return Output{}, &Error{Kind: ErrTimeout, Script: req.Source.Name, Message: "cancelled while waiting for WASM debug slot", Cause: ctx.Err()}
	case <-waitTimer.C:
		return Output{}, &Error{Kind: ErrBusy, Script: req.Source.Name, Message: "WASM VM pool busy"}
	}
	inst, err := s.newInstanceFor(context.Background(), compiled, label)
	if err != nil {
		return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: err.Error(), Cause: err}
	}
	defer inst.close(context.Background())

	wireReq, err := buildWireRunRequest(s.engine, lim, req.Input, req.Source, &req)
	if err != nil {
		return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: err.Error(), Cause: err}
	}

	inv := newWasmInvocation(ctx, req.Input, req.Controller)
	out, callErr, _ := s.invoke(ctx, inst, wireReq, inv, lim)
	return out, callErr
}

func newWasmInvocation(ctx context.Context, in Input, ctrl *DebugController) *wasmInvocation {
	var gfm MapBackend = in.GlobalFlowBackend
	if gfm == nil && in.GlobalFlowMap != nil {
		gfm = in.GlobalFlowMap
	}
	var gm MapBackend = in.GlobalBackend
	if gm == nil && in.GlobalMap != nil {
		gm = in.GlobalMap
	}
	if in.DisableGlobalMap {
		gm = nil
	}
	return &wasmInvocation{
		globalFlow:    gfm,
		global:        gm,
		disableGlobal: in.DisableGlobalMap,
		ctrl:          ctrl,
		ctx:           ctx,
	}
}

func (s *wasmSandbox) invoke(ctx context.Context, inst *wasmInstance, req WireRunRequest, inv *wasmInvocation, lim Limits) (Output, error, bool) {
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: err.Error(), Cause: err}, false
	}

	callCtx := context.WithValue(ctx, wasmInvCtxKey{}, inv)

	reqRes, err := inst.alloc.Call(callCtx, uint64(len(reqBytes)))
	if err != nil {
		return Output{}, classifyWasmErr(req.Source.Name, ctx, err), true
	}
	if reqRes[0] > math.MaxUint32 {
		return Output{}, &Error{Kind: ErrLimit, Script: req.Source.Name, Message: "wasm alloc returned out-of-range pointer"}, true
	}
	reqPtr := uint32(reqRes[0]) // #nosec G115 -- bounds checked against math.MaxUint32 above
	if len(reqBytes) > 0 && !inst.mod.Memory().Write(reqPtr, reqBytes) {
		return Output{}, &Error{Kind: ErrLimit, Script: req.Source.Name, Message: "wasm guest out-of-bounds memory write"}, true
	}

	runRes, runErr := inst.jcRun.Call(callCtx, uint64(reqPtr), uint64(len(reqBytes)))
	_, _ = inst.free.Call(context.Background(), uint64(reqPtr))
	if runErr != nil {
		return Output{}, classifyWasmErr(req.Source.Name, ctx, runErr), true
	}

	packed := runRes[0]
	respPtr := uint32(packed >> 32)
	respLen := uint32(packed & 0xFFFFFFFF) // #nosec G115 -- low 32 bits of packed (ptr<<32)|len
	if respPtr == 0 {
		return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: "wasm guest returned null response"}, true
	}
	respBytes, ok := inst.mod.Memory().Read(respPtr, respLen)
	if !ok {
		_, _ = inst.free.Call(context.Background(), uint64(respPtr))
		return Output{}, &Error{Kind: ErrLimit, Script: req.Source.Name, Message: "wasm guest response out of linear memory bounds"}, true
	}

	var resp WireRunResponse
	err = json.Unmarshal(respBytes, &resp)
	_, _ = inst.free.Call(context.Background(), uint64(respPtr))
	if err != nil {
		return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: fmt.Sprintf("decode wasm response: %v", err), Cause: err}, true
	}
	out, outErr := outputFromWireResponse(resp, lim)
	if outErr != nil {
		var se *Error
		if errors.As(outErr, &se) && (se.Kind == ErrTimeout || se.Kind == ErrInternal || se.Kind == ErrLimit) {
			return out, outErr, true
		}
		return out, outErr, false
	}
	return out, nil, false
}

func classifyWasmErr(scriptName string, ctx context.Context, err error) *Error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return &Error{Kind: ErrTimeout, Script: scriptName, Message: "script execution timed out inside WASM sandbox", Cause: err}
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	if strings.Contains(low, "context deadline") || strings.Contains(low, "module closed with context") {
		return &Error{Kind: ErrTimeout, Script: scriptName, Message: "script execution timed out inside WASM sandbox", Cause: err}
	}
	if strings.Contains(low, "out of memory") ||
		strings.Contains(low, "memory") ||
		strings.Contains(low, "out of bounds") ||
		strings.Contains(low, "unreachable") ||
		strings.Contains(low, "exit_code(2)") {
		return &Error{Kind: ErrLimit, Script: scriptName, Message: "WASM sandbox resource/memory limit exceeded: " + msg, Cause: err}
	}
	return &Error{Kind: ErrInternal, Script: scriptName, Message: "wasm execution failure: " + msg, Cause: err}
}

func writeHostReplyToGuest(ctx context.Context, mod api.Module, payload []byte) uint64 {
	allocFn := mod.ExportedFunction("jc_alloc")
	if allocFn == nil {
		return 0
	}
	res, err := allocFn.Call(ctx, uint64(len(payload)))
	if err != nil || len(res) == 0 {
		return 0
	}
	if res[0] > math.MaxUint32 {
		return 0
	}
	ptr := uint32(res[0]) // #nosec G115 -- bounds checked against math.MaxUint32 above
	if len(payload) > 0 && !mod.Memory().Write(ptr, payload) {
		return 0
	}
	return (uint64(ptr) << 32) | uint64(len(payload))
}

func wasmHostCall(ctx context.Context, mod api.Module, reqPtr, reqLen uint32) uint64 {
	inv, _ := ctx.Value(wasmInvCtxKey{}).(*wasmInvocation)
	raw, ok := mod.Memory().Read(reqPtr, reqLen)
	if !ok {
		b, _ := json.Marshal(WireHostCallResp{Error: "host_call out of bounds"})
		return writeHostReplyToGuest(ctx, mod, b)
	}
	var req WireHostCallReq
	if err := json.Unmarshal(raw, &req); err != nil {
		b, _ := json.Marshal(WireHostCallResp{Error: err.Error()})
		return writeHostReplyToGuest(ctx, mod, b)
	}
	resp := handleHostMapCall(inv, req)
	b, _ := json.Marshal(resp)
	return writeHostReplyToGuest(ctx, mod, b)
}

func handleHostMapCall(inv *wasmInvocation, req WireHostCallReq) WireHostCallResp {
	if inv == nil {
		return WireHostCallResp{Error: "missing host invocation context"}
	}
	var target MapBackend
	switch req.Scope {
	case "global_flow":
		target = inv.globalFlow
	case "global":
		if inv.disableGlobal {
			return WireHostCallResp{Error: "global_map is disabled (engine.allow_global_map = false); use ctx.global_flow_map instead"}
		}
		target = inv.global
	default:
		return WireHostCallResp{Error: fmt.Sprintf("unknown map scope %q", req.Scope)}
	}
	if target == nil {
		if req.Op == "keys" {
			return WireHostCallResp{Keys: []string{}}
		}
		return WireHostCallResp{}
	}
	switch req.Op {
	case "get":
		v, ok := target.Get(req.Key)
		return WireHostCallResp{Found: ok, Value: v}
	case "set":
		if err := target.Set(req.Key, req.Value); err != nil {
			return WireHostCallResp{Error: err.Error()}
		}
		return WireHostCallResp{}
	case "delete":
		target.Delete(req.Key)
		return WireHostCallResp{}
	case "has":
		return WireHostCallResp{Found: target.Has(req.Key)}
	case "keys":
		return WireHostCallResp{Keys: target.Keys()}
	default:
		return WireHostCallResp{Error: fmt.Sprintf("unknown map op %q", req.Op)}
	}
}

func hostDebugTurn(inv *wasmInvocation, req WireDbgPauseReq) WireDbgPauseResp {
	if inv == nil || inv.ctrl == nil {
		return WireDbgPauseResp{Action: "cmd", Command: CmdStop}
	}
	if req.Snapshot != nil {
		inv.ctrl.mu.RLock()
		onPause := inv.ctrl.onPause
		inv.ctrl.mu.RUnlock()
		if onPause != nil {
			onPause(*req.Snapshot)
		}
	} else if req.EvalResult != nil && inv.pendingEval != nil {
		inv.pendingEval.resp <- *req.EvalResult
		inv.pendingEval = nil
	}
	for {
		select {
		case <-inv.ctx.Done():
			return WireDbgPauseResp{Action: "cmd", Command: CmdStop}
		case evalReq := <-inv.ctrl.evalCh:
			ev := evalReq
			inv.pendingEval = &ev
			return WireDbgPauseResp{Action: "eval", Expr: evalReq.expr}
		case cmd := <-inv.ctrl.cmdCh:
			if cmd == CmdPause {
				continue
			}
			return WireDbgPauseResp{
				Action:      "cmd",
				Command:     cmd,
				Breakpoints: inv.ctrl.Breakpoints(),
				HasBPs:      true,
			}
		}
	}
}

func wasmHostDbgPause(ctx context.Context, mod api.Module, reqPtr, reqLen uint32) uint64 {
	inv, _ := ctx.Value(wasmInvCtxKey{}).(*wasmInvocation)
	if inv == nil || inv.ctrl == nil {
		b, _ := json.Marshal(WireDbgPauseResp{Action: "cmd", Command: CmdStop})
		return writeHostReplyToGuest(context.Background(), mod, b)
	}
	raw, ok := mod.Memory().Read(reqPtr, reqLen)
	if !ok {
		b, _ := json.Marshal(WireDbgPauseResp{Action: "cmd", Command: CmdStop})
		return writeHostReplyToGuest(context.Background(), mod, b)
	}
	var req WireDbgPauseReq
	if err := json.Unmarshal(raw, &req); err != nil {
		b, _ := json.Marshal(WireDbgPauseResp{Action: "cmd", Command: CmdStop})
		return writeHostReplyToGuest(context.Background(), mod, b)
	}
	resp := hostDebugTurn(inv, req)
	b, _ := json.Marshal(resp)
	return writeHostReplyToGuest(context.Background(), mod, b)
}
