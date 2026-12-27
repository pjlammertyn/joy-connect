//go:build !wasm

// SPDX-License-Identifier: MPL-2.0

package script

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/pjlammertyn/joy-connect/internal/datatype"
)

type subprocFrame struct {
	Kind     string            `json:"kind"` // "run" | "host_call" | "host_resp" | "dbg_pause" | "dbg_resp" | "result"
	Run      *WireRunRequest   `json:"run,omitempty"`
	HostCall *WireHostCallReq  `json:"host_call,omitempty"`
	HostResp *WireHostCallResp `json:"host_resp,omitempty"`
	DbgPause *WireDbgPauseReq  `json:"dbg_pause,omitempty"`
	DbgResp  *WireDbgPauseResp `json:"dbg_resp,omitempty"`
	Result   *WireRunResponse  `json:"result,omitempty"`
}

const maxSubprocFrameBytes = 32 << 20 // 32 MiB

func readSubprocFrame(r *bufio.Reader) (subprocFrame, error) {
	var line []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(line)+len(frag) > maxSubprocFrameBytes {
			return subprocFrame{}, fmt.Errorf("subprocess frame exceeds %d bytes", maxSubprocFrameBytes)
		}
		line = append(line, frag...)
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return subprocFrame{}, err
	}
	var f subprocFrame
	if err := json.Unmarshal(line, &f); err != nil {
		return subprocFrame{}, err
	}
	return f, nil
}

func writeSubprocFrame(w io.Writer, f subprocFrame) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

// ServeSubprocessWorker serves isolated Lua script executions over stdio (stdin/stdout)
// for `joy-connect-engine script-worker` subprocess sandboxing.
func ServeSubprocessWorker(in io.Reader, out io.Writer) error {
	r := bufio.NewReaderSize(in, 64*1024)
	var ioMu sync.Mutex

	sendFrame := func(f subprocFrame) error {
		ioMu.Lock()
		defer ioMu.Unlock()
		return writeSubprocFrame(out, f)
	}

	for {
		frame, err := readSubprocFrame(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if frame.Kind != "run" || frame.Run == nil {
			_ = sendFrame(subprocFrame{
				Kind:   "result",
				Result: &WireRunResponse{Error: &WireError{Kind: ErrInternal, Message: fmt.Sprintf("unexpected worker frame %q", frame.Kind)}},
			})
			continue
		}

		resp := executeSubprocRun(*frame.Run, r, sendFrame)
		if err := sendFrame(subprocFrame{Kind: "result", Result: &resp}); err != nil {
			return err
		}
	}
}

type subprocMapBackend struct {
	scope     string
	r         *bufio.Reader
	sendFrame func(subprocFrame) error
}

func (b *subprocMapBackend) rpc(req WireHostCallReq) WireHostCallResp {
	if err := b.sendFrame(subprocFrame{Kind: "host_call", HostCall: &req}); err != nil {
		return WireHostCallResp{Error: err.Error()}
	}
	f, err := readSubprocFrame(b.r)
	if err != nil || f.HostResp == nil {
		if err != nil {
			return WireHostCallResp{Error: err.Error()}
		}
		return WireHostCallResp{Error: "missing host_resp frame"}
	}
	return *f.HostResp
}

func (b *subprocMapBackend) Get(key string) (any, bool) {
	resp := b.rpc(WireHostCallReq{Scope: b.scope, Op: "get", Key: key})
	return resp.Value, resp.Found
}

func (b *subprocMapBackend) Set(key string, val any) error {
	resp := b.rpc(WireHostCallReq{Scope: b.scope, Op: "set", Key: key, Value: val})
	if resp.Error != "" {
		return &Error{Kind: ErrLimit, Message: resp.Error}
	}
	return nil
}

func (b *subprocMapBackend) Delete(key string) {
	_ = b.rpc(WireHostCallReq{Scope: b.scope, Op: "delete", Key: key})
}

func (b *subprocMapBackend) Has(key string) bool {
	resp := b.rpc(WireHostCallReq{Scope: b.scope, Op: "has", Key: key})
	return resp.Found
}

func (b *subprocMapBackend) Keys() []string {
	resp := b.rpc(WireHostCallReq{Scope: b.scope, Op: "keys"})
	return resp.Keys
}

func executeSubprocRun(req WireRunRequest, r *bufio.Reader, sendFrame func(subprocFrame) error) WireRunResponse {
	var clk clockwork.Clock
	if req.NowUnixNano > 0 {
		clk = clockwork.NewFakeClockAt(time.Unix(0, req.NowUnixNano).UTC())
	} else {
		clk = clockwork.NewRealClock()
	}

	lookups := NewLookupStore()
	if len(req.Lookups) > 0 {
		lookups.Swap(req.Lookups)
	}

	eng := NewEngine(EngineOptions{
		SandboxMode: SandboxInProcess,
		Limits:      req.Limits,
		Clock:       clk,
		Lookups:     lookups,
	})
	defer func() { _ = eng.Close() }()

	doc, err := DecodeDocumentFromWire(req.DocType, req.DocRaw, req.Limits)
	if err != nil {
		return WireRunResponse{Error: ToWireError(&Error{Kind: ErrRuntime, Script: req.Source.Name, Message: err.Error(), Cause: err})}
	}

	in := Input{
		MessageID:         req.MessageID,
		ConnectorID:       req.ConnectorID,
		FlowID:            req.FlowID,
		FlowName:          req.FlowName,
		ConnectorName:     req.ConnectorName,
		InboundType:       req.InboundType,
		OutboundType:      req.OutboundType,
		Document:          doc,
		RawString:         req.RawString,
		RespStatus:        req.RespStatus,
		RespText:          req.RespText,
		AckCode:           req.AckCode,
		AckText:           req.AckText,
		SourceMap:         req.SourceMap,
		FlowMap:           req.FlowMap,
		ConnectorMap:      req.ConnectorMap,
		ResponseMap:       req.ResponseMap,
		ConfigMap:         req.ConfigMap,
		GlobalFlowBackend: &subprocMapBackend{scope: "global_flow", r: r, sendFrame: sendFrame},
		GlobalBackend:     &subprocMapBackend{scope: "global", r: r, sendFrame: sendFrame},
		DisableGlobalMap:  req.DisableGlobal,
		DryRun:            req.DryRun,
		MetadataSchema:    req.MetaSchema,
		Limits:            &req.Limits,
	}
	if req.ReceivedAtNs > 0 {
		in.ReceivedAt = time.Unix(0, req.ReceivedAtNs).UTC()
	}

	var (
		out    Output
		runErr error
	)
	if req.Debug {
		ctrl := NewDebugController(req.Breakpoints, req.StopOnEntry, nil)
		ctrl.SetRemotePause(func(_ context.Context, snap DebugPauseSnapshot, evalFn func(string) EvalResult) DebugCommand {
			pauseReq := WireDbgPauseReq{Snapshot: &snap}
			for {
				if err := sendFrame(subprocFrame{Kind: "dbg_pause", DbgPause: &pauseReq}); err != nil {
					return CmdStop
				}
				respFrame, err := readSubprocFrame(r)
				if err != nil || respFrame.DbgResp == nil {
					return CmdStop
				}
				if respFrame.DbgResp.Action == "eval" {
					res := evalFn(respFrame.DbgResp.Expr)
					pauseReq = WireDbgPauseReq{EvalResult: &res}
					continue
				}
				if respFrame.DbgResp.HasBPs {
					ctrl.SetBreakpoints(respFrame.DbgResp.Breakpoints)
				}
				if respFrame.DbgResp.Command == "" {
					return CmdStop
				}
				return respFrame.DbgResp.Command
			}
		})
		out, runErr = eng.RunDebug(context.Background(), DebugRunRequest{
			Target:     req.DebugTarget,
			Source:     req.Source,
			Input:      in,
			Controller: ctrl,
		})
	} else {
		comp, cErr := eng.Compile(context.Background(), req.Source)
		if cErr != nil {
			return WireRunResponse{Error: ToWireError(cErr)}
		}
		out, runErr = eng.Run(context.Background(), comp, in)
	}

	if runErr != nil {
		return WireRunResponse{Error: ToWireError(runErr)}
	}

	resp := WireRunResponse{
		Accepted:       out.Accepted,
		RawOutput:      out.RawOutput,
		RawString:      out.RawString,
		HasRawString:   out.HasRawString,
		ResponseStatus: out.ResponseStatus,
		Metadata:       out.Metadata,
		FlowMap:        out.FlowMap,
		ConnectorMap:   out.ConnectorMap,
	}
	if out.Document != nil {
		if d, ok := out.Document.(datatype.Document); ok {
			resp.DocType = d.Type()
		}
	}
	for _, l := range out.Logs {
		resp.Logs = append(resp.Logs, WireLogEntry{
			Level:   l.Level,
			Message: l.Message,
			TimeNs:  l.Time.UTC().UnixNano(),
		})
	}
	return resp
}

type subprocWorker struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	reader *bufio.Reader
	uses   int
}

func (w *subprocWorker) kill() {
	if w == nil {
		return
	}
	if w.stdin != nil {
		_ = w.stdin.Close()
	}
	if w.cmd != nil && w.cmd.Process != nil {
		_ = w.cmd.Process.Kill()
	}
	if w.cmd != nil {
		_ = w.cmd.Wait()
	}
}

type subprocessSandbox struct {
	engine  *Engine
	binary  string
	pool    chan *subprocWorker
	sem     chan struct{}
	maxUses int
	closed  atomic.Bool
}

func newSubprocessSandbox(opts EngineOptions, e *Engine) (*subprocessSandbox, error) {
	bin := opts.WorkerBinary
	if bin == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("resolve executable for subprocess worker: %w", err)
		}
		bin = exe
	}
	maxVMs := e.poolOpts.MaxVMs
	if maxVMs <= 0 {
		maxVMs = 8
	}
	recycle := e.poolOpts.RecycleAfter
	if recycle <= 0 {
		recycle = 10_000
	}
	return &subprocessSandbox{
		engine:  e,
		binary:  bin,
		pool:    make(chan *subprocWorker, maxVMs),
		sem:     make(chan struct{}, maxVMs),
		maxUses: recycle,
	}, nil
}

func (s *subprocessSandbox) spawnWorker() (*subprocWorker, error) {
	cmd := exec.Command(s.binary, "script-worker") // #nosec G204 -- re-execs own binary path with fixed script-worker subcommand
	// Stripped environment for zero ambient secret/credential leakage.
	if s.engine.opts.MaxMemoryMB > 0 {
		cmd.Env = []string{fmt.Sprintf("GOMEMLIMIT=%dMiB", s.engine.opts.MaxMemoryMB)}
	} else {
		cmd.Env = []string{}
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, err
	}
	return &subprocWorker{
		cmd:    cmd,
		stdin:  stdin,
		reader: bufio.NewReaderSize(stdout, 64*1024),
	}, nil
}

func (s *subprocessSandbox) acquire(ctx context.Context, scriptName string) (*subprocWorker, error) {
	if s.closed.Load() {
		return nil, &Error{Kind: ErrInternal, Script: scriptName, Message: "subprocess sandbox is closed"}
	}
	waitTimer := time.NewTimer(s.engine.poolOpts.AcquireWait)
	defer waitTimer.Stop()

	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, &Error{Kind: ErrTimeout, Script: scriptName, Message: "cancelled while waiting for worker process", Cause: ctx.Err()}
	case <-waitTimer.C:
		return nil, &Error{Kind: ErrBusy, Script: scriptName, Message: "subprocess worker pool busy"}
	}

	select {
	case w := <-s.pool:
		return w, nil
	default:
		w, err := s.spawnWorker()
		if err != nil {
			<-s.sem
			return nil, &Error{Kind: ErrInternal, Script: scriptName, Message: fmt.Sprintf("spawn script worker: %v", err), Cause: err}
		}
		return w, nil
	}
}

func (s *subprocessSandbox) release(w *subprocWorker, kill bool) {
	if w != nil {
		w.uses++
		if kill || w.uses >= s.maxUses || s.closed.Load() {
			w.kill()
		} else {
			select {
			case s.pool <- w:
			default:
				w.kill()
			}
		}
	}
	<-s.sem
}

func (s *subprocessSandbox) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	for {
		select {
		case w := <-s.pool:
			w.kill()
		default:
			return nil
		}
	}
}

func (s *subprocessSandbox) Run(ctx context.Context, comp *Compiled, in Input) (Output, error) {
	if comp == nil {
		return Output{}, &Error{Kind: ErrInternal, Message: "nil compiled script"}
	}
	lim := s.engine.limits
	if in.Limits != nil {
		lim = (*in.Limits).withDefaults()
	}
	w, err := s.acquire(ctx, comp.source.Name)
	if err != nil {
		return Output{}, err
	}
	killWorker := false
	defer func() { s.release(w, killWorker) }()

	wireReq, err := buildWireRunRequest(s.engine, lim, in, comp.source, nil)
	if err != nil {
		return Output{}, &Error{Kind: ErrInternal, Script: comp.source.Name, Message: err.Error(), Cause: err}
	}

	runCtx, cancel := context.WithTimeout(ctx, lim.Timeout)
	defer cancel()

	inv := newWasmInvocation(runCtx, in, nil)
	out, callErr, broken := s.invokeWorker(runCtx, w, wireReq, inv, lim)
	if broken {
		killWorker = true
	}
	return out, callErr
}

func (s *subprocessSandbox) RunDebug(ctx context.Context, req DebugRunRequest) (Output, error) {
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
	if s.closed.Load() {
		return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: "subprocess sandbox is closed"}
	}
	waitTimer := time.NewTimer(s.engine.poolOpts.AcquireWait)
	defer waitTimer.Stop()
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		return Output{}, &Error{Kind: ErrTimeout, Script: req.Source.Name, Message: "cancelled while waiting for debug worker slot", Cause: ctx.Err()}
	case <-waitTimer.C:
		return Output{}, &Error{Kind: ErrBusy, Script: req.Source.Name, Message: "subprocess worker pool busy"}
	}
	w, err := s.spawnWorker()
	if err != nil {
		return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: fmt.Sprintf("spawn debug worker: %v", err), Cause: err}
	}
	defer w.kill()

	wireReq, err := buildWireRunRequest(s.engine, lim, req.Input, req.Source, &req)
	if err != nil {
		return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: err.Error(), Cause: err}
	}
	inv := newWasmInvocation(ctx, req.Input, req.Controller)
	out, callErr, _ := s.invokeWorker(ctx, w, wireReq, inv, lim)
	return out, callErr
}

func (s *subprocessSandbox) invokeWorker(ctx context.Context, w *subprocWorker, req WireRunRequest, inv *wasmInvocation, lim Limits) (Output, error, bool) {
	doneWatch := make(chan struct{})
	var timedOut atomic.Bool
	go func() {
		select {
		case <-ctx.Done():
			timedOut.Store(true)
			if w.cmd != nil && w.cmd.Process != nil {
				_ = w.cmd.Process.Kill()
			}
			_ = w.stdin.Close()
		case <-doneWatch:
		}
	}()
	defer close(doneWatch)

	if err := writeSubprocFrame(w.stdin, subprocFrame{Kind: "run", Run: &req}); err != nil {
		if timedOut.Load() || ctx.Err() != nil {
			return Output{}, &Error{Kind: ErrTimeout, Script: req.Source.Name, Message: "subprocess script timed out", Cause: err}, true
		}
		return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: fmt.Sprintf("write subprocess request: %v", err), Cause: err}, true
	}

	for {
		f, err := readSubprocFrame(w.reader)
		if err != nil {
			if timedOut.Load() || ctx.Err() != nil {
				return Output{}, &Error{Kind: ErrTimeout, Script: req.Source.Name, Message: "subprocess script timed out (worker killed)", Cause: err}, true
			}
			return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: fmt.Sprintf("read subprocess frame: %v", err), Cause: err}, true
		}

		switch f.Kind {
		case "host_call":
			var resp WireHostCallResp
			if f.HostCall != nil {
				resp = handleHostMapCall(inv, *f.HostCall)
			}
			if err := writeSubprocFrame(w.stdin, subprocFrame{Kind: "host_resp", HostResp: &resp}); err != nil {
				return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: err.Error(), Cause: err}, true
			}
		case "dbg_pause":
			var dbgReq WireDbgPauseReq
			if f.DbgPause != nil {
				dbgReq = *f.DbgPause
			}
			resp := hostDebugTurn(inv, dbgReq)
			if err := writeSubprocFrame(w.stdin, subprocFrame{Kind: "dbg_resp", DbgResp: &resp}); err != nil {
				return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: err.Error(), Cause: err}, true
			}
		case "result":
			if f.Result == nil {
				return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: "empty subprocess result"}, true
			}
			out, outErr := outputFromWireResponse(*f.Result, lim)
			if outErr != nil {
				var se *Error
				if errors.As(outErr, &se) && (se.Kind == ErrTimeout || se.Kind == ErrInternal || se.Kind == ErrLimit) {
					return out, outErr, true
				}
				return out, outErr, false
			}
			return out, nil, false
		default:
			return Output{}, &Error{Kind: ErrInternal, Script: req.Source.Name, Message: fmt.Sprintf("unexpected subprocess frame %q", f.Kind)}, true
		}
	}
}
