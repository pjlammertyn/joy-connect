// SPDX-License-Identifier: MPL-2.0

package script

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
)

func TestWireErrorRoundTripAndEngineAdd(t *testing.T) {
	if ToWireError(nil) != nil || FromWireError(nil) != nil {
		t.Fatal("expected nil wire errors")
	}
	se := &Error{Kind: ErrSyntax, Script: "a.lua", Line: 3, Message: "bad", Trace: "tr"}
	we := ToWireError(se)
	if we.Kind != ErrSyntax || we.Script != "a.lua" || we.Line != 3 {
		t.Fatalf("unexpected ToWireError: %+v", we)
	}
	back := FromWireError(we)
	var seBack *Error
	if !errors.As(back, &seBack) || seBack.Message != "bad" {
		t.Fatalf("unexpected FromWireError: %v", back)
	}
	wePlain := ToWireError(errors.New("boom"))
	if wePlain.Kind != ErrInternal || wePlain.Message != "boom" {
		t.Fatalf("unexpected plain ToWireError: %+v", wePlain)
	}

	// CleanupList.Add (engine.go:423)
	var cl CleanupList
	called := false
	cl.Add(nil)
	cl.Add(func() { called = true })
	cl.Run()
	if !called {
		t.Fatal("expected CleanupList.Add callback to run")
	}
}

func TestHandleHostMapCallAllOpsAndErrors(t *testing.T) {
	if resp := handleHostMapCall(nil, WireHostCallReq{}); resp.Error == "" {
		t.Fatal("expected missing inv error")
	}
	sm := NewSharedMap(1024, 256)
	inv := &wasmInvocation{globalFlow: sm, global: sm}
	if resp := handleHostMapCall(inv, WireHostCallReq{Scope: "nope", Op: "get"}); resp.Error == "" {
		t.Fatal("expected unknown scope error")
	}
	invDisabled := &wasmInvocation{disableGlobal: true}
	if resp := handleHostMapCall(invDisabled, WireHostCallReq{Scope: "global", Op: "get"}); resp.Error == "" {
		t.Fatal("expected disabled global error")
	}
	invNil := &wasmInvocation{}
	if resp := handleHostMapCall(invNil, WireHostCallReq{Scope: "global_flow", Op: "keys"}); len(resp.Keys) != 0 {
		t.Fatalf("expected empty keys, got %+v", resp)
	}
	if resp := handleHostMapCall(invNil, WireHostCallReq{Scope: "global_flow", Op: "get"}); resp.Found {
		t.Fatal("expected not found for nil target")
	}
	if resp := handleHostMapCall(inv, WireHostCallReq{Scope: "global_flow", Op: "set", Key: "k", Value: "v"}); resp.Error != "" {
		t.Fatalf("set err: %s", resp.Error)
	}
	if resp := handleHostMapCall(inv, WireHostCallReq{Scope: "global_flow", Op: "get", Key: "k"}); !resp.Found || resp.Value != "v" {
		t.Fatalf("get = %+v", resp)
	}
	if resp := handleHostMapCall(inv, WireHostCallReq{Scope: "global_flow", Op: "has", Key: "k"}); !resp.Found {
		t.Fatal("expected has=true")
	}
	if resp := handleHostMapCall(inv, WireHostCallReq{Scope: "global_flow", Op: "keys"}); len(resp.Keys) != 1 {
		t.Fatalf("keys = %+v", resp.Keys)
	}
	if resp := handleHostMapCall(inv, WireHostCallReq{Scope: "global_flow", Op: "delete", Key: "k"}); resp.Error != "" {
		t.Fatalf("delete err: %s", resp.Error)
	}
	if resp := handleHostMapCall(inv, WireHostCallReq{Scope: "global_flow", Op: "set", Key: "big", Value: strings.Repeat("x", 300)}); resp.Error == "" {
		t.Fatal("expected set limit error")
	}
	if resp := handleHostMapCall(inv, WireHostCallReq{Scope: "global_flow", Op: "bogus"}); resp.Error == "" {
		t.Fatal("expected unknown op error")
	}
}

func TestServeSubprocessWorkerAndRemoteMapsAndDebug(t *testing.T) {
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	srvDone := make(chan error, 1)
	go func() {
		srvDone <- ServeSubprocessWorker(c2sR, s2cW)
	}()

	reader := bufio.NewReaderSize(s2cR, 64*1024)

	// 1. Unexpected frame kind returns error result
	if err := writeSubprocFrame(c2sW, subprocFrame{Kind: "bogus"}); err != nil {
		t.Fatal(err)
	}
	f, err := readSubprocFrame(reader)
	if err != nil || f.Kind != "result" || f.Result == nil || f.Result.Error == nil {
		t.Fatalf("expected error result for bogus frame, got (%+v, %v)", f, err)
	}

	// 2. Normal Lua run exercising remote map Get/Set/Delete/Has/Keys RPCs
	gfm := NewSharedMap(4096, 1024)
	inv := &wasmInvocation{globalFlow: gfm, global: NewSharedMap(4096, 1024)}
	req := WireRunRequest{
		Source: Source{
			Name: "sub.lua",
			Kind: KindTransformer,
			Code: `
function transform(msg, ctx)
  ctx.global_flow_map:set("k1", "v1")
  assert(ctx.global_flow_map:has("k1") == true)
  assert(ctx.global_flow_map:get("k1") == "v1")
  assert(#ctx.global_flow_map:keys() == 1)
  ctx.global_flow_map:delete("k1")
  assert(ctx.global_flow_map:has("k1") == false)
  ctx.log.info("from worker")
  return msg
end
`,
		},
		Limits:      DefaultLimits(),
		DocType:     datatype.TypeRaw,
		DocRaw:      []byte("hello"),
		NowUnixNano: time.Unix(1700000000, 0).UTC().UnixNano(),
		Lookups:     map[string]map[string]string{"t": {"a": "b"}},
	}
	if err := writeSubprocFrame(c2sW, subprocFrame{Kind: "run", Run: &req}); err != nil {
		t.Fatal(err)
	}
	for {
		fr, rerr := readSubprocFrame(reader)
		if rerr != nil {
			t.Fatalf("read frame: %v", rerr)
		}
		if fr.Kind == "host_call" && fr.HostCall != nil {
			resp := handleHostMapCall(inv, *fr.HostCall)
			if err := writeSubprocFrame(c2sW, subprocFrame{Kind: "host_resp", HostResp: &resp}); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if fr.Kind == "result" {
			if fr.Result == nil || fr.Result.Error != nil || len(fr.Result.Logs) != 1 {
				t.Fatalf("unexpected worker result: %+v", fr.Result)
			}
			break
		}
		t.Fatalf("unexpected frame %q", fr.Kind)
	}

	// 3. Debug run exercising dbg_pause -> eval -> dbg_resp(continue)
	dbgReq := WireRunRequest{
		Debug:       true,
		StopOnEntry: true,
		DebugTarget: BreakpointTarget{Scope: "flow", Role: "transformer"},
		Source: Source{
			Name: "dbg.lua",
			Kind: KindTransformer,
			Code: `
function transform(msg, ctx)
  local x = 40
  local y = x + 2
  return msg
end
`,
		},
		Limits:       DefaultLimits(),
		DocType:      datatype.TypeRaw,
		DocRaw:       []byte("dbg"),
		ReceivedAtNs: time.Unix(1700000001, 0).UTC().UnixNano(),
	}
	if err := writeSubprocFrame(c2sW, subprocFrame{Kind: "run", Run: &dbgReq}); err != nil {
		t.Fatal(err)
	}
	sentEval := false
	for {
		fr, rerr := readSubprocFrame(reader)
		if rerr != nil {
			t.Fatalf("read debug frame: %v", rerr)
		}
		if fr.Kind == "dbg_pause" {
			if !sentEval {
				sentEval = true
				if err := writeSubprocFrame(c2sW, subprocFrame{
					Kind:    "dbg_resp",
					DbgResp: &WireDbgPauseResp{Action: "eval", Expr: "1 + 2"},
				}); err != nil {
					t.Fatal(err)
				}
				continue
			}
			if err := writeSubprocFrame(c2sW, subprocFrame{
				Kind:    "dbg_resp",
				DbgResp: &WireDbgPauseResp{Action: "cmd", Command: CmdContinue, HasBPs: true},
			}); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if fr.Kind == "result" {
			if fr.Result == nil || fr.Result.Error != nil {
				t.Fatalf("unexpected debug result: %+v", fr.Result)
			}
			break
		}
	}

	// 4. Compile error & invalid doc decode error
	badCompile := WireRunRequest{
		Source: Source{Name: "bad.lua", Kind: KindTransformer, Code: "function broken( !!!"},
		Limits: DefaultLimits(),
	}
	if err := writeSubprocFrame(c2sW, subprocFrame{Kind: "run", Run: &badCompile}); err != nil {
		t.Fatal(err)
	}
	resF, err := readSubprocFrame(reader)
	if err != nil || resF.Result == nil || resF.Result.Error == nil {
		t.Fatalf("expected compile error result, got (%+v, %v)", resF, err)
	}

	badDoc := WireRunRequest{
		Source:  Source{Name: "ok.lua", Kind: KindTransformer, Code: "function transform(msg, ctx) return msg end"},
		Limits:  DefaultLimits(),
		DocType: datatype.TypeJSON,
		DocRaw:  []byte("{not json"),
	}
	if err := writeSubprocFrame(c2sW, subprocFrame{Kind: "run", Run: &badDoc}); err != nil {
		t.Fatal(err)
	}
	resD, err := readSubprocFrame(reader)
	if err != nil || resD.Result == nil || resD.Result.Error == nil {
		t.Fatalf("expected doc decode error result, got (%+v, %v)", resD, err)
	}

	// Close writer -> worker exits cleanly on EOF
	_ = c2sW.Close()
	if err := <-srvDone; err != nil {
		t.Fatalf("ServeSubprocessWorker exit error: %v", err)
	}
	_ = s2cW.Close()
	_ = s2cR.Close()
	_ = c2sR.Close()

	// subprocMapBackend RPC error path when sendFrame fails
	badBackend := &subprocMapBackend{
		scope: "global_flow",
		sendFrame: func(subprocFrame) error {
			return errors.New("pipe closed")
		},
	}
	if err := badBackend.Set("k", "v"); err == nil {
		t.Fatal("expected Set RPC error")
	}
}

func TestSubprocessSandboxErrorsAndInvokeWorker(t *testing.T) {
	eng := NewEngine(EngineOptions{SandboxMode: SandboxInProcess})
	defer func() { _ = eng.Close() }()

	sb, err := newSubprocessSandbox(EngineOptions{WorkerBinary: "/nonexistent/worker-bin"}, eng)
	if err != nil {
		t.Fatal(err)
	}

	// Cancelled ctx on acquire
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sb.acquire(cctx, "a.lua"); err == nil {
		t.Fatal("expected acquire ctx cancel error")
	}

	// RunDebug error paths
	if _, err := sb.RunDebug(context.Background(), DebugRunRequest{}); err == nil {
		t.Fatal("expected nil controller error")
	}
	if _, err := sb.RunDebug(context.Background(), DebugRunRequest{
		Source:     Source{Name: "a.lua", Kind: Kind("invalid")},
		Controller: NewDebugController(nil, false, nil),
	}); err == nil {
		t.Fatal("expected invalid entry error")
	}
	if _, err := sb.RunDebug(context.Background(), DebugRunRequest{
		Source:     Source{Name: "a.lua", Kind: KindTransformer},
		Controller: NewDebugController(nil, false, nil),
	}); err == nil {
		t.Fatal("expected spawn error")
	}

	// invokeWorker via io.Pipe for host_call, dbg_pause, empty result, unexpected frame
	cases := []struct {
		name    string
		reply   func(r *bufio.Reader, w io.Writer)
		wantErr bool
	}{
		{
			name: "host_call_then_ok",
			reply: func(r *bufio.Reader, w io.Writer) {
				_ = writeSubprocFrame(w, subprocFrame{Kind: "host_call", HostCall: &WireHostCallReq{Scope: "global_flow", Op: "keys"}})
				_, _ = readSubprocFrame(r) // consume host_resp
				_ = writeSubprocFrame(w, subprocFrame{Kind: "result", Result: &WireRunResponse{Accepted: true}})
			},
		},
		{
			name: "dbg_pause_then_ok",
			reply: func(r *bufio.Reader, w io.Writer) {
				_ = writeSubprocFrame(w, subprocFrame{Kind: "dbg_pause", DbgPause: &WireDbgPauseReq{}})
				_, _ = readSubprocFrame(r) // consume dbg_resp
				_ = writeSubprocFrame(w, subprocFrame{Kind: "result", Result: &WireRunResponse{Accepted: true}})
			},
		},
		{
			name: "empty_result",
			reply: func(_ *bufio.Reader, w io.Writer) {
				_ = writeSubprocFrame(w, subprocFrame{Kind: "result"})
			},
			wantErr: true,
		},
		{
			name: "unexpected_frame",
			reply: func(_ *bufio.Reader, w io.Writer) {
				_ = writeSubprocFrame(w, subprocFrame{Kind: "weird"})
			},
			wantErr: true,
		},
		{
			name: "result_wire_error",
			reply: func(_ *bufio.Reader, w io.Writer) {
				_ = writeSubprocFrame(w, subprocFrame{Kind: "result", Result: &WireRunResponse{Error: &WireError{Kind: ErrRuntime, Message: "boom"}}})
			},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			go func() {
				r := bufio.NewReader(inR)
				_, _ = readSubprocFrame(r) // consume run request
				tc.reply(r, outW)
				_ = outW.Close()
				_ = inR.Close()
			}()
			w := &subprocWorker{stdin: inW, reader: bufio.NewReader(outR)}
			_, callErr, _ := sb.invokeWorker(context.Background(), w, WireRunRequest{Source: Source{Name: "t.lua"}}, &wasmInvocation{globalFlow: NewSharedMap(1024, 256)}, DefaultLimits())
			if (callErr != nil) != tc.wantErr {
				t.Fatalf("invokeWorker(%s) err=%v wantErr=%v", tc.name, callErr, tc.wantErr)
			}
			_ = inW.Close()
			_ = outR.Close()
		})
	}

	_ = sb.Close()
	if _, err := sb.acquire(context.Background(), "a.lua"); err == nil {
		t.Fatal("expected closed sandbox error")
	}
	if _, err := sb.RunDebug(context.Background(), DebugRunRequest{
		Source:     Source{Name: "a.lua", Kind: KindTransformer},
		Controller: NewDebugController(nil, false, nil),
	}); err == nil {
		t.Fatal("expected closed RunDebug error")
	}
}

func TestDebugControllerHelpersAndPauseLoop(t *testing.T) {
	// debugEntryName
	if n, err := debugEntryName(Source{Kind: KindScriptSource}, BreakpointTarget{}); err != nil || n != "poll" {
		t.Fatalf("KindScriptSource = (%q, %v)", n, err)
	}
	if n, err := debugEntryName(Source{Kind: KindScriptDest}, BreakpointTarget{}); err != nil || n != "send" {
		t.Fatalf("KindScriptDest = (%q, %v)", n, err)
	}
	if n, err := debugEntryName(Source{}, BreakpointTarget{Role: "source"}); err != nil || n != "poll" {
		t.Fatalf("role source = (%q, %v)", n, err)
	}
	if n, err := debugEntryName(Source{}, BreakpointTarget{Role: "dest"}); err != nil || n != "send" {
		t.Fatalf("role dest = (%q, %v)", n, err)
	}

	// SendCommand validation, pause, overflow drain, stop
	ctrl := NewDebugController(nil, false, nil)
	if err := ctrl.SendCommand("nope"); err == nil {
		t.Fatal("expected unknown command error")
	}
	if err := ctrl.SendCommand(CmdPause); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		if err := ctrl.SendCommand(CmdContinue); err != nil {
			t.Fatal(err)
		}
	}

	// RunPauseLoop: onPause, eval with non-nil remoteEval, CmdPause ignored, CmdContinue exits
	paused := false
	ctrl2 := NewDebugController(nil, false, func(DebugPauseSnapshot) { paused = true })
	done := make(chan DebugCommand, 1)
	go func() {
		done <- ctrl2.RunPauseLoop(context.Background(), DebugPauseSnapshot{Reason: "test"}, func(expr string) EvalResult {
			return EvalResult{Type: "string", Value: "eval:" + expr}
		})
	}()
	ev := ctrl2.Eval(context.Background(), "foo")
	if ev.Value != "eval:foo" {
		t.Fatalf("unexpected eval: %+v", ev)
	}
	ctrl2.cmdCh <- CmdPause
	ctrl2.cmdCh <- CmdContinue
	if cmd := <-done; cmd != CmdContinue || !paused {
		t.Fatalf("RunPauseLoop = (%q, paused=%v)", cmd, paused)
	}

	// RunPauseLoop with nil remoteEval and ctx cancel
	ctrl3 := NewDebugController(nil, false, nil)
	cctx, cancel := context.WithCancel(context.Background())
	done3 := make(chan DebugCommand, 1)
	go func() {
		done3 <- ctrl3.RunPauseLoop(cctx, DebugPauseSnapshot{}, nil)
	}()
	evNil := ctrl3.Eval(context.Background(), "bar")
	if evNil.Type != "error" {
		t.Fatalf("expected error for nil remoteEval, got %+v", evNil)
	}
	cancel()
	if cmd := <-done3; cmd != CmdStop {
		t.Fatalf("expected CmdStop on cancel, got %q", cmd)
	}

	// Eval stopped & empty & ctx cancel
	if r := ctrl3.Eval(context.Background(), "  "); r.Type != "error" {
		t.Fatalf("expected empty expr error, got %+v", r)
	}
	ctrl3.Stop()
	if r := ctrl3.Eval(context.Background(), "1"); r.Type != "error" {
		t.Fatalf("expected stopped error, got %+v", r)
	}
	ctrl4 := NewDebugController(nil, false, nil)
	cctx4, cancel4 := context.WithCancel(context.Background())
	cancel4()
	if r := ctrl4.Eval(cctx4, "1"); r.Type != "error" {
		t.Fatalf("expected ctx cancel error, got %+v", r)
	}

	// SetRemotePause + classifyDebugErr
	ctrl4.SetRemotePause(func(context.Context, DebugPauseSnapshot, func(string) EvalResult) DebugCommand {
		return CmdContinue
	})
	eng := NewEngine(EngineOptions{SandboxMode: SandboxInProcess})
	defer func() { _ = eng.Close() }()
	if se := eng.classifyDebugErr("t.lua", errors.New(dbgPausedErrToken)); se.Kind != ErrTimeout {
		t.Fatalf("expected ErrTimeout for paused token, got %+v", se)
	}
	if se := eng.classifyDebugErr("t.lua", errors.New("other runtime err")); se.Kind != ErrRuntime {
		t.Fatalf("expected ErrRuntime, got %+v", se)
	}

	// instrumentDebugProto with syntax error & complex Lua AST
	if _, err := instrumentDebugProto("flow:t", "bad.lua", "function ("); err == nil {
		t.Fatal("expected syntax error")
	}
	if _, err := instrumentDebugProto("flow:t", "rich.lua", `
function f(a, b)
  do
    local t = { k = -1, n = not false, l = #"abc" }
    repeat
      a = a + 1
    until a > 2
    for i = 1, 2, 1 do
      b = t.k
    end
    for k, v in pairs(t) do
      b = tostring(k) .. tostring(v)
    end
  end
  return b
end
`); err != nil {
		t.Fatalf("instrumentDebugProto rich failed: %v", err)
	}

	// luaValToDebugAny edge cases (nil, bool, num, long string, cycle, array, map, fn, userdata)
	L := lua.NewState()
	defer L.Close()
	if got := luaValToDebugAny(L, lua.LNil, 0, map[*lua.LTable]bool{}, new(int)); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
	if got := luaValToDebugAny(L, lua.LString(strings.Repeat("s", 4200)), 0, map[*lua.LTable]bool{}, new(int)); !strings.HasSuffix(got.(string), "...") {
		t.Fatal("expected truncated string")
	}
	cyc := L.NewTable()
	cyc.RawSetString("self", cyc)
	gotCyc := luaValToDebugAny(L, cyc, 0, map[*lua.LTable]bool{}, new(int))
	if gotCyc.(map[string]any)["self"] != "<cycle>" {
		t.Fatalf("expected <cycle>, got %+v", gotCyc)
	}
	if got := luaValToDebugAny(L, L.NewTable(), dbgMaxDepth, map[*lua.LTable]bool{}, new(int)); got != "<table>" {
		t.Fatalf("expected <table>, got %v", got)
	}
	if got := luaValToDebugAny(L, L.NewFunction(func(*lua.LState) int { return 0 }), 0, map[*lua.LTable]bool{}, new(int)); got != "<function>" {
		t.Fatalf("expected <function>, got %v", got)
	}
	if got := luaValToDebugAny(L, L.NewUserData(), 0, map[*lua.LTable]bool{}, new(int)); got != "<userdata>" {
		t.Fatalf("expected <userdata>, got %v", got)
	}
}
