//go:build !wasm

// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	jdoc "github.com/pjlammertyn/joy-connect/internal/datatype/json"
	"github.com/pjlammertyn/joy-connect/internal/datatype/xml"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "script-worker" {
		if err := ServeSubprocessWorker(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestWasmSandboxParity(t *testing.T) {
	ctx := context.Background()
	clk := clockwork.NewFakeClockAt(time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC))
	lookups := NewLookupStore()
	lookups.Swap(map[string]map[string]string{
		"gender": {"M": "Male", "F": "Female"},
	})

	eng := NewEngine(EngineOptions{
		SandboxMode: SandboxWASM,
		MaxMemoryMB: 48,
		Clock:       clk,
		Lookups:     lookups,
	})
	defer func() { _ = eng.Close() }()

	// 1. Filter script
	filtComp, err := eng.Compile(ctx, Source{
		ID:   "f1",
		Name: "filt.lua",
		Kind: KindFilter,
		Code: `function filter(msg, ctx) return msg:get("PID.5.1") == "DOE" end`,
	})
	if err != nil {
		t.Fatalf("Compile filter: %v", err)
	}
	msg, err := hl7v2.Parse([]byte("MSH|^~\\&|A|B|C|D|2026||ADT^A01|1|P|2.5.1\rPID|1||P1||DOE^JANE||19800101|F\r"), hl7v2.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fOut, err := eng.Run(ctx, filtComp, Input{
		InboundType: "hl7v2",
		Document:    msg.AsDocument(),
	})
	if err != nil || !fOut.Accepted {
		t.Fatalf("WASM filter = (%+v, %v)", fOut, err)
	}

	// 2. HL7 transformer with libraries, live host SharedMap, metadata, logs, lookup, hash/base64/regexp
	txComp, err := eng.Compile(ctx, Source{
		ID:   "t1",
		Name: "tx.lua",
		Kind: KindTransformer,
		Libraries: map[string]LibrarySource{
			"lib.tag": {Name: "lib.tag", Version: "1", Code: `local M = {}; function M.tag(s) return "WASM_" .. s end; return M`},
		},
		Code: `
local tagger = require("lib.tag")
function transform(msg, ctx)
  local g = msg:get("PID.8")
  local mapped = lookup.get("gender", g, "Unknown")
  msg:set("PID.8", mapped)
  msg:set("PID.5.1", tagger.tag(msg:get("PID.5.1")))
  ctx.flow_map:set("hashed", hash.sha256(base64.encode("ok")))
  ctx.global_flow_map:set("seen", (ctx.global_flow_map:get("seen") or 0) + 1)
  ctx.global_map:set("global_key", "from_wasm")
  ctx.metadata:set("patient_last", msg:get("PID.5.1"))
  ctx.log:info("transformed", mapped)
  return msg
end`,
	})
	if err != nil {
		t.Fatalf("Compile tx: %v", err)
	}

	gfm := NewSharedMap(1<<20, 4096)
	gm := NewSharedMap(1<<20, 4096)
	tOut, err := eng.Run(ctx, txComp, Input{
		InboundType:    "hl7v2",
		OutboundType:   "hl7v2",
		Document:       msg.Clone(),
		GlobalFlowMap:  gfm,
		GlobalMap:      gm,
		MetadataSchema: MetadataSchema{"patient_last": MetaString},
	})
	if err != nil {
		t.Fatalf("WASM tx Run: %v", err)
	}
	if !strings.Contains(string(tOut.RawOutput), "WASM_DOE") || !strings.Contains(string(tOut.RawOutput), "Female") {
		t.Fatalf("unexpected WASM HL7 output: %q", string(tOut.RawOutput))
	}
	if got, ok := gfm.Get("seen"); !ok || got == nil {
		t.Fatalf("expected live host global_flow_map update, got (%v, %v)", got, ok)
	}
	if got, ok := gm.Get("global_key"); !ok || got != "from_wasm" {
		t.Fatalf("expected live host global_map update, got (%v, %v)", got, ok)
	}
	if tOut.Metadata["patient_last"] != "WASM_DOE" {
		t.Fatalf("unexpected metadata: %+v", tOut.Metadata)
	}
	if len(tOut.Logs) != 1 || tOut.Logs[0].Message != "transformed Female" {
		t.Fatalf("unexpected logs: %+v", tOut.Logs)
	}

	// 3. JSON and XML document parity
	jDoc, _ := jdoc.Parse([]byte(`{"patient":{"name":"alice"}}`), DefaultLimits().parseOptsJSON())
	jComp, err := eng.Compile(ctx, Source{
		ID: "j1", Name: "j.lua", Kind: KindTransformer,
		Code: `function transform(msg, ctx) msg:set("patient.status", "verified"); return msg end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	jOut, err := eng.Run(ctx, jComp, Input{InboundType: "json", OutboundType: "json", Document: jDoc})
	if err != nil || !strings.Contains(string(jOut.RawOutput), "verified") {
		t.Fatalf("WASM JSON transform = (%q, %v)", string(jOut.RawOutput), err)
	}

	xDoc, _ := xml.Parse([]byte(`<root><id>1</id></root>`), DefaultLimits().parseOptsXML())
	xComp, err := eng.Compile(ctx, Source{
		ID: "x1", Name: "x.lua", Kind: KindTransformer,
		Code: `function transform(msg, ctx) msg:set_attr("/root", "env", "wasm"); return msg end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	xOut, err := eng.Run(ctx, xComp, Input{InboundType: "xml", OutboundType: "xml", Document: xDoc})
	if err != nil || !strings.Contains(string(xOut.RawOutput), `env="wasm"`) {
		t.Fatalf("WASM XML transform = (%q, %v)", string(xOut.RawOutput), err)
	}
}

func (l Limits) parseOptsJSON() datatype.ParseOptions {
	return datatype.ParseOptions{MaxDepth: l.MaxJSONDepth, MaxSize: l.MaxJSONBytes}
}

func (l Limits) parseOptsXML() datatype.ParseOptions {
	return datatype.ParseOptions{MaxDepth: l.MaxJSONDepth, MaxSize: l.MaxOutputBytes}
}

func TestWasmSandboxIsolationAndResourceLimits(t *testing.T) {
	ctx := context.Background()
	eng := NewEngine(EngineOptions{
		SandboxMode: SandboxWASM,
		MaxMemoryMB: 24,
	})
	defer func() { _ = eng.Close() }()

	// 1. Forbidden globals blocked
	for _, expr := range []string{`os.getenv("PATH")`, `io.open("/etc/passwd")`, `debug.getinfo(1)`, `loadfile("x")`} {
		c, err := eng.Compile(ctx, Source{
			ID: "esc", Name: "esc.lua", Kind: KindFilter,
			Code: "function filter(msg, ctx) return " + expr + " ~= nil end",
		})
		if err != nil {
			t.Fatalf("compile escape check %q: %v", expr, err)
		}
		if _, err := eng.Run(ctx, c, Input{}); err == nil {
			t.Fatalf("expected runtime error for forbidden %q", expr)
		}
	}

	// 2. Infinite loop preempted cleanly by WASM context deadline
	loopComp, err := eng.Compile(ctx, Source{
		ID: "loop", Name: "loop.lua", Kind: KindFilter,
		Code: `function filter(msg, ctx) while true do end return true end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	lim := DefaultLimits()
	lim.Timeout = 150 * time.Millisecond
	if _, err := eng.Run(ctx, loopComp, Input{Limits: &lim}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "timeout") {
		t.Fatalf("expected timeout error for infinite loop, got %v", err)
	}

	// 3. Memory allocation bomb stopped at WASM linear memory ceiling without crashing host
	memComp, err := eng.Compile(ctx, Source{
		ID: "oom", Name: "oom.lua", Kind: KindFilter,
		Code: `function filter(msg, ctx)
  local t = {}
  local chunk = string.rep("A", 65536)
  for i = 1, 2000 do
    t[i] = chunk .. tostring(i)
  end
  return true
end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	memLim := DefaultLimits()
	memLim.Timeout = 5 * time.Second
	if _, err := eng.Run(ctx, memComp, Input{Limits: &memLim}); err == nil {
		t.Fatal("expected WASM memory limit failure for 128MB allocation bomb under 24MB cap")
	}

	// 4. Subsequent legitimate invocation recovers cleanly on fresh pooled WASM instance
	okComp, err := eng.Compile(ctx, Source{
		ID: "ok", Name: "ok.lua", Kind: KindFilter,
		Code: `function filter(msg, ctx) return true end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := eng.Run(ctx, okComp, Input{})
	if err != nil || !out.Accepted {
		t.Fatalf("post-recovery WASM run = (%+v, %v)", out, err)
	}
}

func TestWasmSandboxInteractiveDebug(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	eng := NewEngine(EngineOptions{
		SandboxMode: SandboxWASM,
		MaxMemoryMB: 48,
	})
	defer func() { _ = eng.Close() }()

	code := `function transform(msg, ctx)
  local pat = msg:get("PID.5.1")
  local next_name = "DBG_" .. pat
  msg:set("PID.5.1", next_name)
  return msg
end`

	pausedCh := make(chan DebugPauseSnapshot, 4)
	ctrl := NewDebugController([]BreakpointTarget{
		{Scope: "flow", Role: "transformer", Line: 3, Enabled: true},
	}, false, func(snap DebugPauseSnapshot) {
		pausedCh <- snap
	})

	msg, _ := hl7v2.Parse([]byte("MSH|^~\\&|A|B|C|D|2026||ADT^A01|1|P|2.5.1\rPID|1||100||SMITH\r"), hl7v2.ParseOptions{})
	type runRes struct {
		out Output
		err error
	}
	doneCh := make(chan runRes, 1)
	go func() {
		o, e := eng.RunDebug(ctx, DebugRunRequest{
			Target:     BreakpointTarget{Scope: "flow", Role: "transformer"},
			Source:     Source{ID: "d1", Name: "dbg.lua", Kind: KindTransformer, Code: code},
			Input:      Input{InboundType: "hl7v2", OutboundType: "hl7v2", Document: msg.AsDocument()},
			Controller: ctrl,
		})
		doneCh <- runRes{out: o, err: e}
	}()

	var snap1 DebugPauseSnapshot
	select {
	case snap1 = <-pausedCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for WASM debugger breakpoint")
	}
	if snap1.Target.Line != 3 || snap1.Reason != "breakpoint" {
		t.Fatalf("unexpected WASM pause snapshot: %+v", snap1)
	}

	// Evaluate watch expression inside paused WASM Lua stack frame
	ev := ctrl.Eval(ctx, `pat .. "_WATCH"`)
	if ev.Error != "" || ev.Value != "SMITH_WATCH" {
		t.Fatalf("unexpected WASM watch eval result: %+v", ev)
	}

	// Step over to line 4, then continue to finish
	if err := ctrl.SendCommand(CmdStepOver); err != nil {
		t.Fatal(err)
	}
	select {
	case snap2 := <-pausedCh:
		if snap2.Target.Line != 4 {
			t.Fatalf("expected step to line 4, got line %d", snap2.Target.Line)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for step_over pause")
	}

	if err := ctrl.SendCommand(CmdContinue); err != nil {
		t.Fatal(err)
	}
	res := <-doneCh
	if res.err != nil {
		t.Fatalf("WASM RunDebug failed: %v", res.err)
	}
	if !strings.Contains(string(res.out.RawOutput), "DBG_SMITH") {
		t.Fatalf("unexpected WASM debug output: %q", string(res.out.RawOutput))
	}
}

func TestSubprocessSandboxExecutionAndTimeoutRespawn(t *testing.T) {
	t.Setenv("JOY_CONNECT_SENSITIVE_TEST_SECRET", "top-secret-must-not-leak")
	ctx := context.Background()

	eng := NewEngine(EngineOptions{
		SandboxMode: SandboxSubprocess,
	})
	defer func() { _ = eng.Close() }()

	gfm := NewSharedMap(1<<20, 4096)
	comp, err := eng.Compile(ctx, Source{
		ID: "sp1", Name: "subproc.lua", Kind: KindTransformer,
		Code: `function transform(msg, ctx)
  ctx.global_flow_map:set("worker", "isolated")
  msg:set("PID.5.1", "SUB_" .. msg:get("PID.5.1"))
  return msg
end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := hl7v2.Parse([]byte("MSH|^~\\&|A|B|C|D|2026||ADT^A01|1|P|2.5.1\rPID|1||99||JONES\r"), hl7v2.ParseOptions{})
	out, err := eng.Run(ctx, comp, Input{
		InboundType:   "hl7v2",
		OutboundType:  "hl7v2",
		Document:      msg.AsDocument(),
		GlobalFlowMap: gfm,
	})
	if err != nil || !strings.Contains(string(out.RawOutput), "SUB_JONES") {
		t.Fatalf("subprocess Run = (%q, %v)", string(out.RawOutput), err)
	}
	if v, ok := gfm.Get("worker"); !ok || v != "isolated" {
		t.Fatalf("expected host SharedMap update from subprocess worker, got (%v, %v)", v, ok)
	}

	// Timeout hard-kills worker process and respawns cleanly on next call
	loopComp, err := eng.Compile(ctx, Source{
		ID: "sp_loop", Name: "loop.lua", Kind: KindFilter,
		Code: `function filter(msg, ctx) while true do end return true end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	lim := DefaultLimits()
	lim.Timeout = 150 * time.Millisecond
	if _, err := eng.Run(ctx, loopComp, Input{Limits: &lim}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "timeout") {
		t.Fatalf("expected timeout error from subprocess worker, got %v", err)
	}

	okComp, err := eng.Compile(ctx, Source{
		ID: "sp_ok", Name: "ok.lua", Kind: KindFilter,
		Code: `function filter(msg, ctx) return true end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := eng.Run(ctx, okComp, Input{})
	if err != nil || !res.Accepted {
		t.Fatalf("post-kill subprocess respawn failed: (%+v, %v)", res, err)
	}
}
