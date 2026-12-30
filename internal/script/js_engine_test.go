//go:build !wasm && (!slim || js)

// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	jdoc "github.com/pjlammertyn/joy-connect/internal/datatype/json"
	"github.com/pjlammertyn/joy-connect/internal/datatype/xml"
)

func TestJSParityAndModules(t *testing.T) {
	ctx := context.Background()
	clk := clockwork.NewFakeClockAt(time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC))
	lookups := NewLookupStore()
	lookups.Swap(map[string]map[string]string{
		"gender": {"M": "Male", "F": "Female"},
	})

	eng := NewEngine(EngineOptions{
		Clock:   clk,
		Lookups: lookups,
	})
	defer func() { _ = eng.Close() }()

	// 1. Filter
	filtComp, err := eng.Compile(ctx, Source{
		ID:       "js-filt",
		Name:     "filter.js",
		Kind:     KindFilter,
		Language: LangJS,
		Code:     `function filter(msg, ctx) { return msg.get("PID.5.1") === "DOE"; }`,
	})
	if err != nil {
		t.Fatalf("Compile filter: %v", err)
	}
	hl7Msg, err := hl7v2.Parse([]byte("MSH|^~\\&|A|B|C|D|2026||ADT^A01|1|P|2.5.1\rPID|1||P1||DOE^JANE||19800101|F\r"), hl7v2.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fOut, err := eng.Run(ctx, filtComp, Input{
		InboundType: "hl7v2",
		Document:    hl7Msg.AsDocument(),
	})
	if err != nil || !fOut.Accepted {
		t.Fatalf("JS filter = (%+v, %v)", fOut, err)
	}

	// 2. HL7 transformer with CommonJS library, SharedMap, metadata, logs, stdlib
	txComp, err := eng.Compile(ctx, Source{
		ID:       "js-tx",
		Name:     "tx.js",
		Kind:     KindTransformer,
		Language: LangJS,
		Libraries: map[string]LibrarySource{
			"lib.tag": {Name: "lib.tag", Version: "1", Language: LangJS, Code: `exports.tag = function(s) { return "JS_" + s; };`},
		},
		Code: `
var tagger = require("lib.tag");
function transform(msg, ctx) {
	var g = msg.get("PID.8");
	var mapped = lookup.get("gender", g, "Unknown");
	msg.set("PID.8", mapped);
	msg.set("PID.5.1", tagger.tag(msg.get("PID.5.1")));
	ctx.flow_map.set("hashed", hash.sha256(base64.encode("ok")));
	ctx.flow_map.set("tmpl", template.render("hi-${name}", {name: mapped}));
	ctx.flow_map.set("re_ok", regexp.test("^Fe", mapped));
	ctx.flow_map.set("hex_val", hex.decode(hex.encode("ab")));
	ctx.flow_map.set("uuid_ok", uuid.v4().length === 36);
	ctx.flow_map.set("now_year", time.now().format("%Y"));
	ctx.global_flow_map.set("seen", (ctx.global_flow_map.get("seen") || 0) + 1);
	ctx.global_map.set("global_key", "from_js");
	ctx.metadata.set("patient_last", msg.get("PID.5.1"));
	ctx.log.info("transformed", mapped);
	return msg;
}`,
	})
	if err != nil {
		t.Fatalf("Compile tx: %v", err)
	}

	gfm := NewSharedMap(1<<20, 4096)
	gm := NewSharedMap(1<<20, 4096)
	tOut, err := eng.Run(ctx, txComp, Input{
		InboundType:    "hl7v2",
		OutboundType:   "hl7v2",
		Document:       hl7Msg.AsDocument(),
		GlobalFlowMap:  gfm,
		GlobalMap:      gm,
		MetadataSchema: MetadataSchema{"patient_last": MetaString},
	})
	if err != nil {
		t.Fatalf("Run tx: %v", err)
	}
	if !strings.Contains(string(tOut.RawOutput), "JS_DOE^JANE") || !strings.Contains(string(tOut.RawOutput), "|Female") {
		t.Fatalf("unexpected HL7 output: %q", string(tOut.RawOutput))
	}
	if got := tOut.FlowMap["tmpl"]; got != "hi-Female" {
		t.Fatalf("template flow_map = %v", got)
	}
	if got := tOut.FlowMap["re_ok"]; got != true {
		t.Fatalf("regexp test = %v", got)
	}
	if got := tOut.FlowMap["now_year"]; got != "2026" {
		t.Fatalf("clock now_year = %v", got)
	}
	if got := tOut.Metadata["patient_last"]; got != "JS_DOE" {
		t.Fatalf("metadata = %v", got)
	}
	if v, ok := gfm.Get("seen"); !ok || (fmt.Sprint(v) != "1" && v != float64(1)) {
		t.Fatalf("global_flow_map seen = (%v %T, %v)", v, v, ok)
	}
	if v, ok := gm.Get("global_key"); !ok || v != "from_js" {
		t.Fatalf("global_map = (%v, %v)", v, ok)
	}
	if len(tOut.Logs) != 1 || tOut.Logs[0].Message != "transformed Female" {
		t.Fatalf("logs = %+v", tOut.Logs)
	}

	// 3. JSON / XML / Convert / ResponseTransformer / Preprocessor
	jIn, err := jdoc.Parse([]byte(`{"patient":{"name":"alice"}}`), datatype.ParseOptions{MaxDepth: 32, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	jsonComp, err := eng.Compile(ctx, Source{
		Name:     "json_tx.js",
		Kind:     KindTransformer,
		Language: LangJS,
		Libraries: map[string]LibrarySource{
			"lib.ret": {Name: "lib.ret", Version: "1", Language: LangJS, Code: `return { upper: function(s) { return s.toUpperCase(); } };`},
		},
		Code: `
var lib = require("lib.ret");
function transform(msg, ctx) {
	var o = msg.to_object();
	return { patient: lib.upper(o.patient.name), count: 1 };
}`,
	})
	if err != nil {
		t.Fatalf("Compile json_tx: %v", err)
	}
	jOut, err := eng.Run(ctx, jsonComp, Input{
		InboundType:  "json",
		OutboundType: "json",
		Document:     jIn,
	})
	if err != nil {
		t.Fatalf("Run json_tx: %v", err)
	}
	if !strings.Contains(string(jOut.RawOutput), `"ALICE"`) {
		t.Fatalf("json output = %q", string(jOut.RawOutput))
	}

	xIn, err := xml.Parse([]byte(`<root><item id="1">hi</item></root>`), datatype.ParseOptions{MaxDepth: 32, MaxSize: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	xmlComp, err := eng.Compile(ctx, Source{
		Name:     "xml_tx.js",
		Kind:     KindTransformer,
		Language: LangJS,
		Code: `function transform(msg, ctx) {
			msg.set_attr("/root/item", "tag", "ok");
			var res = xml.xpath(msg, "//item");
			ctx.flow_map.set("found", res.length);
			return convert.xml_to_json(msg);
		}`,
	})
	if err != nil {
		t.Fatalf("Compile xml_tx: %v", err)
	}
	xOut, err := eng.Run(ctx, xmlComp, Input{
		InboundType:  "xml",
		OutboundType: "json",
		Document:     xIn,
	})
	if err != nil {
		t.Fatalf("Run xml_tx: %v", err)
	}
	if xOut.FlowMap["found"] != int64(1) && xOut.FlowMap["found"] != float64(1) {
		t.Fatalf("xpath len = %v", xOut.FlowMap["found"])
	}

	preComp, err := eng.Compile(ctx, Source{
		Name: "pre.js", Kind: KindPreprocessor, Language: LangJS,
		Code: `function preprocess(raw, ctx) { return raw.trim(); }`,
	})
	if err != nil {
		t.Fatal(err)
	}
	preOut, err := eng.Run(ctx, preComp, Input{RawString: "  hello  "})
	if err != nil || !preOut.HasRawString || preOut.RawString != "hello" {
		t.Fatalf("preprocess = (%+v, %v)", preOut, err)
	}

	respComp, err := eng.Compile(ctx, Source{
		Name: "resp.js", Kind: KindResponseTransformer, Language: LangJS,
		Code: `function transform_response(msg, ctx) { return msg.status === "503" ? "QUEUED" : "SENT"; }`,
	})
	if err != nil {
		t.Fatal(err)
	}
	respOut, err := eng.Run(ctx, respComp, Input{RespStatus: "503"})
	if err != nil || respOut.ResponseStatus != "QUEUED" {
		t.Fatalf("respOut = (%+v, %v)", respOut, err)
	}
}

func TestJSSecurityLintAndTimeout(t *testing.T) {
	ctx := context.Background()
	lim := DefaultLimits()
	lim.Timeout = 100 * time.Millisecond
	eng := NewEngine(EngineOptions{Limits: lim})
	defer func() { _ = eng.Close() }()

	// eval / Function / Function.prototype.constructor blocked
	for _, snippet := range []string{
		`function filter(msg, ctx) { return eval("true"); }`,
		`function filter(msg, ctx) { return Function("return true")(); }`,
		`function filter(msg, ctx) { return (function(){}).constructor("return true")(); }`,
	} {
		comp, err := eng.Compile(ctx, Source{Name: "sec.js", Kind: KindFilter, Language: LangJS, Code: snippet})
		if err != nil {
			t.Fatalf("Compile %q: %v", snippet, err)
		}
		_, runErr := eng.Run(ctx, comp, Input{Document: datatype.NewRaw([]byte("x"))})
		var se *Error
		if !errors.As(runErr, &se) || se.Kind != ErrRuntime {
			t.Fatalf("expected ErrRuntime for %q, got %v", snippet, runErr)
		}
	}

	// Infinite loop preemption
	loopComp, err := eng.Compile(ctx, Source{
		Name:     "loop.js",
		Kind:     KindFilter,
		Language: LangJS,
		Code:     `function filter(msg, ctx) { while (true) {} }`,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, loopErr := eng.Run(ctx, loopComp, Input{Document: datatype.NewRaw([]byte("x"))})
	var se *Error
	if !errors.As(loopErr, &se) || se.Kind != ErrTimeout {
		t.Fatalf("expected ErrTimeout on infinite loop, got %v", loopErr)
	}

	// Linter L003 / L004 / L005
	findings := LintWithLanguage(KindFilter, LangJS, `
function wrongName(msg, ctx) {
	ctx.metadata.set("undeclared_col", "x");
	return eval("true");
}`, MetadataSchema{"known_col": MetaString})
	codes := map[string]bool{}
	for _, f := range findings {
		codes[f.Code] = true
	}
	if !codes["L003"] || !codes["L004"] || !codes["L005"] {
		t.Fatalf("expected L003, L004, L005 findings, got %+v", findings)
	}
}

func TestJSWasmAndSubprocessParity(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{SandboxWASM, SandboxSubprocess} {
		t.Run(mode, func(t *testing.T) {
			lim := DefaultLimits()
			lim.Timeout = 250 * time.Millisecond
			eng := NewEngine(EngineOptions{
				SandboxMode: mode,
				MaxMemoryMB: 48,
				Limits:      lim,
			})
			defer func() { _ = eng.Close() }()

			comp, err := eng.Compile(ctx, Source{
				ID:       "js-sb-" + mode,
				Name:     "tx.js",
				Kind:     KindTransformer,
				Language: LangJS,
				Libraries: map[string]LibrarySource{
					"lib.helper": {Name: "lib.helper", Version: "1", Language: LangJS, Code: `exports.suffix = function(v){ return v + "_SB"; };`},
				},
				Code: `
var h = require("lib.helper");
function transform(msg, ctx) {
	msg.set("PID.5.1", h.suffix(msg.get("PID.5.1")));
	ctx.global_flow_map.set("cnt", (ctx.global_flow_map.get("cnt") || 0) + 1);
	ctx.log.info("sandbox", msg.get("PID.5.1"));
	return msg;
}`,
			})
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}

			msg, _ := hl7v2.Parse([]byte("MSH|^~\\&|A|B|C|D|2026||ADT^A01|1|P|2.5.1\rPID|1||P1||DOE^JANE\r"), hl7v2.ParseOptions{})
			gfm := NewSharedMap(1<<20, 4096)
			out, err := eng.Run(ctx, comp, Input{
				InboundType:   "hl7v2",
				OutboundType:  "hl7v2",
				Document:      msg.AsDocument(),
				GlobalFlowMap: gfm,
			})
			if err != nil {
				t.Fatalf("Run (%s): %v", mode, err)
			}
			if !strings.Contains(string(out.RawOutput), "DOE_SB^JANE") {
				t.Fatalf("unexpected %s output: %q", mode, string(out.RawOutput))
			}
			if v, ok := gfm.Get("cnt"); !ok || (fmt.Sprint(v) != "1" && v != float64(1)) {
				t.Fatalf("global_flow_map cnt = (%v %T, %v)", v, v, ok)
			}

			// Timeout containment
			loopComp, err := eng.Compile(ctx, Source{
				Name: "loop.js", Kind: KindFilter, Language: LangJS,
				Code: `function filter(msg, ctx) { while (true) {} }`,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, tErr := eng.Run(ctx, loopComp, Input{Document: datatype.NewRaw([]byte("x"))})
			var se *Error
			if !errors.As(tErr, &se) || se.Kind != ErrTimeout {
				t.Fatalf("%s expected ErrTimeout, got %v", mode, tErr)
			}
		})
	}
}

func TestJSDebugInProcessAndWASM(t *testing.T) {
	for _, mode := range []string{SandboxInProcess, SandboxWASM} {
		t.Run(mode, func(t *testing.T) {
			eng := NewEngine(EngineOptions{
				SandboxMode: mode,
				MaxMemoryMB: 48,
			})
			defer func() { _ = eng.Close() }()

			timeout := 45 * time.Second
			if mode == SandboxWASM {
				timeout = 3 * time.Minute
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			target := BreakpointTarget{Scope: "node", NodeID: "n1", Role: "transformer", Line: 4, Enabled: true}
			pauseCh := make(chan DebugPauseSnapshot, 8)
			ctrl := NewDebugController([]BreakpointTarget{target}, false, func(snap DebugPauseSnapshot) {
				pauseCh <- snap
			})

			src := Source{
				Name:     "dbg.js",
				Kind:     KindTransformer,
				Language: LangJS,
				Code: `function transform(msg, ctx) {
	var first = msg.get("PID.5.1");
	var x = 21;
	msg.set("PID.5.1", first + "_" + (x * 2));
	return msg;
}`,
			}
			msg, _ := hl7v2.Parse([]byte("MSH|^~\\&|A|B|C|D|2026||ADT^A01|1|P|2.5.1\rPID|1||P1||SMITH\r"), hl7v2.ParseOptions{})

			type runRes struct {
				out Output
				err error
			}
			doneCh := make(chan runRes, 1)
			go func() {
				out, err := eng.RunDebug(ctx, DebugRunRequest{
					Target:     target,
					Source:     src,
					Input:      Input{InboundType: "hl7v2", OutboundType: "hl7v2", Document: msg.AsDocument()},
					Controller: ctrl,
				})
				doneCh <- runRes{out: out, err: err}
			}()

			var snap1 DebugPauseSnapshot
			select {
			case snap1 = <-pauseCh:
			case res := <-doneCh:
				t.Fatalf("ended before breakpoint (%s): out=%+v err=%v", mode, res.out, res.err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}

			if snap1.Target.Line != 4 || snap1.Reason != "breakpoint" {
				t.Fatalf("unexpected snap1 = %+v", snap1)
			}

			// Evaluate local lexical variable inside paused JS stack frame
			ev := ctrl.Eval(ctx, "x * 2")
			if ev.Error != "" || (ev.Value != float64(42) && ev.Value != int64(42)) {
				t.Fatalf("Eval('x * 2') = %+v", ev)
			}

			if err := ctrl.SendCommand(CmdStepOver); err != nil {
				t.Fatal(err)
			}
			var snap2 DebugPauseSnapshot
			select {
			case snap2 = <-pauseCh:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if snap2.Target.Line != 5 {
				t.Fatalf("expected step_over to line 5, got line %d", snap2.Target.Line)
			}

			if err := ctrl.SendCommand(CmdContinue); err != nil {
				t.Fatal(err)
			}
			res := <-doneCh
			if res.err != nil {
				t.Fatalf("RunDebug failed (%s): %v", mode, res.err)
			}
			if !strings.Contains(string(res.out.RawOutput), "SMITH_42") {
				t.Fatalf("unexpected debugged output (%s): %q", mode, string(res.out.RawOutput))
			}
		})
	}
}

func TestMixedLanguageLibraryFilteringAndExtraJSInstaller(t *testing.T) {
	eng := NewEngine(EngineOptions{
		ExtraJSInstaller: func(setGlobal func(name string, val any)) {
			setGlobal("host_math", map[string]any{
				"double": JSFunc(func(args ...any) (any, error) {
					n, ok := args[0].(int64)
					if !ok {
						if f, fok := args[0].(float64); fok {
							n = int64(f)
						} else {
							return nil, errors.New("expected number")
						}
					}
					return n * 2, nil
				}),
			})
		},
	})
	defer func() { _ = eng.Close() }()

	libs := map[string]LibrarySource{
		"std.hl7util": {Name: "std.hl7util", Version: "1.0.0", Language: "lua", Code: "local M = {} return M"},
		"legacy.lua":  {Name: "legacy.lua", Version: "1.0.0", Code: "local M = {} return M"},
		"acme.jsutil": {Name: "acme.jsutil", Version: "1.0.0", Language: "js", Code: "exports.add = function(a, b) {\n  return a + b;\n};"},
	}

	ctx := context.Background()
	jsComp, err := eng.Compile(ctx, Source{
		Name:      "mixed.js",
		Kind:      KindTransformer,
		Language:  LangJS,
		Libraries: libs,
		Code: `function transform(msg, ctx) {
  const u = require("acme.jsutil");
  const total = host_math.double(u.add(3, 4));
  msg.set("PID.5.1", "T" + total);
  return msg;
}`,
	})
	if err != nil {
		t.Fatalf("Compile JS with mixed libraries failed: %v", err)
	}
	defer jsComp.Close()

	msg, _ := hl7v2.Parse([]byte("MSH|^~\\&|A|B|C|D|2026||ADT^A01|1|P|2.5.1\rPID|1||P1||SMITH\r"), hl7v2.ParseOptions{})
	out, err := eng.Run(ctx, jsComp, Input{InboundType: "hl7v2", OutboundType: "hl7v2", Document: msg.AsDocument()})
	if err != nil {
		t.Fatalf("Run JS with mixed libraries failed: %v", err)
	}
	if !strings.Contains(string(out.RawOutput), "T14") {
		t.Fatalf("expected T14 in JS output, got %q", string(out.RawOutput))
	}

	// Lua compilation ignores JS libraries
	luaComp, err := eng.Compile(ctx, Source{
		Name:      "mixed.lua",
		Kind:      KindTransformer,
		Language:  LangLua,
		Libraries: libs,
		Code: `function transform(msg, ctx)
  return msg
end`,
	})
	if err != nil {
		t.Fatalf("Compile Lua with mixed libraries failed: %v", err)
	}
	defer luaComp.Close()

	// ExtraJSInstaller error propagates as JS exception
	badComp, err := eng.Compile(ctx, Source{
		Name:     "bad_host.js",
		Kind:     KindTransformer,
		Language: LangJS,
		Code: `function transform(msg, ctx) {
  host_math.double("not-a-number");
  return msg;
}`,
	})
	if err != nil {
		t.Fatalf("Compile bad_host.js: %v", err)
	}
	defer badComp.Close()
	if _, err := eng.Run(ctx, badComp, Input{InboundType: "hl7v2", OutboundType: "hl7v2", Document: msg.AsDocument()}); err == nil {
		t.Fatal("expected error from host_math.double('not-a-number')")
	}

	// RunDebug with JS script + mixed Lua/JS libraries hits breakpoint inside JS library
	bp := BreakpointTarget{Scope: "library", Role: "acme.jsutil", Line: 2, Enabled: true}
	pauseCh := make(chan DebugPauseSnapshot, 4)
	ctrl := NewDebugController([]BreakpointTarget{bp}, false, func(snap DebugPauseSnapshot) {
		pauseCh <- snap
	})
	doneCh := make(chan error, 1)
	go func() {
		_, dErr := eng.RunDebug(ctx, DebugRunRequest{
			Target: BreakpointTarget{Scope: "node", NodeID: "n1", Role: "transformer", Enabled: true},
			Source: Source{
				Name:      "dbg_mixed.js",
				Kind:      KindTransformer,
				Language:  LangJS,
				Libraries: libs,
				Code: `function transform(msg, ctx) {
  const u = require("acme.jsutil");
  msg.set("PID.5.1", "V" + u.add(10, 5));
  return msg;
}`,
			},
			Input:      Input{InboundType: "hl7v2", OutboundType: "hl7v2", Document: msg.AsDocument()},
			Controller: ctrl,
		})
		doneCh <- dErr
	}()
	select {
	case snap := <-pauseCh:
		if snap.Target.Scope != "library" || snap.Target.Role != "acme.jsutil" || snap.Target.Line != 2 {
			t.Fatalf("unexpected pause snapshot: %+v", snap)
		}
		_ = ctrl.SendCommand(CmdContinue)
	case dErr := <-doneCh:
		t.Fatalf("RunDebug ended before library breakpoint: %v", dErr)
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for JS library breakpoint")
	}
	if dErr := <-doneCh; dErr != nil {
		t.Fatalf("RunDebug failed: %v", dErr)
	}
}
