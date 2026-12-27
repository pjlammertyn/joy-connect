// SPDX-License-Identifier: MPL-2.0

package script

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	jdoc "github.com/pjlammertyn/joy-connect/internal/datatype/json"
	lua "github.com/yuin/gopher-lua"
)

func TestH11SandboxRemovedGlobalsAndRecursiveFreeze(t *testing.T) {
	ctx := context.Background()
	eng := NewEngine(EngineOptions{
		ExtraBaseInstaller: func(L *lua.LState, base *lua.LTable) {
			extra := L.NewTable()
			nested := L.NewTable()
			nested.RawSetString("secret", lua.LString("orig"))
			extra.RawSetString("nested", nested)
			extra.RawSetString("self", extra) // cycle must not infinite-loop
			base.RawSetString("extmod", extra)
		},
	})
	defer func() { _ = eng.Close() }()

	code := `
function transform(msg, ctx)
  assert(getfenv == nil, "getfenv removed")
  assert(setfenv == nil, "setfenv removed")
  assert(gcinfo == nil, "gcinfo removed")
  assert(newproxy == nil, "newproxy removed")
  assert(not pcall(function() extmod.nested.secret = "pwn" end), "nested frozen")
  assert(not pcall(function() rawset(extmod, "x", 1) end), "rawset blocked on frozen")
  assert(not pcall(function() rawset(extmod.nested, "y", 1) end), "rawset blocked on nested frozen")
  assert(not pcall(function() rawset(string, "evil", 1) end), "rawset blocked on stdlib")
  assert(extmod.nested.secret == "orig", "nested intact")
  -- User mutable tables still allow rawset
  local u = {}
  rawset(u, "k", "v")
  assert(u.k == "v", "user rawset works")
  return msg
end`
	comp, err := eng.Compile(ctx, Source{Name: "h11", Kind: KindTransformer, Code: code})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer comp.Close()
	if _, err := eng.Run(ctx, comp, Input{Document: jdoc.New()}); err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Debug VM enforces same removals & recursive freeze
	ctrl := NewDebugController(nil, false, nil)
	if _, err := eng.RunDebug(ctx, DebugRunRequest{
		Target:     BreakpointTarget{Scope: "flow", Role: "transformer", Enabled: true},
		Source:     Source{Name: "h11_dbg", Kind: KindTransformer, Code: code},
		Input:      Input{Document: jdoc.New()},
		Controller: ctrl,
	}); err != nil {
		t.Fatalf("RunDebug: %v", err)
	}
}

func TestH15TimeCheckedAssertionsAndJSTimeParseNilCheck(t *testing.T) {
	ctx := context.Background()
	eng := NewEngine(EngineOptions{})
	defer func() { _ = eng.Close() }()

	luaCode := `
function transform(msg, ctx)
  local t = time.now()
  assert(not pcall(function() t.unix(msg) end), "unix wrong userdata")
  assert(not pcall(function() t.unix_ms(msg) end), "unix_ms wrong userdata")
  assert(not pcall(function() t.add(msg, 1) end), "add wrong userdata")
  assert(not pcall(function() t.date(msg) end), "date wrong userdata")
  return msg
end`
	comp, err := eng.Compile(ctx, Source{Name: "h15_lua", Kind: KindTransformer, Code: luaCode})
	if err != nil {
		t.Fatalf("Compile lua: %v", err)
	}
	if _, err := eng.Run(ctx, comp, Input{Document: jdoc.New()}); err != nil {
		t.Fatalf("Run lua: %v", err)
	}

	jsCode := `
function transform(msg, ctx) {
  var t = time.parse("2025-01-02", "2006-01-02", {});
  if (!t || t.date() !== "2025-01-02") { throw new Error("time.parse fallback failed"); }
  return msg;
}`
	jComp, err := eng.Compile(ctx, Source{Name: "h15_js", Kind: KindTransformer, Language: LangJS, Code: jsCode})
	if err != nil {
		t.Fatalf("Compile js: %v", err)
	}
	if _, err := eng.Run(ctx, jComp, Input{Document: jdoc.New()}); err != nil {
		t.Fatalf("Run js: %v", err)
	}
}

func TestH16JSSandboxConstructorsAndJSONDepth(t *testing.T) {
	ctx := context.Background()
	eng := NewEngine(EngineOptions{Limits: Limits{MaxJSONDepth: 4, Timeout: time.Second}})
	defer func() { _ = eng.Close() }()

	code := `
function transform(msg, ctx) {
  function mustThrow(name, fn) {
    try { fn(); } catch (e) { return; }
    throw new Error("expected throw: " + name);
  }
  mustThrow("Function.constructor", function() { return (function(){}).constructor("return 1")(); });
  mustThrow("GeneratorFunction.constructor", function() { return (function*(){}).constructor("return 1")(); });
  mustThrow("AsyncFunction.constructor", function() { return (async function(){}).constructor("return 1")(); });
  mustThrow("json.decode depth", function() { return json.decode('{"a":{"b":{"c":{"d":{"e":1}}}}}'); });
  var ok = json.decode('{"a":{"b":1}}');
  if (ok.a.b !== 1) { throw new Error("valid json.decode failed"); }
  return msg;
}`
	comp, err := eng.Compile(ctx, Source{Name: "h16", Kind: KindTransformer, Language: LangJS, Code: code})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if _, err := eng.Run(ctx, comp, Input{Document: jdoc.New()}); err != nil {
		t.Fatalf("Run: %v", err)
	}
}

func TestM12AndM13SubprocFrameCapWasmDisableGlobalAndLuaReDoS(t *testing.T) {
	// M-13 ReDoS patterns rejected while legitimate patterns pass
	for _, bad := range []string{"(a*)*b", "a*a*", ".*.*", ".-a.-a.-a", ".+.+"} {
		if !hasNestedLuaQuantifier(bad) {
			t.Errorf("expected pattern %q flagged as catastrophic", bad)
		}
	}
	for _, good := range []string{"%d+", "^(%a+)%s+(%d+)$", "(%a+)%s+(%d+)%s+(%a+)", "a%-b%-c%-d"} {
		if hasNestedLuaQuantifier(good) {
			t.Errorf("unexpected false positive for benign pattern %q", good)
		}
	}

	// M-12 WASM handleHostMapCall refuses global when disableGlobal is true
	gm := NewSharedMap(1024, 256)
	_ = gm.Set("secret", "nope")
	inv := newWasmInvocation(context.Background(), Input{GlobalMap: gm, DisableGlobalMap: true}, nil)
	resp := handleHostMapCall(inv, WireHostCallReq{Scope: "global", Op: "get", Key: "secret"})
	if resp.Error == "" || resp.Found {
		t.Fatalf("expected global_map access refused, got %+v", resp)
	}

	// M-12 readSubprocFrame rejects oversized frame
	huge := bytes.NewReader([]byte(strings.Repeat("a", maxSubprocFrameBytes+16) + "\n"))
	if _, err := readSubprocFrame(bufio.NewReaderSize(huge, 4096)); err == nil {
		t.Fatal("expected oversized subprocess frame error")
	}
}
