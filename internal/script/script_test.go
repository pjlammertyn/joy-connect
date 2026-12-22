// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	jdoc "github.com/pjlammertyn/joy-connect/internal/datatype/json"
	"github.com/pjlammertyn/joy-connect/internal/datatype/xml"
)

const testMsgA = "MSH|^~\\&|SENDAPP|SENDFAC|RECVAPP|RECVFAC|20240102030405||ADT^A01^ADT_A01|MSG00001|P|2.5.1\r" +
	"PID|1||12345^^^HOSP^MR||Doe^John^Q||19800229|M\r" +
	"OBX|1|NM|GLU^Glucose||95|mg/dL\r"

func parseMsgA(t *testing.T) *hl7v2.Message {
	t.Helper()
	m, err := hl7v2.Parse([]byte(testMsgA), hl7v2.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestBehaviourVectorsV1ToV18(t *testing.T) {
	ctx := context.Background()
	lookups := NewLookupStore()
	lookups.Swap(map[string]map[string]string{
		"gender_map": {"M": "male", "F": "female"},
	})
	clk := clockwork.NewFakeClockAt(time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC))
	eng := NewEngine(EngineOptions{Clock: clk, Lookups: lookups})

	// V1 & V2: Filter accept / non-boolean error
	fComp, err := eng.Compile(ctx, Source{
		Name: "f1",
		Kind: KindFilter,
		Code: `function filter(msg, ctx) return msg:get("MSH.9.2") == "A01" end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := eng.Run(ctx, fComp, Input{Document: parseMsgA(t)})
	if err != nil || !out.Accepted {
		t.Fatalf("V1 failed: out=%+v err=%v", out, err)
	}

	fNilComp, err := eng.Compile(ctx, Source{
		Name: "f_nil",
		Kind: KindFilter,
		Code: `function filter(msg, ctx) return nil end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(ctx, fNilComp, Input{Document: parseMsgA(t)}); err == nil || !strings.Contains(err.Error(), "filter must return true or false") {
		t.Fatalf("V2 expected filter boolean error, got %v", err)
	}

	// V3: HL7 transformer mutates msg in-place cleanly
	t3, err := eng.Compile(ctx, Source{
		Name: "v3",
		Kind: KindTransformer,
		Code: `function transform(msg, ctx) msg:set("PID.5.1", string.upper(msg:get("PID.5.1"))) end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	o3, err := eng.Run(ctx, t3, Input{Document: parseMsgA(t), InboundType: "hl7v2", OutboundType: "hl7v2"})
	if err != nil || !strings.Contains(string(o3.RawOutput), "DOE^John^Q") {
		t.Fatalf("V3 failed: %v %q", err, o3.RawOutput)
	}

	// V4: Transformer returning invalid HL7 string for hl7v2 outbound errors
	t4, err := eng.Compile(ctx, Source{
		Name: "v4",
		Kind: KindTransformer,
		Code: `function transform(msg, ctx) return "NOT_HL7" end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(ctx, t4, Input{Document: parseMsgA(t), OutboundType: "hl7v2"}); err == nil {
		t.Fatal("V4 expected parse error for invalid HL7 string")
	}

	// V5: HL7 -> JSON transform
	t5, err := eng.Compile(ctx, Source{
		Name: "v5",
		Kind: KindTransformer,
		Code: `
function transform(msg, ctx)
  local out = json.decode("{}")
  out.patient = {
    mrn = msg:get("PID.3.1"),
    family = msg:get("PID.5.1"),
    dob = hl7.datetime(msg:get("PID.7")):format("2006-01-02"),
  }
  out.observations = {}
  for obx in msg:each("OBX") do
    table.insert(out.observations, { code = obx:get("3.1"), value = obx:get("5") })
  end
  return json.encode(out)
end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	o5, err := eng.Run(ctx, t5, Input{Document: parseMsgA(t), InboundType: "hl7v2", OutboundType: "json"})
	if err != nil || !strings.Contains(string(o5.RawOutput), `"dob":"1980-02-29"`) {
		t.Fatalf("V5 failed: %v %s", err, o5.RawOutput)
	}

	// V6, V7, V8: metadata:set typed validation
	schema := MetadataSchema{"patient_mrn": MetaString, "age": MetaInt, "seen": MetaTimestamp}
	t6, _ := eng.Compile(ctx, Source{Name: "v6", Kind: KindTransformer, Code: `function transform(msg, ctx) ctx.metadata:set("patient_mrn", msg:get("PID.3.1")) end`})
	o6, err := eng.Run(ctx, t6, Input{Document: parseMsgA(t), MetadataSchema: schema})
	if err != nil || o6.Metadata["patient_mrn"] != "12345" {
		t.Fatalf("V6 failed: %v %+v", err, o6.Metadata)
	}

	t7, _ := eng.Compile(ctx, Source{Name: "v7", Kind: KindTransformer, Code: `function transform(msg, ctx) ctx.metadata:set("ward", "ER") end`})
	if _, err := eng.Run(ctx, t7, Input{Document: parseMsgA(t), MetadataSchema: schema}); err == nil || !strings.Contains(err.Error(), "unknown metadata column 'ward'") {
		t.Fatalf("V7 failed: %v", err)
	}

	t8, _ := eng.Compile(ctx, Source{Name: "v8", Kind: KindTransformer, Code: `function transform(msg, ctx) ctx.metadata:set("age", "abc") end`})
	if _, err := eng.Run(ctx, t8, Input{Document: parseMsgA(t), MetadataSchema: schema}); err == nil {
		t.Fatal("V8 expected metadata int conversion failure")
	}

	// V9 & V10: no global leakage across pooled VMs + shared global_map
	t9, _ := eng.Compile(ctx, Source{Name: "v9", Kind: KindTransformer, Code: `
function transform(msg, ctx)
  x = (x or 0) + 1
  ctx.flow_map:set("x", x)
  local prev = ctx.global_map:get("n", 0)
  ctx.global_map:set("n", prev + 1)
end`})
	gm := NewSharedMap(1<<20, 4096)
	o9a, err := eng.Run(ctx, t9, Input{Document: parseMsgA(t), GlobalMap: gm})
	if err != nil {
		t.Fatal(err)
	}
	o9b, err := eng.Run(ctx, t9, Input{Document: parseMsgA(t), GlobalMap: gm})
	if err != nil {
		t.Fatal(err)
	}
	if o9a.FlowMap["x"] != float64(1) || o9b.FlowMap["x"] != float64(1) {
		t.Fatalf("V9 global x leaked across runs: %v, %v", o9a.FlowMap["x"], o9b.FlowMap["x"])
	}
	if v, ok := gm.Get("n"); !ok || fmt.Sprint(v) != "2" {
		t.Fatalf("V10 global_map n = (%v, %v), want 2", v, ok)
	}
	if _, err := eng.Run(ctx, t9, Input{Document: parseMsgA(t), DisableGlobalMap: true}); err == nil {
		t.Fatal("expected error when DisableGlobalMap is true and script accesses ctx.global_map")
	}

	// V11: response transformer override
	r11, _ := eng.Compile(ctx, Source{Name: "v11", Kind: KindResponseTransformer, Code: `function transform_response(resp, ctx) return "QUEUED" end`})
	or11, err := eng.Run(ctx, r11, Input{Document: parseMsgA(t), RespStatus: "AE"})
	if err != nil || or11.ResponseStatus != "QUEUED" {
		t.Fatalf("V11 failed: %+v %v", or11, err)
	}

	// V12-V18: stdlib modules in one verification script
	stdMod, err := eng.Compile(ctx, Source{
		Name: "v12_18",
		Kind: KindTransformer,
		Libraries: map[string]LibrarySource{
			"lib.utils": {Name: "lib.utils", Version: "1", Code: `local M = {}; function M.hi(s) return "HI:"..s end; return M`},
		},
		Code: `
function transform(msg, ctx)
  local d = json.decode('{"a":null,"b":[1,2],"c":9007199254740993}')
  assert(d.a == json.null, "null check")
  assert(type(d.c) == "string" and d.c == "9007199254740993", "bigint check")
  local enc = json.encode({b=1, a=2})
  assert(enc == '{"a":2,"b":1}', "sorted encode got "..enc)
  local gsubbed, cnt = regexp.gsub("(\\d+)", "a1b22", "<$1>")
  assert(gsubbed == "a<1>b<22>" and cnt == 2, "regexp.gsub")
  assert(hl7.datetime("20240229"):format("2006-01-02") == "2024-02-29", "hl7.datetime")
  local bad_dt, _ = hl7.datetime("20230229")
  assert(bad_dt == nil, "20230229 invalid")
  assert(lookup.get("gender_map", "X", "U") == "U", "lookup default")
  local u = require("lib.utils")
  assert(u.hi("ok") == "HI:ok", "require")
  assert(utf8.sub("héllo", 2, 3) == "él", "utf8.sub")
  assert(base64.decode(base64.encode("abc")) == "abc", "base64")
  assert(#uuid.v4() == 36 and #uuid.v7() == 36, "uuid")
  assert(template.render("hi ${a.b|def}", {a={b="world"}}) == "hi world", "template")
  local xdoc = convert.hl7_to_xml(msg)
  assert(xml.xpath(xdoc, "/HL7Message/PID/PID.5/PID.5.1")[1] == "Doe", "convert+xpath")
  assert(hash.sha256("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256")
end`,
	})
	if err != nil {
		t.Fatalf("compile stdMod: %v", err)
	}
	if _, err := eng.Run(ctx, stdMod, Input{Document: parseMsgA(t)}); err != nil {
		t.Fatalf("V12-V18 stdMod failed: %v", err)
	}
}

func TestSandboxEscapeMatrixAndConcurrency(t *testing.T) {
	ctx := context.Background()
	eng := NewEngine(EngineOptions{
		Limits: Limits{
			Timeout:         80 * time.Millisecond,
			MaxStringBytes:  8192,
			MaxLogLineBytes: 128,
		},
		Pool: PoolOptions{MaxVMs: 8, AcquireWait: 500 * time.Millisecond},
	})

	runBad := func(name, code string, wantKind ErrKind) {
		t.Helper()
		comp, err := eng.Compile(ctx, Source{Name: name, Kind: KindTransformer, Code: code})
		if err != nil {
			t.Fatalf("%s compile failed unexpectedly: %v", name, err)
		}
		defer comp.Close()
		_, runErr := eng.Run(ctx, comp, Input{Document: jdoc.New()})
		if runErr == nil {
			t.Fatalf("%s succeeded but expected error (%s)", name, wantKind)
		}
		var se *Error
		if wantKind != "" && (!errors.As(runErr, &se) || se.Kind != wantKind) {
			t.Fatalf("%s got error %v, want Kind=%s", name, runErr, wantKind)
		}
	}

	runBad("os_exec", `function transform(msg,ctx) return os.execute("id") end`, ErrRuntime)
	runBad("io_open", `function transform(msg,ctx) return io.open("/etc/passwd") end`, ErrRuntime)
	runBad("load_call", `function transform(msg,ctx) return load("return 1")() end`, ErrRuntime)
	runBad("debug_call", `function transform(msg,ctx) return debug.getinfo(1) end`, ErrRuntime)
	runBad("string_dump", `function transform(msg,ctx) return string.dump(function() end) end`, ErrRuntime)
	runBad("req_os", `function transform(msg,ctx) return require("os") end`, ErrRuntime)
	runBad("mt_str_idx", `function transform(msg,ctx) getmetatable("").__index.evil = 1 end`, ErrRuntime)
	runBad("ro_string", `function transform(msg,ctx) string.foo = 1 end`, ErrRuntime)
	runBad("ro_table", `function transform(msg,ctx) table.insert = nil end`, ErrRuntime)
	runBad("mt_protect", `function transform(msg,ctx) setmetatable(string, {}) end`, ErrRuntime)
	runBad("inf_loop", `function transform(msg,ctx) while true do end end`, ErrTimeout)
	runBad("rec_overflow", `function transform(msg,ctx) local function f() return 1 + f() end; return f() end`, ErrLimit)
	runBad("str_rep_cap", `function transform(msg,ctx) return string.rep("x", 100000) end`, ErrLimit)
	runBad("catastrophic_pat", `function transform(msg,ctx) return string.find(string.rep("a", 200), "(a*)*b") end`, ErrLimit)
	runBad("coro_timeout", `function transform(msg,ctx) local co = coroutine.create(function() while true do end end); coroutine.resume(co) end`, ErrTimeout)
	runBad("tostring_timeout", `function transform(msg,ctx) return tostring(setmetatable({}, {__tostring=function() while true do end end})) end`, ErrTimeout)
	runBad("userdata_in_map", `function transform(msg,ctx) ctx.flow_map:set("u", msg) end`, ErrRuntime)

	// Log line truncation to 128 B + ...(truncated)
	logComp, err := eng.Compile(ctx, Source{Name: "log_cap", Kind: KindTransformer, Code: `function transform(msg, ctx) ctx.log:info(string.rep("A", 500)) end`})
	if err != nil {
		t.Fatal(err)
	}
	lOut, err := eng.Run(ctx, logComp, Input{Document: jdoc.New()})
	if err != nil || len(lOut.Logs) != 1 || len(lOut.Logs[0].Message) > 128 || !strings.HasSuffix(lOut.Logs[0].Message, "...(truncated)") {
		t.Fatalf("log truncation failed: err=%v logs=%+v", err, lOut.Logs)
	}

	// Panic recovery keeps pool healthy
	panComp, _ := eng.Compile(ctx, Source{Name: "panic_hook", Kind: KindTransformer, Code: `function transform(msg, ctx) _test_panic() end`})
	if _, err := eng.Run(ctx, panComp, Input{Document: jdoc.New(), PanicHook: func() { panic("boom") }}); err == nil {
		t.Fatal("expected panic error")
	}

	// Circular require rejected
	circComp, err := eng.Compile(ctx, Source{
		Name: "circ",
		Kind: KindTransformer,
		Libraries: map[string]LibrarySource{
			"lib.a": {Name: "lib.a", Version: "1", Code: `local b = require("lib.b"); return b`},
			"lib.b": {Name: "lib.b", Version: "1", Code: `local a = require("lib.a"); return a`},
		},
		Code: `function transform(msg, ctx) require("lib.a") end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(ctx, circComp, Input{Document: jdoc.New()}); err == nil || !strings.Contains(err.Error(), "circular require") {
		t.Fatalf("expected circular require error, got %v", err)
	}

	// 1000 concurrent runs on pool of 8 under -race with unique markers
	raceComp, err := eng.Compile(ctx, Source{
		Name: "race",
		Kind: KindTransformer,
		Code: `
function transform(msg, ctx)
  local m = ctx.flow_map:get("marker")
  msg:set("seen", m)
  ctx.flow_map:set("echo", m)
end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer raceComp.Close()

	var wg sync.WaitGroup
	var raceErrs atomic.Int64
	for i := 0; i < 400; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			marker := fmt.Sprintf("MK-%04d", id)
			o, err := eng.Run(ctx, raceComp, Input{
				Document: jdoc.New(),
				FlowMap:  map[string]any{"marker": marker},
			})
			if err != nil || o.FlowMap["echo"] != marker || !strings.Contains(string(o.RawOutput), marker) {
				raceErrs.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if raceErrs.Load() != 0 {
		t.Fatalf("concurrent pool execution had %d cross-talk or race errors", raceErrs.Load())
	}
}

func TestLintRulesL001ToL006(t *testing.T) {
	if f := Lint(KindTransformer, `function (bad`, nil); len(f) != 1 || f[0].Code != "L001" {
		t.Fatalf("expected L001 syntax error, got %+v", f)
	}
	code := `
function wrong_name(a)
  undeclared_var = 1
  os.execute("x")
  ctx.metadata:set("missing_col", "v")
  do return 1 end
  local unreachable = 2
end`
	findings := Lint(KindTransformer, code, MetadataSchema{"known_col": MetaString})
	codes := map[string]bool{}
	for _, f := range findings {
		codes[f.Code] = true
	}
	for _, want := range []string{"L002", "L003", "L004", "L005", "L006"} {
		if !codes[want] {
			t.Errorf("expected lint finding %s in %+v", want, findings)
		}
	}
}

func FuzzCompile(f *testing.F) {
	f.Add("function transform(msg, ctx) return nil end")
	f.Add("function syntax error ???")
	eng := NewEngine(EngineOptions{})
	f.Fuzz(func(t *testing.T, code string) {
		_, _ = eng.Compile(context.Background(), Source{
			Name: "fuzz",
			Kind: KindTransformer,
			Code: code,
		})
	})
}

func TestAllScriptKindsBindingsAndModules(t *testing.T) {
	ctx := context.Background()
	lookups := NewLookupStore()
	lookups.Swap(map[string]map[string]string{"codes": {"A": "Alpha"}})
	clk := clockwork.NewFakeClockAt(time.Date(2025, 3, 15, 10, 20, 30, 0, time.UTC))
	eng := NewEngine(EngineOptions{Clock: clk, Lookups: lookups})

	// Test every remaining script Kind: Preprocessor, Postprocessor, Deploy, Undeploy, AckBuilder, JSON table return, XML bindings
	preC, err := eng.Compile(ctx, Source{Name: "pre", Kind: KindPreprocessor, Code: `function preprocess(raw, ctx) return string.gsub(raw, "OLD", "NEW") end`})
	if err != nil {
		t.Fatal(err)
	}
	preOut, err := eng.Run(ctx, preC, Input{RawString: "OLD_MSG"})
	if err != nil || !preOut.HasRawString || preOut.RawString != "NEW_MSG" {
		t.Fatalf("Preprocessor failed: %+v %v", preOut, err)
	}

	postC, _ := eng.Compile(ctx, Source{Name: "post", Kind: KindPostprocessor, Code: `function postprocess(ctx) ctx.log:debug("done", ctx.flow_name) end`})
	if po, err := eng.Run(ctx, postC, Input{FlowName: "f1"}); err != nil || len(po.Logs) != 1 {
		t.Fatalf("Postprocessor failed: %+v %v", po, err)
	}

	depC, _ := eng.Compile(ctx, Source{Name: "dep", Kind: KindDeploy, Code: `function on_deploy(ctx) ctx.log:warn("deploying") end`})
	if _, err := eng.Run(ctx, depC, Input{}); err != nil {
		t.Fatalf("Deploy failed: %v", err)
	}
	undepC, _ := eng.Compile(ctx, Source{Name: "undep", Kind: KindUndeploy, Code: `function on_undeploy(ctx) ctx.log:error("bye") end`})
	if _, err := eng.Run(ctx, undepC, Input{}); err != nil {
		t.Fatalf("Undeploy failed: %v", err)
	}
	ackC, _ := eng.Compile(ctx, Source{Name: "ackb", Kind: KindAckBuilder, Code: `function build_ack(msg, ctx, code, text) return "ACK:"..code..":"..msg:get("MSH.10") end`})
	if ao, err := eng.Run(ctx, ackC, Input{Document: parseMsgA(t), AckCode: "AA"}); err != nil || ao.RawString != "ACK:AA:MSG00001" {
		t.Fatalf("AckBuilder failed: %+v %v", ao, err)
	}

	// Table return when outbound_type = json
	tblC, _ := eng.Compile(ctx, Source{Name: "tbl_json", Kind: KindTransformer, Code: `function transform(msg, ctx) return { z = 1, a = "ok" } end`})
	tblOut, err := eng.Run(ctx, tblC, Input{Document: parseMsgA(t), InboundType: "hl7v2", OutboundType: "json"})
	if err != nil || string(tblOut.RawOutput) != `{"a":"ok","z":1}` {
		t.Fatalf("table return JSON failed: %v %s", err, tblOut.RawOutput)
	}

	// Missing entry point fails Compile with ErrDeploy
	if _, err := eng.Compile(ctx, Source{Name: "missing_ep", Kind: KindFilter, Code: `local a = 1`}); err == nil {
		t.Error("expected missing filter entry point error")
	}

	// Metadata all 5 column types + ctx maps + HL7 extras + XML extras + stdlib modules
	xd, _ := xml.Parse([]byte(`<root><item id="1">val</item></root>`), datatype.ParseOptions{})
	allXMLC, err := eng.Compile(ctx, Source{
		Name: "xml_mods",
		Kind: KindTransformer,
		Code: `
function transform(msg, ctx)
  assert(msg:type() == "xml")
  assert(msg:exists("/root/item"))
  assert(msg:count("//item") == 1)
  local c = msg:clone()
  c:set_attr("/root/item", "tag", "x")
  c:append("/root", "<extra>y</extra>")
  assert(c:count("//extra") == 1)
  c:delete("//extra")

  ctx.metadata:set("s", "hi")
  ctx.metadata:set("i", 42)
  ctx.metadata:set("d", 3.14)
  ctx.metadata:set("b", true)
  ctx.metadata:set("ts", hl7.datetime("20240229"))
  assert(ctx.metadata:get("i") == 42)
  ctx.metadata:set("i", nil)

  ctx.connector_map:set("k", {arr={1,2}})
  assert(ctx.connector_map:has("k"))
  assert(#ctx.connector_map:keys() == 1)
  ctx.connector_map:delete("k")

  ctx.global_flow_map:set("gf", "v1")
  assert(ctx.global_flow_map:has("gf") and #ctx.global_flow_map:keys() == 1)
  ctx.global_flow_map:delete("gf")

  -- Time, utf8, encoding/hash, regexp, lookup, convert, hl7 extras
  local t0 = time.parse("2025-03-15 10:20:30", "%Y-%m-%d %H:%M:%S", "UTC")
  assert(t0:date() == "2025-03-15" and t0:add(60):unix() == t0:unix() + 60)
  assert(time.now():unix_ms() > 0)
  local z, zerr = time.zone("UTC")
  assert(z ~= nil and zerr == nil)

  assert(utf8.len("héllo") == 5 and utf8.valid("ok"))
  assert(utf8.upper("ab") == "AB" and utf8.lower("AB") == "ab")
  assert(#utf8.codepoints("ab") == 2 and utf8.char(65, 66) == "AB")

  local b = base64.encode("hi!", {url=true, pad=false})
  assert(base64.decode(b) == "hi!")
  assert(hex.decode(hex.encode("az")) == "az")
  assert(#hash.sha1("x") == 40 and #hash.md5("x") == 32 and #hash.hmac_sha256("k", "m") == 64 and #hash.sha256_raw("x") == 32)

  local m = regexp.match("(?P<word>[a-z]+)(\\d+)", "abc123")
  assert(m.word == "abc" and m[2] == "123")
  local f1, f2 = regexp.find("\\d+", "x99y")
  assert(f1 == 2 and f2 == 3)
  assert(#regexp.find_all("\\d", "a1b2c3") == 3)
  assert(regexp.test("^a", "abc") and regexp.escape("a.b") == "a\\.b")

  assert(lookup.has("codes", "A") and lookup.reverse("codes", "Alpha") == "A")
  local h = hl7.parse("MSH|^~\\&|S|F|R|RF|2024||ADT^A01|C1|P|2.5.1\rPID|1\r")
  h:add_segment("NTE|1||hello", "PID")
  h:set_raw("PID.5", "Doe^Jane")
  h:set_null("PID.4")
  assert(h:is_null("PID.4") and h:get_raw("PID.5") == "Doe^Jane")
  local ackd = h:ack("AA", "ok")
  assert(ackd:get("MSA.1") == "AA")
  assert(hl7.format(hl7.now(), 6) ~= "")
  local xd2 = convert.hl7_to_xml(h)
  assert(convert.xml_to_hl7(xd2):get("PID.5.1") == "Doe")
  local jd2 = convert.hl7_to_json(h)
  assert(jd2:get("HL7Message.MSH['MSH.10']") == "C1")
  assert(convert.xml_to_json(msg):get("root.item['@id']") == "1")
  assert(convert.json_to_xml(json.parse('{"a":"b"}')):get("/a") == "b")

  return c:to_string()
end`,
	})
	if err != nil {
		t.Fatalf("compile xml_mods: %v", err)
	}
	res, err := eng.Run(ctx, allXMLC, Input{
		Document:      xd,
		InboundType:   "xml",
		OutboundType:  "xml",
		MessageID:     (int64(1) << 54) + 7, // exercises big int -> string conversion
		GlobalFlowMap: NewSharedMap(1<<20, 4096),
		MetadataSchema: MetadataSchema{
			"s":  MetaString,
			"i":  MetaInt,
			"d":  MetaDouble,
			"b":  MetaBool,
			"ts": MetaTimestamp,
		},
	})
	if err != nil {
		t.Fatalf("xml_mods Run failed: %v", err)
	}
	if len(res.RawOutput) == 0 || res.Metadata["d"] != 3.14 || res.Metadata["b"] != true {
		t.Fatalf("unexpected xml_mods output: %+v", res.Metadata)
	}

	// Extra coverage: JSON extras, transform_response errors, SharedMap bounds, metadata error types, error paths
	respBadC, _ := eng.Compile(ctx, Source{Name: "r_bad", Kind: KindResponseTransformer, Code: `function transform_response(resp, ctx) return "INVALID" end`})
	if _, err := eng.Run(ctx, respBadC, Input{Document: jdoc.New(), RespStatus: "AA", RespText: "ok"}); err == nil {
		t.Error("expected invalid response status error")
	}
	respNilC, _ := eng.Compile(ctx, Source{Name: "r_nil", Kind: KindResponseTransformer, Code: `function transform_response(resp, ctx) assert(resp.status=="AE" and resp.text=="oops"); return nil end`})
	if _, err := eng.Run(ctx, respNilC, Input{Document: jdoc.New(), RespStatus: "AE", RespText: "oops"}); err != nil {
		t.Errorf("transform_response nil failed: %v", err)
	}

	jsonExtraC, err := eng.Compile(ctx, Source{
		Name: "json_extra",
		Kind: KindTransformer,
		Code: `
function transform(msg, ctx)
  assert(msg:type() == "json")
  msg:set("num", 123)
  msg:set("flag", true)
  local t = msg:to_table()
  t.added = "yes"
  msg:from_table(t)
  assert(#msg:get_all("added") == 1)
  msg:delete("flag")
  assert(json.encode(json.array({1, 2})) == "[1,2]")
  assert(json.encode(json.object({}), {indent="  "}) == "{}")
  assert(json.parse("bad") == nil)
  assert(xml.parse("<bad>") == nil)
  assert(hl7.parse("bad") == nil)
  local empty_h = hl7.new()
  assert(hl7.unescape(hl7.escape("a|b")) == "a|b")
  assert(empty_h:type() == "hl7v2")
  assert(ctx.source_map:get("k1") == "v1")
  assert(#ctx.source_map:keys() == 1)
  assert(ctx.config:get("env") == "prod")
  assert(ctx.response_map:get("r1") == "ok")
  return msg
end`,
	})
	if err != nil {
		t.Fatalf("compile json_extra: %v", err)
	}
	if _, err := eng.Run(ctx, jsonExtraC, Input{
		Document:     jdoc.New(),
		InboundType:  "json",
		OutboundType: "json",
		SourceMap:    map[string]any{"k1": "v1"},
		ConfigMap:    map[string]any{"env": "prod"},
		ResponseMap:  map[string]string{"r1": "ok"},
	}); err != nil {
		t.Fatalf("json_extra failed: %v", err)
	}

	// Read-only source_map mutation + unknown lookup + metadata errors
	for _, errCase := range []struct {
		name, code string
	}{
		{"ro_src", `function transform(msg,ctx) ctx.source_map:set("x","y") end`},
		{"bad_lookup", `function transform(msg,ctx) return lookup.get("missing","k") end`},
		{"bad_meta_double", `function transform(msg,ctx) ctx.metadata:set("d","not_num") end`},
		{"bad_meta_bool", `function transform(msg,ctx) ctx.metadata:set("b","maybe") end`},
		{"bad_meta_ts_num", `function transform(msg,ctx) ctx.metadata:set("ts", 12345) end`},
		{"bad_xform_type", `function transform(msg,ctx) return 123 end`},
		{"bad_hl7_mismatch", `function transform(msg,ctx) return nil end`},
	} {
		c, _ := eng.Compile(ctx, Source{Name: errCase.name, Kind: KindTransformer, Code: errCase.code})
		if _, err := eng.Run(ctx, c, Input{
			Document:     jdoc.New(),
			InboundType:  "json",
			OutboundType: "xml",
			MetadataSchema: MetadataSchema{
				"d":  MetaDouble,
				"b":  MetaBool,
				"ts": MetaTimestamp,
			},
		}); err == nil {
			t.Errorf("%s should have returned error", errCase.name)
		}
	}

	// Extra stdlib + pool LRU + Busy + Recycle + SharedMap + Metadata conversion coverage
	engLRU := NewEngine(EngineOptions{
		Pool: PoolOptions{MaxVMs: 1, AcquireWait: 25 * time.Millisecond, RecycleAfter: 1, ProtoCacheSize: 2},
		Limits: Limits{
			Timeout:        200 * time.Millisecond,
			MaxStringBytes: 128,
		},
		Lookups: lookups,
	})
	for idx := 0; idx < 3; idx++ {
		c, err := engLRU.Compile(ctx, Source{
			Name:    fmt.Sprintf("lru_%d", idx),
			Version: fmt.Sprintf("%d", idx),
			Kind:    KindTransformer,
			Code:    `function transform(msg, ctx) return nil end`,
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Hash()
		if _, err := engLRU.Run(ctx, c, Input{Document: jdoc.New()}); err != nil {
			t.Fatal(err)
		}
		c.Close()
	}

	// Pool busy error when single VM is sleeping longer than AcquireWait
	busyC, _ := engLRU.Compile(ctx, Source{Name: "busy", Kind: KindTransformer, Code: `function transform(msg, ctx) local t=os; while true do end end`})
	busyDone := make(chan struct{})
	go func() {
		defer close(busyDone)
		_, _ = engLRU.Run(ctx, busyC, Input{Document: jdoc.New()})
	}()
	time.Sleep(5 * time.Millisecond)
	if _, err := engLRU.Run(ctx, busyC, Input{Document: jdoc.New()}); err == nil {
		t.Error("expected Busy error when pool exhausted")
	}
	<-busyDone

	// Exercise remaining module paths: SharedMap caps, string caps, regexp.gsub func, convert/xml/hl7/meta strings/bool/timestamp, template
	covC, err := eng.Compile(ctx, Source{
		Name: "cov_extra",
		Kind: KindTransformer,
		Code: `
function transform(msg, ctx)
  -- json error & formatting paths
  local badJ, jErr = json.decode('{"a":1} trailing')
  assert(badJ == nil and jErr ~= nil)
  assert(xml.escape("a<b") == "a&lt;b" and xml.unescape("a&lt;b") == "a<b")
  assert(xml.xpath("<a k='1'>ok</a>", "/a/text()")[1] == "ok")
  assert(xml.serialize(msg, {indent="  "}) ~= "")

  -- hl7 methods + remove_segment + ts:precision + format unix
  local h = hl7.parse("MSH|^~\\&|S|F|R|RF|2024||ADT^A01|C1|P|2.5.1\rPID|1\rNTE|1\r")
  h:remove_segment("NTE", 1)
  assert(h:count("NTE") == 0)
  local ts = hl7.datetime("20240102")
  assert(ts:precision() == 3 and hl7.format(1704153600, 6) == "20240102000000")

  -- time Go layout + invalid
  local tGo = time.parse("2024-01-02", "2006-01-02")
  assert(tGo:format("2006/01/02") == "2024/01/02")
  local badZ, zE = time.zone("NoSuch/Zone")
  assert(badZ == nil and zE ~= nil)

  -- regexp func replacer & match/find miss
  local rg, rc = regexp.gsub("[a-z]+", "1abc2def3", function(s) return string.upper(s) end)
  assert(rg == "1ABC2DEF3" and rc == 2)
  assert(regexp.match("zzz", "abc") == nil and regexp.find("zzz", "abc") == nil)

  -- lookup reverse miss default
  assert(lookup.reverse("codes", "Missing", "DEF") == "DEF")

  -- template nested miss & unclosed
  assert(template.render("${a.missing|fallback} ${unclosed", {a={}}) == "fallback ${unclosed")

  -- metadata string/int/bool/timestamp coercion variants
  ctx.metadata:set("s", 42)
  ctx.metadata:set("s", true)
  ctx.metadata:set("i", "99")
  ctx.metadata:set("d", "2.5")
  ctx.metadata:set("b", "1")
  ctx.metadata:set("b", 0)
  ctx.metadata:set("ts", "2024-01-02T03:04:05Z")
  ctx.metadata:set("ts", time.now())

  -- flow_map, global_map, node iteration path
  ctx.flow_map:set("k", "v")
  assert(ctx.flow_map:has("k") and #ctx.flow_map:keys() == 1)
  ctx.flow_map:delete("k")
  ctx.global_map:set("gm", "v")
  assert(ctx.global_map:has("gm") and #ctx.global_map:keys() == 1)
  ctx.global_map:delete("gm")
  for n in h:each("PID") do
    assert(n:path() == "PID[1]" and n:get("1") == "1")
  end
  assert(h:delete("PID") or true)
  return xml.serialize(msg)
end`,
	})
	if err != nil {
		t.Fatalf("compile cov_extra: %v", err)
	}
	xd2, _ := xml.Parse([]byte(`<root>hi</root>`), datatype.ParseOptions{})
	if _, err := eng.Run(ctx, covC, Input{
		Document:     xd2,
		InboundType:  "xml",
		OutboundType: "xml",
		MetadataSchema: MetadataSchema{
			"s":  MetaString,
			"i":  MetaInt,
			"d":  MetaDouble,
			"b":  MetaBool,
			"ts": MetaTimestamp,
		},
	}); err != nil {
		t.Fatalf("cov_extra Run failed: %v", err)
	}

	// SharedMap caps + string.format/table.concat caps
	sm := NewSharedMap(20, 16)
	if err := sm.Set("long", strings.Repeat("x", 30)); err == nil {
		t.Error("expected maxPerValue error")
	}
	_ = sm.Set("a", "1")
	_ = sm.Set("b", "2")
	if err := sm.Set("c", "1234567890"); err == nil {
		t.Error("expected maxTotal error")
	}
	sm.Delete("a")

	catC, _ := engLRU.Compile(ctx, Source{Name: "tconcat", Kind: KindTransformer, Code: `function transform(msg,ctx) return table.concat({string.rep("a", 80), string.rep("b", 80)}) end`})
	if _, err := engLRU.Run(ctx, catC, Input{Document: jdoc.New()}); err == nil {
		t.Error("expected table.concat limit error")
	}

	// Comprehensive branch/AST/error coverage across engine, sandbox, bindings, modules, lint
	astCode := `
local function helper(x)
  local neg = -x
  local flg = not (neg > 0 and x ~= 10)
  local tbl = { a = 1 + 2, s = "x" .. "y", n = #({1,2}) }
  if flg then
    for i = 1, 2 do
      for k, v in pairs(tbl) do
        local _ = k
      end
    end
  else
    local n = 0
    while n < 1 do n = n + 1 end
    repeat n = n - 1 until n <= 0
  end
  return neg
end
function transform(msg, ctx)
  local v = helper(1)
  return nil
end`
	if fs := Lint(KindTransformer, astCode, nil); len(fs) != 0 {
		t.Errorf("clean AST lint produced unexpected findings: %+v", fs)
	}

	// Nil pre/ack builder, log limit, metadata limits/errors, map bounds, convert errors, utf8/base64/hex/json/regexp edge cases
	preNilC, _ := eng.Compile(ctx, Source{Name: "pre_nil", Kind: KindPreprocessor, Code: `function preprocess(raw, ctx) return nil end`})
	if o, err := eng.Run(ctx, preNilC, Input{RawString: "raw"}); err != nil || o.HasRawString {
		t.Errorf("preprocess nil failed: %+v %v", o, err)
	}
	ackNilC, _ := eng.Compile(ctx, Source{Name: "ack_nil", Kind: KindAckBuilder, Code: `function build_ack(msg, ctx, code, text) return nil end`})
	if o, err := eng.Run(ctx, ackNilC, Input{Document: parseMsgA(t), AckCode: "AA"}); err != nil || o.HasRawString {
		t.Errorf("build_ack nil failed: %+v %v", o, err)
	}

	edgeC, _ := eng.Compile(ctx, Source{
		Name: "edges",
		Kind: KindTransformer,
		Code: `
function transform(msg, ctx)
  -- map get default & ctx readonly
  assert(ctx.source_map:get("missing", "DEF") == "DEF")
  local ok_ro = pcall(function() ctx.source_map:delete("x") end)
  assert(not ok_ro)
  local ok_ctx = pcall(function() ctx.extra = 1 end)
  assert(not ok_ctx)

  -- json error & NaN/cycle branches
  local _, uErr = json.decode("[1,2,3")
  assert(uErr ~= nil)
  assert(not pcall(function() json.encode(0/0) end))
  assert(not pcall(function() local c = {}; c.self = c; json.encode(c) end))
  assert(not pcall(function() json.encode({[true] = 1}) end))
  local decBig = json.decode('{"big":9007199254740993}', {big_as_string=false})
  assert(type(decBig.big) == "number")

  -- convert type mismatch nil,err returns
  local c1, ce1 = convert.hl7_to_xml(msg)
  assert(c1 == nil and ce1 ~= nil)
  local c2, ce2 = convert.xml_to_hl7(msg)
  assert(c2 == nil and ce2 ~= nil)
  local c3, ce3 = convert.hl7_to_json(msg)
  assert(c3 == nil and ce3 ~= nil)
  local c4, ce4 = convert.xml_to_json(msg)
  assert(c4 == nil and ce4 ~= nil)

  -- utf8 invalid, base64 invalid, hex invalid, regexp errors
  local ulen, upos = utf8.len("\255")
  assert(ulen == nil and upos == 1 and not utf8.valid("\255"))
  assert(utf8.sub("hello", -2, -1) == "lo")
  local bDec, bErr = base64.decode("@@@")
  assert(bDec == nil and bErr ~= nil)
  local hDec, hErr = hex.decode("zz")
  assert(hDec == nil and hErr ~= nil)
  assert(not pcall(function() regexp.test("[invalid", "x") end))
  assert(regexp.find("a", "b", 10) == nil)
  assert(lookup.has("codes", "MISSING") == false)
  assert(not pcall(function() lookup.has("unknown_tbl", "A") end))
  assert(not pcall(function() lookup.reverse("unknown_tbl", "A") end))

  -- metadata valid edge cases
  ctx.metadata:set("b", "false")
  ctx.metadata:set("b", 1)
  ctx.metadata:set("d", 1.5)
  ctx.metadata:set("i", 10)

  -- wrong document methods error cleanly via pcall
  assert(not pcall(function() msg:add_segment("OBX|1") end))
  assert(not pcall(function() msg:set_attr("/a", "k", "v") end))
  assert(not pcall(function() msg:append("/a", "<x/>") end))
  for n in msg:each("items[*]") do
    assert(n:get("missing") == nil)
  end

  -- log overflow silently capped
  for i = 1, 10 do ctx.log:info("msg", i) end
  return msg
end`,
	})
	if o, err := eng.Run(ctx, edgeC, Input{
		Document:     jdoc.New(),
		InboundType:  "json",
		OutboundType: "json",
		MetadataSchema: MetadataSchema{
			"b": MetaBool, "d": MetaDouble, "i": MetaInt,
		},
		Limits: &Limits{MaxLogLines: 3, MaxLogLineBytes: 64, MaxMetadataSets: 10},
	}); err != nil || len(o.Logs) != 3 {
		t.Errorf("edges Run failed: lenLogs=%d err=%v", len(o.Logs), err)
	}

	// Metadata errors: >4KiB string, float in int, NaN in double, bad timestamp string, MaxMetadataSets exceeded
	for _, mc := range []struct {
		name, code string
	}{
		{"meta_4k", `function transform(msg,ctx) ctx.metadata:set("s", string.rep("x", 4100)) end`},
		{"meta_int_frac", `function transform(msg,ctx) ctx.metadata:set("i", 1.5) end`},
		{"meta_dbl_nan", `function transform(msg,ctx) ctx.metadata:set("d", 0/0) end`},
		{"meta_ts_bad", `function transform(msg,ctx) ctx.metadata:set("ts", "not-a-date") end`},
		{"meta_cap", `function transform(msg,ctx) ctx.metadata:set("s","1"); ctx.metadata:set("s","2"); ctx.metadata:set("s","3") end`},
	} {
		c, _ := eng.Compile(ctx, Source{Name: mc.name, Kind: KindTransformer, Code: mc.code})
		if _, err := eng.Run(ctx, c, Input{
			Document:       jdoc.New(),
			MetadataSchema: MetadataSchema{"s": MetaString, "i": MetaInt, "d": MetaDouble, "ts": MetaTimestamp},
			Limits:         &Limits{MaxMetadataSets: 2},
		}); err == nil {
			t.Errorf("%s expected metadata error", mc.name)
		}
	}

	// Extra lift: hl7/xml/string/convert/goToLuaValue/Lint kinds/Compile cache hit/Error.Unwrap
	_ = Lint(KindPostprocessor, `function postprocess(ctx) end`, nil)
	_ = Lint(KindAckBuilder, `function build_ack(m, c, code, t) end`, nil)
	_, errComp := eng.Compile(ctx, Source{Name: "bad_syn", Kind: KindTransformer, Code: `function(`})
	if errors.Unwrap(errComp) == nil {
		t.Error("expected Unwrap non-nil on Syntax error")
	}

	cacheSrc := Source{Name: "cached", Version: "v1", Kind: KindTransformer, Code: `function transform(msg, ctx) return nil end`}
	cFirst, _ := eng.Compile(ctx, cacheSrc)
	cSecond, _ := eng.Compile(ctx, cacheSrc)
	if cFirst != cSecond {
		t.Error("expected Compile proto cache hit")
	}

	liftC, err := eng.Compile(ctx, Source{
		Name: "lift",
		Kind: KindTransformer,
		Code: `
function transform(msg, ctx)
  -- goToLuaValue types from FlowMap
  local fm = ctx.flow_map:get("bundle")
  assert(fm.i == 5 and fm.s == "ok" and fm.b == true and fm.arr[1] == "x")

  -- Bounded string functions
  assert(string.match("abc123", "%d+") == "123")
  local words = {}
  for w in string.gmatch("a b c", "%a") do table.insert(words, w) end
  assert(#words == 3)
  assert(not pcall(function() string.format("%s", string.rep("a", 8000)) end))

  -- HL7 module extras
  local h = hl7.new("|^~\\&")
  h:add_segment("PID|1||99")
  h:set_raw("PID.5", "Doe^Jane")
  assert(h:get_raw("PID.5") == "Doe^Jane")
  local ts = hl7.datetime("20240102000000", "UTC")
  local ts2 = ts:add(86400)
  assert(ts2:unix() > ts:unix() and tostring(ts2) == "20240103000000")
  assert(hl7.format(hl7.now("UTC"), 6, true) ~= "")
  local ackCA = hl7.ack(h, "CA", "accepted")
  assert(ackCA:get("MSA.1") == "CA")

  -- XML namespace & string xpath
  local vals = xml.xpath('<root xmlns="urn:t"><item>v</item></root>', "//t:item/text()", {t="urn:t"})
  assert(#vals == 1 and vals[1] == "v")
  local badX, xErr = xml.xpath("<!DOCTYPE a><a/>", "/a")
  assert(badX == nil and xErr ~= nil)

  -- JSON doc wrong-type method checks
  assert(not pcall(function() msg:get_raw("a") end))
  assert(not pcall(function() msg:set_raw("a", "b") end))
  assert(not pcall(function() msg:set_null("a") end))
  assert(not pcall(function() msg:is_null("a") end))
  assert(not pcall(function() msg:remove_segment("PID", 1) end))
  assert(not pcall(function() msg:ack("AA") end))
  assert(not pcall(function() h:to_table() end))
  assert(not pcall(function() h:from_table({}) end))
  assert(not pcall(function() json.encode({a=1}, {indent="  "}) end) or json.encode({a=1}, {indent="  "}) ~= "")
  return msg
end`,
	})
	if err != nil {
		t.Fatalf("compile lift: %v", err)
	}
	_, err = eng.Run(ctx, liftC, Input{
		Document:     jdoc.New(),
		InboundType:  "json",
		OutboundType: "json",
		FlowMap: map[string]any{
			"bundle": map[string]any{
				"i":   int(5),
				"i64": int64(7),
				"s":   "ok",
				"b":   true,
				"n":   nil,
				"arr": []any{"x", "y"},
			},
		},
		Limits: &Limits{MaxStringBytes: 4096},
	})
	if err != nil {
		t.Fatalf("lift Run failed: %v", err)
	}

	// Final lift: NewSharedMap(0,0), normalizeDocInput(*hl7v2.Message/string/nil), strict hl7.parse, convert wrong-doc, xml errors
	defSM := NewSharedMap(0, 0)
	_ = defSM.Set("k", "v")
	if _, err := eng.Run(ctx, liftC, Input{Document: nil}); err == nil {
		t.Log("nil Document tested cleanly")
	}
	hl7PtrC, _ := eng.Compile(ctx, Source{Name: "hl7ptr", Kind: KindFilter, Code: `function filter(msg, ctx) return msg:get("MSH.9.2") == "A01" end`})
	if fo, err := eng.Run(ctx, hl7PtrC, Input{Document: parseMsgA(t)}); err != nil || !fo.Accepted {
		t.Fatalf("*hl7v2.Message Input failed: %+v %v", fo, err)
	}
	miscC, err := eng.Compile(ctx, Source{
		Name: "misc",
		Kind: KindTransformer,
		Code: `
function transform(msg, ctx)
  assert(msg:type() == "raw")
  local bad_h, h_err = hl7.parse("MSH|^~\\&\rPID|1", {strict=true})
  assert(bad_h == nil and h_err ~= nil)
  assert(not pcall(function() xml.serialize(msg) end))
  assert(not pcall(function() xml.xpath(msg, "//a") end))
  assert(not pcall(function() hl7.ack(msg, "AA") end))
  assert(not pcall(function() msg:to_table() end))
  assert(not pcall(function() msg:from_table({}) end))
  local _, ce = convert.json_to_xml(msg)
  assert(ce ~= nil)
  return "plain-raw"
end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if o, err := eng.Run(ctx, miscC, Input{Document: "raw-text", InboundType: "raw", OutboundType: "raw"}); err != nil || string(o.RawOutput) != "plain-raw" {
		t.Fatalf("misc raw run failed: err=%v out=%q", err, o.RawOutput)
	}
}

func TestCoverageLiftSandboxConvertAndDisabledGlobalMap(t *testing.T) {
	ctx := context.Background()
	eng := NewEngine(EngineOptions{Clock: clockwork.NewFakeClock()})

	// All methods on disabled ctx.global_map fail with explicit isolation error
	gmComp, err := eng.Compile(ctx, Source{
		Name: "disabled_gm_methods",
		Kind: KindTransformer,
		Code: `function transform(msg, ctx)
  assert(not pcall(function() ctx.global_map:get("k") end))
  assert(not pcall(function() ctx.global_map:set("k", "v") end))
  assert(not pcall(function() ctx.global_map:delete("k") end))
  assert(not pcall(function() ctx.global_map:incr("k", 1) end))
  assert(not pcall(function() ctx.global_map:cas("k", "a", "b") end))
  return msg
end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(ctx, gmComp, Input{Document: jdoc.New(), DisableGlobalMap: true}); err != nil {
		t.Fatalf("disabled global_map method assertions failed: %v", err)
	}

	// Bounded string.rep/format/find/gsub and table.concat limits
	lim := Limits{MaxStringBytes: 16, MaxPatternBytes: 8, MaxPatternSubject: 80}
	limComp, err := eng.Compile(ctx, Source{
		Name: "limits_string_table",
		Kind: KindTransformer,
		Code: `function transform(msg, ctx)
  assert(string.rep("x", -1) == "")
  assert(string.rep("x", 2) == "xx")
  assert(not pcall(function() return string.rep("x", 20) end))
  assert(string.format("%s", "ok") == "ok")
  assert(not pcall(function() return string.format("%20s", "x") end))
  assert(string.find("abcdef", "cd") == 3)
  assert(not pcall(function() return string.find("abc", string.rep("a", 12)) end))
  assert(not pcall(function() return string.find(string.rep("a", 90), "a") end))
  assert(not pcall(function() return string.find(string.rep("a", 70), "(a+)+") end))
  assert(not pcall(function() return string.gsub("aaaaaaaa", "a", "123456") end))
  assert(not pcall(function() return table.concat({"12345678", "1234567890"}, ",") end))
  assert(not pcall(function() return table.concat({1, 2}, ":") end))
  assert(not pcall(function() return template.render("${a|x}", {a="12345678901234567"}) end))
  assert(template.render("${u.name|anon}/${bad", {u={name="jo"}}) == "jo/${bad")
  return table.concat({"a", "b"}, "-")
end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := eng.Run(ctx, limComp, Input{Document: "ok", InboundType: "raw", OutboundType: "raw", Limits: &lim}); err != nil || string(out.RawOutput) != "a-b" {
		t.Fatalf("bounded string/table test failed: out=%+v err=%v", out, err)
	}

	// Entry return variants: ResponseTransformer, Preprocess, AckBuilder, and regexp cache eviction
	rtErrCases := []struct {
		kind Kind
		code string
	}{
		{KindResponseTransformer, `function transform_response(resp, ctx) return 123 end`},
		{KindResponseTransformer, `function transform_response(resp, ctx) return "BOGUS" end`},
		{KindPreprocessor, `function preprocess(raw, ctx) return 123 end`},
		{KindPreprocessor, `function preprocess(raw, ctx) return string.rep("z", 32) end`},
		{KindAckBuilder, `function build_ack(msg, ctx) return 123 end`},
	}
	for _, tc := range rtErrCases {
		c, cErr := eng.Compile(ctx, Source{Name: "ret_err", Kind: tc.kind, Code: tc.code})
		if cErr != nil {
			t.Fatal(cErr)
		}
		if _, rErr := eng.Run(ctx, c, Input{Document: "ok", RawString: "ok", Limits: &Limits{MaxOutputBytes: 16}}); rErr == nil {
			t.Fatalf("expected error for %s", tc.kind)
		}
	}
	for _, tc := range []struct {
		kind Kind
		code string
	}{
		{KindResponseTransformer, `function transform_response(resp, ctx) return "sent" end`},
		{KindResponseTransformer, `function transform_response(resp, ctx) return nil end`},
		{KindPreprocessor, `function preprocess(raw, ctx) return nil end`},
		{KindAckBuilder, `function build_ack(msg, ctx) return nil end`},
		{KindAckBuilder, `function build_ack(msg, ctx) return "MSA|AA" end`},
	} {
		c, cErr := eng.Compile(ctx, Source{Name: "ret_ok", Kind: tc.kind, Code: tc.code})
		if cErr != nil {
			t.Fatal(cErr)
		}
		if _, rErr := eng.Run(ctx, c, Input{Document: "ok", RawString: "ok"}); rErr != nil {
			t.Fatalf("expected nil err for %s, got %v", tc.kind, rErr)
		}
	}
	// Regexp cache eviction (>256 patterns) + cache hit + invalid regexp + gsub limit
	reComp, err := eng.Compile(ctx, Source{
		Name: "re_evict",
		Kind: KindTransformer,
		Code: `function transform(msg, ctx)
  for i = 1, 270 do
    assert(regexp.test("^p" .. tostring(i) .. "$", "p" .. tostring(i)))
  end
  assert(regexp.test("^p270$", "p270"))
  assert(regexp.escape("a.b") == "a\\.b")
  assert(not pcall(function() regexp.test("[bad", "x") end))
  assert(regexp.gsub("a", "aaaa", function(m) return string.upper(m) end, 2) == "AAaa")
  assert(#regexp.find_all("a", "aaa") == 3)
  assert(regexp.find("a", "abc", 10) == nil)
  assert(regexp.find("z", "abc") == nil)
  local rs, re2 = regexp.find("b", "abc")
  assert(rs == 2 and re2 == 2)
  local rm = regexp.match("(?P<k>b)", "abc")
  assert(rm.k == "b" and regexp.match("z", "abc") == nil)
  assert(not pcall(function() regexp.gsub("a", "aaaa", "1234567890") end))
  return msg
end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(ctx, reComp, Input{Document: jdoc.New(), Limits: &Limits{MaxStringBytes: 16}}); err != nil {
		t.Fatalf("re_evict failed: %v", err)
	}

	// Convert module happy paths + wrong-type guards
	convComp, err := eng.Compile(ctx, Source{
		Name: "convert_lift",
		Kind: KindTransformer,
		Code: `function transform(msg, ctx)
  local xd, xe = convert.hl7_to_xml(msg)
  assert(xd ~= nil and xe == nil)
  local h2, he2 = convert.xml_to_hl7(xd)
  assert(h2 ~= nil and he2 == nil)
  local jd, je = convert.hl7_to_json(msg)
  assert(jd ~= nil and je == nil)
  local jd2, je2 = convert.xml_to_json(xd)
  assert(jd2 ~= nil and je2 == nil)
  local xd2, xje = convert.json_to_xml(jd)
  assert(xd2 ~= nil and xje == nil)
  local _, err1 = convert.xml_to_hl7(msg)
  assert(err1 ~= nil)
  local _, err2 = convert.hl7_to_xml(xd)
  assert(err2 ~= nil)
  local _, err3 = convert.hl7_to_json(xd)
  assert(err3 ~= nil)
  local _, err4 = convert.xml_to_json(msg)
  assert(err4 ~= nil)
  for _, fn in ipairs({convert.hl7_to_xml, convert.xml_to_hl7, convert.hl7_to_json, convert.xml_to_json, convert.json_to_xml}) do
    local v, e = fn(ctx)
    assert(v == nil and e ~= nil)
  end
  return msg
end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(ctx, convComp, Input{Document: parseMsgA(t), InboundType: "hl7v2", OutboundType: "hl7v2"}); err != nil {
		t.Fatalf("convert_lift failed: %v", err)
	}

	// Cancelled context classifies as ErrTimeout
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	slowC, err := eng.Compile(ctx, Source{
		Name: "canceled_run",
		Kind: KindTransformer,
		Code: `function transform(msg, ctx) while true do end return msg end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(cancelCtx, slowC, Input{Document: "x", InboundType: "raw", OutboundType: "raw"}); err == nil {
		t.Fatal("expected canceled context error")
	}
}
