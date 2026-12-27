//go:build !slim || js

// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	stdjson "encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dop251/goja"
	"github.com/dop251/goja/parser"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	jdoc "github.com/pjlammertyn/joy-connect/internal/datatype/json"
	"github.com/pjlammertyn/joy-connect/internal/datatype/xml"
)

func TestJSCompileAndParseErrorHelpers(t *testing.T) {
	if _, err := compileJSProgram("bad.js", "function (\n"); err == nil {
		t.Fatal("expected syntax error")
	}
	line, col := parserErrLineCol(errors.New("plain error"))
	if line != 0 || col != 0 {
		t.Fatalf("expected (0,0) for plain error, got (%d,%d)", line, col)
	}
	if _, pErr := parser.ParseFile(nil, "x.js", "var a = 1;\nvar = ;", 0); pErr != nil {
		l, c := parserErrLineCol(pErr)
		if l != 2 || c <= 0 {
			t.Fatalf("expected line 2 parse error, got (%d,%d)", l, c)
		}
		if extractJSParseLine(pErr) != 2 {
			t.Fatalf("extractJSParseLine = %d", extractJSParseLine(pErr))
		}
	}
	if l, c := parserErrLineCol(&parser.Error{}); l != 1 || c != 1 {
		t.Fatalf("expected fallback (1,1) for nil-file *parser.Error, got (%d,%d)", l, c)
	}
	if l, c := parserErrLineCol(parser.Error{}); l != 1 || c != 1 {
		t.Fatalf("expected fallback (1,1) for value parser.Error, got (%d,%d)", l, c)
	}
	if l, c := parserErrLineCol(parser.ErrorList{{}}); l != 1 || c != 1 {
		t.Fatalf("expected fallback (1,1) for ErrorList, got (%d,%d)", l, c)
	}
}

func TestJSModulesComprehensive(t *testing.T) {
	ctx := context.Background()
	lookups := NewLookupStore()
	lookups.Swap(map[string]map[string]string{
		"gender": {"M": "Male", "F": "Female"},
	})
	eng := NewEngine(EngineOptions{
		SandboxMode: SandboxInProcess,
		Lookups:     lookups,
		Limits: Limits{
			Timeout:          3 * time.Second,
			MaxJSONBytes:     4096,
			MaxJSONDepth:     8,
			MaxStringBytes:   4096,
			MaxTableElements: 50,
			MaxRegexpSubject: 1024,
		}.withDefaults(),
	})
	defer func() { _ = eng.Close() }()

	code := `
function assert(cond, msg) {
  if (!cond) { throw new Error("assert failed: " + msg); }
}
function mustThrow(fn, msg) {
  var threw = false;
  try { fn(); } catch (e) { threw = true; }
  if (!threw) { throw new Error("expected throw: " + msg); }
}

function transform(msg, ctx) {
  // json
  var obj = json.decode('{"n":42,"f":1.5,"big":1e400,"arr":[1,2]}');
  assert(obj.n === 42 && obj.f === 1.5 && obj.big === "1e400", "json.decode");
  assert(json.encode({a:1}, true).indexOf("\n") >= 0, "json.encode pretty");
  assert(json.encode({a:1}) === '{"a":1}', "json.encode compact");
  mustThrow(function(){ json.decode('{bad'); }, "json invalid");
  mustThrow(function(){ json.decode('[[[[[[[[[[1]]]]]]]]]]'); }, "json depth");

  // xml
  var xd = xml.parse('<root ns="1"><item id="a">hi &amp; bye</item></root>');
  assert(xml.serialize(xd, {indent:"  "}).indexOf("<item") >= 0, "xml.serialize");
  var xp = xml.xpath(xd, "//item");
  assert(xp.length === 1 && xp[0].indexOf("hi") >= 0, "xml.xpath doc");
  var xp2 = xml.xpath('<r><a>1</a></r>', "//a", {x:"urn:x"});
  assert(xp2.length === 1 && xp2[0] === "1", "xml.xpath string");
  assert(xml.unescape(xml.escape("<a>&'\"")) === "<a>&'\"", "xml escape");
  xd.set_attr("/root/item", "k", "v");
  xd.append("/root", "<extra>2</extra>");
  mustThrow(function(){ xml.serialize(msg); }, "xml.serialize non-xml");
  mustThrow(function(){ xml.xpath(msg, "//a"); }, "xml.xpath non-xml");

  // hl7
  var h = hl7.parse("MSH|^~\\&|APP|FAC|DST|DFAC|20260101120000||ADT^A01|123|P|2.5\rPID|1||P1||Doe^Jane\r", {strict:false});
  assert(h.get_raw("PID.5.1") === "Doe", "hl7 get_raw");
  h.set_raw("PID.5.1", "Smith");
  h.set_null("PID.7");
  assert(h.is_null("PID.7") === true, "hl7 is_null");
  h.add_segment("OBX|1|ST|K||V", "PID");
  h.remove_segment("OBX", 1);
  var ack1 = h.ack("AA", "ok");
  assert(ack1.type() === "hl7v2", "doc.ack");
  var ack2 = hl7.ack(h, "CA", "commit");
  assert(ack2.type() === "hl7v2", "hl7.ack CA");
  var nh = hl7.new("^~\\&|");
  assert(nh.type() === "hl7v2", "hl7.new");
  assert(hl7.unescape(hl7.escape("a|b^c")) === "a|b^c", "hl7 escape");
  var ts = hl7.datetime("20260101120000", "UTC");
  assert(ts.unix() > 0 && ts.precision() > 0 && ts.toString().length > 0 && ts.format("2006").length === 4, "hl7.ts");
  assert(ts.add(60).unix() === ts.unix() + 60, "hl7.ts add");
  var hnow = hl7.now("UTC");
  assert(hl7.format(hnow, 14, true).length > 0, "hl7.format ts");
  assert(hl7.format(1700000000, 3, false).length >= 8, "hl7.format unix");
  mustThrow(function(){ hl7.ack(xd, "AA"); }, "hl7.ack non-hl7");
  mustThrow(function(){ hl7.datetime("bad"); }, "hl7.datetime bad");

  // convert
  var hxml = convert.hl7_to_xml(h);
  assert(convert.xml_to_hl7(hxml).type() === "hl7v2", "hl7<->xml");
  assert(convert.hl7_to_json(h).type() === "json", "hl7_to_json");
  assert(convert.xml_to_json(hxml).type() === "json", "xml_to_json");
  var jd = convert.hl7_to_json(h);
  assert(convert.json_to_xml(jd).type() === "xml", "json_to_xml");
  mustThrow(function(){ convert.hl7_to_xml(xd); }, "conv bad type");

  // time
  var tn = time.now();
  assert(tn.unix() > 0 && tn.unix_ms() > 0 && tn.date().length === 10, "time.now");
  assert(tn.add(30).unix() === tn.unix() + 30, "time.add");
  assert(tn.format("%Y-%m-%d").length === 10, "time.format");
  var tz = time.zone("UTC");
  var tp = time.parse("2026-01-02", "%Y-%m-%d", tz);
  assert(tp.date() === "2026-01-02", "time.parse zone obj");
  assert(time.parse("2026-01-02", "%Y-%m-%d", "UTC").date() === "2026-01-02", "time.parse zone str");
  assert(hl7.format(tp, 14, false).length >= 14, "hl7.format time obj");
  mustThrow(function(){ time.zone("Invalid/Zone_Nope"); }, "time.zone bad");
  mustThrow(function(){ time.parse("nope", "%Y-%m-%d"); }, "time.parse bad");

  // utf8
  assert(utf8.len("héllo") === 5 && utf8.upper("ä") === "Ä" && utf8.lower("Ä") === "ä", "utf8");

  // base64
  var b1 = base64.encode("hello world!");
  assert(base64.decode(b1) === "hello world!", "b64 std");
  var b2 = base64.encode("a+b/c?", {url:true, pad:false});
  assert(base64.decode(b2) === "a+b/c?", "b64 raw url");
  var b3 = base64.encode("a+b/c?", {url:true, pad:true});
  assert(base64.decode(b3) === "a+b/c?", "b64 padded url");
  var b4 = base64.encode("ab", {pad:false});
  assert(base64.decode(b4) === "ab", "b64 raw std");
  mustThrow(function(){ base64.decode("%%%"); }, "b64 invalid");

  // hex
  assert(hex.decode(hex.encode("abc")) === "abc", "hex roundtrip");
  mustThrow(function(){ hex.decode("zz"); }, "hex invalid");

  // hash
  assert(hash.sha256("x").length === 64, "sha256");
  assert(hash.sha256_raw("x").length === 32, "sha256_raw");
  assert(hash.sha1("x").length === 40, "sha1");
  assert(hash.md5("x").length === 32, "md5");
  assert(hash.hmac_sha256("k", "m").length === 64, "hmac");

  // uuid
  assert(uuid.v4().length === 36 && uuid.v7().length === 36, "uuid");

  // regexp
  var m = regexp.match("(?P<k>[a-z]+)=(\\d+)", "abc=123");
  assert(m && m.k === "abc" && m["2"] === "123", "regexp.match");
  assert(regexp.match("zzz", "abc") === null, "regexp.match nil");
  assert(regexp.find_all("\\d+", "1 22 333", 2).length === 2, "regexp.find_all");
  assert(regexp.gsub("(\\w+)", "hi there", "$1!", 1) === "hi! there", "regexp.gsub str");
  assert(regexp.gsub("\\w+", "hi there", function(s){ return s.toUpperCase(); }) === "HI THERE", "regexp.gsub fn");
  assert(regexp.test("^a", "abc") === true, "regexp.test");
  assert(regexp.escape("a.b") === "a\\.b", "regexp.escape");
  mustThrow(function(){ regexp.test("[bad", "x"); }, "regexp invalid");

  // lookup
  assert(lookup.get("gender", "M") === "Male", "lookup.get");
  assert(lookup.get("gender", "X", "Other") === "Other", "lookup.get default");
  assert(lookup.get("gender", "X") === null, "lookup.get null");
  assert(lookup.has("gender", "F") === true, "lookup.has");
  assert(lookup.reverse("gender", "Female") === "F", "lookup.reverse");
  assert(lookup.reverse("gender", "Nope", "?") === "?", "lookup.reverse def");
  assert(lookup.reverse("gender", "Nope") === null, "lookup.reverse null");
  mustThrow(function(){ lookup.get("missing", "a"); }, "lookup missing");
  mustThrow(function(){ lookup.has("missing", "a"); }, "lookup.has missing");
  mustThrow(function(){ lookup.reverse("missing", "a"); }, "lookup.rev missing");

  // template
  assert(template.render("Hi ${user.name|anon} ${missing} ${unclosed", {user:{name:"Doc"}}) === "Hi Doc  ${unclosed", "template");

  // json doc extras
  msg.set("a", "str");
  msg.set("b", 123);
  assert(msg.get("a") === "str" && msg.exists("b") && msg.count("a") >= 0, "json doc");
  assert(msg.get("nope") === null, "json get miss");
  var jo = msg.to_object();
  jo.c = true;
  msg.from_object(jo);
  assert(msg.get("c") === true || msg.get("c") === "true", "json from_object");
  msg.delete("a");
  var cl = msg.clone();
  assert(cl.to_string().length > 0, "clone/to_string");
  assert(msg.each("b").length >= 0, "each array");
  msg.each("b", function(n){ assert(n.path().length >= 0 && (n.get() !== undefined), "each cb"); });
  assert(msg.get_all("b").length >= 1, "get_all");
  mustThrow(function(){ msg.get_raw("PID-5"); }, "json get_raw");
  mustThrow(function(){ msg.set_raw("PID-5", "x"); }, "json set_raw");
  mustThrow(function(){ msg.set_null("PID-5"); }, "json set_null");
  mustThrow(function(){ msg.is_null("PID-5"); }, "json is_null");
  mustThrow(function(){ msg.add_segment("OBX"); }, "json add_seg");
  mustThrow(function(){ msg.remove_segment("OBX"); }, "json rem_seg");
  mustThrow(function(){ msg.ack("AA"); }, "json ack");
  mustThrow(function(){ msg.set_attr("/a", "k", "v"); }, "json set_attr");
  mustThrow(function(){ msg.append("/a", "<b/>"); }, "json append");
  mustThrow(function(){ h.to_object(); }, "hl7 to_object");
  mustThrow(function(){ h.from_object({}); }, "hl7 from_object");

  // local/shared/disabled maps & logs
  assert(ctx.source_map.get("missing", "def") === "def", "local get def");
  assert(ctx.source_map.get("missing") === null, "local get null");
  assert(ctx.source_map.has("k") === true && ctx.source_map.keys().length === 1, "local has/keys");
  mustThrow(function(){ ctx.source_map.set("a", "b"); }, "ro set");
  mustThrow(function(){ ctx.source_map.delete("a"); }, "ro del");
  ctx.flow_map.set("x", 1);
  ctx.flow_map.set("x", null);
  ctx.flow_map.delete("y");
  ctx.global_flow_map.set("g", "v");
  assert(ctx.global_flow_map.get("g") === "v" && ctx.global_flow_map.has("g"), "gfm");
  assert(ctx.global_flow_map.get("none", "d") === "d" && ctx.global_flow_map.get("none") === null, "gfm miss");
  assert(ctx.global_flow_map.keys().length === 1, "gfm keys");
  ctx.global_flow_map.set("g", null);
  ctx.global_flow_map.delete("g");
  mustThrow(function(){ ctx.global_map.get("a"); }, "disabled global_map");

  ctx.log.debug("d", 1);
  ctx.log.info("i");
  ctx.log.warn("w");
  ctx.log.error("` + strings.Repeat("E", 600) + `");
  return msg;
}
`
	inDoc, err := jdoc.Parse([]byte(`{"init":true}`), datatype.ParseOptions{MaxSize: 4096, MaxDepth: 8})
	if err != nil {
		t.Fatal(err)
	}
	comp, err := eng.Compile(ctx, Source{Name: "jsmods.js", Kind: KindTransformer, Language: LangJS, Code: code})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer comp.Close()

	out, err := eng.Run(ctx, comp, Input{
		FlowID:           "f1",
		InboundType:      datatype.TypeJSON,
		OutboundType:     datatype.TypeJSON,
		Document:         inDoc,
		SourceMap:        map[string]any{"k": stdjson.Number("7")},
		DisableGlobalMap: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(out.Logs) < 4 {
		t.Fatalf("expected >=4 logs, got %d", len(out.Logs))
	}
}

func TestJSHelpersCoerceNormalizeAndReturn(t *testing.T) {
	// normalizeJSGoVal
	norm := normalizeJSGoVal(map[string]any{
		"i": stdjson.Number("42"),
		"f": stdjson.Number("3.14"),
		"s": stdjson.Number("1e400"),
		"a": []any{stdjson.Number("1")},
	}).(map[string]any)
	if norm["i"] != int64(42) || norm["f"] != float64(3.14) {
		t.Fatalf("unexpected normalizeJSGoVal: %#v", norm)
	}
	if _, ok := norm["s"].(string); !ok {
		t.Fatalf("expected string for overflow number, got %T", norm["s"])
	}

	// coerceMetadataGoValue
	cases := []struct {
		typ     MetadataType
		val     any
		wantErr bool
	}{
		{MetaString, nil, false},
		{MetaString, "hi", false},
		{MetaString, int64(5), false},
		{MetaString, int(6), false},
		{MetaString, float64(7), false},
		{MetaString, float64(1.5), false},
		{MetaString, true, false},
		{MetaString, []int{1}, true},
		{MetaString, strings.Repeat("x", 5000), true},
		{MetaInt, int64(1), false},
		{MetaInt, int(2), false},
		{MetaInt, float64(3), false},
		{MetaInt, float64(3.5), true},
		{MetaInt, "42", false},
		{MetaInt, "bad", true},
		{MetaInt, true, true},
		{MetaDouble, int64(1), false},
		{MetaDouble, int(2), false},
		{MetaDouble, float64(2.5), false},
		{MetaDouble, "3.5", false},
		{MetaDouble, "NaN", true},
		{MetaDouble, true, true},
		{MetaBool, true, false},
		{MetaBool, int64(0), false},
		{MetaBool, int64(1), false},
		{MetaBool, int64(2), true},
		{MetaBool, float64(0), false},
		{MetaBool, float64(1), false},
		{MetaBool, float64(9), true},
		{MetaBool, "true", false},
		{MetaBool, "0", false},
		{MetaBool, "maybe", true},
		{MetaBool, []int{}, true},
		{MetaTimestamp, "2026-01-01T00:00:00Z", false},
		{MetaTimestamp, "bad", true},
		{MetaTimestamp, time.Unix(10, 0).UTC(), false},
		{MetaTimestamp, int64(10), false},
		{MetaTimestamp, float64(10), false},
		{MetaTimestamp, true, true},
		{MetadataType("bogus"), "x", true},
	}
	for _, tc := range cases {
		_, err := coerceMetadataGoValue(tc.typ, tc.val)
		if (err != nil) != tc.wantErr {
			t.Errorf("coerce(%q, %T(%v)) err=%v wantErr=%v", tc.typ, tc.val, tc.val, err, tc.wantErr)
		}
	}

	// handleJSEntryReturn branches
	eng := NewEngine(EngineOptions{SandboxMode: SandboxInProcess})
	defer func() { _ = eng.Close() }()
	vm := goja.New()
	st := &runState{limits: DefaultLimits(), input: Input{InboundType: datatype.TypeJSON, OutboundType: datatype.TypeXML}}
	doc := datatype.NewRaw([]byte("raw"))

	if _, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindFilter}, doc, goja.Null()); err == nil {
		t.Fatal("expected filter null err")
	}
	if _, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindFilter}, doc, vm.ToValue("yes")); err == nil {
		t.Fatal("expected filter non-bool err")
	}
	if _, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindTransformer}, doc, goja.Null()); err == nil {
		t.Fatal("expected transformer mismatch err")
	}
	if _, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindTransformer}, doc, vm.ToValue(map[string]any{"a": 1})); err == nil {
		t.Fatal("expected object return non-json err")
	}
	if _, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindTransformer}, doc, vm.ToValue(123)); err == nil {
		t.Fatal("expected unsupported return err")
	}
	stJSON := &runState{limits: DefaultLimits(), input: Input{InboundType: datatype.TypeJSON, OutboundType: datatype.TypeJSON}}
	if out, err := eng.handleJSEntryReturn(vm, stJSON, Source{Kind: KindTransformer}, doc, vm.ToValue(map[string]any{"ok": true})); err != nil || len(out.RawOutput) == 0 {
		t.Fatalf("transformer json obj = (%+v, %v)", out, err)
	}
	if _, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindResponseTransformer}, doc, goja.Null()); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindResponseTransformer}, doc, vm.ToValue(123)); err == nil {
		t.Fatal("expected bad resp type err")
	}
	if _, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindResponseTransformer}, doc, vm.ToValue("BOGUS")); err == nil {
		t.Fatal("expected invalid status err")
	}
	if out, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindResponseTransformer}, doc, vm.ToValue("queued")); err != nil || out.ResponseStatus != "QUEUED" {
		t.Fatalf("resp status = (%+v, %v)", out, err)
	}
	if _, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindPreprocessor}, doc, goja.Null()); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindPreprocessor}, doc, vm.ToValue(99)); err == nil {
		t.Fatal("expected preproc non-string err")
	}
	if out, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindPreprocessor}, doc, vm.ToValue("abc")); err != nil || out.RawString != "abc" {
		t.Fatalf("preproc = (%+v, %v)", out, err)
	}
	if _, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindAckBuilder}, doc, goja.Null()); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindAckBuilder}, doc, vm.ToValue(99)); err == nil {
		t.Fatal("expected ack non-string err")
	}
	if out, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindAckBuilder}, doc, vm.ToValue("MSA|AA")); err != nil || out.RawString != "MSA|AA" {
		t.Fatalf("ack = (%+v, %v)", out, err)
	}
	if _, err := eng.handleJSEntryReturn(vm, st, Source{Kind: KindPostprocessor}, doc, goja.Undefined()); err != nil {
		t.Fatal(err)
	}

	// Ensure hl7/xml doc unwrap paths work in js
	_, _ = hl7v2.New(hl7v2.DefaultDelimiters())
	_, _ = xml.Parse([]byte("<a/>"), datatype.ParseOptions{MaxSize: 1024, MaxDepth: 4})
}

func TestLintJSAndJSDebugCoverage(t *testing.T) {
	// Syntax error finding
	fSyntax := lintJS(KindTransformer, "function transform( {", nil)
	if len(fSyntax) == 0 || fSyntax[0].Code != "L001" {
		t.Fatalf("expected L001, got %+v", fSyntax)
	}

	// Comprehensive AST walk + L003 + L004 + L005
	code := `
function wrongName(a) {
  ctx.metadata.set("undeclared", eval("1"));
  var x = a ? [1, 2] : { k: (1, 2) };
  let y = new Date();
  x["k"] = !y + 1;
  if (x) { while (false) { } } else { do { } while (false); }
  for (var i = 0; i < 1; i++) { }
  for (i = 0; i < 1; i++) { }
  for (var k in x) { }
  for (var v of [1]) { }
  switch (x) { case 1: break; }
  try { throw new Error("e"); } catch (e) { } finally { }
  const fn = (z) => z + 1;
  const fn2 = (z) => { return z; };
  const fn3 = function() { return 1; };
  return fn(1) + fn2(2) + fn3();
}
`
	findings := lintJS(KindTransformer, code, MetadataSchema{"known": MetaString})
	codes := map[string]bool{}
	for _, f := range findings {
		codes[f.Code] = true
	}
	if !codes["L003"] || !codes["L004"] || !codes["L005"] {
		t.Fatalf("expected L003/L004/L005, got %+v", findings)
	}

	// Wrong param count
	fParam := lintJS(KindTransformer, `function transform(onlyOne) { return onlyOne; }`, nil)
	if len(fParam) == 0 || fParam[0].Code != "L003" {
		t.Fatalf("expected param count L003, got %+v", fParam)
	}

	// instrumentJSForDebug syntax error + rich AST
	if _, err := instrumentJSForDebug("flow:t", "bad.js", "function ("); err == nil {
		t.Fatal("expected instrument syntax error")
	}
	inst, err := instrumentJSForDebug("flow:t", "rich.js", `
lbl: {
  var a = 1;
  let b = 2;
  if (a) a = 2; else b = 3;
  while (false) a++;
  do a++; while (false);
  for (var i = 0; i < 1; i++) a++;
  for (let j = 0; j < 1; j++) a++;
  for (i = 0; i < 1; i++) a++;
  for (var k in {x:1}) a++;
  for (var v of [1]) a++;
  switch (a) { case 1: break; }
  try { throw (a ? [1] : {p: (1, 2)}); } catch (e) { } finally { }
  var f1 = () => a + 1;
  var f2 = () => { return a; };
  var f3 = function() { return new Object(); };
  a = ({x:1})["x"] + f1() + f2() + f3();
}
`)
	if err != nil || !strings.Contains(inst, dbgProbeGlobal) {
		t.Fatalf("instrumentJSForDebug failed: %v", err)
	}

	// jsValueToEvalResult all types
	vm := goja.New()
	if r := jsValueToEvalResult(nil); r.Type != "undefined" {
		t.Fatalf("nil = %+v", r)
	}
	if r := jsValueToEvalResult(goja.Null()); r.Type != "null" {
		t.Fatalf("null = %+v", r)
	}
	if r := jsValueToEvalResult(vm.ToValue(true)); r.Type != "boolean" {
		t.Fatalf("bool = %+v", r)
	}
	if r := jsValueToEvalResult(vm.ToValue(42)); r.Type != "number" {
		t.Fatalf("num = %+v", r)
	}
	if r := jsValueToEvalResult(vm.ToValue("hi")); r.Type != "string" {
		t.Fatalf("str = %+v", r)
	}
	if r := jsValueToEvalResult(vm.ToValue(map[string]any{"a": 1})); r.Type != "object" {
		t.Fatalf("obj = %+v", r)
	}
	if r := jsValueToEvalResult(vm.ToValue(make(chan int))); r.Type == "" {
		t.Fatalf("chan = %+v", r)
	}

	// runDebugJS across script kinds + watch eval + missing entry
	ctx := context.Background()
	eng := NewEngine(EngineOptions{SandboxMode: SandboxInProcess})
	defer func() { _ = eng.Close() }()

	if _, err := eng.runDebugJS(ctx, DebugRunRequest{
		Target:     BreakpointTarget{Scope: "flow", Role: "transformer"},
		Source:     Source{Name: "miss.js", Kind: KindTransformer, Language: LangJS, Code: `function other() {}`},
		Controller: NewDebugController(nil, true, nil),
	}); err == nil {
		t.Fatal("expected missing entry error")
	}

	ctrl := NewDebugController(nil, true, nil)
	var evalRes EvalResult
	go func() {
		// Wait briefly for pause then evaluate watch + continue
		evalRes = ctrl.Eval(ctx, "x + 1")
		_ = ctrl.SendCommand(CmdContinue)
	}()
	out, err := eng.runDebugJS(ctx, DebugRunRequest{
		Target: BreakpointTarget{Scope: "flow", Role: "preprocessor"},
		Source: Source{
			Name:     "pre.js",
			Kind:     KindPreprocessor,
			Language: LangJS,
			Code:     `function preprocess(raw, ctx) { var x = 41; return raw + ":" + x; }`,
			Libraries: map[string]LibrarySource{
				"helper": {Name: "helper", Code: "module.exports = { ok: true };"},
			},
		},
		Input:      Input{RawString: strings.Repeat("r", 4200)},
		Controller: ctrl,
	})
	if err != nil {
		t.Fatalf("runDebugJS preprocess: %v", err)
	}
	if !out.HasRawString || !strings.HasSuffix(out.RawString, ":41") {
		t.Fatalf("unexpected preproc debug output: %+v", out)
	}
	if evalRes.Type != "number" {
		t.Fatalf("unexpected watch eval result: %+v", evalRes)
	}

	// script_source debug run
	ctrlSrc := NewDebugController(nil, false, nil)
	srcOut, err := eng.runDebugJS(ctx, DebugRunRequest{
		Target:     BreakpointTarget{Scope: "node", NodeID: "n1", Role: "source"},
		Source:     Source{Name: "src.js", Kind: KindScriptSource, Language: LangJS, Code: `function poll(ctx) { return { seq: 1 }; }`},
		Controller: ctrlSrc,
	})
	if err != nil || string(srcOut.RawOutput) != `{"seq":1}` {
		t.Fatalf("runDebugJS source = (%+v, %v)", srcOut, err)
	}

	// build_ack debug run
	ctrlAck := NewDebugController(nil, false, nil)
	ackOut, err := eng.runDebugJS(ctx, DebugRunRequest{
		Target:     BreakpointTarget{Scope: "flow", Role: "build_ack"},
		Source:     Source{Name: "ack.js", Kind: KindAckBuilder, Language: LangJS, Code: `function build_ack(msg, ctx, code, text) { return code + ":" + text; }`},
		Input:      Input{AckCode: "AA", AckText: "ok"},
		Controller: ctrlAck,
	})
	if err != nil || ackOut.RawString != "AA:ok" {
		t.Fatalf("runDebugJS ack = (%+v, %v)", ackOut, err)
	}
}
