// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
)

const benchHL7ADT = "MSH|^~\\&|HIS_APP|METRO_HOSP|LAB_SYS|CENTRAL|20261213100000||ADT^A01|CTRL10001|P|2.5.1|||AL|NE\r" +
	"EVN|A01|20261213100000\r" +
	"PID|1||MRN998877^^^HOSP^MR||Doe^Jane^A||19850412|F|||123 Main St^^Springfield^IL^62701||(555)555-1212|||S||ACCT12345\r" +
	"PV1|1|I|WARD3B^301^A^METRO||||123456^Smith^Robert^Dr|||MED||||ADM|||123456^Smith^Robert|||SELF|||||||||||||||||||||||20261213095500\r" +
	"OBX|1|NM|8302-2^Height^LN||172|cm|150-200|N|||F\r" +
	"OBX|2|NM|29463-7^Weight^LN||68|kg|45-120|N|||F\r"

const benchLuaTransform30Line = `
function transform(msg, ctx)
  local msh_type = msg:get("MSH.9.1") or "ADT"
  local ev_type = msg:get("MSH.9.2") or "A01"
  local ctrl_id = msg:get("MSH.10") or "0"
  local mrn = msg:get("PID.3.1") or ""
  local family = msg:get("PID.5.1") or ""
  local given = msg:get("PID.5.2") or ""
  local dob = msg:get("PID.7") or ""
  local sex = msg:get("PID.8") or "U"
  local pt_class = msg:get("PV1.2") or "O"
  local ward = msg:get("PV1.3.1") or "GEN"
  local admit_ts = msg:get("PV1.44") or ""

  local full_name = string.upper(family) .. ", " .. given
  msg:set("PID.5.1", string.upper(family))
  msg:set("PID.5.2", string.upper(given))
  if sex == "" then msg:set("PID.8", "U") end
  msg:set("MSH.3", "JOY_CONNECT")
  msg:set("MSH.4", "BENCH_HOSP")
  msg:set("PV1.3.4", "MAIN_FAC")
  msg:add_segment("NTE|1||Normalized " .. full_name .. " [" .. pt_class .. "/" .. ward .. "]", "PV1")

  ctx.metadata:set("mrn", mrn)
  ctx.metadata:set("event", msh_type .. "^" .. ev_type)
  ctx.metadata:set("ward", ward)
  ctx.flow_map:set("last_ctrl", ctrl_id)
  ctx.flow_map:set("dob", dob)
  ctx.flow_map:set("admit_ts", admit_ts)
  return msg
end
`

func BenchmarkTransformer30Line(b *testing.B) {
	ctx := context.Background()
	eng := NewEngine(EngineOptions{Pool: PoolOptions{MaxVMs: 4, RecycleAfter: 1_000_000}})
	comp, err := eng.Compile(ctx, Source{
		ID: "bench-xform", Name: "bench-xform.lua", Version: "1",
		Kind: KindTransformer, Code: benchLuaTransform30Line,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer comp.Close()

	baseDoc, err := hl7v2.Parse([]byte(benchHL7ADT), hl7v2.ParseOptions{})
	if err != nil {
		b.Fatal(err)
	}
	schema := MetadataSchema{"mrn": MetaString, "event": MetaString, "ward": MetaString}

	b.ReportAllocs()
	for b.Loop() {
		doc := baseDoc.Clone()
		_, err := eng.Run(ctx, comp, Input{
			MessageID: 1, FlowID: "bench", InboundType: "hl7v2", OutboundType: "hl7v2",
			ReceivedAt: time.Now(), Document: doc, MetadataSchema: schema,
		})
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFilter(b *testing.B) {
	ctx := context.Background()
	eng := NewEngine(EngineOptions{Pool: PoolOptions{MaxVMs: 4, RecycleAfter: 1_000_000}})
	comp, err := eng.Compile(ctx, Source{
		ID: "bench-flt", Name: "bench-flt.lua", Version: "1",
		Kind: KindFilter,
		Code: `function filter(msg, ctx)
  local tp = msg:get("MSH.9.1")
  local ev = msg:get("MSH.9.2")
  return tp == "ADT" and (ev == "A01" or ev == "A08")
end`,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer comp.Close()

	doc, err := hl7v2.Parse([]byte(benchHL7ADT), hl7v2.ParseOptions{})
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	for b.Loop() {
		out, err := eng.Run(ctx, comp, Input{
			MessageID: 1, FlowID: "bench", InboundType: "hl7v2", OutboundType: "hl7v2",
			ReceivedAt: time.Now(), Document: doc,
		})
		if err != nil || !out.Accepted {
			b.Fatalf("unexpected filter output (%+v, %v)", out, err)
		}
	}
}

func BenchmarkHL7ToJSON(b *testing.B) {
	ctx := context.Background()
	eng := NewEngine(EngineOptions{Pool: PoolOptions{MaxVMs: 4, RecycleAfter: 1_000_000}})
	comp, err := eng.Compile(ctx, Source{
		ID: "bench-json", Name: "bench-json.lua", Version: "1",
		Kind: KindTransformer,
		Code: `function transform(msg, ctx)
  return json.encode({
    control_id = msg:get("MSH.10"),
    mrn = msg:get("PID.3.1"),
    family = msg:get("PID.5.1"),
    given = msg:get("PID.5.2"),
    dob = msg:get("PID.7"),
    ward = msg:get("PV1.3.1"),
  })
end`,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer comp.Close()

	doc, err := hl7v2.Parse([]byte(benchHL7ADT), hl7v2.ParseOptions{})
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	for b.Loop() {
		out, err := eng.Run(ctx, comp, Input{
			MessageID: 1, FlowID: "bench", InboundType: "hl7v2", OutboundType: "json",
			ReceivedAt: time.Now(), Document: doc,
		})
		if err != nil || (!out.HasRawString && len(out.RawOutput) == 0 && out.RawString == "") {
			b.Fatalf("unexpected HL7->JSON output (%+v, %v)", out, err)
		}
	}
}
