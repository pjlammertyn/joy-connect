// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	"github.com/pjlammertyn/joy-connect/internal/script"
)

type scriptBenchOptions struct {
	Messages int
	Workers  int
	Quick    bool
}

func defaultScriptOptions(quick bool) scriptBenchOptions {
	maxProcs := runtime.GOMAXPROCS(0)
	if maxProcs < 1 {
		maxProcs = 1
	}
	if quick {
		workers := 4
		if workers > maxProcs {
			workers = maxProcs
		}
		return scriptBenchOptions{Messages: 1000, Workers: workers, Quick: true}
	}
	return scriptBenchOptions{Messages: 20000, Workers: maxProcs, Quick: false}
}

func runScriptCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("script", flag.ContinueOnError)
	fs.SetOutput(stderr)
	quick := fs.Bool("quick", false, "Use compact CI-friendly iteration count")
	asJSON := fs.Bool("json", false, "Emit JSON report")
	checkTargets := fs.Bool("check-targets", false, "Exit non-zero if p99 target fails")
	msgs := fs.Int("messages", 0, "Total Lua script invocations")
	workers := fs.Int("workers", 0, "Concurrent worker goroutines")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	opts := defaultScriptOptions(*quick)
	if *msgs > 0 {
		opts.Messages = *msgs
	}
	if *workers > 0 {
		opts.Workers = *workers
	}

	rep, targets, err := runScriptBench(ctx, opts)
	if err != nil {
		fmt.Fprintf(stderr, "script benchmark failed: %v\n", err)
		return 1
	}
	allPass := true
	for _, t := range targets {
		if !t.Pass {
			allPass = false
		}
	}
	return emitReport(stdout, stderr, BenchReport{
		Suite:     "script",
		Quick:     opts.Quick,
		Script:    &rep,
		Targets:   targets,
		AllPassed: allPass,
	}, *asJSON, *checkTargets)
}

const benchTransformerLua = `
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

const sampleHL7ADT = "MSH|^~\\&|HIS_APP|METRO_HOSP|LAB_SYS|CENTRAL|20261213100000||ADT^A01|CTRL10001|P|2.5.1|||AL|NE\r" +
	"EVN|A01|20261213100000\r" +
	"PID|1||MRN998877^^^HOSP^MR||Doe^Jane^A||19850412|F|||123 Main St^^Springfield^IL^62701||(555)555-1212|||S||ACCT12345\r" +
	"PV1|1|I|WARD3B^301^A^METRO||||123456^Smith^Robert^Dr|||MED||||ADM|||123456^Smith^Robert|||SELF|||||||||||||||||||||||20261213095500\r" +
	"OBX|1|NM|8302-2^Height^LN||172|cm|150-200|N|||F\r" +
	"OBX|2|NM|29463-7^Weight^LN||68|kg|45-120|N|||F\r"

func runScriptBench(ctx context.Context, opts scriptBenchOptions) (ScriptReport, []TargetResult, error) {
	if opts.Messages <= 0 {
		opts.Messages = 1000
	}
	if opts.Workers <= 0 {
		opts.Workers = 4
	}
	poolMax := opts.Workers
	if poolMax < 8 {
		poolMax = 8
	}

	eng := script.NewEngine(script.EngineOptions{
		Pool: script.PoolOptions{
			MaxVMs:       poolMax,
			AcquireWait:  5 * time.Second,
			RecycleAfter: 50000,
		},
	})
	comp, err := eng.Compile(ctx, script.Source{
		ID:      "bench_adt_transform",
		Name:    "bench_adt_transform.lua",
		Version: "1",
		Kind:    script.KindTransformer,
		Code:    benchTransformerLua,
	})
	if err != nil {
		return ScriptReport{}, nil, fmt.Errorf("compile lua: %w", err)
	}
	defer comp.Close()

	baseMsg, err := hl7v2.Parse([]byte(sampleHL7ADT), hl7v2.ParseOptions{})
	if err != nil {
		return ScriptReport{}, nil, err
	}
	schema := script.MetadataSchema{
		"mrn":   script.MetaString,
		"event": script.MetaString,
		"ward":  script.MetaString,
	}

	// Warm up all pool VMs concurrently before timing.
	startWarm := make(chan struct{})
	var warmErr atomic.Value
	var warmWG sync.WaitGroup
	for i := 0; i < opts.Workers; i++ {
		warmWG.Add(1)
		go func(id int) {
			defer warmWG.Done()
			<-startWarm
			for j := 0; j < 4; j++ {
				if _, wErr := eng.Run(ctx, comp, script.Input{
					MessageID:      int64(id*4 + j + 1),
					FlowID:         "bench-flow",
					FlowName:       "Bench Flow",
					ConnectorName:  "lua-transform",
					ReceivedAt:     time.Now(),
					InboundType:    "hl7v2",
					OutboundType:   "hl7v2",
					Document:       baseMsg.Clone(),
					MetadataSchema: schema,
				}); wErr != nil {
					warmErr.CompareAndSwap(nil, wErr)
					return
				}
			}
		}(i)
	}
	close(startWarm)
	warmWG.Wait()
	if v := warmErr.Load(); v != nil {
		return ScriptReport{}, nil, fmt.Errorf("warmup: %w", v.(error))
	}
	runtime.GC()

	samples := make([]time.Duration, opts.Messages)
	var next atomic.Int64
	var firstErr atomic.Value

	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < opts.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				idx := int(next.Add(1) - 1)
				if idx >= opts.Messages {
					return
				}
				doc := baseMsg.Clone()
				t0 := time.Now()
				_, rErr := eng.Run(ctx, comp, script.Input{
					MessageID:      int64(idx + 1),
					FlowID:         "bench-flow",
					FlowName:       "Bench Flow",
					ConnectorName:  "lua-transform",
					ReceivedAt:     t0,
					InboundType:    "hl7v2",
					OutboundType:   "hl7v2",
					Document:       doc,
					MetadataSchema: schema,
				})
				samples[idx] = time.Since(t0)
				if rErr != nil {
					firstErr.CompareAndSwap(nil, rErr)
					return
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	if v := firstErr.Load(); v != nil {
		return ScriptReport{}, nil, v.(error)
	}

	stats := computeLatencyStats(samples)
	tp := float64(opts.Messages) / elapsed.Seconds()
	rep := ScriptReport{
		Messages:   opts.Messages,
		Workers:    opts.Workers,
		ElapsedMs:  durMs(elapsed),
		Throughput: round3(tp),
		Latency:    stats,
	}
	targets := []TargetResult{
		{
			Name:   "script_lua_p99",
			Actual: fmt.Sprintf("%.3f ms", stats.P99Ms),
			Target: "< 2.000 ms",
			Pass:   stats.P99Ms < 2.0,
		},
	}
	return rep, targets, nil
}
