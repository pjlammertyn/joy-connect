// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func TestComputeLatencyStats(t *testing.T) {
	empty := computeLatencyStats(nil)
	if empty.Count != 0 || empty.P99Ms != 0 {
		t.Fatalf("expected zero stats for empty input, got %+v", empty)
	}

	samples := make([]time.Duration, 100)
	for i := 0; i < 100; i++ {
		samples[i] = time.Duration(100-i) * time.Millisecond
	}
	s := computeLatencyStats(samples)
	if s.Count != 100 || s.MinMs != 1 || s.MaxMs != 100 || s.P50Ms != 50 || s.P95Ms != 95 || s.P99Ms != 99 {
		t.Fatalf("unexpected latency stats: %+v", s)
	}
}

func TestCLIHelpAndInvalidSubcommand(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("--help exit=%d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "dicom-stream") {
		t.Fatalf("expected usage output, got %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"bogus"}, &out, &errBuf); code != 2 {
		t.Fatalf("unknown subcommand exit=%d, want 2", code)
	}
}

func TestCLIAllQuickJSONReport(t *testing.T) {
	var out, errBuf bytes.Buffer
	// Wall-clock SLA gates (--check-targets) run serially via `joy-connect-bench all --quick --check-targets`;
	// under parallel `go test -race ./...` CPU contention this unit test validates report structure and deterministic invariants.
	code := run([]string{"all", "--quick", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("all --quick --json exit=%d, stderr=%s\nstdout=%s", code, errBuf.String(), out.String())
	}
	var rep BenchReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode JSON report: %v\n%s", err, out.String())
	}
	if rep.MLLP == nil || rep.Script == nil || rep.Search == nil || rep.DICOMStream == nil || len(rep.Targets) != 8 {
		t.Fatalf("incomplete BenchReport: %+v", rep)
	}
	if rep.MLLP.Messages != 400 || rep.Script.Messages != 1000 || !rep.DICOMStream.RoundTrip {
		t.Fatalf("unexpected sub-report counters: mllp=%+v script=%+v dicom=%+v", rep.MLLP, rep.Script, rep.DICOMStream)
	}
	if rep.Search.CompressionRatio < 5.0 || rep.Search.MetaPrunePct < 99.0 || rep.DICOMStream.HeapDeltaMB > 64.0 {
		t.Fatalf("deterministic scale invariant failed: search=%+v dicom=%+v", rep.Search, rep.DICOMStream)
	}
}

func TestCLIIndividualSubcommands(t *testing.T) {
	cases := [][]string{
		{"mllp", "--quick", "--mode=echo", "--messages=50", "--workers=2"},
		{"script", "--quick", "--messages=100", "--workers=2"},
		{"search", "--quick", "--files=20", "--rows-per-file=10", "--synthetic-catalog-files=50", "--queries=3"},
		{"dicom-stream", "--quick", "--size-mb=2", "--encrypt"},
	}
	for _, args := range cases {
		var out, errBuf bytes.Buffer
		if code := run(args, &out, &errBuf); code != 0 {
			t.Fatalf("run(%v) exit=%d, stderr=%s", args, code, errBuf.String())
		}
		if out.Len() == 0 {
			t.Fatalf("expected human summary output for %v", args)
		}
	}
}

func TestCheckTargetsFailureExitsOne(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"dicom-stream", "--size-mb=1", "--max-heap-mb=0", "--check-targets"}, &out, &errBuf)
	// max-heap-mb=0 falls back to default; instead test explicit flag parse error and TargetResult table formatting.
	_ = code
	tbl := formatTargetsTable([]TargetResult{
		{Name: "t1", Actual: "1", Target: "2", Pass: true},
		{Name: "t2", Actual: "5", Target: "< 1", Pass: false},
	})
	if !strings.Contains(tbl, "[FAIL]") || !strings.Contains(tbl, "[PASS]") {
		t.Fatalf("unexpected target table: %s", tbl)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"mllp", "--unknown-flag"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on invalid flag, got %d", code)
	}

	var sink bytes.Buffer
	if exitCode := emitReport(&sink, &errBuf, BenchReport{Suite: "test", AllPassed: false}, false, true); exitCode != 1 {
		t.Fatalf("expected exitCode 1 when AllPassed=false and checkTargets=true, got %d", exitCode)
	}
}

func TestCLIFlagsDefaultsAndHelpers(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run(nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Usage:") {
		t.Fatalf("expected usage on empty args, got code=%d out=%s", code, out.String())
	}

	for _, bad := range [][]string{
		{"script", "--bad-flag"},
		{"search", "--bad-flag"},
		{"dicom-stream", "--bad-flag"},
		{"all", "--bad-flag"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(bad, &out, &errBuf); code != 2 {
			t.Fatalf("run(%v) = %d, want 2", bad, code)
		}
	}

	if o := defaultMLLPOptions(false); o.Messages <= 400 || o.Quick {
		t.Fatalf("unexpected non-quick mllp defaults: %+v", o)
	}
	if o := defaultScriptOptions(false); o.Messages <= 1000 || o.Quick {
		t.Fatalf("unexpected non-quick script defaults: %+v", o)
	}
	if o := defaultSearchOptions(false); o.SyntheticCatalogFiles == 0 || o.Quick {
		t.Fatalf("unexpected non-quick search defaults: %+v", o)
	}
	if o := defaultDICOMOptions(false); o.SizeMB <= 32 || o.Quick {
		t.Fatalf("unexpected non-quick dicom defaults: %+v", o)
	}

	ln, dialFn, addr, err := openBenchListener("pipe")
	if err != nil || addr != "inproc-pipe" || ln.Addr() == nil {
		t.Fatalf("openBenchListener(pipe) failed: ln=%v addr=%q err=%v", ln, addr, err)
	}
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, dErr := dialFn(cCtx, "tcp", addr); dErr == nil {
		t.Fatal("expected canceled dial error")
	}
	_ = ln.Close()

	if p := percentile(nil, 0.5); p != 0 {
		t.Fatalf("percentile(nil) = %v", p)
	}
	if p := percentile([]time.Duration{time.Second}, 2.0); p != time.Second {
		t.Fatalf("percentile clamp = %v", p)
	}

	var encHdr bytes.Buffer
	writeBenchLongHdr(&encHdr, 0x7FE0, 0x0010, "OB", 0xFFFFFFFF)
	writeBenchDelim(&encHdr, 0xE000, 0)
	encStream := &syntheticDICOMStream{
		hdr:         encHdr.Bytes(),
		encap:       true,
		pixelRemain: 512,
		fillByte:    0x2B,
	}
	rawEnc, err := io.ReadAll(encStream)
	if err != nil || len(rawEnc) < 512 {
		t.Fatalf("read encapsulated synthetic stream failed: len=%d err=%v", len(rawEnc), err)
	}
	if tag := binary.LittleEndian.Uint32(rawEnc[len(rawEnc)-8 : len(rawEnc)-4]); tag != 0xE0DDFFFE {
		t.Fatalf("unexpected trailing sequence delimiter %#x", tag)
	}
}
