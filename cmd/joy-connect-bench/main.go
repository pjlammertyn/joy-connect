// SPDX-License-Identifier: MPL-2.0

// Command joy-connect-bench runs scale, latency, pruning, and bounded-memory benchmarks
// against Joy Connect subsystems to validate SPEC.md §14 and §16 NFR targets.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage(stdout)
		return 0
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	ctx := context.Background()
	switch sub {
	case "mllp":
		return runMLLPCmd(ctx, rest, stdout, stderr)
	case "script":
		return runScriptCmd(ctx, rest, stdout, stderr)
	case "search":
		return runSearchCmd(ctx, rest, stdout, stderr)
	case "dicom-stream":
		return runDICOMCmd(ctx, rest, stdout, stderr)
	case "all":
		return runAllCmd(ctx, rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: joy-connect-bench <subcommand> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Subcommands:")
	fmt.Fprintln(w, "  all           Run mllp, script, search, and dicom-stream suites")
	fmt.Fprintln(w, "  mllp          Benchmark MLLP HL7 ADT throughput & ACK latency (SPEC §14)")
	fmt.Fprintln(w, "  script        Benchmark pooled 30-line Lua ADT transformer (SPEC §14)")
	fmt.Fprintln(w, "  search        Benchmark Parquet zstd ratio, Bloom/trigram pruning & search (SPEC §14)")
	fmt.Fprintln(w, "  dicom-stream  Benchmark streaming DICOM Part 10 heap bound up to 4 GiB (SPEC §16)")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Common flags: --quick, --json, --check-targets")
}

func runAllCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("all", flag.ContinueOnError)
	fs.SetOutput(stderr)
	quick := fs.Bool("quick", false, "Use compact CI-friendly dataset/message counts")
	asJSON := fs.Bool("json", false, "Emit JSON report")
	checkTargets := fs.Bool("check-targets", false, "Exit non-zero if any §14/§16 target fails")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	mllpOpts := defaultMLLPOptions(*quick)
	scriptOpts := defaultScriptOptions(*quick)
	searchOpts := defaultSearchOptions(*quick)
	dicomOpts := defaultDICOMOptions(*quick)

	report := BenchReport{Suite: "all", Quick: *quick, AllPassed: true}

	mRep, mTargets, err := runMLLPBench(ctx, mllpOpts)
	if err != nil {
		fmt.Fprintf(stderr, "mllp benchmark failed: %v\n", err)
		return 1
	}
	report.MLLP = &mRep
	report.Targets = append(report.Targets, mTargets...)

	sRep, sTargets, err := runScriptBench(ctx, scriptOpts)
	if err != nil {
		fmt.Fprintf(stderr, "script benchmark failed: %v\n", err)
		return 1
	}
	report.Script = &sRep
	report.Targets = append(report.Targets, sTargets...)

	qRep, qTargets, err := runSearchBench(ctx, searchOpts)
	if err != nil {
		fmt.Fprintf(stderr, "search benchmark failed: %v\n", err)
		return 1
	}
	report.Search = &qRep
	report.Targets = append(report.Targets, qTargets...)

	dRep, dTargets, err := runDICOMBench(ctx, dicomOpts)
	if err != nil {
		fmt.Fprintf(stderr, "dicom-stream benchmark failed: %v\n", err)
		return 1
	}
	report.DICOMStream = &dRep
	report.Targets = append(report.Targets, dTargets...)

	for _, t := range report.Targets {
		if !t.Pass {
			report.AllPassed = false
		}
	}
	return emitReport(stdout, stderr, report, *asJSON, *checkTargets)
}

func emitReport(stdout, stderr io.Writer, report BenchReport, asJSON, checkTargets bool) int {
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "encode report: %v\n", err)
			return 1
		}
	} else {
		printHumanReport(stdout, report)
	}
	if checkTargets && !report.AllPassed {
		return 1
	}
	return 0
}

func printHumanReport(w io.Writer, r BenchReport) {
	fmt.Fprintf(w, "=== joy-connect-bench (%s, quick=%v) ===\n", r.Suite, r.Quick)
	if r.MLLP != nil {
		fmt.Fprintf(w, "MLLP   [%s]: %d msgs (%d workers) -> %.1f msg/s | p50=%.3fms p95=%.3fms p99=%.3fms\n",
			r.MLLP.Mode, r.MLLP.Messages, r.MLLP.Workers, r.MLLP.Throughput,
			r.MLLP.Latency.P50Ms, r.MLLP.Latency.P95Ms, r.MLLP.Latency.P99Ms)
	}
	if r.Script != nil {
		fmt.Fprintf(w, "Script [lua ]: %d msgs (%d workers) -> %.1f msg/s | p50=%.3fms p95=%.3fms p99=%.3fms\n",
			r.Script.Messages, r.Script.Workers, r.Script.Throughput,
			r.Script.Latency.P50Ms, r.Script.Latency.P95Ms, r.Script.Latency.P99Ms)
	}
	if r.Search != nil {
		fmt.Fprintf(w, "Search [zstd]: %d real files (%d logical msgs), ratio=%.2fx | meta p95=%.3fms (prune=%.2f%%) | trigram p95=%.3fms (prune=%.2f%%)\n",
			r.Search.RealFiles, r.Search.LogicalMessages, r.Search.CompressionRatio,
			r.Search.MetaLatency.P95Ms, r.Search.MetaPrunePct,
			r.Search.TrigramLatency.P95Ms, r.Search.TrigramPrunePct)
	}
	if r.DICOMStream != nil {
		fmt.Fprintf(w, "DICOM  [strm]: %d MiB (enc=%v rt=%v) -> %.1f MiB/s | heap_delta=%.2f MiB\n",
			r.DICOMStream.SizeMB, r.DICOMStream.Encrypted, r.DICOMStream.RoundTrip,
			r.DICOMStream.ThroughputMiB, r.DICOMStream.HeapDeltaMB)
	}
	if len(r.Targets) > 0 {
		fmt.Fprint(w, formatTargetsTable(r.Targets))
	}
}
