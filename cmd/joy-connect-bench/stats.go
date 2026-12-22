// SPDX-License-Identifier: MPL-2.0

package main

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"time"
)

// LatencyStats summarizes duration distribution in milliseconds.
type LatencyStats struct {
	Count  int     `json:"count"`
	MinMs  float64 `json:"min_ms"`
	P50Ms  float64 `json:"p50_ms"`
	P95Ms  float64 `json:"p95_ms"`
	P99Ms  float64 `json:"p99_ms"`
	MaxMs  float64 `json:"max_ms"`
	MeanMs float64 `json:"mean_ms"`
}

// TargetResult checks one measured metric against SPEC.md §14 / §16 thresholds.
type TargetResult struct {
	Name   string `json:"name"`
	Actual string `json:"actual"`
	Target string `json:"target"`
	Pass   bool   `json:"pass"`
}

// MLLPReport captures results from the MLLP throughput and ACK latency benchmark.
type MLLPReport struct {
	Address     string       `json:"address"`
	Mode        string       `json:"mode"`
	Messages    int          `json:"messages"`
	Workers     int          `json:"workers"`
	PayloadSize int          `json:"payload_bytes"`
	ElapsedMs   float64      `json:"elapsed_ms"`
	Throughput  float64      `json:"throughput_msg_per_sec"`
	Latency     LatencyStats `json:"latency"`
}

// ScriptReport captures results from the pooled 30-line Lua transformer benchmark.
type ScriptReport struct {
	Messages   int          `json:"messages"`
	Workers    int          `json:"workers"`
	ElapsedMs  float64      `json:"elapsed_ms"`
	Throughput float64      `json:"throughput_msg_per_sec"`
	Latency    LatencyStats `json:"latency"`
}

// SearchReport captures Parquet zstd compression ratio and catalog/trigram search latencies.
type SearchReport struct {
	RealFiles             int          `json:"real_files"`
	RealRows              int          `json:"real_rows"`
	SyntheticCatalogFiles int          `json:"synthetic_catalog_files"`
	LogicalMessages       int64        `json:"logical_messages"`
	RawBytes              int64        `json:"raw_bytes"`
	ParquetBytes          int64        `json:"parquet_bytes"`
	CompressionRatio      float64      `json:"compression_ratio"`
	MetaQueries           int          `json:"meta_queries"`
	MetaPrunePct          float64      `json:"meta_prune_pct"`
	MetaLatency           LatencyStats `json:"meta_latency"`
	TrigramQueries        int          `json:"trigram_queries"`
	TrigramPrunePct       float64      `json:"trigram_prune_pct"`
	TrigramLatency        LatencyStats `json:"trigram_latency"`
}

// DICOMStreamReport captures bounded-memory DICOM Part 10 streaming ingest/egress metrics.
type DICOMStreamReport struct {
	SizeMB        int     `json:"size_mb"`
	Encrypted     bool    `json:"encrypted"`
	RoundTrip     bool    `json:"roundtrip"`
	ElapsedMs     float64 `json:"elapsed_ms"`
	ThroughputMiB float64 `json:"throughput_mib_per_sec"`
	BaselineHeapB uint64  `json:"baseline_heap_bytes"`
	PeakHeapB     uint64  `json:"peak_heap_bytes"`
	HeapDeltaMB   float64 `json:"heap_delta_mb"`
	BlobSHA256    string  `json:"blob_sha256"`
}

// BenchReport aggregates benchmark results across subcommands.
type BenchReport struct {
	Suite       string             `json:"suite"`
	Quick       bool               `json:"quick"`
	MLLP        *MLLPReport        `json:"mllp,omitempty"`
	Script      *ScriptReport      `json:"script,omitempty"`
	Search      *SearchReport      `json:"search,omitempty"`
	DICOMStream *DICOMStreamReport `json:"dicom_stream,omitempty"`
	Targets     []TargetResult     `json:"targets,omitempty"`
	AllPassed   bool               `json:"all_passed"`
}

func computeLatencyStats(samples []time.Duration) LatencyStats {
	n := len(samples)
	if n == 0 {
		return LatencyStats{}
	}
	sorted := make([]time.Duration, n)
	copy(sorted, samples)
	slices.SortFunc(sorted, func(a, b time.Duration) int { return cmp.Compare(a, b) })

	var sum time.Duration
	for _, d := range sorted {
		sum += d
	}
	return LatencyStats{
		Count:  n,
		MinMs:  durMs(sorted[0]),
		P50Ms:  durMs(percentile(sorted, 0.50)),
		P95Ms:  durMs(percentile(sorted, 0.95)),
		P99Ms:  durMs(percentile(sorted, 0.99)),
		MaxMs:  durMs(sorted[n-1]),
		MeanMs: round3(float64(sum.Nanoseconds()) / float64(n) / 1e6),
	}
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func durMs(d time.Duration) float64 {
	return round3(float64(d.Nanoseconds()) / 1e6)
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}

func formatTargetsTable(targets []TargetResult) string {
	out := "\nNFR Targets:\n"
	for _, t := range targets {
		status := "PASS"
		if !t.Pass {
			status = "FAIL"
		}
		out += fmt.Sprintf("  [%s] %-26s actual=%-14s target=%s\n", status, t.Name, t.Actual, t.Target)
	}
	return out
}
