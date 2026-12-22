// SPDX-License-Identifier: MPL-2.0

package metrics

import (
	"testing"
)

func TestRegistrySnapshot(t *testing.T) {
	reg, err := NewRegistry()
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	reg.CounterVec("test_requests_total", "Total requests.", "method").With("GET").Add(5)
	reg.GaugeVec("test_inflight", "Inflight count.", "flow").With("f1").Set(3.5)

	h := reg.HistogramVec("test_latency_seconds", "Latency.", []float64{0.1, 1.0}, "route").With("/livez")
	h.Observe(0.05) // <= 0.1
	h.Observe(0.5)  // <= 1.0
	h.Observe(2.5)  // > 1.0 (+Inf)

	fams := reg.Snapshot()
	byName := make(map[string]MetricFamilySnapshot, len(fams))
	for _, f := range fams {
		byName[f.Name] = f
	}

	c := byName["test_requests_total"]
	if c.Kind != "counter" || len(c.Counters) != 1 || c.Counters[0].Value != 5 || c.Counters[0].Labels["method"] != "GET" {
		t.Fatalf("unexpected counter snapshot: %+v", c)
	}

	g := byName["test_inflight"]
	if g.Kind != "gauge" || len(g.Gauges) != 1 || g.Gauges[0].Value != 3.5 || g.Gauges[0].Labels["flow"] != "f1" {
		t.Fatalf("unexpected gauge snapshot: %+v", g)
	}

	hs := byName["test_latency_seconds"]
	if hs.Kind != "histogram" || len(hs.Histograms) != 1 {
		t.Fatalf("unexpected histogram snapshot: %+v", hs)
	}
	pt := hs.Histograms[0]
	if pt.Count != 3 || len(pt.BucketCounts) != 3 || pt.BucketCounts[0] != 1 || pt.BucketCounts[1] != 1 || pt.BucketCounts[2] != 1 {
		t.Fatalf("unexpected histogram buckets: %+v", pt)
	}
}
