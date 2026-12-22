// SPDX-License-Identifier: MPL-2.0

package metrics

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestCounterGaugeHistogramExposition(t *testing.T) {
	reg, err := NewRegistry()
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	c := reg.Counter("joyconnect_test_requests_total", "Total requests.\nWith newline and \\slash.")
	c.Inc()
	c.Add(4)
	if c.Value() != 5 {
		t.Fatalf("counter value = %d, want 5", c.Value())
	}

	g := reg.Gauge("joyconnect_test_queue_depth", "Current depth")
	g.Set(10.5)
	g.Inc()
	g.Dec()
	g.Add(-0.5)
	if g.Value() != 10.0 {
		t.Fatalf("gauge value = %v, want 10.0", g.Value())
	}

	hv := reg.HistogramVec("joyconnect_test_duration_seconds", "Duration\nin seconds", []float64{0.1, 0.5, 1.0}, "flow", "note")
	h := hv.With("adt", "line1\nline2\"quoted\"\\slash")
	h.Observe(0.05)
	h.Observe(0.4)
	h.Observe(2.0)

	var buf bytes.Buffer
	if err := reg.WriteText(&buf); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	out := buf.String()

	wantSnippets := []string{
		`# HELP joyconnect_test_requests_total Total requests.\nWith newline and \\slash.`,
		`# TYPE joyconnect_test_requests_total counter`,
		`joyconnect_test_requests_total 5`,
		`# TYPE joyconnect_test_queue_depth gauge`,
		`joyconnect_test_queue_depth 10`,
		`# TYPE joyconnect_test_duration_seconds histogram`,
		`joyconnect_test_duration_seconds_bucket{flow="adt",note="line1\nline2\"quoted\"\\slash",le="0.1"} 1`,
		`joyconnect_test_duration_seconds_bucket{flow="adt",note="line1\nline2\"quoted\"\\slash",le="0.5"} 2`,
		`joyconnect_test_duration_seconds_bucket{flow="adt",note="line1\nline2\"quoted\"\\slash",le="1"} 2`,
		`joyconnect_test_duration_seconds_bucket{flow="adt",note="line1\nline2\"quoted\"\\slash",le="+Inf"} 3`,
		`joyconnect_test_duration_seconds_sum{flow="adt",note="line1\nline2\"quoted\"\\slash"} 2.45`,
		`joyconnect_test_duration_seconds_count{flow="adt",note="line1\nline2\"quoted\"\\slash"} 3`,
	}
	for _, want := range wantSnippets {
		if !strings.Contains(out, want) {
			t.Errorf("exposition missing %q\nfull output:\n%s", want, out)
		}
	}

	// HTTP handler check
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("Content-Type = %q", ct)
	}
}

func TestCardinalityCap(t *testing.T) {
	reg, err := NewRegistry(WithMaxCardinality(3))
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	cv := reg.CounterVec("joyconnect_events_total", "Events", "flow")
	for i := 0; i < 10; i++ {
		cv.With(string(rune('a' + i))).Inc()
	}

	if got := cv.SeriesCount(); got != 3 {
		t.Fatalf("SeriesCount = %d, want 3", got)
	}
	if got := reg.DroppedSeriesTotal(); got != 7 {
		t.Fatalf("DroppedSeriesTotal = %d, want 7", got)
	}

	var buf bytes.Buffer
	if err := reg.WriteText(&buf); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	if !strings.Contains(buf.String(), "joyconnect_metrics_cardinality_dropped_total 7") {
		t.Fatalf("expected cardinality dropped counter in output:\n%s", buf.String())
	}
}

func TestWriterMetricsAndConcurrency(t *testing.T) {
	reg, err := NewRegistry()
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	wm := RegisterWriterMetrics(reg)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				wm.QueueDepth.Set(float64(i))
				wm.UnitSeconds.With("flow-1", "normal").Observe(0.002)
				wm.GroupSize.Observe(float64(id + 1))
				if i%50 == 0 {
					var b bytes.Buffer
					if err := reg.WriteText(&b); err != nil {
						t.Errorf("WriteText: %v", err)
					}
				}
			}
		}(g)
	}
	wg.Wait()
}

func BenchmarkCounterInc(b *testing.B) {
	reg, err := NewRegistry()
	if err != nil {
		b.Fatal(err)
	}
	c := reg.Counter("joyconnect_bench_total", "Benchmark counter")
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			c.Inc()
		}
	})
}
