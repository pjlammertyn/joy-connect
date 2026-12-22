// SPDX-License-Identifier: MPL-2.0

package metrics

import (
	"math"
	"sort"
	"sync"
	"sync/atomic"
)

// DefaultBuckets provides standard latency histogram buckets in seconds.
var DefaultBuckets = []float64{0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// Counter is a lock-free monotonically increasing integer counter.
type Counter struct {
	v atomic.Uint64
}

// Inc increments the counter by 1.
func (c *Counter) Inc() {
	c.v.Add(1)
}

// Add adds delta to the counter.
func (c *Counter) Add(delta uint64) {
	if delta == 0 {
		return
	}
	c.v.Add(delta)
}

// Value returns the current counter value.
func (c *Counter) Value() uint64 {
	return c.v.Load()
}

// Gauge is a lock-free float64 gauge stored atomically via bit-CAS.
type Gauge struct {
	bits atomic.Uint64
}

// Set stores v as the current gauge value.
func (g *Gauge) Set(v float64) {
	g.bits.Store(math.Float64bits(v))
}

// Inc increments the gauge by 1.
func (g *Gauge) Inc() {
	g.Add(1)
}

// Dec decrements the gauge by 1.
func (g *Gauge) Dec() {
	g.Add(-1)
}

// Add atomically adds delta to the gauge.
func (g *Gauge) Add(delta float64) {
	for {
		oldBits := g.bits.Load()
		nextBits := math.Float64bits(math.Float64frombits(oldBits) + delta)
		if g.bits.CompareAndSwap(oldBits, nextBits) {
			return
		}
	}
}

// Value returns the current gauge value.
func (g *Gauge) Value() float64 {
	return math.Float64frombits(g.bits.Load())
}

// Histogram records observations into fixed, sorted upper-bound buckets.
type Histogram struct {
	bounds  []float64
	buckets []atomic.Uint64
	count   atomic.Uint64
	sumBits atomic.Uint64
}

func newHistogram(bounds []float64) *Histogram {
	if len(bounds) == 0 {
		bounds = DefaultBuckets
	}
	cp := make([]float64, len(bounds))
	copy(cp, bounds)
	sort.Float64s(cp)
	return &Histogram{
		bounds:  cp,
		buckets: make([]atomic.Uint64, len(cp)),
	}
}

// Observe records a sample value into the histogram.
func (h *Histogram) Observe(v float64) {
	h.count.Add(1)
	for {
		oldBits := h.sumBits.Load()
		nextBits := math.Float64bits(math.Float64frombits(oldBits) + v)
		if h.sumBits.CompareAndSwap(oldBits, nextBits) {
			break
		}
	}
	// Increment only the first matching bucket; exposition computes cumulative sums.
	for i, ub := range h.bounds {
		if v <= ub {
			h.buckets[i].Add(1)
			break
		}
	}
}

type histogramSnapshot struct {
	bounds     []float64
	cumulative []uint64
	count      uint64
	sum        float64
}

func (h *Histogram) snapshot() histogramSnapshot {
	cum := make([]uint64, len(h.bounds))
	var running uint64
	for i := range h.bounds {
		running += h.buckets[i].Load()
		cum[i] = running
	}
	return histogramSnapshot{
		bounds:     h.bounds,
		cumulative: cum,
		count:      h.count.Load(),
		sum:        math.Float64frombits(h.sumBits.Load()),
	}
}

type seriesKey string

func makeSeriesKey(values []string) seriesKey {
	if len(values) == 0 {
		return ""
	}
	var size int
	for _, v := range values {
		size += len(v) + 1
	}
	buf := make([]byte, 0, size)
	for i, v := range values {
		if i > 0 {
			buf = append(buf, 0)
		}
		buf = append(buf, v...)
	}
	return seriesKey(buf)
}

// CounterVec holds counters partitioned by fixed label names with a cardinality cap.
type CounterVec struct {
	reg        *Registry
	name       string
	help       string
	labelNames []string
	mu         sync.RWMutex
	series     map[seriesKey]*counterSeries
	noop       Counter
}

type counterSeries struct {
	values  []string
	counter Counter
}

// With returns the Counter for the given label values (matching registration order).
func (cv *CounterVec) With(labelValues ...string) *Counter {
	vals := normalizeLabelValues(cv.labelNames, labelValues)
	key := makeSeriesKey(vals)

	cv.mu.RLock()
	s, ok := cv.series[key]
	cv.mu.RUnlock()
	if ok {
		return &s.counter
	}

	cv.mu.Lock()
	defer cv.mu.Unlock()
	if s, ok := cv.series[key]; ok {
		return &s.counter
	}
	if len(cv.series) >= cv.reg.maxCardinality {
		cv.reg.droppedSeries.Inc()
		return &cv.noop
	}
	s = &counterSeries{values: vals}
	cv.series[key] = s
	return &s.counter
}

// SeriesCount returns the number of registered label series.
func (cv *CounterVec) SeriesCount() int {
	cv.mu.RLock()
	defer cv.mu.RUnlock()
	return len(cv.series)
}

// GaugeVec holds gauges partitioned by fixed label names with a cardinality cap.
type GaugeVec struct {
	reg        *Registry
	name       string
	help       string
	labelNames []string
	mu         sync.RWMutex
	series     map[seriesKey]*gaugeSeries
	noop       Gauge
}

type gaugeSeries struct {
	values []string
	gauge  Gauge
}

// With returns the Gauge for the given label values.
func (gv *GaugeVec) With(labelValues ...string) *Gauge {
	vals := normalizeLabelValues(gv.labelNames, labelValues)
	key := makeSeriesKey(vals)

	gv.mu.RLock()
	s, ok := gv.series[key]
	gv.mu.RUnlock()
	if ok {
		return &s.gauge
	}

	gv.mu.Lock()
	defer gv.mu.Unlock()
	if s, ok := gv.series[key]; ok {
		return &s.gauge
	}
	if len(gv.series) >= gv.reg.maxCardinality {
		gv.reg.droppedSeries.Inc()
		return &gv.noop
	}
	s = &gaugeSeries{values: vals}
	gv.series[key] = s
	return &s.gauge
}

// HistogramVec holds histograms partitioned by fixed label names with a cardinality cap.
type HistogramVec struct {
	reg        *Registry
	name       string
	help       string
	labelNames []string
	bounds     []float64
	mu         sync.RWMutex
	series     map[seriesKey]*histogramSeries
	noop       *Histogram
}

type histogramSeries struct {
	values []string
	hist   *Histogram
}

// With returns the Histogram for the given label values.
func (hv *HistogramVec) With(labelValues ...string) *Histogram {
	vals := normalizeLabelValues(hv.labelNames, labelValues)
	key := makeSeriesKey(vals)

	hv.mu.RLock()
	s, ok := hv.series[key]
	hv.mu.RUnlock()
	if ok {
		return s.hist
	}

	hv.mu.Lock()
	defer hv.mu.Unlock()
	if s, ok := hv.series[key]; ok {
		return s.hist
	}
	if len(hv.series) >= hv.reg.maxCardinality {
		hv.reg.droppedSeries.Inc()
		return hv.noop
	}
	s = &histogramSeries{values: vals, hist: newHistogram(hv.bounds)}
	hv.series[key] = s
	return s.hist
}

func normalizeLabelValues(labelNames, labelValues []string) []string {
	out := make([]string, len(labelNames))
	copy(out, labelValues)
	return out
}
