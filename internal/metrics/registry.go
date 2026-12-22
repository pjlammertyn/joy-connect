// SPDX-License-Identifier: MPL-2.0

package metrics

import (
	"fmt"
	"sort"
	"sync"
)

const defaultMaxCardinality = 1024

// RegistryOption configures a Registry.
type RegistryOption func(*Registry) error

// WithMaxCardinality limits distinct label combinations per vector metric.
func WithMaxCardinality(limit int) RegistryOption {
	return func(r *Registry) error {
		if limit <= 0 {
			return fmt.Errorf("max cardinality must be positive, got %d", limit)
		}
		r.maxCardinality = limit
		return nil
	}
}

// Registry owns a set of metrics without global mutable state.
type Registry struct {
	mu             sync.RWMutex
	maxCardinality int
	counters       map[string]*CounterVec
	gauges         map[string]*GaugeVec
	histograms     map[string]*HistogramVec
	droppedSeries  *Counter
}

// NewRegistry creates a new isolated metrics Registry.
func NewRegistry(opts ...RegistryOption) (*Registry, error) {
	r := &Registry{
		maxCardinality: defaultMaxCardinality,
		counters:       make(map[string]*CounterVec),
		gauges:         make(map[string]*GaugeVec),
		histograms:     make(map[string]*HistogramVec),
	}
	for _, opt := range opts {
		if err := opt(r); err != nil {
			return nil, err
		}
	}
	r.droppedSeries = r.Counter(
		"joyconnect_metrics_cardinality_dropped_total",
		"Total metric label series dropped after hitting per-metric cardinality limit.",
	)
	return r, nil
}

// DroppedSeriesTotal reports how many distinct label series were dropped due to cardinality limits.
func (r *Registry) DroppedSeriesTotal() uint64 {
	return r.droppedSeries.Value()
}

// Counter registers or returns an unlabelled Counter.
func (r *Registry) Counter(name, help string) *Counter {
	return r.CounterVec(name, help).With()
}

// CounterVec registers or returns a labelled CounterVec.
func (r *Registry) CounterVec(name, help string, labelNames ...string) *CounterVec {
	validateMetricName(name)
	validateLabelNames(labelNames)

	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.counters[name]; ok {
		return existing
	}
	cv := &CounterVec{
		reg:        r,
		name:       name,
		help:       help,
		labelNames: append([]string(nil), labelNames...),
		series:     make(map[seriesKey]*counterSeries),
	}
	r.counters[name] = cv
	return cv
}

// Gauge registers or returns an unlabelled Gauge.
func (r *Registry) Gauge(name, help string) *Gauge {
	return r.GaugeVec(name, help).With()
}

// GaugeVec registers or returns a labelled GaugeVec.
func (r *Registry) GaugeVec(name, help string, labelNames ...string) *GaugeVec {
	validateMetricName(name)
	validateLabelNames(labelNames)

	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.gauges[name]; ok {
		return existing
	}
	gv := &GaugeVec{
		reg:        r,
		name:       name,
		help:       help,
		labelNames: append([]string(nil), labelNames...),
		series:     make(map[seriesKey]*gaugeSeries),
	}
	r.gauges[name] = gv
	return gv
}

// Histogram registers or returns an unlabelled Histogram.
func (r *Registry) Histogram(name, help string, bounds []float64) *Histogram {
	return r.HistogramVec(name, help, bounds).With()
}

// HistogramVec registers or returns a labelled HistogramVec.
func (r *Registry) HistogramVec(name, help string, bounds []float64, labelNames ...string) *HistogramVec {
	validateMetricName(name)
	validateLabelNames(labelNames)

	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.histograms[name]; ok {
		return existing
	}
	hv := &HistogramVec{
		reg:        r,
		name:       name,
		help:       help,
		labelNames: append([]string(nil), labelNames...),
		bounds:     append([]float64(nil), bounds...),
		series:     make(map[seriesKey]*histogramSeries),
		noop:       newHistogram(bounds),
	}
	r.histograms[name] = hv
	return hv
}

func (r *Registry) sortedNames() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.counters)+len(r.gauges)+len(r.histograms))
	for n := range r.counters {
		names = append(names, n)
	}
	for n := range r.gauges {
		names = append(names, n)
	}
	for n := range r.histograms {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func validateMetricName(name string) {
	if len(name) == 0 {
		panic("metrics: empty metric name")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		valid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':' || (i > 0 && c >= '0' && c <= '9')
		if !valid {
			panic("metrics: invalid metric name " + name)
		}
	}
}

func validateLabelNames(names []string) {
	for _, name := range names {
		if len(name) == 0 || name == "le" {
			panic("metrics: invalid or reserved label name " + name)
		}
		for i := 0; i < len(name); i++ {
			c := name[i]
			valid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && c >= '0' && c <= '9')
			if !valid {
				panic("metrics: invalid label name " + name)
			}
		}
	}
}
