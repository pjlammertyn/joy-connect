// SPDX-License-Identifier: MPL-2.0

package metrics

// CounterPoint is one labelled counter sample.
type CounterPoint struct {
	Labels map[string]string
	Value  uint64
}

// GaugePoint is one labelled gauge sample.
type GaugePoint struct {
	Labels map[string]string
	Value  float64
}

// HistogramPoint is one labelled histogram sample with explicit non-cumulative bucket_counts (len(Bounds)+1).
type HistogramPoint struct {
	Labels       map[string]string
	Bounds       []float64
	BucketCounts []uint64
	Count        uint64
	Sum          float64
}

// MetricFamilySnapshot captures a consistent point-in-time read of a CounterVec, GaugeVec, or HistogramVec.
type MetricFamilySnapshot struct {
	Name       string
	Help       string
	Kind       string // "counter" | "gauge" | "histogram"
	Counters   []CounterPoint
	Gauges     []GaugePoint
	Histograms []HistogramPoint
}

// Snapshot reads all registered metrics and label series in deterministic sorted order for OTLP export.
func (r *Registry) Snapshot() []MetricFamilySnapshot {
	if r == nil {
		return nil
	}
	names := r.sortedNames()
	out := make([]MetricFamilySnapshot, 0, len(names))

	for _, name := range names {
		r.mu.RLock()
		cv := r.counters[name]
		gv := r.gauges[name]
		hv := r.histograms[name]
		r.mu.RUnlock()

		if cv != nil {
			cv.mu.RLock()
			pts := make([]CounterPoint, 0, len(cv.series))
			for _, s := range cv.series {
				pts = append(pts, CounterPoint{
					Labels: zipLabels(cv.labelNames, s.values),
					Value:  s.counter.Value(),
				})
			}
			cv.mu.RUnlock()
			out = append(out, MetricFamilySnapshot{
				Name:     cv.name,
				Help:     cv.help,
				Kind:     "counter",
				Counters: pts,
			})
			continue
		}

		if gv != nil {
			gv.mu.RLock()
			pts := make([]GaugePoint, 0, len(gv.series))
			for _, s := range gv.series {
				pts = append(pts, GaugePoint{
					Labels: zipLabels(gv.labelNames, s.values),
					Value:  s.gauge.Value(),
				})
			}
			gv.mu.RUnlock()
			out = append(out, MetricFamilySnapshot{
				Name:   gv.name,
				Help:   gv.help,
				Kind:   "gauge",
				Gauges: pts,
			})
			continue
		}

		if hv != nil {
			hv.mu.RLock()
			pts := make([]HistogramPoint, 0, len(hv.series))
			for _, s := range hv.series {
				snap := s.hist.snapshot()
				buckets := make([]uint64, len(snap.bounds)+1)
				var finiteTotal uint64
				for i := range snap.bounds {
					c := s.hist.buckets[i].Load()
					buckets[i] = c
					finiteTotal += c
				}
				if snap.count >= finiteTotal {
					buckets[len(snap.bounds)] = snap.count - finiteTotal
				}
				pts = append(pts, HistogramPoint{
					Labels:       zipLabels(hv.labelNames, s.values),
					Bounds:       append([]float64(nil), snap.bounds...),
					BucketCounts: buckets,
					Count:        snap.count,
					Sum:          snap.sum,
				})
			}
			hv.mu.RUnlock()
			out = append(out, MetricFamilySnapshot{
				Name:       hv.name,
				Help:       hv.help,
				Kind:       "histogram",
				Histograms: pts,
			})
		}
	}
	return out
}

func zipLabels(names, values []string) map[string]string {
	if len(names) == 0 {
		return nil
	}
	m := make(map[string]string, len(names))
	for i, k := range names {
		var v string
		if i < len(values) {
			v = values[i]
		}
		m[k] = v
	}
	return m
}
