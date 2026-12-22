// SPDX-License-Identifier: MPL-2.0

package metrics

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// WriteText encodes all registered metrics in Prometheus text exposition format (v0.0.4).
func (r *Registry) WriteText(w io.Writer) error {
	bw := bufio.NewWriter(w)
	names := r.sortedNames()

	for _, name := range names {
		r.mu.RLock()
		cv := r.counters[name]
		gv := r.gauges[name]
		hv := r.histograms[name]
		r.mu.RUnlock()

		switch {
		case cv != nil:
			if err := writeCounterVec(bw, cv); err != nil {
				return err
			}
		case gv != nil:
			if err := writeGaugeVec(bw, gv); err != nil {
				return err
			}
		case hv != nil:
			if err := writeHistogramVec(bw, hv); err != nil {
				return err
			}
		}
	}
	return bw.Flush()
}

// Handler returns an http.Handler serving Prometheus text exposition.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		var buf bytes.Buffer
		if err := r.WriteText(&buf); err != nil {
			http.Error(w, "metrics encoding error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
	})
}

func writeHeader(w *bufio.Writer, name, help, metricType string) error {
	if _, err := fmt.Fprintf(w, "# HELP %s %s\n", name, escapeHelp(help)); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "# TYPE %s %s\n", name, metricType)
	return err
}

func writeCounterVec(w *bufio.Writer, cv *CounterVec) error {
	cv.mu.RLock()
	keys := make([]seriesKey, 0, len(cv.series))
	for k := range cv.series {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	type snap struct {
		vals []string
		v    uint64
	}
	snaps := make([]snap, 0, len(keys))
	for _, k := range keys {
		s := cv.series[k]
		snaps = append(snaps, snap{vals: s.values, v: s.counter.Value()})
	}
	cv.mu.RUnlock()

	if len(snaps) == 0 {
		return nil
	}
	if err := writeHeader(w, cv.name, cv.help, "counter"); err != nil {
		return err
	}
	for _, s := range snaps {
		if _, err := fmt.Fprintf(w, "%s%s %d\n", cv.name, formatLabels(cv.labelNames, s.vals, ""), s.v); err != nil {
			return err
		}
	}
	return nil
}

func writeGaugeVec(w *bufio.Writer, gv *GaugeVec) error {
	gv.mu.RLock()
	keys := make([]seriesKey, 0, len(gv.series))
	for k := range gv.series {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	type snap struct {
		vals []string
		v    float64
	}
	snaps := make([]snap, 0, len(keys))
	for _, k := range keys {
		s := gv.series[k]
		snaps = append(snaps, snap{vals: s.values, v: s.gauge.Value()})
	}
	gv.mu.RUnlock()

	if len(snaps) == 0 {
		return nil
	}
	if err := writeHeader(w, gv.name, gv.help, "gauge"); err != nil {
		return err
	}
	for _, s := range snaps {
		if _, err := fmt.Fprintf(w, "%s%s %s\n", gv.name, formatLabels(gv.labelNames, s.vals, ""), strconv.FormatFloat(s.v, 'g', -1, 64)); err != nil {
			return err
		}
	}
	return nil
}

func writeHistogramVec(w *bufio.Writer, hv *HistogramVec) error {
	hv.mu.RLock()
	keys := make([]seriesKey, 0, len(hv.series))
	for k := range hv.series {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	type snap struct {
		vals []string
		h    histogramSnapshot
	}
	snaps := make([]snap, 0, len(keys))
	for _, k := range keys {
		s := hv.series[k]
		snaps = append(snaps, snap{vals: s.values, h: s.hist.snapshot()})
	}
	hv.mu.RUnlock()

	if len(snaps) == 0 {
		return nil
	}
	if err := writeHeader(w, hv.name, hv.help, "histogram"); err != nil {
		return err
	}
	for _, s := range snaps {
		for i, ub := range s.h.bounds {
			le := strconv.FormatFloat(ub, 'g', -1, 64)
			if _, err := fmt.Fprintf(w, "%s_bucket%s %d\n", hv.name, formatLabels(hv.labelNames, s.vals, le), s.h.cumulative[i]); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "%s_bucket%s %d\n", hv.name, formatLabels(hv.labelNames, s.vals, "+Inf"), s.h.count); err != nil {
			return err
		}
		baseLabels := formatLabels(hv.labelNames, s.vals, "")
		if _, err := fmt.Fprintf(w, "%s_sum%s %s\n", hv.name, baseLabels, strconv.FormatFloat(s.h.sum, 'g', -1, 64)); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "%s_count%s %d\n", hv.name, baseLabels, s.h.count); err != nil {
			return err
		}
	}
	return nil
}

func formatLabels(names, vals []string, le string) string {
	if len(names) == 0 && le == "" {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	first := true
	for i, name := range names {
		if !first {
			b.WriteByte(',')
		}
		first = false
		b.WriteString(name)
		b.WriteString(`="`)
		b.WriteString(escapeLabelValue(vals[i]))
		b.WriteByte('"')
	}
	if le != "" {
		if !first {
			b.WriteByte(',')
		}
		b.WriteString(`le="`)
		b.WriteString(le)
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

func escapeHelp(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, "\n", `\n`)
}

func escapeLabelValue(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return strings.ReplaceAll(s, `"`, `\"`)
}
