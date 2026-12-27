// SPDX-License-Identifier: MPL-2.0

package telemetry

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"

	"github.com/pjlammertyn/joy-connect/internal/metrics"
	"google.golang.org/protobuf/encoding/protowire"
)

// rawProtoCodec allows google.golang.org/grpc ClientConn.Invoke to transmit pre-encoded OTLP protobuf frames
// without pulling in heavyweight opentelemetry.proto generated Go packages.
type rawProtoCodec struct{}

func (rawProtoCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, nil
	}
	return b, nil
}

func (rawProtoCodec) Unmarshal(data []byte, v any) error {
	if ptr, ok := v.(*[]byte); ok {
		*ptr = append([]byte(nil), data...)
	}
	return nil
}

func (rawProtoCodec) Name() string { return "proto" }

// SpanKind maps OTLP Span.SpanKind enum numbers.
type SpanKind int32

const (
	SpanKindInternal SpanKind = 1
	SpanKindServer   SpanKind = 2
	SpanKindClient   SpanKind = 3
	SpanKindProducer SpanKind = 4
	SpanKindConsumer SpanKind = 5
)

// SpanStatusCode maps OTLP Status.StatusCode enum numbers.
type SpanStatusCode int32

const (
	StatusUnset SpanStatusCode = 0
	StatusOK    SpanStatusCode = 1
	StatusError SpanStatusCode = 2
)

type spanRecord struct {
	TraceID      [16]byte
	SpanID       [8]byte
	ParentSpanID [8]byte
	HasParent    bool
	TraceState   string
	Name         string
	Kind         SpanKind
	StartUnixNs  uint64
	EndUnixNs    uint64
	Attributes   []Attribute
	StatusCode   SpanStatusCode
	StatusMsg    string
}

func encodeExportTraceProto(resourceAttrs []Attribute, scopeName, scopeVer string, spans []spanRecord) []byte {
	var scopeSpans []byte
	scopeSpans = appendMessageField(scopeSpans, 1, encodeScopeProto(scopeName, scopeVer))
	for i := range spans {
		scopeSpans = appendMessageField(scopeSpans, 2, encodeSpanProto(&spans[i]))
	}
	var resSpans []byte
	resSpans = appendMessageField(resSpans, 1, encodeResourceProto(resourceAttrs))
	resSpans = appendMessageField(resSpans, 2, scopeSpans)

	var req []byte
	req = appendMessageField(req, 1, resSpans)
	return req
}

func encodeSpanProto(sp *spanRecord) []byte {
	var b []byte
	b = appendBytesField(b, 1, sp.TraceID[:])
	b = appendBytesField(b, 2, sp.SpanID[:])
	if sp.TraceState != "" {
		b = appendStringField(b, 3, sp.TraceState)
	}
	if sp.HasParent {
		b = appendBytesField(b, 4, sp.ParentSpanID[:])
	}
	b = appendStringField(b, 5, sp.Name)
	if sp.Kind != 0 {
		b = appendVarintField(b, 6, uint64(sp.Kind)) // #nosec G115 -- protobuf int32 varint encoding uses two's complement uint64
	}
	b = appendFixed64Field(b, 7, sp.StartUnixNs)
	b = appendFixed64Field(b, 8, sp.EndUnixNs)
	for _, a := range sp.Attributes {
		b = appendMessageField(b, 9, encodeKeyValueProto(a))
	}
	if sp.StatusCode != 0 || sp.StatusMsg != "" {
		var st []byte
		if msg := sanitizeStatusMessage(sp.StatusMsg); msg != "" {
			st = appendStringField(st, 2, msg)
		}
		if sp.StatusCode != 0 {
			st = appendVarintField(st, 3, uint64(sp.StatusCode)) // #nosec G115 -- protobuf int32 varint encoding uses two's complement uint64
		}
		b = appendMessageField(b, 15, st)
	}
	return b
}

func encodeExportMetricsProto(resourceAttrs []Attribute, scopeName, scopeVer string, nowUnixNs uint64, families []metrics.MetricFamilySnapshot) []byte {
	var scopeMetrics []byte
	scopeMetrics = appendMessageField(scopeMetrics, 1, encodeScopeProto(scopeName, scopeVer))
	for _, fam := range families {
		mb := encodeMetricFamilyProto(fam, nowUnixNs)
		if len(mb) > 0 {
			scopeMetrics = appendMessageField(scopeMetrics, 2, mb)
		}
	}
	var resMetrics []byte
	resMetrics = appendMessageField(resMetrics, 1, encodeResourceProto(resourceAttrs))
	resMetrics = appendMessageField(resMetrics, 2, scopeMetrics)

	var req []byte
	req = appendMessageField(req, 1, resMetrics)
	return req
}

func encodeMetricFamilyProto(fam metrics.MetricFamilySnapshot, nowNs uint64) []byte {
	var b []byte
	b = appendStringField(b, 1, fam.Name)
	if fam.Help != "" {
		b = appendStringField(b, 2, fam.Help)
	}

	switch fam.Kind {
	case "counter":
		if len(fam.Counters) == 0 {
			return nil
		}
		var sum []byte
		for _, pt := range fam.Counters {
			sum = appendMessageField(sum, 1, encodeNumberDataPointProto(pt.Labels, nowNs, nil, &pt.Value))
		}
		sum = appendVarintField(sum, 2, 2) // AGGREGATION_TEMPORALITY_CUMULATIVE
		sum = appendVarintField(sum, 3, 1) // is_monotonic = true
		b = appendMessageField(b, 7, sum)

	case "gauge":
		if len(fam.Gauges) == 0 {
			return nil
		}
		var gauge []byte
		for _, pt := range fam.Gauges {
			v := pt.Value
			gauge = appendMessageField(gauge, 1, encodeNumberDataPointProto(pt.Labels, nowNs, &v, nil))
		}
		b = appendMessageField(b, 5, gauge)

	case "histogram":
		if len(fam.Histograms) == 0 {
			return nil
		}
		var hist []byte
		for _, pt := range fam.Histograms {
			hist = appendMessageField(hist, 1, encodeHistogramDataPointProto(pt, nowNs))
		}
		hist = appendVarintField(hist, 2, 2) // AGGREGATION_TEMPORALITY_CUMULATIVE
		b = appendMessageField(b, 9, hist)
	default:
		return nil
	}
	return b
}

func encodeNumberDataPointProto(labels map[string]string, nowNs uint64, fVal *float64, uVal *uint64) []byte {
	var b []byte
	for k, v := range FilterMetricLabels(labels) {
		b = appendMessageField(b, 7, encodeKeyValueProto(Attribute{Key: k, Value: v}))
	}
	b = appendFixed64Field(b, 2, nowNs)
	b = appendFixed64Field(b, 3, nowNs)
	if fVal != nil {
		b = appendFixed64Field(b, 4, math.Float64bits(*fVal))
	} else if uVal != nil {
		b = appendFixed64Field(b, 6, *uVal)
	}
	return b
}

func encodeHistogramDataPointProto(pt metrics.HistogramPoint, nowNs uint64) []byte {
	var b []byte
	for k, v := range FilterMetricLabels(pt.Labels) {
		b = appendMessageField(b, 9, encodeKeyValueProto(Attribute{Key: k, Value: v}))
	}
	b = appendFixed64Field(b, 2, nowNs)
	b = appendFixed64Field(b, 3, nowNs)
	b = appendFixed64Field(b, 4, pt.Count)
	b = appendFixed64Field(b, 5, math.Float64bits(pt.Sum))
	if len(pt.BucketCounts) > 0 {
		var packed []byte
		for _, c := range pt.BucketCounts {
			packed = protowire.AppendFixed64(packed, c)
		}
		b = appendBytesField(b, 6, packed)
	}
	if len(pt.Bounds) > 0 {
		var packed []byte
		for _, bd := range pt.Bounds {
			packed = protowire.AppendFixed64(packed, math.Float64bits(bd))
		}
		b = appendBytesField(b, 7, packed)
	}
	return b
}

func encodeResourceProto(attrs []Attribute) []byte {
	var b []byte
	for _, a := range attrs {
		b = appendMessageField(b, 1, encodeKeyValueProto(a))
	}
	return b
}

func encodeScopeProto(name, ver string) []byte {
	var b []byte
	if name != "" {
		b = appendStringField(b, 1, name)
	}
	if ver != "" {
		b = appendStringField(b, 2, ver)
	}
	return b
}

func encodeKeyValueProto(a Attribute) []byte {
	var val []byte
	switch tv := a.Value.(type) {
	case string:
		val = appendStringField(val, 1, tv)
	case bool:
		var v uint64
		if tv {
			v = 1
		}
		val = appendVarintField(val, 2, v)
	case int64:
		val = appendVarintField(val, 3, uint64(tv)) // #nosec G115 -- protobuf int64 varint encoding uses two's complement uint64
	case int:
		val = appendVarintField(val, 3, uint64(tv)) // #nosec G115 -- protobuf int64 varint encoding uses two's complement uint64
	case float64:
		val = appendFixed64Field(val, 4, math.Float64bits(tv))
	default:
		val = appendStringField(val, 1, "")
	}
	var kv []byte
	kv = appendStringField(kv, 1, a.Key)
	kv = appendMessageField(kv, 2, val)
	return kv
}

func appendStringField(b []byte, num protowire.Number, s string) []byte {
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendString(b, s)
}

func appendBytesField(b []byte, num protowire.Number, v []byte) []byte {
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendBytes(b, v)
}

func appendMessageField(b []byte, num protowire.Number, msg []byte) []byte {
	b = protowire.AppendTag(b, num, protowire.BytesType)
	return protowire.AppendBytes(b, msg)
}

func appendVarintField(b []byte, num protowire.Number, v uint64) []byte {
	b = protowire.AppendTag(b, num, protowire.VarintType)
	return protowire.AppendVarint(b, v)
}

func appendFixed64Field(b []byte, num protowire.Number, v uint64) []byte {
	b = protowire.AppendTag(b, num, protowire.Fixed64Type)
	return protowire.AppendFixed64(b, v)
}

// --- OTLP/HTTP JSON encoding ---

func encodeExportTraceJSON(resourceAttrs []Attribute, scopeName, scopeVer string, spans []spanRecord) ([]byte, error) {
	jSpans := make([]map[string]any, 0, len(spans))
	for i := range spans {
		sp := &spans[i]
		m := map[string]any{
			"traceId":           hex.EncodeToString(sp.TraceID[:]),
			"spanId":            hex.EncodeToString(sp.SpanID[:]),
			"name":              sp.Name,
			"kind":              int(sp.Kind),
			"startTimeUnixNano": strconv.FormatUint(sp.StartUnixNs, 10),
			"endTimeUnixNano":   strconv.FormatUint(sp.EndUnixNs, 10),
		}
		if sp.TraceState != "" {
			m["traceState"] = sp.TraceState
		}
		if sp.HasParent {
			m["parentSpanId"] = hex.EncodeToString(sp.ParentSpanID[:])
		}
		if len(sp.Attributes) > 0 {
			m["attributes"] = encodeAttrsJSON(sp.Attributes)
		}
		if sp.StatusCode != 0 || sp.StatusMsg != "" {
			m["status"] = map[string]any{
				"code":    int(sp.StatusCode),
				"message": sanitizeStatusMessage(sp.StatusMsg),
			}
		}
		jSpans = append(jSpans, m)
	}
	payload := map[string]any{
		"resourceSpans": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": encodeAttrsJSON(resourceAttrs),
				},
				"scopeSpans": []map[string]any{
					{
						"scope": map[string]any{
							"name":    scopeName,
							"version": scopeVer,
						},
						"spans": jSpans,
					},
				},
			},
		},
	}
	return json.Marshal(payload)
}

func encodeExportMetricsJSON(resourceAttrs []Attribute, scopeName, scopeVer string, nowUnixNs uint64, families []metrics.MetricFamilySnapshot) ([]byte, error) {
	nowStr := strconv.FormatUint(nowUnixNs, 10)
	jMetrics := make([]map[string]any, 0, len(families))
	for _, fam := range families {
		switch fam.Kind {
		case "counter":
			if len(fam.Counters) == 0 {
				continue
			}
			dps := make([]map[string]any, 0, len(fam.Counters))
			for _, pt := range fam.Counters {
				dp := map[string]any{
					"startTimeUnixNano": nowStr,
					"timeUnixNano":      nowStr,
					"asInt":             strconv.FormatUint(pt.Value, 10),
				}
				if attrs := encodeLabelsJSON(pt.Labels); len(attrs) > 0 {
					dp["attributes"] = attrs
				}
				dps = append(dps, dp)
			}
			jMetrics = append(jMetrics, map[string]any{
				"name":        fam.Name,
				"description": fam.Help,
				"sum": map[string]any{
					"aggregationTemporality": 2,
					"isMonotonic":            true,
					"dataPoints":             dps,
				},
			})
		case "gauge":
			if len(fam.Gauges) == 0 {
				continue
			}
			dps := make([]map[string]any, 0, len(fam.Gauges))
			for _, pt := range fam.Gauges {
				dp := map[string]any{
					"startTimeUnixNano": nowStr,
					"timeUnixNano":      nowStr,
					"asDouble":          pt.Value,
				}
				if attrs := encodeLabelsJSON(pt.Labels); len(attrs) > 0 {
					dp["attributes"] = attrs
				}
				dps = append(dps, dp)
			}
			jMetrics = append(jMetrics, map[string]any{
				"name":        fam.Name,
				"description": fam.Help,
				"gauge": map[string]any{
					"dataPoints": dps,
				},
			})
		case "histogram":
			if len(fam.Histograms) == 0 {
				continue
			}
			dps := make([]map[string]any, 0, len(fam.Histograms))
			for _, pt := range fam.Histograms {
				counts := make([]string, len(pt.BucketCounts))
				for i, c := range pt.BucketCounts {
					counts[i] = strconv.FormatUint(c, 10)
				}
				dp := map[string]any{
					"startTimeUnixNano": nowStr,
					"timeUnixNano":      nowStr,
					"count":             strconv.FormatUint(pt.Count, 10),
					"sum":               pt.Sum,
					"bucketCounts":      counts,
					"explicitBounds":    pt.Bounds,
				}
				if attrs := encodeLabelsJSON(pt.Labels); len(attrs) > 0 {
					dp["attributes"] = attrs
				}
				dps = append(dps, dp)
			}
			jMetrics = append(jMetrics, map[string]any{
				"name":        fam.Name,
				"description": fam.Help,
				"histogram": map[string]any{
					"aggregationTemporality": 2,
					"dataPoints":             dps,
				},
			})
		}
	}
	payload := map[string]any{
		"resourceMetrics": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": encodeAttrsJSON(resourceAttrs),
				},
				"scopeMetrics": []map[string]any{
					{
						"scope": map[string]any{
							"name":    scopeName,
							"version": scopeVer,
						},
						"metrics": jMetrics,
					},
				},
			},
		},
	}
	return json.Marshal(payload)
}

func encodeLabelsJSON(labels map[string]string) []map[string]any {
	filtered := FilterMetricLabels(labels)
	if len(filtered) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(filtered))
	for k, v := range filtered {
		out = append(out, map[string]any{
			"key":   k,
			"value": map[string]any{"stringValue": v},
		})
	}
	return out
}

func encodeAttrsJSON(attrs []Attribute) []map[string]any {
	out := make([]map[string]any, 0, len(attrs))
	for _, a := range attrs {
		var valObj map[string]any
		switch tv := a.Value.(type) {
		case string:
			valObj = map[string]any{"stringValue": tv}
		case bool:
			valObj = map[string]any{"boolValue": tv}
		case int64:
			valObj = map[string]any{"intValue": strconv.FormatInt(tv, 10)}
		case int:
			valObj = map[string]any{"intValue": strconv.Itoa(tv)}
		case float64:
			valObj = map[string]any{"doubleValue": tv}
		default:
			valObj = map[string]any{"stringValue": ""}
		}
		out = append(out, map[string]any{"key": a.Key, "value": valObj})
	}
	return out
}
