// SPDX-License-Identifier: MPL-2.0

package telemetry

import (
	"fmt"
	"math"
	"regexp"
	"strings"
)

const maxStatusMessageBytes = 256

var (
	reTelemetryDSN    = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@`)
	reTelemetryBearer = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+`)
	reTelemetryPEM    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// allowedMetricLabelKeys enumerates safe structural label keys permitted in OTLP metric exports.
var allowedMetricLabelKeys = map[string]struct{}{
	"flow":        {},
	"flow_id":     {},
	"node":        {},
	"node_id":     {},
	"node_type":   {},
	"connector":   {},
	"method":      {},
	"route":       {},
	"status":      {},
	"status_code": {},
	"code":        {},
	"stage":       {},
	"kind":        {},
	"type":        {},
	"reason":      {},
	"protocol":    {},
	"metric":      {},
	"error":       {},
	"result":      {},
	"direction":   {},
	"le":          {},
}

// IsAllowedMetricLabel reports whether key is permitted on exported OTLP metrics.
func IsAllowedMetricLabel(key string) bool {
	k := strings.TrimSpace(key)
	if _, ok := allowedMetricLabelKeys[k]; ok {
		return true
	}
	return IsAllowedAttribute(k)
}

// FilterMetricLabels drops non-allow-listed label keys and sanitizes values for OTLP export.
func FilterMetricLabels(labels map[string]string) map[string]string {
	if len(labels) == 0 {
		return nil
	}
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		tk := strings.TrimSpace(k)
		if !IsAllowedMetricLabel(tk) {
			continue
		}
		out[tk] = sanitizeStatusMessage(v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// sanitizeStatusMessage strips control characters, scrubs secret patterns, and caps length.
func sanitizeStatusMessage(msg string) string {
	if msg == "" {
		return ""
	}
	s := reTelemetryPEM.ReplaceAllString(msg, "[REDACTED]")
	s = reTelemetryDSN.ReplaceAllString(s, "${1}[REDACTED]@")
	s = reTelemetryBearer.ReplaceAllString(s, "${1} [REDACTED]")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
	}
	out := strings.TrimSpace(b.String())
	if len(out) > maxStatusMessageBytes {
		out = out[:maxStatusMessageBytes]
	}
	return out
}

// Attribute represents a span or metric key-value pair after PHI filtering.
type Attribute struct {
	Key   string
	Value any // string, bool, int, int64, float64
}

// AllowedAttributeKeys enumerates the strict structural allow-list permitted on exported spans (§16.1.17).
// Patient identifiers, MRNs, names, DOBs, payloads, HTTP query bodies, and credentials are never permitted.
var allowedAttributeKeys = map[string]struct{}{
	"flow.id":                   {},
	"flow.name":                 {},
	"node.id":                   {},
	"node.type":                 {},
	"connector.type":            {},
	"message.id":                {},
	"message.stage":             {},
	"message.status":            {},
	"http.request.method":       {},
	"http.route":                {},
	"http.response.status_code": {},
	"url.scheme":                {},
	"server.address":            {},
	"server.port":               {},
	"service.name":              {},
	"service.version":           {},
	"service.instance.id":       {},
	"error.type":                {},
	"retry.attempt":             {},
	"ordering.key_hash":         {},
	"db.system":                 {},
}

// IsAllowedAttribute reports whether key is on the PHI-free structural allow-list.
func IsAllowedAttribute(key string) bool {
	_, ok := allowedAttributeKeys[strings.TrimSpace(key)]
	return ok
}

// FilterAttributes drops any attribute whose key is outside the PHI-free structural allow-list.
func FilterAttributes(attrs []Attribute) []Attribute {
	if len(attrs) == 0 {
		return nil
	}
	out := make([]Attribute, 0, len(attrs))
	for _, a := range attrs {
		k := strings.TrimSpace(a.Key)
		if !IsAllowedAttribute(k) {
			continue
		}
		out = append(out, Attribute{Key: k, Value: normalizeAttrVal(a.Value)})
	}
	return out
}

// AttrString constructs a structural string Attribute if key is allow-listed (checked again on Record).
func AttrString(key, val string) Attribute { return Attribute{Key: key, Value: val} }

// AttrInt constructs an int64 Attribute.
func AttrInt(key string, val int64) Attribute { return Attribute{Key: key, Value: val} }

// AttrBool constructs a bool Attribute.
func AttrBool(key string, val bool) Attribute { return Attribute{Key: key, Value: val} }

func normalizeAttrVal(v any) any {
	switch tv := v.(type) {
	case string:
		return tv
	case bool:
		return tv
	case int:
		return int64(tv)
	case int32:
		return int64(tv)
	case int64:
		return tv
	case uint64:
		if tv > math.MaxInt64 {
			return math.MaxInt64
		}
		return int64(tv)
	case float32:
		return float64(tv)
	case float64:
		return tv
	default:
		return fmt.Sprint(tv)
	}
}
