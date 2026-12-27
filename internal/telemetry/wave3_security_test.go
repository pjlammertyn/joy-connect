// SPDX-License-Identifier: MPL-2.0

package telemetry

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/config"
)

func TestTelemetryWave3Hardening(t *testing.T) {
	// Fail closed when http:// endpoint is configured without Insecure=true.
	if _, err := NewProvider(ProviderOptions{
		Config: config.OTelConfig{
			Enabled:  true,
			Protocol: "http",
			Endpoint: "http://collector.internal:4318",
			Insecure: false,
		},
	}); err == nil {
		t.Fatal("expected NewProvider to reject http:// endpoint when Insecure=false")
	}
	if _, err := NewProvider(ProviderOptions{
		Config: config.OTelConfig{
			Enabled:  true,
			Protocol: "http",
			Endpoint: "",
			Insecure: false,
		},
	}); err == nil {
		t.Fatal("expected NewProvider to reject empty http endpoint when Insecure=false")
	}

	// Tracestate length cap (512 bytes) and printable ASCII validation.
	tp := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	hdr := http.Header{}
	hdr.Set(HeaderTraceparent, tp)
	hdr.Set(HeaderTracestate, strings.Repeat("a", 513))
	if sc := SpanContextFromContext(ExtractHTTP(context.Background(), hdr)); sc.TraceState != "" {
		t.Fatalf("expected oversized tracestate dropped, got len=%d", len(sc.TraceState))
	}
	hdr.Set(HeaderTracestate, "ok=1\x00bad")
	if sc := SpanContextFromContext(ExtractHTTP(context.Background(), hdr)); sc.TraceState != "" {
		t.Fatalf("expected non-ASCII/control tracestate dropped, got %q", sc.TraceState)
	}

	// Metric label filtering strips unknown/PHI labels and sanitizes values.
	filtered := FilterMetricLabels(map[string]string{
		"flow_id":     "f1",
		"patient_mrn": "12345",
		"status":      "Bearer SECRET_TOK\nline2",
	})
	if _, bad := filtered["patient_mrn"]; bad {
		t.Fatalf("expected patient_mrn filtered out, got %+v", filtered)
	}
	if filtered["flow_id"] != "f1" || strings.Contains(filtered["status"], "SECRET_TOK") || strings.Contains(filtered["status"], "\n") {
		t.Fatalf("unexpected sanitized metric labels: %+v", filtered)
	}

	// Status message sanitization strips secrets, control chars, and caps length.
	san := sanitizeStatusMessage("failed Bearer MY_JWT\r\npostgres://u:pw@h/db " + strings.Repeat("x", 400))
	if strings.Contains(san, "MY_JWT") || strings.Contains(san, "u:pw") || strings.ContainsAny(san, "\r\n") || len(san) > maxStatusMessageBytes {
		t.Fatalf("status message not properly sanitized: %q (len=%d)", san, len(san))
	}
}
