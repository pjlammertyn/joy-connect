// SPDX-License-Identifier: MPL-2.0

// Package telemetry implements opt-in OpenTelemetry OTLP distributed tracing,
// OTLP metrics export, W3C trace-context propagation, and PHI-safe attribute filtering (SPEC §16.1.17).
package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/logging"
)

const (
	// HeaderTraceparent is the W3C Trace Context header name.
	HeaderTraceparent = "traceparent"
	// HeaderTracestate is the W3C Trace State header name.
	HeaderTracestate = "tracestate"
)

type spanCtxKey struct{}

// SpanContext identifies a distributed W3C trace span.
type SpanContext struct {
	TraceID    [16]byte
	SpanID     [8]byte
	TraceFlags byte
	TraceState string
	Remote     bool
	Valid      bool
}

// TraceIDHex returns the 32-character lowercase hex trace ID, or "" if invalid.
func (sc SpanContext) TraceIDHex() string {
	if !sc.Valid {
		return ""
	}
	return hex.EncodeToString(sc.TraceID[:])
}

// SpanIDHex returns the 16-character lowercase hex span ID, or "" if invalid.
func (sc SpanContext) SpanIDHex() string {
	if !sc.Valid {
		return ""
	}
	return hex.EncodeToString(sc.SpanID[:])
}

// IsSampled reports whether the W3C sampled bit (0x01) is set.
func (sc SpanContext) IsSampled() bool {
	return sc.Valid && (sc.TraceFlags&0x01) != 0
}

// Traceparent formats the W3C version-00 traceparent string (`00-<trace-id>-<span-id>-<flags>`).
func (sc SpanContext) Traceparent() string {
	if !sc.Valid {
		return ""
	}
	return fmt.Sprintf("00-%s-%s-%02x",
		hex.EncodeToString(sc.TraceID[:]),
		hex.EncodeToString(sc.SpanID[:]),
		sc.TraceFlags,
	)
}

// ContextWithSpanContext attaches sc to ctx and synchronizes logging trace_id/span_id correlation.
func ContextWithSpanContext(ctx context.Context, sc SpanContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if !sc.Valid {
		return ctx
	}
	ctx = context.WithValue(ctx, spanCtxKey{}, sc)
	return logging.WithTrace(ctx, sc.TraceIDHex(), sc.SpanIDHex())
}

// SpanContextFromContext extracts the active SpanContext from ctx.
func SpanContextFromContext(ctx context.Context) SpanContext {
	if ctx == nil {
		return SpanContext{}
	}
	sc, _ := ctx.Value(spanCtxKey{}).(SpanContext)
	return sc
}

// ParseTraceparent parses a W3C traceparent header (`00-<32hex>-<16hex>-<2hex>`).
func ParseTraceparent(raw string) (SpanContext, bool) {
	raw = strings.TrimSpace(raw)
	parts := strings.Split(raw, "-")
	if len(parts) < 4 {
		return SpanContext{}, false
	}
	verBytes, err := hex.DecodeString(parts[0])
	if err != nil || len(verBytes) != 1 || verBytes[0] == 0xff {
		return SpanContext{}, false
	}
	if len(parts[1]) != 32 || len(parts[2]) != 16 || len(parts[3]) != 2 {
		return SpanContext{}, false
	}
	traceBytes, err := hex.DecodeString(parts[1])
	if err != nil || len(traceBytes) != 16 || isAllZero(traceBytes) {
		return SpanContext{}, false
	}
	spanBytes, err := hex.DecodeString(parts[2])
	if err != nil || len(spanBytes) != 8 || isAllZero(spanBytes) {
		return SpanContext{}, false
	}
	flagBytes, err := hex.DecodeString(parts[3])
	if err != nil || len(flagBytes) != 1 {
		return SpanContext{}, false
	}

	var sc SpanContext
	copy(sc.TraceID[:], traceBytes)
	copy(sc.SpanID[:], spanBytes)
	sc.TraceFlags = flagBytes[0]
	sc.Remote = true
	sc.Valid = true
	return sc, true
}

const maxTracestateBytes = 512

func sanitizeTracestate(raw string) string {
	ts := strings.TrimSpace(raw)
	if ts == "" || len(ts) > maxTracestateBytes {
		return ""
	}
	for i := 0; i < len(ts); i++ {
		c := ts[i]
		if c < 0x20 || c > 0x7e {
			return ""
		}
	}
	return ts
}

// ExtractHTTP parses W3C traceparent/tracestate headers from h into a SpanContext.
func ExtractHTTP(ctx context.Context, h http.Header) context.Context {
	if h == nil {
		return ctx
	}
	sc, ok := ParseTraceparent(h.Get(HeaderTraceparent))
	if !ok {
		return ctx
	}
	if ts := sanitizeTracestate(h.Get(HeaderTracestate)); ts != "" {
		sc.TraceState = ts
	}
	return ContextWithSpanContext(ctx, sc)
}

// InjectHTTP writes W3C traceparent/tracestate headers onto h from ctx's active SpanContext.
func InjectHTTP(ctx context.Context, h http.Header) {
	if h == nil {
		return
	}
	sc := SpanContextFromContext(ctx)
	if !sc.Valid {
		return
	}
	h.Set(HeaderTraceparent, sc.Traceparent())
	if sc.TraceState != "" {
		h.Set(HeaderTracestate, sc.TraceState)
	}
}

// ExtractMap extracts W3C traceparent/tracestate from a key-value carrier map (e.g., HL7/flow metadata map).
func ExtractMap(ctx context.Context, carrier map[string]string) context.Context {
	if len(carrier) == 0 {
		return ctx
	}
	tp := carrier[HeaderTraceparent]
	if tp == "" {
		tp = carrier["Traceparent"]
	}
	sc, ok := ParseTraceparent(tp)
	if !ok {
		return ctx
	}
	if ts := sanitizeTracestate(carrier[HeaderTracestate]); ts != "" {
		sc.TraceState = ts
	}
	return ContextWithSpanContext(ctx, sc)
}

// InjectMap writes W3C traceparent/tracestate into carrier from ctx's active SpanContext.
func InjectMap(ctx context.Context, carrier map[string]string) {
	if carrier == nil {
		return
	}
	sc := SpanContextFromContext(ctx)
	if !sc.Valid {
		return
	}
	carrier[HeaderTraceparent] = sc.Traceparent()
	if sc.TraceState != "" {
		carrier[HeaderTracestate] = sc.TraceState
	}
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func newRandomTraceID() [16]byte {
	var b [16]byte
	for {
		_, _ = rand.Read(b[:])
		if !isAllZero(b[:]) {
			return b
		}
	}
}

func newRandomSpanID() [8]byte {
	var b [8]byte
	for {
		_, _ = rand.Read(b[:])
		if !isAllZero(b[:]) {
			return b
		}
	}
}
