// SPDX-License-Identifier: MPL-2.0

package logging

import "context"

type ctxKey int

const (
	requestIDKey ctxKey = iota + 1
	principalKey
	traceKey
)

// TraceContext holds W3C trace and span IDs attached to context for log correlation.
type TraceContext struct {
	TraceID string
	SpanID  string
}

// PrincipalInfo is a lightweight identity summary attached to context for logging and auditing.
type PrincipalInfo struct {
	ID   string
	Name string
	Type string
}

// WithRequestID returns a derived context carrying requestID.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestIDKey, requestID)
}

// RequestID extracts the request ID from ctx, or "" if absent.
func RequestID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(requestIDKey).(string)
	return v
}

// WithPrincipal returns a derived context carrying principal metadata.
func WithPrincipal(ctx context.Context, p PrincipalInfo) context.Context {
	return context.WithValue(ctx, principalKey, p)
}

// Principal extracts the PrincipalInfo from ctx, if present.
func Principal(ctx context.Context) (PrincipalInfo, bool) {
	if ctx == nil {
		return PrincipalInfo{}, false
	}
	p, ok := ctx.Value(principalKey).(PrincipalInfo)
	return p, ok
}

// WithTrace returns a derived context carrying W3C trace_id and span_id for structured log correlation.
func WithTrace(ctx context.Context, traceID, spanID string) context.Context {
	if traceID == "" && spanID == "" {
		return ctx
	}
	return context.WithValue(ctx, traceKey, TraceContext{TraceID: traceID, SpanID: spanID})
}

// Trace extracts trace_id and span_id from ctx, if present.
func Trace(ctx context.Context) (traceID, spanID string) {
	if ctx == nil {
		return "", ""
	}
	tc, ok := ctx.Value(traceKey).(TraceContext)
	if !ok {
		return "", ""
	}
	return tc.TraceID, tc.SpanID
}
