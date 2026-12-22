// SPDX-License-Identifier: MPL-2.0

package logging

import (
	"context"
	"log/slog"
	"strings"
)

// RedactedValue replaces secret or credential attribute values in log records.
const RedactedValue = "[REDACTED]"

var defaultRedactedTokens = []string{
	"password",
	"secret",
	"token",
	"authorization",
	"cookie",
	"privatekey",
	"masterkey",
	"apikey",
	"passphrase",
	"credential",
}

// RedactingHandler wraps an slog.Handler to mask sensitive attributes and enrich records from context.
type RedactingHandler struct {
	next   slog.Handler
	tokens []string
}

// NewRedactingHandler wraps next with secret-key redaction and context enrichment.
func NewRedactingHandler(next slog.Handler, extraKeys []string) *RedactingHandler {
	tokens := make([]string, 0, len(defaultRedactedTokens)+len(extraKeys))
	tokens = append(tokens, defaultRedactedTokens...)
	for _, k := range extraKeys {
		norm := normalizeKey(k)
		if norm != "" {
			tokens = append(tokens, norm)
		}
	}
	return &RedactingHandler{next: next, tokens: tokens}
}

func (h *RedactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *RedactingHandler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)

	if reqID := RequestID(ctx); reqID != "" {
		clean.AddAttrs(slog.String("request_id", reqID))
	}
	if traceID, spanID := Trace(ctx); traceID != "" {
		clean.AddAttrs(slog.String("trace_id", traceID))
		if spanID != "" {
			clean.AddAttrs(slog.String("span_id", spanID))
		}
	}
	if p, ok := Principal(ctx); ok && p.ID != "" {
		clean.AddAttrs(
			slog.String("principal_id", p.ID),
			slog.String("principal_name", p.Name),
			slog.String("principal_type", p.Type),
		)
	}

	r.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(h.redactAttr(a))
		return true
	})
	return h.next.Handle(ctx, clean)
}

func (h *RedactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	redacted := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		redacted[i] = h.redactAttr(a)
	}
	return &RedactingHandler{next: h.next.WithAttrs(redacted), tokens: h.tokens}
}

func (h *RedactingHandler) WithGroup(name string) slog.Handler {
	return &RedactingHandler{next: h.next.WithGroup(name), tokens: h.tokens}
}

func (h *RedactingHandler) redactAttr(a slog.Attr) slog.Attr {
	if a.Value.Kind() == slog.KindGroup {
		group := a.Value.Group()
		out := make([]slog.Attr, len(group))
		for i, ga := range group {
			out[i] = h.redactAttr(ga)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	}
	if h.shouldRedact(a.Key) {
		return slog.String(a.Key, RedactedValue)
	}
	return a
}

func (h *RedactingHandler) shouldRedact(key string) bool {
	norm := normalizeKey(key)
	if norm == "" {
		return false
	}
	for _, tok := range h.tokens {
		if strings.Contains(norm, tok) {
			return true
		}
	}
	return false
}

func normalizeKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c == '-' || c == '_' || c == '.' || c == ' ' {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
