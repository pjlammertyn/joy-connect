// SPDX-License-Identifier: MPL-2.0

package logging

import (
	"context"
	"log/slog"
	"net/http"
	"regexp"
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
	"keytab",
	"dsn",
	"connectionstring",
	"jwt",
	"bearer",
	"totp",
	"recovery",
	"sessionid",
	"signingkey",
	"enckey",
	"dek",
	"kek",
	"pem",
	"payload",
	"body",
	"mrn",
	"ssn",
	"patient",
	"hl7",
	"fhir",
	"dicom",
}

var (
	reDSNUserinfo = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@`)
	reBearerToken = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+`)
	rePEMBlock    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// RedactingHandler wraps an slog.Handler to mask sensitive attributes and enrich records from context.
type RedactingHandler struct {
	next        slog.Handler
	tokens      []string
	redactGroup bool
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
	clean := slog.NewRecord(r.Time, r.Level, scrubText(r.Message), r.PC)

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
	return &RedactingHandler{next: h.next.WithAttrs(redacted), tokens: h.tokens, redactGroup: h.redactGroup}
}

func (h *RedactingHandler) WithGroup(name string) slog.Handler {
	return &RedactingHandler{
		next:        h.next.WithGroup(name),
		tokens:      h.tokens,
		redactGroup: h.redactGroup || h.shouldRedact(name),
	}
}

func (h *RedactingHandler) redactAttr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		if h.redactGroup || h.shouldRedact(a.Key) {
			return slog.String(a.Key, RedactedValue)
		}
		group := v.Group()
		out := make([]slog.Attr, len(group))
		for i, ga := range group {
			out[i] = h.redactAttr(ga)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	}
	if h.redactGroup || h.shouldRedact(a.Key) {
		return slog.String(a.Key, RedactedValue)
	}
	switch v.Kind() {
	case slog.KindString:
		if scrubbed := scrubText(v.String()); scrubbed != v.String() {
			return slog.String(a.Key, scrubbed)
		}
	case slog.KindAny:
		switch tv := v.Any().(type) {
		case error:
			if tv != nil {
				s := tv.Error()
				if scrubbed := scrubText(s); scrubbed != s {
					return slog.String(a.Key, scrubbed)
				}
			}
		case map[string]string:
			cp := make(map[string]string, len(tv))
			for mk, mv := range tv {
				if h.shouldRedact(mk) {
					cp[mk] = RedactedValue
				} else {
					cp[mk] = scrubText(mv)
				}
			}
			return slog.Any(a.Key, cp)
		case map[string]any:
			return slog.Any(a.Key, h.redactMapAny(tv))
		case http.Header:
			cp := make(http.Header, len(tv))
			for hk, vals := range tv {
				if h.shouldRedact(hk) {
					cp[hk] = []string{RedactedValue}
					continue
				}
				outVals := make([]string, len(vals))
				for i, hv := range vals {
					outVals[i] = scrubText(hv)
				}
				cp[hk] = outVals
			}
			return slog.Any(a.Key, cp)
		}
	}
	return slog.Attr{Key: a.Key, Value: v}
}

func (h *RedactingHandler) redactMapAny(m map[string]any) map[string]any {
	cp := make(map[string]any, len(m))
	for mk, mv := range m {
		if h.shouldRedact(mk) {
			cp[mk] = RedactedValue
			continue
		}
		switch tv := mv.(type) {
		case string:
			cp[mk] = scrubText(tv)
		case error:
			if tv != nil {
				cp[mk] = scrubText(tv.Error())
			} else {
				cp[mk] = nil
			}
		case map[string]any:
			cp[mk] = h.redactMapAny(tv)
		case map[string]string:
			sub := make(map[string]string, len(tv))
			for sk, sv := range tv {
				if h.shouldRedact(sk) {
					sub[sk] = RedactedValue
				} else {
					sub[sk] = scrubText(sv)
				}
			}
			cp[mk] = sub
		default:
			cp[mk] = mv
		}
	}
	return cp
}

// ScrubText redacts PEM blocks, DSN userinfo credentials, and Bearer tokens from free-form text.
func ScrubText(s string) string {
	return scrubText(s)
}

func scrubText(s string) string {
	if s == "" {
		return s
	}
	out := rePEMBlock.ReplaceAllString(s, RedactedValue)
	out = reDSNUserinfo.ReplaceAllString(out, "${1}"+RedactedValue+"@")
	out = reBearerToken.ReplaceAllString(out, "${1} "+RedactedValue)
	return out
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
