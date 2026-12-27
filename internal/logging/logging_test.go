// SPDX-License-Identifier: MPL-2.0

package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestLoggingFormatsAndLevels(t *testing.T) {
	var buf bytes.Buffer
	l, err := New(Options{
		Level:  "warn",
		Format: "json",
		Output: &buf,
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	l.Info("ignored info message")
	if buf.Len() != 0 {
		t.Fatalf("expected info message to be filtered at warn level, got %q", buf.String())
	}
	l.Warn("disk warning", slog.String("flow_id", "flow-1"))

	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("expected valid JSON log line, got %q (%v)", buf.String(), err)
	}
	if parsed["msg"] != "disk warning" || parsed["flow_id"] != "flow-1" {
		t.Fatalf("unexpected JSON fields: %+v", parsed)
	}

	buf.Reset()
	textLogger, err := New(Options{
		Level:  "debug",
		Format: "text",
		Output: &buf,
	})
	if err != nil {
		t.Fatalf("New(text): %v", err)
	}
	textLogger.Debug("hello text")
	if !strings.Contains(buf.String(), "hello text") {
		t.Fatalf("expected text log output, got %q", buf.String())
	}

	if _, err := New(Options{Level: "bogus"}); err == nil {
		t.Fatal("expected error for invalid level")
	}
	if _, err := New(Options{Format: "xml"}); err == nil {
		t.Fatal("expected error for invalid format")
	}
}

func TestLoggingRedactionCanaries(t *testing.T) {
	const canary = "CANARY_SECRET_DO_NOT_LOG_987654"
	var buf bytes.Buffer
	l, err := New(Options{
		Level:      "debug",
		Format:     "json",
		Output:     &buf,
		RedactKeys: []string{"custom_canary"},
	})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}

	ctx := WithRequestID(context.Background(), "01JREQCANARY")
	ctx = WithPrincipal(ctx, PrincipalInfo{ID: "u1", Name: "alice", Type: "user"})

	// Top-level sensitive keys
	l.InfoContext(ctx, "auth attempt",
		slog.String("password", canary),
		slog.String("Authorization", "Bearer "+canary),
		slog.String("X-CSRF-Token", canary),
		slog.String("Cookie", "session="+canary),
		slog.String("Set-Cookie", "session="+canary),
		slog.String("db_password", canary),
		slog.String("api_key", canary),
		slog.String("custom_canary", canary),
		slog.String("safe_field", "ok"),
	)

	// Nested group + WithAttrs + WithGroup
	sub := l.With(slog.String("client_secret", canary)).WithGroup("nested")
	sub.InfoContext(ctx, "nested event",
		slog.Group("inner",
			slog.String("private_key", canary),
			slog.String("bind_password", canary),
			slog.String("public", "visible"),
		),
	)

	out := buf.String()
	if strings.Contains(out, canary) {
		t.Fatalf("canary secret leaked into logs:\n%s", out)
	}
	if !strings.Contains(out, RedactedValue) {
		t.Fatalf("expected %s marker in logs:\n%s", RedactedValue, out)
	}
	if !strings.Contains(out, "01JREQCANARY") || !strings.Contains(out, "alice") {
		t.Fatalf("expected context request_id and principal in logs:\n%s", out)
	}
	if !strings.Contains(out, "visible") || !strings.Contains(out, "ok") {
		t.Fatalf("expected non-secret fields preserved:\n%s", out)
	}
}

func TestContextHelpersEmpty(t *testing.T) {
	ctx := context.Background()
	if RequestID(ctx) != "" {
		t.Fatalf("expected empty request id")
	}
	if _, ok := Principal(ctx); ok {
		t.Fatalf("expected no principal")
	}
	//lint:ignore SA1012 intentionally testing nil context handling
	if RequestID(nil) != "" {
		t.Fatalf("expected empty request id for nil ctx")
	}
	//lint:ignore SA1012 intentionally testing nil context handling
	if _, ok := Principal(nil); ok {
		t.Fatalf("expected no principal for nil ctx")
	}
}
