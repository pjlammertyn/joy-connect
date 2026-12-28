// SPDX-License-Identifier: MPL-2.0

package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func setupTestSQLite(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	sqldb, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = sqldb.Close() }()
	stmts := []string{
		`CREATE TABLE inbox (id INTEGER PRIMARY KEY, mrn TEXT, processed INTEGER DEFAULT 0)`,
		`INSERT INTO inbox (id, mrn, processed) VALUES (1, 'M100', 0), (2, 'M200', 0)`,
		`CREATE TABLE outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, msg_id TEXT, mrn TEXT, raw_json TEXT)`,
	}
	for _, s := range stmts {
		if _, err := sqldb.Exec(s); err != nil {
			t.Fatalf("exec %q: %v", s, err)
		}
	}
	return path
}

func TestReaderSingleRowAndPostProcessAfterEach(t *testing.T) {
	dbPath := setupTestSQLite(t)
	raw, _ := json.Marshal(map[string]any{
		"driver":            "sqlite",
		"database":          dbPath,
		"sql":               "SELECT id, mrn FROM inbox WHERE processed = 0 ORDER BY id",
		"post_process_mode": "after_each",
		"post_process_sql":  "UPDATE inbox SET processed = 1 WHERE id = :id",
	})
	cfg, err := ParseReaderConfig(raw)
	if err != nil {
		t.Fatalf("ParseReaderConfig: %v", err)
	}
	var got []string
	poller, err := NewPoller(cfg, OpenOptions{}, func(_ context.Context, payload []byte, _ map[string]string) error {
		got = append(got, string(payload))
		return nil
	})
	if err != nil {
		t.Fatalf("NewPoller: %v", err)
	}
	defer func() { _ = poller.Close() }()

	if err := poller.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 rows, got %d: %v", len(got), got)
	}
	if !strings.Contains(got[0], `"mrn":"M100"`) || !strings.Contains(got[1], `"mrn":"M200"`) {
		t.Fatalf("unexpected row payloads: %v", got)
	}

	// Second poll must emit nothing because post_process_sql marked rows processed.
	got = nil
	if err := poller.PollOnce(context.Background()); err != nil {
		t.Fatalf("second PollOnce: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected 0 rows after post-process, got %v", got)
	}
}

func TestReaderAggregateAndAfterAll(t *testing.T) {
	dbPath := setupTestSQLite(t)
	raw, _ := json.Marshal(map[string]any{
		"driver":            "sqlite",
		"database":          dbPath,
		"aggregate_results": true,
		"sql":               "SELECT id, mrn FROM inbox WHERE processed = 0 ORDER BY id",
		"post_process_mode": "after_all",
		"post_process_sql":  "UPDATE inbox SET processed = 2",
	})
	cfg, err := ParseReaderConfig(raw)
	if err != nil {
		t.Fatalf("ParseReaderConfig: %v", err)
	}
	var got []string
	poller, err := NewPoller(cfg, OpenOptions{}, func(_ context.Context, payload []byte, _ map[string]string) error {
		got = append(got, string(payload))
		return nil
	})
	if err != nil {
		t.Fatalf("NewPoller: %v", err)
	}
	defer func() { _ = poller.Close() }()

	if err := poller.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}
	if len(got) != 1 || !strings.HasPrefix(got[0], "[") {
		t.Fatalf("expected 1 JSON array payload, got %v", got)
	}
	sqldb, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("verify open: %v", err)
	}
	defer func() { _ = sqldb.Close() }()
	var count int
	if err := sqldb.QueryRow(`SELECT COUNT(*) FROM inbox WHERE processed = 2`).Scan(&count); err != nil {
		t.Fatalf("verify query: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 rows updated after_all, got %d", count)
	}
}

func TestWriterExecuteParameterizedAndSecurityChecks(t *testing.T) {
	dbPath := setupTestSQLite(t)
	raw, _ := json.Marshal(map[string]any{
		"driver":   "sqlite",
		"database": dbPath,
		"sql":      "INSERT INTO outbox (msg_id, mrn, raw_json) VALUES (:message_id, :mrn, ${payload})",
	})
	cfg, err := ParseWriterConfig(raw)
	if err != nil {
		t.Fatalf("ParseWriterConfig: %v", err)
	}
	w, err := NewWriter(cfg, OpenOptions{})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	defer func() { _ = w.Close() }()

	// Include SQL injection attempt inside JSON string value — must be stored literally.
	payload := []byte(`{"mrn":"M999'); DROP TABLE outbox;--"}`)
	affected, retryable, err := w.Execute(context.Background(), payload, map[string]string{"message_id": "42"})
	if err != nil || retryable || affected != 1 {
		t.Fatalf("Execute got affected=%d retryable=%v err=%v", affected, retryable, err)
	}

	sqldb, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("verify open: %v", err)
	}
	defer func() { _ = sqldb.Close() }()
	var msgID, mrn string
	if err := sqldb.QueryRow(`SELECT msg_id, mrn FROM outbox WHERE id = 1`).Scan(&msgID, &mrn); err != nil {
		t.Fatalf("verify query: %v", err)
	}
	if msgID != "42" || mrn != "M999'); DROP TABLE outbox;--" {
		t.Fatalf("unexpected row: msgID=%q mrn=%q", msgID, mrn)
	}

	// Reject plaintext password, URL userinfo, DDL, and multi-statement SQL.
	for name, bad := range map[string]string{
		"plaintext_password": `{"driver":"postgres","host":"db","password":"secret"}`,
		"url_userinfo":       `{"driver":"postgres","host":"postgres://u:p@db/app"}`,
		"ddl_reader":         `{"driver":"sqlite","database":"x.db","sql":"DROP TABLE inbox"}`,
		"multi_stmt_reader":  `{"driver":"sqlite","database":"x.db","sql":"SELECT 1; DELETE FROM inbox"}`,
		"non_select_reader":  `{"driver":"sqlite","database":"x.db","sql":"DELETE FROM inbox"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseReaderConfig(json.RawMessage(bad)); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
	if _, err := ParseWriterConfig(json.RawMessage(`{"driver":"sqlite","database":"x.db","sql":"CREATE TABLE evil (a INT)"}`)); err == nil {
		t.Fatalf("expected DDL error in writer")
	}
	if _, err := ParseWriterConfig(json.RawMessage(`{"driver":"sqlite","database":"x.db","sql":"INSERT INTO outbox VALUES (1); DROP TABLE outbox"}`)); err == nil {
		t.Fatalf("expected multi-statement error in writer")
	}
}

func TestCompileNamedSQLDialectsAndCasts(t *testing.T) {
	q, args, err := compileNamedSQL("postgres", "SELECT :id::text, ${mrn} FROM t WHERE tag = ':ignored'", map[string]any{"id": 7, "mrn": "A1"})
	if err != nil {
		t.Fatalf("compileNamedSQL postgres: %v", err)
	}
	if q != "SELECT $1::text, $2 FROM t WHERE tag = ':ignored'" {
		t.Fatalf("unexpected postgres query: %q", q)
	}
	if len(args) != 2 || args[0] != 7 || args[1] != "A1" {
		t.Fatalf("unexpected postgres args: %v", args)
	}

	qm, _, err := compileNamedSQL("mssql", "UPDATE t SET x = :val", map[string]any{"val": "ok"})
	if err != nil || qm != "UPDATE t SET x = @p1" {
		t.Fatalf("unexpected mssql query: %q err=%v", qm, err)
	}
}
