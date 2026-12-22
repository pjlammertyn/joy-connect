// SPDX-License-Identifier: MPL-2.0

package sqlite

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRewriteSQLToPostgres(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "basic placeholders",
			in:   "SELECT a, b FROM t WHERE x = ? AND y = ?",
			want: "SELECT a, b FROM t WHERE x = $1 AND y = $2",
		},
		{
			name: "preserves literals identifiers and comments",
			in:   `SELECT '?' AS q, "col?" FROM t -- skip ?` + "\n/* ? */\nWHERE id = ?",
			want: `SELECT '?' AS q, "col?" FROM t -- skip ?` + "\n/* ? */\nWHERE id = $1",
		},
		{
			name: "insert or ignore with semicolon",
			in:   "INSERT OR IGNORE INTO kv(k, v) VALUES (?, ?);",
			want: "INSERT INTO kv(k, v) VALUES ($1, $2) ON CONFLICT DO NOTHING;",
		},
		{
			name: "insert or ignore without semicolon",
			in:   "  INSERT OR IGNORE INTO kv(k, v) VALUES (?, ?)",
			want: "INSERT INTO kv(k, v) VALUES ($1, $2) ON CONFLICT DO NOTHING",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := RewriteSQLToPostgres(tc.in)
			if got != tc.want {
				t.Fatalf("RewriteSQLToPostgres(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestTranslateSQLiteMigrationToPostgres_AllControlPlane(t *testing.T) {
	fsys, err := ControlPlaneMigrationsFS()
	if err != nil {
		t.Fatalf("ControlPlaneMigrationsFS: %v", err)
	}
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) < 10 {
		t.Fatalf("expected >=10 control-plane migrations, got %d", len(entries))
	}

	var combined strings.Builder
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		raw, err := fs.ReadFile(fsys, entry.Name())
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		pgSQL := TranslateSQLiteMigrationToPostgres(string(raw))
		if strings.Contains(strings.ToUpper(pgSQL), "WITHOUT ROWID") {
			t.Fatalf("%s still contains WITHOUT ROWID after translation", entry.Name())
		}
		if strings.Contains(strings.ToUpper(pgSQL), "AUTOINCREMENT") {
			t.Fatalf("%s still contains AUTOINCREMENT after translation", entry.Name())
		}
		combined.WriteString(pgSQL)
		combined.WriteByte('\n')
	}

	all := combined.String()
	for _, want := range []string{"BIGSERIAL PRIMARY KEY", "BIGINT", "BYTEA", "CREATE TABLE IF NOT EXISTS cluster_leases"} {
		if !strings.Contains(all, want) {
			t.Fatalf("translated control-plane SQL missing expected fragment %q", want)
		}
	}
}

func TestOpenInvalidDialect(t *testing.T) {
	_, err := Open(context.Background(), Options{
		Dialect: "mysql",
		Path:    ":memory:",
	})
	if err == nil {
		t.Fatal("expected error for invalid storage dialect")
	}
}

func TestPostgresLiveIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("JOY_TEST_POSTGRES_DSN"))
	if dsn == "" {
		t.Skip("JOY_TEST_POSTGRES_DSN not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	st, err := Open(ctx, Options{
		Dialect:     DialectPostgres,
		PostgresDSN: dsn,
	})
	if err != nil {
		t.Fatalf("Open(postgres): %v", err)
	}
	defer func() { _ = st.Close() }()

	if !st.IsPostgres() || st.Dialect() != DialectPostgres {
		t.Fatalf("expected postgres dialect, got %q", st.Dialect())
	}
	if err := st.Health(ctx); err != nil {
		t.Fatalf("Health: %v", err)
	}
}
