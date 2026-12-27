// SPDX-License-Identifier: MPL-2.0

package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestBackupChmod0600(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := Open(ctx, Options{Path: filepath.Join(dir, "src.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	dst := filepath.Join(dir, "backup.db")
	if err := st.Backup(ctx, dst); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(dst)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected backup mode 0600, got %04o", fi.Mode().Perm())
		}
	}
}

func TestParseAndConfigurePostgresDSN(t *testing.T) {
	for _, badSSL := range []string{"bogus", "allow", "ssl=off"} {
		if _, err := parseAndConfigurePostgresDSN(Options{
			PostgresDSN: "postgres://u:p@127.0.0.1:5432/db",
			SSLMode:     badSSL,
		}); err == nil {
			t.Fatalf("expected error for invalid sslmode %q", badSSL)
		}
	}
	for _, badSchema := range []string{"bad;drop", "1abc", "a-b", "a.b"} {
		if _, err := parseAndConfigurePostgresDSN(Options{
			PostgresDSN: "postgres://u:p@127.0.0.1:5432/db",
			Schema:      badSchema,
		}); err == nil {
			t.Fatalf("expected error for invalid schema %q", badSchema)
		}
	}
}
