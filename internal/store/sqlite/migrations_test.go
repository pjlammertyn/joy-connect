// SPDX-License-Identifier: MPL-2.0

package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func TestControlPlaneMigrationsAndIdempotency(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cp.db")
	st, err := Open(ctx, Options{
		Path:       dbPath,
		Durability: DurabilityFull,
		ReaderPool: 4,
		Clock:      clock.NewFake(time.Unix(1700000000, 0)),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	// Verify all expected control-plane tables exist (including 0002 auth MFA tables and goose_db_version).
	wantTables := []string{
		"users", "roles", "role_bindings", "sessions", "api_tokens",
		"user_recovery_codes", "bootstrap_tokens",
		"flows", "flow_revisions", "flow_deployments", "connection_profiles", "config_map",
		"secrets", "operations", "idempotency_keys", "settings", "goose_db_version",
		"flow_sequences", "flow_stats", "live_messages", "live_node_messages",
		"live_content", "live_maps", "live_metadata", "libraries", "lookup_tables",
		"flow_schema_fields", "parquet_files", "parquet_file_fields", "parquet_file_trigrams", "message_tombstones",
		"file_seen", "approval_requests", "alert_rules", "alert_events",
		"blobs", "blob_refs", "connection_grants", "script_checkpoints",
		"flow_kv", "flow_handoff_dedup", "library_versions", "dicom_move_jobs",
		"dicom_worklist", "workspaces", "user_webauthn_credentials", "live_ordering_paused_keys",
		"cluster_leases", "cluster_nodes", "cluster_events",
		"dicom_committed_instances", "dicom_storage_commitments", "dicom_mpps",
	}
	for _, tbl := range wantTables {
		var name string
		err := st.Reader().QueryRowContext(ctx,
			"SELECT name FROM sqlite_master WHERE type='table' AND name=?", tbl).Scan(&name)
		if err != nil {
			t.Fatalf("expected table %q: %v", tbl, err)
		}
	}

	// Verify 0002_auth_mfa columns exist on users.
	for _, col := range []string{"principal_type", "mfa_totp_last_step"} {
		var found string
		err := st.Reader().QueryRowContext(ctx,
			"SELECT name FROM pragma_table_info('users') WHERE name=?", col).Scan(&found)
		if err != nil {
			t.Fatalf("expected users.%s column: %v", col, err)
		}
	}

	// Verify 0009_ordering_keys column exists on live_node_messages and 0010 columns on parquet_files.
	var ordCol string
	if err := st.Reader().QueryRowContext(ctx,
		"SELECT name FROM pragma_table_info('live_node_messages') WHERE name='ordering_key'").Scan(&ordCol); err != nil {
		t.Fatalf("expected live_node_messages.ordering_key column: %v", err)
	}
	for _, col := range []string{"content_purged", "content_purged_at"} {
		var found string
		if err := st.Reader().QueryRowContext(ctx,
			"SELECT name FROM pragma_table_info('parquet_files') WHERE name=?", col).Scan(&found); err != nil {
			t.Fatalf("expected parquet_files.%s column: %v", col, err)
		}
	}
	for _, idx := range []string{"idx_live_messages_flow_ts_id", "idx_live_node_messages_flow_status_msg"} {
		var found string
		if err := st.Reader().QueryRowContext(ctx,
			"SELECT name FROM sqlite_master WHERE type='index' AND name=?", idx).Scan(&found); err != nil {
			t.Fatalf("expected index %q: %v", idx, err)
		}
	}

	// Verify 0015_library_language column exists on library_versions.
	var langCol string
	if err := st.Reader().QueryRowContext(ctx,
		"SELECT name FROM pragma_table_info('library_versions') WHERE name='language'").Scan(&langCol); err != nil {
		t.Fatalf("expected library_versions.language column: %v", err)
	}

	// Re-running migrations is idempotent (0 applied).
	cpFS, err := ControlPlaneMigrationsFS()
	if err != nil {
		t.Fatalf("ControlPlaneMigrationsFS: %v", err)
	}
	applied, err := MigrateFS(ctx, st.writerDB, cpFS)
	if err != nil {
		t.Fatalf("MigrateFS replay: %v", err)
	}
	if applied != 0 {
		t.Fatalf("replay applied = %d, want 0", applied)
	}

	// Applying v17 succeeds; attempting out-of-order v16 behind v17 is rejected by goose.
	fs17, err := MigrationsFS([]Migration{
		{Version: 17, Name: "seventeen", SQL: "CREATE TABLE t17(x INT);"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := MigrateFS(ctx, st.writerDB, fs17); err != nil || n != 1 {
		t.Fatalf("apply v17 = (%d, %v), want (1, nil)", n, err)
	}

	fsOutOfOrder := fstest.MapFS{
		"0016_sixteen.sql": {Data: []byte("-- +goose Up\nCREATE TABLE t16(x INT);\n")},
	}
	if _, err := MigrateFS(ctx, st.writerDB, fsOutOfOrder); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected conflict for out-of-order v16 behind v17, got %v", err)
	}
}

func TestMigrationsValidationAndConcurrentMigrators(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "conc.db")

	migs := []Migration{
		{Version: 1, Name: "init", SQL: "CREATE TABLE items(id INTEGER PRIMARY KEY);"},
		{Version: 2, Name: "", SQL: "CREATE INDEX idx_items ON items(id);"},
	}

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := Open(ctx, Options{
				Path:       dbPath,
				Durability: DurabilityNormal,
				ReaderPool: 2,
				Migrations: migs,
			})
			if err != nil {
				t.Errorf("concurrent Open: %v", err)
				return
			}
			_ = st.Close()
		}()
	}
	wg.Wait()

	db, err := sql.Open("sqlite", buildDSN(filepath.Join(t.TempDir(), "val.db"), "FULL", false))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	for _, badList := range [][]Migration{
		{{Version: 0, Name: "z", SQL: "SELECT 1;"}},
		{{Version: 2, Name: "a", SQL: "SELECT 1;"}, {Version: 2, Name: "b", SQL: "SELECT 1;"}},
		{{Version: 1, Name: "empty", SQL: "   "}},
	} {
		if _, err := Migrate(ctx, db, badList); !errs.HasKind(err, errs.KindValidation) {
			t.Errorf("expected validation error for %+v, got %v", badList, err)
		}
	}

	if _, err := MigrateFS(ctx, nil, fstest.MapFS{}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected nil db validation error, got %v", err)
	}
	if _, err := MigrateFS(ctx, db, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected nil fs validation error, got %v", err)
	}
	if _, err := MigrateFS(ctx, db, fstest.MapFS{"bad.sql": {Data: []byte("SELECT 1;")}}); err == nil {
		t.Fatal("expected goose provider error for non-versioned filename")
	}

	if isSQLiteBusy(nil) {
		t.Fatal("isSQLiteBusy(nil) should be false")
	}
	// MigrateFS busy retry under brief SQLITE_BUSY contention.
	busyMigPath := filepath.Join(t.TempDir(), "busymig.db")
	bdb1, err := sql.Open("sqlite", buildDSN(busyMigPath, "FULL", false))
	if err != nil {
		t.Fatal(err)
	}
	defer bdb1.Close()
	bdb2, err := sql.Open("sqlite", "file:"+filepath.ToSlash(busyMigPath)+"?_pragma=busy_timeout(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer bdb2.Close()
	if _, err := bdb1.Exec("CREATE TABLE seed(x INT);"); err != nil {
		t.Fatal(err)
	}
	if _, err := bdb1.Exec("BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	if _, err := bdb1.Exec("INSERT INTO seed VALUES(1)"); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(45 * time.Millisecond)
		_, _ = bdb1.Exec("COMMIT")
	}()
	mfsOK := fstest.MapFS{"0001_init.sql": {Data: []byte("-- +goose Up\nCREATE TABLE after_busy(x INT);\n")}}
	if n, err := MigrateFS(ctx, bdb2, mfsOK); err != nil || n != 1 {
		t.Fatalf("MigrateFS under busy contention = (%d, %v), want (1, nil)", n, err)
	}

	// Held lock beyond ctx timeout exercises MigrateFS busy sleep + context abort cleanly.
	if _, err := bdb1.Exec("BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	if _, err := bdb1.Exec("INSERT INTO seed VALUES(2)"); err != nil {
		t.Fatal(err)
	}
	tctxBusy, cancelBusy := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancelBusy()
	if _, err := MigrateFS(tctxBusy, bdb2, fstest.MapFS{"0002_next.sql": {Data: []byte("-- +goose Up\nCREATE TABLE tbusy(x INT);\n")}}); err == nil {
		_, _ = bdb1.Exec("ROLLBACK")
		t.Fatal("expected busy timeout error while writer holds BEGIN IMMEDIATE")
	}
	_, _ = bdb1.Exec("ROLLBACK")
}
