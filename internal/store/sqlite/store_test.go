// SPDX-License-Identifier: MPL-2.0

package sqlite

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func TestStoreOpenValidationHealthBackupAndCheckpoint(t *testing.T) {
	ctx := context.Background()

	if _, err := Open(ctx, Options{Path: ""}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for empty path, got %v", err)
	}
	if _, err := Open(ctx, Options{Path: filepath.Join(t.TempDir(), "x.db"), Durability: "bogus"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for invalid durability, got %v", err)
	}

	st := openTestStore(t)
	if err := st.Health(ctx); err != nil {
		t.Fatalf("Health: %v", err)
	}

	if err := st.Submit(ctx, Unit{
		Flow: "cp",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES('snap', 42)")
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}

	if err := st.Checkpoint(ctx); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}

	backupPath := filepath.Join(t.TempDir(), "sub", "backup.db")
	if err := st.Backup(ctx, ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for empty backup path, got %v", err)
	}
	if err := st.Backup(ctx, backupPath); err != nil {
		t.Fatalf("Backup: %v", err)
	}

	// Open the backed up database and verify row presence.
	bStore, err := Open(ctx, Options{
		Path:           backupPath,
		Durability:     DurabilityNormal,
		SkipMigrations: true,
	})
	if err != nil {
		t.Fatalf("Open backup: %v", err)
	}
	defer func() { _ = bStore.Close() }()

	var v int
	if err := bStore.Reader().QueryRowContext(ctx, "SELECT v FROM kv WHERE k='snap'").Scan(&v); err != nil || v != 42 {
		t.Fatalf("backup query = (%d, %v), want (42, nil)", v, err)
	}

	// Verify file: URI DSN building and invalid migration list on Open.
	if got := buildDSN("file:memdb1?mode=memory", "FULL", true); got == "" {
		t.Fatal("empty file: DSN")
	}
	if _, err := Open(ctx, Options{
		Path:       filepath.Join(t.TempDir(), "badmig.db"),
		Migrations: []Migration{{Version: 0, Name: "bad", SQL: "SELECT 1;"}},
	}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for bad migration on Open, got %v", err)
	}

	// Verify cancelled context fails Submit cleanly.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := st.Submit(cctx, Unit{Flow: "f", Prio: PrioLow, Fn: func(context.Context, *sql.Tx) error { return nil }}); err == nil {
		t.Fatal("expected error for cancelled context")
	}

	// Additional error-path coverage: invalid SQL migration, closed store calls.
	if _, err := Open(ctx, Options{
		Path:       filepath.Join(t.TempDir(), "badsql.db"),
		Migrations: []Migration{{Version: 1, Name: "badsql", SQL: "THIS IS NOT SQL;"}},
	}); err == nil {
		t.Fatal("expected SQL error during migration")
	}
	if err := ensureParentDir(":memory:"); err != nil {
		t.Fatalf("ensureParentDir(:memory:): %v", err)
	}
	// Clamped CoalesceWait + closed Store calls
	st2, err := Open(ctx, Options{
		Path:       filepath.Join(t.TempDir(), "clamped.db"),
		Durability: DurabilityNormal,
		Writer:     WriterConfig{CoalesceWait: 50 * time.Millisecond},
		Migrations: []Migration{{Version: 1, Name: "ok", SQL: "CREATE TABLE ok(x INT);"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = st2.Submit(ctx, Unit{Flow: "f", Prio: Priority(99), Fn: func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO ok(x) VALUES(1)")
		return err
	}})
	_ = st2.Close()
	if err := st2.Health(ctx); err == nil {
		t.Fatal("expected Health error on closed Store")
	}
	if err := st2.Checkpoint(ctx); err == nil {
		t.Fatal("expected Checkpoint error on closed Store")
	}
	if err := st2.Backup(ctx, filepath.Join(t.TempDir(), "b.db")); err == nil {
		t.Fatal("expected Backup error on closed Store")
	}

	// Defaults check (Durability="", ReaderPool=0, negative CoalesceWait)
	stDef, err := Open(ctx, Options{
		Path:   filepath.Join(t.TempDir(), "defaults.db"),
		Writer: WriterConfig{CoalesceWait: -time.Millisecond},
	})
	if err != nil {
		t.Fatalf("Open defaults: %v", err)
	}
	_ = stDef.Close()

	// Cancel unit while queued so executeBatch observes u.ctx.Err() != nil inside batch loop.
	stBatchCancel := openTestStore(t, func(o *Options) {
		o.Writer = WriterConfig{MaxGroupUnits: 16}
	})
	block := make(chan struct{})
	entered := make(chan struct{})
	doneFirst := make(chan struct{})
	go func() {
		defer close(doneFirst)
		_ = stBatchCancel.Submit(ctx, Unit{
			Flow: "f",
			Fn: func(context.Context, *sql.Tx) error {
				close(entered)
				<-block
				return nil
			},
		})
	}()
	<-entered

	timedCtx, cancelTimed := context.WithTimeout(ctx, 15*time.Millisecond)
	defer cancelTimed()
	var cancelSubmitErr error
	doneSecond := make(chan struct{})
	go func() {
		defer close(doneSecond)
		cancelSubmitErr = stBatchCancel.Submit(timedCtx, Unit{
			Flow: "f",
			Fn:   func(context.Context, *sql.Tx) error { return nil },
		})
	}()
	<-doneSecond
	if cancelSubmitErr == nil {
		t.Fatal("expected timeout on second submit")
	}
	close(block)
	<-doneFirst

	// NewWriter on closed DB exercises BeginTx failure in executeBatch; Backup onto existing file fails;
	// execWithBusyRetry immediate syntax error; Migrate on closed DB.
	closedDB, err := sql.Open("sqlite", buildDSN(filepath.Join(t.TempDir(), "closed.db"), "FULL", false))
	if err != nil {
		t.Fatal(err)
	}
	_ = closedDB.Close()
	wClosed := NewWriter(closedDB, WriterConfig{})
	if err := wClosed.Submit(ctx, Unit{Flow: "f", Fn: func(context.Context, *sql.Tx) error { return nil }}); err == nil {
		t.Fatal("expected BeginTx failure on closed DB")
	}
	_ = wClosed.Close()

	if _, err := Migrate(ctx, closedDB, []Migration{{Version: 1, Name: "m", SQL: "SELECT 1;"}}); err == nil {
		t.Fatal("expected Migrate error on closed DB")
	}
	if err := execWithBusyRetry(ctx, closedDB, "SELECT 1"); err == nil {
		t.Fatal("expected execWithBusyRetry error on closed DB")
	}
	cctx2, cancel2 := context.WithCancel(ctx)
	cancel2()
	if err := sleepCtx(cctx2, time.Second); err == nil {
		t.Fatal("expected sleepCtx error on cancelled ctx")
	}

	// Backup fails when target already exists
	existingTarget := filepath.Join(t.TempDir(), "exists.db")
	if err := os.WriteFile(existingTarget, []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := stBatchCancel.Backup(ctx, existingTarget); err == nil {
		t.Fatal("expected Backup error when destination file already exists")
	}

	// ensureParentDir dot dir + execWithBusyRetry real busy contention
	if err := ensureParentDir("plain.db"); err != nil {
		t.Fatalf("ensureParentDir(plain.db): %v", err)
	}
	busyPath := filepath.Join(t.TempDir(), "busy.db")
	db1, err := sql.Open("sqlite", buildDSN(busyPath, "FULL", false))
	if err != nil {
		t.Fatal(err)
	}
	defer db1.Close()
	db2, err := sql.Open("sqlite", "file:"+filepath.ToSlash(busyPath)+"?_pragma=busy_timeout(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if _, err := db1.Exec("CREATE TABLE t(x INT);"); err != nil {
		t.Fatal(err)
	}
	tx1, err := db1.Begin()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = tx1.Exec("INSERT INTO t VALUES(1)")
	go func() {
		time.Sleep(35 * time.Millisecond)
		_ = tx1.Commit()
	}()
	if err := execWithBusyRetry(ctx, db2, "INSERT INTO t VALUES(2)"); err != nil {
		t.Fatalf("execWithBusyRetry under contention failed: %v", err)
	}

	// Open on directory path fails cleanly; single failing unit triggers tx.Rollback() when len(succeeded)==0.
	if _, err := Open(ctx, Options{Path: t.TempDir()}); err == nil {
		t.Fatal("expected Open error when path is a directory")
	}
	if err := stBatchCancel.Submit(ctx, Unit{
		Flow: "only-fail",
		Fn:   func(context.Context, *sql.Tx) error { return sql.ErrNoRows },
	}); err == nil {
		t.Fatal("expected failing unit error")
	}

	// Backup fails if parent directory cannot be created (parent path is a regular file)
	blockerFile := filepath.Join(t.TempDir(), "not_a_dir")
	if err := os.WriteFile(blockerFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := stBatchCancel.Backup(ctx, filepath.Join(blockerFile, "snap.db")); err == nil {
		t.Fatal("expected Backup error when parent is a file")
	}

	// prioTier rrIdx wrap-around + execWithBusyRetry exhaustion
	pt := newPrioTier()
	pt.push(&queuedUnit{flow: "a"})
	pt.push(&queuedUnit{flow: "a"})
	pt.push(&queuedUnit{flow: "b"})
	_, _ = pt.popNext() // pops a, rrIdx=1
	_, _ = pt.popNext() // pops b (removed), order=[a], rrIdx=1 >= len(1) -> wraps to 0
	if u, ok := pt.popNext(); !ok || u.flow != "a" {
		t.Fatalf("expected wrapped pop of flow a, got (%v, %v)", u, ok)
	}

	txHold, err := db1.Begin()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = txHold.Exec("INSERT INTO t VALUES(99)")
	if err := execWithBusyRetry(ctx, db2, "INSERT INTO t VALUES(100)"); err == nil {
		_ = txHold.Rollback()
		t.Fatal("expected execWithBusyRetry exhaustion error")
	}
	_ = txHold.Rollback()

	// Submit(nil, ...) defaults to context.Background().
	//lint:ignore SA1012 intentionally testing nil context handling
	if err := stBatchCancel.Submit(nil, Unit{Flow: "nilctx", Fn: func(context.Context, *sql.Tx) error { return nil }}); err != nil {
		t.Fatalf("Submit(nil): %v", err)
	}
}

func TestBackgroundWALCheckpointAndMemoryDetection(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{":memory:", true},
		{"  :MEMORY: ", true},
		{"file::memory:?cache=shared", true},
		{"file:memdb?mode=memory&cache=shared", true},
		{filepath.Join(t.TempDir(), "disk.db"), false},
	} {
		if got := isMemorySQLite(tc.path); got != tc.want {
			t.Fatalf("isMemorySQLite(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}

	ctx := context.Background()
	var committed atomic.Int64
	st, err := Open(ctx, Options{
		Path:       filepath.Join(t.TempDir(), "bg_ckpt.db"),
		Durability: DurabilityNormal,
		Migrations: []Migration{{Version: 1, Name: "init", SQL: "CREATE TABLE kv(k INT PRIMARY KEY, v INT);"}},
		Writer: WriterConfig{
			CoalesceWait: 0,
			OnCommit: func(n int) {
				committed.Add(int64(n))
			},
		},
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if st.ckptDB == nil {
		_ = st.Close()
		t.Fatal("expected background checkpoint DB for file-backed store")
	}

	const totalUnits = 135
	for i := 0; i < totalUnits; i++ {
		if err := st.Submit(ctx, Unit{
			Flow: "bg-ckpt",
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES(?, ?)", i, i)
				return err
			},
		}); err != nil {
			_ = st.Close()
			t.Fatalf("Submit %d: %v", i, err)
		}
	}
	if got := committed.Load(); got != totalUnits {
		_ = st.Close()
		t.Fatalf("OnCommit total = %d, want %d", got, totalUnits)
	}
	if err := st.Checkpoint(ctx); err != nil {
		_ = st.Close()
		t.Fatalf("Checkpoint: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestAutoVacuumConversionWalAutocheckpointAndReclaimSpace(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy.db")

	// 1. Seed a legacy DB with auto_vacuum = 0 (NONE).
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, "PRAGMA auto_vacuum=NONE; CREATE TABLE pad(id INTEGER PRIMARY KEY, body TEXT);"); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	_ = raw.Close()

	// 2. Opening via sqlite.Open converts auto_vacuum -> INCREMENTAL (2) and lowers wal_autocheckpoint -> 2000.
	st, err := Open(ctx, Options{Path: dbPath, Durability: DurabilityNormal})
	if err != nil {
		t.Fatalf("Open legacy DB: %v", err)
	}
	defer st.Close()

	var autoVac, walAuto int
	if err := st.Reader().QueryRowContext(ctx, "PRAGMA auto_vacuum").Scan(&autoVac); err != nil {
		t.Fatal(err)
	}
	if autoVac != 2 {
		t.Fatalf("auto_vacuum = %d, want 2 (INCREMENTAL)", autoVac)
	}
	if err := st.writerDB.QueryRowContext(ctx, "PRAGMA wal_autocheckpoint").Scan(&walAuto); err != nil {
		t.Fatal(err)
	}
	if walAuto != 2000 {
		t.Fatalf("wal_autocheckpoint = %d, want 2000", walAuto)
	}

	// 3. Insert bloat then delete it; ReclaimSpace must return freelist pages to the OS.
	if err := st.Submit(ctx, Unit{
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			for i := 0; i < 400; i++ {
				if _, err := tx.ExecContext(ctx, "INSERT INTO pad(body) VALUES(zeroblob(4096))"); err != nil {
					return err
				}
			}
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Submit(ctx, Unit{
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "DELETE FROM pad")
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	var freeBefore int64
	if err := st.Reader().QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&freeBefore); err != nil {
		t.Fatal(err)
	}
	if freeBefore == 0 {
		t.Fatal("expected nonzero freelist_count before ReclaimSpace")
	}
	if err := st.ReclaimSpace(ctx, 1000); err != nil {
		t.Fatalf("ReclaimSpace: %v", err)
	}
	var freeAfter int64
	if err := st.Reader().QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&freeAfter); err != nil {
		t.Fatal(err)
	}
	if freeAfter >= freeBefore {
		t.Fatalf("expected freelist_count to drop after ReclaimSpace: before=%d after=%d", freeBefore, freeAfter)
	}
}
