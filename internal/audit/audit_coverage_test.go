// SPDX-License-Identifier: MPL-2.0

package audit

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type failAfterNWriter struct {
	remaining int
}

func (w *failAfterNWriter) Write(p []byte) (int, error) {
	if w.remaining <= 0 {
		return 0, fmt.Errorf("injected write error")
	}
	if len(p) > w.remaining {
		n := w.remaining
		w.remaining = 0
		return n, fmt.Errorf("injected short write error")
	}
	w.remaining -= len(p)
	return len(p), nil
}

func openCovAuditStore(t *testing.T, path string, batchSize int) *Store {
	t.Helper()
	st, err := Open(context.Background(), Options{
		DBPath:             path,
		Durability:         sqlite.DurabilityFull,
		AsyncBuffer:        64,
		AsyncBatchSize:     batchSize,
		AsyncFlushInterval: time.Hour,
		Clock:              clock.NewFake(time.Unix(1700000000, 0)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func sampleAuditEvent(action string) Event {
	return Event{
		ActorType:  "user",
		ActorID:    "u1",
		ActorName:  "alice",
		IP:         "127.0.0.1",
		Action:     action,
		TargetType: "flow",
		TargetID:   "f1",
		Outcome:    OutcomeSuccess,
	}
}

func TestOpenAndFlushAndAsyncDrainCoverage(t *testing.T) {
	ctx := context.Background()

	// Postgres dialect with empty DSN fails validation.
	if _, err := Open(ctx, Options{Dialect: sqlite.DialectPostgres}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty_audit_postgres_dsn, got %v", err)
	}

	// Open failure when loadChainHead fails on a pre-existing DB missing audit_events.
	dbPath := filepath.Join(t.TempDir(), "audit_missing.db")
	st := openCovAuditStore(t, dbPath, 4)
	if err := st.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DROP TABLE audit_events`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, Options{DBPath: dbPath}); err == nil {
		t.Fatal("expected Open failure when audit_events table is missing")
	}

	// Empty commitBatch is a no-op.
	dbPath2 := filepath.Join(t.TempDir(), "audit_drain.db")
	st2 := openCovAuditStore(t, dbPath2, 2)
	if err := st2.commitBatch(ctx, nil); err != nil {
		t.Fatalf("commitBatch(nil): %v", err)
	}

	// Queue more than batchSize items and Flush, then queue more and Close to cover drain batching.
	for i := 0; i < 5; i++ {
		st2.RecordAsync(sampleAuditEvent(fmt.Sprintf("act.flush.%d", i)))
	}
	if err := st2.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	// Flush with already-canceled context after enqueueing or after Close.
	for i := 0; i < 5; i++ {
		st2.RecordAsync(sampleAuditEvent(fmt.Sprintf("act.close.%d", i)))
	}
	if err := st2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Flush on closed store returns nil cleanly.
	if err := st2.Flush(ctx); err != nil {
		t.Fatalf("Flush after Close: %v", err)
	}
}

func TestLoadChainHeadTxAndAppendErrorsCoverage(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "audit_head.db")
	st := openCovAuditStore(t, dbPath, 2)
	defer func() { _ = st.Close() }()

	// Empty DB: loadChainHeadTx returns genesis (0, 32 zero bytes).
	if err := st.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			id, h, err := loadChainHeadTx(ctx, tx)
			if err != nil {
				return err
			}
			if id != 0 || len(h) != 32 {
				return fmt.Errorf("unexpected genesis head: id=%d len=%d", id, len(h))
			}
			return nil
		},
	}); err != nil {
		t.Fatalf("loadChainHeadTx genesis: %v", err)
	}

	// Insert checkpoint with empty audit_events: loadChainHeadTx returns checkpoint.
	if err := st.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO audit_checkpoints(created_at_ns, up_to_event_id, last_deleted_hash, deleted_count) VALUES (1, 10, zeroblob(32), 10)`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			id, h, err := loadChainHeadTx(ctx, tx)
			if err != nil {
				return err
			}
			if id != 10 || len(h) != 32 {
				return fmt.Errorf("unexpected checkpoint head: id=%d len=%d", id, len(h))
			}
			return nil
		},
	}); err != nil {
		t.Fatalf("loadChainHeadTx checkpoint: %v", err)
	}

	// Trigger INSERT failure on audit_events -> hits appendInTx, RecordSync, and commitBatch error paths.
	if err := st.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `CREATE TRIGGER block_audit_ins BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'blocked'); END`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordSync(ctx, sampleAuditEvent("act.fail")); err == nil {
		t.Fatal("expected RecordSync error with blocking trigger")
	}
	if err := st.commitBatch(ctx, []asyncItem{{tsNs: 1, event: sampleAuditEvent("act.batch.fail")}}); err == nil {
		t.Fatal("expected commitBatch error with blocking trigger")
	}

	// Flush path with batch error inside flushCh drain loop.
	for i := 0; i < 3; i++ {
		st.RecordAsync(sampleAuditEvent("act.flush.err"))
	}
	if err := st.Flush(ctx); err == nil {
		t.Fatal("expected Flush error with blocking trigger")
	}

	// Drop audit_checkpoints while audit_events empty -> loadChainHeadTx and loadChainHead error paths.
	if err := st.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DROP TABLE audit_checkpoints`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadChainHead(ctx, st.db.Reader()); err == nil {
		t.Fatal("expected loadChainHead error without audit_checkpoints")
	}
	if err := st.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, _, err := loadChainHeadTx(ctx, tx)
			return err
		},
	}); err == nil {
		t.Fatal("expected loadChainHeadTx error without audit_checkpoints")
	}
	// Verify with fromID > 1 and missing predecessor triggers latestCheckpoint error.
	if _, err := st.Verify(ctx, 5, nil); err == nil {
		t.Fatal("expected Verify checkpoint lookup error")
	}

	// Drop audit_events -> loadChainHeadTx, appendInTx(needsSync), Query, Verify, Export, PruneBefore errors.
	if err := st.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DROP TABLE audit_events`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	st.stateMu.Lock()
	st.needsSync = true
	st.stateMu.Unlock()
	if _, err := st.RecordSync(ctx, sampleAuditEvent("act.nosync")); err == nil {
		t.Fatal("expected RecordSync error when audit_events missing")
	}
	if _, err := st.Verify(ctx, 1, nil); err == nil {
		t.Fatal("expected Verify query error when audit_events missing")
	}
	if _, err := st.Export(ctx, QueryFilter{}, FormatNDJSON, &bytes.Buffer{}); err == nil {
		t.Fatal("expected Export query error when audit_events missing")
	}
	if _, _, err := st.PruneBefore(ctx, 100); err == nil {
		t.Fatal("expected PruneBefore error when audit_events missing")
	}
}

func TestVerifyExportAndPruneErrorsCoverage(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "audit_err.db")
	st := openCovAuditStore(t, dbPath, 4)
	defer func() { _ = st.Close() }()

	if _, err := st.RecordSync(ctx, sampleAuditEvent("act.1")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordSync(ctx, sampleAuditEvent("act.2")); err != nil {
		t.Fatal(err)
	}

	// Export write failures (NDJSON and CSV header + CSV row).
	if _, err := st.Export(ctx, QueryFilter{}, FormatNDJSON, &failAfterNWriter{remaining: 5}); err == nil {
		t.Fatal("expected NDJSON write error")
	}
	if _, err := st.Export(ctx, QueryFilter{}, FormatCSV, &failAfterNWriter{remaining: 0}); err == nil {
		t.Fatal("expected CSV header write error")
	}
	if _, err := st.Export(ctx, QueryFilter{}, FormatCSV, &failAfterNWriter{remaining: 150}); err == nil {
		t.Fatal("expected CSV row write error")
	}

	// Verify prev_hash mismatch (allow update by dropping immutability trigger briefly on test DB).
	raw := openRawAuditDB(t, dbPath)
	defer raw.Close()
	if _, err := raw.ExecContext(ctx, `DROP TRIGGER IF EXISTS trg_audit_no_update`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, `UPDATE audit_events SET prev_hash = zeroblob(32) WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	rep, err := st.Verify(ctx, 1, nil)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if rep.Valid {
		t.Fatal("expected Verify to report invalid prev_hash mismatch")
	}

	// PruneBefore error when audit_retention_gate is missing.
	if err := st.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DROP TABLE audit_retention_gate`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.PruneBefore(ctx, time.Now().Add(time.Hour).UnixNano()); err == nil {
		t.Fatal("expected PruneBefore error when audit_retention_gate is missing")
	}

	// Scan error coverage in Query and Verify via malformed table schema.
	dbPath2 := filepath.Join(t.TempDir(), "audit_scan.db")
	st2 := openCovAuditStore(t, dbPath2, 4)
	defer func() { _ = st2.Close() }()
	if err := st2.db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `DROP TABLE audit_events`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `CREATE TABLE audit_events (id TEXT, ts_ns TEXT, actor_type TEXT, actor_id TEXT, actor_name TEXT, ip TEXT, user_agent_class TEXT, request_id TEXT, action TEXT, target_type TEXT, target_id TEXT, flow_id TEXT, outcome TEXT, reason TEXT, detail_json TEXT, prev_hash BLOB, hash BLOB)`); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO audit_events VALUES ('not-int', 'not-int', 'u', '1', 'a', '1.1.1.1', '', '', 'act', 't', '1', '', 'success', '', '{}', X'00', X'00')`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st2.Query(ctx, QueryFilter{}); err == nil {
		t.Fatal("expected Query scan error")
	}
	if _, err := st2.Verify(ctx, 1, nil); err == nil {
		t.Fatal("expected Verify scan error")
	}
}
