// SPDX-License-Identifier: MPL-2.0

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
)

func openTestStore(t *testing.T, opts ...func(*Options)) *Store {
	t.Helper()
	o := Options{
		Path:       filepath.Join(t.TempDir(), "test.db"),
		Durability: DurabilityFull,
		ReaderPool: 8,
		Migrations: []Migration{
			{Version: 1, Name: "kv", SQL: `CREATE TABLE kv(k TEXT PRIMARY KEY, v INTEGER NOT NULL); CREATE TABLE log(id INTEGER PRIMARY KEY AUTOINCREMENT, flow TEXT NOT NULL, seq INTEGER NOT NULL);`},
		},
	}
	for _, fn := range opts {
		fn(&o)
	}
	st, err := Open(context.Background(), o)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestWriterSavepointFailureAndPanicIsolation(t *testing.T) {
	reg, err := metrics.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	wm := metrics.RegisterWriterMetrics(reg)
	logger, err := logging.New(logging.Options{Level: "debug", Format: "json"})
	if err != nil {
		t.Fatal(err)
	}

	st := openTestStore(t, func(o *Options) {
		o.Writer = WriterConfig{
			MaxGroupUnits:     64,
			CoalesceWait:      2 * time.Millisecond,
			SlowUnitThreshold: time.Nanosecond,
			Logger:            logger,
			Metrics:           &wm,
		}
	})

	ctx := context.Background()
	var wg sync.WaitGroup
	errsOut := make([]error, 4)

	// Submit 4 units concurrently so they share a group commit batch:
	// 0: succeeds, 1: returns error, 2: panics, 3: succeeds
	for i := 0; i < 4; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			errsOut[idx] = st.Submit(ctx, Unit{
				Flow: "flow-a",
				Prio: PrioNormal,
				Fn: func(ctx context.Context, tx *sql.Tx) error {
					switch idx {
					case 0:
						_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES('ok0', 1)")
						return err
					case 1:
						if _, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES('fail1', 1)"); err != nil {
							return err
						}
						return errors.New("intentional unit failure")
					case 2:
						if _, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES('panic2', 1)"); err != nil {
							return err
						}
						panic("boom inside unit")
					default:
						_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES('ok3', 1)")
						return err
					}
				},
			})
		}()
	}
	wg.Wait()

	if errsOut[0] != nil || errsOut[3] != nil {
		t.Fatalf("healthy units failed: [0]=%v [3]=%v", errsOut[0], errsOut[3])
	}
	if errsOut[1] == nil {
		t.Fatal("expected error for unit 1")
	}
	if !errs.HasKind(errsOut[2], errs.KindInternal) {
		t.Fatalf("expected KindInternal for panicking unit 2, got %v", errsOut[2])
	}

	// Verify ok0 and ok3 committed, while fail1 and panic2 rolled back completely.
	for k, want := range map[string]int{"ok0": 1, "fail1": 0, "panic2": 0, "ok3": 1} {
		var cnt int
		if err := st.Reader().QueryRowContext(ctx, "SELECT COUNT(*) FROM kv WHERE k=?", k).Scan(&cnt); err != nil {
			t.Fatal(err)
		}
		if cnt != want {
			t.Fatalf("key %q count = %d, want %d", k, cnt, want)
		}
	}

	// Writer continues working after a panic (exercise PrioHigh and PrioLow metric labels too).
	if err := st.Submit(ctx, Unit{
		Flow: "flow-a",
		Prio: PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES('after_panic', 9)")
			return err
		},
	}); err != nil {
		t.Fatalf("submit after panic: %v", err)
	}
	if err := st.Submit(ctx, Unit{
		Flow: "flow-a",
		Prio: PrioLow,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES('after_low', 10)")
			return err
		},
	}); err != nil {
		t.Fatalf("submit low prio: %v", err)
	}
	if err := st.Submit(ctx, Unit{
		Flow: "flow-a",
		Prio: Priority(99),
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO kv(k, v) VALUES('after_unknown', 11)")
			return err
		},
	}); err != nil {
		t.Fatalf("submit unknown prio: %v", err)
	}
}

func TestWriterFairnessAndPriority(t *testing.T) {
	// Test prioTier round-robin + priority directly on drained order without disk flakiness.
	db, err := sql.Open("sqlite", buildDSN(filepath.Join(t.TempDir(), "fair.db"), "NORMAL", false))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	var tiers [3]prioTier
	for i := range tiers {
		tiers[i] = newPrioTier()
	}

	// Heavy flow pushes 50 normal units; light flow pushes 2 normal units; high-prio pushes 1.
	for i := 0; i < 50; i++ {
		tiers[PrioNormal].push(&queuedUnit{flow: "heavy"})
	}
	tiers[PrioNormal].push(&queuedUnit{flow: "light"})
	tiers[PrioNormal].push(&queuedUnit{flow: "light"})
	tiers[PrioHigh].push(&queuedUnit{flow: "urgent"})

	var popped []string
	for len(popped) < 6 {
		for tier := 0; tier < 3; tier++ {
			if u, ok := tiers[tier].popNext(); ok {
				popped = append(popped, u.flow)
				break
			}
		}
	}

	// urgent first (PrioHigh), then heavy/light alternating round-robin!
	want := []string{"urgent", "heavy", "light", "heavy", "light", "heavy"}
	for i := range want {
		if popped[i] != want[i] {
			t.Fatalf("popped[%d] = %s, want %s (all: %v)", i, popped[i], want[i], popped)
		}
	}
}

func TestWriterBackpressureCancelAndClose(t *testing.T) {
	st := openTestStore(t, func(o *Options) {
		o.Writer = WriterConfig{MaxQueueDepth: 2, MaxGroupUnits: 1}
	})

	gate := make(chan struct{})
	started := make(chan struct{})
	var err1 error
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		err1 = st.Submit(context.Background(), Unit{
			Flow: "f",
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				close(started)
				<-gate
				return nil
			},
		})
	}()
	<-started

	// Fill the 2-slot queue while the writer goroutine is blocked in unit 1.
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = st.Submit(context.Background(), Unit{
				Flow: "f",
				Fn:   func(context.Context, *sql.Tx) error { return nil },
			})
		}()
	}
	deadline := time.Now().Add(2 * time.Second)
	for st.Writer().Depth() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if st.Writer().Depth() < 2 {
		close(gate)
		t.Fatalf("expected queue depth 2, got %d", st.Writer().Depth())
	}

	// 4th submitter blocked by MaxQueueDepth cancels via context.
	cctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := st.Submit(cctx, Unit{Flow: "f", Fn: func(context.Context, *sql.Tx) error { return nil }}); !errors.Is(err, context.DeadlineExceeded) {
		close(gate)
		t.Fatalf("expected DeadlineExceeded under full queue, got %v", err)
	}

	close(gate)
	<-done1
	wg.Wait()
	if err1 != nil {
		t.Fatalf("blocking unit failed: %v", err1)
	}

	// Nil unit rejected
	if err := st.Submit(context.Background(), Unit{}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for nil Fn, got %v", err)
	}

	// Close makes subsequent Submit return writer_closed
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := st.Submit(context.Background(), Unit{Flow: "f", Fn: func(context.Context, *sql.Tx) error { return nil }}); !errs.HasKind(err, errs.KindBusy) {
		t.Fatalf("expected KindBusy after Close, got %v", err)
	}
}

func TestReaderConcurrencyAndQueryOnly(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()

	// Reader pool must reject writes (query_only=1).
	if _, err := st.Reader().ExecContext(ctx, "INSERT INTO kv(k, v) VALUES('bad', 1)"); err == nil {
		t.Fatal("expected reader pool to reject write via query_only=1")
	}

	// Concurrent 8 readers + 4 writers must experience zero SQLITE_BUSY.
	var wg sync.WaitGroup
	var writeSeq atomic.Int64
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				seq := writeSeq.Add(1)
				if err := st.Submit(ctx, Unit{
					Flow: "flow-" + string(rune('a'+id)),
					Prio: PrioHigh,
					Fn: func(ctx context.Context, tx *sql.Tx) error {
						_, err := tx.ExecContext(ctx, "INSERT INTO log(flow, seq) VALUES(?, ?)", "f", seq)
						return err
					},
				}); err != nil {
					t.Errorf("writer %d failed: %v", id, err)
					return
				}
			}
		}(w)
	}
	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				var cnt int
				if err := st.Reader().QueryRowContext(ctx, "SELECT COUNT(*) FROM log").Scan(&cnt); err != nil {
					t.Errorf("reader query failed: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	var total int
	if err := st.Reader().QueryRowContext(ctx, "SELECT COUNT(*) FROM log").Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != 100 {
		t.Fatalf("total rows = %d, want 100", total)
	}
}

func BenchmarkWriterGroupCommit(b *testing.B) {
	st, err := Open(context.Background(), Options{
		Path:       filepath.Join(b.TempDir(), "bench.db"),
		Durability: DurabilityFull,
		ReaderPool: 4,
		Writer:     WriterConfig{MaxGroupUnits: 256, CoalesceWait: time.Millisecond},
		Migrations: []Migration{{Version: 1, Name: "b", SQL: "CREATE TABLE b(id INTEGER PRIMARY KEY AUTOINCREMENT, v INTEGER);"}},
	})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		ctx := context.Background()
		for pb.Next() {
			if err := st.Submit(ctx, Unit{
				Flow: "bench",
				Prio: PrioHigh,
				Fn: func(ctx context.Context, tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx, "INSERT INTO b(v) VALUES(1)")
					return err
				},
			}); err != nil {
				b.Error(err)
			}
		}
	})
}
