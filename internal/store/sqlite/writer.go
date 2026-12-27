// SPDX-License-Identifier: MPL-2.0

package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
)

// Priority determines writer scheduling order across flows (engine.md §11.2).
type Priority uint8

const (
	// PrioHigh is used for T1 ingest writes where ACK latency is critical.
	PrioHigh Priority = 0
	// PrioNormal is used for T2 routing, outcomes, and control-plane mutations.
	PrioNormal Priority = 1
	// PrioLow is used for stats maintenance and background housekeeping.
	PrioLow Priority = 2
)

// TxFunc executes SQL statements inside a writer transaction or unit savepoint.
type TxFunc func(ctx context.Context, tx *sql.Tx) error

// Unit is a single atomic write request submitted to the SQLite Writer.
type Unit struct {
	Flow string
	Prio Priority
	Fn   TxFunc
}

// WriterConfig tunes the single-writer group-commit loop.
type WriterConfig struct {
	MaxGroupUnits     int
	CoalesceWait      time.Duration
	MaxQueueDepth     int
	SlowUnitThreshold time.Duration
	Clock             clock.Clock
	Logger            *slog.Logger
	Metrics           *metrics.WriterMetrics
	OnCommit          func(units int)
}

func (c *WriterConfig) withDefaults() WriterConfig {
	out := *c
	if out.MaxGroupUnits <= 0 {
		out.MaxGroupUnits = 256
	}
	if out.CoalesceWait < 0 {
		out.CoalesceWait = 0
	}
	if out.CoalesceWait > 2*time.Millisecond {
		out.CoalesceWait = 2 * time.Millisecond
	}
	if out.MaxQueueDepth <= 0 {
		out.MaxQueueDepth = 4096
	}
	if out.SlowUnitThreshold <= 0 {
		out.SlowUnitThreshold = 200 * time.Millisecond
	}
	if out.Clock == nil {
		out.Clock = clock.Real()
	}
	return out
}

type queuedUnit struct {
	ctx  context.Context
	flow string
	prio Priority
	fn   TxFunc
	done chan error
}

type prioTier struct {
	flows map[string][]*queuedUnit
	order []string
	rrIdx int
}

func newPrioTier() prioTier {
	return prioTier{flows: make(map[string][]*queuedUnit)}
}

func (pt *prioTier) push(q *queuedUnit) {
	if _, exists := pt.flows[q.flow]; !exists {
		pt.order = append(pt.order, q.flow)
	}
	pt.flows[q.flow] = append(pt.flows[q.flow], q)
}

func (pt *prioTier) popNext() (*queuedUnit, bool) {
	for len(pt.order) > 0 {
		if pt.rrIdx >= len(pt.order) {
			pt.rrIdx = 0
		}
		flow := pt.order[pt.rrIdx]
		list := pt.flows[flow]
		if len(list) == 0 {
			delete(pt.flows, flow)
			pt.order = append(pt.order[:pt.rrIdx], pt.order[pt.rrIdx+1:]...)
			continue
		}
		u := list[0]
		list[0] = nil // avoid retaining pointer
		if len(list) == 1 {
			delete(pt.flows, flow)
			pt.order = append(pt.order[:pt.rrIdx], pt.order[pt.rrIdx+1:]...)
		} else {
			pt.flows[flow] = list[1:]
			pt.rrIdx++
		}
		return u, true
	}
	return nil, false
}

// Writer serializes all SQLite mutations onto one dedicated goroutine with group commit,
// per-unit savepoint isolation, priority scheduling, and round-robin per-flow fairness.
type Writer struct {
	db  *sql.DB
	cfg WriterConfig

	mu       sync.Mutex
	tiers    [3]prioTier
	depth    int
	closed   bool
	closing  bool
	spaceCh  chan struct{}
	wakeCh   chan struct{}
	doneCh   chan struct{}
	closeErr error
}

// NewWriter starts a Writer goroutine bound to db (which must have MaxOpenConns(1)).
func NewWriter(db *sql.DB, cfg WriterConfig) *Writer {
	c := cfg.withDefaults()
	w := &Writer{
		db:      db,
		cfg:     c,
		tiers:   [3]prioTier{newPrioTier(), newPrioTier(), newPrioTier()},
		spaceCh: make(chan struct{}),
		wakeCh:  make(chan struct{}, 1),
		doneCh:  make(chan struct{}),
	}
	go w.loop()
	return w
}

// Submit enqueues u and blocks until it commits, fails, or ctx is cancelled.
func (w *Writer) Submit(ctx context.Context, u Unit) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if u.Fn == nil {
		return errs.New(errs.KindValidation, "nil_writer_unit", "writer unit function must not be nil")
	}
	prio := u.Prio
	if prio > PrioLow {
		prio = PrioLow
	}
	flow := u.Flow
	if flow == "" {
		flow = "_global"
	}

	req := &queuedUnit{
		ctx:  ctx,
		flow: flow,
		prio: prio,
		fn:   u.Fn,
		done: make(chan error, 1),
	}

	for {
		w.mu.Lock()
		if w.closing || w.closed {
			w.mu.Unlock()
			return errs.New(errs.KindBusy, "writer_closed", "sqlite writer is closed")
		}
		if w.depth < w.cfg.MaxQueueDepth {
			w.tiers[prio].push(req)
			w.depth++
			depth := w.depth
			w.mu.Unlock()

			if w.cfg.Metrics != nil {
				w.cfg.Metrics.QueueDepth.Set(float64(depth))
			}
			select {
			case w.wakeCh <- struct{}{}:
			default:
			}
			break
		}
		waitCh := w.spaceCh
		w.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-waitCh:
		}
	}

	select {
	case err := <-req.done:
		return err
	case <-ctx.Done():
		// Note: if the unit was already picked up by a batch, it may still commit;
		// the caller receives ctx.Err() immediately without blocking on disk flush.
		return ctx.Err()
	}
}

// Depth returns the current number of queued units waiting for execution.
func (w *Writer) Depth() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.depth
}

// Close drains already-queued units, stops accepting new submissions, and waits for the writer goroutine to exit.
func (w *Writer) Close() error {
	w.mu.Lock()
	if !w.closing {
		w.closing = true
		close(w.spaceCh)
		w.spaceCh = make(chan struct{})
	}
	w.mu.Unlock()

	select {
	case w.wakeCh <- struct{}{}:
	default:
	}

	<-w.doneCh
	return w.closeErr
}

func (w *Writer) loop() {
	defer close(w.doneCh)
	for {
		batch := w.drainBatch()
		if len(batch) == 0 {
			w.mu.Lock()
			if w.closing && w.depth == 0 {
				w.closed = true
				w.mu.Unlock()
				return
			}
			w.mu.Unlock()

			<-w.wakeCh
			continue
		}

		if w.cfg.CoalesceWait > 0 && len(batch) < w.cfg.MaxGroupUnits {
			timer := time.NewTimer(w.cfg.CoalesceWait)
			<-timer.C
			more := w.drainRemaining(w.cfg.MaxGroupUnits - len(batch))
			batch = append(batch, more...)
		}

		w.executeBatch(batch)
	}
}

func (w *Writer) drainBatch() []*queuedUnit {
	return w.drainRemaining(w.cfg.MaxGroupUnits)
}

func (w *Writer) drainRemaining(limit int) []*queuedUnit {
	if limit <= 0 {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.depth == 0 {
		return nil
	}
	capHint := limit
	if w.depth < capHint {
		capHint = w.depth
	}
	batch := make([]*queuedUnit, 0, capHint)
	for len(batch) < limit && w.depth > 0 {
		var u *queuedUnit
		var ok bool
		for tier := 0; tier < 3; tier++ {
			if u, ok = w.tiers[tier].popNext(); ok {
				break
			}
		}
		if !ok {
			break
		}
		w.depth--
		batch = append(batch, u)
	}
	if len(batch) > 0 {
		close(w.spaceCh)
		w.spaceCh = make(chan struct{})
		if w.cfg.Metrics != nil {
			w.cfg.Metrics.QueueDepth.Set(float64(w.depth))
		}
	}
	return batch
}

func (w *Writer) executeBatch(batch []*queuedUnit) {
	if w.cfg.Metrics != nil {
		w.cfg.Metrics.GroupSize.Observe(float64(len(batch)))
	}

	tx, err := w.db.BeginTx(context.Background(), nil)
	if err != nil {
		wrapped := errs.Wrap(errs.KindInternal, "sqlite_begin_failed", "begin group commit transaction", err)
		for _, u := range batch {
			u.done <- wrapped
		}
		return
	}

	succeeded := make([]*queuedUnit, 0, len(batch))
	for i, u := range batch {
		if ctxErr := u.ctx.Err(); ctxErr != nil {
			u.done <- ctxErr
			continue
		}

		sp := fmt.Sprintf("sp_%d", i)
		if _, spErr := tx.Exec("SAVEPOINT " + sp); spErr != nil {
			u.done <- errs.Wrap(errs.KindInternal, "sqlite_savepoint_failed", "create unit savepoint", spErr)
			continue
		}

		start := w.cfg.Clock.Now()
		unitErr := runUnitSafely(u.ctx, tx, u.fn)
		elapsed := w.cfg.Clock.Since(start)

		if w.cfg.Metrics != nil {
			w.cfg.Metrics.UnitSeconds.With(u.flow, prioLabel(u.prio)).Observe(elapsed.Seconds())
		}
		if elapsed >= w.cfg.SlowUnitThreshold && w.cfg.Logger != nil {
			w.cfg.Logger.Warn("slow sqlite writer unit",
				slog.String("flow", u.flow),
				slog.Duration("duration", elapsed),
			)
		}

		if unitErr != nil {
			_, _ = tx.Exec("ROLLBACK TO SAVEPOINT " + sp)
			_, _ = tx.Exec("RELEASE SAVEPOINT " + sp)
			u.done <- unitErr
			continue
		}
		if _, relErr := tx.Exec("RELEASE SAVEPOINT " + sp); relErr != nil {
			_, _ = tx.Exec("ROLLBACK TO SAVEPOINT " + sp)
			u.done <- errs.Wrap(errs.KindInternal, "sqlite_release_savepoint_failed", "release unit savepoint", relErr)
			continue
		}
		succeeded = append(succeeded, u)
	}

	if len(succeeded) == 0 {
		_ = tx.Rollback()
		return
	}

	if commitErr := tx.Commit(); commitErr != nil {
		wrapped := errs.Wrap(errs.KindInternal, "sqlite_commit_failed", "commit group transaction", commitErr)
		for _, u := range succeeded {
			u.done <- wrapped
		}
		return
	}

	for _, u := range succeeded {
		u.done <- nil
	}
	if w.cfg.OnCommit != nil && len(succeeded) > 0 {
		w.cfg.OnCommit(len(succeeded))
	}
}

func runUnitSafely(ctx context.Context, tx *sql.Tx, fn TxFunc) (err error) {
	defer func() {
		if r := recover(); r != nil {
			stack := debug.Stack()
			err = errs.New(errs.KindInternal, "sqlite_unit_panic",
				fmt.Sprintf("panic inside sqlite writer unit: %v\n%s", r, stack))
		}
	}()
	return fn(ctx, tx)
}

func prioLabel(p Priority) string {
	switch p {
	case PrioHigh:
		return "high"
	case PrioNormal:
		return "normal"
	default:
		return "low"
	}
}
