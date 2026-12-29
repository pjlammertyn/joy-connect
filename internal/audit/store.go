// SPDX-License-Identifier: MPL-2.0

package audit

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

//go:embed migrations/*.sql migrations_pg/*.sql
var auditMigrationsFS embed.FS

// Forwarder optionally ships committed audit records and daily head anchors externally (api.md §9.2).
type Forwarder interface {
	Forward(ctx context.Context, rec Record) error
	AnchorHead(ctx context.Context, anchor HeadAnchor) error
}

// Options configures the append-only audit store.
type Options struct {
	Dialect            string
	DBPath             string
	PostgresDSN        string
	MaxOpenConns       int
	MaxIdleConns       int
	ConnMaxLifetime    time.Duration
	Durability         sqlite.Durability
	AsyncBuffer        int
	AsyncBatchSize     int
	AsyncFlushInterval time.Duration
	Clock              clock.Clock
	Forwarder          Forwarder
	OnAsyncError       func(error)
}

type asyncItem struct {
	tsNs  int64
	event Event
}

// Store manages the separate hash-chained audit.db database.
type Store struct {
	db        *sqlite.Store
	clk       clock.Clock
	forwarder Forwarder
	onErr     func(error)

	// Chain tip state protected by stateMu across RecordSync/async/PruneBefore.
	stateMu   sync.Mutex
	headID    int64
	headHash  []byte
	needsSync bool

	asyncCh   chan asyncItem
	flushCh   chan chan error
	batchSize int
	flushInt  time.Duration
	stopCh    chan struct{}
	workerEnd chan struct{}

	closeOnce sync.Once
	closedMu  sync.RWMutex
	closed    bool
}

// Open opens (or creates) audit.db (or connects to PostgreSQL), recovers the hash-chain head, and starts the async batch worker.
func Open(ctx context.Context, opts Options) (*Store, error) {
	isPG := strings.EqualFold(strings.TrimSpace(opts.Dialect), sqlite.DialectPostgres)
	if isPG {
		if strings.TrimSpace(opts.PostgresDSN) == "" {
			return nil, errs.New(errs.KindValidation, "empty_audit_postgres_dsn", "audit postgres dsn must not be empty")
		}
	} else if strings.TrimSpace(opts.DBPath) == "" {
		return nil, errs.New(errs.KindValidation, "empty_audit_db_path", "audit db path must not be empty")
	}
	dur := opts.Durability
	if dur == "" {
		dur = sqlite.DurabilityFull
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.Real()
	}
	migDir := "migrations"
	if isPG {
		migDir = "migrations_pg"
	}
	subFS, err := fs.Sub(auditMigrationsFS, migDir)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "audit_load_migrations", "load audit migrations", err)
	}
	migTable := ""
	if isPG {
		migTable = "goose_db_version_audit"
	}
	db, err := sqlite.Open(ctx, sqlite.Options{
		Dialect:         opts.Dialect,
		Path:            opts.DBPath,
		PostgresDSN:     opts.PostgresDSN,
		MaxOpenConns:    opts.MaxOpenConns,
		MaxIdleConns:    opts.MaxIdleConns,
		ConnMaxLifetime: opts.ConnMaxLifetime,
		Durability:      dur,
		ReaderPool:      4,
		MigrationsFS:    subFS,
		MigrationTable:  migTable,
		SkipTranslation: isPG,
		Clock:           clk,
	})
	if err != nil {
		return nil, err
	}

	headID, headHash, err := loadChainHead(ctx, db.Reader())
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	bufSize := opts.AsyncBuffer
	if bufSize <= 0 {
		bufSize = 4096
	}
	batchSize := opts.AsyncBatchSize
	if batchSize <= 0 {
		batchSize = 128
	}
	flushInt := opts.AsyncFlushInterval
	if flushInt <= 0 {
		flushInt = 25 * time.Millisecond
	}

	s := &Store{
		db:        db,
		clk:       clk,
		forwarder: opts.Forwarder,
		onErr:     opts.OnAsyncError,
		headID:    headID,
		headHash:  headHash,
		asyncCh:   make(chan asyncItem, bufSize),
		flushCh:   make(chan chan error),
		batchSize: batchSize,
		flushInt:  flushInt,
		stopCh:    make(chan struct{}),
		workerEnd: make(chan struct{}),
	}
	go s.asyncLoop() // #nosec G118 -- background store flush worker intentionally outlives Open ctx and stops on Close
	return s, nil
}

// RecordSync persists an audit event synchronously before returning.
// Fails closed with KindBusy (HTTP 503) if the audit store is unavailable (api.md §9.2).
func (s *Store) RecordSync(ctx context.Context, ev Event) (Record, error) {
	if err := validateEvent(ev); err != nil {
		return Record{}, err
	}
	s.closedMu.RLock()
	if s.closed {
		s.closedMu.RUnlock()
		return Record{}, errs.New(errs.KindBusy, "audit_unavailable", "audit store is unavailable")
	}
	s.closedMu.RUnlock()

	tsNs := s.clk.Now().UnixNano()
	var written Record
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_audit",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			rec, err := s.appendInTx(ctx, tx, tsNs, ev)
			if err != nil {
				return err
			}
			written = rec
			return nil
		},
	})
	if err != nil {
		// Fail closed with 503 for storage/availability failures.
		if errs.KindOf(err) == errs.KindValidation {
			return Record{}, err
		}
		return Record{}, errs.Wrap(errs.KindBusy, "audit_unavailable", "audit store write failed", err)
	}
	if s.forwarder != nil {
		_ = s.forwarder.Forward(ctx, written)
	}
	return written, nil
}

// RecordAsync enqueues a low-risk audit event for high-throughput batched insertion.
func (s *Store) RecordAsync(ev Event) error {
	if err := validateEvent(ev); err != nil {
		return err
	}
	s.closedMu.RLock()
	defer s.closedMu.RUnlock()
	if s.closed {
		return errs.New(errs.KindBusy, "audit_unavailable", "audit store is unavailable")
	}
	item := asyncItem{tsNs: s.clk.Now().UnixNano(), event: ev}
	select {
	case s.asyncCh <- item:
		return nil
	default:
		return errs.New(errs.KindBusy, "audit_queue_full", "async audit buffer is full")
	}
}

// Flush drains all currently queued async audit events to disk via the async worker.
func (s *Store) Flush(ctx context.Context) error {
	s.closedMu.RLock()
	closed := s.closed
	s.closedMu.RUnlock()
	if closed {
		<-s.workerEnd
		return nil
	}
	reply := make(chan error, 1)
	select {
	case s.flushCh <- reply:
	case <-s.workerEnd:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-reply:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Backup creates an online SQLite snapshot of audit.db at dstPath using VACUUM INTO.
func (s *Store) Backup(ctx context.Context, dstPath string) error {
	return s.db.Backup(ctx, dstPath)
}

// Close flushes pending async events and closes audit.db.
func (s *Store) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.closedMu.Lock()
		s.closed = true
		close(s.stopCh)
		s.closedMu.Unlock()

		<-s.workerEnd
		closeErr = s.db.Close()
	})
	return closeErr
}

func (s *Store) asyncLoop() {
	defer close(s.workerEnd)
	ticker := time.NewTicker(s.flushInt)
	defer ticker.Stop()

	batch := make([]asyncItem, 0, s.batchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := s.commitBatch(context.Background(), batch); err != nil && s.onErr != nil {
			s.onErr(err)
		}
		batch = batch[:0]
	}

	for {
		select {
		case it := <-s.asyncCh:
			batch = append(batch, it)
			if len(batch) >= s.batchSize {
				flush()
			}
		case reply := <-s.flushCh:
			var flushErr error
			for {
				select {
				case it := <-s.asyncCh:
					batch = append(batch, it)
					if len(batch) >= s.batchSize {
						if err := s.commitBatch(context.Background(), batch); err != nil && flushErr == nil {
							flushErr = err
						}
						batch = batch[:0]
					}
				default:
					goto drained
				}
			}
		drained:
			if len(batch) > 0 {
				if err := s.commitBatch(context.Background(), batch); err != nil && flushErr == nil {
					flushErr = err
				}
				batch = batch[:0]
			}
			reply <- flushErr
		case <-ticker.C:
			flush()
		case <-s.stopCh:
			// Drain remaining queued items before stopping.
			for {
				select {
				case it := <-s.asyncCh:
					batch = append(batch, it)
					if len(batch) >= s.batchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (s *Store) commitBatch(ctx context.Context, items []asyncItem) error {
	if len(items) == 0 {
		return nil
	}
	written := make([]Record, 0, len(items))
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_audit",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			for _, it := range items {
				rec, err := s.appendInTx(ctx, tx, it.tsNs, it.event)
				if err != nil {
					return err
				}
				written = append(written, rec)
			}
			return nil
		},
	})
	if err != nil {
		s.stateMu.Lock()
		s.needsSync = true
		s.stateMu.Unlock()
		return err
	}
	if s.forwarder != nil {
		for _, rec := range written {
			_ = s.forwarder.Forward(ctx, rec)
		}
	}
	return nil
}

func (s *Store) appendInTx(ctx context.Context, tx *sql.Tx, tsNs int64, ev Event) (Record, error) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()

	if s.db.IsPostgres() {
		// Serialize hash-chain extensions across multi-node writers on PostgreSQL.
		if _, err := tx.ExecContext(ctx, `LOCK TABLE audit_events IN EXCLUSIVE MODE`); err != nil {
			return Record{}, err
		}
		s.needsSync = true
	}
	if s.needsSync {
		hid, hhash, err := loadChainHeadTx(ctx, tx)
		if err != nil {
			return Record{}, err
		}
		s.headID = hid
		s.headHash = hhash
		s.needsSync = false
	}

	nextID := s.headID + 1
	prev := make([]byte, len(s.headHash))
	copy(prev, s.headHash)

	rec := Record{
		ID:             nextID,
		TsNs:           tsNs,
		ActorType:      ev.ActorType,
		ActorID:        ev.ActorID,
		ActorName:      ev.ActorName,
		IP:             ev.IP,
		UserAgentClass: ev.UserAgentClass,
		RequestID:      ev.RequestID,
		Action:         ev.Action,
		TargetType:     ev.TargetType,
		TargetID:       ev.TargetID,
		FlowID:         ev.FlowID,
		Outcome:        ev.Outcome,
		Reason:         ev.Reason,
		DetailJSON:     sanitizeDetailJSON(ev.Detail),
		PrevHash:       prev,
	}
	rec.Hash = ComputeHash(prev, rec)

	_, err := tx.ExecContext(ctx, `
		INSERT INTO audit_events(
			id, ts_ns, actor_type, actor_id, actor_name, ip, user_agent_class, request_id,
			action, target_type, target_id, flow_id, outcome, reason, detail_json, prev_hash, hash
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.ID, rec.TsNs, rec.ActorType, rec.ActorID, rec.ActorName, rec.IP, rec.UserAgentClass, rec.RequestID,
		rec.Action, rec.TargetType, rec.TargetID, rec.FlowID, string(rec.Outcome), rec.Reason, rec.DetailJSON,
		rec.PrevHash, rec.Hash)
	if err != nil {
		s.needsSync = true
		return Record{}, errs.Wrap(errs.KindInternal, "audit_insert_failed", "insert audit event", err)
	}

	s.headID = nextID
	s.headHash = rec.Hash
	return rec, nil
}

func escapeLikePattern(raw string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(raw)
}

func buildQueryWhere(f QueryFilter) (string, []any) {
	var where []string
	var args []any
	if f.FromNs > 0 {
		where = append(where, "ts_ns >= ?")
		args = append(args, f.FromNs)
	}
	if f.ToNs > 0 {
		where = append(where, "ts_ns < ?")
		args = append(args, f.ToNs)
	}
	if f.ActorID != "" {
		where = append(where, "actor_id = ?")
		args = append(args, f.ActorID)
	}
	if f.Action != "" {
		where = append(where, "action = ?")
		args = append(args, f.Action)
	}
	if len(f.Actions) > 0 {
		ph := make([]string, len(f.Actions))
		for i, act := range f.Actions {
			ph[i] = "?"
			args = append(args, act)
		}
		where = append(where, "action IN ("+strings.Join(ph, ", ")+")")
	}
	if f.FlowID != "" {
		where = append(where, "flow_id = ?")
		args = append(args, f.FlowID)
	}
	if q := strings.TrimSpace(f.Search); q != "" {
		pat := "%" + escapeLikePattern(strings.ToLower(q)) + "%"
		where = append(where, `(LOWER(actor_name) LIKE ? ESCAPE '\' OR LOWER(action) LIKE ? ESCAPE '\' OR LOWER(outcome) LIKE ? ESCAPE '\' OR LOWER(ip) LIKE ? ESCAPE '\' OR LOWER(user_agent_class) LIKE ? ESCAPE '\' OR LOWER(target_type) LIKE ? ESCAPE '\' OR LOWER(target_id) LIKE ? ESCAPE '\' OR LOWER(detail_json) LIKE ? ESCAPE '\')`)
		for i := 0; i < 8; i++ {
			args = append(args, pat)
		}
	}
	if len(where) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(where, " AND "), args
}

func resolveOrderBy(f QueryFilter) (string, error) {
	dir := "ASC"
	switch strings.ToLower(strings.TrimSpace(f.SortDir)) {
	case "":
		if f.NewestFirst {
			dir = "DESC"
		}
	case "asc":
		dir = "ASC"
	case "desc":
		dir = "DESC"
	default:
		return "", errs.New(errs.KindBadRequest, "invalid_sort_dir", "sort_dir must be asc or desc")
	}

	switch strings.ToLower(strings.TrimSpace(f.SortBy)) {
	case "", "id":
		return "id " + dir, nil
	case "ts_ns", "timestamp", "time":
		return "ts_ns " + dir + ", id " + dir, nil
	case "actor_name", "actor", "user":
		return "LOWER(actor_name) " + dir + ", id " + dir, nil
	case "action", "event":
		return "LOWER(action) " + dir + ", id " + dir, nil
	case "target":
		return "LOWER(target_type) " + dir + ", LOWER(target_id) " + dir + ", id " + dir, nil
	case "outcome":
		return "LOWER(outcome) " + dir + ", id " + dir, nil
	case "ip":
		return "LOWER(ip) " + dir + ", id " + dir, nil
	case "user_agent_class", "client":
		return "LOWER(user_agent_class) " + dir + ", id " + dir, nil
	case "hash":
		return "hash " + dir + ", id " + dir, nil
	case "detail", "details":
		return "LOWER(detail_json) " + dir + ", id " + dir, nil
	default:
		return "", errs.New(errs.KindBadRequest, "invalid_sort_by", "unsupported sort_by field")
	}
}

// Count returns the total number of audit records matching f (ignoring limit, offset, and sort).
func (s *Store) Count(ctx context.Context, f QueryFilter) (int64, error) {
	whereClause, args := buildQueryWhere(f)
	q := "SELECT COUNT(*) FROM audit_events" + whereClause
	var total int64
	if err := s.db.Reader().QueryRowContext(ctx, q, args...).Scan(&total); err != nil {
		return 0, errs.Wrap(errs.KindInternal, "audit_count_failed", "count audit events", err)
	}
	return total, nil
}

// Query returns matching audit records ordered according to SortBy/SortDir (or id ASC/DESC by default).
func (s *Store) Query(ctx context.Context, f QueryFilter) ([]Record, error) {
	orderBy, err := resolveOrderBy(f)
	if err != nil {
		return nil, err
	}
	whereClause, args := buildQueryWhere(f)

	q := `SELECT id, ts_ns, actor_type, actor_id, actor_name, ip, user_agent_class, request_id,
	             action, target_type, target_id, flow_id, outcome, reason, detail_json, prev_hash, hash
	      FROM audit_events` + whereClause + " ORDER BY " + orderBy
	if f.Limit > 0 {
		q += " LIMIT ?"
		args = append(args, f.Limit)
		if f.Offset > 0 {
			q += " OFFSET ?"
			args = append(args, f.Offset)
		}
	}

	rows, err := s.db.Reader().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "audit_query_failed", "query audit events", err)
	}
	defer rows.Close()

	var out []Record
	for rows.Next() {
		rec, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// Verify recomputes the SHA-256 hash chain from genesis (or checkpoint / fromID) and optionally checks an external anchor.
func (s *Store) Verify(ctx context.Context, fromID int64, anchor *HeadAnchor) (*VerifyReport, error) {
	expectedPrevID := int64(0)
	expectedPrevHash := make([]byte, 32)
	startID := int64(1)

	if fromID > 1 {
		var prevHash []byte
		err := s.db.Reader().QueryRowContext(ctx, `SELECT hash FROM audit_events WHERE id = ?`, fromID-1).Scan(&prevHash)
		if err == sql.ErrNoRows {
			// Check if fromID-1 is the latest retention checkpoint boundary.
			cp, cpErr := latestCheckpoint(ctx, s.db.Reader())
			if cpErr != nil {
				return nil, cpErr
			}
			if cp == nil || cp.UpToEventID != fromID-1 {
				return &VerifyReport{
					FromID: fromID,
					Valid:  false,
					Error:  fmt.Sprintf("predecessor event %d missing", fromID-1),
				}, nil
			}
			expectedPrevID = cp.UpToEventID
			expectedPrevHash = cp.LastDeletedHash
			startID = fromID
		} else if err != nil {
			return nil, errs.Wrap(errs.KindInternal, "audit_verify_predecessor", "query predecessor hash", err)
		} else {
			expectedPrevID = fromID - 1
			expectedPrevHash = prevHash
			startID = fromID
		}
	} else {
		cp, err := latestCheckpoint(ctx, s.db.Reader())
		if err != nil {
			return nil, err
		}
		if cp != nil {
			expectedPrevID = cp.UpToEventID
			expectedPrevHash = cp.LastDeletedHash
			startID = cp.UpToEventID + 1
		}
	}

	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT id, ts_ns, actor_type, actor_id, actor_name, ip, user_agent_class, request_id,
		       action, target_type, target_id, flow_id, outcome, reason, detail_json, prev_hash, hash
		FROM audit_events WHERE id >= ? ORDER BY id ASC
	`, startID)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "audit_verify_query", "query audit events for verify", err)
	}
	defer rows.Close()

	rep := &VerifyReport{
		FromID:   startID,
		LastID:   expectedPrevID,
		LastHash: expectedPrevHash,
		Valid:    true,
	}

	var anchoredHash []byte
	for rows.Next() {
		rec, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		if rec.ID != expectedPrevID+1 {
			rep.Valid = false
			rep.Error = fmt.Sprintf("missing event id(s) before %d (expected %d)", rec.ID, expectedPrevID+1)
			return rep, nil
		}
		if !bytes.Equal(rec.PrevHash, expectedPrevHash) {
			rep.Valid = false
			rep.Error = fmt.Sprintf("prev_hash mismatch at event %d", rec.ID)
			return rep, nil
		}
		wantHash := ComputeHash(rec.PrevHash, rec)
		if !bytes.Equal(rec.Hash, wantHash) {
			rep.Valid = false
			rep.Error = fmt.Sprintf("hash mismatch (tampered record) at event %d", rec.ID)
			return rep, nil
		}

		if anchor != nil && rec.ID == anchor.LastID {
			anchoredHash = append([]byte(nil), rec.Hash...)
		}
		expectedPrevID = rec.ID
		expectedPrevHash = rec.Hash
		rep.VerifiedEvents++
		rep.LastID = rec.ID
		rep.LastHash = rec.Hash
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if anchor != nil && anchor.LastID > 0 {
		if rep.LastID < anchor.LastID {
			rep.Valid = false
			rep.Error = fmt.Sprintf("audit log truncated: db tip id %d < anchored id %d", rep.LastID, anchor.LastID)
			return rep, nil
		}
		if !bytes.Equal(anchoredHash, anchor.LastHash) && (expectedPrevID != anchor.LastID || !bytes.Equal(expectedPrevHash, anchor.LastHash)) {
			rep.Valid = false
			rep.Error = fmt.Sprintf("anchor hash mismatch at event %d", anchor.LastID)
			return rep, nil
		}
	}

	return rep, nil
}

// PruneBefore deletes a contiguous head prefix of events with ts_ns < cutoffNs and records a retention checkpoint.
func (s *Store) PruneBefore(ctx context.Context, cutoffNs int64) (int64, *Checkpoint, error) {
	var deleted int64
	var cp *Checkpoint
	nowNs := s.clk.Now().UnixNano()

	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_audit",
		Prio: sqlite.PrioLow,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			// Find the contiguous prefix up to the last event before cutoffNs (never delete past a newer event).
			var firstNewerID sql.NullInt64
			if err := tx.QueryRowContext(ctx, `SELECT MIN(id) FROM audit_events WHERE ts_ns >= ?`, cutoffNs).Scan(&firstNewerID); err != nil {
				return err
			}

			var maxEligibleID sql.NullInt64
			var lastHash []byte
			var count int64
			var query string
			var arg any
			if firstNewerID.Valid {
				query = `SELECT MAX(id), COUNT(*) FROM audit_events WHERE id < ?`
				arg = firstNewerID.Int64
				if err := tx.QueryRowContext(ctx, query, arg).Scan(&maxEligibleID, &count); err != nil {
					return err
				}
			} else {
				if err := tx.QueryRowContext(ctx, `SELECT MAX(id), COUNT(*) FROM audit_events`).Scan(&maxEligibleID, &count); err != nil {
					return err
				}
			}
			if !maxEligibleID.Valid || count == 0 {
				return nil
			}
			if err := tx.QueryRowContext(ctx, `SELECT hash FROM audit_events WHERE id = ?`, maxEligibleID.Int64).Scan(&lastHash); err != nil {
				return err
			}

			if _, err := tx.ExecContext(ctx, `INSERT INTO audit_retention_gate(allow_delete) VALUES (1) ON CONFLICT DO NOTHING`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM audit_events WHERE id <= ?`, maxEligibleID.Int64); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM audit_retention_gate`); err != nil {
				return err
			}
			var cpID int64
			if err := tx.QueryRowContext(ctx, `
				INSERT INTO audit_checkpoints(created_at_ns, up_to_event_id, last_deleted_hash, deleted_count)
				VALUES (?, ?, ?, ?)
				RETURNING id
			`, nowNs, maxEligibleID.Int64, lastHash, count).Scan(&cpID); err != nil {
				return err
			}
			deleted = count
			cp = &Checkpoint{
				ID:              cpID,
				CreatedAtNs:     nowNs,
				UpToEventID:     maxEligibleID.Int64,
				LastDeletedHash: lastHash,
				DeletedCount:    count,
			}
			s.stateMu.Lock()
			s.needsSync = true
			s.stateMu.Unlock()
			return nil
		},
	})
	if err != nil {
		return 0, nil, errs.Wrap(errs.KindInternal, "audit_prune_failed", "prune audit events", err)
	}
	return deleted, cp, nil
}

// Export writes matching audit records in NDJSON or CSV format.
func (s *Store) Export(ctx context.Context, f QueryFilter, format ExportFormat, w io.Writer) (int64, error) {
	if format != FormatNDJSON && format != FormatCSV {
		return 0, errs.New(errs.KindValidation, "invalid_export_format", fmt.Sprintf("unsupported export format %q", format))
	}
	recs, err := s.Query(ctx, f)
	if err != nil {
		return 0, err
	}

	if format == FormatNDJSON {
		bw := bufio.NewWriter(w)
		for _, rec := range recs {
			line, err := json.Marshal(rec)
			if err != nil {
				return 0, err
			}
			if _, err := bw.Write(line); err != nil {
				return 0, err
			}
			if err := bw.WriteByte('\n'); err != nil {
				return 0, err
			}
		}
		return int64(len(recs)), bw.Flush()
	}

	cw := csv.NewWriter(w)
	if err := cw.Write([]string{
		"id", "ts_ns", "actor_type", "actor_id", "actor_name", "ip", "request_id",
		"action", "target_type", "target_id", "flow_id", "outcome", "reason", "detail_json", "hash",
	}); err != nil {
		return 0, err
	}
	for _, rec := range recs {
		if err := cw.Write([]string{
			strconv.FormatInt(rec.ID, 10),
			strconv.FormatInt(rec.TsNs, 10),
			neutralizeCSVCell(rec.ActorType),
			neutralizeCSVCell(rec.ActorID),
			neutralizeCSVCell(rec.ActorName),
			neutralizeCSVCell(rec.IP),
			neutralizeCSVCell(rec.RequestID),
			neutralizeCSVCell(rec.Action),
			neutralizeCSVCell(rec.TargetType),
			neutralizeCSVCell(rec.TargetID),
			neutralizeCSVCell(rec.FlowID),
			neutralizeCSVCell(string(rec.Outcome)),
			neutralizeCSVCell(rec.Reason),
			neutralizeCSVCell(rec.DetailJSON),
			hex.EncodeToString(rec.Hash),
		}); err != nil {
			return 0, err
		}
	}
	cw.Flush()
	return int64(len(recs)), cw.Error()
}

func neutralizeCSVCell(s string) string {
	if s == "" {
		return ""
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	default:
		return s
	}
}

// AnchorDailyHead snapshots the current chain head and pushes it to Forwarder if configured.
func (s *Store) AnchorDailyHead(ctx context.Context) (HeadAnchor, error) {
	id, hash, err := loadChainHead(ctx, s.db.Reader())
	if err != nil {
		return HeadAnchor{}, err
	}
	anchor := HeadAnchor{
		TimestampNs: s.clk.Now().UnixNano(),
		LastID:      id,
		LastHash:    hash,
	}
	if s.forwarder != nil {
		if err := s.forwarder.AnchorHead(ctx, anchor); err != nil {
			return HeadAnchor{}, errs.Wrap(errs.KindInternal, "audit_anchor_failed", "forward daily audit anchor", err)
		}
	}
	return anchor, nil
}

func validateEvent(ev Event) error {
	if strings.TrimSpace(ev.Action) == "" {
		return errs.New(errs.KindValidation, "missing_audit_action", "audit action must not be empty")
	}
	if strings.TrimSpace(ev.ActorID) == "" || strings.TrimSpace(ev.ActorType) == "" {
		return errs.New(errs.KindValidation, "missing_audit_actor", "audit actor_type and actor_id must not be empty")
	}
	if strings.TrimSpace(ev.TargetType) == "" {
		return errs.New(errs.KindValidation, "missing_audit_target", "audit target_type must not be empty")
	}
	switch ev.Outcome {
	case OutcomeSuccess, OutcomeDenied, OutcomeError:
	default:
		return errs.New(errs.KindValidation, "invalid_audit_outcome", fmt.Sprintf("invalid outcome %q", ev.Outcome))
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRecord(s rowScanner) (Record, error) {
	var rec Record
	var outcome string
	if err := s.Scan(
		&rec.ID, &rec.TsNs, &rec.ActorType, &rec.ActorID, &rec.ActorName,
		&rec.IP, &rec.UserAgentClass, &rec.RequestID, &rec.Action,
		&rec.TargetType, &rec.TargetID, &rec.FlowID, &outcome,
		&rec.Reason, &rec.DetailJSON, &rec.PrevHash, &rec.Hash,
	); err != nil {
		return Record{}, errs.Wrap(errs.KindInternal, "audit_scan_failed", "scan audit event", err)
	}
	rec.Outcome = Outcome(outcome)
	return rec, nil
}

func loadChainHead(ctx context.Context, db *sql.DB) (int64, []byte, error) {
	var id int64
	var hash []byte
	err := db.QueryRowContext(ctx, `SELECT id, hash FROM audit_events ORDER BY id DESC LIMIT 1`).Scan(&id, &hash)
	if err == nil {
		return id, hash, nil
	}
	if err != sql.ErrNoRows {
		return 0, nil, errs.Wrap(errs.KindInternal, "audit_head_failed", "load audit chain head", err)
	}
	cp, err := latestCheckpoint(ctx, db)
	if err != nil {
		return 0, nil, err
	}
	if cp != nil {
		return cp.UpToEventID, cp.LastDeletedHash, nil
	}
	return 0, make([]byte, 32), nil
}

func loadChainHeadTx(ctx context.Context, tx *sql.Tx) (int64, []byte, error) {
	var id int64
	var hash []byte
	err := tx.QueryRowContext(ctx, `SELECT id, hash FROM audit_events ORDER BY id DESC LIMIT 1`).Scan(&id, &hash)
	if err == nil {
		return id, hash, nil
	}
	if err != sql.ErrNoRows {
		return 0, nil, errs.Wrap(errs.KindInternal, "audit_head_failed", "load audit chain head in tx", err)
	}
	var upTo int64
	var cpHash []byte
	err = tx.QueryRowContext(ctx, `SELECT up_to_event_id, last_deleted_hash FROM audit_checkpoints ORDER BY id DESC LIMIT 1`).Scan(&upTo, &cpHash)
	if err == nil {
		return upTo, cpHash, nil
	}
	if err == sql.ErrNoRows {
		return 0, make([]byte, 32), nil
	}
	return 0, nil, errs.Wrap(errs.KindInternal, "audit_checkpoint_head_failed", "load audit checkpoint head in tx", err)
}

func latestCheckpoint(ctx context.Context, db *sql.DB) (*Checkpoint, error) {
	var cp Checkpoint
	err := db.QueryRowContext(ctx, `
		SELECT id, created_at_ns, up_to_event_id, last_deleted_hash, deleted_count
		FROM audit_checkpoints ORDER BY id DESC LIMIT 1
	`).Scan(&cp.ID, &cp.CreatedAtNs, &cp.UpToEventID, &cp.LastDeletedHash, &cp.DeletedCount)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "audit_checkpoint_query", "query latest audit checkpoint", err)
	}
	return &cp, nil
}
