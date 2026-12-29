// SPDX-License-Identifier: MPL-2.0

package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// Durability controls SQLite WAL fsync semantics (SPEC §8.2).
type Durability string

const (
	// DialectSQLite selects the embedded single-writer WAL SQLite backend.
	DialectSQLite = "sqlite"
	// DialectPostgres selects PostgreSQL for single-node or shared-DB HA deployments.
	DialectPostgres = "postgres"

	// DurabilityFull sets PRAGMA synchronous=FULL (survives power loss).
	DurabilityFull Durability = "full"
	// DurabilityNormal sets PRAGMA synchronous=NORMAL (faster, survives process crash).
	DurabilityNormal Durability = "normal"
)

// Options configures a SQLite or PostgreSQL Store instance.
type Options struct {
	Dialect         string
	Path            string
	PostgresDSN     string
	SSLMode         string
	Schema          string
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	Durability      Durability
	ReaderPool      int
	Writer          WriterConfig
	Migrations      []Migration
	MigrationsFS    fs.FS
	MigrationTable  string
	SkipTranslation bool
	SkipMigrations  bool
	Clock           clock.Clock
}

// Store owns the underlying control-plane DB connections (single-writer WAL SQLite or pooled PostgreSQL).
type Store struct {
	dialect    string
	path       string
	writerDB   *sql.DB
	readerDB   *sql.DB
	writer     *Writer
	ckptDB     *sql.DB
	ckptMu     sync.Mutex
	ckptCh     chan struct{}
	ckptCancel context.CancelFunc
	ckptDone   chan struct{}

	closeOnce sync.Once
	closeErr  error
}

// Open opens (or creates) a SQLite database in WAL mode or connects to PostgreSQL,
// applies migrations, and starts the Writer when applicable.
func Open(ctx context.Context, opts Options) (*Store, error) {
	if strings.EqualFold(strings.TrimSpace(opts.Dialect), DialectPostgres) {
		return openPostgres(ctx, opts)
	}
	if opts.Dialect != "" && !strings.EqualFold(strings.TrimSpace(opts.Dialect), DialectSQLite) {
		return nil, errs.New(errs.KindValidation, "invalid_storage_dialect",
			fmt.Sprintf("invalid storage dialect %q (want sqlite or postgres)", opts.Dialect))
	}
	if strings.TrimSpace(opts.Path) == "" {
		return nil, errs.New(errs.KindValidation, "empty_sqlite_path", "sqlite database path must not be empty")
	}
	dur := opts.Durability
	if dur == "" {
		dur = DurabilityFull
	}
	syncMode := "FULL"
	switch dur {
	case DurabilityFull:
		syncMode = "FULL"
	case DurabilityNormal:
		syncMode = "NORMAL"
	default:
		return nil, errs.New(errs.KindValidation, "invalid_durability",
			fmt.Sprintf("invalid sqlite durability %q (want full or normal)", dur))
	}

	readerPool := opts.ReaderPool
	if readerPool <= 0 {
		readerPool = 8
	}

	if err := ensureParentDir(opts.Path); err != nil {
		return nil, errs.Wrap(errs.KindInternal, "sqlite_mkdir_failed", "create sqlite directory", err)
	}

	writerDSN := buildDSN(opts.Path, syncMode, false)
	writerDB, err := sql.Open("sqlite", writerDSN)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "sqlite_open_writer", "open sqlite writer connection", err)
	}
	writerDB.SetMaxOpenConns(1)
	writerDB.SetMaxIdleConns(1)

	if err := execWithBusyRetry(ctx, writerDB, "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=2000;"); err != nil {
		_ = writerDB.Close()
		return nil, errs.Wrap(errs.KindInternal, "sqlite_pragma_wal", "configure WAL mode", err)
	}

	if !opts.SkipMigrations && !isMemorySQLite(opts.Path) {
		var pageCount int64
		if err := writerDB.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pageCount); err == nil && pageCount <= 2 {
			_ = execWithBusyRetry(ctx, writerDB, "PRAGMA auto_vacuum = INCREMENTAL;")
		}
	}

	if !opts.SkipMigrations {
		fsys := opts.MigrationsFS
		if fsys == nil && opts.Migrations != nil {
			var convErr error
			fsys, convErr = MigrationsFS(opts.Migrations)
			if convErr != nil {
				_ = writerDB.Close()
				return nil, convErr
			}
		}
		if fsys == nil {
			var loadErr error
			fsys, loadErr = ControlPlaneMigrationsFS()
			if loadErr != nil {
				_ = writerDB.Close()
				return nil, errs.Wrap(errs.KindInternal, "load_migrations", "load embedded control-plane migrations", loadErr)
			}
		}
		if _, err := MigrateFS(ctx, writerDB, fsys); err != nil {
			_ = writerDB.Close()
			return nil, err
		}
		if !isMemorySQLite(opts.Path) {
			var autoVac int
			if err := writerDB.QueryRowContext(ctx, "PRAGMA auto_vacuum").Scan(&autoVac); err == nil && autoVac == 0 {
				if err := execWithBusyRetry(ctx, writerDB, "PRAGMA auto_vacuum = INCREMENTAL; VACUUM;"); err != nil {
					_ = writerDB.Close()
					return nil, errs.Wrap(errs.KindInternal, "sqlite_auto_vacuum", "enable incremental auto_vacuum and vacuum", err)
				}
			}
		}
		// Start with a clean WAL after initial schema migrations.
		_ = execWithBusyRetry(ctx, writerDB, "PRAGMA wal_checkpoint(TRUNCATE)")
	}

	readerDSN := buildDSN(opts.Path, syncMode, true)
	readerDB, err := sql.Open("sqlite", readerDSN)
	if err != nil {
		_ = writerDB.Close()
		return nil, errs.Wrap(errs.KindInternal, "sqlite_open_reader", "open sqlite reader pool", err)
	}
	readerDB.SetMaxOpenConns(readerPool)
	readerDB.SetMaxIdleConns(readerPool)

	if err := readerDB.PingContext(ctx); err != nil {
		_ = readerDB.Close()
		_ = writerDB.Close()
		return nil, errs.Wrap(errs.KindInternal, "sqlite_ping_reader", "ping sqlite reader pool", err)
	}

	wCfg := opts.Writer
	if wCfg.Clock == nil {
		wCfg.Clock = opts.Clock
	}

	var ckptDB *sql.DB
	var ckptCh chan struct{}
	var ckptCancel context.CancelFunc
	var ckptDone chan struct{}
	var ckptCtx context.Context
	if !isMemorySQLite(opts.Path) {
		var ckptErr error
		ckptDB, ckptErr = sql.Open("sqlite", buildDSN(opts.Path, syncMode, false))
		if ckptErr != nil {
			_ = readerDB.Close()
			_ = writerDB.Close()
			return nil, errs.Wrap(errs.KindInternal, "sqlite_open_checkpoint", "open sqlite checkpoint connection", ckptErr)
		}
		ckptDB.SetMaxOpenConns(1)
		ckptDB.SetMaxIdleConns(1)

		ckptCh = make(chan struct{}, 1)
		ckptCtx, ckptCancel = context.WithCancel(context.Background())
		ckptDone = make(chan struct{})
		var ckptPending atomic.Int64
		const bgCheckpointUnits = 128
		userOnCommit := wCfg.OnCommit
		wCfg.OnCommit = func(n int) {
			if ckptPending.Add(int64(n)) >= bgCheckpointUnits {
				ckptPending.Store(0)
				select {
				case ckptCh <- struct{}{}:
				default:
				}
			}
			if userOnCommit != nil {
				userOnCommit(n)
			}
		}
	}

	writer := NewWriter(writerDB, wCfg)

	st := &Store{
		dialect:    DialectSQLite,
		path:       opts.Path,
		writerDB:   writerDB,
		readerDB:   readerDB,
		writer:     writer,
		ckptDB:     ckptDB,
		ckptCh:     ckptCh,
		ckptCancel: ckptCancel,
		ckptDone:   ckptDone,
	}
	if ckptDB != nil {
		go st.checkpointLoop(ckptCtx)
	}
	return st, nil
}

func (s *Store) checkpointLoop(ctx context.Context) {
	defer close(s.ckptDone)
	truncTicker := time.NewTicker(60 * time.Second)
	defer truncTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.ckptCh:
			s.ckptMu.Lock()
			if ctx.Err() == nil {
				_, _ = s.ckptDB.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)")
			}
			s.ckptMu.Unlock()
		case <-truncTicker.C:
			s.ckptMu.Lock()
			if ctx.Err() == nil {
				_, _ = s.ckptDB.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
			}
			s.ckptMu.Unlock()
		}
	}
}

func isMemorySQLite(path string) bool {
	p := strings.ToLower(strings.TrimSpace(path))
	return p == ":memory:" || strings.Contains(p, "mode=memory") || strings.HasPrefix(p, "file::memory:")
}

// Dialect returns "sqlite" or "postgres".
func (s *Store) Dialect() string {
	if s == nil || s.dialect == "" {
		return DialectSQLite
	}
	return s.dialect
}

// IsPostgres reports whether this store is backed by PostgreSQL.
func (s *Store) IsPostgres() bool {
	return s != nil && s.dialect == DialectPostgres
}

// Reader returns the query-only connection pool for read queries.
func (s *Store) Reader() *sql.DB {
	return s.readerDB
}

// Writer returns the single-writer scheduler (nil for PostgreSQL pooled mode).
func (s *Store) Writer() *Writer {
	return s.writer
}

// Submit submits a write unit to the SQLite Writer (or runs a retried PostgreSQL transaction) and awaits commit/failure.
func (s *Store) Submit(ctx context.Context, u Unit) error {
	if s.IsPostgres() {
		return s.submitPostgres(ctx, u)
	}
	return s.writer.Submit(ctx, u)
}

func (s *Store) submitPostgres(ctx context.Context, u Unit) error {
	if u.Fn == nil {
		return nil
	}
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		tx, err := s.writerDB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if err != nil {
			if isPGTransientTxErr(err) {
				lastErr = err
				if sleepErr := sleepCtx(ctx, time.Duration(attempt+1)*10*time.Millisecond); sleepErr != nil {
					return sleepErr
				}
				continue
			}
			return err
		}
		if err := u.Fn(ctx, tx); err != nil {
			_ = tx.Rollback()
			if isPGTransientTxErr(err) {
				lastErr = err
				if sleepErr := sleepCtx(ctx, time.Duration(attempt+1)*10*time.Millisecond); sleepErr != nil {
					return sleepErr
				}
				continue
			}
			return err
		}
		if err := tx.Commit(); err != nil {
			if isPGTransientTxErr(err) {
				lastErr = err
				if sleepErr := sleepCtx(ctx, time.Duration(attempt+1)*10*time.Millisecond); sleepErr != nil {
					return sleepErr
				}
				continue
			}
			return err
		}
		return nil
	}
	return lastErr
}

func isPGTransientTxErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "SQLSTATE 40001") || strings.Contains(msg, "SQLSTATE 40P01")
}

// Health verifies both the reader pool and writer connection respond to queries.
func (s *Store) Health(ctx context.Context) error {
	var one int
	if err := s.readerDB.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil {
		return errs.Wrap(errs.KindBusy, "sqlite_reader_unhealthy", "database reader health check failed", err)
	}
	return s.Submit(ctx, Unit{
		Flow: "_health",
		Prio: PrioLow,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var v int
			return tx.QueryRowContext(ctx, "SELECT 1").Scan(&v)
		},
	})
}

// Checkpoint runs a TRUNCATE WAL checkpoint on SQLite (a no-op on PostgreSQL).
func (s *Store) Checkpoint(ctx context.Context) error {
	if s.IsPostgres() {
		return nil
	}
	s.ckptMu.Lock()
	defer s.ckptMu.Unlock()
	_, err := s.writerDB.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	if err != nil {
		return errs.Wrap(errs.KindInternal, "sqlite_checkpoint_failed", "checkpoint WAL", err)
	}
	return nil
}

// ReclaimSpace returns freed SQLite pages to the OS via incremental_vacuum and truncates the WAL.
// It is a no-op on PostgreSQL and in-memory SQLite databases.
func (s *Store) ReclaimSpace(ctx context.Context, maxPages int) error {
	if s == nil || s.IsPostgres() || isMemorySQLite(s.path) {
		return nil
	}
	if maxPages <= 0 {
		maxPages = 500
	}
	s.ckptMu.Lock()
	defer s.ckptMu.Unlock()
	if _, err := s.writerDB.ExecContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", maxPages)); err != nil {
		return errs.Wrap(errs.KindInternal, "sqlite_incremental_vacuum_failed", "run incremental vacuum", err)
	}
	if _, err := s.writerDB.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return errs.Wrap(errs.KindInternal, "sqlite_checkpoint_failed", "truncate WAL after vacuum", err)
	}
	return nil
}

// Backup creates a consistent online snapshot at dstPath using VACUUM INTO on SQLite.
func (s *Store) Backup(ctx context.Context, dstPath string) error {
	if s.IsPostgres() {
		return errs.New(errs.KindNotImplemented, "postgres_backup_use_pg_dump",
			"online file backup via VACUUM INTO is SQLite-only; use pg_dump or native PostgreSQL PITR")
	}
	if strings.TrimSpace(dstPath) == "" {
		return errs.New(errs.KindValidation, "empty_backup_path", "backup path must not be empty")
	}
	if err := ensureParentDir(dstPath); err != nil {
		return errs.Wrap(errs.KindInternal, "backup_mkdir_failed", "create backup directory", err)
	}
	// VACUUM INTO cannot execute inside an explicit BEGIN transaction; running on writerDB
	// (MaxOpenConns=1) serializes cleanly behind any active group-commit transaction.
	if _, err := s.writerDB.ExecContext(ctx, "VACUUM INTO ?", dstPath); err != nil {
		return errs.Wrap(errs.KindInternal, "sqlite_backup_failed", "vacuum into backup file", err)
	}
	if err := os.Chmod(dstPath, 0o600); err != nil {
		return errs.Wrap(errs.KindInternal, "sqlite_backup_chmod_failed", "restrict backup file permissions to 0600", err)
	}
	return nil
}

// Close gracefully drains the writer and closes both DB pools.
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		var firstErr error
		if s.writer != nil {
			if err := s.writer.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if s.ckptCancel != nil {
			s.ckptCancel()
			<-s.ckptDone
		}
		if s.ckptDB != nil {
			if err := s.ckptDB.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if s.readerDB != nil && s.readerDB != s.writerDB {
			if err := s.readerDB.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if s.writerDB != nil {
			if err := s.writerDB.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		s.closeErr = firstErr
	})
	return s.closeErr
}

func execWithBusyRetry(ctx context.Context, db *sql.DB, query string) error {
	var err error
	for attempt := 0; attempt < 20; attempt++ {
		if _, err = db.ExecContext(ctx, query); err == nil {
			return nil
		}
		if !strings.Contains(err.Error(), "SQLITE_BUSY") && !strings.Contains(err.Error(), "database is locked") {
			return err
		}
		if sleepErr := sleepCtx(ctx, 10*time.Millisecond); sleepErr != nil {
			return err
		}
	}
	return err
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func ensureParentDir(path string) error {
	if path == ":memory:" || strings.HasPrefix(path, "file:") {
		return nil
	}
	dir := filepath.Dir(path)
	if dir == "" || dir == "." {
		return nil
	}
	return os.MkdirAll(dir, 0o700)
}

func buildDSN(path, syncMode string, queryOnly bool) string {
	params := url.Values{}
	params.Add("_pragma", "foreign_keys(1)")
	params.Add("_pragma", "busy_timeout(5000)")
	params.Add("_pragma", "temp_store(MEMORY)")
	params.Add("_pragma", "synchronous("+syncMode+")")
	if queryOnly {
		params.Add("_pragma", "query_only(1)")
	}
	params.Add("_txlock", "immediate")

	slash := filepath.ToSlash(path)
	if strings.HasPrefix(slash, "file:") {
		sep := "?"
		if strings.Contains(slash, "?") {
			sep = "&"
		}
		return slash + sep + params.Encode()
	}
	return "file:" + slash + "?" + params.Encode()
}
