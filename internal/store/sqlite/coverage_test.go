// SPDX-License-Identifier: MPL-2.0

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// --- Fake SQL driver helpers for deterministic unit testing ---

type fakeDriver struct {
	openFn func(name string) (driver.Conn, error)
}

func (d *fakeDriver) Open(name string) (driver.Conn, error) {
	if d.openFn != nil {
		return d.openFn(name)
	}
	return &fakeMinimalConn{}, nil
}

type fakeConnector struct {
	connFn func(ctx context.Context) (driver.Conn, error)
}

func (c *fakeConnector) Connect(ctx context.Context) (driver.Conn, error) {
	return c.connFn(ctx)
}

func (c *fakeConnector) Driver() driver.Driver {
	return &fakeDriver{}
}

// fakeMinimalConn implements only the base driver.Conn interface (no optional interfaces).
type fakeMinimalConn struct {
	lastQuery string
	prepareFn func(query string) (driver.Stmt, error)
	closeFn   func() error
	beginFn   func() (driver.Tx, error)
}

func (c *fakeMinimalConn) Prepare(query string) (driver.Stmt, error) {
	c.lastQuery = query
	if c.prepareFn != nil {
		return c.prepareFn(query)
	}
	return &fakeStmt{}, nil
}

func (c *fakeMinimalConn) Close() error {
	if c.closeFn != nil {
		return c.closeFn()
	}
	return nil
}

func (c *fakeMinimalConn) Begin() (driver.Tx, error) {
	if c.beginFn != nil {
		return c.beginFn()
	}
	return &fakeTx{}, nil
}

// fakeFullConn implements all optional database/sql/driver interfaces.
type fakeFullConn struct {
	fakeMinimalConn
	prepareCtxFn func(ctx context.Context, query string) (driver.Stmt, error)
	execCtxFn    func(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error)
	queryCtxFn   func(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error)
	beginTxFn    func(ctx context.Context, opts driver.TxOptions) (driver.Tx, error)
	pingFn       func(ctx context.Context) error
	resetFn      func(ctx context.Context) error
	validFn      func() bool
	checkNVFn    func(nv *driver.NamedValue) error
}

func (c *fakeFullConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	c.lastQuery = query
	if c.prepareCtxFn != nil {
		return c.prepareCtxFn(ctx, query)
	}
	return &fakeStmt{}, nil
}

func (c *fakeFullConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.lastQuery = query
	if c.execCtxFn != nil {
		return c.execCtxFn(ctx, query, args)
	}
	return driver.RowsAffected(1), nil
}

func (c *fakeFullConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.lastQuery = query
	if c.queryCtxFn != nil {
		return c.queryCtxFn(ctx, query, args)
	}
	return &fakeRows{}, nil
}

func (c *fakeFullConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if c.beginTxFn != nil {
		return c.beginTxFn(ctx, opts)
	}
	return &fakeTx{}, nil
}

func (c *fakeFullConn) Ping(ctx context.Context) error {
	if c.pingFn != nil {
		return c.pingFn(ctx)
	}
	return nil
}

func (c *fakeFullConn) ResetSession(ctx context.Context) error {
	if c.resetFn != nil {
		return c.resetFn(ctx)
	}
	return nil
}

func (c *fakeFullConn) IsValid() bool {
	if c.validFn != nil {
		return c.validFn()
	}
	return true
}

func (c *fakeFullConn) CheckNamedValue(nv *driver.NamedValue) error {
	if c.checkNVFn != nil {
		return c.checkNVFn(nv)
	}
	return nil
}

type fakeStmt struct{}

func (s *fakeStmt) Close() error  { return nil }
func (s *fakeStmt) NumInput() int { return -1 }
func (s *fakeStmt) Exec(args []driver.Value) (driver.Result, error) {
	return driver.RowsAffected(0), nil
}
func (s *fakeStmt) Query(args []driver.Value) (driver.Rows, error) { return &fakeRows{}, nil }

type fakeTx struct {
	commitFn   func() error
	rollbackFn func() error
}

func (t *fakeTx) Commit() error {
	if t.commitFn != nil {
		return t.commitFn()
	}
	return nil
}

func (t *fakeTx) Rollback() error {
	if t.rollbackFn != nil {
		return t.rollbackFn()
	}
	return nil
}

type fakeRows struct {
	cols   []string
	data   [][]driver.Value
	idx    int
	endErr error
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		if r.endErr != nil {
			return r.endErr
		}
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

// --- postgres_driver.go tests ---

func TestPGRewriteDriverAndConn(t *testing.T) {
	ensurePGDriverRegistered()
	ensurePGDriverRegistered() // idempotent

	openErr := errors.New("open failed")
	dErr := &pgRewriteDriver{base: &fakeDriver{openFn: func(string) (driver.Conn, error) {
		return nil, openErr
	}}}
	if _, err := dErr.Open("dsn"); !errors.Is(err, openErr) {
		t.Fatalf("expected openErr, got %v", err)
	}

	minBase := &fakeMinimalConn{}
	dMin := &pgRewriteDriver{base: &fakeDriver{openFn: func(string) (driver.Conn, error) {
		return minBase, nil
	}}}
	rawConn, err := dMin.Open("dsn")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	minConn := rawConn.(*pgRewriteConn)

	if _, err := minConn.Prepare("SELECT * FROM t WHERE a = ?"); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if minBase.lastQuery != "SELECT * FROM t WHERE a = $1" {
		t.Fatalf("unexpected rewritten query: %q", minBase.lastQuery)
	}

	if _, err := minConn.PrepareContext(context.Background(), "SELECT ? FROM t"); err != nil {
		t.Fatalf("PrepareContext fallback: %v", err)
	}
	if minBase.lastQuery != "SELECT $1 FROM t" {
		t.Fatalf("unexpected rewritten query: %q", minBase.lastQuery)
	}

	if _, err := minConn.ExecContext(context.Background(), "DELETE FROM t WHERE a = ?", nil); !errors.Is(err, driver.ErrSkip) {
		t.Fatalf("expected ErrSkip from ExecContext fallback, got %v", err)
	}
	if _, err := minConn.QueryContext(context.Background(), "SELECT ? FROM t", nil); !errors.Is(err, driver.ErrSkip) {
		t.Fatalf("expected ErrSkip from QueryContext fallback, got %v", err)
	}
	if _, err := minConn.BeginTx(context.Background(), driver.TxOptions{}); err != nil {
		t.Fatalf("BeginTx fallback: %v", err)
	}
	if err := minConn.Ping(context.Background()); err != nil {
		t.Fatalf("Ping fallback: %v", err)
	}
	if err := minConn.ResetSession(context.Background()); err != nil {
		t.Fatalf("ResetSession fallback: %v", err)
	}
	if !minConn.IsValid() {
		t.Fatal("expected IsValid fallback to return true")
	}
	if err := minConn.CheckNamedValue(&driver.NamedValue{}); !errors.Is(err, driver.ErrSkip) {
		t.Fatalf("expected ErrSkip from CheckNamedValue fallback, got %v", err)
	}

	sentinelPing := errors.New("ping fail")
	sentinelReset := errors.New("reset fail")
	sentinelCheck := errors.New("check fail")
	fullBase := &fakeFullConn{
		pingFn:    func(context.Context) error { return sentinelPing },
		resetFn:   func(context.Context) error { return sentinelReset },
		validFn:   func() bool { return false },
		checkNVFn: func(*driver.NamedValue) error { return sentinelCheck },
	}
	dFull := &pgRewriteDriver{base: &fakeDriver{openFn: func(string) (driver.Conn, error) {
		return fullBase, nil
	}}}
	rawFull, err := dFull.Open("dsn")
	if err != nil {
		t.Fatalf("Open full: %v", err)
	}
	fullConn := rawFull.(*pgRewriteConn)

	if _, err := fullConn.PrepareContext(context.Background(), "SELECT ?"); err != nil {
		t.Fatalf("PrepareContext: %v", err)
	}
	if fullBase.lastQuery != "SELECT $1" {
		t.Fatalf("PrepareContext did not rewrite: %q", fullBase.lastQuery)
	}
	if _, err := fullConn.ExecContext(context.Background(), "INSERT OR IGNORE INTO t(a) VALUES (?)", nil); err != nil {
		t.Fatalf("ExecContext: %v", err)
	}
	if fullBase.lastQuery != "INSERT INTO t(a) VALUES ($1) ON CONFLICT DO NOTHING" {
		t.Fatalf("ExecContext did not rewrite: %q", fullBase.lastQuery)
	}
	if _, err := fullConn.QueryContext(context.Background(), "SELECT * FROM t WHERE x = ?", nil); err != nil {
		t.Fatalf("QueryContext: %v", err)
	}
	if fullBase.lastQuery != "SELECT * FROM t WHERE x = $1" {
		t.Fatalf("QueryContext did not rewrite: %q", fullBase.lastQuery)
	}
	if _, err := fullConn.BeginTx(context.Background(), driver.TxOptions{}); err != nil {
		t.Fatalf("BeginTx: %v", err)
	}
	if !errors.Is(fullConn.Ping(context.Background()), sentinelPing) {
		t.Fatal("expected Ping delegation")
	}
	if !errors.Is(fullConn.ResetSession(context.Background()), sentinelReset) {
		t.Fatal("expected ResetSession delegation")
	}
	if fullConn.IsValid() {
		t.Fatal("expected IsValid delegation to return false")
	}
	if !errors.Is(fullConn.CheckNamedValue(&driver.NamedValue{}), sentinelCheck) {
		t.Fatal("expected CheckNamedValue delegation")
	}
}

func TestParseAndConfigurePostgresDSNCoverage(t *testing.T) {
	tests := []struct {
		name    string
		opts    Options
		wantErr string
	}{
		{
			name:    "empty dsn",
			opts:    Options{},
			wantErr: "empty_postgres_dsn",
		},
		{
			name:    "invalid sslmode",
			opts:    Options{PostgresDSN: "postgres://u:p@127.0.0.1:5432/db", SSLMode: "bogus"},
			wantErr: "invalid_postgres_sslmode",
		},
		{
			name:    "invalid schema",
			opts:    Options{PostgresDSN: "postgres://u:p@127.0.0.1:5432/db", Schema: "bad-schema!"},
			wantErr: "invalid_postgres_schema",
		},
		{
			name:    "unparseable dsn",
			opts:    Options{PostgresDSN: "://not-a-dsn"},
			wantErr: "invalid_postgres_dsn",
		},
		{
			name: "uri without query adds sslmode and schema",
			opts: Options{PostgresDSN: "postgres://u:p@127.0.0.1:5432/db", SSLMode: "disable", Schema: "app_schema"},
		},
		{
			name: "uri with query appends sslmode",
			opts: Options{PostgresDSN: "postgres://u:p@127.0.0.1:5432/db?application_name=jc", SSLMode: "require"},
		},
		{
			name: "key-value dsn appends sslmode",
			opts: Options{PostgresDSN: "host=127.0.0.1 port=5432 user=u dbname=db", SSLMode: "prefer", Schema: "public"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			name, err := parseAndConfigurePostgresDSN(tc.opts)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if name == "" {
				t.Fatal("expected non-empty registered conn config name")
			}
		})
	}
}

func TestOpenPostgresValidationAndPingFailure(t *testing.T) {
	if _, err := Open(context.Background(), Options{Dialect: DialectPostgres}); err == nil {
		t.Fatal("expected error for empty postgres DSN")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := openPostgres(ctx, Options{
		Dialect:      DialectPostgres,
		PostgresDSN:  "postgres://u:p@127.0.0.1:1/db?sslmode=disable",
		MaxOpenConns: 0, // default 16
		MaxIdleConns: 0, // default 4
	})
	if err == nil || errs.KindOf(err) != errs.KindBusy {
		t.Fatalf("expected KindBusy ping failure, got %v", err)
	}

	// MaxIdleConns > MaxOpenConns clamp branch.
	_, err = openPostgres(ctx, Options{
		Dialect:         DialectPostgres,
		PostgresDSN:     "postgres://u:p@127.0.0.1:1/db?sslmode=disable",
		MaxOpenConns:    2,
		MaxIdleConns:    10,
		ConnMaxLifetime: time.Minute,
	})
	if err == nil {
		t.Fatal("expected ping failure")
	}
}

// --- store.go tests ---

func TestStoreDialectAndPostgresHelpers(t *testing.T) {
	var nilStore *Store
	if got := nilStore.Dialect(); got != DialectSQLite {
		t.Fatalf("nil Store.Dialect() = %q, want sqlite", got)
	}
	if nilStore.IsPostgres() {
		t.Fatal("nil Store.IsPostgres() should be false")
	}
	if got := (&Store{}).Dialect(); got != DialectSQLite {
		t.Fatalf("empty Store.Dialect() = %q, want sqlite", got)
	}
	pg := &Store{dialect: DialectPostgres}
	if got := pg.Dialect(); got != DialectPostgres {
		t.Fatalf("pg.Dialect() = %q, want postgres", got)
	}
	if !pg.IsPostgres() {
		t.Fatal("pg.IsPostgres() should be true")
	}
	if err := pg.Checkpoint(context.Background()); err != nil {
		t.Fatalf("pg.Checkpoint: %v", err)
	}
	if err := pg.Backup(context.Background(), filepath.Join(t.TempDir(), "b.db")); errs.KindOf(err) != errs.KindNotImplemented {
		t.Fatalf("expected KindNotImplemented for pg.Backup, got %v", err)
	}
	if err := pg.Submit(context.Background(), Unit{Fn: nil}); err != nil {
		t.Fatalf("pg.Submit(nil Fn): %v", err)
	}

	if isPGTransientTxErr(nil) {
		t.Fatal("expected false for nil err")
	}
	if isPGTransientTxErr(errors.New("syntax error")) {
		t.Fatal("expected false for non-transient err")
	}
	if !isPGTransientTxErr(errors.New("ERROR: could not serialize (SQLSTATE 40001)")) {
		t.Fatal("expected true for 40001")
	}
	if !isPGTransientTxErr(errors.New("ERROR: deadlock detected (SQLSTATE 40P01)")) {
		t.Fatal("expected true for 40P01")
	}
}

func TestStoreSubmitPostgresRetriesAndErrors(t *testing.T) {
	t.Run("begin non-transient error", func(t *testing.T) {
		wantErr := errors.New("begin boom")
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{beginTxFn: func(context.Context, driver.TxOptions) (driver.Tx, error) {
				return nil, wantErr
			}}, nil
		}})
		defer func() { _ = db.Close() }()
		st := &Store{dialect: DialectPostgres, writerDB: db}
		err := st.Submit(context.Background(), Unit{Fn: func(context.Context, *sql.Tx) error { return nil }})
		if !errors.Is(err, wantErr) {
			t.Fatalf("got %v, want %v", err, wantErr)
		}
	})

	t.Run("begin transient retry then success", func(t *testing.T) {
		var attempts atomic.Int32
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{beginTxFn: func(context.Context, driver.TxOptions) (driver.Tx, error) {
				if attempts.Add(1) == 1 {
					return nil, errors.New("SQLSTATE 40001")
				}
				return &fakeTx{}, nil
			}}, nil
		}})
		defer func() { _ = db.Close() }()
		st := &Store{dialect: DialectPostgres, writerDB: db}
		if err := st.Submit(context.Background(), Unit{Fn: func(context.Context, *sql.Tx) error { return nil }}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if attempts.Load() != 2 {
			t.Fatalf("expected 2 attempts, got %d", attempts.Load())
		}
	})

	t.Run("begin transient ctx cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{beginTxFn: func(context.Context, driver.TxOptions) (driver.Tx, error) {
				cancel()
				return nil, errors.New("SQLSTATE 40001")
			}}, nil
		}})
		defer func() { _ = db.Close() }()
		st := &Store{dialect: DialectPostgres, writerDB: db}
		if err := st.Submit(ctx, Unit{Fn: func(context.Context, *sql.Tx) error { return nil }}); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	t.Run("fn non-transient error", func(t *testing.T) {
		wantErr := errors.New("fn boom")
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{}, nil
		}})
		defer func() { _ = db.Close() }()
		st := &Store{dialect: DialectPostgres, writerDB: db}
		err := st.Submit(context.Background(), Unit{Fn: func(context.Context, *sql.Tx) error { return wantErr }})
		if !errors.Is(err, wantErr) {
			t.Fatalf("got %v, want %v", err, wantErr)
		}
	})

	t.Run("fn transient retry then success", func(t *testing.T) {
		var attempts atomic.Int32
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{}, nil
		}})
		defer func() { _ = db.Close() }()
		st := &Store{dialect: DialectPostgres, writerDB: db}
		err := st.Submit(context.Background(), Unit{Fn: func(context.Context, *sql.Tx) error {
			if attempts.Add(1) == 1 {
				return errors.New("SQLSTATE 40P01")
			}
			return nil
		}})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("fn transient ctx cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{}, nil
		}})
		defer func() { _ = db.Close() }()
		st := &Store{dialect: DialectPostgres, writerDB: db}
		err := st.Submit(ctx, Unit{Fn: func(context.Context, *sql.Tx) error {
			cancel()
			return errors.New("SQLSTATE 40P01")
		}})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	t.Run("commit non-transient error", func(t *testing.T) {
		wantErr := errors.New("commit boom")
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{beginTxFn: func(context.Context, driver.TxOptions) (driver.Tx, error) {
				return &fakeTx{commitFn: func() error { return wantErr }}, nil
			}}, nil
		}})
		defer func() { _ = db.Close() }()
		st := &Store{dialect: DialectPostgres, writerDB: db}
		err := st.Submit(context.Background(), Unit{Fn: func(context.Context, *sql.Tx) error { return nil }})
		if !errors.Is(err, wantErr) {
			t.Fatalf("got %v, want %v", err, wantErr)
		}
	})

	t.Run("commit transient retry then exhaust", func(t *testing.T) {
		var attempts atomic.Int32
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{beginTxFn: func(context.Context, driver.TxOptions) (driver.Tx, error) {
				return &fakeTx{commitFn: func() error {
					attempts.Add(1)
					return errors.New("SQLSTATE 40001")
				}}, nil
			}}, nil
		}})
		defer func() { _ = db.Close() }()
		st := &Store{dialect: DialectPostgres, writerDB: db}
		err := st.Submit(context.Background(), Unit{Fn: func(context.Context, *sql.Tx) error { return nil }})
		if err == nil || !strings.Contains(err.Error(), "40001") {
			t.Fatalf("expected 40001 error, got %v", err)
		}
		if attempts.Load() != 5 {
			t.Fatalf("expected 5 attempts, got %d", attempts.Load())
		}
	})

	t.Run("commit transient ctx cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{beginTxFn: func(context.Context, driver.TxOptions) (driver.Tx, error) {
				return &fakeTx{commitFn: func() error {
					cancel()
					return errors.New("SQLSTATE 40001")
				}}, nil
			}}, nil
		}})
		defer func() { _ = db.Close() }()
		st := &Store{dialect: DialectPostgres, writerDB: db}
		if err := st.Submit(ctx, Unit{Fn: func(context.Context, *sql.Tx) error { return nil }}); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})
}

func TestStoreOpenAndLifecycleEdgeCases(t *testing.T) {
	ctx := context.Background()

	// Empty path
	if _, err := Open(ctx, Options{}); err == nil {
		t.Fatal("expected error for empty path")
	}

	// Invalid durability
	if _, err := Open(ctx, Options{Path: filepath.Join(t.TempDir(), "a.db"), Durability: "bogus"}); err == nil {
		t.Fatal("expected error for invalid durability")
	}

	// Parent path is a regular file -> mkdir fails
	tmpFile := filepath.Join(t.TempDir(), "notadir")
	if err := os.WriteFile(tmpFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if _, err := Open(ctx, Options{Path: filepath.Join(tmpFile, "sub.db")}); err == nil {
		t.Fatal("expected mkdir failure")
	}

	// Invalid inline migrations
	if _, err := Open(ctx, Options{
		Path:       filepath.Join(t.TempDir(), "m.db"),
		Migrations: []Migration{{Version: 0, Name: "bad", SQL: "SELECT 1"}},
	}); err == nil {
		t.Fatal("expected migration validation error")
	}

	// Backup empty path / bad parent dir / Checkpoint after close
	st, err := Open(ctx, Options{Path: filepath.Join(t.TempDir(), "ok.db"), SkipMigrations: true})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := st.Backup(ctx, ""); err == nil {
		t.Fatal("expected error for empty backup path")
	}
	if err := st.Backup(ctx, filepath.Join(tmpFile, "bk.db")); err == nil {
		t.Fatal("expected error for bad backup parent dir")
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := st.Checkpoint(ctx); err == nil {
		t.Fatal("expected Checkpoint error after Close")
	}

	// Close propagates readerDB and writerDB close errors
	readerCloseErr := errors.New("reader close failed")
	writerCloseErr := errors.New("writer close failed")
	readerDB := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
		return &fakeFullConn{fakeMinimalConn: fakeMinimalConn{closeFn: func() error { return readerCloseErr }}}, nil
	}})
	writerDB := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
		return &fakeFullConn{fakeMinimalConn: fakeMinimalConn{closeFn: func() error { return writerCloseErr }}}, nil
	}})
	// Warm pools so Close invokes driver.Conn.Close().
	_ = readerDB.PingContext(ctx)
	_ = writerDB.PingContext(ctx)
	cs := &Store{readerDB: readerDB, writerDB: writerDB}
	if err := cs.Close(); !errors.Is(err, readerCloseErr) {
		t.Fatalf("expected readerCloseErr, got %v", err)
	}
}

func TestExecWithBusyRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
		return &fakeFullConn{execCtxFn: func(context.Context, string, []driver.NamedValue) (driver.Result, error) {
			cancel()
			return nil, errors.New("SQLITE_BUSY")
		}}, nil
	}})
	defer func() { _ = db.Close() }()
	if err := execWithBusyRetry(ctx, db, "PRAGMA wal_checkpoint"); err == nil || !strings.Contains(err.Error(), "SQLITE_BUSY") {
		t.Fatalf("expected SQLITE_BUSY error, got %v", err)
	}
}

// --- migrations.go tests ---

type failingFS struct {
	readDirErr  error
	readFileErr error
	entries     []fs.DirEntry
}

func (f failingFS) Open(name string) (fs.File, error) {
	if f.readFileErr != nil {
		return nil, f.readFileErr
	}
	return nil, fs.ErrNotExist
}

func (f failingFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if f.readDirErr != nil {
		return nil, f.readDirErr
	}
	return f.entries, nil
}

func TestTranslateMigrationsFSForPostgresAndMigrateFSForDialect(t *testing.T) {
	src := fstest.MapFS{
		"0001_init.sql":  {Data: []byte("-- +goose Up\nCREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT, b BLOB) WITHOUT ROWID;\n")},
		"README.txt":     {Data: []byte("ignore")},
		"subdir/sub.sql": {Data: []byte("-- +goose Up\nSELECT 1;\n")},
	}
	out, err := translateMigrationsFSForPostgres(src)
	if err != nil {
		t.Fatalf("translateMigrationsFSForPostgres: %v", err)
	}
	raw, err := fs.ReadFile(out, "0001_init.sql")
	if err != nil {
		t.Fatalf("read translated file: %v", err)
	}
	if !strings.Contains(string(raw), "BIGSERIAL PRIMARY KEY") || !strings.Contains(string(raw), "BYTEA") {
		t.Fatalf("unexpected translated SQL: %s", string(raw))
	}
	if _, err := fs.Stat(out, "README.txt"); err == nil {
		t.Fatal("expected README.txt to be skipped")
	}

	if _, err := translateMigrationsFSForPostgres(failingFS{readDirErr: errors.New("readdir fail")}); err == nil {
		t.Fatal("expected ReadDir error")
	}
	validEntry, _ := fs.ReadDir(src, ".")
	if _, err := translateMigrationsFSForPostgres(failingFS{entries: validEntry, readFileErr: errors.New("readfile fail")}); err == nil {
		t.Fatal("expected ReadFile error")
	}

	// MigrateFSForDialect with SQLite
	dbPath := filepath.Join(t.TempDir(), "mig.db")
	st, err := Open(context.Background(), Options{Path: dbPath, SkipMigrations: true})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	if n, err := MigrateFSForDialect(context.Background(), st.writerDB, fstest.MapFS{
		"0001_a.sql": {Data: []byte("-- +goose Up\nCREATE TABLE a (id INTEGER PRIMARY KEY);\n")},
	}, DialectSQLite); err != nil || n != 1 {
		t.Fatalf("MigrateFSForDialect sqlite: n=%d err=%v", n, err)
	}

	// MigrateFSWithOptions postgres translate error
	if _, err := MigrateFSWithOptions(context.Background(), st.writerDB, failingFS{readDirErr: errors.New("boom")}, MigrateFSOptions{
		Dialect: DialectPostgres,
	}); err == nil || errs.KindOf(err) != errs.KindInternal {
		t.Fatalf("expected KindInternal translate error, got %v", err)
	}

	// MigrateFSWithOptions postgres SkipTranslation=true + custom VersionTable
	pgDB := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
		return &fakeFullConn{}, nil
	}})
	defer func() { _ = pgDB.Close() }()
	_, _ = MigrateFSWithOptions(context.Background(), pgDB, src, MigrateFSOptions{
		Dialect:         DialectPostgres,
		SkipTranslation: true,
		VersionTable:    "custom_goose_versions",
	})
}

func TestSQLiteMainDBFileErrors(t *testing.T) {
	t.Run("non-busy query error", func(t *testing.T) {
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{queryCtxFn: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
				return nil, errors.New("query boom")
			}}, nil
		}})
		defer func() { _ = db.Close() }()
		if _, err := sqliteMainDBFile(context.Background(), db); err == nil {
			t.Fatal("expected query error")
		}
	})

	t.Run("busy query ctx cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{queryCtxFn: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
				cancel()
				return nil, errors.New("SQLITE_BUSY")
			}}, nil
		}})
		defer func() { _ = db.Close() }()
		if _, err := sqliteMainDBFile(ctx, db); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	t.Run("scan error", func(t *testing.T) {
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{queryCtxFn: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
				return &fakeRows{cols: []string{"seq", "name", "file"}, data: [][]driver.Value{{"not-an-int", "main", "/tmp/a.db"}}}, nil
			}}, nil
		}})
		defer func() { _ = db.Close() }()
		if _, err := sqliteMainDBFile(context.Background(), db); err == nil {
			t.Fatal("expected scan error")
		}
	})

	t.Run("rows non-busy error", func(t *testing.T) {
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{queryCtxFn: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
				return &fakeRows{cols: []string{"seq", "name", "file"}, endErr: errors.New("rows boom")}, nil
			}}, nil
		}})
		defer func() { _ = db.Close() }()
		if _, err := sqliteMainDBFile(context.Background(), db); err == nil {
			t.Fatal("expected rows error")
		}
	})

	t.Run("rows busy ctx cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
			return &fakeFullConn{queryCtxFn: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
				cancel()
				return &fakeRows{cols: []string{"seq", "name", "file"}, endErr: errors.New("database is locked")}, nil
			}}, nil
		}})
		defer func() { _ = db.Close() }()
		if _, err := sqliteMainDBFile(ctx, db); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	t.Run("acquireSQLiteMigrationLock ctx cancelled", func(t *testing.T) {
		ctx := context.Background()
		dbPath := filepath.Join(t.TempDir(), "lock.db")
		st, err := Open(ctx, Options{Path: dbPath, SkipMigrations: true})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer func() { _ = st.Close() }()

		release, err := acquireSQLiteMigrationLock(ctx, st.writerDB)
		if err != nil {
			t.Fatalf("first lock: %v", err)
		}
		defer release()

		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := acquireSQLiteMigrationLock(cctx, st.writerDB); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled waiting for lock, got %v", err)
		}
	})
}

// --- postgres_sql.go tests ---

func TestPostgresSQLEscapedQuotesAndComments(t *testing.T) {
	in := `SELECT 'it''s ?' AS a, "col""?" AS b FROM t WHERE x = ?`
	want := `SELECT 'it''s ?' AS a, "col""?" AS b FROM t WHERE x = $1`
	if got := RewriteSQLToPostgres(in); got != want {
		t.Fatalf("RewriteSQLToPostgres = %q, want %q", got, want)
	}

	if idx := findLineCommentOutsideQuotes(`'a''--b' "c""--d" -- trailing`); idx != 18 {
		t.Fatalf("findLineCommentOutsideQuotes = %d, want 18", idx)
	}
	if idx := findLineCommentOutsideQuotes(`'no comment -- here'`); idx != -1 {
		t.Fatalf("expected -1, got %d", idx)
	}

	got := replaceTypesOutsideQuotes(`'it''s INTEGER' "col""BLOB" REAL`)
	if got != `'it''s INTEGER' "col""BLOB" DOUBLE PRECISION` {
		t.Fatalf("replaceTypesOutsideQuotes = %q", got)
	}
}

// --- writer.go tests ---

func TestWriterCoverageBranches(t *testing.T) {
	// prioTier.popNext empty list cleanup branch
	pt := newPrioTier()
	pt.order = []string{"empty", "nonempty"}
	pt.flows["empty"] = nil
	pt.flows["nonempty"] = []*queuedUnit{{flow: "nonempty"}}
	u, ok := pt.popNext()
	if !ok || u.flow != "nonempty" {
		t.Fatalf("expected nonempty unit, got ok=%v u=%v", ok, u)
	}

	// drainRemaining limit <= 0
	db := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
		return &fakeFullConn{}, nil
	}})
	defer func() { _ = db.Close() }()
	var logBuf bytes.Buffer
	w := NewWriter(db, WriterConfig{
		Logger:            slog.New(slog.NewTextHandler(&logBuf, nil)),
		SlowUnitThreshold: time.Nanosecond,
	})
	defer func() { _ = w.Close() }()

	if batch := w.drainRemaining(0); batch != nil {
		t.Fatalf("expected nil batch for limit 0, got %v", batch)
	}

	// Submit with nil context (defaults to context.Background())
	//lint:ignore SA1012 intentionally testing nil context fallback
	if err := w.Submit(nil, Unit{Flow: "f", Prio: PrioHigh, Fn: func(context.Context, *sql.Tx) error {
		time.Sleep(time.Millisecond)
		return nil
	}}); err != nil {
		t.Fatalf("Submit with nil ctx: %v", err)
	}

	// executeBatch BeginTx failure
	beginErr := errors.New("begin fail")
	dbBegin := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
		return &fakeFullConn{beginTxFn: func(context.Context, driver.TxOptions) (driver.Tx, error) {
			return nil, beginErr
		}}, nil
	}})
	defer func() { _ = dbBegin.Close() }()
	wBegin := NewWriter(dbBegin, WriterConfig{})
	defer func() { _ = wBegin.Close() }()
	if err := wBegin.Submit(context.Background(), Unit{Fn: func(context.Context, *sql.Tx) error { return nil }}); !errors.Is(err, beginErr) {
		t.Fatalf("expected beginErr, got %v", err)
	}

	// executeBatch SAVEPOINT failure
	spErr := errors.New("sp fail")
	dbSP := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
		return &fakeFullConn{execCtxFn: func(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
			if strings.HasPrefix(q, "SAVEPOINT ") {
				return nil, spErr
			}
			return driver.RowsAffected(0), nil
		}}, nil
	}})
	defer func() { _ = dbSP.Close() }()
	wSP := NewWriter(dbSP, WriterConfig{})
	defer func() { _ = wSP.Close() }()
	if err := wSP.Submit(context.Background(), Unit{Fn: func(context.Context, *sql.Tx) error { return nil }}); !errors.Is(err, spErr) {
		t.Fatalf("expected spErr, got %v", err)
	}

	// executeBatch RELEASE SAVEPOINT failure
	relErr := errors.New("rel fail")
	dbRel := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
		return &fakeFullConn{execCtxFn: func(_ context.Context, q string, _ []driver.NamedValue) (driver.Result, error) {
			if strings.HasPrefix(q, "RELEASE SAVEPOINT ") {
				return nil, relErr
			}
			return driver.RowsAffected(0), nil
		}}, nil
	}})
	defer func() { _ = dbRel.Close() }()
	wRel := NewWriter(dbRel, WriterConfig{})
	defer func() { _ = wRel.Close() }()
	if err := wRel.Submit(context.Background(), Unit{Fn: func(context.Context, *sql.Tx) error { return nil }}); !errors.Is(err, relErr) {
		t.Fatalf("expected relErr, got %v", err)
	}

	// executeBatch Commit failure
	commitErr := errors.New("commit fail")
	dbCommit := sql.OpenDB(&fakeConnector{connFn: func(context.Context) (driver.Conn, error) {
		return &fakeFullConn{beginTxFn: func(context.Context, driver.TxOptions) (driver.Tx, error) {
			return &fakeTx{commitFn: func() error { return commitErr }}, nil
		}}, nil
	}})
	defer func() { _ = dbCommit.Close() }()
	wCommit := NewWriter(dbCommit, WriterConfig{})
	defer func() { _ = wCommit.Close() }()
	if err := wCommit.Submit(context.Background(), Unit{Fn: func(context.Context, *sql.Tx) error { return nil }}); !errors.Is(err, commitErr) {
		t.Fatalf("expected commitErr, got %v", err)
	}
}
