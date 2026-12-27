//go:build !slim || db_postgres

// SPDX-License-Identifier: MPL-2.0

package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	pgxstdlib "github.com/jackc/pgx/v5/stdlib"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const pgRewriteDriverName = "jc-pgx"

var registerPGOnce sync.Once

func ensurePGDriverRegistered() {
	registerPGOnce.Do(func() {
		sql.Register(pgRewriteDriverName, &pgRewriteDriver{base: pgxstdlib.GetDefaultDriver()})
	})
}

type pgRewriteDriver struct {
	base driver.Driver
}

func (d *pgRewriteDriver) Open(name string) (driver.Conn, error) {
	c, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &pgRewriteConn{Conn: c}, nil
}

type pgRewriteConn struct {
	driver.Conn
}

func (c *pgRewriteConn) Prepare(query string) (driver.Stmt, error) {
	return c.Conn.Prepare(RewriteSQLToPostgres(query))
}

func (c *pgRewriteConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	rewritten := RewriteSQLToPostgres(query)
	if pc, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return pc.PrepareContext(ctx, rewritten)
	}
	return c.Conn.Prepare(rewritten)
}

func (c *pgRewriteConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	ec, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return ec.ExecContext(ctx, RewriteSQLToPostgres(query), args)
}

func (c *pgRewriteConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	qc, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return qc.QueryContext(ctx, RewriteSQLToPostgres(query), args)
}

func (c *pgRewriteConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if bt, ok := c.Conn.(driver.ConnBeginTx); ok {
		return bt.BeginTx(ctx, opts)
	}
	return c.Conn.Begin() //nolint:staticcheck // fallback only if base Conn lacks ConnBeginTx
}

func (c *pgRewriteConn) Ping(ctx context.Context) error {
	if p, ok := c.Conn.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *pgRewriteConn) ResetSession(ctx context.Context) error {
	if rs, ok := c.Conn.(driver.SessionResetter); ok {
		return rs.ResetSession(ctx)
	}
	return nil
}

func (c *pgRewriteConn) IsValid() bool {
	if v, ok := c.Conn.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

func (c *pgRewriteConn) CheckNamedValue(nv *driver.NamedValue) error {
	if cv, ok := c.Conn.(driver.NamedValueChecker); ok {
		return cv.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

var (
	validPGSSLModes = map[string]struct{}{
		"verify-full": {},
		"verify-ca":   {},
		"require":     {},
		"prefer":      {},
		"disable":     {},
	}
	rePGSchemaIdent = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`)
)

func parseAndConfigurePostgresDSN(opts Options) (string, error) {
	dsn := opts.PostgresDSN
	if strings.TrimSpace(dsn) == "" {
		return "", errs.New(errs.KindValidation, "empty_postgres_dsn", "postgres DSN must not be empty")
	}
	sslMode := strings.ToLower(strings.TrimSpace(opts.SSLMode))
	if sslMode != "" {
		if _, ok := validPGSSLModes[sslMode]; !ok {
			return "", errs.New(errs.KindValidation, "invalid_postgres_sslmode",
				fmt.Sprintf("invalid postgres sslmode %q (allowed: verify-full, verify-ca, require, prefer, disable)", opts.SSLMode))
		}
	}
	schema := strings.TrimSpace(opts.Schema)
	if schema != "" && !rePGSchemaIdent.MatchString(schema) {
		return "", errs.New(errs.KindValidation, "invalid_postgres_schema",
			fmt.Sprintf("invalid postgres schema identifier %q", opts.Schema))
	}

	if sslMode != "" {
		if strings.Contains(dsn, "://") {
			sep := "?"
			if strings.Contains(dsn, "?") {
				sep = "&"
			}
			dsn = dsn + sep + "sslmode=" + sslMode
		} else {
			dsn = dsn + " sslmode=" + sslMode
		}
	}

	connCfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return "", errs.Wrap(errs.KindValidation, "invalid_postgres_dsn", "parse postgres DSN", err)
	}
	if schema != "" {
		if connCfg.RuntimeParams == nil {
			connCfg.RuntimeParams = make(map[string]string)
		}
		connCfg.RuntimeParams["search_path"] = schema
	}
	return pgxstdlib.RegisterConnConfig(connCfg), nil
}

func openPostgres(ctx context.Context, opts Options) (*Store, error) {
	connName, err := parseAndConfigurePostgresDSN(opts)
	if err != nil {
		return nil, err
	}
	ensurePGDriverRegistered()

	db, err := sql.Open(pgRewriteDriverName, connName)
	if err != nil {
		pgxstdlib.UnregisterConnConfig(connName)
		return nil, errs.Wrap(errs.KindInternal, "postgres_open_failed", "open postgres connection pool", err)
	}
	maxOpen := opts.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 16
	}
	maxIdle := opts.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = 4
	}
	if maxIdle > maxOpen {
		maxIdle = maxOpen
	}
	life := opts.ConnMaxLifetime
	if life <= 0 {
		life = 30 * time.Minute
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(life)

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, errs.Wrap(errs.KindBusy, "postgres_ping_failed", "connect/ping postgres", err)
	}

	if !opts.SkipMigrations {
		fsys := opts.MigrationsFS
		if fsys == nil && opts.Migrations != nil {
			var convErr error
			fsys, convErr = MigrationsFS(opts.Migrations)
			if convErr != nil {
				_ = db.Close()
				return nil, convErr
			}
		}
		if fsys == nil {
			var loadErr error
			fsys, loadErr = ControlPlaneMigrationsFS()
			if loadErr != nil {
				_ = db.Close()
				return nil, errs.Wrap(errs.KindInternal, "load_migrations", "load embedded control-plane migrations", loadErr)
			}
		}
		if _, err := MigrateFSWithOptions(ctx, db, fsys, MigrateFSOptions{
			Dialect:         DialectPostgres,
			VersionTable:    opts.MigrationTable,
			SkipTranslation: opts.SkipTranslation,
		}); err != nil {
			_ = db.Close()
			return nil, err
		}
	}

	return &Store{
		dialect:  DialectPostgres,
		path:     opts.Path,
		writerDB: db,
		readerDB: db,
	}, nil
}
