// SPDX-License-Identifier: MPL-2.0

package sqlite

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"
	"testing/fstest"
	"time"

	"github.com/pressly/goose/v3"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

//go:embed migrations/*.sql
var controlPlaneFS embed.FS

// Migration represents an inline forward-only numbered SQL schema migration.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

// ControlPlaneMigrationsFS returns the embedded M0 control-plane migration filesystem.
func ControlPlaneMigrationsFS() (fs.FS, error) {
	sub, err := fs.Sub(controlPlaneFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("sub migrations fs: %w", err)
	}
	return sub, nil
}

// MigrationsFS validates inline migrations and wraps them in an in-memory fs.FS for goose/v3.
func MigrationsFS(migrations []Migration) (fs.FS, error) {
	if err := validateMigrationList(migrations); err != nil {
		return nil, err
	}
	mfs := make(fstest.MapFS, len(migrations))
	for _, m := range migrations {
		name := strings.TrimSpace(m.Name)
		if name == "" {
			name = "migration"
		}
		sqlBody := m.SQL
		if !strings.Contains(sqlBody, "+goose Up") {
			sqlBody = "-- +goose Up\n" + sqlBody
		}
		filename := fmt.Sprintf("%04d_%s.sql", m.Version, name)
		mfs[filename] = &fstest.MapFile{Data: []byte(sqlBody)}
	}
	return mfs, nil
}

// Migrate applies inline migrations via github.com/pressly/goose/v3.
func Migrate(ctx context.Context, db *sql.DB, migrations []Migration) (int, error) {
	fsys, err := MigrationsFS(migrations)
	if err != nil {
		return 0, err
	}
	return MigrateFS(ctx, db, fsys)
}

// MigrateFSOptions customizes dialect and version tracking table for MigrateFSWithOptions.
type MigrateFSOptions struct {
	Dialect         string
	VersionTable    string
	SkipTranslation bool
}

// MigrateFS applies embedded .sql migrations from fsys using goose.NewProvider (no global state).
func MigrateFS(ctx context.Context, db *sql.DB, fsys fs.FS) (int, error) {
	return MigrateFSWithOptions(ctx, db, fsys, MigrateFSOptions{Dialect: DialectSQLite})
}

// MigrateFSForDialect applies embedded .sql migrations for either "sqlite" or "postgres".
func MigrateFSForDialect(ctx context.Context, db *sql.DB, fsys fs.FS, dialect string) (int, error) {
	return MigrateFSWithOptions(ctx, db, fsys, MigrateFSOptions{Dialect: dialect})
}

// MigrateFSWithOptions applies embedded .sql migrations with dialect translation and custom tracking table support.
func MigrateFSWithOptions(ctx context.Context, db *sql.DB, fsys fs.FS, opts MigrateFSOptions) (int, error) {
	if db == nil {
		return 0, errs.New(errs.KindValidation, "nil_db", "database handle must not be nil")
	}
	if fsys == nil {
		return 0, errs.New(errs.KindValidation, "nil_migrations_fs", "migration filesystem must not be nil")
	}

	gooseDialect := goose.DialectSQLite3
	targetFS := fsys
	if strings.EqualFold(strings.TrimSpace(opts.Dialect), DialectPostgres) {
		gooseDialect = goose.DialectPostgres
		if !opts.SkipTranslation {
			var err error
			targetFS, err = translateMigrationsFSForPostgres(fsys)
			if err != nil {
				return 0, errs.Wrap(errs.KindInternal, "translate_pg_migrations", "translate migrations for postgres", err)
			}
		}
	}

	var providerOpts []goose.ProviderOption
	if tbl := strings.TrimSpace(opts.VersionTable); tbl != "" {
		providerOpts = append(providerOpts, goose.WithTableName(tbl))
	}

	if gooseDialect == goose.DialectSQLite3 {
		release, err := acquireSQLiteMigrationLock(ctx, db)
		if err != nil {
			return 0, err
		}
		defer release()
	}

	var applied int
	var lastErr error
	for attempt := 0; attempt < 25; attempt++ {
		provider, err := goose.NewProvider(gooseDialect, db, targetFS, providerOpts...)
		if err != nil {
			if isSQLiteBusy(err) {
				if sleepErr := sleepCtx(ctx, 15*time.Millisecond); sleepErr != nil {
					return 0, sleepErr
				}
				lastErr = err
				continue
			}
			return 0, errs.Wrap(errs.KindConflict, "migration_provider_failed", "initialize goose migration provider", err)
		}

		results, err := provider.Up(ctx)
		if err != nil {
			if isSQLiteBusy(err) {
				if sleepErr := sleepCtx(ctx, 15*time.Millisecond); sleepErr != nil {
					return 0, sleepErr
				}
				lastErr = err
				continue
			}
			return 0, errs.Wrap(errs.KindConflict, "migration_up_failed", "apply goose migrations", err)
		}
		applied = len(results)
		return applied, nil
	}
	return 0, errs.Wrap(errs.KindBusy, "migration_busy_timeout", "sqlite busy applying migrations", lastErr)
}

func translateMigrationsFSForPostgres(src fs.FS) (fs.FS, error) {
	entries, err := fs.ReadDir(src, ".")
	if err != nil {
		return nil, err
	}
	out := make(fstest.MapFS, len(entries))
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".sql") {
			continue
		}
		raw, err := fs.ReadFile(src, ent.Name())
		if err != nil {
			return nil, err
		}
		out[ent.Name()] = &fstest.MapFile{
			Data: []byte(TranslateSQLiteMigrationToPostgres(string(raw))),
		}
	}
	return out, nil
}

func validateMigrationList(migrations []Migration) error {
	prev := 0
	for _, m := range migrations {
		if m.Version <= 0 {
			return errs.New(errs.KindValidation, "invalid_migration_version", fmt.Sprintf("migration version must be > 0, got %d", m.Version))
		}
		if m.Version <= prev {
			return errs.New(errs.KindValidation, "invalid_migration_order", fmt.Sprintf("migrations must be strictly ascending: %d after %d", m.Version, prev))
		}
		if strings.TrimSpace(m.SQL) == "" {
			return errs.New(errs.KindValidation, "empty_migration", fmt.Sprintf("migration %04d has empty SQL", m.Version))
		}
		prev = m.Version
	}
	return nil
}

func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "SQLITE_BUSY") || strings.Contains(msg, "database is locked")
}

var sqliteMigrationLocks sync.Map

func sqliteMainDBFile(ctx context.Context, db *sql.DB) (string, error) {
	var lastErr error
	for attempt := 0; attempt < 25; attempt++ {
		rows, err := db.QueryContext(ctx, "PRAGMA database_list")
		if err != nil {
			if isSQLiteBusy(err) {
				if sleepErr := sleepCtx(ctx, 15*time.Millisecond); sleepErr != nil {
					return "", sleepErr
				}
				lastErr = err
				continue
			}
			return "", errs.Wrap(errs.KindInternal, "sqlite_database_list_failed", "query PRAGMA database_list", err)
		}
		var mainFile string
		for rows.Next() {
			var seq int
			var name, file string
			if scanErr := rows.Scan(&seq, &name, &file); scanErr != nil {
				_ = rows.Close()
				return "", errs.Wrap(errs.KindInternal, "sqlite_database_list_scan_failed", "scan PRAGMA database_list", scanErr)
			}
			if name == "main" {
				mainFile = file
			}
		}
		rowsErr := rows.Err()
		_ = rows.Close()
		if rowsErr != nil {
			if isSQLiteBusy(rowsErr) {
				if sleepErr := sleepCtx(ctx, 15*time.Millisecond); sleepErr != nil {
					return "", sleepErr
				}
				lastErr = rowsErr
				continue
			}
			return "", errs.Wrap(errs.KindInternal, "sqlite_database_list_rows_failed", "iterate PRAGMA database_list", rowsErr)
		}
		return mainFile, nil
	}
	return "", errs.Wrap(errs.KindBusy, "migration_busy_timeout", "sqlite busy querying database_list", lastErr)
}

func acquireSQLiteMigrationLock(ctx context.Context, db *sql.DB) (func(), error) {
	dbFile, err := sqliteMainDBFile(ctx, db)
	if err != nil {
		return nil, err
	}
	var key any = db
	if dbFile != "" {
		key = filepath.Clean(dbFile)
	}
	actual, _ := sqliteMigrationLocks.LoadOrStore(key, make(chan struct{}, 1))
	sem := actual.(chan struct{})
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
