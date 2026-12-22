//go:build interop

// SPDX-License-Identifier: MPL-2.0

package interop_test

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestInteropPostgresLive(t *testing.T) {
	addr := requireTCP(t, "INTEROP_PG_ADDR", "127.0.0.1:15432")
	host, _, port := splitHostPortDefault(addr, 5432)
	user := envOrDefault("INTEROP_PG_USER", "joytest")
	pass := envOrDefault("INTEROP_PG_PASS", "joypass")
	dbName := envOrDefault("INTEROP_PG_DB", "joytest")

	runDBInteropCheck(t, "postgres", "pgx",
		fmt.Sprintf("postgres://%s:%s@%s:%d/%s?sslmode=disable", user, pass, host, port, dbName),
		map[string]any{
			"driver":       "postgres",
			"host":         host,
			"port":         float64(port),
			"database":     dbName,
			"username":     user,
			"password_ref": "secret:interop_pass",
			"encrypt":      false,
			"read_only":    false,
		},
		pass,
		"SELECT CAST($1 AS INTEGER) + 1 AS sum_val",
	)
}

func TestInteropMariaDBLive(t *testing.T) {
	addr := requireTCP(t, "INTEROP_MARIADB_ADDR", "127.0.0.1:13306")
	host, _, port := splitHostPortDefault(addr, 3306)
	user := envOrDefault("INTEROP_MARIADB_USER", "joytest")
	pass := envOrDefault("INTEROP_MARIADB_PASS", "joypass")
	dbName := envOrDefault("INTEROP_MARIADB_DB", "joytest")

	runDBInteropCheck(t, "mariadb", "mysql",
		fmt.Sprintf("%s:%s@tcp(%s:%d)/%s?parseTime=true", user, pass, host, port, dbName),
		map[string]any{
			"driver":       "mysql",
			"host":         host,
			"port":         float64(port),
			"database":     dbName,
			"username":     user,
			"password_ref": "secret:interop_pass",
			"read_only":    false,
		},
		pass,
		"SELECT CAST(? AS SIGNED) + 1 AS sum_val",
	)
}

func TestInteropMSSQLLive(t *testing.T) {
	addr := requireTCP(t, "INTEROP_MSSQL_ADDR", "127.0.0.1:11433")
	host, _, port := splitHostPortDefault(addr, 1433)
	user := envOrDefault("INTEROP_MSSQL_USER", "sa")
	pass := envOrDefault("INTEROP_MSSQL_PASS", "JoyTest!Pass123")
	dbName := envOrDefault("INTEROP_MSSQL_DB", "master")

	runDBInteropCheck(t, "mssql", "sqlserver",
		fmt.Sprintf("sqlserver://%s:%s@%s:%d?database=%s", user, pass, host, port, dbName),
		map[string]any{
			"driver":       "mssql",
			"host":         host,
			"port":         float64(port),
			"database":     dbName,
			"username":     user,
			"password_ref": "secret:interop_pass",
			"read_only":    false,
		},
		pass,
		"SELECT @p1 + 1 AS sum_val",
	)
}

func runDBInteropCheck(
	t *testing.T,
	label, sqlDriver, directDSN string,
	profileCfg map[string]any,
	secretPass, querySQL string,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Direct Go database/sql verification.
	sqldb, err := sql.Open(sqlDriver, directDSN)
	if err != nil {
		t.Fatalf("%s sql.Open: %v", label, err)
	}
	defer sqldb.Close()
	if err := sqldb.PingContext(ctx); err != nil {
		t.Fatalf("%s PingContext: %v", label, err)
	}

	// 2. End-to-end Joy Connect connections + approved grant + Lua `db.open`.
	storeDB, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "conn.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer storeDB.Close()

	if err := storeDB.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO flows(id, name, definition_json, definition_hash, created_at_ns, updated_at_ns) VALUES ('f-db', 'DB', '{}', 'h', 1, 1)`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}

	cs, err := connections.NewStore(storeDB, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	profName := "interop_" + label
	if _, err := cs.UpsertProfile(ctx, connections.Profile{
		Name:    profName,
		Kind:    connections.KindDB,
		Enabled: true,
		Config:  profileCfg,
	}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	grant, err := cs.UpsertGrant(ctx, "f-db", profName, []string{"read", "write"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.ApproveGrant(ctx, grant.ID, "admin"); err != nil {
		t.Fatal(err)
	}

	reg := modules.NewRegistry(modules.Dependencies{
		Connections: cs,
		DB:          storeDB,
		Clock:       clock.Real(),
		SecretResolver: func(_ context.Context, name string) (string, error) {
			if name == "interop_pass" {
				return secretPass, nil
			}
			return "", fmt.Errorf("unknown secret %q", name)
		},
	})
	eng := script.NewEngine(script.EngineOptions{
		ExtraBaseInstaller:       reg.InstallBase,
		ExtraInvocationInstaller: reg.InstallInvocation,
	})

	luaCode := fmt.Sprintf(`
function transform(msg, ctx)
  local conn, err = db.open(%q)
  assert(conn ~= nil and err == nil, tostring(err))
  local row, qerr = conn:query_one(%q, 41)
  assert(row ~= nil and qerr == nil, tostring(qerr))
  assert(tonumber(row.sum_val) == 42, "expected 42, got " .. tostring(row.sum_val))
  local _, ddl_err = conn:exec("DROP TABLE nonexistent")
  assert(ddl_err ~= nil, "expected DDL rejection")
  conn:close()
  return msg
end
`, profName, querySQL)

	comp, err := eng.Compile(ctx, script.Source{
		Name: "db_interop.lua",
		Kind: script.KindTransformer,
		Code: luaCode,
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer comp.Close()

	if _, err := eng.Run(ctx, comp, script.Input{
		FlowID:     "f-db",
		Document:   "{}",
		ExtContext: &modules.CallContext{FlowID: "f-db", Connector: true, Context: ctx},
	}); err != nil {
		t.Fatalf("%s Lua db.open run failed: %v", label, err)
	}
}
