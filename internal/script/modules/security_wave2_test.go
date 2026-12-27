// SPDX-License-Identifier: MPL-2.0

package modules

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestH12DryRunIsolatesExternalModulesKVAndBlob(t *testing.T) {
	ctx := context.Background()
	reg, db, _, _ := setupModuleDeps(t)

	// Seed a real blob owned by f1 and ensure DryRun cannot read it
	realRef, _, err := reg.deps.Blobs.Put(ctx, strings.NewReader("production-phi"), blob.PutOptions{
		Type:  "text/plain",
		Owner: "lua:f1",
	})
	if err != nil {
		t.Fatal(err)
	}

	eng := script.NewEngine(script.EngineOptions{
		ExtraBaseInstaller:       reg.InstallBase,
		ExtraInvocationInstaller: reg.InstallInvocation,
	})
	defer func() { _ = eng.Close() }()

	code := `
function transform(msg, ctx)
  local mods = {
    function() return db.open("appdb_rw") end,
    function() return http.request("api_svc", { method = "GET" }) end,
    function() return soap.call("api_svc", "Ping", "<Ping/>") end,
    function() return graphql.query("api_svc", "{q}") end,
    function() return mail.send("mailer", { to = {"nurse@hospital.org"}, subject = "s", body = "b" }) end,
    function() return file.read("localfiles", "hello.txt") end,
    function() return fhir.read("api_svc", "Patient", "1") end,
    function() return dicom.find("api_svc", {}) end,
  }
  for i, fn in ipairs(mods) do
    local res, err = fn()
    assert(res == nil and err ~= nil and string.find(err, "dry%-run") ~= nil, "mod "..i.." not stubbed: "..tostring(err))
  end

  -- KV isolated in memory
  assert(kv.set("dry_k", { v = 42 }, 60) == true)
  assert(kv.get("dry_k").v == 42)
  assert(kv.incr("dry_ctr", 5) == 5)
  assert(kv.delete("dry_k") == true and kv.get("dry_k") == nil)

  -- Blob isolated in memory (cannot read production blob)
  local pr, perr = blob.get("` + realRef.String() + `")
  assert(pr == nil and perr ~= nil, "dry-run read prod blob")
  local dr, derr = blob.put("ephemeral", "text/plain")
  assert(dr ~= nil and derr == nil and blob.get(dr) == "ephemeral", "dry-run blob roundtrip")
  return msg
end`
	comp, err := eng.Compile(ctx, script.Source{Name: "dryrun", Kind: script.KindTransformer, Code: code})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(ctx, comp, script.Input{
		FlowID: "f1",
		DryRun: true,
		ExtContext: &CallContext{
			FlowID:  "f1",
			Context: ctx,
		},
	}); err != nil {
		t.Fatalf("dry-run script failed: %v", err)
	}

	// Verify KV never touched SQLite
	var cnt int
	if err := db.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM flow_kv WHERE k IN ('dry_k', 'dry_ctr')`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatalf("dry-run leaked %d kv rows into SQLite", cnt)
	}
}

func TestH13SQLTokenizerDSNHardeningAndCleanup(t *testing.T) {
	ctx := context.Background()
	reg, _, _, _ := setupModuleDeps(t)

	for _, bad := range []string{
		"/* comment */ DROP TABLE users",
		"-- line\nCREATE TABLE evil (id INT)",
		"SELECT 1; DROP TABLE users",
		"ATTACH DATABASE '/tmp/x.db' AS x",
		"DETACH DATABASE x",
		"PRAGMA writable_schema = ON",
		"VACUUM",
		"COPY users TO '/tmp/x'",
		"DO $$ BEGIN END $$",
		"GRANT ALL ON users TO evil",
		"REVOKE ALL ON users FROM admin",
		"INSERT INTO users VALUES (1)",
	} {
		if err := validateSQLForQuery(bad); err == nil {
			t.Errorf("validateSQLForQuery(%q) expected error", bad)
		}
	}
	for _, good := range []string{
		"SELECT 'DROP TABLE; ok' AS s",
		"WITH cte AS (SELECT 1 AS n) SELECT n FROM cte",
		"EXPLAIN SELECT 1",
		"SELECT 1;",
	} {
		if err := validateSQLForQuery(good); err != nil {
			t.Errorf("validateSQLForQuery(%q) unexpected error: %v", good, err)
		}
	}

	// DSN hardening checks
	reg.deps.SecretResolver = func(_ context.Context, name string) (string, error) {
		return "p@ss:w/rd?x=1", nil
	}
	_, pgDSN, err := reg.buildDBDSN(ctx, connections.Profile{
		Name:   "pg_ro",
		Kind:   connections.KindDB,
		Config: map[string]any{"driver": "postgres", "host": "db.internal", "database": "his", "username": "u", "password_ref": "p"},
	})
	if err != nil || !strings.Contains(pgDSN, "default_transaction_read_only=on") || !strings.Contains(pgDSN, "sslmode=verify-full") {
		t.Fatalf("unexpected postgres RO DSN: %q err=%v", pgDSN, err)
	}
	_, myDSN, err := reg.buildDBDSN(ctx, connections.Profile{
		Name:   "my_tls",
		Kind:   connections.KindDB,
		Config: map[string]any{"driver": "mysql", "host": "db.internal", "database": "his", "username": "u", "password_ref": "p"},
	})
	if slices.Contains(sql.Drivers(), "mysql") {
		if err != nil || !strings.Contains(myDSN, "tls=true") {
			t.Fatalf("unexpected mysql TLS DSN: %q err=%v", myDSN, err)
		}
	} else if err == nil || !strings.Contains(err.Error(), "slim build") {
		t.Fatalf("expected mysql disabled error in slim build, got %q err=%v", myDSN, err)
	}
	_, sqDSN, err := reg.buildDBDSN(ctx, connections.Profile{
		Name:   "sq_ro",
		Kind:   connections.KindDB,
		Config: map[string]any{"driver": "sqlite", "database": "/tmp/test.db"},
	})
	if err != nil || !strings.Contains(sqDSN, "mode=ro") || !strings.Contains(sqDSN, "query_only") {
		t.Fatalf("unexpected sqlite RO DSN: %q err=%v", sqDSN, err)
	}

	// Automatic cleanup closes unclosed DB handle on invocation exit
	var cleaned bool
	eng := script.NewEngine(script.EngineOptions{
		ExtraBaseInstaller:       reg.InstallBase,
		ExtraInvocationInstaller: reg.InstallInvocation,
	})
	defer func() { _ = eng.Close() }()
	comp, err := eng.Compile(ctx, script.Source{
		Name: "db_leak",
		Kind: script.KindTransformer,
		Code: `function transform(msg, ctx) local d = db.open("appdb_ro"); assert(d ~= nil); return msg end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	cleanup := &script.CleanupList{}
	cleanup.Add(func() { cleaned = true })
	if _, err := eng.Run(ctx, comp, script.Input{
		FlowID:     "f1",
		Cleanup:    cleanup,
		ExtContext: &CallContext{FlowID: "f1", Context: ctx},
	}); err != nil {
		t.Fatal(err)
	}
	if !cleaned {
		t.Fatal("expected CleanupList hook to execute at invocation exit")
	}
}

func TestH14FileSymlinkTraversalM1HTTPM11SMTPM13CapsAndBlobOwner(t *testing.T) {
	ctx := context.Background()
	reg, db, cStore, tmp := setupModuleDeps(t)

	// Create outside secret and symlink inside base_dir
	secretFile := filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("TOPSECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	fileDir := filepath.Join(tmp, "files")
	if err := os.Symlink(secretFile, filepath.Join(fileDir, "escape_link.txt")); err != nil {
		t.Fatal(err)
	}

	// Seed second flow f2 for cross-flow blob.get denial
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed_f2",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO flows(id, name, definition_json, definition_hash, created_at_ns, updated_at_ns) VALUES ('f2', 'F2', '{}', 'h2', 1, 1)`,
			)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	f1Blob, _, err := reg.deps.Blobs.Put(ctx, strings.NewReader("f1-only"), blob.PutOptions{Type: "text/plain", Owner: "lua:f1"})
	if err != nil {
		t.Fatal(err)
	}

	// M-1: failing secret resolver must return error (not swallow)
	reg.deps.SecretResolver = func(_ context.Context, name string) (string, error) {
		return "", os.ErrNotExist
	}
	_, _ = cStore.UpsertProfile(ctx, connections.Profile{
		Name: "api_badsec", Kind: connections.KindHTTP, Enabled: true,
		Config: map[string]any{
			"base_url": "https://api.example.org",
			"auth":     map[string]any{"type": "bearer", "token_ref": "missing"},
		},
	})
	if g, err := cStore.UpsertGrant(ctx, "f1", "api_badsec", []string{"request"}); err == nil {
		_, _ = cStore.ApproveGrant(ctx, g.ID, "admin")
	}

	eng := script.NewEngine(script.EngineOptions{
		ExtraBaseInstaller:       reg.InstallBase,
		ExtraInvocationInstaller: reg.InstallInvocation,
	})
	defer func() { _ = eng.Close() }()

	code := `
function transform(msg, ctx)
  -- H-14 symlink escape rejected, dot delete rejected, wrong kind rejected
  local sr, se = file.read("localfiles", "escape_link.txt")
  assert(sr == nil and se ~= nil, "symlink escape read blocked")
  local dr, de = file.delete("localfiles", ".")
  assert(dr == nil and de ~= nil, "dot delete blocked")
  local wr, we = file.read("api_svc", "hello.txt")
  assert(wr == nil and we ~= nil, "non-file kind blocked")

  -- H-15 deep_copy cycle error
  local cyc = {}
  cyc.self = cyc
  assert(not pcall(function() util.deep_copy(cyc) end), "deep_copy cycle")

  -- M-1 HTTP downgrade / cross-origin / secret failure
  local _, e1 = http.request("api_svc", { method = "GET", path = "http://api.example.org/x" })
  assert(e1 ~= nil, "scheme downgrade blocked")
  local _, e2 = http.request("api_svc", { method = "GET", path = "https://evil.example.org/x" })
  assert(e2 ~= nil, "cross-origin full url blocked")
  local _, e3 = http.request("api_svc", { method = "GET", path = "//evil.example.org/x" })
  assert(e3 ~= nil, "scheme-relative cross-origin blocked")
  local _, e4 = http.request("api_badsec", { method = "GET", path = "/ok" })
  assert(e4 ~= nil, "secret resolution failure propagated")

  -- M-11 SMTP CRLF injection & display-name domain validation
  local _, m1 = mail.send("mailer", { to = {"nurse@hospital.org"}, subject = "hi\r\nBcc: evil@x.com", body = "b" })
  assert(m1 ~= nil, "subject CRLF blocked")
  local _, m2 = mail.send("mailer", { from = "a@b.com\nX-Bad: 1", to = {"nurse@hospital.org"}, subject = "ok", body = "b" })
  assert(m2 ~= nil, "from LF blocked")
  local _, m3 = mail.send("mailer", { to = {"\"hospital.org\" <evil@evil.com>"}, subject = "ok", body = "b" })
  assert(m3 ~= nil, "spoofed display name domain blocked")

  -- M-13 kv key/value caps
  local _, k1 = kv.set(string.rep("k", 300), "v")
  assert(k1 ~= nil, "kv key cap")
  local _, k2 = kv.set("big", string.rep("v", 70000))
  assert(k2 ~= nil, "kv value cap")
  return msg
end`
	comp, err := eng.Compile(ctx, script.Source{Name: "w2_mods", Kind: script.KindTransformer, Code: code})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(ctx, comp, script.Input{FlowID: "f1", ExtContext: &CallContext{FlowID: "f1", Context: ctx}}); err != nil {
		t.Fatalf("w2_mods failed: %v", err)
	}

	// M-13 cross-flow blob.get denied for f2
	bComp, err := eng.Compile(ctx, script.Source{
		Name: "blob_xflow",
		Kind: script.KindTransformer,
		Code: `function transform(msg, ctx) local v, e = blob.get("` + f1Blob.String() + `"); assert(v == nil and e ~= nil, "cross-flow blob denied"); return msg end`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(ctx, bComp, script.Input{FlowID: "f2", ExtContext: &CallContext{FlowID: "f2", Context: ctx}}); err != nil {
		t.Fatalf("blob cross-flow test failed: %v", err)
	}
}
