// SPDX-License-Identifier: MPL-2.0

package modules

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/jonboulle/clockwork"
	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func runLuaErr(t *testing.T, L *lua.LState, env *lua.LTable, code string) error {
	t.Helper()
	fn, err := L.LoadString(code)
	if err != nil {
		t.Fatalf("compile lua: %v", err)
	}
	L.SetFEnv(fn, env)
	L.Push(fn)
	return L.PCall(0, lua.MultRet, nil)
}

func TestPureModulesEdgeAndErrorPaths(t *testing.T) {
	L := lua.NewState()
	defer L.Close()
	base := L.NewTable()
	L.SetGlobal("G", base)
	lim := script.Limits{MaxStringBytes: 32, MaxTableElements: 3}

	installCSVModuleWithLimits(L, base, lim)
	installTextModuleWithLimits(L, base, lim)
	installValidateModule(L, base)
	installUtilModule(L, base)
	installCompressModule(L, base)
	installJWTModule(L, base)
	installResultModules(L, base)

	// Make base globals available directly via env metatable.
	env := L.NewTable()
	mt := L.NewTable()
	mt.RawSetString("__index", base)
	L.SetMetatable(env, mt)

	// CSV errors & encode skipping non-table row
	if err := runLuaErr(t, L, env, `csv.parse("`+strings.Repeat("a", 40)+`")`); err == nil {
		t.Fatal("expected csv input limit error")
	}
	if err := runLuaErr(t, L, env, `local r, err = csv.parse('a,"unterminated'); if r ~= nil or err == nil then error("expected parse error") end`); err != nil {
		t.Fatal(err)
	}
	if err := runLuaErr(t, L, env, `csv.parse("a,b,c,d")`); err == nil {
		t.Fatal("expected csv element limit error")
	}
	if err := runLuaErr(t, L, env, `local s = csv.encode({{"a","b"}, "skip"}); if s ~= "a,b\n" then error("unexpected csv: "..tostring(s)) end`); err != nil {
		t.Fatal(err)
	}

	// Text limits & negative truncate
	if err := runLuaErr(t, L, env, `text.split("`+strings.Repeat("a", 40)+`", ",")`); err == nil {
		t.Fatal("expected text.split input limit")
	}
	if err := runLuaErr(t, L, env, `text.split("a,b,c,d", ",")`); err == nil {
		t.Fatal("expected text.split element limit")
	}
	if err := runLuaErr(t, L, env, `text.replace("`+strings.Repeat("a", 40)+`", "a", "b")`); err == nil {
		t.Fatal("expected text.replace input limit")
	}
	if err := runLuaErr(t, L, env, `text.replace("aaaaaaaaaa", "a", "bbbbbbbb")`); err == nil {
		t.Fatal("expected text.replace expansion limit")
	}
	if err := runLuaErr(t, L, env, `text.replace("abcde", "", "12345678")`); err == nil {
		t.Fatal("expected text.replace empty old expansion limit")
	}
	if err := runLuaErr(t, L, env, `if text.truncate("hello", -5) ~= "" then error("expected empty truncate") end`); err != nil {
		t.Fatal(err)
	}

	// Validate luhn short / non-digit
	if err := runLuaErr(t, L, env, `if validate.luhn("1") ~= false or validate.luhn("12a4") ~= false then error("expected luhn false") end`); err != nil {
		t.Fatal(err)
	}

	// Util deep_copy cycle & depth limit
	if err := runLuaErr(t, L, env, `local t = {}; t.self = t; util.deep_copy(t)`); err == nil {
		t.Fatal("expected cycle error")
	}
	if err := runLuaErr(t, L, env, `local t = {}; local c = t; for i = 1, 70 do c.n = {}; c = c.n end; util.deep_copy(t)`); err == nil {
		t.Fatal("expected depth limit error")
	}

	// Compress invalid inputs
	if err := runLuaErr(t, L, env, `local r, err = compress.gunzip("not gzip"); if r ~= nil or err == nil then error("expected gunzip err") end`); err != nil {
		t.Fatal(err)
	}
	if err := runLuaErr(t, L, env, `local r, err = compress.zlib_decompress("not zlib"); if r ~= nil or err == nil then error("expected zlib err") end`); err != nil {
		t.Fatal(err)
	}

	// JWT error paths (invalid token, wrong secret, non-object JSON payload)
	if err := runLuaErr(t, L, env, `local r, err = jwt.verify_hs256("bad", "secret"); if r ~= nil or err == nil then error("expected parse err") end`); err != nil {
		t.Fatal(err)
	}
	hsKey := "0123456789abcdef0123456789abcdef"
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte(hsKey)}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign([]byte(`[1,2,3]`))
	if err != nil {
		t.Fatal(err)
	}
	nonObjTok, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	if err := runLuaErr(t, L, env, `local r, err = jwt.verify_hs256("`+nonObjTok+`", "wrong-key-32-bytes-long-padding!"); if r ~= nil or err == nil then error("expected verify err") end`); err != nil {
		t.Fatal(err)
	}
	if err := runLuaErr(t, L, env, `local r, err = jwt.verify_hs256("`+nonObjTok+`", "`+hsKey+`"); if r ~= nil or err == nil then error("expected unmarshal err") end`); err != nil {
		t.Fatal(err)
	}
}

func TestBlobAndEphemeralBlobModules(t *testing.T) {
	ctx := context.Background()
	L := lua.NewState()
	defer L.Close()
	env := L.NewTable()
	L.SetMetatable(env, func() *lua.LTable {
		mt := L.NewTable()
		mt.RawSetString("__index", L.GetGlobal("_G"))
		return mt
	}())

	// Nil Blobs registry
	regNil := NewRegistry(Dependencies{Clock: clock.Real()})
	regNil.installBlobModule(L, env, CallContext{Context: ctx, FlowID: "f1"})
	if err := runLuaErr(t, L, env, `
		local r, e = blob.parse_ref("not-a-ref"); if r ~= nil or e == nil then error("bad parse_ref") end
		r, e = blob.put("data"); if r ~= nil or e == nil then error("expected nil blobs put") end
		r, e = blob.get("blob:sha256:`+strings.Repeat("0", 64)+`"); if r ~= nil or e == nil then error("expected nil blobs get") end
	`); err != nil {
		t.Fatal(err)
	}

	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "mod.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	// Configured Blobs, nil DB / empty FlowID / not owned
	bs, err := blob.NewStore(blob.StoreOptions{
		RootDir: t.TempDir(),
		DB:      db,
		Clock:   clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	regNoDB := NewRegistry(Dependencies{Clock: clock.Real(), Blobs: bs})
	sum := sha256.Sum256([]byte("hello"))
	validRef := (blob.Ref{SHA256: sum, Size: 5, Type: "text/plain"}).String()
	regNoDB.installBlobModule(L, env, CallContext{Context: ctx, FlowID: "f1"})
	if err := runLuaErr(t, L, env, `
		local r, e = blob.get("badref"); if r ~= nil or e == nil then error("badref") end
		r, e = blob.get("`+validRef+`"); if r ~= nil or e == nil then error("expected no-db error") end
	`); err != nil {
		t.Fatal(err)
	}

	regDB := NewRegistry(Dependencies{Clock: clock.Real(), Blobs: bs, DB: db})
	regDB.installBlobModule(L, env, CallContext{Context: ctx, FlowID: ""})
	if err := runLuaErr(t, L, env, `local r, e = blob.get("`+validRef+`"); if r ~= nil or e == nil then error("expected missing flow err") end`); err != nil {
		t.Fatal(err)
	}
	regDB.installBlobModule(L, env, CallContext{Context: ctx, FlowID: "f1"})
	if err := runLuaErr(t, L, env, `local r, e = blob.get("`+validRef+`"); if r ~= nil or e == nil then error("expected not owned err") end`); err != nil {
		t.Fatal(err)
	}

	// Ephemeral blob module full round-trip + error paths
	regNil.installEphemeralBlobModule(L, env, CallContext{Context: ctx})
	if err := runLuaErr(t, L, env, `
		local r, e = blob.parse_ref("bad"); if r ~= nil or e == nil then error("eph bad ref") end
		local uri, pe = blob.put("hello eph", "text/plain"); if not uri or pe then error("eph put: "..tostring(pe)) end
		local p = blob.parse_ref(uri); if not p or p.size ~= 9 then error("eph parse") end
		local got, ge = blob.get(uri); if got ~= "hello eph" or ge then error("eph get: "..tostring(ge)) end
		r, e = blob.get("bad"); if r ~= nil or e == nil then error("eph get bad ref") end
		r, e = blob.get("`+validRef+`"); if r ~= nil or e == nil then error("eph get missing") end
	`); err != nil {
		t.Fatal(err)
	}
}

func TestKVModulesNilDBAndLimits(t *testing.T) {
	ctx := context.Background()
	fc := clockwork.NewFakeClockAt(time.Unix(1000, 0).UTC())
	clk := &modFakeClock{fc: fc}
	L := lua.NewState()
	defer L.Close()
	env := L.NewTable()
	L.SetMetatable(env, func() *lua.LTable {
		mt := L.NewTable()
		mt.RawSetString("__index", L.GetGlobal("_G"))
		return mt
	}())

	// Persistent KV with nil DB and empty FlowID (global scope)
	regNil := NewRegistry(Dependencies{Clock: clk})
	regNil.installKVModule(L, env, CallContext{Context: ctx, FlowID: ""})
	if err := runLuaErr(t, L, env, `
		local r, e = kv.get("k"); if r ~= nil or e == nil then error("nil db get") end
		r, e = kv.set("k", "v"); if r ~= nil or e == nil then error("nil db set") end
		if kv.delete("k") ~= false then error("nil db delete") end
		r, e = kv.incr("k"); if r ~= nil or e == nil then error("nil db incr") end
	`); err != nil {
		t.Fatal(err)
	}

	// Persistent KV validation limits with DB configured
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "kv.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	regDB := NewRegistry(Dependencies{Clock: clk, DB: db})
	regDB.installKVModule(L, env, CallContext{Context: ctx, FlowID: ""})
	bigKey := strings.Repeat("k", maxKVKeyBytes+1)
	bigVal := strings.Repeat("v", maxKVValueBytes+1)
	if err := runLuaErr(t, L, env, `
		local r, e = kv.set("`+bigKey+`", "x"); if r ~= nil or e == nil then error("big key set") end
		r, e = kv.set("k", "`+bigVal+`"); if r ~= nil or e == nil then error("big val set") end
		r, e = kv.incr("`+bigKey+`"); if r ~= nil or e == nil then error("big key incr") end
	`); err != nil {
		t.Fatal(err)
	}

	// Ephemeral KV limits, TTL expiry, delete, incr
	regNil.installEphemeralKVModule(L, env)
	if err := runLuaErr(t, L, env, `
		local r, e = kv.set("`+bigKey+`", "x"); if r ~= nil or e == nil then error("eph big key") end
		r, e = kv.set("k", "`+bigVal+`"); if r ~= nil or e == nil then error("eph big val") end
		r, e = kv.incr("`+bigKey+`"); if r ~= nil or e == nil then error("eph big key incr") end
		assert(kv.set("exp", "yes", 10))
		assert(kv.get("exp") == "yes")
		assert(kv.incr("cnt", 3) == 3)
		assert(kv.delete("cnt") == true)
	`); err != nil {
		t.Fatal(err)
	}
	fc.Advance(15 * time.Second)
	if err := runLuaErr(t, L, env, `
		if kv.get("exp") ~= nil then error("expected expired") end
		if kv.incr("exp", 2) ~= 2 then error("expected incr after expiry to reset") end
	`); err != nil {
		t.Fatal(err)
	}

	// Metrics & Alert with nil sinks do not panic
	regNil.installMetricsAndAlert(L, env)
	if err := runLuaErr(t, L, env, `
		metrics.inc("c", 1, {a = "b"})
		metrics.observe("h", 0.5)
		metrics.gauge("g", 2)
		alert.emit("warn", "code", "msg")
	`); err != nil {
		t.Fatal(err)
	}
}

func TestDBHelpersAndValidationEdgeCases(t *testing.T) {
	ctx := context.Background()

	// nil receiver close
	var nilH *dbHandle
	nilH.close()

	// sqliteReadOnlyDSN branches
	if got := sqliteReadOnlyDSN(":memory:"); !strings.Contains(got, "mode=memory") {
		t.Fatalf("unexpected memory dsn: %s", got)
	}
	if got := sqliteReadOnlyDSN("file:/tmp/a.db?cache=shared"); !strings.Contains(got, "mode=ro") {
		t.Fatalf("unexpected file uri dsn: %s", got)
	}
	if got := sqliteReadOnlyDSN("/tmp/a.db"); !strings.Contains(got, "mode=ro") {
		t.Fatalf("unexpected path dsn: %s", got)
	}
	if got := sqliteReadOnlyDSN(filepath.Join(t.TempDir(), "a#b?c.db")); strings.Contains(got, "%5C") || !strings.Contains(got, "a%23b%3Fc.db") || !strings.Contains(got, "mode=ro") {
		t.Fatalf("unexpected escaped path dsn: %s", got)
	}

	// SQL validator & tokenizer branches
	if err := validateSQLForQuery("   "); err == nil {
		t.Fatal("expected empty query error")
	}
	if err := validateSQLForQuery("DELETE FROM x"); err == nil {
		t.Fatal("expected non-SELECT query error")
	}
	if err := validateSQLForQuery("SELECT /* unterminated"); err == nil {
		t.Fatal("expected unterminated block comment error")
	}
	if err := validateSQLForQuery("SELECT 1 -- comment\n; SELECT 2"); err == nil {
		t.Fatal("expected multi-statement error")
	}
	if err := validateSQLForQuery("SELECT $tag$hello$tag$; 'after'"); err == nil {
		t.Fatal("expected semicolon+quote error")
	}
	if err := validateSQLForQuery("SELECT $tag$hello$tag$; $t2$after$t2$"); err == nil {
		t.Fatal("expected semicolon+dollar error")
	}
	if err := validateSQLForQuery("SELECT $tag$unterminated"); err == nil {
		t.Fatal("expected unterminated dollar quote error")
	}
	if err := validateSQLForExec("   "); err == nil {
		t.Fatal("expected empty exec error")
	}
	if err := validateSQLForExec("DROP TABLE foo"); err == nil {
		t.Fatal("expected forbidden exec keyword error")
	}
	if err := validateSQLForExec("UPDATE foo SET a = $x$hi$x$"); err != nil {
		t.Fatalf("unexpected exec error: %v", err)
	}

	// checkDBHandle with non-handle userdata
	L := lua.NewState()
	defer L.Close()
	ud := L.NewUserData()
	ud.Value = "not-a-db-handle"
	L.Push(ud)
	if h := checkDBHandle(L); h != nil {
		t.Fatal("expected nil handle for invalid userdata")
	}

	// buildDBDSN error branches & postgres/mssql/mysql defaults
	reg := NewRegistry(Dependencies{SecretResolver: func(context.Context, string) (string, error) {
		return "", errors.New("secret not found")
	}})
	if _, _, err := reg.buildDBDSN(ctx, connections.Profile{Config: map[string]any{"driver": "oracle"}}); err == nil {
		t.Fatal("expected unsupported driver error")
	}
	if _, _, err := reg.buildDBDSN(ctx, connections.Profile{Config: map[string]any{"driver": "sqlite", "password": "missing"}}); err == nil {
		t.Fatal("expected secret error")
	}
	if drv, dsn, err := reg.buildDBDSN(ctx, connections.Profile{Config: map[string]any{"driver": "postgres", "host": "db.local", "database": "app", "encrypt": false}}); err != nil || drv != "pgx" || !strings.Contains(dsn, "sslmode=disable") {
		t.Fatalf("postgres dsn = (%q, %q, %v)", drv, dsn, err)
	}
	if drv, dsn, err := reg.buildDBDSN(ctx, connections.Profile{Config: map[string]any{"driver": "mssql", "host": "db.local", "database": "app"}}); err != nil || drv != "sqlserver" || !strings.Contains(dsn, "database=app") {
		t.Fatalf("mssql dsn = (%q, %q, %v)", drv, dsn, err)
	}

	// execQuery on closed sqlite DB
	rawDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()
	h := &dbHandle{sqlDB: rawDB, cc: CallContext{Context: ctx}, maxRows: 10}
	if _, err := h.execQuery("SELECT 1", nil); err == nil {
		t.Fatal("expected error querying closed db")
	}
}

func TestExternalHelpersMailFileAndSMTP(t *testing.T) {
	ctx := context.Background()

	// normalizedOrigin / sameOriginURL / joinBaseURL
	u80, _ := url.Parse("http://Example.COM:80/a")
	if s, h := normalizedOrigin(u80); s != "http" || h != "example.com" {
		t.Fatalf("normalizedOrigin 80 = (%q, %q)", s, h)
	}
	u8080, _ := url.Parse("https://example.com:8443/a")
	if s, h := normalizedOrigin(u8080); s != "https" || h != "example.com:8443" {
		t.Fatalf("normalizedOrigin 8443 = (%q, %q)", s, h)
	}
	if sameOriginURL("://bad", "https://example.com") {
		t.Fatal("expected false for bad baseURL")
	}
	if sameOriginURL("https://example.com", "://bad") {
		t.Fatal("expected false for bad targetURL")
	}
	if sameOriginURL("https://example.com", "http://example.com") {
		t.Fatal("expected false for scheme mismatch")
	}
	if _, err := joinBaseURL("://bad", "x"); err == nil {
		t.Fatal("expected invalid base_url error")
	}
	if _, err := joinBaseURL("https://example.com", "http://example.com/downgrade"); err == nil {
		t.Fatal("expected scheme downgrade error")
	}
	if _, err := joinBaseURL("https://example.com", "//other.com/path"); err == nil {
		t.Fatal("expected origin mismatch error")
	}
	if got, err := joinBaseURL("https://example.com/api", "v1/patients"); err != nil || got != "https://example.com/api/v1/patients" {
		t.Fatalf("joinBaseURL = (%q, %v)", got, err)
	}

	// validateRecipientDomains edge cases
	pDom := connections.Profile{Config: map[string]any{"allowed_recipient_domains": []any{"clinic.org"}}}
	if err := validateRecipientDomains(pDom, []string{"bad\r\n@clinic.org"}); err == nil {
		t.Fatal("expected header injection error")
	}
	if err := validateRecipientDomains(pDom, []string{"not-an-email"}); err == nil {
		t.Fatal("expected invalid email error")
	}
	if err := validateRecipientDomains(pDom, []string{"a@evil.com"}); err == nil {
		t.Fatal("expected disallowed domain error")
	}
	if err := validateRecipientDomains(pDom, []string{"doc@clinic.org"}); err != nil {
		t.Fatalf("unexpected domain error: %v", err)
	}

	// mkdirAllInRoot edge cases
	tmp := t.TempDir()
	root, err := os.OpenRoot(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := mkdirAllInRoot(root, "."); err != nil {
		t.Fatal(err)
	}
	if err := mkdirAllInRoot(root, "../escape"); err == nil {
		t.Fatal("expected escape error")
	}
	if err := mkdirAllInRoot(root, "a/b/c"); err != nil {
		t.Fatalf("mkdirAllInRoot nested: %v", err)
	}

	// installMailModule & installFileModule error paths via Lua
	L := lua.NewState()
	defer L.Close()
	env := L.NewTable()
	L.SetMetatable(env, func() *lua.LTable {
		mt := L.NewTable()
		mt.RawSetString("__index", L.GetGlobal("_G"))
		return mt
	}())

	// Nil connections
	regNil := NewRegistry(Dependencies{Clock: clock.Real()})
	regNil.installMailModule(L, env, CallContext{Context: ctx}, NewCallBudget(false, clock.Real()))
	regNil.installFileModule(L, env, CallContext{Context: ctx}, NewCallBudget(false, clock.Real()))
	if err := runLuaErr(t, L, env, `
		local r, e = mail.send("p", {to="a@b.com"}); if r ~= nil or e == nil then error("mail nil conn") end
		r, e = file.read("p", "a.txt"); if r ~= nil or e == nil then error("file read nil conn") end
		r, e = file.write("p", "a.txt", "x"); if r ~= nil or e == nil then error("file write nil conn") end
		r, e = file.delete("p", "a.txt"); if r ~= nil or e == nil then error("file del nil conn") end
	`); err != nil {
		t.Fatal(err)
	}

	reg, _, cStore, _ := setupModuleDeps(t)
	seed := func(p connections.Profile, caps []string) {
		if _, err := cStore.UpsertProfile(ctx, p); err != nil {
			t.Fatal(err)
		}
		g, err := cStore.UpsertGrant(ctx, "f1", p.Name, caps)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cStore.ApproveGrant(ctx, g.ID, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	seed(connections.Profile{Name: "not_smtp", Kind: connections.KindFile, Enabled: true, Config: map[string]any{"scheme": "local", "base_dir": tmp}}, []string{"send"})
	seed(connections.Profile{Name: "smtp_cov", Kind: connections.KindSMTP, Enabled: true, Config: map[string]any{"host": "127.0.0.1", "port": float64(2525), "security": "bogus", "allowed_recipient_domains": []any{"ok.org"}}}, []string{"send", "read"})
	seed(connections.Profile{Name: "file_cov", Kind: connections.KindFile, Enabled: true, Config: map[string]any{"scheme": "local", "base_dir": tmp}}, []string{"read", "write", "delete"})
	seed(connections.Profile{Name: "file_nb", Kind: connections.KindFile, Enabled: true, Config: map[string]any{"scheme": "local"}}, []string{"read"})

	reg.installMailModule(L, env, CallContext{Context: ctx, FlowID: "f1"}, NewCallBudget(true, clock.Real()))
	reg.installFileModule(L, env, CallContext{Context: ctx, FlowID: "f1"}, NewCallBudget(true, clock.Real()))
	if err := runLuaErr(t, L, env, `
		local r, e
		r, e = mail.send("not_smtp", {to={"a@ok.org"}}); if r ~= nil or e == nil then error("non-smtp") end
		r, e = mail.send("smtp_cov", {to={}}); if r ~= nil or e == nil then error("empty to") end
		r, e = mail.send("smtp_cov", {to={"a@ok.org"}, from="bad\n@ok.org"}); if r ~= nil or e == nil then error("from inj") end
		r, e = mail.send("smtp_cov", {to={"a@ok.org"}, subject="bad\r\n"}); if r ~= nil or e == nil then error("subj inj") end
		r, e = mail.send("smtp_cov", {to={"bad\n@ok.org"}}); if r ~= nil or e == nil then error("to inj") end
		r, e = mail.send("smtp_cov", {to={"not-email"}}); if r ~= nil or e == nil then error("bad to") end
		r, e = mail.send("smtp_cov", {to={"a@ok.org"}, from="badfrom"}); if r ~= nil or e == nil then error("bad from") end
		r, e = mail.send("smtp_cov", {to={"a@evil.org"}}); if r ~= nil or e == nil then error("dom") end
		r, e = file.read("smtp_cov", "x.txt"); if r ~= nil or e == nil then error("non-file") end
		r, e = file.read("file_nb", "x.txt"); if r ~= nil or e == nil then error("no base_dir") end
		r, e = file.read("file_cov", "a\0b.txt"); if r ~= nil or e == nil then error("nul path") end
		r, e = file.read("file_cov", "../x.txt"); if r ~= nil or e == nil then error("escape path") end
		r, e = file.read("file_cov", "/abs.txt"); if r ~= nil or e == nil then error("abs path") end
		r, e = file.read("file_cov", "missing.txt"); if r ~= nil or e == nil then error("missing read") end
		r, e = file.delete("file_cov", "missing.txt"); if r ~= nil or e == nil then error("missing del") end
	`); err != nil {
		t.Fatal(err)
	}

	// sendSMTP error branches: header injection, dialer error, unsupported security mode
	smtpProf := connections.Profile{Config: map[string]any{"host": "127.0.0.1", "port": float64(2525), "security": "bogus"}}
	if err := reg.sendSMTP(ctx, smtpProf, "a\nb@ok.org", []string{"b@ok.org"}, "s", "b"); err == nil {
		t.Fatal("expected from header injection")
	}
	if err := reg.sendSMTP(ctx, smtpProf, "a@ok.org", []string{"b@ok.org"}, "s\r", "b"); err == nil {
		t.Fatal("expected subject header injection")
	}
	if err := reg.sendSMTP(ctx, smtpProf, "a@ok.org", []string{"b\r@ok.org"}, "s", "b"); err == nil {
		t.Fatal("expected to header injection")
	}
	regDialErr := NewRegistry(Dependencies{
		Clock: clock.Real(),
		SMTPDialer: func(context.Context, string) (net.Conn, error) {
			return nil, errors.New("dial boom")
		},
	})
	if err := regDialErr.sendSMTP(ctx, smtpProf, "a@ok.org", []string{"b@ok.org"}, "s", "b"); err == nil {
		t.Fatal("expected dial error")
	}

	// Unsupported security mode against real local TCP listener (no external network)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, aerr := ln.Accept()
		if aerr == nil {
			_ = conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	regNoDialer := NewRegistry(Dependencies{Clock: clock.Real()})
	pBadSec := connections.Profile{Config: map[string]any{"host": "127.0.0.1", "port": float64(port), "security": "bogus"}}
	if err := regNoDialer.sendSMTP(ctx, pBadSec, "a@ok.org", []string{"b@ok.org"}, "s", "b"); err == nil {
		t.Fatal("expected unsupported security mode error")
	}
}
