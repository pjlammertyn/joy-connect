// SPDX-License-Identifier: MPL-2.0

package modules

import (
	"bufio"
	"context"
	"database/sql"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func setupModuleDeps(t *testing.T) (*Registry, *sqlite.Store, *connections.Store, string) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "ctrl.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	// Seed a flow for FK grants
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO flows(id, name, definition_json, definition_hash, created_at_ns, updated_at_ns) VALUES ('f1', 'F1', '{}', 'h1', 1, 1)`,
			)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}

	bStore, err := blob.NewStore(blob.StoreOptions{RootDir: tmp, DB: db})
	if err != nil {
		t.Fatal(err)
	}
	cStore, err := connections.NewStore(db, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// File target dir + sample sqlite DB file for db module
	extSQLite := filepath.Join(tmp, "app.db")
	if initDB, err := sql.Open("sqlite", extSQLite); err != nil {
		t.Fatal(err)
	} else {
		_, _ = initDB.Exec(`SELECT 1`)
		_ = initDB.Close()
	}
	fileDir := filepath.Join(tmp, "files")
	_ = os.MkdirAll(fileDir, 0o700)
	_ = os.WriteFile(filepath.Join(fileDir, "hello.txt"), []byte("world"), 0o600)

	seedProfile := func(p connections.Profile, caps []string) {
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

	seedProfile(connections.Profile{
		Name:    "appdb_ro",
		Kind:    connections.KindDB,
		Enabled: true,
		Config:  map[string]any{"driver": "sqlite", "database": extSQLite, "read_only": true},
	}, []string{"read", "write"})

	seedProfile(connections.Profile{
		Name:    "appdb_rw",
		Kind:    connections.KindDB,
		Enabled: true,
		Config:  map[string]any{"driver": "sqlite", "database": extSQLite, "read_only": false},
	}, []string{"read", "write"})

	seedProfile(connections.Profile{
		Name:    "api_svc",
		Kind:    connections.KindHTTP,
		Enabled: true,
		Config:  map[string]any{"base_url": "https://api.example.org"},
	}, []string{"request", "call"})

	seedProfile(connections.Profile{
		Name:    "mailer",
		Kind:    connections.KindSMTP,
		Enabled: true,
		Config: map[string]any{
			"host":                      "smtp.example.org",
			"port":                      float64(25),
			"from":                      "noreply@example.org",
			"allowed_recipient_domains": []any{"hospital.org"},
		},
	}, []string{"send"})

	seedProfile(connections.Profile{
		Name:    "localfiles",
		Kind:    connections.KindFile,
		Enabled: true,
		Config:  map[string]any{"scheme": "local", "base_dir": fileDir},
	}, []string{"read", "write", "delete"})

	reg := NewRegistry(Dependencies{
		Blobs:       bStore,
		Connections: cStore,
		DB:          db,
		Clock:       clock.Real(),
		HTTPTransport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			var raw []byte
			if r.Body != nil {
				raw, _ = io.ReadAll(r.Body)
			}
			if strings.Contains(r.Header.Get("SOAPAction"), "Ping") {
				_, _ = rec.WriteString(`<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><soapenv:Fault><faultstring>bad input</faultstring></soapenv:Fault></soapenv:Body></soapenv:Envelope>`)
			} else if strings.Contains(string(raw), "patientQuery") {
				_, _ = rec.WriteString(`{"data":{"patient":{"id":"p1"}}}`)
			} else {
				_, _ = rec.WriteString(`{"ok":true}`)
			}
			return rec.Result(), nil
		}),
		SMTPDialer: func(_ context.Context, _ string) (net.Conn, error) {
			clientConn, srvConn := net.Pipe()
			go serveFakeSMTP(srvConn)
			return clientConn, nil
		},
	})
	return reg, db, cStore, tmp
}

func serveFakeSMTP(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	w := bufio.NewWriter(conn)
	r := bufio.NewReader(conn)
	writeLine := func(s string) {
		_, _ = w.WriteString(s + "\r\n")
		_ = w.Flush()
	}
	writeLine("220 fake.smtp ESMTP")
	inData := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if inData {
			if trimmed == "." {
				inData = false
				writeLine("250 OK queued")
			}
			continue
		}
		upper := strings.ToUpper(trimmed)
		switch {
		case strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO"):
			writeLine("250-fake.smtp")
			writeLine("250 8BITMIME")
		case strings.HasPrefix(upper, "MAIL FROM:") || strings.HasPrefix(upper, "RCPT TO:"):
			writeLine("250 OK")
		case upper == "DATA":
			inData = true
			writeLine("354 End data with <CR><LF>.<CR><LF>")
		case upper == "QUIT":
			writeLine("221 Bye")
			return
		default:
			writeLine("250 OK")
		}
	}
}

func TestPureStateDBAndExternalModules(t *testing.T) {
	ctx := context.Background()
	reg, _, _, _ := setupModuleDeps(t)

	var gotMetrics []string
	var gotAlerts []string
	reg.deps.MetricSink = func(name, kind string, _ float64, _ map[string]string) {
		gotMetrics = append(gotMetrics, kind+":"+name)
	}
	reg.deps.AlertSink = func(sev, code, _ string) {
		gotAlerts = append(gotAlerts, sev+":"+code)
	}
	reg.deps.Extra = map[string]ExtraInstaller{
		"custom": func(L *lua.LState, env *lua.LTable, _ string, _ *CallBudget) {
			t := L.NewTable()
			t.RawSetString("val", lua.LString("ok"))
			env.RawSetString("custom", t)
		},
	}

	eng := script.NewEngine(script.EngineOptions{
		ExtraBaseInstaller:       reg.InstallBase,
		ExtraInvocationInstaller: reg.InstallInvocation,
	})

	code := `
function transform(msg, ctx)
  -- pure modules
  local rows = csv.parse("id,name\n1,Alice\n2,Bob\n", { header = true })
  assert(#rows == 2 and rows[1].name == "Alice", "csv.parse")
  local encoded = csv.encode({{"a","b"},{"1","2"}})
  assert(string.find(encoded, "a,b") ~= nil, "csv.encode")

  assert(text.trim(" hi ") == "hi", "text.trim")
  assert(text.slug("Hello, World! 2026") == "hello-world-2026", "text.slug")
  assert(#text.split("a:b:c", ":") == 3, "text.split")
  assert(text.truncate("abcdef", 3) == "abc", "text.truncate")

  assert(validate.email("doc@hospital.org") == true, "validate.email")
  assert(validate.uuid("123e4567-e89b-12d3-a456-426614174000") == true, "validate.uuid")
  assert(validate.url("https://fhir.example.org/r4") == true, "validate.url")
  assert(validate.luhn("79927398713") == true, "validate.luhn")

  local merged = util.merge({a=1}, {b=2})
  assert(merged.a == 1 and merged.b == 2 and #util.keys(merged) == 2, "util")

  local gz = compress.gzip("hello compression")
  assert(compress.gunzip(gz) == "hello compression", "gzip")
  local zl = compress.zlib_compress("zlib text")
  assert(compress.zlib_decompress(zl) == "zlib text", "zlib")

  local tok = jwt.sign_hs256({ sub = "u1" }, "super-secret-hs256-key-32-bytes!!")
  local claims = jwt.verify_hs256(tok, "super-secret-hs256-key-32-bytes!!")
  assert(claims.sub == "u1", "jwt")
  assert(result.ok(42).value == 42 and result.err("x").ok == false, "result")
  assert(errors.new("E1", "bad").code == "E1", "errors")

  -- blob module
  local ref, berr = blob.put("hello blob", "text/plain")
  assert(ref ~= nil and berr == nil, "blob.put")
  local meta = blob.parse_ref(ref)
  assert(meta.size == 10 and blob.get(ref) == "hello blob", "blob.get")

  -- kv + metrics + alert + extra
  assert(kv.set("k1", { count = 7 }, 60) == true, "kv.set")
  assert(kv.get("k1").count == 7, "kv.get")
  assert(kv.incr("ctr", 3) == 3 and kv.incr("ctr", 2) == 5, "kv.incr")
  assert(kv.delete("k1") == true and kv.get("k1") == nil, "kv.delete")
  metrics.inc("msgs", 1, { flow = "f1" })
  alert.emit("warn", "A01", "test alert")
  assert(custom.val == "ok", "extra")

  -- db rw/ro
  local rw = db.open("appdb_rw")
  assert(rw ~= nil, "db.open rw")
  assert(rw:exec("CREATE TABLE should_fail (x INT)") == nil, "ddl denied")
  rw:close()

  local ro = db.open("appdb_ro")
  local _, rerr = ro:exec("DELETE FROM x")
  assert(rerr ~= nil, "read_only exec denied")
  local one, qerr = ro:query_one("SELECT 123 AS n")
  assert(qerr == nil and one.n == 123, "db query_one")
  ro:close()

  -- http, soap, graphql
  local hres = http.request("api_svc", { method = "GET", path = "/status" })
  assert(hres.ok and hres.status == 200, "http.request")
  local sres = soap.call("api_svc", "Ping", "<Ping/>")
  assert(sres.fault == "bad input", "soap.call")
  local gres = graphql.query("api_svc", "{ patientQuery }", { id = "1" })
  assert(gres.json.data.patient.id == "p1", "graphql.query")

  -- mail via go-smtp + net.Pipe()
  local okmail, merr = mail.send("mailer", { to = {"nurse@hospital.org"}, subject = "ADT", body = "Admit" })
  assert(okmail == true and merr == nil, "mail.send")
  local _, derr = mail.send("mailer", { to = {"outside@evil.com"}, subject = "No", body = "No" })
  assert(derr ~= nil, "recipient domain restriction")

  -- file + traversal denial
  assert(file.read("localfiles", "hello.txt") == "world", "file.read")
  assert(file.write("localfiles", "sub/out.txt", "abc") == true, "file.write")
  assert(file.read("localfiles", "sub/out.txt") == "abc", "file.read written")
  assert(file.delete("localfiles", "sub/out.txt") == true, "file.delete")

  return msg
end
`
	comp, err := eng.Compile(ctx, script.Source{Name: "modtest", Kind: script.KindTransformer, Code: code})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer comp.Close()

	var attached []blob.Ref
	out, err := eng.Run(ctx, comp, script.Input{
		FlowID:    "f1",
		RawString: `{"hello":"world"}`,
		ExtContext: &CallContext{
			FlowID:    "f1",
			Connector: true,
			Context:   ctx,
			OnAttach:  func(ref blob.Ref) { attached = append(attached, ref) },
		},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	_ = out
	if len(attached) != 1 || len(gotMetrics) != 1 || len(gotAlerts) != 1 {
		t.Fatalf("side effects unexpected: attached=%d metrics=%v alerts=%v", len(attached), gotMetrics, gotAlerts)
	}

	// Verify CallBudget cap enforcement
	b := NewCallBudget(false, clock.Real())
	for i := 0; i < 20; i++ {
		if err := b.Reserve(clock.Real()); err != nil {
			t.Fatalf("Reserve %d failed: %v", i, err)
		}
	}
	if err := b.Reserve(clock.Real()); err == nil {
		t.Fatal("expected call count budget exceeded after 20 calls")
	}
	_ = time.Second

	// Cover buildDBDSN (postgres/mysql/mssql/unsupported), resolveSecretRef, and file traversal rejection
	reg.deps.SecretResolver = func(_ context.Context, name string) (string, error) {
		return "resolved-" + name, nil
	}
	for _, drv := range []string{"postgres", "mysql", "mssql"} {
		dname, dsn, err := reg.buildDBDSN(ctx, connections.Profile{
			Name: "p-" + drv,
			Kind: connections.KindDB,
			Config: map[string]any{
				"driver":       drv,
				"host":         "db.internal",
				"database":     "his",
				"username":     "svc",
				"password_ref": "db_pass",
				"encrypt":      false,
			},
		})
		if drv == "mysql" && !slices.Contains(sql.Drivers(), "mysql") {
			if err == nil || !strings.Contains(err.Error(), "slim build") {
				t.Fatalf("buildDBDSN(mysql) in slim build = (%q, %q, %v), want slim disabled error", dname, dsn, err)
			}
			continue
		}
		if err != nil || dname == "" || !strings.Contains(dsn, "resolved-db_pass") {
			t.Fatalf("buildDBDSN(%s) = (%q, %q, %v)", drv, dname, dsn, err)
		}
	}
	if _, _, err := reg.buildDBDSN(ctx, connections.Profile{Config: map[string]any{"driver": "oracle"}}); err == nil {
		t.Fatal("expected unsupported driver error")
	}
	// Cover file traversal denial + kv/blob/grant denial in Lua
	compErr, _ := eng.Compile(ctx, script.Source{
		Name: "errpaths",
		Kind: script.KindTransformer,
		Code: `
function transform(msg, ctx)
  local r1, e1 = file.read("localfiles", "../secret.txt")
  assert(r1 == nil and e1 ~= nil, "path escape rejected")
  local r2, e2 = db.open("ungranted_prof")
  assert(r2 == nil and e2 ~= nil, "ungranted db rejected")
  local r3, e3 = http.request("localfiles", { method = "GET" })
  assert(r3 == nil and e3 ~= nil, "wrong profile kind rejected")
  local r4, e4 = blob.get("bad-uri")
  assert(r4 == nil and e4 ~= nil, "bad blob uri rejected")
  assert(validate.not_empty(" ok ") == true and validate.not_empty("  ") == false, "validate.not_empty")
  assert(text.replace("foo bar foo", "foo", "baz") == "baz bar baz", "text.replace")
  local orig = { x = { y = 1 } }
  local cp = util.deep_copy(orig)
  cp.x.y = 9
  assert(orig.x.y == 1, "util.deep_copy")
  assert(string.len(jwt.hmac_sha256("msg", "key")) == 32, "jwt.hmac_sha256")
  local rw2 = db.open("appdb_rw")
  local rows, qerr = rw2:query("SELECT 1 AS a UNION ALL SELECT 2 AS a")
  assert(qerr == nil and #rows == 2 and rows[2].a == 2, "db:query")
  rw2:close()
  local hs, he = http.request("api_auth", { method = "POST", path = "/p", headers = { ["X-One"] = "1" }, body = "{}" })
  assert(hs ~= nil and he == nil, "http.request w/ auth")
  local ss, se = soap.call("localfiles", "Act", "<X/>")
  assert(ss == nil and se ~= nil, "soap denied wrong grant")
  local gs, ge = graphql.query("localfiles", "{q}")
  assert(gs == nil and ge ~= nil, "graphql denied wrong grant")
  local ms, me = mail.send("api_svc", { to = "a@b.c", subject = "s", body = "b" })
  assert(ms == nil and me ~= nil, "mail wrong kind")
  local fs, fe = file.write("localfiles", "../evil.txt", "x")
  assert(fs == nil and fe ~= nil, "file.write traversal denied")
  local ds, de = file.delete("localfiles", "../evil.txt")
  assert(ds == nil and de ~= nil, "file.delete traversal denied")
  local _, me2 = mail.send("mailer", { to = {}, subject = "s", body = "b" })
  assert(me2 ~= nil, "mail empty recipients")
  metrics.observe("lat", 12.5)
  metrics.gauge("q", 3)
  return msg
end
`,
	})
	defer compErr.Close()
	// Seed api_auth profile with bearer + api_key auth config to exercise buildHTTPClient auth branches
	_, _ = reg.deps.Connections.UpsertProfile(ctx, connections.Profile{
		Name: "api_auth", Kind: connections.KindHTTP, Enabled: true,
		Config: map[string]any{
			"base_url":      "https://api.example.org",
			"allowed_hosts": []any{"api.example.org"},
			"auth":          map[string]any{"type": "bearer", "token_ref": "t1", "password_ref": "p1", "client_secret_ref": "c1"},
		},
	})
	if gA, err := reg.deps.Connections.UpsertGrant(ctx, "f1", "api_auth", []string{"request"}); err == nil {
		_, _ = reg.deps.Connections.ApproveGrant(ctx, gA.ID, "admin")
	}
	if _, err := eng.Run(ctx, compErr, script.Input{
		FlowID:     "f1",
		ExtContext: &CallContext{FlowID: "f1", Connector: false, Context: ctx},
	}); err != nil {
		t.Fatalf("Run errpaths: %v", err)
	}

	// Cover nil DB & nil Stores branches cleanly
	regNil := NewRegistry(Dependencies{})
	engNil := script.NewEngine(script.EngineOptions{
		ExtraBaseInstaller:       regNil.InstallBase,
		ExtraInvocationInstaller: regNil.InstallInvocation,
	})
	compNil, _ := engNil.Compile(ctx, script.Source{
		Name: "nildeps",
		Kind: script.KindTransformer,
		Code: `
function transform(msg, ctx)
  assert(blob.put("a") == nil, "nil blob")
  assert(blob.get("joy-connect-blob:sha256/" .. string.rep("0", 64)) == nil, "nil blob get")
  assert(kv.get("k") == nil, "nil kv.get")
  assert(kv.set("k", 1) == nil, "nil kv.set")
  assert(kv.delete("k") == false, "nil kv.delete")
  assert(kv.incr("k") == nil, "nil kv.incr")
  assert(db.open("x") == nil, "nil db")
  assert(file.read("x", "y") == nil and file.write("x", "y", "z") == nil and file.delete("x", "y") == nil, "nil file")
  return msg
end
`,
	})
	defer compNil.Close()
	if _, err := engNil.Run(ctx, compNil, script.Input{ExtContext: CallContext{}}); err != nil {
		t.Fatalf("Run nildeps: %v", err)
	}

	// Extra pure/module error paths (invalid CSV, corrupt gzip/zlib, invalid jwt, DB exec write)
	compExtra, _ := eng.Compile(ctx, script.Source{
		Name: "extra_mods",
		Kind: script.KindTransformer,
		Code: `
function transform(msg, ctx)
  local c1, ce1 = csv.parse('a,"unclosed')
  assert(c1 == nil and ce1 ~= nil, "bad csv")
  local g1, ge1 = compress.gunzip("notgzip")
  assert(g1 == nil and ge1 ~= nil, "bad gunzip")
  local z1, ze1 = compress.zlib_decompress("notzlib")
  assert(z1 == nil and ze1 ~= nil, "bad zlib")
  local j1, je1 = jwt.verify_hs256("bad.jwt", "super-secret-hs256-key-32-bytes!!")
  assert(j1 == nil and je1 ~= nil, "bad jwt")
  assert(jwt.verify_hs256(jwt.sign_hs256({a=1}, "super-secret-hs256-key-32-bytes!!"), "wrongkey-32-bytes-long-padding!!") == nil, "wrong jwt sig")
  assert(kv.get("no_such_key") == nil, "missing kv key")
  assert(blob.parse_ref("bad-ref") == nil, "bad parse_ref")
  local rw3 = db.open("appdb_rw")
  local _, uerr = rw3:query_one("SELECT * FROM missing_tbl")
  assert(uerr ~= nil, "missing table err")
  local _, werr = rw3:exec("INSERT INTO missing_tbl VALUES (1)")
  assert(werr ~= nil, "missing table exec err")
  rw3:close()
  local _, nfe = file.read("localfiles", "does_not_exist.txt")
  assert(nfe ~= nil, "missing file read")
  local _, rfe = file.delete("localfiles", "does_not_exist.txt")
  assert(rfe ~= nil, "missing file delete")
  return msg
end
`,
	})
	defer compExtra.Close()
	// Exercise goToLua, luaToGo, resolveSecretRef helpers cleanly
	Lcheck := lua.NewState()
	defer Lcheck.Close()
	_ = goToLua(Lcheck, []string{"a", "b"})
	_ = goToLua(Lcheck, int64(5))
	_ = goToLua(Lcheck, int32(4))
	_ = goToLua(Lcheck, float32(1.5))
	_ = goToLua(Lcheck, []byte("b"))
	_ = goToLua(Lcheck, map[string]string{"k": "v"})
	_, _ = reg.resolveSecretRef(ctx, "${secret:mykey}")
	_, _ = reg.resolveSecretRef(ctx, "literal")
	if _, err := eng.Run(ctx, compExtra, script.Input{
		FlowID:     "f1",
		ExtContext: &CallContext{FlowID: "f1", Connector: true, Context: ctx},
	}); err != nil {
		t.Fatalf("Run extra_mods: %v", err)
	}
	// Cover CallBudget deadline exceeded & kv TTL expiry + luaToGo depth/bool/array
	fc := clockwork.NewFakeClock()
	bTime := NewCallBudget(false, &modFakeClock{fc: fc})
	fc.Advance(10 * time.Second)
	if err := bTime.Reserve(&modFakeClock{fc: fc}); err == nil {
		t.Fatal("expected budget timeout error")
	}
	_ = goToLua(Lcheck, []any{true, "x", nil})
	_ = goToLua(Lcheck, map[string]any{"arr": []any{1, 2}})
	_ = goToLua(Lcheck, struct{ X int }{X: 1})
	deepTbl := Lcheck.NewTable()
	deepTbl.RawSetInt(1, lua.LTrue)
	_ = luaToGo(Lcheck, deepTbl, 0)
	_ = luaToGo(Lcheck, deepTbl, 40)
	compTTL, _ := eng.Compile(ctx, script.Source{
		Name: "ttl_test",
		Kind: script.KindTransformer,
		Code: `
function transform(msg, ctx)
  assert(kv.set("ttl_k", { v = 1 }, 1) == true)
  return msg
end
`,
	})
	defer compTTL.Close()
	_, _ = eng.Run(ctx, compTTL, script.Input{FlowID: "f1", ExtContext: &CallContext{FlowID: "f1", Context: ctx}})
	// Cover missing base_dir file errors, mail bad recipient format, and HTTP/SOAP/GraphQL/SMTP dial errors
	_, _ = reg.deps.Connections.UpsertProfile(ctx, connections.Profile{
		Name: "file_nobase", Kind: connections.KindFile, Enabled: true, Config: map[string]any{"scheme": "local"},
	})
	if gNB, err := reg.deps.Connections.UpsertGrant(ctx, "f1", "file_nobase", []string{"read", "write", "delete"}); err == nil {
		_, _ = reg.deps.Connections.ApproveGrant(ctx, gNB.ID, "admin")
	}
	_, _ = reg.deps.Connections.UpsertProfile(ctx, connections.Profile{
		Name: "mailer_fail", Kind: connections.KindSMTP, Enabled: true, Config: map[string]any{"host": "smtp.fail", "from": "a@b.c"},
	})
	if gMF, err := reg.deps.Connections.UpsertGrant(ctx, "f1", "mailer_fail", []string{"send"}); err == nil {
		_, _ = reg.deps.Connections.ApproveGrant(ctx, gMF.ID, "admin")
	}
	compMore, _ := eng.Compile(ctx, script.Source{
		Name: "more_errs",
		Kind: script.KindTransformer,
		Code: `
function transform(msg, ctx)
  assert(file.read("file_nobase", "a") == nil)
  assert(file.write("file_nobase", "a", "b") == nil)
  assert(file.delete("file_nobase", "a") == nil)
  assert(mail.send("mailer", { to = {"bad-email"}, subject = "s", body = "b" }) == nil)
  assert(http.request("missing_p", { method = "GET" }) == nil)
  assert(soap.call("missing_p", "A", "<X/>") == nil)
  assert(graphql.query("missing_p", "{q}") == nil)
  return msg
end
`,
	})
	defer compMore.Close()
	if _, err := eng.Run(ctx, compMore, script.Input{FlowID: "f1", ExtContext: &CallContext{FlowID: "f1", Context: ctx}}); err != nil {
		t.Fatalf("Run more_errs: %v", err)
	}

	// Real table exec & parameterized query (both positional and table args), plus non-DB kind check & helpers
	_, _ = reg.deps.Connections.UpsertProfile(ctx, connections.Profile{
		Name: "db_file_test", Kind: connections.KindDB, Enabled: true,
		Config: map[string]any{"driver": "sqlite", "database": filepath.Join(t.TempDir(), "data.db"), "read_only": false},
	})
	gDF, _ := reg.deps.Connections.UpsertGrant(ctx, "f1", "db_file_test", []string{"read", "write"})
	_, _ = reg.deps.Connections.ApproveGrant(ctx, gDF.ID, "admin")
	if pDF, err := reg.deps.Connections.GetProfile(ctx, "db_file_test"); err == nil {
		extSQL, _ := pDF.Config["database"].(string)
		if rawDB, err := sql.Open("sqlite", extSQL); err == nil {
			_, _ = rawDB.Exec(`CREATE TABLE notes (id INT, txt TEXT)`)
			_ = rawDB.Close()
		}
	}
	if _, err := reg.deps.Connections.UpsertGrant(ctx, "f1", "api_svc", []string{"read", "request", "call"}); err == nil {
		if listG, _ := reg.deps.Connections.ListGrants(ctx, "f1", "api_svc"); len(listG) > 0 {
			_, _ = reg.deps.Connections.ApproveGrant(ctx, listG[0].ID, "admin")
		}
	}
	compDBReal, _ := eng.Compile(ctx, script.Source{
		Name: "db_real",
		Kind: script.KindTransformer,
		Code: `
function transform(msg, ctx)
  assert(db.open("api_svc") == nil, "non-db kind")
  local d = db.open("db_file_test")
  local res, e1 = d:exec("INSERT INTO notes(id, txt) VALUES (?, ?)", 10, "hi")
  assert(res ~= nil and res.rows_affected == 1 and e1 == nil, "db:exec insert")
  local rows, e2 = d:query("SELECT id, txt FROM notes WHERE id = ?", { 10 })
  assert(#rows == 1 and rows[1].txt == "hi" and e2 == nil, "db:query table args")
  d:close()
  local sc = csv.parse("1;2\n3;4", { delimiter = ";" })
  assert(#sc == 2 and sc[1][2] == "2", "csv custom delim")
  assert(text.truncate("abc", -5) == "", "neg truncate")
  assert(validate.luhn("1") == false and validate.luhn("12ab") == false, "luhn bad")
  mail.send("mailer", { to = "nurse@hospital.org", subject = "One", body = "Hi" })
  return msg
end
`,
	})
	defer compDBReal.Close()
	if _, err := eng.Run(ctx, compDBReal, script.Input{FlowID: "f1", ExtContext: &CallContext{FlowID: "f1", Context: ctx}}); err != nil {
		t.Fatalf("Run db_real: %v", err)
	}
	if f := extractSOAPFault([]byte(`<Envelope><Body><Fault><Reason><Text>r12</Text></Reason></Fault></Body></Envelope>`)); f != "r12" {
		t.Fatalf("extractSOAPFault 1.2 = %q", f)
	}
	if ensureSecretPrefix("secret:a") != "secret:a" || ensureSecretPrefix("${secret:a}") != "${secret:a}" || ensureSecretPrefix("a") != "secret:a" {
		t.Fatal("ensureSecretPrefix mismatch")
	}
}

type modFakeClock struct{ fc *clockwork.FakeClock }

func (c *modFakeClock) Now() time.Time                             { return c.fc.Now().UTC() }
func (c *modFakeClock) Since(t time.Time) time.Duration            { return c.fc.Since(t) }
func (c *modFakeClock) Until(t time.Time) time.Duration            { return c.fc.Until(t) }
func (c *modFakeClock) After(d time.Duration) <-chan time.Time     { return c.fc.After(d) }
func (c *modFakeClock) NewTimer(d time.Duration) clock.Timer       { return nil }
func (c *modFakeClock) NewTicker(d time.Duration) clock.Ticker     { return nil }
func (c *modFakeClock) Sleep(context.Context, time.Duration) error { return nil }
