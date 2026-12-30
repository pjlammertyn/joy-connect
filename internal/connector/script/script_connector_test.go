// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func openScriptDB(t *testing.T) *sqlite.Store {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "scriptconn.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO flows(id, name, definition_json, definition_hash, created_at_ns, updated_at_ns) VALUES ('f-src', 'S', '{}', 'h', 1, 1)`,
			)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestScriptSourcePollCheckpointAndDestSend(t *testing.T) {
	ctx := context.Background()
	db := openScriptDB(t)
	if _, err := NewCheckpointStore(nil, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected nil db error")
	}
	cp, err := NewCheckpointStore(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	reg := modules.NewRegistry(modules.Dependencies{DB: db, Clock: clock.Real()})

	src := NewSource("f-src", "src-1", cp, reg)
	pollCode := `
function poll(ctx)
  local since = ctx.cursor.seq or 0
  ctx.emit('{"seq":' .. tostring(since + 1) .. '}', { origin = "poll" })
  ctx.commit({ seq = since + 1 })
end
`
	var payloads []string
	n, err := src.PollOnce(ctx, pollCode, func(_ context.Context, m EmittedMessage) error {
		payloads = append(payloads, string(m.Payload))
		return nil
	})
	if err != nil || n != 1 || payloads[0] != `{"seq":1}` {
		t.Fatalf("PollOnce 1 = (%d, %v, %v)", n, payloads, err)
	}

	// Second poll observes saved cursor seq=1 -> emits seq=2
	n2, err := src.PollOnce(ctx, pollCode, func(_ context.Context, m EmittedMessage) error {
		payloads = append(payloads, string(m.Payload))
		return nil
	})
	if err != nil || n2 != 1 || payloads[1] != `{"seq":2}` {
		t.Fatalf("PollOnce 2 = (%d, %v, %v)", n2, payloads, err)
	}

	// Destination send
	dest := NewDestination("f-src", reg)
	out, err := dest.Send(ctx, `function send(msg, ctx) return { status = "QUEUED", message = "retry later" } end`, []byte("hello"), nil)
	if err != nil || out.Status != "QUEUED" || out.Message != "retry later" {
		t.Fatalf("Destination Send QUEUED = (%+v, %v)", out, err)
	}
	out2, err := dest.Send(ctx, `function send(msg, ctx) return true end`, []byte("hello"), nil)
	if err != nil || out2.Status != "SENT" {
		t.Fatalf("Destination Send true = (%+v, %v)", out2, err)
	}
	outErr, runErr := dest.Send(ctx, `function broken() end`, []byte("hello"), nil)
	if runErr == nil || outErr.Status != "ERROR" {
		t.Fatalf("expected missing send() error, got (%+v, %v)", outErr, runErr)
	}

	// Extra coverage: nil checkpoints, nested cursor map, missing poll() error, compile error
	if _, err := NewSource("f-src", "n1", nil, nil).PollOnce(ctx, "", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected nil checkpoints error")
	}
	if _, err := src.PollOnce(ctx, `function poll(ctx) ctx.commit({ nested = { ok = true, n = 2 }, tag = "v" }) end`, nil); err != nil {
		t.Fatalf("PollOnce nested commit: %v", err)
	}
	if _, err := src.PollOnce(ctx, `function not_poll() end`, nil); err == nil {
		t.Fatal("expected missing poll() error")
	}
	if _, err := src.PollOnce(ctx, `syntax error !!!`, nil); err == nil {
		t.Fatal("expected compile syntax error")
	}
	if out2, err := dest.Send(ctx, `syntax error !!!`, nil, nil); err == nil || out2.Status != "ERROR" {
		t.Fatal("expected dest syntax error")
	}
}

func TestScriptSourceIntervalControlAndDestResponse(t *testing.T) {
	ctx := context.Background()
	db := openScriptDB(t)
	cp, err := NewCheckpointStore(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	reg := modules.NewRegistry(modules.Dependencies{DB: db, Clock: clock.Real()})
	src := NewSource("f-src", "src-interval", cp, reg)

	res, err := src.PollOnceWithMeta(ctx, `
function poll(ctx)
  ctx.set_interval_ms(250)
  ctx.emit("ping")
end`, nil)
	if err != nil {
		t.Fatalf("PollOnceWithMeta set_interval_ms: %v", err)
	}
	if res.Emitted != 1 || res.NextInterval != 250*1e6 {
		t.Fatalf("got %+v, want emitted=1 next=250ms", res)
	}

	res2, err := src.PollOnceWithMeta(ctx, `
function poll(ctx)
  return { interval_ms = 500 }
end`, nil)
	if err != nil {
		t.Fatalf("PollOnceWithMeta return table: %v", err)
	}
	if res2.NextInterval != 500*1e6 {
		t.Fatalf("got %v, want 500ms", res2.NextInterval)
	}

	resLow, err := src.PollOnceWithMeta(ctx, `
function poll(ctx)
  ctx.set_interval_ms(1)
end`, nil)
	if err != nil {
		t.Fatalf("PollOnceWithMeta clamp low: %v", err)
	}
	if resLow.NextInterval != 10*1e6 {
		t.Fatalf("got %v, want clamped 10ms", resLow.NextInterval)
	}

	resHigh, err := src.PollOnceWithMeta(ctx, `
function poll(ctx)
  ctx.set_interval_ms(99999999)
end`, nil)
	if err != nil {
		t.Fatalf("PollOnceWithMeta clamp high: %v", err)
	}
	if resHigh.NextInterval != 3600000*1e6 {
		t.Fatalf("got %v, want clamped 1h", resHigh.NextInterval)
	}

	dest := NewDestination("f-src", reg)
	ackOut, err := dest.Send(ctx, `
function send(msg, ctx)
  return { status = "SENT", message = "ok", response = "MSH|...|ACK\rMSA|AA|1" }
end`, []byte("hello"), nil)
	if err != nil || ackOut.Status != "SENT" || ackOut.Response != "MSH|...|ACK\rMSA|AA|1" {
		t.Fatalf("dest SENT response = (%+v, %v)", ackOut, err)
	}

	nackOut, err := dest.Send(ctx, `
function send(msg, ctx)
  return { status = "ERROR", message = "rejected", ack = "MSH|...|ACK\rMSA|AE|1|boom" }
end`, []byte("hello"), nil)
	if err != nil || nackOut.Status != "ERROR" || nackOut.Response != "MSH|...|ACK\rMSA|AE|1|boom" {
		t.Fatalf("dest ERROR response = (%+v, %v)", nackOut, err)
	}
}

func TestJSScriptSourceAndDestConnectors(t *testing.T) {
	ctx := context.Background()
	db := openScriptDB(t)
	cp, err := NewCheckpointStore(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	reg := modules.NewRegistry(modules.Dependencies{DB: db, Clock: clock.Real()})
	libs := map[string]script.LibrarySource{
		"std.hl7util": {Name: "std.hl7util", Version: "1.0.0", Language: "lua", Code: "local M = {} return M"},
		"acme.prefix": {Name: "acme.prefix", Version: "1.0.0", Language: "js", Code: `exports.wrap = function(s) { return "JS:" + s; };`},
	}

	src := NewSource("f-src", "src-js", cp, reg)
	src.SetLanguage("js")
	src.SetLibraries(libs)
	pollCode := `
function poll(ctx) {
  const p = require("acme.prefix");
  const since = ctx.cursor.seq || 0;
  ctx.emit(p.wrap(String(since + 1)), { origin: "js-poll" });
  ctx.commit({ seq: since + 1 });
  return { interval_ms: 300 };
}
`
	var payloads []string
	res1, err := src.PollOnceWithMeta(ctx, pollCode, func(_ context.Context, m EmittedMessage) error {
		payloads = append(payloads, string(m.Payload))
		return nil
	})
	if err != nil || res1.Emitted != 1 || payloads[0] != "JS:1" || res1.NextInterval != 300*1e6 {
		t.Fatalf("JS PollOnce 1 = (%+v, %v, %v)", res1, payloads, err)
	}
	res2, err := src.PollOnceWithMeta(ctx, pollCode, func(_ context.Context, m EmittedMessage) error {
		payloads = append(payloads, string(m.Payload))
		return nil
	})
	if err != nil || res2.Emitted != 1 || payloads[1] != "JS:2" {
		t.Fatalf("JS PollOnce 2 = (%+v, %v, %v)", res2, payloads, err)
	}

	// Destination send (JS object, string, missing send(), syntax error)
	dest := NewDestination("f-src", reg)
	dest.SetLanguage("js")
	dest.SetLibraries(libs)
	out, err := dest.Send(ctx, `
function send(msg, ctx) {
  const p = require("acme.prefix");
  return { status: "SENT", message: p.wrap("ok"), response: "ACK_JS" };
}
`, []byte("hello"), nil)
	if err != nil || out.Status != "SENT" || out.Message != "JS:ok" || out.Response != "ACK_JS" {
		t.Fatalf("JS Dest SENT = (%+v, %v)", out, err)
	}

	outStr, err := dest.Send(ctx, `function send(msg, ctx) { return "queued"; }`, []byte("hi"), nil)
	if err != nil || outStr.Status != "QUEUED" {
		t.Fatalf("JS Dest string status = (%+v, %v)", outStr, err)
	}

	outErr, runErr := dest.Send(ctx, `function not_send() {}`, []byte("hi"), nil)
	if runErr == nil || outErr.Status != "ERROR" {
		t.Fatalf("expected missing JS send() error, got (%+v, %v)", outErr, runErr)
	}

	outSyn, synErr := dest.Send(ctx, `function (broken`, []byte("hi"), nil)
	if synErr == nil || outSyn.Status != "ERROR" {
		t.Fatalf("expected JS dest syntax error, got (%+v, %v)", outSyn, synErr)
	}
}
