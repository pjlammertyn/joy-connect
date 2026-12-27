// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	scriptpkg "github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestSetSandboxOptionsAndSendReturnForms(t *testing.T) {
	ctx := context.Background()
	db := openScriptDB(t)
	cp, err := NewCheckpointStore(db, nil)
	if err != nil {
		t.Fatal(err)
	}

	dest := NewDestination("f-src", nil)
	dest.SetSandboxOptions("", 32, scriptpkg.Limits{})

	outStr, err := dest.Send(ctx, `function send(msg, ctx) return "queued" end`, []byte("hi"), nil)
	if err != nil || outStr.Status != "QUEUED" {
		t.Fatalf("Send string return = (%+v, %v)", outStr, err)
	}
	outNil, err := dest.Send(ctx, `function send(msg, ctx) return nil end`, []byte("hi"), nil)
	if err != nil || outNil.Status != "SENT" {
		t.Fatalf("Send nil return = (%+v, %v)", outNil, err)
	}

	src := NewSource("f-src", "src-cov", cp, nil)
	src.SetSandboxOptions("", 32, scriptpkg.Limits{})
	emitErr := errors.New("emit failed")
	_, err = src.PollOnce(ctx, `function poll(ctx) ctx.emit("payload", {}) end`, func(context.Context, EmittedMessage) error {
		return emitErr
	})
	if !errors.Is(err, emitErr) {
		t.Fatalf("expected emitErr, got %v", err)
	}
}

func TestGoMapToLuaAllTypes(t *testing.T) {
	L := lua.NewState()
	defer L.Close()

	ch := make(chan int)
	tbl := goMapToLua(L, map[string]any{
		"s":     "hello",
		"f":     float64(1.5),
		"i":     int(7),
		"i64":   int64(99),
		"b":     true,
		"sub":   map[string]any{"k": "v"},
		"slice": []int{1, 2},
		"ch":    ch,
	})
	if tbl.RawGetString("s").String() != "hello" {
		t.Fatalf("unexpected s: %v", tbl.RawGetString("s"))
	}
	if tbl.RawGetString("i") != lua.LNumber(7) {
		t.Fatalf("unexpected i: %v", tbl.RawGetString("i"))
	}
	if tbl.RawGetString("i64") != lua.LNumber(99) {
		t.Fatalf("unexpected i64: %v", tbl.RawGetString("i64"))
	}
	if tbl.RawGetString("slice").String() != "[1,2]" {
		t.Fatalf("unexpected slice: %v", tbl.RawGetString("slice"))
	}
	if tbl.RawGetString("ch").String() == "" {
		t.Fatal("expected non-empty fallback string for channel")
	}
}

func TestCheckpointStoreLoadSaveEdgeCases(t *testing.T) {
	ctx := context.Background()
	db := openScriptDB(t)
	cp, err := NewCheckpointStore(db, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Nil cursor saves as empty object and loads cleanly.
	if err := cp.Save(ctx, "f-src", "n-nil", nil); err != nil {
		t.Fatalf("Save nil cursor: %v", err)
	}
	got, err := cp.Load(ctx, "f-src", "n-nil")
	if err != nil || len(got) != 0 {
		t.Fatalf("Load nil cursor = (%v, %v)", got, err)
	}

	// Unmarshalable cursor returns validation error.
	if err := cp.Save(ctx, "f-src", "n-bad", map[string]any{"ch": make(chan int)}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for unmarshalable cursor, got %v", err)
	}

	// JSON "null" in DB normalizes to empty map.
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed-null",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO script_checkpoints(flow_id, node_id, cursor_json, updated_at_ns) VALUES ('f-src', 'n-null', 'null', 1)`,
			)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	gotNull, err := cp.Load(ctx, "f-src", "n-null")
	if err != nil || gotNull == nil || len(gotNull) != 0 {
		t.Fatalf("Load null json = (%v, %v)", gotNull, err)
	}

	// Corrupt JSON returns internal decode error.
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed-corrupt",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO script_checkpoints(flow_id, node_id, cursor_json, updated_at_ns) VALUES ('f-src', 'n-badjson', '{oops', 1)`,
			)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.Load(ctx, "f-src", "n-badjson"); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected internal error for corrupt json, got %v", err)
	}

	// Closed DB triggers Load error in both CheckpointStore.Load and Source.PollOnce.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := cp.Load(ctx, "f-src", "n-nil"); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected internal error on closed DB, got %v", err)
	}
	if _, err := NewSource("f-src", "n-nil", cp, nil).PollOnce(ctx, `function poll(ctx) end`, nil); err == nil {
		t.Fatal("expected PollOnce error on closed DB")
	}
}
