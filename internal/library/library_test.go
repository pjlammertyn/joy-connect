// SPDX-License-Identifier: MPL-2.0

package library

import (
	"context"
	"database/sql"
	"math"
	"path/filepath"
	"testing"

	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func openLibDB(t *testing.T) *sqlite.Store {
	t.Helper()
	st, err := sqlite.Open(context.Background(), sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "lib.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestStdPacksRunOfflineTests(t *testing.T) {
	ctx := context.Background()
	db := openLibDB(t)
	st, err := NewStore(StoreOptions{DB: db})
	if err != nil {
		t.Fatal(err)
	}

	packs := StdPacks()
	if len(packs) < 3 {
		t.Fatalf("expected >= 3 std packs, got %d", len(packs))
	}
	for _, p := range packs {
		res, err := RunLibraryTests(ctx, st, p.Name, p.Version, nil)
		if err != nil {
			t.Fatalf("RunLibraryTests(%s): %v", p.Name, err)
		}
		if !res.Passed {
			t.Fatalf("std pack %s failed offline test: %s", p.Name, res.Error)
		}
	}
}

func TestLibraryLifecycleGitOpsWhereUsedAndMocks(t *testing.T) {
	ctx := context.Background()
	db := openLibDB(t)
	if _, err := NewStore(StoreOptions{}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for nil db")
	}

	st, err := NewStore(StoreOptions{DB: db, RequireReview: true})
	if err != nil {
		t.Fatal(err)
	}

	// Reject invalid names & writing to std.*
	if _, err := st.SaveDraft(ctx, LibraryVersion{Name: "BadName", Version: "1.0.0", Code: "return {}"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid name error, got %v", err)
	}
	if _, err := st.SaveDraft(ctx, LibraryVersion{Name: "std.hl7util", Version: "1.0.0", Code: "return {}"}); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected std.* reserved permission error, got %v", err)
	}

	lv, err := st.SaveDraft(ctx, LibraryVersion{
		Name:      "acme.patient",
		Version:   "1.0.0",
		Code:      `local M = {}; function M.label(id) return mocks.prefix .. ":" .. id end; return M`,
		TestCode:  `local p = require("acme.patient"); assert(p.label("42") == "MRN:42", "mock label")`,
		Doc:       "Patient helper library",
		CreatedBy: "alice",
	})
	if err != nil || lv.Published {
		t.Fatalf("SaveDraft = (%+v, %v)", lv, err)
	}

	// Update existing draft
	lv, err = st.SaveDraft(ctx, LibraryVersion{
		Name:      "acme.patient",
		Version:   "1.0.0",
		Code:      `local M = {}; function M.label(id) return mocks.prefix .. ":" .. id end; return M`,
		TestCode:  `local p = require("acme.patient"); assert(p.label("42") == "MRN:42", "mock label")`,
		Doc:       "Updated doc",
		CreatedBy: "alice",
	})
	if err != nil || lv.Doc != "Updated doc" {
		t.Fatalf("SaveDraft update = (%+v, %v)", lv, err)
	}

	// Run offline unit test with mocks
	testRes, err := RunLibraryTests(ctx, st, "acme.patient", "1.0.0", map[string]any{"prefix": "MRN"})
	if err != nil || !testRes.Passed {
		t.Fatalf("RunLibraryTests custom = (%+v, %v)", testRes, err)
	}

	// Same-user publish blocked when RequireReview=true; peer approver succeeds
	if _, err := st.Publish(ctx, "acme.patient", "1.0.0", "alice"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected review permission error, got %v", err)
	}
	pub, err := st.Publish(ctx, "acme.patient", "1.0.0", "bob")
	if err != nil || !pub.Published {
		t.Fatalf("Publish = (%+v, %v)", pub, err)
	}
	if _, err := st.GetPublished(ctx, "acme.patient", "1.0.0"); err != nil {
		t.Fatalf("GetPublished: %v", err)
	}

	// Overwriting immutable published version fails with Conflict
	if _, err := st.SaveDraft(ctx, LibraryVersion{Name: "acme.patient", Version: "1.0.0", Code: "return {}"}); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected immutable conflict, got %v", err)
	}

	// WhereUsed detects referencing flow and peer library
	_, _ = st.SaveDraft(ctx, LibraryVersion{
		Name:      "acme.adt",
		Version:   "0.1.0",
		Code:      `local p = require("acme.patient"); return p`,
		CreatedBy: "bob",
	})
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO flows(id, name, definition_json, definition_hash, created_at_ns, updated_at_ns) VALUES ('f1', 'Flow One', '{}', 'h0', 1, 1)`); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx,
				`INSERT INTO flow_revisions(flow_id, revision, definition_json, definition_hash, created_at_ns)
				 VALUES ('f1', 1, '{"libraries":["acme.patient"]}', 'h1', 1)`,
			)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	refs, err := st.WhereUsed(ctx, "acme.patient")
	if err != nil || len(refs) != 2 {
		t.Fatalf("WhereUsed = (%+v, %v), want 2", refs, err)
	}

	// ExportDir + ImportDir into fresh draft version
	expDir := filepath.Join(t.TempDir(), "libraries")
	exported, err := st.ExportDir(ctx, expDir)
	if err != nil || exported < 1 {
		t.Fatalf("ExportDir = (%d, %v)", exported, err)
	}

	// Import into a second store
	db2 := openLibDB(t)
	st2, _ := NewStore(StoreOptions{DB: db2})
	imported, err := st2.ImportDir(ctx, expDir, "git-sync")
	if err != nil || imported < 1 {
		t.Fatalf("ImportDir = (%d, %v)", imported, err)
	}
	got2, err := st2.Get(ctx, "acme.patient", "1.0.0")
	if err != nil || got2.CreatedBy != "git-sync" {
		t.Fatalf("imported library = (%+v, %v)", got2, err)
	}

	if err := st.Delete(ctx, "acme.adt", "0.1.0"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := st.Delete(ctx, "acme.adt", "0.1.0"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound deleting absent lib, got %v", err)
	}
	if err := st.Delete(ctx, "std.hl7util", "1.0.0"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected Forbidden deleting std pack, got %v", err)
	}
	if _, err := st.Publish(ctx, "no.such", "1.0.0", "bob"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound publishing absent lib, got %v", err)
	}
	// Empty version resolves latest published
	if latest, err := st.Get(ctx, "acme.patient", ""); err != nil || latest.Version != "1.0.0" {
		t.Fatalf("Get latest = (%+v, %v)", latest, err)
	}
	// Draft rejects GetPublished
	_, _ = st.SaveDraft(ctx, LibraryVersion{Name: "acme.draft", Version: "0.1.0", Code: "return {}"})
	if _, err := st.GetPublished(ctx, "acme.draft", "0.1.0"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected GetPublished validation on draft, got %v", err)
	}
	// Failing test assertion & missing test code
	_, _ = st.SaveDraft(ctx, LibraryVersion{Name: "acme.fail", Version: "0.1.0", Code: "return {}", TestCode: `assert(false, "boom")`})
	if resFail, err := RunLibraryTests(ctx, st, "acme.fail", "0.1.0", nil); err != nil || resFail.Passed {
		t.Fatalf("expected failed test result, got (%+v, %v)", resFail, err)
	}
	if _, err := st.SaveDraft(ctx, LibraryVersion{Name: "acme.empty", Version: ""}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty version error")
	}
	if _, err := st.SaveDraft(ctx, LibraryVersion{Name: "acme.nocode", Version: "1.0.0"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty code error")
	}
	if _, err := st.WhereUsed(ctx, ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty name WhereUsed error")
	}
	if _, err := st.ImportDir(ctx, filepath.Join(t.TempDir(), "missing"), "a"); err == nil {
		t.Fatal("expected ImportDir error on missing dir")
	}
	if _, err := RunLibraryTests(ctx, nil, "acme.patient", "1.0.0", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected nil store RunLibraryTests error")
	}
	if _, err := RunLibraryTests(ctx, st, "no.such", "1.0.0", nil); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatal("expected not found RunLibraryTests error")
	}
	_, _ = st.SaveDraft(ctx, LibraryVersion{Name: "acme.notest", Version: "1.0.0", Code: "return {}"})
	if resNT, err := RunLibraryTests(ctx, st, "acme.notest", "1.0.0", nil); err != nil || !resNT.Passed {
		t.Fatalf("expected empty TestCode to pass, got (%+v, %v)", resNT, err)
	}
	if _, err := st.Get(ctx, "no.such", ""); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatal("expected Get not found")
	}
	// Cover List with prefix and ValidateName invalid chars
	itemsPfx, err := st.List(ctx, "std.", false)
	if err != nil || len(itemsPfx) < 3 {
		t.Fatalf("List prefix std. = (%d, %v)", len(itemsPfx), err)
	}
	if err := ValidateName("", true); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected ValidateName empty error")
	}
}

func TestDeleteAll(t *testing.T) {
	ctx := context.Background()
	db := openLibDB(t)
	st, err := NewStore(StoreOptions{DB: db})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteAll(ctx, "std.hl7util"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected Forbidden deleting std.*, got %v", err)
	}
	if err := st.DeleteAll(ctx, "acme.missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound deleting absent library, got %v", err)
	}
	for _, v := range []string{"1.0.0", "1.1.0"} {
		if _, err := st.SaveDraft(ctx, LibraryVersion{
			Name:    "acme.multi",
			Version: v,
			Code:    `local M = {}; function M.v() return "` + v + `" end; return M`,
		}); err != nil {
			t.Fatalf("SaveDraft %s: %v", v, err)
		}
	}
	if err := st.DeleteAll(ctx, "acme.multi"); err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}
	if _, err := st.Get(ctx, "acme.multi", ""); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected library deleted, got %v", err)
	}
}

func TestJSLibraryLifecycleTestsAndGitOps(t *testing.T) {
	ctx := context.Background()
	db := openLibDB(t)
	st, err := NewStore(StoreOptions{DB: db})
	if err != nil {
		t.Fatal(err)
	}

	// Reject invalid language
	if _, err := st.SaveDraft(ctx, LibraryVersion{
		Name:     "acme.badlang",
		Language: "python",
		Version:  "1.0.0",
		Code:     "def f(): pass",
	}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for invalid language, got %v", err)
	}

	lv, err := st.SaveDraft(ctx, LibraryVersion{
		Name:     "acme.jsfmt",
		Language: "js",
		Version:  "1.0.0",
		Code: `exports.label = function(id) {
  return mocks.prefix + cfg.sep + id;
};`,
		TestCode: `const fmt = require("acme.jsfmt");
assert(fmt.label("42") === "MRN:42", "mock label mismatch");`,
		Doc:       "JS formatter helper",
		CreatedBy: "alice",
	})
	if err != nil || lv.Language != "js" {
		t.Fatalf("SaveDraft js = (%+v, %v)", lv, err)
	}

	got, err := st.Get(ctx, "acme.jsfmt", "1.0.0")
	if err != nil || got.Language != "js" {
		t.Fatalf("Get js = (%+v, %v)", got, err)
	}

	res, err := RunLibraryTests(ctx, st, "acme.jsfmt", "1.0.0", map[string]any{
		"prefix": "MRN",
		"cfg":    map[string]any{"sep": ":"},
	})
	if err != nil || !res.Passed {
		t.Fatalf("RunLibraryTests js = (%+v, %v)", res, err)
	}

	if _, err := st.Publish(ctx, "acme.jsfmt", "1.0.0", "bob"); err != nil {
		t.Fatalf("Publish js: %v", err)
	}

	items, err := st.List(ctx, "acme.jsfmt", false)
	if err != nil || len(items) != 1 || items[0].Language != "js" {
		t.Fatalf("List js = (%+v, %v)", items, err)
	}

	// Failing JS assertion fails test run
	_, _ = st.SaveDraft(ctx, LibraryVersion{
		Name:     "acme.jsfail",
		Language: "js",
		Version:  "1.0.0",
		Code:     "exports.ok = true;",
		TestCode: `assert(false, "js boom");`,
	})
	resFail, err := RunLibraryTests(ctx, st, "acme.jsfail", "1.0.0", nil)
	if err != nil || resFail.Passed {
		t.Fatalf("expected failed JS test, got (%+v, %v)", resFail, err)
	}

	// Failing JS assertion with no args uses default error message
	_, _ = st.SaveDraft(ctx, LibraryVersion{
		Name:     "acme.jsnoarg",
		Language: "js",
		Version:  "1.0.0",
		Code:     "exports.ok = true;",
		TestCode: `assert();`,
	})
	resNoArg, err := RunLibraryTests(ctx, st, "acme.jsnoarg", "1.0.0", nil)
	if err != nil || resNoArg.Passed {
		t.Fatalf("expected failed no-arg JS assert, got (%+v, %v)", resNoArg, err)
	}

	// ExportDir + ImportDir round-trip for JS library uses init.js / lib_test.js
	expDir := filepath.Join(t.TempDir(), "libraries")
	exported, err := st.ExportDir(ctx, expDir)
	if err != nil || exported < 2 {
		t.Fatalf("ExportDir js = (%d, %v)", exported, err)
	}
	db2 := openLibDB(t)
	st2, _ := NewStore(StoreOptions{DB: db2})
	if _, err := st2.ImportDir(ctx, expDir, "git-sync"); err != nil {
		t.Fatalf("ImportDir js: %v", err)
	}
	got2, err := st2.Get(ctx, "acme.jsfmt", "1.0.0")
	if err != nil || got2.Language != "js" || got2.CreatedBy != "git-sync" {
		t.Fatalf("imported js lib = (%+v, %v)", got2, err)
	}
}

func TestRunnerHelpersCoverage(t *testing.T) {
	truthyCases := []struct {
		name string
		in   any
		want bool
	}{
		{"nil", nil, false},
		{"bool_true", true, true},
		{"bool_false", false, false},
		{"int_zero", int(0), false},
		{"int_nonzero", int(1), true},
		{"int64_zero", int64(0), false},
		{"int64_nonzero", int64(7), true},
		{"float_zero", float64(0), false},
		{"float_nan", math.NaN(), false},
		{"float_nonzero", float64(1.5), true},
		{"string_empty", "", false},
		{"string_nonempty", "ok", true},
		{"default_map", map[string]any{}, true},
	}
	for _, tc := range truthyCases {
		if got := isJSTruthy(tc.in); got != tc.want {
			t.Errorf("isJSTruthy(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}

	L := lua.NewState()
	defer L.Close()
	if got := anyToLua(L, nil); got != lua.LNil {
		t.Fatalf("anyToLua(nil) = %v", got)
	}
	if got := anyToLua(L, true); got != lua.LTrue {
		t.Fatalf("anyToLua(true) = %v", got)
	}
	if got := anyToLua(L, int(3)); got != lua.LNumber(3) {
		t.Fatalf("anyToLua(int) = %v", got)
	}
	if got := anyToLua(L, int64(4)); got != lua.LNumber(4) {
		t.Fatalf("anyToLua(int64) = %v", got)
	}
	if got := anyToLua(L, float64(2.5)); got != lua.LNumber(2.5) {
		t.Fatalf("anyToLua(float64) = %v", got)
	}
	if got := anyToLua(L, "abc"); got != lua.LString("abc") {
		t.Fatalf("anyToLua(string) = %v", got)
	}
	arr, ok := anyToLua(L, []any{1, "two"}).(*lua.LTable)
	if !ok || arr.RawGetInt(1) != lua.LNumber(1) || arr.RawGetInt(2) != lua.LString("two") {
		t.Fatalf("anyToLua([]any) unexpected table: %v", arr)
	}
	tbl, ok := anyToLua(L, map[string]any{"k": true}).(*lua.LTable)
	if !ok || tbl.RawGetString("k") != lua.LTrue {
		t.Fatalf("anyToLua(map) unexpected table: %v", tbl)
	}
	if got := anyToLua(L, struct{ X int }{1}); got != lua.LString("{1}") {
		t.Fatalf("anyToLua(struct) = %v", got)
	}
}
