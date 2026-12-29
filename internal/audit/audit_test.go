// SPDX-License-Identifier: MPL-2.0

package audit

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type spyForwarder struct {
	mu      sync.Mutex
	records []Record
	anchors []HeadAnchor
}

func (f *spyForwarder) Forward(_ context.Context, rec Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records = append(f.records, rec)
	return nil
}

func (f *spyForwarder) AnchorHead(_ context.Context, anchor HeadAnchor) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.anchors = append(f.anchors, anchor)
	return nil
}

func openRawAuditDB(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	params := url.Values{}
	params.Add("_pragma", "busy_timeout(5000)")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?"+params.Encode())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestAuditChainSyncAsyncRecoveryExportAndCanaries(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "audit.db")
	fc := clock.NewFake(time.Unix(1700000000, 0))
	fwd := &spyForwarder{}

	st, err := Open(ctx, Options{
		DBPath:     dbPath,
		Durability: sqlite.DurabilityFull,
		Clock:      fc,
		Forwarder:  fwd,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	const canary = "SECRET_PHI_CANARY_DO_NOT_RECORD"

	r1, err := st.RecordSync(ctx, NewAuthEvent("user", "u1", "alice", "127.0.0.1", "req-1", "auth.login", OutcomeSuccess, map[string]any{
		"password": canary,
		"method":   "local",
	}))
	if err != nil || r1.ID != 1 {
		t.Fatalf("RecordSync 1 = (%+v, %v)", r1, err)
	}
	if strings.Contains(r1.DetailJSON, canary) || !strings.Contains(r1.DetailJSON, logging.RedactedValue) {
		t.Fatalf("detail_json did not redact secret canary: %s", r1.DetailJSON)
	}

	fc.Advance(time.Second)
	if _, err := st.RecordSync(ctx, NewPHIAccessEvent("user", "u2", "bob", "10.0.0.2", "req-2", "message.view", "flow-1", "msg-9", "chart review", OutcomeSuccess, map[string]any{
		"raw_payload": canary,
	})); err != nil {
		t.Fatal(err)
	}

	fc.Advance(time.Second)
	if err := st.RecordAsync(NewFlowEvent("user", "u1", "alice", "127.0.0.1", "req-3", "flow.deploy", "flow-1", OutcomeSuccess, nil)); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAsync(NewAuthzDeniedEvent("user", "u3", "carol", "127.0.0.1", "req-4", "flow", "flow-1", "flow-1", "flow:delete")); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAsync(NewSecretEvent("user", "u1", "alice", "127.0.0.1", "req-5", "secret.put", "smb_pw", OutcomeSuccess)); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAsync(NewUserRoleEvent("user", "u1", "alice", "127.0.0.1", "req-6", "role.bind", "user", "u2", OutcomeSuccess, nil)); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAsync(NewAuditExportEvent("user", "u4", "aud", "127.0.0.1", "req-7", "audit.export", OutcomeSuccess, nil)); err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(ctx); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	// Verify chain and anchor
	rep, err := st.Verify(ctx, 0, nil)
	if err != nil || !rep.Valid || rep.VerifiedEvents != 7 {
		t.Fatalf("Verify = (%+v, %v)", rep, err)
	}

	anchor, err := st.AnchorDailyHead(ctx)
	if err != nil || anchor.LastID != 7 {
		t.Fatalf("AnchorDailyHead = (%+v, %v)", anchor, err)
	}

	// Query and Export NDJSON + CSV
	filtered, err := st.Query(ctx, QueryFilter{FlowID: "flow-1"})
	if err != nil || len(filtered) != 3 {
		t.Fatalf("Query(flow-1) = (%d, %v)", len(filtered), err)
	}
	byActorDesc, err := st.Query(ctx, QueryFilter{
		ActorID:     "u1",
		Actions:     []string{"flow.deploy", "secret.put"},
		NewestFirst: true,
	})
	if err != nil || len(byActorDesc) != 2 || byActorDesc[0].ID < byActorDesc[1].ID {
		t.Fatalf("Query(actor+actions+desc) = (%+v, %v)", byActorDesc, err)
	}

	// Count, Offset, SortBy/SortDir, invalid sort params, and Search escaping
	totalAll, err := st.Count(ctx, QueryFilter{})
	if err != nil || totalAll != 7 {
		t.Fatalf("Count(all) = (%d, %v), want 7", totalAll, err)
	}
	paged, err := st.Query(ctx, QueryFilter{SortBy: "ts_ns", SortDir: "desc", Limit: 2, Offset: 1})
	if err != nil || len(paged) != 2 || paged[0].ID != 6 || paged[1].ID != 5 {
		t.Fatalf("Query(ts_ns desc offset=1 limit=2) = (%+v, %v)", paged, err)
	}
	byActorAsc, err := st.Query(ctx, QueryFilter{SortBy: "actor_name", SortDir: "asc", Limit: 2})
	if err != nil || len(byActorAsc) != 2 || byActorAsc[0].ActorName != "alice" {
		t.Fatalf("Query(actor_name asc) = (%+v, %v)", byActorAsc, err)
	}
	byActionAsc, err := st.Query(ctx, QueryFilter{SortBy: "action", SortDir: "asc", Limit: 1})
	if err != nil || len(byActionAsc) != 1 || byActionAsc[0].Action != "audit.export" {
		t.Fatalf("Query(action asc) = (%+v, %v)", byActionAsc, err)
	}
	byOutcome, err := st.Query(ctx, QueryFilter{SortBy: "outcome", SortDir: "asc", Limit: 1})
	if err != nil || len(byOutcome) != 1 || byOutcome[0].Outcome != OutcomeDenied {
		t.Fatalf("Query(outcome asc) = (%+v, %v)", byOutcome, err)
	}
	searchHit, err := st.Query(ctx, QueryFilter{Search: "smb_pw"})
	if err != nil || len(searchHit) != 1 || searchHit[0].Action != "secret.put" {
		t.Fatalf("Query(search smb_pw) = (%+v, %v)", searchHit, err)
	}
	// Literal '%' and '_' must not act as SQL wildcards.
	searchWild, err := st.Query(ctx, QueryFilter{Search: "smb%pw"})
	if err != nil || len(searchWild) != 0 {
		t.Fatalf("Query(search literal %%) = (%+v, %v), want 0", searchWild, err)
	}
	if _, err := st.Query(ctx, QueryFilter{SortBy: "drop table"}); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected invalid_sort_by 400, got %v", err)
	}
	if _, err := st.Query(ctx, QueryFilter{SortDir: "sideways"}); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected invalid_sort_dir 400, got %v", err)
	}
	var ndjsonBuf, csvBuf bytes.Buffer
	if n, err := st.Export(ctx, QueryFilter{}, FormatNDJSON, &ndjsonBuf); err != nil || n != 7 {
		t.Fatalf("Export NDJSON = (%d, %v)", n, err)
	}
	if strings.Contains(ndjsonBuf.String(), canary) {
		t.Fatal("canary leaked into NDJSON export")
	}
	if n, err := st.Export(ctx, QueryFilter{}, FormatCSV, &csvBuf); err != nil || n != 7 {
		t.Fatalf("Export CSV = (%d, %v)", n, err)
	}

	// Crash recovery: close and reopen, then append event 8 and verify continuity.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Fail-closed check: closed audit store returns KindBusy (503).
	if _, err := st.RecordSync(ctx, NewSecretEvent("user", "u1", "alice", "", "", "secret.get", "x", OutcomeSuccess)); !errs.HasKind(err, errs.KindBusy) {
		t.Fatalf("expected KindBusy on closed audit store, got %v", err)
	}

	st2, err := Open(ctx, Options{DBPath: dbPath, Durability: sqlite.DurabilityFull, Clock: fc})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })

	fc.Advance(time.Second)
	r8, err := st2.RecordSync(ctx, NewSecretEvent("user", "u1", "alice", "", "req-8", "secret.delete", "smb_pw", OutcomeSuccess))
	if err != nil || r8.ID != 8 {
		t.Fatalf("RecordSync after reopen = (%+v, %v)", r8, err)
	}
	rep2, err := st2.Verify(ctx, 0, &anchor)
	if err != nil || !rep2.Valid || rep2.VerifiedEvents != 8 {
		t.Fatalf("Verify after reopen with anchor = (%+v, %v)", rep2, err)
	}
}

func TestAuditAppendOnlyTriggersTamperAndRetentionCheckpoint(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "tamper.db")
	fc := clock.NewFake(time.Unix(1700000000, 0))

	st, err := Open(ctx, Options{DBPath: dbPath, Durability: sqlite.DurabilityFull, Clock: fc})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ {
		if _, err := st.RecordSync(ctx, NewSecretEvent("user", "u1", "alice", "", "", "secret.put", "s", OutcomeSuccess)); err != nil {
			t.Fatal(err)
		}
		fc.Advance(time.Hour)
	}

	// Retention prune of first 3 hours -> checkpoint up to id 3.
	cutoff := time.Unix(1700000000, 0).Add(2*time.Hour + 30*time.Minute).UnixNano()
	deleted, cp, err := st.PruneBefore(ctx, cutoff)
	if err != nil || deleted != 3 || cp == nil || cp.UpToEventID != 3 {
		t.Fatalf("PruneBefore = (%d, %+v, %v)", deleted, cp, err)
	}
	rep, err := st.Verify(ctx, 0, nil)
	if err != nil || !rep.Valid || rep.VerifiedEvents != 3 {
		t.Fatalf("Verify after prune = (%+v, %v)", rep, err)
	}
	// RecordSync after partial prune triggers loadChainHeadTx with existing audit_events row.
	if _, err := st.RecordSync(ctx, NewSecretEvent("user", "u1", "alice", "", "", "secret.put", "s2", OutcomeSuccess)); err != nil {
		t.Fatal(err)
	}
	// Verify with anchor pointing to non-tip row 5 (mismatch vs match)
	badNonTip := HeadAnchor{LastID: 5, LastHash: []byte("wrong")}
	if r, err := st.Verify(ctx, 0, &badNonTip); err != nil || r.Valid {
		t.Fatalf("expected non-tip anchor mismatch, got (%+v, %v)", r, err)
	}

	// Verify from explicit ID 5
	repFrom5, err := st.Verify(ctx, 5, nil)
	if err != nil || !repFrom5.Valid || repFrom5.VerifiedEvents != 3 {
		t.Fatalf("Verify from 5 = (%+v, %v)", repFrom5, err)
	}

	anchor := HeadAnchor{LastID: repFrom5.LastID, LastHash: repFrom5.LastHash}
	_ = st.Close()

	// Append-only triggers block UPDATE and DELETE.
	rawDB := openRawAuditDB(t, dbPath)
	if _, err := rawDB.Exec("UPDATE audit_events SET action = 'tampered' WHERE id = 5"); err == nil {
		t.Fatal("expected UPDATE trigger to abort")
	}
	if _, err := rawDB.Exec("DELETE FROM audit_events WHERE id = 5"); err == nil {
		t.Fatal("expected DELETE trigger to abort")
	}

	// Simulate offline SQLite tampering by dropping triggers (as an attacker with file access would).
	if _, err := rawDB.Exec("DROP TRIGGER trg_audit_no_update; DROP TRIGGER trg_audit_no_delete;"); err != nil {
		t.Fatal(err)
	}

	// Case 1: Tail truncation detected via anchor
	if _, err := rawDB.Exec("DELETE FROM audit_events WHERE id = 7"); err != nil {
		t.Fatal(err)
	}
	stTrunc, err := Open(ctx, Options{DBPath: dbPath, Clock: fc})
	if err != nil {
		t.Fatal(err)
	}
	repTrunc, err := stTrunc.Verify(ctx, 0, &anchor)
	if err != nil || repTrunc.Valid {
		t.Fatalf("expected truncation failure against anchor, got (%+v, %v)", repTrunc, err)
	}
	_ = stTrunc.Close()

	// Case 2: Field tampering on row 5 detected without anchor
	if _, err := rawDB.Exec("UPDATE audit_events SET action = 'evil' WHERE id = 5"); err != nil {
		t.Fatal(err)
	}
	stTamper, err := Open(ctx, Options{DBPath: dbPath, Clock: fc})
	if err != nil {
		t.Fatal(err)
	}
	repTamper, err := stTamper.Verify(ctx, 0, nil)
	if err != nil || repTamper.Valid {
		t.Fatalf("expected hash mismatch failure, got (%+v, %v)", repTamper, err)
	}
	_ = stTamper.Close()

	// Case 3: Middle-row deletion (gap) detected
	if _, err := rawDB.Exec("DELETE FROM audit_events WHERE id = 4"); err != nil {
		t.Fatal(err)
	}
	stGap, err := Open(ctx, Options{DBPath: dbPath, Clock: fc})
	if err != nil {
		t.Fatal(err)
	}
	repGap, err := stGap.Verify(ctx, 0, nil)
	if err != nil || repGap.Valid {
		t.Fatalf("expected missing id failure, got (%+v, %v)", repGap, err)
	}
	_ = stGap.Close()
}

func TestAuditValidationAndJSON(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "val.db")
	st, err := Open(ctx, Options{DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if _, err := st.RecordSync(ctx, Event{}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for empty event, got %v", err)
	}
	if _, err := st.Export(ctx, QueryFilter{}, "xml", &bytes.Buffer{}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for xml export, got %v", err)
	}
	rec, err := st.RecordSync(ctx, NewAuthEvent("user", "u1", "a", "", "", "login", OutcomeSuccess, map[string]any{"nested": map[string]any{"token": "abc"}}))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(rec.DetailJSON), &m); err != nil {
		t.Fatal(err)
	}
	if m["nested"].(map[string]any)["token"] != logging.RedactedValue {
		t.Fatalf("expected nested token redacted, got %v", m)
	}

	// Additional validation, query filter, verify, and async buffer tests
	if _, err := Open(ctx, Options{DBPath: ""}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty DBPath error, got %v", err)
	}
	for _, badEv := range []Event{
		{ActorType: "user", ActorID: "u1", TargetType: "t", Outcome: OutcomeSuccess},
		{Action: "a", TargetType: "t", Outcome: OutcomeSuccess},
		{Action: "a", ActorType: "user", ActorID: "u1", Outcome: OutcomeSuccess},
		{Action: "a", ActorType: "user", ActorID: "u1", TargetType: "t", Outcome: "bad"},
	} {
		if _, err := st.RecordSync(ctx, badEv); !errs.HasKind(err, errs.KindValidation) {
			t.Errorf("expected validation error for %+v, got %v", badEv, err)
		}
		if err := st.RecordAsync(badEv); !errs.HasKind(err, errs.KindValidation) {
			t.Errorf("expected async validation error for %+v, got %v", badEv, err)
		}
	}

	recs, err := st.Query(ctx, QueryFilter{FromNs: 1, ToNs: rec.TsNs + 1, Action: "login", Limit: 10})
	if err != nil || len(recs) != 1 {
		t.Fatalf("Query filtered = (%d, %v)", len(recs), err)
	}
	repBadFrom, err := st.Verify(ctx, 99, nil)
	if err != nil || repBadFrom.Valid {
		t.Fatalf("expected invalid report for missing predecessor 98, got (%+v, %v)", repBadFrom, err)
	}
	badAnchor := HeadAnchor{LastID: 1, LastHash: []byte("wronghash")}
	repBadAnchor, err := st.Verify(ctx, 0, &badAnchor)
	if err != nil || repBadAnchor.Valid {
		t.Fatalf("expected invalid report for anchor mismatch, got (%+v, %v)", repBadAnchor, err)
	}
	if del, cp, err := st.PruneBefore(ctx, 1); err != nil || del != 0 || cp != nil {
		t.Fatalf("PruneBefore(1) = (%d, %+v, %v)", del, cp, err)
	}

	// Prune ALL remaining events, verify checkpoint head recovery while audit_events is empty,
	// then append a new event and verify from cp.UpToEventID+1.
	allCutoff := time.Now().Add(48 * time.Hour).UnixNano()
	delAll, cpAll, err := st.PruneBefore(ctx, allCutoff)
	if err != nil || delAll == 0 || cpAll == nil {
		t.Fatalf("PruneBefore(all) = (%d, %+v, %v)", delAll, cpAll, err)
	}
	if repCPOnly, err := st.Verify(ctx, cpAll.UpToEventID+1, nil); err != nil || !repCPOnly.Valid || repCPOnly.VerifiedEvents != 0 {
		t.Fatalf("Verify empty after checkpoint = (%+v, %v)", repCPOnly, err)
	}
	rNext, err := st.RecordSync(ctx, NewSecretEvent("user", "u1", "a", "", "", "secret.put", "after_prune", OutcomeSuccess))
	if err != nil || rNext.ID != cpAll.UpToEventID+1 {
		t.Fatalf("RecordSync after full prune = (%+v, %v), want id %d", rNext, err, cpAll.UpToEventID+1)
	}
	repFromCP, err := st.Verify(ctx, cpAll.UpToEventID+1, nil)
	if err != nil || !repFromCP.Valid || repFromCP.VerifiedEvents != 1 {
		t.Fatalf("Verify from checkpoint = (%+v, %v)", repFromCP, err)
	}

	// Ticker-driven async flush + Forwarder error on AnchorDailyHead.
	errFwd := &failingForwarder{}
	stErrFwd, err := Open(ctx, Options{
		DBPath:             filepath.Join(t.TempDir(), "fwd.db"),
		AsyncBuffer:        2,
		AsyncBatchSize:     10,
		AsyncFlushInterval: 5 * time.Millisecond,
		Forwarder:          errFwd,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stErrFwd.Close() })
	if err := stErrFwd.RecordAsync(NewSecretEvent("user", "u1", "a", "", "", "secret.get", "x", OutcomeSuccess)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)
	if _, err := stErrFwd.AnchorDailyHead(ctx); err == nil {
		t.Fatal("expected AnchorDailyHead error when forwarder fails")
	}

	// Cancelled Flush and closed-store behaviors
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := stErrFwd.Flush(cctx); err == nil {
		t.Fatal("expected Flush error for cancelled context")
	}
	_ = stErrFwd.Close()
	if err := stErrFwd.Flush(ctx); err != nil {
		t.Fatalf("Flush after Close = %v, want nil", err)
	}
	if err := stErrFwd.RecordAsync(NewSecretEvent("user", "u1", "a", "", "", "secret.get", "x", OutcomeSuccess)); !errs.HasKind(err, errs.KindBusy) {
		t.Fatalf("expected KindBusy on RecordAsync after Close, got %v", err)
	}
	if _, err := stErrFwd.Query(ctx, QueryFilter{}); err == nil {
		t.Fatal("expected Query error on closed audit DB")
	}
	if _, err := stErrFwd.Export(ctx, QueryFilter{}, FormatNDJSON, &bytes.Buffer{}); err == nil {
		t.Fatal("expected Export error on closed audit DB")
	}

	// Exercise async batch-size flush, queue-full backpressure, RecordSync DB failure, and sanitizeDetailJSON unmarshalable field.
	stBatch, err := Open(ctx, Options{
		DBPath:             filepath.Join(t.TempDir(), "batch.db"),
		AsyncBuffer:        1,
		AsyncBatchSize:     2,
		AsyncFlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stBatch.Close() })

	// Fill writer with a blocking unit so asyncLoop blocks on commitBatch and asyncCh fills up.
	blockCh := make(chan struct{})
	inTx := make(chan struct{})
	doneBlock := make(chan struct{})
	go func() {
		defer close(doneBlock)
		_ = stBatch.db.Submit(ctx, sqlite.Unit{
			Flow: "_audit",
			Fn: func(context.Context, *sql.Tx) error {
				close(inTx)
				<-blockCh
				return nil
			},
		})
	}()
	<-inTx

	// RecordAsync until buffer (size 1) returns audit_queue_full.
	var gotFull bool
	evOK := NewSecretEvent("user", "u1", "a", "", "", "secret.get", "k", OutcomeSuccess)
	for i := 0; i < 20; i++ {
		if err := stBatch.RecordAsync(evOK); errs.HasKind(err, errs.KindBusy) {
			gotFull = true
			break
		}
	}
	close(blockCh)
	<-doneBlock
	if !gotFull {
		t.Log("asyncLoop drained fast enough before buffer filled; continuing")
	}
	if err := stBatch.Flush(ctx); err != nil {
		t.Fatalf("stBatch.Flush: %v", err)
	}

	// Unmarshalable detail falls back safely to "{}"
	recBadDetail, err := stBatch.RecordSync(ctx, NewAuthEvent("user", "u1", "a", "", "", "login", OutcomeSuccess, map[string]any{
		"bad": func() {},
	}))
	if err != nil || recBadDetail.DetailJSON != "{}" {
		t.Fatalf("expected {} for unmarshalable detail, got (%q, %v)", recBadDetail.DetailJSON, err)
	}

	// RecordSync when underlying sqlite DB is closed directly (fails closed with KindBusy)
	_ = stBatch.db.Close()
	if _, err := stBatch.RecordSync(ctx, evOK); !errs.HasKind(err, errs.KindBusy) {
		t.Fatalf("expected KindBusy when underlying DB closed, got %v", err)
	}
	if _, err := stBatch.Verify(ctx, 0, nil); err == nil {
		t.Fatal("expected Verify error on closed DB")
	}
	if _, _, err := stBatch.PruneBefore(ctx, time.Now().UnixNano()); err == nil {
		t.Fatal("expected PruneBefore error on closed DB")
	}
	if _, err := stBatch.AnchorDailyHead(ctx); err == nil {
		t.Fatal("expected AnchorDailyHead error on closed DB")
	}

	// Export failing io.Writer for NDJSON and CSV + OnAsyncError callback
	var asyncErrs int
	var mu sync.Mutex
	stExp, err := Open(ctx, Options{
		DBPath:             filepath.Join(t.TempDir(), "exp.db"),
		AsyncFlushInterval: 5 * time.Millisecond,
		OnAsyncError: func(error) {
			mu.Lock()
			asyncErrs++
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stExp.Close() })
	if _, err := stExp.RecordSync(ctx, evOK); err != nil {
		t.Fatal(err)
	}
	if _, err := stExp.Export(ctx, QueryFilter{}, FormatNDJSON, failingWriter{}); err == nil {
		t.Fatal("expected NDJSON export write error")
	}
	if _, err := stExp.Export(ctx, QueryFilter{}, FormatCSV, failingWriter{}); err == nil {
		t.Fatal("expected CSV export write error")
	}
	_ = stExp.db.Close()
	_ = stExp.RecordAsync(evOK)
	// Trigger Flush error path while async batch commit fails on closed DB.
	if err := stExp.Flush(ctx); err == nil {
		t.Fatal("expected Flush error on closed DB")
	}
	// Enqueue another item for ticker flush() to invoke OnAsyncError.
	_ = stExp.RecordAsync(evOK)
	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	gotAsyncErrs := asyncErrs
	mu.Unlock()
	if gotAsyncErrs == 0 {
		t.Fatal("expected OnAsyncError callback when async commit failed on closed DB")
	}

	// Exercise asyncLoop batch-size flush and Close() drain
	stDrain, err := Open(ctx, Options{
		DBPath:             filepath.Join(t.TempDir(), "drain.db"),
		AsyncBuffer:        16,
		AsyncBatchSize:     2,
		AsyncFlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := stDrain.RecordAsync(evOK); err != nil {
			t.Fatal(err)
		}
	}
	// Allow asyncLoop to hit len(batch) >= s.batchSize before Close drains remaining events.
	time.Sleep(25 * time.Millisecond)
	for i := 0; i < 3; i++ {
		if err := stDrain.RecordAsync(evOK); err != nil {
			t.Fatal(err)
		}
	}
	if err := stDrain.Close(); err != nil {
		t.Fatal(err)
	}

	// Open with directory path fails cleanly; Verify on empty DB returns Valid=true with 0 events.
	if _, err := Open(ctx, Options{DBPath: t.TempDir()}); err == nil {
		t.Fatal("expected Open error on directory path")
	}
	stEmpty, err := Open(ctx, Options{DBPath: filepath.Join(t.TempDir(), "empty.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stEmpty.Close() })
	if rep, err := stEmpty.Verify(ctx, 0, nil); err != nil || !rep.Valid || rep.VerifiedEvents != 0 {
		t.Fatalf("Verify empty = (%+v, %v)", rep, err)
	}
	if del, cp, err := stEmpty.PruneBefore(ctx, time.Now().UnixNano()); err != nil || del != 0 || cp != nil {
		t.Fatalf("PruneBefore empty = (%d, %+v, %v)", del, cp, err)
	}
	if _, err := stEmpty.Export(ctx, QueryFilter{}, FormatCSV, &bytes.Buffer{}); err != nil {
		t.Fatalf("Export empty CSV: %v", err)
	}
	if anc, err := stEmpty.AnchorDailyHead(ctx); err != nil || anc.LastID != 0 {
		t.Fatalf("AnchorDailyHead empty = (%+v, %v)", anc, err)
	}

	// Flush while >= AsyncBatchSize items are queued in asyncCh
	stMultiBatch, err := Open(ctx, Options{
		DBPath:             filepath.Join(t.TempDir(), "multiflush.db"),
		AsyncBuffer:        32,
		AsyncBatchSize:     2,
		AsyncFlushInterval: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stMultiBatch.Close() })
	hold := make(chan struct{})
	held := make(chan struct{})
	doneHold := make(chan struct{})
	go func() {
		defer close(doneHold)
		_ = stMultiBatch.db.Submit(ctx, sqlite.Unit{
			Flow: "_audit",
			Fn: func(context.Context, *sql.Tx) error {
				close(held)
				<-hold
				return nil
			},
		})
	}()
	<-held
	for i := 0; i < 5; i++ {
		if err := stMultiBatch.RecordAsync(evOK); err != nil {
			t.Fatal(err)
		}
	}
	flushDone := make(chan error, 1)
	go func() {
		flushDone <- stMultiBatch.Flush(ctx)
	}()
	time.Sleep(15 * time.Millisecond)
	close(hold)
	<-doneHold
	if err := <-flushDone; err != nil {
		t.Fatalf("multi-batch Flush: %v", err)
	}
	if rep, err := stMultiBatch.Verify(ctx, 0, nil); err != nil || !rep.Valid || rep.VerifiedEvents != 5 {
		t.Fatalf("Verify multi-batch = (%+v, %v)", rep, err)
	}

	// Cancelled RecordSync + Verify(fromID=2) on closed DB
	cctxSync, cancelSync := context.WithCancel(ctx)
	cancelSync()
	if _, err := stMultiBatch.RecordSync(cctxSync, evOK); !errs.HasKind(err, errs.KindBusy) {
		t.Fatalf("expected KindBusy on cancelled RecordSync, got %v", err)
	}
	_ = stMultiBatch.db.Close()
	if _, err := stMultiBatch.Verify(ctx, 2, nil); err == nil {
		t.Fatal("expected Verify(fromID=2) error on closed DB")
	}

	// Backup + CSV/NDJSON Export + invalid Export format
	stBak, err := Open(ctx, Options{DBPath: filepath.Join(t.TempDir(), "src-aud.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stBak.Close() })
	_, _ = stBak.RecordSync(ctx, evOK)
	var csvBuf, ndBuf bytes.Buffer
	if n, err := stBak.Export(ctx, QueryFilter{}, FormatCSV, &csvBuf); err != nil || n != 1 || !strings.Contains(csvBuf.String(), "secret.get") {
		t.Fatalf("Export CSV = (%d, %v)", n, err)
	}
	if n, err := stBak.Export(ctx, QueryFilter{}, FormatNDJSON, &ndBuf); err != nil || n != 1 {
		t.Fatalf("Export NDJSON = (%d, %v)", n, err)
	}
	if _, err := stBak.Export(ctx, QueryFilter{}, ExportFormat("xml"), &ndBuf); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("Export invalid format = %v", err)
	}
	if err := stBak.Backup(ctx, filepath.Join(t.TempDir(), "snap-aud.db")); err != nil {
		t.Fatalf("Backup: %v", err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, sql.ErrConnDone }

type failingForwarder struct{}

func (*failingForwarder) Forward(context.Context, Record) error        { return sql.ErrConnDone }
func (*failingForwarder) AnchorHead(context.Context, HeadAnchor) error { return sql.ErrConnDone }

func BenchmarkAuditAsync(b *testing.B) {
	ctx := context.Background()
	dbPath := filepath.Join(b.TempDir(), "bench-audit.db")
	st, err := Open(ctx, Options{
		DBPath:             dbPath,
		Durability:         sqlite.DurabilityNormal,
		AsyncBuffer:        8192,
		AsyncBatchSize:     256,
		AsyncFlushInterval: 2 * time.Millisecond,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	ev := NewFlowEvent("user", "u1", "alice", "127.0.0.1", "req", "flow.update", "flow-1", OutcomeSuccess, nil)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for {
			err := st.RecordAsync(ev)
			if err == nil {
				break
			}
			time.Sleep(100 * time.Microsecond)
		}
	}
	if err := st.Flush(ctx); err != nil {
		b.Fatal(err)
	}
}
