// SPDX-License-Identifier: MPL-2.0

package search

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/msglog"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type oracleRow struct {
	Hit      Hit
	Payloads map[string][]byte
}

func bruteForceOracle(all []oracleRow, q Query, defs map[string]msglog.FieldDef, tombstones map[int64]map[string]struct{}) []Hit {
	dir := q.Direction
	if dir == "" {
		dir = DirDesc
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 50
	} else if limit > 1000 {
		limit = 1000
	}

	var matched []Hit
	for _, rec := range all {
		h := rec.Hit
		if msglog.IsTombstoned(tombstones, h.MessageID, h.NodeID) {
			continue
		}
		if q.From > 0 && h.TsNs < q.From {
			continue
		}
		if q.To > 0 && h.TsNs >= q.To {
			continue
		}
		if len(q.Status) > 0 && !containsIgnoreCase(q.Status, h.Status) {
			continue
		}
		if len(q.Connector) > 0 && !containsExact(q.Connector, h.NodeID) && !containsExact(q.Connector, h.NodeName) {
			continue
		}
		if len(q.MessageType) > 0 && !containsExact(q.MessageType, h.MessageType) {
			continue
		}
		if !matchPredsWithLogic(q.Preds, q.PredLogic, h.Meta, defs) {
			continue
		}
		if q.Payload != nil {
			raw, ok := rec.Payloads[normalizeStage(q.Payload.Stage)]
			if !ok || !matchPayloadBytes(raw, q.Payload) {
				continue
			}
		}
		matched = append(matched, h)
	}
	slices.SortFunc(matched, func(a, b Hit) int {
		d := compareHit(a, b)
		if dir == DirDesc {
			return -d
		}
		return d
	})
	if len(matched) > limit {
		matched = matched[:limit]
	}
	return matched
}

func TestSearchEquivalenceOraclePruningPaginationAndEncrypted(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "search.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ls, _ := livestore.New(db, clk, idg)
	dataDir := filepath.Join(tmp, "parquet")
	cat, _ := msglog.NewCatalog(db, clk, dataDir)
	codec := msglog.NewParquetCodec()
	flusher, _ := msglog.NewFlusher(db, cat, codec, clk, idg)
	searcher, err := NewSearcher(db, cat, codec, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSearcher(nil, nil, nil, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("NewSearcher(nil) should fail")
	}

	flowID := "flow-oracle"
	// File 1 written BEFORE schema evolves (only mrn, dept)
	_, err = cat.UpsertSchemaFields(ctx, flowID, []msglog.FieldDef{
		{Name: "mrn", Type: msglog.FieldString, Indexed: true, CaseInsens: true, Active: true},
		{Name: "dept", Type: msglog.FieldString, Indexed: true, Active: true},
	})
	if err != nil {
		t.Fatal(err)
	}

	var corpus []oracleRow
	insertMsg := func(mid int64, tsOffset time.Duration, mType, outStatus, mrn, dept, rawPayload string, priority, weight, vip string) {
		clk.Advance(tsOffset)
		recTs := clk.Now().UnixNano()
		if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
			FlowID: flowID, MessageID: mid, SourceNodeID: "in1", ReceivedAtNs: recTs,
			InboundType: "hl7v2", MessageType: mType, RawPayload: []byte(rawPayload), Preset: flows.PresetProduction,
		}); err != nil {
			t.Fatal(err)
		}
		metaStr := map[string]string{"mrn": mrn, "dept": dept}
		if priority != "" {
			metaStr["priority"] = priority
		}
		if weight != "" {
			metaStr["weight"] = weight
		}
		if vip != "" {
			metaStr["vip"] = vip
		}
		if err := ls.CommitFanoutT2(ctx, livestore.FanoutInput{
			FlowID: flowID, MessageID: mid, Preset: flows.PresetProduction,
			Source: livestore.NodeOutcome{
				NodeID: "in1", NodeKind: "input", Status: livestore.StatusTransformed,
				Metadata: metaStr,
			},
			Children: []livestore.NodeOutcome{{
				NodeID: "out1", NodeKind: "output", NodeSeq: 1, Status: outStatus,
				Content:  []livestore.ContentItem{{Stage: livestore.StageSent, DataType: "hl7v2", Payload: []byte("OUT:" + rawPayload)}},
				Metadata: metaStr,
			}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Archive Batch 1 (Messages 1..4) -> old schema (mrn, dept only)
	insertMsg(1, time.Minute, "ADT^A01", livestore.StatusSent, "Alpha1", "CARD", "MSH|CARDIO_ALPHA|PID|Alpha1", "", "", "")
	insertMsg(2, time.Minute, "ADT^A04", livestore.StatusFiltered, "Beta2", "ER", "MSH|EMERGENCY_BETA|PID|Beta2", "", "", "")
	insertMsg(3, time.Minute, "ORM^O01", livestore.StatusSent, "Gamma3", "ONCO", "MSH|ONCOLOGY_GAMMA|PID|Gamma3", "", "", "")
	insertMsg(4, time.Minute, "ADT^A01", livestore.StatusSent, "Tomb4", "RAD", "MSH|RADIOLOGY_TOMB|PID|Tomb4", "", "", "")
	if _, err := flusher.FlushFlow(ctx, flowID, msglog.FlushOptions{Preset: flows.PresetProduction, TrigramStages: []string{"raw"}}); err != nil {
		t.Fatal(err)
	}
	batch1EndTs := clk.Now().UnixNano()

	// Schema Evolution: add priority(int), weight(double), vip(bool) BEFORE Batch 2!
	schema, err := cat.UpsertSchemaFields(ctx, flowID, []msglog.FieldDef{
		{Name: "priority", Type: msglog.FieldInt, Indexed: true, Active: true},
		{Name: "weight", Type: msglog.FieldDouble, Indexed: false, Active: true},
		{Name: "vip", Type: msglog.FieldBool, Indexed: true, Active: true},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Archive Batch 2 (Messages 5..7)
	insertMsg(5, time.Hour, "ADT^A01", livestore.StatusSent, "Delta5", "ICU", "MSH|INTENSIVE_DELTA|PID|Delta5", "10", "72.5", "true")
	insertMsg(6, time.Minute, "ORU^R01", livestore.StatusSent, "Eps6", "SURG", "MSH|SURGERY_EPSILON|PID|Eps6", "20", "81.2", "false")
	insertMsg(7, time.Minute, "ORU^R01", livestore.StatusFiltered, "Zeta7", "NEURO", "MSH|NEUROLOGY_ZETA|PID|Zeta7", "30", "65.0", "true")
	if _, err := flusher.FlushFlow(ctx, flowID, msglog.FlushOptions{Preset: flows.PresetProduction, TrigramStages: []string{"raw"}}); err != nil {
		t.Fatal(err)
	}

	// Live Messages (8..9) left in SQLite live store
	insertMsg(8, time.Minute, "ADT^A01", livestore.StatusSent, "Live8", "CARD", "MSH|LIVE_CARDIO_8|PID|Live8", "40", "90.0", "true")
	insertMsg(9, time.Minute, "ORU^R01", livestore.StatusError, "Live9", "ICU", "MSH|LIVE_ERROR_9|PID|Live9", "50", "55.5", "false")

	// Tombstone message 4
	if err := cat.AddTombstone(ctx, flowID, 4, "", "erased"); err != nil {
		t.Fatal(err)
	}
	tombstones, _ := cat.ListTombstones(ctx, flowID)
	defs := make(map[string]msglog.FieldDef)
	for _, f := range schema.Fields {
		defs[f.Name] = f
	}

	// Read actual timestamps/status/meta cleanly via unfiltered Asc search first for ground-truth row snapshots!
	// Wait: to keep the oracle 100% independent of Search(), load directly from SQLite live + ParquetCodec.Open:
	files, _ := cat.ListActiveFiles(ctx, flowID)
	for _, fi := range files {
		fh, err := codec.Open(fi.AbsPath)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := fh.ReadAllRows(ctx, 0, nil)
		_ = fh.Close()
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			mt := ""
			if r.MessageType != nil {
				mt = *r.MessageType
			}
			corpus = append(corpus, oracleRow{
				Hit: Hit{
					FlowID: flowID, MessageID: r.MessageID, NodeSeq: r.NodeSeq, NodeID: r.NodeID, NodeKind: r.NodeKind,
					NodeName: r.NodeName, TsNs: r.TsNs, CompletedTsNs: r.CompletedTsNs, Status: r.Status, MessageType: mt, Meta: r.Meta,
				},
				Payloads: map[string][]byte{"raw": r.Payloads[0], "sent": r.Payloads[4]},
			})
		}
	}
	liveHits, err := searcher.queryLive(ctx, Query{FlowID: flowID}, defs, nil, []string{"raw", "sent"}, &Stats{})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range liveHits {
		pMap := map[string][]byte{}
		for k, v := range h.Payloads {
			pMap[k] = []byte(v)
		}
		corpus = append(corpus, oracleRow{Hit: h, Payloads: pMap})
	}

	// Run 14+ diverse queries across every predicate & feature and assert EXACT equivalence against bruteForceOracle!
	queries := []struct {
		name  string
		query Query
	}{
		{"all_desc", Query{FlowID: flowID, Direction: DirDesc}},
		{"all_asc", Query{FlowID: flowID, Direction: DirAsc}},
		{"case_insens_eq", Query{FlowID: flowID, Preds: []Pred{{Field: "mrn", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: "alpha1"}}}}}},
		{"in_list", Query{FlowID: flowID, Preds: []Pred{{Field: "dept", Op: OpIn, Values: []msglog.Value{{Type: msglog.FieldString, S: "CARD"}, {Type: msglog.FieldString, S: "ICU"}}}}}},
		{"int_between", Query{FlowID: flowID, Preds: []Pred{{Field: "priority", Op: OpBetween, Values: []msglog.Value{{Type: msglog.FieldInt, I: 15}, {Type: msglog.FieldInt, I: 45}}}}}},
		{"int_lt_gt", Query{FlowID: flowID, Preds: []Pred{{Field: "priority", Op: OpGt, Values: []msglog.Value{{Type: msglog.FieldInt, I: 10}}}, {Field: "priority", Op: OpLe, Values: []msglog.Value{{Type: msglog.FieldInt, I: 30}}}}}},
		{"double_ge", Query{FlowID: flowID, Preds: []Pred{{Field: "weight", Op: OpGe, Values: []msglog.Value{{Type: msglog.FieldDouble, F: 80.0}}}}}},
		{"bool_eq", Query{FlowID: flowID, Preds: []Pred{{Field: "vip", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldBool, I: 0}}}}}},
		{"schema_evolution_is_null", Query{FlowID: flowID, Preds: []Pred{{Field: "priority", Op: OpIsNull}}}},
		{"schema_evolution_not_null", Query{FlowID: flowID, Preds: []Pred{{Field: "priority", Op: OpNotNull}}}},
		{"string_prefix_contains", Query{FlowID: flowID, Preds: []Pred{{Field: "mrn", Op: OpPrefix, Values: []msglog.Value{{Type: msglog.FieldString, S: "del"}}}, {Field: "dept", Op: OpContains, Values: []msglog.Value{{Type: msglog.FieldString, S: "CU"}}}}}},
		{"status_connector_mtype", Query{FlowID: flowID, Status: []string{"FILTERED"}, Connector: []string{"out1"}, MessageType: []string{"ADT^A04"}}},
		{"time_window", Query{FlowID: flowID, From: 1, To: batch1EndTs + 1}},
		{"payload_trigram_cs", Query{FlowID: flowID, Payload: &PayloadPred{Stage: "raw", Contains: "ONCOLOGY"}}},
		{"payload_trigram_ci", Query{FlowID: flowID, Payload: &PayloadPred{Stage: "raw", Contains: "surgery_epsilon", CaseInsensitive: true}}},
	}

	toKeys := func(hits []Hit) []string {
		out := make([]string, len(hits))
		for i, h := range hits {
			out[i] = strconv.FormatInt(h.MessageID, 10) + ":" + h.NodeID
		}
		return out
	}

	for _, tc := range queries {
		got, err := searcher.Search(ctx, tc.query)
		if err != nil {
			t.Fatalf("%s failed: %v", tc.name, err)
		}
		want := bruteForceOracle(corpus, tc.query, defs, tombstones)
		if !reflect.DeepEqual(toKeys(got.Rows), toKeys(want)) {
			t.Fatalf("ORACLE MISMATCH on %s:\n got=%v\nwant=%v", tc.name, toKeys(got.Rows), toKeys(want))
		}
	}

	// Verify pruning counters actually fire
	stBloom, _ := searcher.Search(ctx, Query{FlowID: flowID, Preds: []Pred{{Field: "mrn", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: "NO_SUCH_MRN"}}}}})
	if stBloom.Stats.FilesPrunedBloom == 0 || len(stBloom.Rows) != 0 {
		t.Fatalf("expected Bloom pruning on missing MRN, stats=%+v", stBloom.Stats)
	}
	stTrigram, _ := searcher.Search(ctx, Query{FlowID: flowID, Payload: &PayloadPred{Stage: "raw", Contains: "ZZZ_NEVER_PRESENT"}})
	if stTrigram.Stats.FilesPrunedTrigram == 0 || len(stTrigram.Rows) != 0 {
		t.Fatalf("expected Trigram pruning on missing substring, stats=%+v", stTrigram.Stats)
	}
	stStatus, _ := searcher.Search(ctx, Query{FlowID: flowID, Status: []string{"QUEUED"}})
	if stStatus.Stats.FilesPrunedStatus == 0 {
		t.Fatalf("expected Status pruning on QUEUED query, stats=%+v", stStatus.Stats)
	}

	// Verify cursor pagination covers full result set without gaps/dups
	var pagedKeys []string
	cur := ""
	for {
		p, err := searcher.Search(ctx, Query{FlowID: flowID, Direction: DirAsc, Limit: 3, Cursor: cur, Project: []string{"raw"}})
		if err != nil {
			t.Fatal(err)
		}
		pagedKeys = append(pagedKeys, toKeys(p.Rows)...)
		if p.NextCursor == "" {
			break
		}
		cur = p.NextCursor
	}
	fullAll := bruteForceOracle(corpus, Query{FlowID: flowID, Direction: DirAsc, Limit: 100}, defs, tombstones)
	if !reflect.DeepEqual(pagedKeys, toKeys(fullAll)) {
		t.Fatalf("cursor pagination mismatch: got=%v want=%v", pagedKeys, toKeys(fullAll))
	}

	// Verify GroupByMessage pagination never splits a message's connector rows across pages
	var groupedTotal int
	groupedByMsg := make(map[int64]int)
	gCur := ""
	gPages := 0
	for {
		gp, err := searcher.Search(ctx, Query{
			FlowID:         flowID,
			Direction:      DirAsc,
			Limit:          2,
			Cursor:         gCur,
			GroupByMessage: true,
		})
		if err != nil {
			t.Fatalf("GroupByMessage search failed: %v", err)
		}
		gPages++
		if gPages == 1 {
			groupedTotal = gp.TotalMessages
			if groupedTotal <= 2 {
				t.Fatalf("expected > 2 distinct messages in fixture, got %d", groupedTotal)
			}
		} else if gp.TotalMessages != groupedTotal {
			t.Fatalf("TotalMessages drift across pages: got %d want %d", gp.TotalMessages, groupedTotal)
		}
		seenThisPage := make(map[int64]struct{})
		for _, h := range gp.Rows {
			seenThisPage[h.MessageID] = struct{}{}
			groupedByMsg[h.MessageID]++
		}
		if len(seenThisPage) > 2 {
			t.Fatalf("GroupByMessage page exceeded message limit 2: got %d distinct messages", len(seenThisPage))
		}
		if gp.NextCursor == "" {
			break
		}
		gCur = gp.NextCursor
	}
	if len(groupedByMsg) != groupedTotal {
		t.Fatalf("GroupByMessage unique message count mismatch: got %d want %d", len(groupedByMsg), groupedTotal)
	}
	expectedCounts := make(map[int64]int)
	for _, h := range fullAll {
		expectedCounts[h.MessageID]++
	}
	if !reflect.DeepEqual(groupedByMsg, expectedCounts) {
		t.Fatalf("GroupByMessage split or dropped connector rows: got=%v want=%v", groupedByMsg, expectedCounts)
	}

	// Get() across archive and live
	if got1, err := searcher.Get(ctx, flowID, 5, []string{"sent"}); err != nil || len(got1) != 2 || got1[1].Payloads["sent"] == "" {
		t.Fatalf("Get archived msg 5 failed: (%+v, %v)", got1, err)
	}
	if got4, err := searcher.Get(ctx, flowID, 4, nil); err != nil || len(got4) != 0 {
		t.Fatalf("Get tombstoned msg 4 should return 0, got %+v (%v)", got4, err)
	}
	if _, err := searcher.Search(ctx, Query{FlowID: flowID, Cursor: "!!!bad!!!"}); !errs.HasKind(err, errs.KindValidation) {
		t.Errorf("bad cursor should fail validation: %v", err)
	}

	// Budget limit truncation
	bRes, err := searcher.Search(ctx, Query{FlowID: flowID, Budget: Budget{MaxFilesOpened: 1}})
	if err != nil || !bRes.Truncated {
		t.Fatalf("expected budget MaxFilesOpened truncation: res=%+v err=%v", bRes, err)
	}

	// Encrypted flow search: with KeyRing decrypts payloads; without KeyRing increments UndecryptableRows
	var mk secrets.MasterKey
	mk.ID = 3
	copy(mk.Key[:], []byte("0123456789abcdef0123456789abcdef"))
	kr, _ := secrets.NewKeyRing(mk)
	encFlow := "flow-enc-search"
	_, _ = cat.UpsertSchemaFields(ctx, encFlow, []msglog.FieldDef{{Name: "mrn", Type: msglog.FieldString, Indexed: true, Sensitive: true, Active: true}})
	_ = ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
		FlowID: encFlow, MessageID: 1, SourceNodeID: "in1", InboundType: "hl7v2", RawPayload: []byte("SECRET_PAYLOAD_99"), Preset: flows.PresetProduction,
	})
	_ = ls.CommitFanoutT2(ctx, livestore.FanoutInput{
		FlowID: encFlow, MessageID: 1, Preset: flows.PresetProduction,
		Source: livestore.NodeOutcome{NodeID: "in1", NodeKind: "input", Status: livestore.StatusTransformed, Metadata: map[string]string{"mrn": "ENC_MRN_1"}},
	})
	if _, err := flusher.FlushFlow(ctx, encFlow, msglog.FlushOptions{
		Preset: flows.PresetProduction, EncryptContent: true, EncryptMetadata: true, KeyRing: kr,
	}); err != nil {
		t.Fatal(err)
	}
	sWithKey, _ := NewSearcher(db, cat, codec, kr)
	if res, err := sWithKey.Search(ctx, Query{
		FlowID:  encFlow,
		Preds:   []Pred{{Field: "mrn", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: "ENC_MRN_1"}}}},
		Payload: &PayloadPred{Stage: "raw", Contains: "SECRET_PAYLOAD"},
		Project: []string{"raw"},
	}); err != nil || len(res.Rows) != 1 || !strings.Contains(res.Rows[0].Payloads["raw"], "SECRET_PAYLOAD_99") {
		t.Fatalf("encrypted search with key failed: res=%+v err=%v", res, err)
	}
	if resNoKey, err := searcher.Search(ctx, Query{
		FlowID: encFlow, Payload: &PayloadPred{Stage: "raw", Contains: "SECRET_PAYLOAD"},
	}); err != nil || len(resNoKey.Rows) != 0 || resNoKey.Stats.UndecryptableRows == 0 {
		t.Fatalf("encrypted search without key should report UndecryptableRows: res=%+v err=%v", resNoKey, err)
	}

	// Validation guards & direct stat-pruning unit coverage for every operator
	if _, err := searcher.Search(ctx, Query{}); !errs.HasKind(err, errs.KindValidation) {
		t.Error("empty flow_id search should fail")
	}
	if _, err := searcher.Search(ctx, Query{FlowID: flowID, Payload: &PayloadPred{Stage: "badstage", Contains: "x"}}); !errs.HasKind(err, errs.KindValidation) {
		t.Error("bad stage should fail")
	}
	if _, err := searcher.Get(ctx, "", 0, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Error("Get invalid args should fail")
	}
	if !pruneIntStats(10, 20, Pred{Op: OpEq, Values: []msglog.Value{{I: 5}}}) ||
		!pruneIntStats(10, 20, Pred{Op: OpIn, Values: []msglog.Value{{I: 1}, {I: 25}}}) ||
		pruneIntStats(10, 20, Pred{Op: OpIn, Values: []msglog.Value{{I: 15}}}) ||
		!pruneIntStats(10, 20, Pred{Op: OpLt, Values: []msglog.Value{{I: 10}}}) ||
		!pruneIntStats(10, 20, Pred{Op: OpLe, Values: []msglog.Value{{I: 9}}}) ||
		!pruneIntStats(10, 20, Pred{Op: OpGt, Values: []msglog.Value{{I: 20}}}) ||
		!pruneIntStats(10, 20, Pred{Op: OpGe, Values: []msglog.Value{{I: 21}}}) ||
		!pruneIntStats(10, 20, Pred{Op: OpBetween, Values: []msglog.Value{{I: 1}, {I: 5}}}) {
		t.Error("pruneIntStats mismatch")
	}
	if !pruneFloatStats(1.0, 2.0, Pred{Op: OpEq, Values: []msglog.Value{{F: 3.0}}}) ||
		!pruneFloatStats(1.0, 2.0, Pred{Op: OpIn, Values: []msglog.Value{{F: 3.0}}}) ||
		pruneFloatStats(1.0, 2.0, Pred{Op: OpIn, Values: []msglog.Value{{F: 1.5}}}) ||
		!pruneFloatStats(1.0, 2.0, Pred{Op: OpLt, Values: []msglog.Value{{F: 1.0}}}) ||
		!pruneFloatStats(1.0, 2.0, Pred{Op: OpLe, Values: []msglog.Value{{F: 0.5}}}) ||
		!pruneFloatStats(1.0, 2.0, Pred{Op: OpGt, Values: []msglog.Value{{F: 2.0}}}) ||
		!pruneFloatStats(1.0, 2.0, Pred{Op: OpGe, Values: []msglog.Value{{F: 2.5}}}) ||
		!pruneFloatStats(1.0, 2.0, Pred{Op: OpBetween, Values: []msglog.Value{{F: 2.5}, {F: 3.5}}}) {
		t.Error("pruneFloatStats mismatch")
	}
	if !pruneStringStats("b", "m", Pred{Op: OpEq, Values: []msglog.Value{{S: "a"}}}) ||
		!pruneStringStats("b", "m", Pred{Op: OpIn, Values: []msglog.Value{{S: "z"}}}) ||
		pruneStringStats("b", "m", Pred{Op: OpIn, Values: []msglog.Value{{S: "c"}}}) ||
		!pruneStringStats("b", "m", Pred{Op: OpLt, Values: []msglog.Value{{S: "b"}}}) ||
		!pruneStringStats("b", "m", Pred{Op: OpLe, Values: []msglog.Value{{S: "a"}}}) ||
		!pruneStringStats("b", "m", Pred{Op: OpGt, Values: []msglog.Value{{S: "m"}}}) ||
		!pruneStringStats("b", "m", Pred{Op: OpGe, Values: []msglog.Value{{S: "n"}}}) ||
		!pruneStringStats("b", "m", Pred{Op: OpBetween, Values: []msglog.Value{{S: "n"}, {S: "z"}}}) ||
		!pruneStringStats("b", "m", Pred{Op: OpPrefix, Values: []msglog.Value{{S: "n"}}}) {
		t.Error("pruneStringStats mismatch")
	}

	// Catalog pruning on disjoint time, unknown field, message_type Bloom, connector Bloom
	if r, err := searcher.Search(ctx, Query{FlowID: flowID, From: batch1EndTs + 10*int64(time.Hour)}); err != nil || r.Stats.FilesPrunedTime == 0 {
		t.Errorf("expected time prune: %+v %v", r.Stats, err)
	}
	if r, err := searcher.Search(ctx, Query{FlowID: flowID, MessageType: []string{"NO_SUCH_TYPE"}}); err != nil || r.Stats.FilesPrunedBloom == 0 {
		t.Errorf("expected message_type bloom prune: %+v %v", r.Stats, err)
	}
	if r, err := searcher.Search(ctx, Query{FlowID: flowID, Connector: []string{"no_such_conn"}}); err != nil || r.Stats.FilesPrunedBloom == 0 {
		t.Errorf("expected connector bloom prune: %+v %v", r.Stats, err)
	}
	if r, err := searcher.Search(ctx, Query{FlowID: flowID, Budget: Budget{MaxPayloadBytes: 1}, Project: []string{"raw"}}); err != nil || !r.Truncated {
		t.Errorf("expected MaxPayloadBytes truncation: truncated=%v err=%v", r.Truncated, err)
	}

	_ = cmp.Compare(0, 0)
	_ = strings.ToLower
}

func TestRequestedPayloadStagesIgnoresEmptyAndWhitespace(t *testing.T) {
	if got := RequestedPayloadStages(nil); len(got) != 0 {
		t.Fatalf("nil project = %v, want empty", got)
	}
	for _, tc := range [][]string{
		{""},
		{"   ", "\t"},
		{"status", "unknown"},
	} {
		if got := RequestedPayloadStages(tc); len(got) != 0 {
			t.Fatalf("RequestedPayloadStages(%q) = %v, want empty", tc, got)
		}
	}
	if got := RequestedPayloadStages([]string{"", " RAW ", "encoded", "raw"}); !reflect.DeepEqual(got, []string{"raw", "encoded"}) {
		t.Fatalf("RequestedPayloadStages mixed = %v, want [raw encoded]", got)
	}

	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "c1.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ls, _ := livestore.New(db, clk, idg)
	cat, _ := msglog.NewCatalog(db, clk, filepath.Join(tmp, "parquet"))
	codec := msglog.NewParquetCodec()
	flusher, _ := msglog.NewFlusher(db, cat, codec, clk, idg)
	searcher, err := NewSearcher(db, cat, codec, nil)
	if err != nil {
		t.Fatal(err)
	}

	const flowID = "flow-c1"
	addMsg := func(mid int64, raw string) {
		if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
			FlowID: flowID, MessageID: mid, SourceNodeID: "in1", ReceivedAtNs: clk.Now().UnixNano(),
			InboundType: "hl7v2", RawPayload: []byte(raw), Preset: flows.PresetProduction,
		}); err != nil {
			t.Fatal(err)
		}
		if err := ls.CommitFanoutT2(ctx, livestore.FanoutInput{
			FlowID: flowID, MessageID: mid, Preset: flows.PresetProduction,
			Source: livestore.NodeOutcome{NodeID: "in1", NodeKind: "input", Status: livestore.StatusTransformed},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Message 1 flushed to Parquet archive; message 2 remains live.
	addMsg(1, "MSH|ARCHIVE_SECRET_PHI")
	if _, err := flusher.FlushFlow(ctx, flowID, msglog.FlushOptions{Preset: flows.PresetProduction}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	addMsg(2, "MSH|LIVE_SECRET_PHI")

	res, err := searcher.Search(ctx, Query{FlowID: flowID, Project: []string{"", "   "}, Limit: 10})
	if err != nil {
		t.Fatalf("Search failed: %v", err)
	}
	if len(res.Rows) != 2 {
		t.Fatalf("Search returned %d rows, want 2", len(res.Rows))
	}
	for _, h := range res.Rows {
		if len(h.Payloads) != 0 {
			t.Fatalf("Search materialized payloads %+v for %s message %d", h.Payloads, h.Source, h.MessageID)
		}
	}
	for _, mid := range []int64{1, 2} {
		hits, err := searcher.Get(ctx, flowID, mid, []string{"", "   "})
		if err != nil || len(hits) != 1 {
			t.Fatalf("Get(%d) = (%d hits, %v), want 1 hit", mid, len(hits), err)
		}
		if len(hits[0].Payloads) != 0 {
			t.Fatalf("Get(%d) materialized payloads %+v", mid, hits[0].Payloads)
		}
	}
}

func TestSearchScalarValuesAliasesOrLogicAndMetadataKeys(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "test.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ls, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := msglog.NewCatalog(db, clk, filepath.Join(tmp, "parquet"))
	if err != nil {
		t.Fatal(err)
	}
	codec := msglog.NewParquetCodec()
	flusher, err := msglog.NewFlusher(db, cat, codec, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	searcher, err := NewSearcher(db, cat, codec, nil)
	if err != nil {
		t.Fatal(err)
	}

	flowID := "f-or-search"
	_, err = cat.UpsertSchemaFields(ctx, flowID, []msglog.FieldDef{
		{Name: "patient_id", Type: msglog.FieldString, Indexed: true, Active: true},
		{Name: "sending_facility", Type: msglog.FieldString, Indexed: true, Active: true},
		{Name: "priority", Type: msglog.FieldInt, Indexed: true, Active: true},
	})
	if err != nil {
		t.Fatal(err)
	}

	var nextMID int64
	addMsg := func(meta map[string]string) int64 {
		nextMID++
		mid := nextMID
		if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
			FlowID: flowID, MessageID: mid, SourceNodeID: "in1", ReceivedAtNs: clk.Now().UnixNano(),
			InboundType: "hl7v2", MessageType: "ADT^A01", RawPayload: []byte("MSH|TEST"), Preset: flows.PresetProduction,
		}); err != nil {
			t.Fatal(err)
		}
		if err := ls.CommitFanoutT2(ctx, livestore.FanoutInput{
			FlowID: flowID, MessageID: mid, Preset: flows.PresetProduction,
			Source: livestore.NodeOutcome{NodeID: "in1", NodeKind: "input", Status: livestore.StatusTransformed, Metadata: meta},
		}); err != nil {
			t.Fatal(err)
		}
		return mid
	}

	// File 1 (archived): only patient_id=MRN_A, sending_facility=FAC_X, priority=1
	m1 := addMsg(map[string]string{"patient_id": "MRN_A", "sending_facility": "FAC_X", "priority": "1"})
	if _, err := flusher.FlushFlow(ctx, flowID, msglog.FlushOptions{Preset: flows.PresetProduction}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)

	// File 2 (archived): only patient_id=MRN_B, sending_facility=FAC_Y, priority=5
	m2 := addMsg(map[string]string{"patient_id": "MRN_B", "sending_facility": "FAC_Y", "priority": "5"})
	if _, err := flusher.FlushFlow(ctx, flowID, msglog.FlushOptions{Preset: flows.PresetProduction}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)

	// Live row with an extra undeclared live metadata key.
	m3 := addMsg(map[string]string{"patient_id": "MRN_C", "sending_facility": "FAC_Z", "priority": "10", "extra_live_key": "yes"})

	// 1. JSON unmarshaling of plain string value + "exists" / "gte" / "lte" aliases.
	var qScalar Query
	if err := json.Unmarshal([]byte(`{
		"flow_id":"f-or-search",
		"preds":[
			{"field":"patient_id","op":"eq","values":["MRN_A"]},
			{"field":"priority","op":"lte","values":["2"]}
		]
	}`), &qScalar); err != nil {
		t.Fatalf("json.Unmarshal scalar query failed: %v", err)
	}
	resScalar, err := searcher.Search(ctx, qScalar)
	if err != nil {
		t.Fatalf("Search scalar failed: %v", err)
	}
	if len(resScalar.Rows) != 1 || resScalar.Rows[0].MessageID != m1 {
		t.Fatalf("scalar query got %v, want [%d]", resScalar.Rows, m1)
	}

	var qAliases Query
	if err := json.Unmarshal([]byte(`{
		"flow_id":"f-or-search",
		"preds":[
			{"field":"extra_live_key","op":"exists"},
			{"field":"priority","op":"gte","values":[5]}
		]
	}`), &qAliases); err != nil {
		t.Fatalf("json.Unmarshal alias query failed: %v", err)
	}
	resAliases, err := searcher.Search(ctx, qAliases)
	if err != nil {
		t.Fatalf("Search alias failed: %v", err)
	}
	if len(resAliases.Rows) != 1 || resAliases.Rows[0].MessageID != m3 {
		t.Fatalf("alias query got %v, want [%d]", resAliases.Rows, m3)
	}

	// 2. MetadataKeys returns sorted union of schema + live keys.
	wantKeys := []string{"extra_live_key", "patient_id", "priority", "sending_facility"}
	if !reflect.DeepEqual(resAliases.MetadataKeys, wantKeys) {
		t.Fatalf("MetadataKeys = %v, want %v", resAliases.MetadataKeys, wantKeys)
	}

	// 3. OR across archived files + live rows must NOT wrongly prune file matching only branch B.
	resOr, err := searcher.Search(ctx, Query{
		FlowID:    flowID,
		PredLogic: PredLogicOr,
		Preds: []Pred{
			{Field: "patient_id", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: "MRN_A"}}},
			{Field: "sending_facility", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: "FAC_Y"}}},
			{Field: "extra_live_key", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: "yes"}}},
		},
	})
	if err != nil {
		t.Fatalf("Search OR failed: %v", err)
	}
	gotIDs := make([]int64, len(resOr.Rows))
	for i, h := range resOr.Rows {
		gotIDs[i] = h.MessageID
	}
	slices.Sort(gotIDs)
	wantIDs := []int64{m1, m2, m3}
	if !reflect.DeepEqual(gotIDs, wantIDs) {
		t.Fatalf("OR query IDs = %v, want %v", gotIDs, wantIDs)
	}

	// 4. AND with conflicting predicates returns 0 rows.
	resAnd, err := searcher.Search(ctx, Query{
		FlowID:    flowID,
		PredLogic: PredLogicAnd,
		Preds: []Pred{
			{Field: "patient_id", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: "MRN_A"}}},
			{Field: "sending_facility", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: "FAC_Y"}}},
		},
	})
	if err != nil {
		t.Fatalf("Search AND failed: %v", err)
	}
	if len(resAnd.Rows) != 0 {
		t.Fatalf("AND query got %d rows, want 0", len(resAnd.Rows))
	}

	// 5. Validation errors for invalid pred_logic and unknown op.
	if _, err := searcher.Search(ctx, Query{FlowID: flowID, PredLogic: "xor"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for pred_logic=xor, got %v", err)
	}
	if _, err := searcher.Search(ctx, Query{FlowID: flowID, Preds: []Pred{{Field: "patient_id", Op: "bogus"}}}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for op=bogus, got %v", err)
	}
}

func TestSearchEncryptedLiveContentPayloadContains(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 4, 2, 10, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "enc-live.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var mk secrets.MasterKey
	mk.ID = 1
	copy(mk.Key[:], []byte("0123456789abcdef0123456789abcdef"))
	kr, err := secrets.NewKeyRing(mk)
	if err != nil {
		t.Fatal(err)
	}
	ls, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	ls.SetEncryption(kr, true)

	const flowID = "f-enc-live"
	const rawHL7 = "MSH|^~\\&|SIM_EHR|DEMO_HOSP|JOY_CONNECT|ENGINE|20261229001706||ORU^R01|SYNC-911|P|2.5.1\rPID|1||MRN817505^^^DEMO^MR||Anderson^Frank||19901018|F"
	if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
		FlowID: flowID, MessageID: 2779, SourceNodeID: "mllp_receiver", ReceivedAtNs: clk.Now().UnixNano(),
		InboundType: "hl7v2", MessageType: "ORU^R01", RawPayload: []byte(rawHL7), Preset: flows.PresetDevelopment,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ls.CommitFanoutT2(ctx, livestore.FanoutInput{
		FlowID: flowID, MessageID: 2779, Preset: flows.PresetDevelopment,
		Source: livestore.NodeOutcome{NodeID: "mllp_receiver", NodeKind: "input", Status: livestore.StatusTransformed},
	}); err != nil {
		t.Fatal(err)
	}

	// Confirm the stored blob is encrypted with the JCLENC01 envelope.
	var stored []byte
	if err := db.Reader().QueryRowContext(ctx, `SELECT payload FROM live_content WHERE flow_id=? AND message_id=2779 AND stage='RAW'`, flowID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(stored), "JCLENC01") {
		t.Fatalf("expected encrypted JCLENC01 payload, got %q", string(stored))
	}

	// Searcher WITH keyring decrypts live_content and matches case-insensitively.
	searcher, err := NewSearcher(db, nil, nil, kr)
	if err != nil {
		t.Fatal(err)
	}
	res, err := searcher.Search(ctx, Query{
		FlowID:  flowID,
		Payload: &PayloadPred{Stage: "raw", Contains: "anderson", CaseInsensitive: true},
		Project: []string{"raw"},
	})
	if err != nil {
		t.Fatalf("encrypted live payload search failed: %v", err)
	}
	if len(res.Rows) != 1 || res.Rows[0].MessageID != 2779 {
		t.Fatalf("got %d rows (%+v), want message 2779", len(res.Rows), res.Rows)
	}
	if !strings.Contains(res.Rows[0].Payloads["raw"], "Anderson^Frank") {
		t.Fatalf("expected decrypted projected payload, got %q", res.Rows[0].Payloads["raw"])
	}

	// Searcher WITHOUT keyring gracefully counts undecryptable rows instead of failing.
	noKeySearcher, err := NewSearcher(db, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	resNoKey, err := noKeySearcher.Search(ctx, Query{
		FlowID:  flowID,
		Payload: &PayloadPred{Stage: "raw", Contains: "Anderson", CaseInsensitive: true},
	})
	if err != nil {
		t.Fatalf("no-key search failed: %v", err)
	}
	if len(resNoKey.Rows) != 0 || resNoKey.Stats.UndecryptableRows == 0 {
		t.Fatalf("expected 0 rows and UndecryptableRows>0, got rows=%d undecryptable=%d", len(resNoKey.Rows), resNoKey.Stats.UndecryptableRows)
	}
}

func TestSearchPayloadAllStagesLiveAndArchive(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 4, 3, 10, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "all-stages.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var mk secrets.MasterKey
	mk.ID = 2
	copy(mk.Key[:], []byte("abcdef0123456789abcdef0123456789"))
	kr, err := secrets.NewKeyRing(mk)
	if err != nil {
		t.Fatal(err)
	}
	ls, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	ls.SetEncryption(kr, true)
	cat, err := msglog.NewCatalog(db, clk, filepath.Join(tmp, "parquet"))
	if err != nil {
		t.Fatal(err)
	}
	codec := msglog.NewParquetCodec()
	flusher, err := msglog.NewFlusher(db, cat, codec, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	searcher, err := NewSearcher(db, cat, codec, kr)
	if err != nil {
		t.Fatal(err)
	}

	const flowID = "f-all-stages"
	addSentOnlyToken := func(mid int64, rawToken, sentToken string) {
		if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
			FlowID: flowID, MessageID: mid, SourceNodeID: "in1", ReceivedAtNs: clk.Now().UnixNano(),
			InboundType: "hl7v2", RawPayload: []byte("MSH|" + rawToken), Preset: flows.PresetProduction,
		}); err != nil {
			t.Fatal(err)
		}
		if err := ls.CommitFanoutT2(ctx, livestore.FanoutInput{
			FlowID: flowID, MessageID: mid, Preset: flows.PresetProduction,
			Source: livestore.NodeOutcome{
				NodeID: "in1", NodeKind: "input", Status: livestore.StatusTransformed,
				Content: []livestore.ContentItem{{Stage: livestore.StageSent, DataType: "hl7v2", Payload: []byte("MSH|" + sentToken)}},
			},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Message 1 flushed to encrypted Parquet archive; message 2 remains encrypted in live store.
	addSentOnlyToken(1, "RAW_ONLY_ALPHA", "SENT_NEEDLE_XYZ")
	if _, err := flusher.FlushFlow(ctx, flowID, msglog.FlushOptions{
		Preset: flows.PresetProduction, EncryptContent: true, KeyRing: kr,
	}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	addSentOnlyToken(2, "RAW_ONLY_BETA", "SENT_NEEDLE_XYZ")

	// Searching only "raw" returns 0 matches.
	resRaw, err := searcher.Search(ctx, Query{
		FlowID:  flowID,
		Payload: &PayloadPred{Stage: "raw", Contains: "SENT_NEEDLE_XYZ", CaseInsensitive: true},
	})
	if err != nil {
		t.Fatalf("raw search failed: %v", err)
	}
	if len(resRaw.Rows) != 0 {
		t.Fatalf("raw search got %d rows, want 0", len(resRaw.Rows))
	}

	// Searching "all" matches BOTH archived (1) and live (2) rows and projects decrypted sent payloads.
	resAll, err := searcher.Search(ctx, Query{
		FlowID:  flowID,
		Payload: &PayloadPred{Stage: "all", Contains: "sent_needle_xyz", CaseInsensitive: true},
		Project: []string{"sent"},
	})
	if err != nil {
		t.Fatalf("all-stages search failed: %v", err)
	}
	if len(resAll.Rows) != 2 {
		t.Fatalf("all-stages search got %d rows (%+v), want 2", len(resAll.Rows), resAll.Rows)
	}
	for _, h := range resAll.Rows {
		if !strings.Contains(h.Payloads["sent"], "SENT_NEEDLE_XYZ") {
			t.Fatalf("row %d (%s) missing decrypted sent payload: %+v", h.MessageID, h.Source, h.Payloads)
		}
	}
}

func TestSearchMirthAdvancedFiltersAndHopMetrics(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 4, 4, 10, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "adv-mirth.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ls, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := msglog.NewCatalog(db, clk, filepath.Join(tmp, "parquet"))
	if err != nil {
		t.Fatal(err)
	}
	codec := msglog.NewParquetCodec()
	flusher, err := msglog.NewFlusher(db, cat, codec, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	searcher, err := NewSearcher(db, cat, codec, nil)
	if err != nil {
		t.Fatal(err)
	}

	const flowID = "f-mirth-adv"
	seedSchema := msglog.Schema{
		FlowID:  flowID,
		Version: 1,
		Fields: []msglog.FieldDef{
			{Name: "facility", Type: msglog.FieldString, Indexed: true, CaseInsens: false, Active: true},
		},
	}
	if _, err := cat.UpsertSchemaFields(ctx, flowID, seedSchema.Fields); err != nil {
		t.Fatal(err)
	}

	// Write one archived Parquet file with msg 1 (reprocessed from 900, facility="NorthWing", ADT^A01, send_attempts=3, ERROR MSA|AE)
	// and msg 2 (facility="SouthWing", ORU^R01, send_attempts=1, SENT).
	t1 := clk.Now().UnixNano()
	mtADT := "ADT^A01"
	mtORU := "ORU^R01"
	errTrace1 := "NACK (AE): rejected patient"
	archiveRows := []msglog.Row{
		{
			MessageID: 1, OriginalMessageID: 900, NodeSeq: 1, NodeID: "out_mllp", NodeKind: "output", NodeName: "MLLP Out",
			TsNs: t1, CompletedTsNs: t1 + int64(25*time.Millisecond), Status: "ERROR", MessageType: &mtADT,
			SendAttempts: 3, ErrorTrace: &errTrace1, ServerID: "node-1",
			Payloads: [7][]byte{0: []byte("RAW_ALPHA_NEEDLE"), 2: []byte("XFORM_ONE_NEEDLE")},
			Meta:     map[string]msglog.Value{"facility": {Type: msglog.FieldString, S: "NorthWing"}},
		},
		{
			MessageID: 2, NodeSeq: 1, NodeID: "out_http", NodeKind: "output", NodeName: "HTTP Out",
			TsNs: t1 + int64(time.Second), CompletedTsNs: t1 + int64(1010*time.Millisecond), Status: "SENT", MessageType: &mtORU,
			SendAttempts: 1, ServerID: "node-1",
			Payloads:     [7][]byte{0: []byte("RAW_ALPHA_NEEDLE"), 2: []byte("XFORM_TWO_NEEDLE")},
			Meta:         map[string]msglog.Value{"facility": {Type: msglog.FieldString, S: "SouthWing"}},
		},
	}
	pf, err := codec.WriteFile(ctx, seedSchema, archiveRows, msglog.WriteOptions{
		DataDir: cat.DataDir(), Clock: clk, IDGen: idg,
		TrigramStages: []string{"raw", "transformed"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pf.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := cat.ReplaceFilesAndDeleteObsolete(ctx, flowID, &pf.Info, nil); err != nil {
		t.Fatal(err)
	}

	// Add live msg 10 (facility="WestClinic", ADT^A08, error_text set, send_attempts=2)
	// and live msg 11 (facility="EastClinic", FHIR:Patient, SENT, send_attempts=0, with blob attachment).
	_ = flusher
	clk.Advance(time.Minute)
	if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
		FlowID: flowID, MessageID: 10, SourceNodeID: "in1", ReceivedAtNs: clk.Now().UnixNano(),
		InboundType: "hl7v2", MessageType: "ADT^A08", RawPayload: []byte("RAW_ALPHA_NEEDLE LIVE10"), Preset: flows.PresetDevelopment,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ls.CommitFanoutT2(ctx, livestore.FanoutInput{
		FlowID: flowID, MessageID: 10, Preset: flows.PresetDevelopment,
		Source: livestore.NodeOutcome{
			NodeID: "in1", NodeKind: "input", Status: livestore.StatusTransformed,
			Metadata: map[string]string{"facility": "WestClinic"},
			Content:  []livestore.ContentItem{{Stage: livestore.StageTransformed, DataType: "hl7v2", Payload: []byte("XFORM_ONE_NEEDLE LIVE10")}},
		},
		Children: []livestore.NodeOutcome{{
			NodeID: "out_mllp", NodeKind: "output", NodeSeq: 1, Status: livestore.StatusError, ErrorText: "MSA|AE|10|bad segment",
			Metadata: map[string]string{"facility": "WestClinic"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: flowID, Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE live_node_messages SET send_attempts=2 WHERE flow_id=? AND message_id=10 AND node_id='out_mllp'`, flowID)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}

	clk.Advance(time.Second)
	if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
		FlowID: flowID, MessageID: 11, SourceNodeID: "in1", ReceivedAtNs: clk.Now().UnixNano(),
		InboundType: "fhir", MessageType: "Patient", RawPayload: []byte("RAW_ALPHA_NEEDLE LIVE11"), Preset: flows.PresetDevelopment,
	}); err != nil {
		t.Fatal(err)
	}
	if err := ls.CommitFanoutT2(ctx, livestore.FanoutInput{
		FlowID: flowID, MessageID: 11, Preset: flows.PresetDevelopment,
		Source: livestore.NodeOutcome{
			NodeID: "in1", NodeKind: "input", Status: livestore.StatusSent,
			Metadata: map[string]string{"facility": "EastClinic"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Attach a blob to archived msg 2 and live msg 11.
	sha := strings.Repeat("a", 64)
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: flowID, Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO blobs(sha256, size_bytes, created_at_ns) VALUES (?, 128, ?)`, sha, t1); err != nil {
				return err
			}
			for _, owner := range []string{flowID + "/2/out_http", flowID + "/11/in1"} {
				if _, err := tx.ExecContext(ctx, `INSERT INTO blob_refs(sha256, owner_kind, owner_id, created_at_ns) VALUES (?, 'message', ?, ?)`, sha, owner, t1); err != nil {
					return err
				}
			}
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}

	i64 := func(v int64) *int64 { return &v }
	i32 := func(v int32) *int32 { return &v }

	// 1. IgnoreCase on case-sensitive Parquet column must NOT falsely prune archive file.
	resCI, err := searcher.Search(ctx, Query{
		FlowID: flowID,
		Preds: []Pred{{
			Field: "facility", Op: OpEq, IgnoreCase: true,
			Values: []msglog.Value{{Type: msglog.FieldString, S: "northwing"}},
		}},
	})
	if err != nil {
		t.Fatalf("ignore_case search failed: %v", err)
	}
	if len(resCI.Rows) != 1 || resCI.Rows[0].MessageID != 1 {
		t.Fatalf("ignore_case got %+v, want message 1", resCI.Rows)
	}
	if resCI.Rows[0].SendAttempts != 3 || resCI.Rows[0].AckCode != "AE" || !strings.Contains(resCI.Rows[0].ErrorText, "rejected patient") {
		t.Fatalf("unexpected archive hop metrics: %+v", resCI.Rows[0])
	}

	// 2. Virtual metadata field "message_type" with IgnoreCase + contains across live and archive.
	resMT, err := searcher.Search(ctx, Query{
		FlowID: flowID,
		Preds: []Pred{{
			Field: "message_type", Op: OpContains, IgnoreCase: true,
			Values: []msglog.Value{{Type: msglog.FieldString, S: "adt^"}},
		}},
	})
	if err != nil {
		t.Fatalf("message_type pred search failed: %v", err)
	}
	if len(resMT.Rows) != 3 { // msg 1 (archive out_mllp), msg 10 (live in1 + out_mllp)
		t.Fatalf("message_type pred got %d rows (%+v), want 3", len(resMT.Rows), resMT.Rows)
	}

	// 3. MessageID range, OriginalMessageID range, and SendAttempts range.
	resMID, err := searcher.Search(ctx, Query{
		FlowID: flowID, MinMessageID: i64(2), MaxMessageID: i64(10), GroupByMessage: true,
	})
	if err != nil {
		t.Fatalf("message_id range failed: %v", err)
	}
	if resMID.TotalMessages != 2 {
		t.Fatalf("message_id range got %d messages, want 2 (msgs 2 and 10)", resMID.TotalMessages)
	}

	resOrig, err := searcher.Search(ctx, Query{
		FlowID: flowID, MinOriginalMessageID: i64(899), MaxOriginalMessageID: i64(901),
	})
	if err != nil {
		t.Fatalf("original_message_id range failed: %v", err)
	}
	if len(resOrig.Rows) != 1 || resOrig.Rows[0].MessageID != 1 {
		t.Fatalf("original_message_id got %+v, want msg 1", resOrig.Rows)
	}

	resAtt, err := searcher.Search(ctx, Query{
		FlowID: flowID, MinSendAttempts: i32(2), MaxSendAttempts: i32(3),
	})
	if err != nil {
		t.Fatalf("send_attempts range failed: %v", err)
	}
	if len(resAtt.Rows) != 2 {
		t.Fatalf("send_attempts 2..3 got %d rows (%+v), want 2 (msg 1 + msg 10 out_mllp)", len(resAtt.Rows), resAtt.Rows)
	}

	// 4. HasError matches archive ERROR (msg 1) and live ERROR node (msg 10 out_mllp).
	resErr, err := searcher.Search(ctx, Query{FlowID: flowID, HasError: true})
	if err != nil {
		t.Fatalf("has_error failed: %v", err)
	}
	if len(resErr.Rows) != 2 {
		t.Fatalf("has_error got %d rows (%+v), want 2", len(resErr.Rows), resErr.Rows)
	}
	for _, h := range resErr.Rows {
		if h.MessageID == 10 && h.AckCode != "AE" {
			t.Fatalf("expected live msg 10 ACK code AE, got %+v", h)
		}
	}

	// 5. HasAttachment matches archived msg 2 and live msg 11 only.
	resBlob, err := searcher.Search(ctx, Query{FlowID: flowID, HasAttachment: true, GroupByMessage: true})
	if err != nil {
		t.Fatalf("has_attachment failed: %v", err)
	}
	if resBlob.TotalMessages != 2 || len(resBlob.Rows) != 2 {
		t.Fatalf("has_attachment got total=%d rows=%+v, want 2", resBlob.TotalMessages, resBlob.Rows)
	}

	// 6. Multi-stage Payloads (AND semantics across raw + transformed) matches msg 1 (archive) and msg 10 (live in1).
	resMulti, err := searcher.Search(ctx, Query{
		FlowID: flowID,
		Payloads: []PayloadPred{
			{Stage: "raw", Contains: "alpha_needle", CaseInsensitive: true},
			{Stage: "transformed", Contains: "XFORM_ONE_NEEDLE"},
		},
	})
	if err != nil {
		t.Fatalf("multi-stage payloads failed: %v", err)
	}
	if len(resMulti.Rows) != 2 {
		t.Fatalf("multi-stage payloads got %d rows (%+v), want 2", len(resMulti.Rows), resMulti.Rows)
	}
}

func TestSearchSkipCountWatermarkEarlyStopAndMetaPushdown(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 4, 5, 10, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "fast-search.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ls, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := msglog.NewCatalog(db, clk, filepath.Join(tmp, "parquet"))
	if err != nil {
		t.Fatal(err)
	}
	codec := msglog.NewParquetCodec()
	flusher, err := msglog.NewFlusher(db, cat, codec, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	searcher, err := NewSearcher(db, cat, codec, nil)
	if err != nil {
		t.Fatal(err)
	}

	const flowID = "f-fast-wm"
	writeLive := func(mid int64, mrn, fac, mType string) {
		clk.Advance(time.Second)
		if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
			FlowID: flowID, MessageID: mid, SourceNodeID: "in1", ReceivedAtNs: clk.Now().UnixNano(),
			InboundType: "hl7v2", MessageType: mType, RawPayload: []byte("MSH|" + mrn), Preset: flows.PresetDevelopment,
		}); err != nil {
			t.Fatal(err)
		}
		if err := ls.CommitFanoutT2(ctx, livestore.FanoutInput{
			FlowID: flowID, MessageID: mid, Preset: flows.PresetDevelopment,
			Source: livestore.NodeOutcome{
				NodeID: "in1", NodeKind: "input", Status: livestore.StatusSent,
				Metadata: map[string]string{"patient_id": mrn, "facility": fac},
			},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Write 3 separate archived Parquet files (oldest: 1..2, middle: 3..4, newest: 5..6).
	for batch := 0; batch < 3; batch++ {
		base := int64(batch*2 + 1)
		writeLive(base, "MRN_ARCH_"+strconv.FormatInt(base, 10), "FAC_A", "ADT^A01")
		writeLive(base+1, "MRN_ARCH_"+strconv.FormatInt(base+1, 10), "FAC_B", "ORU^R01")
		if _, err := flusher.FlushFlow(ctx, flowID, msglog.FlushOptions{Preset: flows.PresetDevelopment}); err != nil {
			t.Fatal(err)
		}
	}

	// Add 5 newest messages in the live store (7..11).
	writeLive(7, "MRN_L7", "FAC_A", "ADT^A01")
	writeLive(8, "MRN_L8", "FAC_B", "ORU^R01")
	writeLive(9, "MRN_L9", "FAC_A", "ADT^A08")
	writeLive(10, "MRN_L10", "FAC_C", "Patient")
	writeLive(11, "MRN_L11", "FAC_A", "ADT^A01")

	// 1. SkipCount with Limit=2 must stop inside live store and open 0 Parquet files!
	fastRes, err := searcher.Search(ctx, Query{
		FlowID: flowID, Direction: DirDesc, Limit: 2, GroupByMessage: true, SkipCount: true,
	})
	if err != nil {
		t.Fatalf("fast skip_count search failed: %v", err)
	}
	if fastRes.TotalMessages != 0 {
		t.Fatalf("skip_count must omit TotalMessages, got %d", fastRes.TotalMessages)
	}
	if fastRes.Stats.FilesOpened != 0 {
		t.Fatalf("expected watermark early-stop to open 0 Parquet files, opened %d", fastRes.Stats.FilesOpened)
	}
	if len(fastRes.Rows) != 2 || fastRes.Rows[0].MessageID != 11 || fastRes.Rows[1].MessageID != 10 {
		t.Fatalf("unexpected page 1 rows: %+v", fastRes.Rows)
	}
	if fastRes.NextCursor == "" {
		t.Fatalf("expected NextCursor on page 1")
	}

	// 2. Compare page 1 with SkipCount=false (exact count=11).
	fullRes, err := searcher.Search(ctx, Query{
		FlowID: flowID, Direction: DirDesc, Limit: 2, GroupByMessage: true, SkipCount: false,
	})
	if err != nil {
		t.Fatalf("full search failed: %v", err)
	}
	if fullRes.TotalMessages != 11 {
		t.Fatalf("full TotalMessages = %d, want 11", fullRes.TotalMessages)
	}
	if fullRes.NextCursor != fastRes.NextCursor {
		t.Fatalf("cursor mismatch: fast=%q full=%q", fastRes.NextCursor, fullRes.NextCursor)
	}

	// 3. Recursive CTE metadata keys returns exact sorted distinct keys.
	if !reflect.DeepEqual(fastRes.MetadataKeys, []string{"facility", "patient_id"}) {
		t.Fatalf("MetadataKeys = %+v, want [facility patient_id]", fastRes.MetadataKeys)
	}

	// 4. SQL metadata push-down parity (AND, OR, ignore_case, message_type, contains, prefix).
	resPush, err := searcher.Search(ctx, Query{
		FlowID:    flowID,
		PredLogic: PredLogicAnd,
		Preds: []Pred{
			{Field: "facility", Op: OpEq, IgnoreCase: true, Values: []msglog.Value{{Type: msglog.FieldString, S: "fac_a"}}},
			{Field: "message_type", Op: OpPrefix, IgnoreCase: true, Values: []msglog.Value{{Type: msglog.FieldString, S: "adt"}}},
		},
		GroupByMessage: true,
	})
	if err != nil {
		t.Fatalf("pushdown search failed: %v", err)
	}
	if resPush.TotalMessages != 6 { // archive 1,3,5 + live 7,9,11
		t.Fatalf("pushdown AND got %d messages, want 6", resPush.TotalMessages)
	}

	// OR across live metadata + virtual message_type.
	resOr, err := searcher.Search(ctx, Query{
		FlowID:    flowID,
		PredLogic: PredLogicOr,
		Preds: []Pred{
			{Field: "patient_id", Op: OpContains, Values: []msglog.Value{{Type: msglog.FieldString, S: "L10"}}},
			{Field: "facility", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: "FAC_B"}}},
		},
		GroupByMessage: true,
	})
	if err != nil {
		t.Fatalf("pushdown OR failed: %v", err)
	}
	if resOr.TotalMessages != 5 { // archive 2,4,6 + live 8,10
		t.Fatalf("pushdown OR got %d messages, want 5", resOr.TotalMessages)
	}
}

func TestGetMessageDetailArchivedPlainAndEncrypted(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)

	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "detail.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ls, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := msglog.NewCatalog(db, clk, filepath.Join(tmp, "parquet"))
	if err != nil {
		t.Fatal(err)
	}
	codec := msglog.NewParquetCodec()
	flusher, err := msglog.NewFlusher(db, cat, codec, clk, idg)
	if err != nil {
		t.Fatal(err)
	}

	var mk secrets.MasterKey
	mk.ID = 7
	copy(mk.Key[:], []byte("0123456789abcdef0123456789abcdef"))
	kr, err := secrets.NewKeyRing(mk)
	if err != nil {
		t.Fatal(err)
	}

	searcher, err := NewSearcher(db, cat, codec, kr)
	if err != nil {
		t.Fatal(err)
	}
	searcherNoKey, err := NewSearcher(db, cat, codec, nil)
	if err != nil {
		t.Fatal(err)
	}

	recordAndFlush := func(flowID string, mid int64, encrypt bool) {
		rawMsg := []byte("MSH|^~\\&|SIM|HOSP|JC|ENG|20261229||ADT^A08|CTRL1|P|2.5.1\rPID|1||MRN-ARCH\r")
		if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
			FlowID: flowID, MessageID: mid, SourceNodeID: "in1", ReceivedAtNs: clk.Now().UnixNano(),
			InboundType: "hl7v2", MessageType: "ADT^A08", RawPayload: rawMsg, Preset: flows.PresetDevelopment,
		}); err != nil {
			t.Fatal(err)
		}
		if err := ls.CommitFanoutT2(ctx, livestore.FanoutInput{
			FlowID: flowID, MessageID: mid, Preset: flows.PresetDevelopment,
			Source: livestore.NodeOutcome{
				NodeID: "in1", NodeKind: "input", Status: livestore.StatusTransformed,
				Metadata: map[string]string{"patient_id": "MRN-ARCH"},
				Maps:     map[string]map[string]any{"source": {"src_key": "src_val"}},
			},
			Children: []livestore.NodeOutcome{{
				NodeID: "out1", NodeKind: "output", NodeSeq: 1, Status: livestore.StatusError,
				ErrorText: "AE downstream timeout", ErrorTrace: "AE downstream timeout\nline2",
			}},
		}); err != nil {
			t.Fatal(err)
		}
		var ring *secrets.KeyRing
		if encrypt {
			ring = kr
		}
		// Flush immediately by resolving / advancing beyond ErrorHold=0.
		if _, err := flusher.FlushFlow(ctx, flowID, msglog.FlushOptions{
			Preset:         flows.PresetDevelopment,
			EncryptContent: encrypt,
			KeyRing:        ring,
			ErrorHold:      0,
		}); err != nil {
			t.Fatal(err)
		}
		// Advance clock once so updated_at_ns < holdCutoffNs for ERROR row if needed.
		clk.Advance(time.Second)
		if _, err := flusher.FlushFlow(ctx, flowID, msglog.FlushOptions{
			Preset:         flows.PresetDevelopment,
			EncryptContent: encrypt,
			KeyRing:        ring,
			ErrorHold:      0,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Plain archived message
	recordAndFlush("f-plain", 42, false)
	metaOnly, err := searcher.GetMessageDetail(ctx, "f-plain", 42, false)
	if err != nil {
		t.Fatalf("plain GetMessageDetail(false): %v", err)
	}
	if metaOnly.Envelope.MessageID != 42 || metaOnly.Envelope.Status != "ERROR" || metaOnly.Envelope.SourceNodeID != "in1" {
		t.Fatalf("unexpected plain envelope: %+v", metaOnly.Envelope)
	}
	if len(metaOnly.Nodes) != 2 || metaOnly.Nodes[0].Metadata["patient_id"] != "MRN-ARCH" {
		t.Fatalf("unexpected plain nodes: %+v", metaOnly.Nodes)
	}
	if len(metaOnly.Nodes[0].Content) != 0 || metaOnly.Nodes[0].Maps["source"]["src_key"] != "src_val" {
		t.Fatalf("expected no content and valid maps on metaOnly: %+v", metaOnly.Nodes[0])
	}
	withContent, err := searcher.GetMessageDetail(ctx, "f-plain", 42, true)
	if err != nil {
		t.Fatalf("plain GetMessageDetail(true): %v", err)
	}
	rawDTO, ok := withContent.Nodes[0].Content["RAW"]
	if !ok || rawDTO.DataType != "hl7v2" || !strings.Contains(rawDTO.Payload, "MRN-ARCH") {
		t.Fatalf("unexpected RAW payload DTO: %+v", withContent.Nodes[0].Content)
	}
	if _, err := searcher.GetMessageDetail(ctx, "f-plain", 9999, false); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected KindNotFound for missing message, got %v", err)
	}

	// Encrypted archived message
	recordAndFlush("f-enc", 99, true)
	encDetail, err := searcher.GetMessageDetail(ctx, "f-enc", 99, true)
	if err != nil {
		t.Fatalf("encrypted GetMessageDetail(true): %v", err)
	}
	if encRaw := encDetail.Nodes[0].Content["RAW"].Payload; !strings.Contains(encRaw, "MRN-ARCH") {
		t.Fatalf("expected decrypted RAW payload, got %q", encRaw)
	}
	if encDetail.Nodes[0].Maps["source"]["src_key"] != "src_val" {
		t.Fatalf("expected decrypted maps, got %+v", encDetail.Nodes[0].Maps)
	}
	if strings.Contains(encDetail.Nodes[1].ErrorTrace, "JCEMSG02:") || !strings.Contains(encDetail.Nodes[1].ErrorTrace, "AE downstream timeout") {
		t.Fatalf("expected decrypted error trace, got %q", encDetail.Nodes[1].ErrorTrace)
	}

	// Search without KeyRing must never leak raw JCEMSG02: ciphertext in ErrorText.
	noKeyRes, err := searcherNoKey.Search(ctx, Query{FlowID: "f-enc", Limit: 10})
	if err != nil {
		t.Fatalf("no-key Search: %v", err)
	}
	for _, h := range noKeyRes.Rows {
		if strings.Contains(h.ErrorText, "JCEMSG02:") {
			t.Fatalf("leaked raw JCEMSG02 ciphertext in Hit.ErrorText: %q", h.ErrorText)
		}
	}
}

func TestSearchGlobalSortAndCursorPagination(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)

	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "sort.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	ls, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := msglog.NewCatalog(db, clk, filepath.Join(tmp, "parquet"))
	if err != nil {
		t.Fatal(err)
	}
	codec := msglog.NewParquetCodec()
	flusher, err := msglog.NewFlusher(db, cat, codec, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	searcher, err := NewSearcher(db, cat, codec, nil)
	if err != nil {
		t.Fatal(err)
	}

	const flowID = "f-global-sort"
	if _, err := cat.UpsertSchemaFields(ctx, flowID, []msglog.FieldDef{
		{Name: "patient_id", Type: msglog.FieldString, Indexed: true, Active: true},
		{Name: "seq_num", Type: msglog.FieldInt, Indexed: true, Active: true},
	}); err != nil {
		t.Fatal(err)
	}

	writeMsg := func(mid int64, srcNode, status, mType, mrn string, seqNum int) {
		clk.Advance(time.Second)
		if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
			FlowID: flowID, MessageID: mid, SourceNodeID: srcNode, ReceivedAtNs: clk.Now().UnixNano(),
			InboundType: "hl7v2", MessageType: mType, RawPayload: []byte("MSH|" + mrn), Preset: flows.PresetDevelopment,
		}); err != nil {
			t.Fatal(err)
		}
		if err := ls.CommitFanoutT2(ctx, livestore.FanoutInput{
			FlowID: flowID, MessageID: mid, Preset: flows.PresetDevelopment,
			Source: livestore.NodeOutcome{
				NodeID: srcNode, NodeKind: "input", Status: status,
				Metadata: map[string]string{"patient_id": mrn, "seq_num": strconv.Itoa(seqNum)},
			},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Archive batch 1 (IDs 1..2) and batch 2 (IDs 3..4) in separate Parquet files.
	writeMsg(1, "in_b", livestore.StatusSent, "ORU^R01", "MRN_D", 20)
	writeMsg(2, "in_a", livestore.StatusError, "ADT^A08", "MRN_B", 5)
	if _, err := flusher.FlushFlow(ctx, flowID, msglog.FlushOptions{Preset: flows.PresetDevelopment, ErrorHold: 0}); err != nil {
		t.Fatal(err)
	}
	writeMsg(3, "in_c", livestore.StatusFiltered, "ADT^A01", "MRN_E", 100)
	writeMsg(4, "in_a", livestore.StatusSent, "ORU^R01", "MRN_A", 2)
	if _, err := flusher.FlushFlow(ctx, flowID, msglog.FlushOptions{Preset: flows.PresetDevelopment, ErrorHold: 0}); err != nil {
		t.Fatal(err)
	}
	// Live messages (IDs 5..6).
	writeMsg(5, "in_b", livestore.StatusError, "ADT^A04", "MRN_C", 11)
	writeMsg(6, "in_c", livestore.StatusSent, "ADT^A01", "MRN_F", 1)

	collectAllIDs := func(sortBy string, dir Dir, pageSize int) []int64 {
		t.Helper()
		var ids []int64
		cursor := ""
		for {
			res, sErr := searcher.Search(ctx, Query{
				FlowID: flowID, SortBy: sortBy, Direction: dir, Limit: pageSize,
				Cursor: cursor, GroupByMessage: true, SkipCount: true,
			})
			if sErr != nil {
				t.Fatalf("Search(sortBy=%s dir=%s cursor=%q): %v", sortBy, dir, cursor, sErr)
			}
			for _, h := range res.Rows {
				ids = append(ids, h.MessageID)
			}
			if res.NextCursor == "" {
				break
			}
			cursor = res.NextCursor
		}
		return ids
	}

	// 1. Unknown sort_by is rejected with KindValidation.
	if _, err := searcher.Search(ctx, Query{FlowID: flowID, SortBy: "bogus"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected KindValidation for bogus sort_by, got %v", err)
	}

	// 2. message_id ASC paginates 1..6 seamlessly across archive -> live, and watermark early-stop limits opened files.
	if got := collectAllIDs("message_id", DirAsc, 2); !reflect.DeepEqual(got, []int64{1, 2, 3, 4, 5, 6}) {
		t.Fatalf("message_id ASC = %v, want [1 2 3 4 5 6]", got)
	}
	descPage, err := searcher.Search(ctx, Query{
		FlowID: flowID, SortBy: "message_id", Direction: DirDesc, Limit: 1, GroupByMessage: true, SkipCount: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(descPage.Rows) != 1 || descPage.Rows[0].MessageID != 6 || descPage.Stats.FilesOpened != 0 {
		t.Fatalf("message_id DESC watermark expected msg 6 with 0 files opened, got rows=%+v files=%d", descPage.Rows, descPage.Stats.FilesOpened)
	}

	// 3. String metadata sort across live + Parquet (patient_id ASC: A,B,C,D,E,F => 4,2,5,1,3,6).
	if got := collectAllIDs("meta:patient_id", DirAsc, 2); !reflect.DeepEqual(got, []int64{4, 2, 5, 1, 3, 6}) {
		t.Fatalf("meta:patient_id ASC = %v, want [4 2 5 1 3 6]", got)
	}

	// 4. Numeric metadata sort across live + Parquet (seq_num ASC: 1,2,5,11,20,100 => 6,4,2,5,1,3).
	if got := collectAllIDs("meta:seq_num", DirAsc, 2); !reflect.DeepEqual(got, []int64{6, 4, 2, 5, 1, 3}) {
		t.Fatalf("meta:seq_num ASC = %v, want [6 4 2 5 1 3]", got)
	}

	// 5. status, message_type, and connector sort globally across live + Parquet.
	if got := collectAllIDs("status", DirAsc, 2); !reflect.DeepEqual(got, []int64{2, 5, 3, 1, 4, 6}) {
		t.Fatalf("status ASC = %v, want [2 5 3 1 4 6]", got)
	}
	if got := collectAllIDs("message_type", DirAsc, 3); !reflect.DeepEqual(got, []int64{3, 6, 5, 2, 1, 4}) {
		t.Fatalf("message_type ASC = %v, want [3 6 5 2 1 4]", got)
	}
	if got := collectAllIDs("connector", DirAsc, 2); !reflect.DeepEqual(got, []int64{2, 4, 1, 5, 3, 6}) {
		t.Fatalf("connector ASC = %v, want [2 4 1 5 3 6]", got)
	}
}

func TestSearchMultiRowGroupPruningAndTopKEarlyStop(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC))
	dataDir := filepath.Join(tmp, "parquet")

	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(tmp, "rg.db"), Durability: sqlite.DurabilityNormal, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	cat, err := msglog.NewCatalog(db, clk, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	codec := msglog.NewParquetCodec()
	searcher, err := NewSearcher(db, cat, codec, nil)
	if err != nil {
		t.Fatal(err)
	}

	const flowID = "f-rg-prune"
	schema, err := cat.UpsertSchemaFields(ctx, flowID, []msglog.FieldDef{
		{Name: "patient_id", Type: msglog.FieldString, Indexed: true, Active: true},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Write 300 messages (2 nodes each = 600 rows) across 3 row groups of 200 rows.
	const totalMsgs = 300
	rows := make([]msglog.Row, 0, totalMsgs*2)
	baseTs := clk.Now().UnixNano()
	for i := 0; i < totalMsgs; i++ {
		mid := int64(i + 1)
		ts := baseTs + int64(i)*10_000_000
		mrn := fmt.Sprintf("MRN%04d", i)
		rows = append(rows,
			msglog.Row{
				MessageID: mid, NodeSeq: 0, NodeID: "in", NodeKind: "input", NodeName: "In",
				TsNs: ts, CompletedTsNs: ts + 1000, Status: "TRANSFORMED", ServerID: "s1",
				Meta: map[string]msglog.Value{"patient_id": {Type: msglog.FieldString, S: mrn}},
			},
			msglog.Row{
				MessageID: mid, NodeSeq: 1, NodeID: "out", NodeKind: "output", NodeName: "Out",
				TsNs: ts, CompletedTsNs: ts + 2000, Status: "SENT", ServerID: "s1",
				Meta: map[string]msglog.Value{"patient_id": {Type: msglog.FieldString, S: mrn}},
			},
		)
	}
	pend, err := codec.WriteFile(ctx, schema, rows, msglog.WriteOptions{
		DataDir:      dataDir,
		Clock:        clk,
		RowGroupRows: 200,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cat.RegisterFileAndDeleteLive(ctx, pend.Info, nil); err != nil {
		t.Fatal(err)
	}
	if err := pend.Commit(); err != nil {
		t.Fatal(err)
	}

	// Verify each sort/direction reads ONLY 1 row group for top-25 with SkipCount: true.
	for _, tc := range []struct {
		sortBy  string
		dir     Dir
		firstID int64
		lastID  int64
	}{
		{"message_id", DirAsc, 1, 25},
		{"message_id", DirDesc, 300, 276},
		{"ts_ns", DirAsc, 1, 25},
		{"ts_ns", DirDesc, 300, 276},
	} {
		res, sErr := searcher.Search(ctx, Query{
			FlowID: flowID, SortBy: tc.sortBy, Direction: tc.dir,
			Limit: 25, GroupByMessage: true, SkipCount: true,
		})
		if sErr != nil {
			t.Fatalf("%s/%s: %v", tc.sortBy, tc.dir, sErr)
		}
		if res.Stats.RowGroupsRead != 1 {
			t.Fatalf("%s/%s: RowGroupsRead=%d, want 1", tc.sortBy, tc.dir, res.Stats.RowGroupsRead)
		}
		if len(res.Rows) != 50 {
			t.Fatalf("%s/%s: got %d rows, want 50 (25 messages × 2 nodes)", tc.sortBy, tc.dir, len(res.Rows))
		}
		if res.Rows[0].MessageID != tc.firstID || res.Rows[len(res.Rows)-1].MessageID != tc.lastID {
			t.Fatalf("%s/%s: range=[%d..%d], want [%d..%d]", tc.sortBy, tc.dir, res.Rows[0].MessageID, res.Rows[len(res.Rows)-1].MessageID, tc.firstID, tc.lastID)
		}
	}

	// Cursor pagination across all 3 row groups produces every message 1..300 exactly once.
	cursor := ""
	var seen []int64
	for {
		res, sErr := searcher.Search(ctx, Query{
			FlowID: flowID, SortBy: "message_id", Direction: DirAsc,
			Limit: 40, Cursor: cursor, GroupByMessage: true, SkipCount: true,
		})
		if sErr != nil {
			t.Fatal(sErr)
		}
		var last int64
		for _, h := range res.Rows {
			if h.MessageID != last {
				seen = append(seen, h.MessageID)
				last = h.MessageID
			}
		}
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	if len(seen) != totalMsgs || seen[0] != 1 || seen[len(seen)-1] != totalMsgs {
		t.Fatalf("cursor pagination across row groups: len=%d first=%d last=%d", len(seen), seen[0], seen[len(seen)-1])
	}
}
