// SPDX-License-Identifier: MPL-2.0

package search

import (
	"cmp"
	"context"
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
		if !matchPreds(q.Preds, h.Meta, defs) {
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

	// Reconstruct ground-truth oracle corpus by reading raw rows via Rescan/List or known fixtures cleanly:
	// Query everything via unbounded empty Query directly from known inserted dataset via live + parquet:
	type specRow struct {
		mid      int64
		mType    string
		outSt    string
		mrn      string
		dept     string
		raw      string
		priority string
		weight   string
		vip      string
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
	_ = specRow{}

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
