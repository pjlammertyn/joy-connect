// SPDX-License-Identifier: MPL-2.0

package search

import (
	"context"
	"encoding/base64"
	"path/filepath"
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

func TestDecodeCursorCorruptPayload(t *testing.T) {
	raw := base64.RawURLEncoding.EncodeToString([]byte("{not-json"))
	if _, _, err := decodeCursor(raw); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for corrupt cursor JSON, got %v", err)
	}
	if _, ok, err := decodeCursor("   "); err != nil || ok {
		t.Fatalf("expected empty cursor ok=false err=nil, got ok=%v err=%v", ok, err)
	}
}

func TestNormalizeStageAndMatchPayloadBytes(t *testing.T) {
	if got := normalizeStage("  "); got != "raw" {
		t.Fatalf("normalizeStage empty = %q, want raw", got)
	}
	if got := normalizeStage(" Sent "); got != "sent" {
		t.Fatalf("normalizeStage trimmed = %q, want sent", got)
	}
	if !matchPayloadBytes([]byte("hello"), nil) {
		t.Fatal("nil PayloadPred should match")
	}
	if !matchPayloadBytes([]byte("hello"), &PayloadPred{Stage: "raw", Contains: ""}) {
		t.Fatal("empty Contains should match")
	}
	if !matchPayloadBytes([]byte("Hello World"), &PayloadPred{Contains: "world", CaseInsensitive: true}) {
		t.Fatal("case-insensitive match should succeed")
	}
	if matchPayloadBytes([]byte("Hello World"), &PayloadPred{Contains: "world", CaseInsensitive: false}) {
		t.Fatal("case-sensitive match should fail")
	}
}

func TestMatchValueBranches(t *testing.T) {
	strVal := msglog.Value{Type: msglog.FieldString, S: "AlphaBeta"}
	intVal := msglog.Value{Type: msglog.FieldInt, I: 10}

	if !matchValue(intVal, Pred{Op: OpLt, Values: []msglog.Value{{Type: msglog.FieldInt, I: 20}}}, false) {
		t.Fatal("OpLt should match 10 < 20")
	}
	if matchValue(intVal, Pred{Op: OpLt}, false) {
		t.Fatal("OpLt with no values should not match")
	}
	if !matchValue(strVal, Pred{Op: OpPrefix, Values: []msglog.Value{{Type: msglog.FieldString, S: "alpha"}}}, true) {
		t.Fatal("OpPrefix CI should match")
	}
	if matchValue(intVal, Pred{Op: OpPrefix, Values: []msglog.Value{{Type: msglog.FieldString, S: "1"}}}, false) {
		t.Fatal("OpPrefix on non-string should fail")
	}
	if matchValue(strVal, Pred{Op: OpPrefix}, false) {
		t.Fatal("OpPrefix with no values should fail")
	}
	if !matchValue(strVal, Pred{Op: OpContains, Values: []msglog.Value{{Type: msglog.FieldString, S: "phab"}}}, true) {
		t.Fatal("OpContains CI should match")
	}
	if matchValue(intVal, Pred{Op: OpContains, Values: []msglog.Value{{Type: msglog.FieldString, S: "1"}}}, false) {
		t.Fatal("OpContains on non-string should fail")
	}
	if matchValue(strVal, Pred{Op: OpContains}, false) {
		t.Fatal("OpContains with no values should fail")
	}
	if matchValue(strVal, Pred{Op: Op("unknown")}, false) {
		t.Fatal("unknown op should return false")
	}
}

func TestPruneStatsBranches(t *testing.T) {
	// Int stats
	if pruneIntStats(1, 10, Pred{Op: OpEq}) {
		t.Fatal("empty values should not prune")
	}
	if pruneIntStats(1, 10, Pred{Op: OpBetween, Values: []msglog.Value{{Type: msglog.FieldInt, I: 5}}}) {
		t.Fatal("between with <2 values should not prune")
	}
	if pruneIntStats(1, 10, Pred{Op: OpContains, Values: []msglog.Value{{Type: msglog.FieldInt, I: 5}}}) {
		t.Fatal("unsupported op should not prune")
	}
	if !pruneIntStats(10, 20, Pred{Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldInt, I: 5}}}) {
		t.Fatal("eq out of range should prune")
	}
	if !pruneIntStats(10, 20, Pred{Op: OpBetween, Values: []msglog.Value{{Type: msglog.FieldInt, I: 1}, {Type: msglog.FieldInt, I: 5}}}) {
		t.Fatal("between out of range should prune")
	}

	// Float stats
	if pruneFloatStats(1.0, 10.0, Pred{Op: OpEq}) {
		t.Fatal("empty values should not prune")
	}
	if pruneFloatStats(1.0, 10.0, Pred{Op: OpBetween, Values: []msglog.Value{{Type: msglog.FieldDouble, F: 5.0}}}) {
		t.Fatal("between with <2 values should not prune")
	}
	if pruneFloatStats(1.0, 10.0, Pred{Op: OpContains, Values: []msglog.Value{{Type: msglog.FieldDouble, F: 5.0}}}) {
		t.Fatal("unsupported op should not prune")
	}
	if !pruneFloatStats(10.0, 20.0, Pred{Op: OpLt, Values: []msglog.Value{{Type: msglog.FieldDouble, F: 5.0}}}) {
		t.Fatal("lt out of range should prune")
	}
	if !pruneFloatStats(10.0, 20.0, Pred{Op: OpBetween, Values: []msglog.Value{{Type: msglog.FieldDouble, F: 25.0}, {Type: msglog.FieldDouble, F: 30.0}}}) {
		t.Fatal("between out of range should prune")
	}

	// String stats
	if pruneStringStats("a", "z", Pred{Op: OpEq}) {
		t.Fatal("empty values should not prune")
	}
	if pruneStringStats("a", "z", Pred{Op: OpBetween, Values: []msglog.Value{{Type: msglog.FieldString, S: "b"}}}) {
		t.Fatal("between with <2 values should not prune")
	}
	if pruneStringStats("a", "z", Pred{Op: OpContains, Values: []msglog.Value{{Type: msglog.FieldString, S: "m"}}}) {
		t.Fatal("unsupported op should not prune")
	}
	if pruneStringStats("m", "z", Pred{Op: OpPrefix, Values: []msglog.Value{{Type: msglog.FieldString, S: "z"}}}) {
		t.Fatal("prefix 'z' should not prune when maxS=='z'")
	}
	if !pruneStringStats("m", "n", Pred{Op: OpPrefix, Values: []msglog.Value{{Type: msglog.FieldString, S: "zz"}}}) {
		t.Fatal("prefix out of range should prune")
	}
}

func TestPruneFileAdditionalBranches(t *testing.T) {
	minI, maxI := int64(10), int64(20)
	minF, maxF := 10.0, 20.0
	fi := msglog.FileInfo{
		Rows:       5,
		MinTs:      100,
		MaxTs:      200,
		StatusMask: msglog.StatusMaskBit("SENT"),
		Fields: []msglog.FieldStats{
			{FieldName: "all_null", NullCount: 5},
			{FieldName: "some_null", NullCount: 1},
			{FieldName: "count", MinI: &minI, MaxI: &maxI},
			{FieldName: "ratio", MinF: &minF, MaxF: &maxF},
			{FieldName: "tag", MinS: []byte("m"), MaxS: []byte("p")},
		},
	}
	defs := map[string]msglog.FieldDef{
		"all_null":  {Name: "all_null", Type: msglog.FieldString},
		"some_null": {Name: "some_null", Type: msglog.FieldString},
		"count":     {Name: "count", Type: msglog.FieldInt},
		"ratio":     {Name: "ratio", Type: msglog.FieldDouble},
		"tag":       {Name: "tag", Type: msglog.FieldString},
	}

	if r := pruneFile(fi, Query{Status: []string{"UNKNOWN_STATUS_XYZ"}}, defs, nil); r != "" {
		t.Fatalf("unknown status should not prune, got %q", r)
	}
	if r := pruneFile(fi, Query{Preds: []Pred{{Field: "some_null", Op: OpIsNull}}}, defs, nil); r != "" {
		t.Fatalf("is_null with nulls present should not prune, got %q", r)
	}
	if r := pruneFile(fi, Query{Preds: []Pred{{Field: "all_null", Op: OpNotNull}}}, defs, nil); r != "field" {
		t.Fatalf("not_null on all-null file = %q, want field", r)
	}
	if r := pruneFile(fi, Query{Preds: []Pred{{Field: "count", Op: OpGt, Values: []msglog.Value{{Type: msglog.FieldInt, I: 50}}}}}, defs, nil); r != "field" {
		t.Fatalf("int gt prune = %q, want field", r)
	}
	if r := pruneFile(fi, Query{Preds: []Pred{{Field: "ratio", Op: OpLt, Values: []msglog.Value{{Type: msglog.FieldDouble, F: 1.0}}}}}, defs, nil); r != "field" {
		t.Fatalf("float lt prune = %q, want field", r)
	}
	if r := pruneFile(fi, Query{Preds: []Pred{{Field: "tag", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: "a"}}}}}, defs, nil); r != "field" {
		t.Fatalf("string eq prune = %q, want field", r)
	}
}

func TestRewriteEncryptedPredsBranches(t *testing.T) {
	var mk secrets.MasterKey
	mk.ID = 1
	copy(mk.Key[:], []byte("0123456789abcdef0123456789abcdef"))
	kr, err := secrets.NewKeyRing(mk)
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	defs := map[string]msglog.FieldDef{
		"plain": {Name: "plain", Type: msglog.FieldString, Sensitive: false},
		"mrn":   {Name: "mrn", Type: msglog.FieldString, Sensitive: true},
	}
	preds := []Pred{
		{Field: "plain", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: "x"}}},
		{Field: "mrn", Op: OpNotNull},
		{Field: "mrn", Op: OpEq, Values: []msglog.Value{{Null: true}}},
	}
	out := rewriteEncryptedPreds(preds, "flow-1", defs, kr)
	if out[0].Values[0].S != "x" {
		t.Fatalf("non-sensitive predicate should be unchanged, got %+v", out[0])
	}
	if out[1].Op != OpNotNull {
		t.Fatalf("non-Eq/In sensitive predicate should be unchanged, got %+v", out[1])
	}
	if !out[2].Values[0].Null {
		t.Fatalf("null value should remain unchanged, got %+v", out[2])
	}
}

func TestSearchLimitTimeoutAndLiveFilters(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)
	tmp := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "cov.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	cat, err := msglog.NewCatalog(db, clk, filepath.Join(tmp, "parquet"))
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	ls, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatalf("livestore.New: %v", err)
	}
	const flowID = "flow-cov"
	ts1 := clk.Now().UnixNano()
	if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
		FlowID: flowID, MessageID: 1, SourceNodeID: "in1", ReceivedAtNs: ts1,
		InboundType: "hl7v2", MessageType: "ADT^A01", RawPayload: []byte("MSH|first-patient-payload"), Preset: flows.PresetProduction,
	}); err != nil {
		t.Fatalf("RecordReceiptT1 1: %v", err)
	}
	if err := ls.CommitFanoutT2(ctx, livestore.FanoutInput{
		FlowID: flowID, MessageID: 1, Preset: flows.PresetProduction,
		Source: livestore.NodeOutcome{NodeID: "in1", NodeKind: "input", Status: livestore.StatusTransformed},
		Children: []livestore.NodeOutcome{{
			NodeID: "out1", NodeKind: "output", NodeSeq: 1, Status: "SENT",
			Content: []livestore.ContentItem{{Stage: livestore.StageSent, DataType: "hl7v2", Payload: []byte("OUT:first")}},
		}},
	}); err != nil {
		t.Fatalf("CommitFanoutT2 1: %v", err)
	}

	clk.Advance(10 * time.Second)
	ts2 := clk.Now().UnixNano()
	if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
		FlowID: flowID, MessageID: 2, SourceNodeID: "in1", ReceivedAtNs: ts2,
		InboundType: "hl7v2", MessageType: "ADT^A08", RawPayload: []byte("MSH|second-patient-payload"), Preset: flows.PresetProduction,
	}); err != nil {
		t.Fatalf("RecordReceiptT1 2: %v", err)
	}
	if err := ls.CommitFanoutT2(ctx, livestore.FanoutInput{
		FlowID: flowID, MessageID: 2, Preset: flows.PresetProduction,
		Source: livestore.NodeOutcome{NodeID: "in1", NodeKind: "input", Status: livestore.StatusTransformed},
		Children: []livestore.NodeOutcome{{
			NodeID: "out2", NodeKind: "output", NodeSeq: 1, Status: "ERROR",
			Content: []livestore.ContentItem{{Stage: livestore.StageSent, DataType: "hl7v2", Payload: []byte("OUT:second")}},
		}},
	}); err != nil {
		t.Fatalf("CommitFanoutT2 2: %v", err)
	}

	s, err := NewSearcher(db, cat, nil, nil)
	if err != nil {
		t.Fatalf("NewSearcher: %v", err)
	}

	// Limit > 1000 clamping and Budget.Timeout > 0.
	res, err := s.Search(ctx, Query{
		FlowID: flowID,
		Limit:  5000,
		Budget: Budget{Timeout: 2 * time.Second},
	})
	if err != nil {
		t.Fatalf("Search limit/timeout: %v", err)
	}
	if len(res.Rows) < 2 {
		t.Fatalf("got %d rows, want >=2", len(res.Rows))
	}

	// Live filters + MaxPayloadBytes budget truncation.
	res, err = s.Search(ctx, Query{
		FlowID:      flowID,
		From:        ts2 - 1,
		To:          ts2 + 1,
		Status:      []string{"error"},
		Connector:   []string{"out2"},
		MessageType: []string{"ADT^A08"},
		Project:     []string{"sent"},
		Budget:      Budget{MaxPayloadBytes: 5},
	})
	if err != nil {
		t.Fatalf("Search filtered: %v", err)
	}
	if len(res.Rows) != 1 || res.Rows[0].Payloads["sent"] != "OUT:second" {
		t.Fatalf("expected 1 row with sent payload, got %+v", res)
	}
	// Second query with multiple matching rows triggers MaxPayloadBytes truncation.
	res, err = s.Search(ctx, Query{
		FlowID:  flowID,
		Project: []string{"raw"},
		Budget:  Budget{MaxPayloadBytes: 5},
	})
	if err != nil {
		t.Fatalf("Search budget: %v", err)
	}
	if !res.Truncated {
		t.Fatalf("expected truncated due to MaxPayloadBytes=5, got %+v", res)
	}

	// Live filter mismatch returns 0 hits.
	res, err = s.Search(ctx, Query{
		FlowID:      flowID,
		From:        ts2 - 1,
		To:          ts2 + 1,
		Status:      []string{"sent"},
		Connector:   []string{"out2"},
		MessageType: []string{"ADT^A08"},
	})
	if err != nil {
		t.Fatalf("Search mismatch: %v", err)
	}
	if len(res.Rows) != 0 {
		t.Fatalf("expected 0 mismatched rows, got %d", len(res.Rows))
	}

	// Payload filter miss with MaxPayloadBytes budget hit.
	res, err = s.Search(ctx, Query{
		FlowID:  flowID,
		Payload: &PayloadPred{Stage: "raw", Contains: "NO_MATCH_XYZ"},
		Budget:  Budget{MaxPayloadBytes: 5},
	})
	if err != nil {
		t.Fatalf("Search payload miss budget: %v", err)
	}
	if !res.Truncated {
		t.Fatalf("expected truncated on payload miss budget hit, got %+v", res)
	}

	// Pre-canceled context.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_, _ = s.Search(cctx, Query{FlowID: flowID})
}
