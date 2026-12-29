// SPDX-License-Identifier: MPL-2.0

package livestore

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func openTestLiveStore(t *testing.T) (*Store, *clock.Fake) {
	t.Helper()
	ctx := context.Background()
	clk := clock.NewFake(time.Unix(1700000000, 0).UTC())
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "live.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	st, err := New(db, clk, ids.NewGenerator(clk, nil))
	if err != nil {
		t.Fatal(err)
	}
	return st, clk
}

func TestMessageLifecycleQueueLeasesAndQueries(t *testing.T) {
	ctx := context.Background()
	st, clk := openTestLiveStore(t)

	if _, err := New(nil, nil, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("New(nil) expected validation error, got %v", err)
	}

	// Verify monotonic block allocator crosses blockSize boundary seamlessly
	var prev int64
	for i := 0; i < 70; i++ {
		id, err := st.NextMessageID(ctx, "flow1")
		if err != nil {
			t.Fatal(err)
		}
		if id <= prev {
			t.Fatalf("non-monotonic id %d <= %d", id, prev)
		}
		prev = id
	}

	// T1 Receipt
	if err := st.RecordReceiptT1(ctx, ReceiptInput{}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("invalid receipt should fail validation: %v", err)
	}
	msgID := int64(1)
	if err := st.RecordReceiptT1(ctx, ReceiptInput{
		FlowID:       "flow1",
		MessageID:    msgID,
		SourceNodeID: "in1",
		MessageType:  "ADT^A01",
		InboundType:  "hl7v2",
		RawPayload:   []byte("MSH|^~\\&|S|F|R|F|2024||ADT^A01|1|P|2.5.1\r"),
		SourceMap:    map[string]string{"remote_addr": "127.0.0.1"},
		Preset:       flows.PresetDevelopment,
	}); err != nil {
		t.Fatal(err)
	}

	// T2 Fanout
	if err := st.CommitFanoutT2(ctx, FanoutInput{
		FlowID:      "flow1",
		MessageID:   msgID,
		MessageType: "ADT^A01",
		Preset:      flows.PresetDevelopment,
		Source: NodeOutcome{
			NodeID:   "in1",
			NodeKind: "input",
			NodeSeq:  0,
			Status:   StatusTransformed,
			Metadata: map[string]string{"patient_id": "MRN-42"},
			Maps:     map[string]map[string]any{"flow": {"k": "v"}},
			Content:  []ContentItem{{Stage: StageTransformed, DataType: "hl7v2", Payload: []byte("XFORM")}},
		},
		Children: []NodeOutcome{
			{
				NodeID:        "out1",
				NodeKind:      "output",
				NodeSeq:       1,
				Status:        StatusQueued,
				QueueState:    QueueReady,
				NextAttemptNs: clk.Now().UnixNano(),
				Metadata:      map[string]string{"patient_id": "MRN-42"},
				Content:       []ContentItem{{Stage: StageEncoded, DataType: "hl7v2", Payload: []byte("ENCODED_1")}},
			},
			{
				NodeID:   "out_flt",
				NodeKind: "output",
				NodeSeq:  2,
				Status:   StatusFiltered,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Claim & lease expiry reap & retry & eventual SENT
	claimed, err := st.ClaimReady(ctx, "flow1", "out1", clk.Now(), 30*time.Second, 5)
	if err != nil || len(claimed) != 1 || string(claimed[0].Payload) != "ENCODED_1" {
		t.Fatalf("ClaimReady = (%+v, %v)", claimed, err)
	}
	staleTok := claimed[0].LeaseToken

	clk.Advance(45 * time.Second)
	reaped, err := st.ReapExpiredLeases(ctx, "flow1", clk.Now())
	if err != nil || reaped != 1 {
		t.Fatalf("ReapExpiredLeases = (%d, %v), want 1", reaped, err)
	}

	// Stale token rejected
	applied, err := st.RecordOutcome(ctx, OutcomeInput{
		FlowID: "flow1", MessageID: msgID, NodeID: "out1", LeaseToken: staleTok, Status: StatusSent,
	})
	if err != nil || applied {
		t.Fatalf("stale lease token should not apply: applied=%v err=%v", applied, err)
	}

	// Re-claim -> transient QUEUED retry -> SENT
	claimed2, err := st.ClaimReady(ctx, "flow1", "out1", clk.Now(), 30*time.Second, 5)
	if err != nil || len(claimed2) != 1 {
		t.Fatalf("re-ClaimReady failed: %+v %v", claimed2, err)
	}
	applied, err = st.RecordOutcome(ctx, OutcomeInput{
		FlowID: "flow1", MessageID: msgID, NodeID: "out1", LeaseToken: claimed2[0].LeaseToken,
		Status: StatusQueued, NextAttemptNs: clk.Now().UnixNano(), ErrorText: "temp error",
	})
	if err != nil || !applied {
		t.Fatalf("retry RecordOutcome failed: %v", err)
	}

	claimed3, _ := st.ClaimReady(ctx, "flow1", "out1", clk.Now(), 30*time.Second, 5)
	applied, err = st.RecordOutcome(ctx, OutcomeInput{
		FlowID: "flow1", MessageID: msgID, NodeID: "out1", LeaseToken: claimed3[0].LeaseToken,
		Status: StatusSent, Preset: flows.PresetProduction,
		Content: []ContentItem{{Stage: StageResponse, DataType: "hl7v2", Payload: []byte("MSA|AA|1")}},
	})
	if err != nil || !applied {
		t.Fatalf("SENT RecordOutcome failed: %v", err)
	}

	// ListMessages with metadata filter + GetMessageDetail + FlowStats + Reprocess/Retry/Resolve
	list, err := st.ListMessages(ctx, ListFilter{FlowID: "flow1", Status: StatusSent, MetaKey: "patient_id", MetaValue: "MRN-42"})
	if err != nil || len(list) != 1 || list[0].MessageID != msgID {
		t.Fatalf("ListMessages = (%+v, %v)", list, err)
	}
	detMetaOnly, err := st.GetMessageDetail(ctx, "flow1", msgID, false)
	if err != nil || len(detMetaOnly.Nodes) != 3 || len(detMetaOnly.Nodes[0].Content) != 0 {
		t.Fatalf("GetMessageDetail(false) unexpected: %+v %v", detMetaOnly, err)
	}
	detFull, err := st.GetMessageDetail(ctx, "flow1", msgID, true)
	if err != nil || len(detFull.Nodes[0].Content) == 0 {
		t.Fatalf("GetMessageDetail(true) missing content: %+v %v", detFull, err)
	}
	_, rawBytes, srcMap, err := st.LoadRawForReprocess(ctx, "flow1", msgID)
	if err != nil || len(rawBytes) == 0 || srcMap["remote_addr"] != "127.0.0.1" {
		t.Fatalf("LoadRawForReprocess unexpected: %q %+v %v", rawBytes, srcMap, err)
	}

	if err := st.RetryNode(ctx, "flow1", msgID, "out1"); err != nil {
		t.Fatal(err)
	}
	if err := st.ResolveNode(ctx, "flow1", msgID, "out1"); err != nil {
		t.Fatal(err)
	}
	if err := st.RetryNode(ctx, "flow1", msgID, "missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("missing RetryNode should return NotFound, got %v", err)
	}
	if err := st.ResolveNode(ctx, "flow1", msgID, "missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("missing ResolveNode should return NotFound, got %v", err)
	}

	stats, err := st.GetFlowStats(ctx, "flow1")
	if err != nil || stats.Received != 1 || stats.Sent != 1 {
		t.Fatalf("GetFlowStats = %+v err=%v", stats, err)
	}
	snap := st.GetFlowStatsSnapshot("flow1")
	if snap.Received != 1 || snap.Sent != 1 || snap.Queued != 0 {
		t.Fatalf("GetFlowStatsSnapshot = %+v", snap)
	}
	allStats := st.AllFlowStats()
	if allStats["flow1"].Received != 1 || allStats["flow1"].Sent != 1 {
		t.Fatalf("AllFlowStats = %+v", allStats)
	}

	// Extra error/preset branches for >= 85% coverage
	if _, err := st.GetFlowStats(ctx, "unseen_flow"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.LoadRawForReprocess(ctx, "flow1", 9999); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("missing LoadRawForReprocess should fail NotFound, got %v", err)
	}
	if _, err := st.GetMessageDetail(ctx, "flow1", 9999, false); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("missing GetMessageDetail should fail NotFound, got %v", err)
	}
	if _, err := st.UpdateLibrary(ctx, "missing", "", ""); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("missing UpdateLibrary should fail NotFound, got %v", err)
	}
	if _, err := st.PublishLibrary(ctx, "missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("missing PublishLibrary should fail NotFound, got %v", err)
	}
	if err := st.RecordReceiptT1(ctx, ReceiptInput{
		FlowID: "flow_metaonly", MessageID: 1, SourceNodeID: "in1",
		InboundType: "raw", RawPayload: []byte("raw"), Preset: flows.PresetMetadataOnly,
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.CommitFanoutT2(ctx, FanoutInput{
		FlowID: "flow_metaonly", MessageID: 1, Preset: flows.PresetDisabled,
		Source:   NodeOutcome{NodeID: "in1", NodeKind: "input", Status: StatusError, ErrorText: "src fail"},
		Children: []NodeOutcome{{NodeID: "o1", NodeKind: "output", NodeSeq: 1, Status: StatusError, ErrorText: "fail"}},
	})
}

func TestLibrariesAndLookupTablesCRUD(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestLiveStore(t)

	if _, err := st.CreateLibrary(ctx, "", "", ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("empty library name should fail validation: %v", err)
	}
	lib, err := st.CreateLibrary(ctx, "lib.hl7", "HL7 helpers", `local M = {}; return M`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateLibrary(ctx, "lib.hl7", "dup", ""); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("duplicate library name should fail conflict: %v", err)
	}
	updated, err := st.UpdateLibrary(ctx, lib.ID, "Updated", `local M = {v=2}; return M`)
	if err != nil || updated.DraftVersion != 2 {
		t.Fatalf("UpdateLibrary = (%+v, %v)", updated, err)
	}
	pub, err := st.PublishLibrary(ctx, lib.ID)
	if err != nil || pub.PublishedVersion != 1 || pub.PublishedHash == "" {
		t.Fatalf("PublishLibrary = (%+v, %v)", pub, err)
	}
	sources, err := st.PublishedLibrarySources(ctx)
	if err != nil || sources["lib.hl7"].Version != pub.PublishedHash {
		t.Fatalf("PublishedLibrarySources = (%+v, %v)", sources, err)
	}
	if err := st.DeleteLibrary(ctx, lib.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteLibrary(ctx, "missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("DeleteLibrary missing should fail NotFound, got %v", err)
	}

	// Lookup tables
	if _, err := st.PutLookupTable(ctx, "", "", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("empty lookup name should error: %v", err)
	}
	if _, err := st.PutLookupTable(ctx, "gender", "Gender map", map[string]string{"M": "male"}); err != nil {
		t.Fatal(err)
	}
	maps, err := st.AllLookupMaps(ctx)
	if err != nil || maps["gender"]["M"] != "male" {
		t.Fatalf("AllLookupMaps = (%+v, %v)", maps, err)
	}
	if err := st.DeleteLookupTable(ctx, "gender"); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteLookupTable(ctx, "missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("DeleteLookupTable missing should fail NotFound, got %v", err)
	}
}

func TestLiveStoreCoverageEdges(t *testing.T) {
	ctx := context.Background()
	if _, err := New(nil, nil, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("New(nil) should fail validation: %v", err)
	}
	clk := clock.NewFake(time.Unix(1700000000, 0).UTC())
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "edges.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	st, err := New(db, nil, nil)
	if err != nil {
		t.Fatalf("New with nil clk/idg should default cleanly: %v", err)
	}

	// deriveMessageStatus coverage across all branches
	cases := []struct {
		src      NodeOutcome
		children []NodeOutcome
		want     string
	}{
		{NodeOutcome{Status: StatusError}, nil, StatusError},
		{NodeOutcome{Status: StatusFiltered}, nil, StatusFiltered},
		{NodeOutcome{Status: StatusTransformed}, []NodeOutcome{{Status: StatusError}, {Status: StatusSent}}, StatusError},
		{NodeOutcome{Status: StatusTransformed}, []NodeOutcome{{Status: StatusQueued}, {Status: StatusSent}}, StatusQueued},
		{NodeOutcome{Status: StatusTransformed}, []NodeOutcome{{Status: StatusSent}, {Status: StatusFiltered}}, StatusSent},
		{NodeOutcome{Status: StatusTransformed}, []NodeOutcome{{Status: StatusFiltered}}, StatusTransformed},
	}
	for _, tc := range cases {
		if got := deriveMessageStatus(tc.src, tc.children); got != tc.want {
			t.Errorf("deriveMessageStatus(%v, %v) = %s, want %s", tc.src.Status, tc.children, got, tc.want)
		}
	}

	// Lookup/Library empty & not-found guards
	if _, err := st.GetLibrary(ctx, "nonexistent"); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("GetLibrary missing should fail NotFound: %v", err)
	}
	if _, err := st.ListLibraries(ctx); err != nil {
		t.Errorf("ListLibraries empty failed: %v", err)
	}
	if _, err := st.ListLookupTables(ctx); err != nil {
		t.Errorf("ListLookupTables empty failed: %v", err)
	}
	if _, err := st.GetFlowStats(ctx, "unknown-flow"); err != nil {
		t.Errorf("GetFlowStats unknown should return zero stats cleanly: %v", err)
	}

	// Metadata, maps, content stages, presets, ClaimReady default limit/TTL, RecordOutcome branches
	mid, err := st.NextMessageID(ctx, "fedge")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordReceiptT1(ctx, ReceiptInput{
		FlowID:       "fedge",
		MessageID:    mid,
		SourceNodeID: "in1",
		InboundType:  "hl7v2",
		MessageType:  "ADT^A01",
		RawPayload:   []byte("RAW"),
		Preset:       flows.PresetDevelopment,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CommitFanoutT2(ctx, FanoutInput{
		FlowID:    "fedge",
		MessageID: mid,
		Preset:    flows.PresetDevelopment,
		Source: NodeOutcome{
			NodeID:   "in1",
			NodeKind: "input",
			Status:   StatusTransformed,
			Content:  []ContentItem{{Stage: StageTransformed, DataType: "hl7v2", Payload: []byte("XFORM")}},
			Metadata: map[string]string{"s": "v", "k2": "42"},
			Maps:     map[string]map[string]any{"flow_map": {"k": "v"}},
		},
		Children: []NodeOutcome{
			{
				NodeID:        "out1",
				NodeKind:      "output",
				NodeSeq:       1,
				Status:        StatusQueued,
				QueueState:    QueueReady,
				NextAttemptNs: time.Now().Add(-time.Second).UnixNano(),
				Content:       []ContentItem{{Stage: StageEncoded, DataType: "hl7v2", Payload: []byte("ENC")}},
				Metadata:      map[string]string{"s": "v"},
				Maps:          map[string]map[string]any{"connector_map": {"c": "1"}},
			},
			{
				NodeID:   "out2",
				NodeKind: "output",
				NodeSeq:  2,
				Status:   StatusFiltered,
				Content:  []ContentItem{{Stage: StageTransformed, DataType: "hl7v2", Payload: []byte("FLT")}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// ClaimReady with default limit/leaseTTL
	claimed, err := st.ClaimReady(ctx, "fedge", "out1", time.Now().Add(time.Minute), 0, 0)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimReady = (%+v, %v)", claimed, err)
	}
	// Empty claim on second try while leased
	if empty, err := st.ClaimReady(ctx, "fedge", "out1", time.Now().Add(time.Minute), time.Minute, 5); err != nil || len(empty) != 0 {
		t.Fatalf("second ClaimReady = (%+v, %v)", empty, err)
	}

	// RecordOutcome: wrong lease -> applied=false; QUEUED retry -> reclaim -> ERROR -> retry -> reclaim -> SENT
	if ok, err := st.RecordOutcome(ctx, OutcomeInput{
		FlowID: "fedge", MessageID: mid, NodeID: "out1", LeaseToken: "wrong", Status: StatusSent, Preset: flows.PresetDevelopment,
	}); err != nil || ok {
		t.Fatalf("wrong lease RecordOutcome = (%v, %v)", ok, err)
	}
	if ok, err := st.RecordOutcome(ctx, OutcomeInput{
		FlowID: "fedge", MessageID: mid, NodeID: "out1", LeaseToken: claimed[0].LeaseToken, Status: StatusQueued,
		Preset: flows.PresetDevelopment, NextAttemptNs: time.Now().Add(-time.Second).UnixNano(), ErrorText: "busy",
		Content: []ContentItem{{Stage: StageSent, DataType: "hl7v2", Payload: []byte("SENT1")}, {Stage: StageResponse, DataType: "hl7v2", Payload: []byte("AE")}},
	}); err != nil || !ok {
		t.Fatalf("QUEUED RecordOutcome = (%v, %v)", ok, err)
	}
	claimed2, err := st.ClaimReady(ctx, "fedge", "out1", time.Now().Add(time.Minute), time.Minute, 5)
	if err != nil || len(claimed2) != 1 {
		t.Fatalf("re-claim after retry = (%+v, %v)", claimed2, err)
	}
	if ok, err := st.RecordOutcome(ctx, OutcomeInput{
		FlowID: "fedge", MessageID: mid, NodeID: "out1", LeaseToken: claimed2[0].LeaseToken, Status: StatusError,
		Preset: flows.PresetDevelopment, ErrorText: "permanent",
	}); err != nil || !ok {
		t.Fatalf("ERROR RecordOutcome = (%v, %v)", ok, err)
	}
	if err := st.RetryNode(ctx, "fedge", mid, "out1"); err != nil {
		t.Fatal(err)
	}
	claimed3, err := st.ClaimReady(ctx, "fedge", "out1", time.Now().Add(time.Minute), time.Minute, 5)
	if err != nil || len(claimed3) != 1 {
		t.Fatalf("re-claim after RetryNode = (%+v, %v)", claimed3, err)
	}
	if ok, err := st.RecordOutcome(ctx, OutcomeInput{
		FlowID: "fedge", MessageID: mid, NodeID: "out1", LeaseToken: claimed3[0].LeaseToken, Status: StatusSent,
		Preset:  flows.PresetDevelopment,
		Content: []ContentItem{{Stage: StageSent, DataType: "hl7v2", Payload: []byte("SENT2")}, {Stage: StageResponse, DataType: "hl7v2", Payload: []byte("AA")}},
	}); err != nil || !ok {
		t.Fatalf("SENT RecordOutcome = (%v, %v)", ok, err)
	}
	if det, err := st.GetMessageDetail(ctx, "fedge", mid, true); err != nil || len(det.Nodes) != 3 {
		t.Fatalf("GetMessageDetail = (%+v, %v)", det, err)
	}
	if _, err := st.ListMessages(ctx, ListFilter{FlowID: "fedge", Status: StatusSent, MessageType: "ADT^A01", MetaKey: "s", MetaValue: "v", AfterID: mid + 10, Limit: 10}); err != nil {
		t.Fatalf("ListMessages filtered failed: %v", err)
	}
	if err := st.RetryNode(ctx, "fedge", 99999, "out1"); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("RetryNode missing should fail NotFound: %v", err)
	}
	if err := st.ResolveNode(ctx, "fedge", 99999, "out1"); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("ResolveNode missing should fail NotFound: %v", err)
	}
	// Exercise GetLibrary found, ListLibraries/ListLookupTables non-empty, ReapExpiredLeases, and RecordReceiptT1 validation
	if err := st.RecordReceiptT1(ctx, ReceiptInput{}); !errs.HasKind(err, errs.KindValidation) {
		t.Errorf("RecordReceiptT1 empty should fail validation: %v", err)
	}
	lib2, err := st.CreateLibrary(ctx, "lib.edge", "d", "return {}")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := st.GetLibrary(ctx, lib2.ID); err != nil || got.Name != "lib.edge" {
		t.Errorf("GetLibrary = (%+v, %v)", got, err)
	}
	if libs, err := st.ListLibraries(ctx); err != nil || len(libs) == 0 {
		t.Errorf("ListLibraries non-empty = (%d, %v)", len(libs), err)
	}
	if _, err := st.PutLookupTable(ctx, "t.edge", "d", map[string]string{"a": "b"}); err != nil {
		t.Fatal(err)
	}
	if tbls, err := st.ListLookupTables(ctx); err != nil || len(tbls) == 0 {
		t.Errorf("ListLookupTables non-empty = (%d, %v)", len(tbls), err)
	}
	// Claim + reap expired lease + RecordReceiptT1 with SourceMap & PresetProduction
	mid2, err := st.NextMessageID(ctx, "fedge")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordReceiptT1(ctx, ReceiptInput{
		FlowID: "fedge", MessageID: mid2, SourceNodeID: "in1", InboundType: "json",
		RawPayload: []byte(`{"a":1}`), SourceMap: map[string]string{"remote": "127.0.0.1"}, Preset: flows.PresetProduction,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CommitFanoutT2(ctx, FanoutInput{
		FlowID: "fedge", MessageID: mid2, Preset: flows.PresetProduction,
		Source: NodeOutcome{NodeID: "in1", NodeKind: "input", Status: StatusTransformed},
		Children: []NodeOutcome{{
			NodeID: "out1", NodeKind: "output", NodeSeq: 1, Status: StatusQueued,
			QueueState: QueueReady, NextAttemptNs: time.Now().Add(-time.Second).UnixNano(),
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimReady(ctx, "fedge", "out1", time.Now().Add(time.Minute), time.Second, 5); err != nil {
		t.Fatal(err)
	}
	if reaped, err := st.ReapExpiredLeases(ctx, "fedge", time.Now().Add(2*time.Hour)); err != nil || reaped != 1 {
		t.Errorf("ReapExpiredLeases = (%d, %v)", reaped, err)
	}
	// Cover storeNodeArtifacts skipped stage + empty map + filtered source + empty ListMessages
	mid3, err := st.NextMessageID(ctx, "fedge")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordReceiptT1(ctx, ReceiptInput{
		FlowID: "fedge", MessageID: mid3, SourceNodeID: "in1", InboundType: "raw",
		RawPayload: []byte("raw"), Preset: flows.PresetMetadataOnly,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CommitFanoutT2(ctx, FanoutInput{
		FlowID: "fedge", MessageID: mid3, Preset: flows.PresetMetadataOnly,
		Source: NodeOutcome{
			NodeID:   "in1",
			NodeKind: "input",
			Status:   StatusFiltered,
			Content:  []ContentItem{{Stage: StageTransformed, DataType: "raw", Payload: []byte("skip")}},
			Maps:     map[string]map[string]any{"empty_map": {}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ListMessages(ctx, ListFilter{FlowID: "no-such-flow"}); err != nil {
		t.Errorf("ListMessages empty flow failed: %v", err)
	}
}

func TestLiveAndLifetimeStatsHistoryAndPersistence(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Unix(1700000100, 0).UTC())
	dbPath := filepath.Join(t.TempDir(), "stats.db")
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       dbPath,
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	idg := ids.NewGenerator(clk, nil)
	st, err := New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}

	nowNs := clk.Now().UnixNano()
	st.addFlowStats("f_stats", 3, 1, 2, 0, 2, 0, nowNs)
	clk.Advance(2 * time.Second)
	st.addFlowStats("f_stats", 2, 0, 2, 0, 1, 1, clk.Now().UnixNano())

	live := st.GetFlowStatsSnapshot("f_stats")
	life := st.GetLifetimeFlowStatsSnapshot("f_stats")
	if live.Received != 5 || live.Sent != 3 || live.Errored != 1 || live.Filtered != 1 {
		t.Fatalf("unexpected live stats: %+v", live)
	}
	if life.Received != 5 || life.Sent != 3 || life.Errored != 1 || life.Filtered != 1 {
		t.Fatalf("unexpected lifetime stats: %+v", life)
	}
	hist := st.GetFlowStatsHistory("f_stats")
	if len(hist) != 2 || hist[0].Received != 3 || hist[1].Received != 2 || hist[1].Errored != 1 {
		t.Fatalf("unexpected history buckets: %+v", hist)
	}

	// Reset live stats clears live & history while preserving lifetime.
	st.ResetLiveFlowStats("f_stats")
	if got := st.GetFlowStatsSnapshot("f_stats"); got.Received != 0 || got.Sent != 0 {
		t.Fatalf("expected live stats reset to 0, got %+v", got)
	}
	if got := st.GetFlowStatsHistory("f_stats"); len(got) != 0 {
		t.Fatalf("expected history cleared on live reset, got %+v", got)
	}
	if got := st.GetLifetimeFlowStatsSnapshot("f_stats"); got.Received != 5 || got.Sent != 3 || got.Errored != 1 {
		t.Fatalf("expected lifetime stats preserved after live reset, got %+v", got)
	}

	// Flush to SQLite, reopen DB + Store, and verify lifetime counters reload while live starts at 0.
	if err := st.FlushLifetimeStats(ctx); err != nil {
		t.Fatalf("FlushLifetimeStats: %v", err)
	}
	_ = db.Close()

	db2, err := sqlite.Open(ctx, sqlite.Options{
		Path:       dbPath,
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	st2, err := New(db2, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	if got := st2.GetFlowStatsSnapshot("f_stats"); got.Received != 0 {
		t.Fatalf("expected fresh live stats = 0 after restart, got %+v", got)
	}
	if got := st2.GetLifetimeFlowStatsSnapshot("f_stats"); got.Received != 5 || got.Sent != 3 || got.Errored != 1 {
		t.Fatalf("expected reloaded lifetime stats after restart, got %+v", got)
	}
}
