// SPDX-License-Identifier: MPL-2.0

package livestore

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func makeTestMasterKey(id uint32, fill byte) secrets.MasterKey {
	var mk secrets.MasterKey
	mk.ID = id
	for i := range mk.Key {
		mk.Key[i] = fill + byte(i)
	}
	return mk
}

func TestPausedOrderingKeysAndFIFOClaimReady(t *testing.T) {
	ctx := context.Background()
	st, clk := openTestLiveStore(t)
	nowNs := clk.Now().UnixNano()

	// Seed 3 messages: m1 & m2 share ordering_key "MRN-1", m3 has "MRN-2".
	for _, tc := range []struct {
		id     int64
		ordKey string
		tok    string
	}{
		{1, "MRN-1", ""},
		{2, "MRN-1", ""},
		{3, "MRN-2", "preset-tok"},
	} {
		if err := st.RecordReceiptT1(ctx, ReceiptInput{
			FlowID:       "ford",
			MessageID:    tc.id,
			SourceNodeID: "in1",
			InboundType:  "hl7v2",
			RawPayload:   []byte("RAW"),
			Preset:       flows.PresetDevelopment,
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.CommitFanoutT2(ctx, FanoutInput{
			FlowID:    "ford",
			MessageID: tc.id,
			Preset:    flows.PresetDevelopment,
			Source:    NodeOutcome{NodeID: "in1", NodeKind: "input", Status: StatusTransformed},
			Children: []NodeOutcome{{
				NodeID:        "out1",
				NodeKind:      "output",
				NodeSeq:       1,
				Status:        StatusQueued,
				QueueState:    QueueReady,
				OrderingKey:   tc.ordKey,
				LeaseToken:    tc.tok,
				LeaseUntilNs:  nowNs,
				NextAttemptNs: nowNs,
				Content:       []ContentItem{{Stage: StageEncoded, DataType: "hl7v2", Payload: []byte("ENC")}},
			}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// ClaimReady with limit=3 should claim at most 1 item per ordering key (m1 and m3).
	claimed, err := st.ClaimReady(ctx, "ford", "out1", clk.Now(), time.Minute, 3)
	if err != nil {
		t.Fatalf("ClaimReady: %v", err)
	}
	if len(claimed) != 2 {
		t.Fatalf("expected 2 claimed items (1 per key), got %d: %+v", len(claimed), claimed)
	}
	if claimed[0].MessageID != 1 || claimed[1].MessageID != 3 {
		t.Fatalf("unexpected claimed order: %+v", claimed)
	}

	// While m1 is SENDING, m2 must be head-of-line blocked.
	blocked, err := st.ClaimReady(ctx, "ford", "out1", clk.Now(), time.Minute, 5)
	if err != nil || len(blocked) != 0 {
		t.Fatalf("expected m2 blocked behind m1, got (%+v, %v)", blocked, err)
	}

	// Record ERROR on m1 -> pauses ordering key "MRN-1".
	applied, err := st.RecordOutcome(ctx, OutcomeInput{
		FlowID:       "ford",
		MessageID:    1,
		NodeID:       "out1",
		OrderingKey:  "MRN-1",
		PoisonPolicy: flows.PoisonPauseKey,
		LeaseToken:   claimed[0].LeaseToken,
		Status:       StatusError,
		ErrorText:    "poison payload",
	})
	if err != nil || !applied {
		t.Fatalf("RecordOutcome ERROR: applied=%v err=%v", applied, err)
	}

	// While MRN-1 is paused, m2 cannot be claimed.
	pausedClaim, err := st.ClaimReady(ctx, "ford", "out1", clk.Now(), time.Minute, 5)
	if err != nil || len(pausedClaim) != 0 {
		t.Fatalf("expected m2 skipped while paused, got (%+v, %v)", pausedClaim, err)
	}

	// ListPausedOrderingKeys with and without nodeID filter.
	allPaused, err := st.ListPausedOrderingKeys(ctx, "ford", "")
	if err != nil || len(allPaused) != 1 || allPaused[0].OrderingKey != "MRN-1" {
		t.Fatalf("ListPausedOrderingKeys(all) = (%+v, %v)", allPaused, err)
	}
	filteredPaused, err := st.ListPausedOrderingKeys(ctx, "ford", "out1")
	if err != nil || len(filteredPaused) != 1 {
		t.Fatalf("ListPausedOrderingKeys(out1) = (%+v, %v)", filteredPaused, err)
	}

	// ResumeOrderingKey clears the lock and allows m2 to be claimed.
	if err := st.ResumeOrderingKey(ctx, "ford", "out1", "MRN-1"); err != nil {
		t.Fatalf("ResumeOrderingKey: %v", err)
	}
	afterResume, err := st.ListPausedOrderingKeys(ctx, "ford", "out1")
	if err != nil || len(afterResume) != 0 {
		t.Fatalf("expected no paused keys after resume, got (%+v, %v)", afterResume, err)
	}
	claimedM2, err := st.ClaimReady(ctx, "ford", "out1", clk.Now(), time.Minute, 5)
	if err != nil || len(claimedM2) != 1 || claimedM2[0].MessageID != 2 {
		t.Fatalf("expected m2 claimed after resume, got (%+v, %v)", claimedM2, err)
	}

	// Pause MRN-1 via m2 ERROR, then verify RetryNode unblocks it.
	if ok, err := st.RecordOutcome(ctx, OutcomeInput{
		FlowID:      "ford",
		MessageID:   2,
		NodeID:      "out1",
		OrderingKey: "MRN-1",
		LeaseToken:  claimedM2[0].LeaseToken,
		Status:      StatusError,
		ErrorText:   "fail again",
	}); err != nil || !ok {
		t.Fatalf("RecordOutcome m2 ERROR: ok=%v err=%v", ok, err)
	}
	if err := st.RetryNode(ctx, "ford", 2, "out1"); err != nil {
		t.Fatalf("RetryNode: %v", err)
	}
	if p, err := st.ListPausedOrderingKeys(ctx, "ford", "out1"); err != nil || len(p) != 0 {
		t.Fatalf("expected RetryNode to clear paused key, got (%+v, %v)", p, err)
	}

	// Re-claim m2, pause again, then verify ResolveNode unblocks it.
	claimedM2b, err := st.ClaimReady(ctx, "ford", "out1", clk.Now(), time.Minute, 5)
	if err != nil || len(claimedM2b) != 1 {
		t.Fatalf("re-claim m2: (%+v, %v)", claimedM2b, err)
	}
	if ok, err := st.RecordOutcome(ctx, OutcomeInput{
		FlowID:      "ford",
		MessageID:   2,
		NodeID:      "out1",
		OrderingKey: "MRN-1",
		LeaseToken:  claimedM2b[0].LeaseToken,
		Status:      StatusError,
		ErrorText:   "resolve me",
	}); err != nil || !ok {
		t.Fatalf("RecordOutcome m2b ERROR: ok=%v err=%v", ok, err)
	}
	if err := st.ResolveNode(ctx, "ford", 2, "out1"); err != nil {
		t.Fatalf("ResolveNode: %v", err)
	}
	if p, err := st.ListPausedOrderingKeys(ctx, "ford", "out1"); err != nil || len(p) != 0 {
		t.Fatalf("expected ResolveNode to clear paused key, got (%+v, %v)", p, err)
	}
}

func TestEncryptionErrorBranches(t *testing.T) {
	ctx := context.Background()
	st, _ := openTestLiveStore(t)

	// Nil receiver SetEncryption is a safe no-op.
	var nilStore *Store
	nilStore.SetEncryption(nil, false)

	// Missing keyring when encryption enabled.
	st.SetEncryption(nil, true)
	if _, err := st.sealLiveBytes("live_content", "f", 1, "in1", StageRaw, []byte("secret")); err == nil || !strings.Contains(err.Error(), "livestore_key_unavailable") {
		t.Fatalf("expected livestore_key_unavailable, got %v", err)
	}
	if _, err := st.sealLiveMapJSON("f", 1, "in1", "source", []byte(`{"a":1}`)); err == nil {
		t.Fatal("expected sealLiveMapJSON error without keyring")
	}

	// Corrupt ciphertext / missing keyring / unknown key / wrong AAD on openLiveBytes.
	k1 := makeTestMasterKey(1, 0x11)
	k2 := makeTestMasterKey(2, 0x22)
	r1, err := secrets.NewKeyRing(k1)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := secrets.NewKeyRing(k2)
	if err != nil {
		t.Fatal(err)
	}

	st.SetEncryption(r1, true)
	sealed, err := st.sealLiveBytes("live_content", "f", 1, "in1", StageRaw, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.openLiveBytes("live_content", "f", 1, "in1", StageRaw, []byte(liveEncMagic+"short")); err == nil || !strings.Contains(err.Error(), "invalid_livestore_ciphertext") {
		t.Fatalf("expected invalid_livestore_ciphertext, got %v", err)
	}
	st.SetEncryption(nil, false)
	if _, err := st.openLiveBytes("live_content", "f", 1, "in1", StageRaw, sealed); err == nil || !strings.Contains(err.Error(), "livestore_key_unavailable") {
		t.Fatalf("expected missing keyring decrypt error, got %v", err)
	}
	st.SetEncryption(r2, true)
	if _, err := st.openLiveBytes("live_content", "f", 1, "in1", StageRaw, sealed); err == nil || !strings.Contains(err.Error(), "not in keyring") {
		t.Fatalf("expected unknown key id error, got %v", err)
	}
	st.SetEncryption(r1, true)
	if _, err := st.openLiveBytes("live_content", "f", 2, "in1", StageRaw, sealed); err == nil || !strings.Contains(err.Error(), "livestore_decrypt_failed") {
		t.Fatalf("expected decrypt failure on wrong AAD, got %v", err)
	}

	// openLiveMapJSON invalid base64 and decrypt failure propagation.
	if _, err := st.openLiveMapJSON("f", 1, "in1", "source", liveEncTextPrefix+"!!!not-base64!!!"); err == nil || !strings.Contains(err.Error(), "invalid_livestore_map_ciphertext") {
		t.Fatalf("expected invalid_livestore_map_ciphertext, got %v", err)
	}
	sealedMap, err := st.sealLiveMapJSON("f", 1, "in1", "source", []byte(`{"k":"v"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.openLiveMapJSON("f", 99, "in1", "source", sealedMap); err == nil {
		t.Fatal("expected openLiveMapJSON decrypt failure on wrong AAD")
	}

	// Round-trip encrypted receipt -> LoadRawForReprocess -> GetMessageDetail.
	if err := st.RecordReceiptT1(ctx, ReceiptInput{
		FlowID:       "fenc",
		MessageID:    1,
		SourceNodeID: "in1",
		InboundType:  "hl7v2",
		RawPayload:   []byte("PHI"),
		SourceMap:    map[string]string{"correlation_id": "c1"},
		Preset:       flows.PresetDevelopment,
	}); err != nil {
		t.Fatal(err)
	}
	_, raw, srcMap, err := st.LoadRawForReprocess(ctx, "fenc", 1)
	if err != nil || !bytes.Equal(raw, []byte("PHI")) || srcMap["correlation_id"] != "c1" {
		t.Fatalf("LoadRawForReprocess encrypted = (%q, %+v, %v)", raw, srcMap, err)
	}
	det, err := st.GetMessageDetail(ctx, "fenc", 1, true)
	if err != nil || det.Nodes[0].Content[StageRaw].Payload != "PHI" {
		t.Fatalf("GetMessageDetail encrypted = (%+v, %v)", det, err)
	}

	// Unencodable map value triggers storeNodeArtifacts json.Marshal error.
	err = st.db.Submit(ctx, sqlite.Unit{
		Flow: "fenc",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			return st.storeNodeArtifacts(ctx, tx, "fenc", 1, flows.PresetDevelopment, NodeOutcome{
				NodeID: "in1",
				Maps:   map[string]map[string]any{"bad": {"fn": func() {}}},
			})
		},
	})
	if err == nil {
		t.Fatal("expected error marshaling unsupported map value")
	}
}

func TestClosedDBErrorBranches(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Unix(1700000000, 0).UTC())
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "closed.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := New(db, clk, ids.NewGenerator(clk, nil))
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	if _, err := st.NextMessageID(ctx, "f"); err == nil {
		t.Error("expected NextMessageID error")
	}
	if err := st.RecordReceiptT1(ctx, ReceiptInput{FlowID: "f", MessageID: 1, SourceNodeID: "in1"}); err == nil {
		t.Error("expected RecordReceiptT1 error")
	}
	if err := st.CommitFanoutT2(ctx, FanoutInput{FlowID: "f", MessageID: 1}); err == nil {
		t.Error("expected CommitFanoutT2 error")
	}
	if _, err := st.ClaimReady(ctx, "f", "o", clk.Now(), time.Second, 1); err == nil {
		t.Error("expected ClaimReady error")
	}
	if _, err := st.RecordOutcome(ctx, OutcomeInput{FlowID: "f", MessageID: 1, NodeID: "o"}); err == nil {
		t.Error("expected RecordOutcome error")
	}
	if _, err := st.ReapExpiredLeases(ctx, "f", clk.Now()); err == nil {
		t.Error("expected ReapExpiredLeases error")
	}
	if err := st.RetryNode(ctx, "f", 1, "o"); err == nil {
		t.Error("expected RetryNode error")
	}
	if err := st.ResolveNode(ctx, "f", 1, "o"); err == nil {
		t.Error("expected ResolveNode error")
	}
	if _, err := st.ListPausedOrderingKeys(ctx, "f", "o"); err == nil {
		t.Error("expected ListPausedOrderingKeys error")
	}
	if _, _, _, err := st.LoadRawForReprocess(ctx, "f", 1); err == nil {
		t.Error("expected LoadRawForReprocess error")
	}
	if _, err := st.ListMessages(ctx, ListFilter{}); err == nil {
		t.Error("expected ListMessages error")
	}
	if _, err := st.GetMessageDetail(ctx, "f", 1, true); err == nil {
		t.Error("expected GetMessageDetail error")
	}
	if _, err := st.loadMetadata(ctx, "f", 1, "n"); err == nil {
		t.Error("expected loadMetadata error")
	}
	if _, err := st.loadMaps(ctx, "f", 1, "n"); err == nil {
		t.Error("expected loadMaps error")
	}
	if _, err := st.loadContent(ctx, "f", 1, "n"); err == nil {
		t.Error("expected loadContent error")
	}
	if st2, err := st.GetFlowStats(ctx, "f"); err != nil || st2.FlowID != "f" {
		t.Errorf("expected in-memory GetFlowStats to succeed on closed DB, got %+v err=%v", st2, err)
	}
	if _, err := st.CreateLibrary(ctx, "n", "d", "c"); err == nil {
		t.Error("expected CreateLibrary error")
	}
	if _, err := st.UpdateLibrary(ctx, "id", "d", "c"); err == nil {
		t.Error("expected UpdateLibrary error")
	}
	if _, err := st.PublishLibrary(ctx, "id"); err == nil {
		t.Error("expected PublishLibrary error")
	}
	if _, err := st.GetLibrary(ctx, "id"); err == nil {
		t.Error("expected GetLibrary error")
	}
	if _, err := st.ListLibraries(ctx); err == nil {
		t.Error("expected ListLibraries error")
	}
	if err := st.DeleteLibrary(ctx, "id"); err == nil {
		t.Error("expected DeleteLibrary error")
	}
	if _, err := st.PublishedLibrarySources(ctx); err == nil {
		t.Error("expected PublishedLibrarySources error")
	}
	if _, err := st.PutLookupTable(ctx, "t", "d", nil); err == nil {
		t.Error("expected PutLookupTable error")
	}
	if _, err := st.ListLookupTables(ctx); err == nil {
		t.Error("expected ListLookupTables error")
	}
	if err := st.DeleteLookupTable(ctx, "t"); err == nil {
		t.Error("expected DeleteLookupTable error")
	}
	if _, err := st.AllLookupMaps(ctx); err == nil {
		t.Error("expected AllLookupMaps error")
	}
}
