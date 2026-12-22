// SPDX-License-Identifier: MPL-2.0

package msglog

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestBloomGoldenVectorsSizingAndSerialization(t *testing.T) {
	// Golden FNV-1a-64 vectors from docs/spec/msglog.md §6.5.
	fnvCases := []struct {
		in   string
		want uint64
	}{
		{"", 0xcbf29ce484222325},
		{"a", 0xaf63dc4c8601ec8c},
		{"foobar", 0x85944171f73967e8},
		{"987654", 0x4f2060b32e20d474},
		{"MSG00001", 0xfd27233f58a4eb69},
	}
	for _, tc := range fnvCases {
		if got := FNV1a64([]byte(tc.in)); got != tc.want {
			t.Fatalf("FNV1a64(%q) = 0x%x, want 0x%x", tc.in, got, tc.want)
		}
	}

	// Positions for k=7, m=1024 from docs/spec/msglog.md §6.5.
	if got := BloomPositions(0x4f2060b32e20d474, 1024, 7); !reflect.DeepEqual(got, []uint32{116, 987, 834, 681, 528, 375, 222}) {
		t.Fatalf("BloomPositions(987654) = %v", got)
	}
	if got := BloomPositions(0xaf63dc4c8601ec8c, 1024, 7); !reflect.DeepEqual(got, []uint32{140, 435, 730, 1, 296, 591, 886}) {
		t.Fatalf("BloomPositions(a) = %v", got)
	}

	// Exact sizing table from §6.5.
	sizeCases := []struct {
		n     int
		wantM uint32
		wantK uint8
		ok    bool
	}{
		{1, 64, 16, true},
		{100, 960, 7, true},
		{10000, 95872, 7, true},
		{1000000, 0, 0, false},
	}
	for _, tc := range sizeCases {
		m, k, ok := SizeBloom(tc.n, 0.01, DefaultMaxBloomBytes)
		if ok != tc.ok || m != tc.wantM || k != tc.wantK {
			t.Fatalf("SizeBloom(%d) = (%d, %d, %v), want (%d, %d, %v)", tc.n, m, k, ok, tc.wantM, tc.wantK, tc.ok)
		}
	}

	bl := NewBloom(1024, 7)
	bl.Add([]byte("987654"))
	bl.Add([]byte("MSG00001"))
	if !bl.MightContain([]byte("987654")) || !bl.MightContain([]byte("MSG00001")) {
		t.Fatal("Bloom false negative")
	}
	raw := bl.MarshalBinary()
	dec, err := UnmarshalBloom(raw)
	if err != nil || !dec.MightContain([]byte("987654")) || dec.Bits() != 1024 || dec.K() != 7 {
		t.Fatalf("UnmarshalBloom failed: (%+v, %v)", dec, err)
	}
	if _, err := UnmarshalBloom([]byte{1, 2}); err == nil {
		t.Error("expected short bloom error")
	}
	if _, err := UnmarshalBloom([]byte{9, 1, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Error("expected bad bloom version error")
	}

	// LowercaseASCII & ExtractTrigramHashes
	tr := make(map[uint64]struct{})
	ExtractTrigramHashes([]byte("ab"), tr)
	if len(tr) != 0 {
		t.Errorf("short payload produced trigrams: %d", len(tr))
	}
	ExtractTrigramHashes([]byte("PID|Patient"), tr)
	if _, ok := tr[FNV1a64([]byte("pid"))]; !ok {
		t.Errorf("missing lowercase trigram 'pid'")
	}
	if _, ok := tr[FNV1a64([]byte("pat"))]; !ok {
		t.Errorf("missing lowercase trigram 'pat'")
	}
}

func TestCoercionCryptoAndTypes(t *testing.T) {
	if !IsReservedColumn("message_id") || !IsReservedColumn("joyconnect_x") || IsReservedColumn("patient_mrn") {
		t.Fatal("IsReservedColumn mismatch")
	}
	if v, ok := CoerceValue(" 42 ", FieldInt); !ok || v.I != 42 {
		t.Fatalf("FieldInt failed: %+v %v", v, ok)
	}
	if _, ok := CoerceValue("abc", FieldInt); ok {
		t.Error("invalid int should fail")
	}
	if v, ok := CoerceValue("3.25", FieldDouble); !ok || v.F != 3.25 {
		t.Fatalf("FieldDouble failed: %+v %v", v, ok)
	}
	if v, ok := CoerceValue("YES", FieldBool); !ok || v.I != 1 || FormatValueString(v) != "1" {
		t.Fatalf("FieldBool YES failed: %+v %v", v, ok)
	}
	if v, ok := CoerceValue("no", FieldBool); !ok || v.I != 0 || FormatValueString(v) != "0" {
		t.Fatalf("FieldBool no failed: %+v %v", v, ok)
	}
	if v, ok := CoerceValue("2026-12-12T10:00:00Z", FieldTimestamp); !ok || v.I == 0 {
		t.Fatalf("FieldTimestamp RFC3339 failed: %+v %v", v, ok)
	}
	if v, ok := CoerceValue("20261212100000", FieldTimestamp); !ok || v.I == 0 {
		t.Fatalf("FieldTimestamp HL7 failed: %+v %v", v, ok)
	}
	if v, ok := CoerceValue("1700000000", FieldTimestamp); !ok || v.I != 1700000000*int64(time.Second) {
		t.Fatalf("FieldTimestamp epoch failed: %+v %v", v, ok)
	}
	if StatusMaskBit("SENT") == 0 || StatusMaskBit("UNKNOWN") != 0 || StageIndex("RAW") != 0 || StageName(99) != "" {
		t.Fatal("enum helper mismatch")
	}

	var k1, k2 secrets.MasterKey
	k1.ID = 1
	copy(k1.Key[:], []byte("0123456789abcdef0123456789abcdef"))
	k2.ID = 2
	copy(k2.Key[:], []byte("fedcba9876543210fedcba9876543210"))
	kr, _ := secrets.NewKeyRing(k1, k2)

	blob, kid, err := EncryptPayload(kr, "f1", "file1", "raw", 9, "in1", []byte("MSH|PHI_PAYLOAD"))
	if err != nil || kid != 1 {
		t.Fatalf("EncryptPayload = (%d, %v)", kid, err)
	}
	pt, err := DecryptPayload(kr, "f1", "file1", "raw", 9, "in1", blob)
	if err != nil || string(pt) != "MSH|PHI_PAYLOAD" {
		t.Fatalf("DecryptPayload = (%q, %v)", string(pt), err)
	}
	// Wrong AAD fails
	if _, err := DecryptPayload(kr, "f1", "file1", "raw", 10, "in1", blob); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("wrong AAD should fail ErrKeyUnavailable, got %v", err)
	}
	// Missing key fails with ErrKeyUnavailable
	krOnly2, _ := secrets.NewKeyRing(k2)
	if _, err := DecryptPayload(krOnly2, "f1", "file1", "raw", 9, "in1", blob); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("missing key should fail ErrKeyUnavailable, got %v", err)
	}
}

func openTestMsglogEnv(t *testing.T) (context.Context, *sqlite.Store, *livestore.Store, *Catalog, *ParquetCodec, *Flusher, *Compactor, *clock.Fake, string) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC))
	idg := ids.NewGenerator(clk, nil)
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "cp.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ls, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(tmp, "parquet")
	cat, err := NewCatalog(db, clk, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	codec := NewParquetCodec()
	flusher, err := NewFlusher(db, cat, codec, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	comp, err := NewCompactor(cat, codec, codec, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, db, ls, cat, codec, flusher, comp, clk, dataDir
}

func TestFlusherParquetProjectionRecoveryCompactionAndEncryption(t *testing.T) {
	ctx, db, ls, cat, codec, flusher, comp, clk, dataDir := openTestMsglogEnv(t)

	// Register dynamic schema
	_, err := cat.UpsertSchemaFields(ctx, "flowA", []FieldDef{
		{Name: "patient_id", Type: FieldString, Indexed: true, CaseInsens: true, Active: true},
		{Name: "visit_num", Type: FieldInt, Indexed: true, Active: true},
		{Name: "score", Type: FieldDouble, Indexed: false, Active: true},
		{Name: "vip", Type: FieldBool, Indexed: true, Active: true},
		{Name: "admit_ts", Type: FieldTimestamp, Indexed: true, Active: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cat.UpsertSchemaFields(ctx, "flowA", []FieldDef{{Name: "message_id", Type: FieldString}}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("reserved field should error validation, got %v", err)
	}

	// Seed 2 eligible messages + 1 still QUEUED message in livestore
	for i := 1; i <= 3; i++ {
		mid, err := ls.NextMessageID(ctx, "flowA")
		if err != nil {
			t.Fatal(err)
		}
		if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
			FlowID: "flowA", MessageID: mid, SourceNodeID: "in1",
			InboundType: "hl7v2", MessageType: "ADT^A01",
			RawPayload: []byte("MSH|^~\\&|APP|FAC|||" + "PID|" + string(rune('0'+i)) + "|Patient_" + string(rune('A'+i-1))),
			Preset:     flows.PresetProduction,
		}); err != nil {
			t.Fatal(err)
		}
		outStatus := livestore.StatusSent
		qState := ""
		if i == 3 {
			outStatus = livestore.StatusQueued
			qState = livestore.QueueReady
		}
		if err := ls.CommitFanoutT2(ctx, livestore.FanoutInput{
			FlowID: "flowA", MessageID: mid, Preset: flows.PresetProduction,
			Source: livestore.NodeOutcome{
				NodeID: "in1", NodeKind: "input", Status: livestore.StatusTransformed,
				Metadata: map[string]string{"patient_id": "MRN00" + string(rune('0'+i)), "visit_num": "10" + string(rune('0'+i)), "score": "9.5", "vip": "true", "admit_ts": "2026-12-12T10:00:00Z"},
				Maps:     map[string]map[string]any{"flow_map": {"tag": "v1"}},
			},
			Children: []livestore.NodeOutcome{
				{
					NodeID: "out1", NodeKind: "output", NodeSeq: 1, Status: outStatus, QueueState: qState,
					Content:  []livestore.ContentItem{{Stage: livestore.StageSent, DataType: "hl7v2", Payload: []byte("SENT_BYTES")}},
					Metadata: map[string]string{"patient_id": "MRN00" + string(rune('0'+i)), "visit_num": "10" + string(rune('0'+i)), "vip": "true"},
				},
			},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Flush 1st batch (only messages 1 & 2 are terminal!)
	res, err := flusher.FlushFlow(ctx, "flowA", FlushOptions{
		Preset: flows.PresetProduction, TrigramStages: []string{"raw", "sent"},
	})
	if err != nil || res.MessagesFlushed != 2 || res.RowsWritten != 4 || res.File == nil {
		t.Fatalf("FlushFlow = (%+v, %v)", res, err)
	}
	// Message 3 must still live in livestore; 1 & 2 deleted from live tables
	rem, err := ls.ListMessages(ctx, livestore.ListFilter{FlowID: "flowA"})
	if err != nil || len(rem) != 1 || rem[0].MessageID != 3 {
		t.Fatalf("expected only msg 3 remaining live, got %+v (%v)", rem, err)
	}

	// Verify column projection & late materialization on flushed Parquet file
	fh, err := codec.Open(res.File.AbsPath)
	if err != nil {
		t.Fatal(err)
	}
	cols, err := fh.ReadColumns(ctx, 0, []string{"message_id", "patient_id"})
	if err != nil || len(cols) != 4 {
		_ = fh.Close()
		t.Fatalf("ReadColumns = (%d, %v)", len(cols), err)
	}
	payloads, err := fh.ReadPayload(ctx, 0, "raw", []int{0, 2})
	if err != nil || len(payloads) != 2 || !bytes.Contains(payloads[0], []byte("Patient_A")) {
		_ = fh.Close()
		t.Fatalf("ReadPayload late materialization failed: (%q, %v)", payloads, err)
	}
	_ = fh.Close()

	// Finish message 3, flush 2nd file, add tombstone for msg 1, then CompactFlow!
	claimed, err := ls.ClaimReady(ctx, "flowA", "out1", clk.Now(), time.Minute, 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimReady msg 3 = (%+v, %v)", claimed, err)
	}
	if _, err := ls.RecordOutcome(ctx, livestore.OutcomeInput{
		FlowID: "flowA", MessageID: 3, NodeID: "out1", LeaseToken: claimed[0].LeaseToken,
		Status: livestore.StatusSent, Preset: flows.PresetProduction,
	}); err != nil {
		t.Fatal(err)
	}
	res2, err := flusher.FlushFlow(ctx, "flowA", FlushOptions{Preset: flows.PresetProduction})
	if err != nil || res2.MessagesFlushed != 1 {
		t.Fatalf("second flush = (%+v, %v)", res2, err)
	}
	if err := cat.AddTombstone(ctx, "flowA", 1, "", "gdpr_erasure"); err != nil {
		t.Fatal(err)
	}
	cmpRes, err := comp.CompactFlow(ctx, "flowA", CompactOptions{})
	if err != nil || cmpRes.CompactedFiles != 2 || cmpRes.RowsPurged != 2 || cmpRes.RowsKept != 4 || cmpRes.Replacement == nil {
		t.Fatalf("CompactFlow = (%+v, %v)", cmpRes, err)
	}
	active, err := cat.ListActiveFiles(ctx, "flowA")
	if err != nil || len(active) != 1 || active[0].FileID != cmpRes.Replacement.FileID {
		t.Fatalf("active files after compact = (%+v, %v)", active, err)
	}

	// Reindex & Rescan
	if n, err := comp.ReindexFlow(ctx, "flowA", []string{"raw"}); err != nil || n != 1 {
		t.Fatalf("ReindexFlow = (%d, %v)", n, err)
	}
	if n, err := cat.RescanFiles(ctx, codec, "flowA", []string{"raw"}); err != nil || n != 1 {
		t.Fatalf("RescanFiles = (%d, %v)", n, err)
	}

	// Recovery protocol: create stray .tmp, corrupt .parquet, and orphan valid .parquet
	strayTmp := cmpRes.Replacement.AbsPath + ".tmp"
	_ = os.WriteFile(strayTmp, []byte("incomplete"), 0o600)
	corruptPQ := filepath.Join(filepath.Dir(cmpRes.Replacement.AbsPath), "part-corrupt.parquet")
	_ = os.WriteFile(corruptPQ, []byte("NOTPARQUET"), 0o600)
	pendingOrphan, err := codec.WriteFile(ctx, Schema{FlowID: "flowOrphan"}, []Row{{
		MessageID: 1, NodeSeq: 0, NodeID: "in", NodeKind: "input", TsNs: clk.Now().UnixNano(), CompletedTsNs: clk.Now().UnixNano(), Status: "SENT", ServerID: "n1",
	}}, WriteOptions{DataDir: dataDir, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	_ = pendingOrphan.Commit()

	adopted, rmTmp, rmCorrupt, err := cat.RecoverOrphans(ctx, codec, []string{"raw"})
	if err != nil || adopted != 1 || rmTmp != 1 || rmCorrupt != 1 {
		t.Fatalf("RecoverOrphans = (adopted=%d, tmp=%d, corrupt=%d, err=%v)", adopted, rmTmp, rmCorrupt, err)
	}

	// Encrypted Parquet write + read + forbid trigram reindex
	var mk secrets.MasterKey
	mk.ID = 7
	copy(mk.Key[:], []byte("abcdef0123456789abcdef0123456789"))
	kr, _ := secrets.NewKeyRing(mk)
	pendEnc, err := codec.WriteFile(ctx, Schema{FlowID: "flowEnc", Fields: []FieldDef{{Name: "ssn", Type: FieldString, Indexed: true, Sensitive: true, Active: true}}}, []Row{{
		MessageID: 5, NodeSeq: 0, NodeID: "in", NodeKind: "input", TsNs: clk.Now().UnixNano(), CompletedTsNs: clk.Now().UnixNano(), Status: "SENT", ServerID: "n1",
		Payloads: [7][]byte{0: []byte("SECRET_HL7")},
		Meta:     map[string]Value{"ssn": {Type: FieldString, S: "123-45-6789"}},
	}}, WriteOptions{DataDir: dataDir, EncryptContent: true, EncryptMetadata: true, KeyRing: kr, TrigramStages: []string{"raw"}, Clock: clk})
	if err != nil || len(pendEnc.Info.Trigrams) != 0 || pendEnc.Info.EncKeyID != 7 {
		t.Fatalf("encrypted write failed or leaked trigrams: info=%+v err=%v", pendEnc.Info, err)
	}
	_ = pendEnc.Commit()
	_ = cat.RegisterFileAndDeleteLive(ctx, pendEnc.Info, nil)
	if _, err := comp.ReindexFlow(ctx, "flowEnc", []string{"raw"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("ReindexFlow with trigrams on encrypted flow must fail Validation, got %v", err)
	}

	// Rescan on encrypted flow exercises inspectWithoutPayloads!
	if n, err := cat.RescanFiles(ctx, codec, "flowEnc", nil); err != nil || n != 1 {
		t.Fatalf("RescanFiles(flowEnc) = (%d, %v)", n, err)
	}

	// EnforceRetention deletes expired files cleanly
	clk.Advance(48 * time.Hour)
	expCnt, err := comp.EnforceRetention(ctx, "flowA", 24*time.Hour)
	if err != nil || expCnt != 1 {
		t.Fatalf("EnforceRetention = (%d, %v)", expCnt, err)
	}
	_ = db
}

func TestMsglogCoverageEdges(t *testing.T) {
	ctx, db, ls, cat, codec, flusher, comp, clk, dataDir := openTestMsglogEnv(t)

	// Enum, string truncation > 64 bytes, Value helpers, constructors
	if len(AllStages()) != 7 || StageName(0) != "raw" || StageName(-1) != "" {
		t.Fatal("stage helpers mismatch")
	}
	for _, st := range []string{"RECEIVED", "FILTERED", "TRANSFORMED", "SENT", "QUEUED", "ERROR", "PENDING"} {
		if _, ok := StatusOrdinal(st); !ok {
			t.Errorf("StatusOrdinal(%q) failed", st)
		}
	}
	if _, ok := StatusOrdinal("BOGUS"); ok {
		t.Error("expected bogus status false")
	}
	if FormatValueString(Value{Type: FieldString, S: "hi"}) != "hi" ||
		FormatValueString(Value{Type: FieldDouble, F: 2.5}) != "2.5" ||
		FormatValueString(Value{Type: FieldInt, I: 9}) != "9" ||
		FormatValueString(Value{Null: true}) != "" {
		t.Error("FormatValueString mismatch")
	}
	if _, ok := CoerceValue("bad", FieldDouble); ok {
		t.Error("invalid double")
	}
	if _, ok := CoerceValue("maybe", FieldBool); ok {
		t.Error("invalid bool")
	}
	if _, ok := CoerceValue("not-a-time", FieldTimestamp); ok {
		t.Error("invalid ts")
	}

	if _, err := NewCatalog(nil, nil, ""); !errs.HasKind(err, errs.KindValidation) {
		t.Error("NewCatalog(nil) should fail")
	}
	if _, err := NewFlusher(nil, nil, nil, nil, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Error("NewFlusher(nil) should fail")
	}
	if _, err := NewCompactor(nil, nil, nil, nil, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Error("NewCompactor(nil) should fail")
	}
	if err := cat.AddTombstone(ctx, "", 0, "", ""); !errs.HasKind(err, errs.KindValidation) {
		t.Error("AddTombstone validation failed")
	}
	if _, err := flusher.FlushFlow(ctx, "", FlushOptions{}); !errs.HasKind(err, errs.KindValidation) {
		t.Error("FlushFlow empty flow validation failed")
	}
	if _, err := comp.CompactFlow(ctx, "", CompactOptions{}); !errs.HasKind(err, errs.KindValidation) {
		t.Error("CompactFlow empty flow validation failed")
	}
	if n, err := comp.EnforceRetention(ctx, "flowA", 0); err != nil || n != 0 {
		t.Errorf("EnforceRetention(0) = (%d, %v)", n, err)
	}
	if _, err := comp.ReindexFlow(ctx, "", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Error("ReindexFlow empty flow validation failed")
	}
	if _, err := cat.RescanFiles(ctx, nil, "", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Error("RescanFiles nil reader validation failed")
	}
	if n, err := cat.RescanFiles(ctx, codec, "missing-flow-dir", nil); err != nil || n != 0 {
		t.Errorf("RescanFiles missing dir = (%d, %v)", n, err)
	}

	// Abort pending Parquet file, >64 byte string truncation, ExportCellValue, node tombstone
	longStr := string(bytes.Repeat([]byte("Z"), 90))
	pend, err := codec.WriteFile(ctx, Schema{
		FlowID: "flowAbort",
		Fields: []FieldDef{
			{Name: "long_s", Type: FieldString, Indexed: true, Active: true},
			{Name: "nan_d", Type: FieldDouble, Indexed: false, Active: true},
		},
	}, []Row{{
		MessageID: 1, NodeSeq: 0, NodeID: "n1", NodeKind: "input", TsNs: clk.Now().UnixNano(), CompletedTsNs: clk.Now().UnixNano(),
		Status: "SENT", ServerID: "s1",
		Meta: map[string]Value{
			"long_s": {Type: FieldString, S: longStr},
			"nan_d":  {Type: FieldDouble, F: 0.0},
		},
	}}, WriteOptions{DataDir: dataDir, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	if err := pend.Abort(); err != nil {
		t.Fatal(err)
	}
	if err := pend.Commit(); !errs.HasKind(err, errs.KindConflict) {
		t.Errorf("Commit after Abort should fail Conflict, got %v", err)
	}
	if _, err := codec.WriteFile(ctx, Schema{}, nil, WriteOptions{}); !errs.HasKind(err, errs.KindValidation) {
		t.Error("WriteFile empty validation failed")
	}

	// PresetDisabled flushes cleanly by deleting live rows directly without writing Parquet
	mid, _ := ls.NextMessageID(ctx, "flowDis")
	_ = ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
		FlowID: "flowDis", MessageID: mid, SourceNodeID: "in1", InboundType: "raw", RawPayload: []byte("raw"), Preset: flows.PresetDisabled,
	})
	_ = ls.CommitFanoutT2(ctx, livestore.FanoutInput{
		FlowID: "flowDis", MessageID: mid, Preset: flows.PresetDisabled,
		Source: livestore.NodeOutcome{NodeID: "in1", NodeKind: "input", Status: livestore.StatusTransformed},
	})
	if fres, err := flusher.FlushFlow(ctx, "flowDis", FlushOptions{Preset: flows.PresetDisabled}); err != nil || fres.MessagesFlushed != 1 || fres.File != nil {
		t.Fatalf("PresetDisabled FlushFlow = (%+v, %v)", fres, err)
	}

	// Node-specific tombstone visibility helper
	_ = cat.AddTombstone(ctx, "flowTB", 10, "out2", "redact")
	tb, _ := cat.ListTombstones(ctx, "flowTB")
	if !IsTombstoned(tb, 10, "out2") || IsTombstoned(tb, 10, "out1") || IsTombstoned(tb, 99, "out1") {
		t.Error("IsTombstoned node specificity mismatch")
	}

	// Extra edge coverage for msglog >= 85%: CellAsValue, ExportCellValue, Decrypt/HMAC nil keyring, NewBloom bounds, CompactFlow noop, RecoverOrphans empty
	if !CellAsValue(parquetValueCell{Null: true}, FieldString).Null ||
		CellAsValue(parquetValueCell{I: 7}, FieldInt).I != 7 ||
		CellAsValue(parquetValueCell{F: 1.5}, FieldDouble).F != 1.5 ||
		CellAsValue(parquetValueCell{Bool: true}, FieldBool).I != 1 ||
		CellAsValue(parquetValueCell{S: "x"}, FieldString).S != "x" {
		t.Error("CellAsValue mismatch")
	}
	if !ExportCellValue(map[string]parquetValueCell{}, "missing", FieldString).Null {
		t.Error("ExportCellValue missing should be null")
	}
	if _, _, err := EncryptPayload(nil, "f", "1", "raw", 1, "n", []byte("x")); !errors.Is(err, ErrKeyUnavailable) {
		t.Error("EncryptPayload nil keyring")
	}
	if _, err := DecryptPayload(nil, "f", "1", "raw", 1, "n", nil); !errors.Is(err, ErrKeyUnavailable) {
		t.Error("DecryptPayload nil keyring")
	}
	if _, _, err := HMACMetadata(nil, "f", "k", []byte("v")); !errors.Is(err, ErrKeyUnavailable) {
		t.Error("HMACMetadata nil keyring")
	}
	smallB := NewBloom(10, 0)
	if smallB.Bits() != 64 || smallB.K() != 1 || smallB.MightContain([]byte("absent")) {
		t.Error("NewBloom defaults mismatch")
	}
	if _, ok := NormalizeFieldValue(Value{Type: FieldDouble, F: 1.2}, false); ok {
		t.Error("Double should not NormalizeFieldValue")
	}
	if _, ok := NormalizeFieldValue(Value{Type: FieldTimestamp, I: 123}, false); !ok {
		t.Error("Timestamp NormalizeFieldValue")
	}
	if _, err := codec.WriteFile(ctx, Schema{FlowID: "f"}, []Row{{MessageID: 1}}, WriteOptions{}); !errs.HasKind(err, errs.KindValidation) {
		t.Error("WriteFile missing DataDir")
	}
	if cr, err := comp.CompactFlow(ctx, "no-files-flow", CompactOptions{}); err != nil || cr.CompactedFiles != 0 {
		t.Errorf("CompactFlow empty = (%+v, %v)", cr, err)
	}
	emptyCat, _ := NewCatalog(db, clk, filepath.Join(t.TempDir(), "does-not-exist"))
	if a, b, c, err := emptyCat.RecoverOrphans(ctx, codec, nil); err != nil || a+b+c != 0 {
		t.Errorf("RecoverOrphans missing dir = (%d,%d,%d,%v)", a, b, c, err)
	}
	_ = db
}
