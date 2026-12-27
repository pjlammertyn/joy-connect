// SPDX-License-Identifier: MPL-2.0

package msglog

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func testKeyRing(t *testing.T, id uint32, fill byte) *secrets.KeyRing {
	t.Helper()
	var mk secrets.MasterKey
	mk.ID = id
	for i := range mk.Key {
		mk.Key[i] = fill + byte(i)
	}
	kr, err := secrets.NewKeyRing(mk)
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

func TestCryptoV2V1CompatAndDecompressionBound(t *testing.T) {
	kr := testKeyRing(t, 1, 0x20)
	plain := []byte("sensitive-hl7-payload-123")

	// v2 roundtrip
	sealedV2, kid, err := EncryptPayload(kr, "flow-1", "file-1", "raw", 1, "n1", plain)
	if err != nil || kid != 1 || sealedV2[0] != encEnvelopeVersionV2 {
		t.Fatalf("EncryptPayload v2 = (kid=%d, ver=%d, err=%v)", kid, sealedV2[0], err)
	}
	got, err := DecryptPayload(kr, "flow-1", "file-1", "raw", 1, "n1", sealedV2)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("DecryptPayload v2 = (%q, %v)", got, err)
	}
	// Wrong AAD must fail closed.
	if _, err := DecryptPayload(kr, "flow-2", "file-1", "raw", 1, "n1", sealedV2); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("expected ErrKeyUnavailable on AAD mismatch, got %v", err)
	}

	// v1 backward-compatible decryption
	mk := kr.Active()
	var comp bytes.Buffer
	zw, _ := flate.NewWriter(&comp, flate.DefaultCompression)
	_, _ = zw.Write(plain)
	_ = zw.Close()
	blk, _ := aes.NewCipher(mk.Key[:])
	gcm, _ := cipher.NewGCM(blk)
	nonce, _ := rnd.Crypto().Bytes(encNonceLen)
	sealed := gcm.Seal(nil, nonce, comp.Bytes(), buildPayloadAADv1("flow-1", "file-1", "raw", 1, "n1"))
	v1Blob := make([]byte, 1+4+encNonceLen+len(sealed))
	v1Blob[0] = encEnvelopeVersionV1
	binary.LittleEndian.PutUint32(v1Blob[1:5], mk.ID)
	copy(v1Blob[5:5+encNonceLen], nonce)
	copy(v1Blob[5+encNonceLen:], sealed)
	gotV1, err := DecryptPayload(kr, "flow-1", "file-1", "raw", 1, "n1", v1Blob)
	if err != nil || !bytes.Equal(gotV1, plain) {
		t.Fatalf("DecryptPayload v1 compat failed: (%q, %v)", gotV1, err)
	}

	// Decompression bomb > 64 MiB must be rejected.
	zeros := make([]byte, maxPayloadBytes+1024)
	bomb, _, err := EncryptPayload(kr, "flow-1", "file-1", "raw", 2, "n1", zeros)
	if err != nil {
		t.Fatalf("EncryptPayload bomb: %v", err)
	}
	if _, err := DecryptPayload(kr, "flow-1", "file-1", "raw", 2, "n1", bomb); err == nil {
		t.Fatal("expected decompression bound error for >64 MiB payload")
	}
}

func TestMsglogPathTraversalValidation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(dir, "cp.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	cat, err := NewCatalog(db, nil, filepath.Join(dir, "parquet"))
	if err != nil {
		t.Fatal(err)
	}
	codec := NewParquetCodec()
	rows := []Row{{MessageID: 1, NodeID: "in", NodeKind: "input", Status: "SENT"}}

	for _, bad := range []string{"../etc", "a/b", `a\b`, "bad\x00id", ""} {
		if _, err := codec.WriteFile(ctx, Schema{FlowID: bad}, rows, WriteOptions{DataDir: cat.DataDir()}); err == nil {
			t.Fatalf("expected WriteFile to reject flow_id %q", bad)
		}
		if bad != "" {
			if _, err := cat.RescanFiles(ctx, codec, bad, nil); err == nil {
				t.Fatalf("expected RescanFiles to reject flow_id %q", bad)
			}
			if _, err := cat.ListActiveFiles(ctx, bad); err == nil {
				t.Fatalf("expected ListActiveFiles to reject flow_id %q", bad)
			}
			if _, err := codec.WriteFile(ctx, Schema{FlowID: "ok-flow"}, rows, WriteOptions{DataDir: cat.DataDir(), OverrideFileID: bad}); err == nil {
				t.Fatalf("expected WriteFile to reject file_id %q", bad)
			}
			if _, err := codec.WriteFile(ctx, Schema{FlowID: "ok-flow"}, rows, WriteOptions{DataDir: cat.DataDir(), OverrideDateUTC: bad}); err == nil {
				t.Fatalf("expected WriteFile to reject date %q", bad)
			}
		}
	}
}

func TestCompactionMonotonicityPHIAndRetentionScrubbing(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(dir, "cp.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	t0 := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(t0)
	cat, err := NewCatalog(db, clk, filepath.Join(dir, "parquet"))
	if err != nil {
		t.Fatal(err)
	}
	codec := NewParquetCodec()
	comp, err := NewCompactor(cat, codec, codec, clk, nil)
	if err != nil {
		t.Fatal(err)
	}
	kr := testKeyRing(t, 1, 0x77)

	schema := Schema{
		FlowID:  "enc-flow",
		Version: 1,
		Fields: []FieldDef{
			{Name: "mrn", Type: FieldString, Indexed: true, Sensitive: true, Active: true},
			{Name: "age", Type: FieldInt, Indexed: true, Active: true},
		},
	}
	if _, err := cat.UpsertSchemaFields(ctx, schema.FlowID, schema.Fields); err != nil {
		t.Fatal(err)
	}

	mapsJSON := `{"source":{"secret_mrn":"MRN_SECRET_CANARY"}}`
	errTrace := `stack TRACE_SECRET_CANARY`
	rows := []Row{
		{
			MessageID: 1, NodeSeq: 0, NodeID: "in", NodeKind: "input", Status: "ERROR",
			TsNs: t0.UnixNano(), CompletedTsNs: t0.UnixNano(),
			MapsJSON:   &mapsJSON,
			ErrorTrace: &errTrace,
			Payloads:   [7][]byte{[]byte("RAW_PHI_CANARY")},
			Meta: map[string]Value{
				"mrn": {Type: FieldString, S: "MRN-123"},
				"age": {Type: FieldInt, I: 42},
			},
		},
	}

	// WriteFile fails closed if EncryptMetadata is true and KeyRing is nil.
	if _, err := codec.WriteFile(ctx, schema, rows, WriteOptions{
		DataDir: cat.DataDir(), EncryptMetadata: true, Clock: clk,
	}); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("expected ErrKeyUnavailable for EncryptMetadata with nil KeyRing, got %v", err)
	}

	// EncryptContent + EncryptMetadata with non-string field (`age`) succeeds without type mismatch.
	pending1, err := codec.WriteFile(ctx, schema, rows, WriteOptions{
		DataDir: cat.DataDir(), EncryptContent: true, EncryptMetadata: true, KeyRing: kr, Clock: clk,
	})
	if err != nil {
		t.Fatalf("WriteFile #1: %v", err)
	}
	if err := pending1.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := cat.ReplaceFilesAndDeleteObsolete(ctx, schema.FlowID, &pending1.Info, nil); err != nil {
		t.Fatal(err)
	}

	// Verify maps_json and error_trace are encrypted on disk (not stored as plaintext).
	fhRaw, err := codec.Open(pending1.Info.AbsPath)
	if err != nil {
		t.Fatal(err)
	}
	rawCells, err := fhRaw.ReadColumns(ctx, 0, []string{"maps_json", "error_trace"})
	_ = fhRaw.Close()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawCells[0]["maps_json"].S, "MRN_SECRET_CANARY") ||
		!strings.HasPrefix(rawCells[0]["maps_json"].S, encTextColPrefix) {
		t.Fatalf("expected encrypted maps_json on disk, got %q", rawCells[0]["maps_json"].S)
	}
	if strings.Contains(rawCells[0]["error_trace"].S, "TRACE_SECRET_CANARY") ||
		!strings.HasPrefix(rawCells[0]["error_trace"].S, encTextColPrefix) {
		t.Fatalf("expected encrypted error_trace on disk, got %q", rawCells[0]["error_trace"].S)
	}

	// Write a second encrypted file so CompactFlow executes.
	rows2 := []Row{
		{
			MessageID: 2, NodeSeq: 0, NodeID: "in", NodeKind: "input", Status: "SENT",
			TsNs: t0.UnixNano() + 1, CompletedTsNs: t0.UnixNano() + 1,
			Payloads: [7][]byte{[]byte("RAW_PHI_2")},
			Meta: map[string]Value{
				"mrn": {Type: FieldString, S: "MRN-456"},
				"age": {Type: FieldInt, I: 55},
			},
		},
	}
	pending2, err := codec.WriteFile(ctx, schema, rows2, WriteOptions{
		DataDir: cat.DataDir(), EncryptContent: true, EncryptMetadata: true, KeyRing: kr, Clock: clk,
	})
	if err != nil {
		t.Fatalf("WriteFile #2: %v", err)
	}
	if err := pending2.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := cat.ReplaceFilesAndDeleteObsolete(ctx, schema.FlowID, &pending2.Info, nil); err != nil {
		t.Fatal(err)
	}

	// H-18: CompactFlow with nil KeyRing fails closed on encrypted input.
	if _, err := comp.CompactFlow(ctx, schema.FlowID, CompactOptions{EncryptContent: false, KeyRing: nil}); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("expected ErrKeyUnavailable when compacting encrypted files without KeyRing, got %v", err)
	}

	// H-18 & H-21: CompactFlow with EncryptContent=false still produces encrypted output and preserves HMAC tokens without double-HMACing.
	wantMRNTok, _, err := HMACMetadata(kr, schema.FlowID, "mrn", []byte("MRN-123"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := comp.CompactFlow(ctx, schema.FlowID, CompactOptions{EncryptContent: false, KeyRing: kr})
	if err != nil {
		t.Fatalf("CompactFlow: %v", err)
	}
	if res.Replacement == nil || res.Replacement.EncKeyID == 0 {
		t.Fatalf("expected compacted file to remain encrypted, got %+v", res.Replacement)
	}
	fhComp, err := codec.Open(res.Replacement.AbsPath)
	if err != nil {
		t.Fatal(err)
	}
	compRows, err := fhComp.ReadAllRows(ctx, 0, kr)
	_ = fhComp.Close()
	if err != nil || len(compRows) != 2 {
		t.Fatalf("ReadAllRows compacted = (%d, %v)", len(compRows), err)
	}
	if compRows[0].Meta["mrn"].S != wantMRNTok {
		t.Fatalf("expected single-HMAC mrn token preserved across compaction, got %q want %q", compRows[0].Meta["mrn"].S, wantMRNTok)
	}
	if compRows[0].MapsJSON == nil || *compRows[0].MapsJSON != mapsJSON {
		t.Fatalf("expected decrypted maps_json preserved, got %v", compRows[0].MapsJSON)
	}
	if compRows[0].ErrorTrace == nil || *compRows[0].ErrorTrace != errTrace {
		t.Fatalf("expected decrypted error_trace preserved, got %v", compRows[0].ErrorTrace)
	}

	// H-21: EnforceContentRetention scrubs MapsJSON and ErrorTrace and preserves single-HMAC metadata.
	clk.Advance(10 * 24 * time.Hour)
	pRes, err := comp.EnforceContentRetention(ctx, schema.FlowID, 7*24*time.Hour, kr)
	if err != nil || pRes.PurgedFiles != 1 {
		t.Fatalf("EnforceContentRetention = (%+v, %v)", pRes, err)
	}
	active, err := cat.ListActiveFiles(ctx, schema.FlowID)
	if err != nil || len(active) != 1 {
		t.Fatalf("ListActiveFiles = (%d, %v)", len(active), err)
	}
	fhPurged, err := codec.Open(active[0].AbsPath)
	if err != nil {
		t.Fatal(err)
	}
	pRows, err := fhPurged.ReadAllRows(ctx, 0, kr)
	_ = fhPurged.Close()
	if err != nil || len(pRows) != 2 {
		t.Fatalf("ReadAllRows purged = (%d, %v)", len(pRows), err)
	}
	if pRows[0].MapsJSON != nil || pRows[0].ErrorTrace != nil || pRows[0].Payloads[0] != nil {
		t.Fatalf("expected MapsJSON, ErrorTrace, and Payloads scrubbed, got %+v", pRows[0])
	}
	if pRows[0].Meta["mrn"].S != wantMRNTok {
		t.Fatalf("expected single-HMAC mrn token preserved across content retention, got %q want %q", pRows[0].Meta["mrn"].S, wantMRNTok)
	}
}
