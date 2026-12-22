// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestDictionaryCharsetsAndDocumentAPI(t *testing.T) {
	tagHex, vr, err := ResolveTag("PatientName")
	if err != nil || tagHex != "00100010" || vr != "PN" {
		t.Fatalf("ResolveTag keyword = (%q, %q, %v)", tagHex, vr, err)
	}
	tagHex2, _, err := ResolveTag("(0010,0020)")
	if err != nil || tagHex2 != "00100020" {
		t.Fatalf("ResolveTag paren = (%q, %v)", tagHex2, err)
	}
	uid := NewUUIDDerivedUID()
	if !strings.HasPrefix(uid, "2.25.") || len(uid) > 64 {
		t.Fatalf("unexpected UID %q", uid)
	}

	// Charsets
	latin1 := []byte{0x4D, 0xFC, 0x6C, 0x6C, 0x65, 0x72} // Müller in ISO-8859-1
	dec, err := DecodeString("ISO_IR 100", latin1)
	if err != nil || dec != "Müller" {
		t.Fatalf("DecodeString ISO_IR 100 = (%q, %v)", dec, err)
	}
	utf8Got, err := DecodeString("ISO_IR 192", []byte("Müller"))
	if err != nil || utf8Got != "Müller" {
		t.Fatalf("DecodeString UTF-8 = (%q, %v)", utf8Got, err)
	}
	enc, cs := EncodeString("ISO_IR 6", "Müller")
	if cs != "ISO_IR 192" || string(enc) != "Müller" {
		t.Fatalf("expected UTF-8 fallback for non-ASCII under ISO_IR 6, got (%q, %q)", string(enc), cs)
	}
	if _, err := DecodeString("UNKNOWN_CS", []byte("x")); err == nil {
		t.Fatal("expected unsupported charset error")
	}

	// Document manipulation & VR validation
	doc := NewDocument("1.2.840.10008.1.2.1")
	if doc.Type() != datatype.TypeDICOM {
		t.Fatalf("Type = %s", doc.Type())
	}
	if err := doc.Set("PatientName", "DOE^JANE"); err != nil {
		t.Fatal(err)
	}
	if err := doc.Set("SOPClassUID", "1.2.840.10008.5.1.4.1.1.2"); err != nil {
		t.Fatal(err)
	}
	if err := doc.Set("SOPInstanceUID", uid); err != nil {
		t.Fatal(err)
	}
	if err := doc.Set("SeriesNumber", "12"); err != nil {
		t.Fatal(err)
	}
	if err := doc.Set("StudyDate", "not-a-date"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected DA VR validation failure, got %v", err)
	}
	if err := doc.SetWithVR("00290010", "CREATOR", "LO"); err != nil {
		t.Fatal(err)
	}
	if err := doc.SetWithVR("00291001", "secret-val", "LO"); err != nil {
		t.Fatal(err)
	}
	if removed := doc.RemovePrivate([]string{"CREATOR"}); removed != 1 {
		t.Fatalf("expected 1 private tag removed while keeping creator, got %d", removed)
	}

	rawJSON, err := doc.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseJSON(rawJSON)
	if err != nil {
		t.Fatal(err)
	}
	if pn, ok := parsed.Get("PatientName"); !ok || pn != "DOE^JANE" {
		t.Fatalf("PatientName round-trip = (%q, %v)", pn, ok)
	}
	cp := parsed.Clone().(*Document)
	_ = cp.Delete("SeriesNumber")
	if !parsed.Exists("SeriesNumber") || cp.Exists("SeriesNumber") {
		t.Fatal("Clone delete affected original")
	}
}

func TestPart10WriteAndParseWithBulkBlobOffload(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "p10.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	blobs, err := blob.NewStore(blob.StoreOptions{RootDir: tmp, DB: db})
	if err != nil {
		t.Fatal(err)
	}

	// Store > 64 KiB pixel payload as a blob and reference it via BulkDataURI
	bigPixels := bytes.Repeat([]byte{0x12, 0x34, 0x56, 0x78}, 20000) // 80,000 bytes
	ref, lease, err := blobs.Put(ctx, bytes.NewReader(bigPixels), blob.PutOptions{Type: "application/octet-stream"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Release(ctx) }()

	doc := NewDocument("1.2.840.10008.1.2.1")
	_ = doc.Set("SOPClassUID", "1.2.840.10008.5.1.4.1.1.2")
	_ = doc.Set("SOPInstanceUID", NewUUIDDerivedUID())
	_ = doc.Set("PatientName", "SMITH^JOHN")
	_ = doc.Set("PatientID", "P-100")
	_ = doc.Set("Modality", "CT")
	_ = doc.Set("Rows", "200")
	_ = doc.Set("Columns", "200")
	_ = doc.Set("BitsAllocated", "16")
	_ = doc.Set("SamplesPerPixel", "1")
	if err := doc.SetBulk("PixelData", ref.String(), "OB"); err != nil {
		t.Fatal(err)
	}

	var part10Buf bytes.Buffer
	if err := WritePart10(ctx, &part10Buf, doc, blobs); err != nil {
		t.Fatalf("WritePart10: %v", err)
	}
	if part10Buf.Len() < 80000 {
		t.Fatalf("expected Part 10 output >= 80KB, got %d", part10Buf.Len())
	}

	// Parse Part 10 back cleanly, verifying > 64 KiB PixelData offloads back into blobStore!
	parsed, offRefs, err := ParsePart10(ctx, bytes.NewReader(part10Buf.Bytes()), blobs, Part10Options{InlineLimit: 64 * 1024})
	if err != nil {
		t.Fatalf("ParsePart10: %v", err)
	}
	if len(offRefs) != 1 || offRefs[0].Size != int64(len(bigPixels)) {
		t.Fatalf("expected 1 offloaded bulk ref of size %d, got %+v", len(bigPixels), offRefs)
	}
	if parsed.GetBulk("PixelData") == "" {
		t.Fatalf("expected PixelData BulkDataURI in parsed Document")
	}
	if mod, _ := parsed.Get("Modality"); mod != "CT" {
		t.Fatalf("Modality = %q, want CT", mod)
	}
	if nm, _ := parsed.Get("PatientName"); nm != "SMITH^JOHN" {
		t.Fatalf("PatientName = %q, want SMITH^JOHN", nm)
	}

	// Extra coverage: VR checks (AE, CS, IS, DS, UI, LO, SH), Each, Count, VR, InlineBinary Part10, nil checks, EncodeString GB18030
	if cnt := parsed.Count("Modality"); cnt != 1 {
		t.Fatalf("Count Modality = %d", cnt)
	}
	if vr := parsed.VR("Modality"); vr != "CS" {
		t.Fatalf("VR Modality = %q", vr)
	}
	for _, bad := range []struct{ vr, val string }{
		{"AE", `BAD\TITLE`},
		{"CS", strings.Repeat("X", 20)},
		{"IS", "notint"},
		{"DS", "notdec"},
		{"UI", "01.2"},
		{"LO", strings.Repeat("L", 70)},
		{"SH", strings.Repeat("S", 20)},
	} {
		if err := ValidateVR(bad.vr, bad.val); err == nil {
			t.Fatalf("expected VR error for (%s, %q)", bad.vr, bad.val)
		}
	}
	if _, _, err := ResolveTag(""); err == nil {
		t.Fatal("expected empty tag error")
	}
	if _, _, err := ParsePart10(ctx, nil, nil, Part10Options{}); err == nil {
		t.Fatal("expected nil Part10 reader error")
	}
	if err := WritePart10(ctx, nil, doc, nil); err == nil {
		t.Fatal("expected nil Part10 writer error")
	}
	// Small binary stays InlineBinary (<= InlineLimit)
	smallDoc := NewDocument("1.2.840.10008.1.2.1")
	_ = smallDoc.Set("SOPClassUID", "1.2.840.10008.5.1.4.1.1.2")
	_ = smallDoc.Set("SOPInstanceUID", NewUUIDDerivedUID())
	smallDoc.Elements["7FE00010"] = &ElementJSON{VR: "OB", InlineBinary: "AQIDBA=="}
	var smallBuf bytes.Buffer
	if err := WritePart10(ctx, &smallBuf, smallDoc, nil); err != nil {
		t.Fatalf("WritePart10 InlineBinary: %v", err)
	}
	smallParsed, _, err := ParsePart10(ctx, bytes.NewReader(smallBuf.Bytes()), blobs, Part10Options{InlineLimit: 64 * 1024})
	if err != nil || smallParsed.Elements["7FE00010"] == nil || smallParsed.Elements["7FE00010"].InlineBinary == "" {
		t.Fatalf("expected small InlineBinary preserved, got %v %v", smallParsed, err)
	}
	// Missing blob store fails when BulkDataURI present
	if err := WritePart10(ctx, &smallBuf, doc, nil); err == nil {
		t.Fatal("expected missing blob store error when writing BulkDataURI")
	}
	gbBytes, gbCS := EncodeString("GB18030", "test")
	if gbCS != "GB18030" || string(gbBytes) != "test" {
		t.Fatalf("EncodeString GB18030 = (%q, %q)", gbBytes, gbCS)
	}
	if _, err := ParseJSON([]byte(`not json`)); err == nil {
		t.Fatal("expected invalid DICOM JSON error")
	}
	if _, err := ParseJSON([]byte(`{"BADTAG":{"vr":"LO"}}`)); err == nil {
		t.Fatal("expected invalid tag in ParseJSON")
	}
	// Cover Each, Delete, GetAll backslash MV, and RemovePrivate without keepCreators
	mvDoc := NewDocument("")
	_ = mvDoc.Set("00080008", `ORIGINAL\PRIMARY`)
	if all := mvDoc.GetAll("ImageType"); len(all) != 2 || all[1] != "PRIMARY" {
		t.Fatalf("expected 2 MV values, got %+v", all)
	}
	iterCnt := 0
	for range mvDoc.Each("ImageType") {
		iterCnt++
	}
	if iterCnt != 2 {
		t.Fatalf("Each ImageType = %d, want 2", iterCnt)
	}
	_ = mvDoc.SetWithVR("00291005", "priv", "LO")
	if rem := mvDoc.RemovePrivate(nil); rem != 1 {
		t.Fatalf("RemovePrivate = %d, want 1", rem)
	}
	mvDoc.Strict = false
	_ = mvDoc.SetWithVR("00291009", "anything", "")
	if err := mvDoc.SetBulk("00291010", "joy-connect-blob:sha256/"+strings.Repeat("b", 64), ""); err != nil {
		t.Fatal(err)
	}
	if encAscii, csA := EncodeString("ISO_IR 6", "ASCII"); csA != "ISO_IR 6" || string(encAscii) != "ASCII" {
		t.Fatalf("EncodeString ASCII = (%q, %q)", encAscii, csA)
	}
	// Bad base64 InlineBinary, GetBulk on empty tag, unsupported SQ Delete, ParseTagUint16 errors, Invalid VR in strict Set
	badBinDoc := NewDocument("")
	_ = badBinDoc.Set("SOPClassUID", "1.2.840.10008.5.1.4.1.1.2")
	_ = badBinDoc.Set("SOPInstanceUID", NewUUIDDerivedUID())
	badBinDoc.Elements["7FE00010"] = &ElementJSON{VR: "OB", InlineBinary: "!!!notbase64!!!"}
	var tmpBuf bytes.Buffer
	if err := WritePart10(ctx, &tmpBuf, badBinDoc, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected bad InlineBinary validation error, got %v", err)
	}
	if doc.GetBulk("PatientName") != "" {
		t.Fatal("expected empty BulkDataURI on PN")
	}
	if doc.VR("MissingTag") != "" {
		t.Fatal("expected empty VR on missing tag")
	}
	if _, _, err := ParseTagUint16("BAD"); err == nil {
		t.Fatal("expected ParseTagUint16 error")
	}
	if err := ValidateVR("DA", "20260101"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateVR("IS", "42"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateVR("DS", "1.25"); err != nil {
		t.Fatal(err)
	}
	// ISO 2022 IR 87 Japanese decode + sequence path lookup
	if _, err := DecodeString(`ISO 2022 IR 6\ISO 2022 IR 87`, []byte("")); err != nil {
		t.Fatal(err)
	}
	if s, err := DecodeString("ISO 2022 IR 87", []byte("ABC")); err != nil || s != "ABC" {
		t.Fatalf("ISO 2022 IR 87 = (%q, %v)", s, err)
	}
	seqDoc := NewDocument("")
	seqDoc.Elements["00400100"] = &ElementJSON{
		VR: "SQ",
		Value: []any{
			map[string]any{"00080060": map[string]any{"vr": "CS", "Value": []any{"MR"}}},
		},
	}
	if mod, ok := seqDoc.Get("ScheduledProcedureStepSequence[1].Modality"); !ok || mod != "MR" {
		t.Fatalf("sequence lookup = (%q, %v)", mod, ok)
	}
	if _, ok := seqDoc.Get("ScheduledProcedureStepSequence[99].Modality"); ok {
		t.Fatal("expected out-of-range sequence index to return false")
	}
	_ = seqDoc.Delete("ScheduledProcedureStepSequence")
	if seqDoc.Exists("ScheduledProcedureStepSequence") {
		t.Fatal("expected sequence deleted")
	}
	if IsPrivateTag("00100010") || !IsPrivateTag("00110010") {
		t.Fatal("IsPrivateTag parity mismatch")
	}
	// Test Floats/Ints serialization via Part10
	numDoc := NewDocument("")
	_ = numDoc.Set("SOPClassUID", "1.2.840.10008.5.1.4.1.1.2")
	_ = numDoc.Set("SOPInstanceUID", NewUUIDDerivedUID())
	numDoc.Elements["00280010"] = &ElementJSON{VR: "US", Value: []any{"128"}}
	var nBuf bytes.Buffer
	if err := WritePart10(ctx, &nBuf, numDoc, nil); err != nil {
		t.Fatalf("WritePart10 string-int US: %v", err)
	}
	// Cover dicomNode.Get/Path, WritePart10 default UIDs, empty Serialize/ParseJSON
	for node := range seqDoc.Each("ImageType") {
		_ = node.Path()
		_, _ = node.Get("x")
	}
	emptyDoc := NewDocument("")
	if rawEmpty, err := emptyDoc.Serialize(); err != nil || string(rawEmpty) != "{}" {
		t.Fatalf("empty Serialize = (%q, %v)", rawEmpty, err)
	}
	var emptyP10 bytes.Buffer
	if err := WritePart10(ctx, &emptyP10, emptyDoc, nil); err != nil {
		t.Fatalf("WritePart10 empty defaults: %v", err)
	}
	if _, _, err := ParsePart10(ctx, bytes.NewReader([]byte("not dicom")), nil, Part10Options{}); err == nil {
		t.Fatal("expected Part10 error on non-DICOM stream")
	}
	if FormatTag(0x0010, 0x0010) != "00100010" {
		t.Fatal("FormatTag mismatch")
	}
	if err := emptyDoc.Set("00200011", "bad-int"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected IS validation error")
	}
}
