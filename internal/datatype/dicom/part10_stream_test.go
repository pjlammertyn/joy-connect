// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math"
	"runtime"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func openTestBlobStore(t *testing.T, encrypt bool) *blob.Store {
	t.Helper()
	dir := t.TempDir()
	db, err := sqlite.Open(t.Context(), sqlite.Options{
		Path:       dir + "/test.db",
		Durability: sqlite.DurabilityNormal,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	var kr *secrets.KeyRing
	if encrypt {
		var mk secrets.MasterKey
		mk.ID = 1
		copy(mk.Key[:], "01234567890123456789012345678901")
		kr, err = secrets.NewKeyRing(mk)
		if err != nil {
			t.Fatalf("NewKeyRing: %v", err)
		}
	}
	bs, err := blob.NewStore(blob.StoreOptions{
		RootDir:        dir + "/blobs",
		DB:             db,
		Ring:           kr,
		EncryptContent: encrypt,
	})
	if err != nil {
		t.Fatalf("blob.NewStore: %v", err)
	}
	return bs
}

type patternDICOMReader struct {
	hdr      []byte
	hdrOff   int
	pixelRem int64
	fillByte byte
	tail     []byte
	tailOff  int
}

func newPatternDICOMStream(patientID string, pixelBytes int64, encapsulated bool) *patternDICOMReader {
	var hdr bytes.Buffer
	var pre [132]byte
	copy(pre[128:132], "DICM")
	hdr.Write(pre[:])

	var meta bytes.Buffer
	_ = writeStreamElementBytes(&meta, 0x0002, 0x0001, "OB", []byte{0x00, 0x01})
	_ = writeStreamElementBytes(&meta, 0x0002, 0x0002, "UI", padUIValue("1.2.840.10008.5.1.4.1.1.2"))
	_ = writeStreamElementBytes(&meta, 0x0002, 0x0003, "UI", padUIValue("1.2.840.999.1"))
	_ = writeStreamElementBytes(&meta, 0x0002, 0x0010, "UI", padUIValue(tsExplicitVRLE))
	var gl [4]byte
	binary.LittleEndian.PutUint32(gl[:], uint32(meta.Len()))
	_ = writeStreamElementBytes(&hdr, 0x0002, 0x0000, "UL", gl[:])
	hdr.Write(meta.Bytes())

	_ = writeStreamElementBytes(&hdr, 0x0008, 0x0016, "UI", padUIValue("1.2.840.10008.5.1.4.1.1.2"))
	_ = writeStreamElementBytes(&hdr, 0x0008, 0x0018, "UI", padUIValue("1.2.840.999.2"))
	_ = writeStreamElementBytes(&hdr, 0x0010, 0x0010, "PN", []byte("DOE^JOHN"))
	_ = writeStreamElementBytes(&hdr, 0x0010, 0x0020, "LO", padTextValue(patientID))
	var rowsBytes [2]byte
	binary.LittleEndian.PutUint16(rowsBytes[:], 512)
	_ = writeStreamElementBytes(&hdr, 0x0028, 0x0010, "US", rowsBytes[:])

	var tail []byte
	if encapsulated {
		_ = writeExplicitTagHeader(&hdr, 0x7FE0, 0x0010, "OB", undefinedVL)
		_ = writeDelimiterTag(&hdr, 0xE000, 0) // empty BOT
		_ = writeDelimiterTag(&hdr, 0xE000, uint32(pixelBytes))
		var tb bytes.Buffer
		_ = writeDelimiterTag(&tb, 0xE0DD, 0)
		tail = tb.Bytes()
	} else {
		_ = writeExplicitTagHeader(&hdr, 0x7FE0, 0x0010, "OB", uint32(pixelBytes))
	}

	return &patternDICOMReader{
		hdr:      hdr.Bytes(),
		pixelRem: pixelBytes,
		fillByte: 0x5A,
		tail:     tail,
	}
}

func (p *patternDICOMReader) Read(dst []byte) (int, error) {
	if p.hdrOff < len(p.hdr) {
		n := copy(dst, p.hdr[p.hdrOff:])
		p.hdrOff += n
		return n, nil
	}
	if p.pixelRem > 0 {
		n := len(dst)
		if int64(n) > p.pixelRem {
			n = int(p.pixelRem)
		}
		for i := 0; i < n; i++ {
			dst[i] = p.fillByte
		}
		p.pixelRem -= int64(n)
		return n, nil
	}
	if p.tailOff < len(p.tail) {
		n := copy(dst, p.tail[p.tailOff:])
		p.tailOff += n
		return n, nil
	}
	return 0, io.EOF
}

func TestParseAndWritePart10StreamingRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name         string
		encrypt      bool
		encapsulated bool
		pixelBytes   int64
	}{
		{name: "plain-definite-256k", encrypt: false, encapsulated: false, pixelBytes: 256 * 1024},
		{name: "encrypted-definite-256k", encrypt: true, encapsulated: false, pixelBytes: 256 * 1024},
		{name: "encapsulated-pixeldata-128k", encrypt: false, encapsulated: true, pixelBytes: 128 * 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			bs := openTestBlobStore(t, tc.encrypt)
			src := newPatternDICOMStream("MRN-STREAM-1", tc.pixelBytes, tc.encapsulated)

			doc, refs, err := ParsePart10Streaming(ctx, src, bs, Part10Options{InlineLimit: 4096})
			if err != nil {
				t.Fatalf("ParsePart10Streaming: %v", err)
			}
			if len(refs) != 1 || refs[0].Size != tc.pixelBytes {
				t.Fatalf("unexpected blob refs: %+v (want size %d)", refs, tc.pixelBytes)
			}
			if got, _ := doc.Get("PatientID"); got != "MRN-STREAM-1" {
				t.Fatalf("PatientID = %q, want MRN-STREAM-1", got)
			}
			if got := doc.GetBulk("PixelData"); got != refs[0].String() {
				t.Fatalf("BulkDataURI = %q, want %q", got, refs[0].String())
			}

			var out bytes.Buffer
			if err := WritePart10Streaming(ctx, &out, doc, bs); err != nil {
				t.Fatalf("WritePart10Streaming: %v", err)
			}

			// Verify round-trip via streaming parser AND standard ParsePart10 on small stream.
			doc2, refs2, err := ParsePart10Streaming(ctx, bytes.NewReader(out.Bytes()), bs, Part10Options{InlineLimit: 4096})
			if err != nil {
				t.Fatalf("re-parse streaming: %v", err)
			}
			if len(refs2) != 1 || refs2[0].Hex() != refs[0].Hex() {
				t.Fatalf("round-trip blob hash mismatch: got %+v, want %+v", refs2, refs)
			}
			if got, _ := doc2.Get("PatientID"); got != "MRN-STREAM-1" {
				t.Fatalf("re-parse PatientID = %q", got)
			}

			if !tc.encapsulated {
				docStd, refsStd, err := ParsePart10(ctx, bytes.NewReader(out.Bytes()), bs, Part10Options{InlineLimit: 4096})
				if err != nil {
					t.Fatalf("ParsePart10 compat check: %v", err)
				}
				if len(refsStd) != 1 || refsStd[0].Hex() != refs[0].Hex() {
					t.Fatalf("suyashkumar/dicom ParsePart10 compat mismatch: got %+v, want %+v", refsStd, refs)
				}
				if got, _ := docStd.Get("PatientName"); got != "DOE^JOHN" {
					t.Fatalf("compat PatientName = %q, want DOE^JOHN", got)
				}
			}
		})
	}
}

func TestParsePart10StreamingBoundedMemory(t *testing.T) {
	ctx := context.Background()
	bs := openTestBlobStore(t, false)
	const streamBytes int64 = 16 << 20 // 16 MiB fast bounded-memory regression check

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	src := newPatternDICOMStream("MRN-BOUNDED", streamBytes, false)
	doc, refs, err := ParsePart10Streaming(ctx, src, bs, Part10Options{InlineLimit: 64 * 1024})
	if err != nil {
		t.Fatalf("ParsePart10Streaming: %v", err)
	}
	if len(refs) != 1 || refs[0].Size != streamBytes {
		t.Fatalf("unexpected refs: %+v", refs)
	}

	h := sha256.New()
	if err := WritePart10Streaming(ctx, io.MultiWriter(io.Discard, h), doc, bs); err != nil {
		t.Fatalf("WritePart10Streaming: %v", err)
	}
	if len(h.Sum(nil)) != 32 {
		t.Fatal("missing sha256 digest")
	}

	runtime.GC()
	runtime.ReadMemStats(&after)
	var delta uint64
	if after.HeapInuse > before.HeapInuse {
		delta = after.HeapInuse - before.HeapInuse
	}
	if delta > 32<<20 {
		t.Fatalf("heap grew by %d MiB while streaming 16 MiB DICOM (expected bounded < 32 MiB)", delta>>20)
	}
}

func TestParsePart10StreamingErrors(t *testing.T) {
	ctx := context.Background()
	if _, _, err := ParsePart10Streaming(ctx, nil, nil, Part10Options{}); err == nil {
		t.Fatal("expected error for nil reader")
	}
	badMagic := make([]byte, 132)
	copy(badMagic[128:], "NOPE")
	if _, _, err := ParsePart10Streaming(ctx, bytes.NewReader(badMagic), nil, Part10Options{}); err == nil {
		t.Fatal("expected error for bad magic")
	}
	if err := WritePart10Streaming(ctx, nil, nil, nil); err == nil {
		t.Fatal("expected error for nil writer/doc")
	}
}

func TestParseAndWritePart10StreamingAllVRsAndImplicit(t *testing.T) {
	ctx := context.Background()
	bs := openTestBlobStore(t, false)

	var buf bytes.Buffer
	var pre [132]byte
	copy(pre[128:132], "DICM")
	buf.Write(pre[:])

	var meta bytes.Buffer
	_ = writeStreamElementBytes(&meta, 0x0002, 0x0001, "OB", []byte{0x00, 0x01})
	_ = writeStreamElementBytes(&meta, 0x0002, 0x0002, "UI", padUIValue("1.2.840.10008.5.1.4.1.1.2"))
	_ = writeStreamElementBytes(&meta, 0x0002, 0x0003, "UI", padUIValue("1.2.840.999.77"))
	_ = writeStreamElementBytes(&meta, 0x0002, 0x0010, "UI", padUIValue(tsExplicitVRLE))
	var gl [4]byte
	binary.LittleEndian.PutUint32(gl[:], uint32(meta.Len()))
	_ = writeStreamElementBytes(&buf, 0x0002, 0x0000, "UL", gl[:])
	buf.Write(meta.Bytes())

	_ = writeStreamElementBytes(&buf, 0x0008, 0x0005, "CS", padTextValue("ISO_IR 192"))
	_ = writeStreamElementBytes(&buf, 0x0008, 0x0016, "UI", padUIValue("1.2.840.10008.5.1.4.1.1.2"))
	_ = writeStreamElementBytes(&buf, 0x0008, 0x0018, "UI", padUIValue("1.2.840.999.77"))
	_ = writeStreamElementBytes(&buf, 0x0010, 0x0010, "PN", padTextValue("MÜLLER^ANNA"))
	_ = writeStreamElementBytes(&buf, 0x0010, 0x4000, "LT", []byte("Clinical note\\keep"))
	_ = writeStreamElementBytes(&buf, 0x0008, 0x0050, "SH", nil) // empty text

	// Numeric and AT VRs
	var b2 [2]byte
	binary.LittleEndian.PutUint16(b2[:], 42)
	_ = writeStreamElementBytes(&buf, 0x0028, 0x0010, "US", b2[:])
	binary.LittleEndian.PutUint16(b2[:], uint16(0xFFFB)) // -5 as int16
	_ = writeStreamElementBytes(&buf, 0x0028, 0x0120, "SS", b2[:])
	var b4 [4]byte
	binary.LittleEndian.PutUint32(b4[:], 123456)
	_ = writeStreamElementBytes(&buf, 0x0004, 0x1200, "UL", b4[:])
	binary.LittleEndian.PutUint32(b4[:], 0xFFFFFF9C) // -100 as int32
	_ = writeStreamElementBytes(&buf, 0x0018, 0x1149, "SL", b4[:])
	binary.LittleEndian.PutUint32(b4[:], math.Float32bits(1.5))
	_ = writeStreamElementBytes(&buf, 0x0018, 0x0088, "FL", b4[:])
	var b8 [8]byte
	binary.LittleEndian.PutUint64(b8[:], math.Float64bits(3.25))
	_ = writeStreamElementBytes(&buf, 0x0018, 0x0084, "FD", b8[:])
	binary.LittleEndian.PutUint16(b4[0:2], 0x0010)
	binary.LittleEndian.PutUint16(b4[2:4], 0x0020)
	_ = writeStreamElementBytes(&buf, 0x0020, 0x5000, "AT", b4[:])

	// Small inline binary (< InlineLimit)
	_ = writeStreamElementBytes(&buf, 0x0042, 0x0011, "OB", []byte{1, 2, 3, 4})

	// Undefined-length SQ containing both a definite item and a nested undefined item.
	_ = writeExplicitTagHeader(&buf, 0x0008, 0x1115, "SQ", undefinedVL)
	_ = writeDelimiterTag(&buf, 0xE000, 12)
	_ = writeStreamElementBytes(&buf, 0x0020, 0x000E, "UI", []byte{0, 0, 0, 0})
	_ = writeDelimiterTag(&buf, 0xE000, undefinedVL)
	_ = writeDelimiterTag(&buf, 0xE000, 2)
	buf.Write([]byte{0x01, 0x02})
	_ = writeDelimiterTag(&buf, 0xE0DD, 0)
	_ = writeDelimiterTag(&buf, 0xE0DD, 0)

	doc, refs, err := ParsePart10Streaming(ctx, bytes.NewReader(buf.Bytes()), bs, Part10Options{InlineLimit: 4096})
	if err != nil {
		t.Fatalf("ParsePart10Streaming all-VR: %v", err)
	}
	if len(refs) != 0 {
		t.Fatalf("expected 0 offloaded refs for small elements, got %d", len(refs))
	}
	var out bytes.Buffer
	if err := WritePart10Streaming(ctx, &out, doc, bs); err != nil {
		t.Fatalf("WritePart10Streaming all-VR: %v", err)
	}
	doc2, _, err := ParsePart10Streaming(ctx, bytes.NewReader(out.Bytes()), bs, Part10Options{InlineLimit: 4096})
	if err != nil {
		t.Fatalf("re-parse all-VR: %v", err)
	}
	if got, _ := doc2.Get("PatientName"); !strings.Contains(got, "ANNA") {
		t.Fatalf("unexpected PatientName = %q", got)
	}

	// Implicit VR Little Endian stream parse test.
	var imp bytes.Buffer
	imp.Write(pre[:])
	var impMeta bytes.Buffer
	_ = writeStreamElementBytes(&impMeta, 0x0002, 0x0002, "UI", padUIValue("1.2.840.10008.5.1.4.1.1.2"))
	_ = writeStreamElementBytes(&impMeta, 0x0002, 0x0010, "UI", padUIValue(tsImplicitVRLE))
	binary.LittleEndian.PutUint32(gl[:], uint32(impMeta.Len()))
	_ = writeStreamElementBytes(&imp, 0x0002, 0x0000, "UL", gl[:])
	imp.Write(impMeta.Bytes())
	writeImplicitTag(&imp, 0x0010, 0x0020, []byte("IMPLICIT12"))
	impDoc, _, err := ParsePart10Streaming(ctx, bytes.NewReader(imp.Bytes()), bs, Part10Options{InlineLimit: 4096})
	if err != nil {
		t.Fatalf("ParsePart10Streaming implicit VR: %v", err)
	}
	if got, _ := impDoc.Get("PatientID"); got != "IMPLICIT12" {
		t.Fatalf("implicit VR PatientID = %q, want IMPLICIT12", got)
	}

	// Encapsulated multi-fragment WritePart10Streaming round-trip (deterministic override).
	origMax := streamMaxDefiniteVL
	origFrag := streamEncapFragSize
	streamMaxDefiniteVL = 1024
	streamEncapFragSize = 300
	t.Cleanup(func() {
		streamMaxDefiniteVL = origMax
		streamEncapFragSize = origFrag
	})

	payload := bytes.Repeat([]byte{0x7A}, 1200)
	ref, _, err := bs.Put(ctx, bytes.NewReader(payload), blob.PutOptions{Type: "application/octet-stream", Owner: "dicom_bulk"})
	if err != nil {
		t.Fatalf("bs.Put: %v", err)
	}
	encDoc := NewDocument("")
	encDoc.Elements["00080016"] = &ElementJSON{VR: "UI", Value: []any{"1.2.840.10008.5.1.4.1.1.2"}}
	encDoc.Elements["00080018"] = &ElementJSON{VR: "UI", Value: []any{"1.2.840.999.88"}}
	encDoc.Elements["7FE00010"] = &ElementJSON{VR: "OB", BulkDataURI: ref.String()}

	var encOut bytes.Buffer
	if err := WritePart10Streaming(ctx, &encOut, encDoc, bs); err != nil {
		t.Fatalf("WritePart10Streaming encap: %v", err)
	}
	reDoc, reRefs, err := ParsePart10Streaming(ctx, bytes.NewReader(encOut.Bytes()), bs, Part10Options{InlineLimit: 128})
	if err != nil {
		t.Fatalf("ParsePart10Streaming encap round-trip: %v", err)
	}
	if len(reRefs) != 1 || reRefs[0].Hex() != ref.Hex() || reDoc.GetBulk("PixelData") != reRefs[0].String() {
		t.Fatalf("encap round-trip mismatch: got %+v, want %+v", reRefs, ref)
	}
}

func writeImplicitTag(w io.Writer, grp, elem uint16, val []byte) {
	var h [8]byte
	binary.LittleEndian.PutUint16(h[0:2], grp)
	binary.LittleEndian.PutUint16(h[2:4], elem)
	binary.LittleEndian.PutUint32(h[4:8], uint32(len(val)))
	_, _ = w.Write(h[:])
	_, _ = w.Write(val)
}

func TestParsePart10StreamingExtraHelpersAndErrors(t *testing.T) {
	ctx := context.Background()
	if _, ok := parseElemInt(float64(7)); !ok {
		t.Fatal("parseElemInt float64 failed")
	}
	if _, ok := parseElemInt(int(7)); !ok {
		t.Fatal("parseElemInt int failed")
	}
	if _, ok := parseElemInt(int64(7)); !ok {
		t.Fatal("parseElemInt int64 failed")
	}
	if _, ok := parseElemInt(" 7 "); !ok {
		t.Fatal("parseElemInt string failed")
	}
	if _, ok := parseElemInt(struct{}{}); ok {
		t.Fatal("parseElemInt struct should fail")
	}
	if _, ok := parseElemFloat(float64(1.25)); !ok {
		t.Fatal("parseElemFloat float64 failed")
	}
	if _, ok := parseElemFloat(int(2)); !ok {
		t.Fatal("parseElemFloat int failed")
	}
	if _, ok := parseElemFloat(int64(3)); !ok {
		t.Fatal("parseElemFloat int64 failed")
	}
	if _, ok := parseElemFloat("4.5"); !ok {
		t.Fatal("parseElemFloat string failed")
	}
	if _, ok := parseElemFloat(struct{}{}); ok {
		t.Fatal("parseElemFloat struct should fail")
	}

	doc := NewDocument("")
	doc.Elements["7FE00010"] = &ElementJSON{VR: "OB", BulkDataURI: "sha256:0000"}
	var sink bytes.Buffer
	if err := WritePart10Streaming(ctx, &sink, doc, nil); err == nil {
		t.Fatal("expected missing blob store error")
	}
	if err := copyExactChunked(&sink, bytes.NewReader([]byte{1, 2}), 5, make([]byte, 16)); err == nil {
		t.Fatal("expected short blob read error")
	}

	var badMeta bytes.Buffer
	var pre [132]byte
	copy(pre[128:132], "DICM")
	badMeta.Write(pre[:])
	_ = writeExplicitTagHeader(&badMeta, 0x0002, 0x0001, "OB", 2<<20)
	if _, _, err := ParsePart10Streaming(ctx, bytes.NewReader(badMeta.Bytes()), nil, Part10Options{}); err == nil {
		t.Fatal("expected error for oversized group 0002 element")
	}
}
