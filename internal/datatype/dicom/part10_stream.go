// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const (
	dicomStreamBufSize   = 64 * 1024
	maxDefiniteVL        = uint32(0xFFFFFFFE)
	undefinedVL          = uint32(0xFFFFFFFF)
	defaultEncapFragSize = 64 << 20 // 64 MiB fragments when Size >= maxDefiniteVL
	tsImplicitVRLE       = "1.2.840.10008.1.2"
	tsExplicitVRLE       = "1.2.840.10008.1.2.1"
)

var (
	streamMaxDefiniteVL int64 = int64(maxDefiniteVL) - 1
	streamEncapFragSize int64 = defaultEncapFragSize
)

// ParsePart10Streaming reads a DICOM Part 10 stream incrementally with bounded O(1) memory,
// offloading bulk binary attributes (> opts.InlineLimit) and encapsulated PixelData directly into blobStore.
func ParsePart10Streaming(ctx context.Context, r io.Reader, blobStore *blob.Store, opts Part10Options) (*Document, []blob.Ref, error) {
	if r == nil {
		return nil, nil, errs.New(errs.KindValidation, "dicom.nil_reader", "Part 10 reader must not be nil")
	}
	limit := opts.InlineLimit
	if limit <= 0 {
		limit = DefaultInlineLimit
	}
	maxInline := opts.MaxInlineValueBytes
	if maxInline <= 0 {
		maxInline = DefaultMaxInlineValueBytes
	}
	maxEncapBytes := opts.MaxEncapBytes
	if maxEncapBytes <= 0 {
		maxEncapBytes = DefaultMaxEncapBytes
	}
	maxEncapFrags := opts.MaxEncapFragments
	if maxEncapFrags <= 0 {
		maxEncapFrags = DefaultMaxEncapFragments
	}

	br := bufio.NewReaderSize(r, dicomStreamBufSize)
	var header [132]byte
	if _, err := io.ReadFull(br, header[:]); err != nil {
		return nil, nil, errs.Wrap(errs.KindValidation, "dicom.part10_preamble", "read DICOM Part 10 preamble", err)
	}
	if string(header[128:132]) != "DICM" {
		return nil, nil, errs.New(errs.KindValidation, "dicom.invalid_magic", "missing DICM Part 10 magic header")
	}

	doc := NewDocument("")
	doc.Strict = false
	var refs []blob.Ref
	var specCharset string
	implicitDataset := false

	for {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		var tagBuf [4]byte
		_, err := io.ReadFull(br, tagBuf[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, errs.Wrap(errs.KindValidation, "dicom.part10_parse_failed", "read DICOM tag header", err)
		}
		grp := binary.LittleEndian.Uint16(tagBuf[0:2])
		elem := binary.LittleEndian.Uint16(tagBuf[2:4])
		if grp == 0xFFFE {
			// Skip stray delimiter item length if encountered at top level.
			var dl [4]byte
			if _, derr := io.ReadFull(br, dl[:]); derr != nil {
				return nil, nil, errs.Wrap(errs.KindValidation, "dicom.part10_parse_failed", "read delimiter length", derr)
			}
			continue
		}

		isExplicit := grp == 0x0002 || !implicitDataset
		vr, vlen, err := readStreamVRAndLength(br, grp, elem, isExplicit)
		if err != nil {
			return nil, nil, errs.Wrap(errs.KindValidation, "dicom.part10_parse_failed", "read DICOM VR/length", err)
		}

		if grp == 0x0002 {
			if err := handleMetaElement(br, elem, vlen, doc, &implicitDataset); err != nil {
				return nil, nil, err
			}
			continue
		}

		if vlen == undefinedVL {
			if blobStore != nil && grp == 0x7FE0 && elem == 0x0010 {
				fragR := newEncapPixelReader(ctx, br, maxEncapBytes, maxEncapFrags)
				ref, _, putErr := blobStore.Put(ctx, fragR, blob.PutOptions{
					Type:  "application/octet-stream",
					Owner: "dicom_bulk",
				})
				if putErr != nil {
					return nil, nil, putErr
				}
				refs = append(refs, ref)
				doc.Elements[FormatTag(grp, elem)] = &ElementJSON{
					VR:          vr,
					BulkDataURI: ref.String(),
				}
				continue
			}
			if err := skipUndefinedElement(ctx, br); err != nil {
				return nil, nil, err
			}
			doc.Elements[FormatTag(grp, elem)] = &ElementJSON{VR: vr}
			continue
		}

		if blobStore != nil && int64(vlen) > int64(limit) && isBulkBinaryVR(vr, grp, elem) {
			lr := io.LimitReader(br, int64(vlen))
			ref, _, putErr := blobStore.Put(ctx, lr, blob.PutOptions{
				Type:  "application/octet-stream",
				Owner: "dicom_bulk",
			})
			if putErr != nil {
				return nil, nil, putErr
			}
			// Consume any trailing unread bytes if LimitReader wasn't drained to EOF.
			if lr.(*io.LimitedReader).N > 0 {
				if _, cerr := io.Copy(io.Discard, lr); cerr != nil {
					return nil, nil, cerr
				}
			}
			refs = append(refs, ref)
			doc.Elements[FormatTag(grp, elem)] = &ElementJSON{
				VR:          vr,
				BulkDataURI: ref.String(),
			}
			continue
		}

		if int64(vlen) > int64(maxInline) {
			return nil, nil, errs.New(errs.KindPayloadTooLarge, "dicom.value_too_large", fmt.Sprintf("element (%04X,%04X) length %d exceeds max_inline_value_bytes (%d)", grp, elem, vlen, maxInline))
		}
		valBytes := make([]byte, int(vlen))
		if _, rerr := io.ReadFull(br, valBytes); rerr != nil {
			return nil, nil, errs.Wrap(errs.KindValidation, "dicom.part10_parse_failed", fmt.Sprintf("read value for (%04X,%04X)", grp, elem), rerr)
		}

		tHex := FormatTag(grp, elem)
		if tHex == "00080005" {
			specCharset = strings.TrimSpace(strings.TrimRight(string(valBytes), "\x00 "))
		}
		ej, ref, cerr := decodeStreamElementValue(ctx, vr, grp, elem, valBytes, specCharset, limit, blobStore)
		if cerr != nil {
			return nil, nil, cerr
		}
		if ref != nil {
			refs = append(refs, *ref)
		}
		doc.Elements[tHex] = ej
	}

	return doc, refs, nil
}

// WritePart10Streaming writes doc as DICOM Part 10 Explicit VR LE, streaming any BulkDataURI
// elements directly from blobStore in fixed chunks without buffering the payload in memory.
func WritePart10Streaming(ctx context.Context, w io.Writer, doc *Document, blobStore *blob.Store) error {
	if w == nil || doc == nil {
		return errs.New(errs.KindValidation, "dicom.invalid_write_args", "writer and document required")
	}

	tsUID := strings.TrimSpace(doc.TransferSyntaxUID)
	if tsUID == "" || tsUID == tsImplicitVRLE {
		// Streaming writer emits Explicit VR Little Endian dataset tags consistently.
		tsUID = tsExplicitVRLE
	}
	sopClass := doc.SOPClass()
	if sopClass == "" {
		sopClass = "1.2.840.10008.5.1.4.1.1.2"
	}
	sopInst := doc.SOPInstance()
	if sopInst == "" {
		sopInst = NewUUIDDerivedUID()
	}

	bw := bufio.NewWriterSize(w, dicomStreamBufSize)
	var preamble [132]byte
	copy(preamble[128:132], "DICM")
	if _, err := bw.Write(preamble[:]); err != nil {
		return err
	}

	// Build Group 0002 meta elements in memory (tiny fixed-size block) so 0002,0000 length is exact.
	var metaBuf bytes.Buffer
	writeStreamElementBytes(&metaBuf, 0x0002, 0x0001, "OB", []byte{0x00, 0x01})
	writeStreamElementBytes(&metaBuf, 0x0002, 0x0002, "UI", padUIValue(sopClass))
	writeStreamElementBytes(&metaBuf, 0x0002, 0x0003, "UI", padUIValue(sopInst))
	writeStreamElementBytes(&metaBuf, 0x0002, 0x0010, "UI", padUIValue(tsUID))
	writeStreamElementBytes(&metaBuf, 0x0002, 0x0012, "UI", padUIValue("2.25.1098765432101234567890"))
	writeStreamElementBytes(&metaBuf, 0x0002, 0x0013, "SH", padTextValue("JOY_CONNECT_1"))

	var lenBytes [4]byte
	binary.LittleEndian.PutUint32(lenBytes[:], uint32(metaBuf.Len())) // #nosec G115 -- DICOM wire-format element length encoding
	if err := writeStreamElementBytes(bw, 0x0002, 0x0000, "UL", lenBytes[:]); err != nil {
		return err
	}
	if _, err := bw.Write(metaBuf.Bytes()); err != nil {
		return err
	}

	tags := make([]string, 0, len(doc.Elements))
	for k := range doc.Elements {
		tags = append(tags, k)
	}
	sort.Strings(tags)

	copyBuf := make([]byte, dicomStreamBufSize)
	for _, tHex := range tags {
		if err := ctx.Err(); err != nil {
			return err
		}
		g, e, err := ParseTagUint16(tHex)
		if err != nil || g == 0x0002 {
			continue
		}
		ej := doc.Elements[tHex]
		if ej == nil {
			continue
		}
		vr := strings.ToUpper(strings.TrimSpace(ej.VR))
		if vr == "" {
			if _, defVR, rErr := ResolveTag(tHex); rErr == nil {
				vr = defVR
			} else {
				vr = "UN"
			}
		}

		if ej.BulkDataURI != "" {
			if err := writeBulkElementStreaming(ctx, bw, g, e, vr, ej.BulkDataURI, blobStore, copyBuf); err != nil {
				return err
			}
			continue
		}

		payload, err := encodeElementValueBytes(vr, ej)
		if err != nil {
			return err
		}
		if err := writeStreamElementBytes(bw, g, e, vr, payload); err != nil {
			return err
		}
	}

	return bw.Flush()
}

func readStreamVRAndLength(r io.Reader, grp, elem uint16, explicit bool) (string, uint32, error) {
	tHex := FormatTag(grp, elem)
	if !explicit {
		var lb [4]byte
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return "", 0, err
		}
		vr := "UN"
		if _, defVR, err := ResolveTag(tHex); err == nil {
			vr = defVR
		}
		return vr, binary.LittleEndian.Uint32(lb[:]), nil
	}

	var vrBytes [2]byte
	if _, err := io.ReadFull(r, vrBytes[:]); err != nil {
		return "", 0, err
	}
	vr := string(vrBytes[:])
	if isLongVR(vr) {
		var hdr [6]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return "", 0, err
		}
		return vr, binary.LittleEndian.Uint32(hdr[2:6]), nil
	}
	var shortLen [2]byte
	if _, err := io.ReadFull(r, shortLen[:]); err != nil {
		return "", 0, err
	}
	return vr, uint32(binary.LittleEndian.Uint16(shortLen[:])), nil
}

func handleMetaElement(br *bufio.Reader, elem uint16, vlen uint32, doc *Document, implicitDataset *bool) error {
	if vlen == undefinedVL || vlen > 1<<20 {
		return errs.New(errs.KindValidation, "dicom.invalid_meta_length", fmt.Sprintf("invalid group 0002 element %04X length %d", elem, vlen))
	}
	val := make([]byte, int(vlen))
	if _, err := io.ReadFull(br, val); err != nil {
		return errs.Wrap(errs.KindValidation, "dicom.part10_parse_failed", "read file meta element", err)
	}
	if elem == 0x0010 {
		ts := strings.TrimSpace(strings.TrimRight(string(val), "\x00 "))
		if ts != "" {
			doc.TransferSyntaxUID = ts
			*implicitDataset = ts == tsImplicitVRLE
		}
	}
	return nil
}

func isLongVR(vr string) bool {
	switch vr {
	case "OB", "OD", "OF", "OL", "OV", "OW", "SQ", "SV", "UC", "UN", "UR", "UT", "UV":
		return true
	default:
		return false
	}
}

func isBulkBinaryVR(vr string, grp, elem uint16) bool {
	if grp == 0x7FE0 && elem == 0x0010 {
		return true
	}
	switch vr {
	case "OB", "OW", "OD", "OF", "OL", "OV", "UN":
		return true
	default:
		return false
	}
}

func decodeStreamElementValue(
	ctx context.Context,
	vr string,
	grp, elem uint16,
	raw []byte,
	specCharset string,
	limit int,
	blobStore *blob.Store,
) (*ElementJSON, *blob.Ref, error) {
	if isBulkBinaryVR(vr, grp, elem) {
		return packBinaryElement(ctx, vr, raw, limit, blobStore)
	}
	switch vr {
	case "US":
		vals := make([]any, 0, len(raw)/2)
		for i := 0; i+1 < len(raw); i += 2 {
			vals = append(vals, float64(binary.LittleEndian.Uint16(raw[i:i+2])))
		}
		return &ElementJSON{VR: vr, Value: vals}, nil, nil
	case "SS":
		vals := make([]any, 0, len(raw)/2)
		for i := 0; i+1 < len(raw); i += 2 {
			vals = append(vals, float64(int16(binary.LittleEndian.Uint16(raw[i:i+2]))))
		}
		return &ElementJSON{VR: vr, Value: vals}, nil, nil
	case "UL":
		vals := make([]any, 0, len(raw)/4)
		for i := 0; i+3 < len(raw); i += 4 {
			vals = append(vals, float64(binary.LittleEndian.Uint32(raw[i:i+4])))
		}
		return &ElementJSON{VR: vr, Value: vals}, nil, nil
	case "SL":
		vals := make([]any, 0, len(raw)/4)
		for i := 0; i+3 < len(raw); i += 4 {
			vals = append(vals, float64(int32(binary.LittleEndian.Uint32(raw[i:i+4]))))
		}
		return &ElementJSON{VR: vr, Value: vals}, nil, nil
	case "FL":
		vals := make([]any, 0, len(raw)/4)
		for i := 0; i+3 < len(raw); i += 4 {
			vals = append(vals, float64(math.Float32frombits(binary.LittleEndian.Uint32(raw[i:i+4]))))
		}
		return &ElementJSON{VR: vr, Value: vals}, nil, nil
	case "FD":
		vals := make([]any, 0, len(raw)/8)
		for i := 0; i+7 < len(raw); i += 8 {
			vals = append(vals, math.Float64frombits(binary.LittleEndian.Uint64(raw[i:i+8])))
		}
		return &ElementJSON{VR: vr, Value: vals}, nil, nil
	case "AT":
		vals := make([]any, 0, len(raw)/4)
		for i := 0; i+3 < len(raw); i += 4 {
			g := binary.LittleEndian.Uint16(raw[i : i+2])
			e := binary.LittleEndian.Uint16(raw[i+2 : i+4])
			vals = append(vals, FormatTag(g, e))
		}
		return &ElementJSON{VR: vr, Value: vals}, nil, nil
	default:
		text := string(raw)
		if vr == "UI" {
			text = strings.TrimRight(text, "\x00 ")
		} else {
			text = strings.TrimRight(text, " \x00")
		}
		if specCharset != "" {
			if dec, derr := DecodeString(specCharset, []byte(text)); derr == nil {
				text = dec
			}
		}
		if text == "" {
			return &ElementJSON{VR: vr}, nil, nil
		}
		var parts []string
		if vr == "LT" || vr == "ST" || vr == "UT" || vr == "UR" {
			parts = []string{text}
		} else {
			parts = strings.Split(text, `\`)
		}
		vals := make([]any, 0, len(parts))
		for _, p := range parts {
			if vr == "PN" {
				vals = append(vals, map[string]any{"Alphabetic": p})
			} else {
				vals = append(vals, p)
			}
		}
		return &ElementJSON{VR: vr, Value: vals}, nil, nil
	}
}

func skipUndefinedElement(ctx context.Context, r io.Reader) error {
	depth := 1
	var hdr [8]byte
	for depth > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return err
		}
		grp := binary.LittleEndian.Uint16(hdr[0:2])
		elem := binary.LittleEndian.Uint16(hdr[2:4])
		itemLen := binary.LittleEndian.Uint32(hdr[4:8])
		if grp == 0xFFFE && (elem == 0xE0DD || elem == 0xE00D) {
			depth--
			continue
		}
		if itemLen == undefinedVL {
			depth++
			if depth > maxUndefinedSkipDepth {
				return errs.New(errs.KindValidation, "dicom.max_nesting_depth", fmt.Sprintf("undefined-length element nesting exceeds %d", maxUndefinedSkipDepth))
			}
			continue
		}
		if itemLen > 0 {
			if _, err := io.CopyN(io.Discard, r, int64(itemLen)); err != nil {
				return err
			}
		}
	}
	return nil
}

// encapPixelReader streams PS3.5 encapsulated PixelData fragments (FFFE,E000 items until FFFE,E0DD).
type encapPixelReader struct {
	ctx          context.Context
	r            io.Reader
	remaining    int64
	totalBytes   int64
	maxBytes     int64
	fragments    int
	maxFragments int
	done         bool
}

func newEncapPixelReader(ctx context.Context, r io.Reader, maxBytes int64, maxFragments int) *encapPixelReader {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxEncapBytes
	}
	if maxFragments <= 0 {
		maxFragments = DefaultMaxEncapFragments
	}
	return &encapPixelReader{
		ctx:          ctx,
		r:            r,
		maxBytes:     maxBytes,
		maxFragments: maxFragments,
	}
}

func (e *encapPixelReader) Read(p []byte) (int, error) {
	if e.done {
		return 0, io.EOF
	}
	for e.remaining == 0 {
		if err := e.ctx.Err(); err != nil {
			return 0, err
		}
		var hdr [8]byte
		if _, err := io.ReadFull(e.r, hdr[:]); err != nil {
			return 0, err
		}
		grp := binary.LittleEndian.Uint16(hdr[0:2])
		elem := binary.LittleEndian.Uint16(hdr[2:4])
		itemLen := binary.LittleEndian.Uint32(hdr[4:8])
		if grp != 0xFFFE {
			return 0, errs.New(errs.KindValidation, "dicom.invalid_encap_item", fmt.Sprintf("expected delimiter tag FFFE, got %04X,%04X", grp, elem))
		}
		if elem == 0xE0DD {
			e.done = true
			return 0, io.EOF
		}
		if elem == 0xE000 {
			e.fragments++
			if e.fragments > e.maxFragments {
				return 0, errs.New(errs.KindPayloadTooLarge, "dicom.too_many_fragments", fmt.Sprintf("encapsulated PixelData exceeds max fragments (%d)", e.maxFragments))
			}
			if int64(itemLen) > e.maxBytes-e.totalBytes {
				return 0, errs.New(errs.KindPayloadTooLarge, "dicom.encap_too_large", fmt.Sprintf("encapsulated PixelData exceeds max bytes (%d)", e.maxBytes))
			}
			e.remaining = int64(itemLen)
			continue
		}
		if itemLen > 0 {
			if _, err := io.CopyN(io.Discard, e.r, int64(itemLen)); err != nil {
				return 0, err
			}
		}
	}

	toRead := len(p)
	if int64(toRead) > e.remaining {
		toRead = int(e.remaining)
	}
	n, err := e.r.Read(p[:toRead])
	e.remaining -= int64(n)
	e.totalBytes += int64(n)
	if e.totalBytes > e.maxBytes {
		return n, errs.New(errs.KindPayloadTooLarge, "dicom.encap_too_large", fmt.Sprintf("encapsulated PixelData exceeds max bytes (%d)", e.maxBytes))
	}
	if errors.Is(err, io.EOF) && e.remaining == 0 {
		// Item finished right at underlying EOF? Continue to wait for E0DD unless next read sees EOF.
		return n, nil
	}
	return n, err
}

func writeStreamElementBytes(w io.Writer, grp, elem uint16, vr string, val []byte) error {
	paddedLen := len(val)
	needPad := paddedLen%2 == 1
	if needPad {
		paddedLen++
	}
	if paddedLen > int(maxDefiniteVL) {
		return errs.New(errs.KindValidation, "dicom.value_too_large", fmt.Sprintf("element (%04X,%04X) exceeds 32-bit definite length", grp, elem))
	}
	if err := writeExplicitTagHeader(w, grp, elem, vr, uint32(paddedLen)); err != nil {
		return err
	}
	if len(val) > 0 {
		if _, err := w.Write(val); err != nil {
			return err
		}
	}
	if needPad {
		pad := byte(' ')
		if isBinaryOrUI(vr) {
			pad = 0x00
		}
		if _, err := w.Write([]byte{pad}); err != nil {
			return err
		}
	}
	return nil
}

func writeExplicitTagHeader(w io.Writer, grp, elem uint16, vr string, length uint32) error {
	if isLongVR(vr) {
		var hdr [12]byte
		binary.LittleEndian.PutUint16(hdr[0:2], grp)
		binary.LittleEndian.PutUint16(hdr[2:4], elem)
		hdr[4] = vr[0]
		hdr[5] = vr[1]
		binary.LittleEndian.PutUint32(hdr[8:12], length)
		_, err := w.Write(hdr[:])
		return err
	}
	var hdr [8]byte
	binary.LittleEndian.PutUint16(hdr[0:2], grp)
	binary.LittleEndian.PutUint16(hdr[2:4], elem)
	hdr[4] = vr[0]
	hdr[5] = vr[1]
	binary.LittleEndian.PutUint16(hdr[6:8], uint16(length)) // #nosec G115 -- DICOM wire-format short-VR element length encoding
	_, err := w.Write(hdr[:])
	return err
}

func writeBulkElementStreaming(
	ctx context.Context,
	w io.Writer,
	grp, elem uint16,
	vr, bulkURI string,
	blobStore *blob.Store,
	copyBuf []byte,
) error {
	if blobStore == nil {
		return errs.New(errs.KindInternal, "dicom.missing_blob_store", "BulkDataURI present without blob store")
	}
	ref, err := blob.ParseRef(bulkURI)
	if err != nil {
		return err
	}
	rc, err := blobStore.Open(ctx, ref)
	if err != nil {
		return err
	}
	defer rc.Close()

	size := ref.Size
	if size <= 0 {
		endPos, serr := rc.Seek(0, io.SeekEnd)
		if serr != nil {
			return serr
		}
		size = endPos
		if _, serr := rc.Seek(0, io.SeekStart); serr != nil {
			return serr
		}
	}

	// DICOM PS3.5 definite VL fits at most 0xFFFFFFFE bytes; for >= 4 GiB use encapsulated fragments.
	if size > streamMaxDefiniteVL {
		if err := writeExplicitTagHeader(w, grp, elem, vr, undefinedVL); err != nil {
			return err
		}
		// Empty Basic Offset Table item.
		if err := writeDelimiterTag(w, 0xE000, 0); err != nil {
			return err
		}
		rem := size
		for rem > 0 {
			frag := rem
			if frag > streamEncapFragSize {
				frag = streamEncapFragSize
			}
			paddedFrag := frag
			needPad := frag%2 == 1
			if needPad {
				paddedFrag++
			}
			if err := writeDelimiterTag(w, 0xE000, uint32(paddedFrag)); err != nil { // #nosec G115 -- DICOM wire-format fragment length encoding
				return err
			}
			if err := copyExactChunked(w, rc, frag, copyBuf); err != nil {
				return err
			}
			if needPad {
				if _, werr := w.Write([]byte{0x00}); werr != nil {
					return werr
				}
			}
			rem -= frag
		}
		return writeDelimiterTag(w, 0xE0DD, 0)
	}

	paddedLen := size
	needPad := size%2 == 1
	if needPad {
		paddedLen++
	}
	if err := writeExplicitTagHeader(w, grp, elem, vr, uint32(paddedLen)); err != nil { // #nosec G115 -- DICOM wire-format element length encoding
		return err
	}
	if err := copyExactChunked(w, rc, size, copyBuf); err != nil {
		return err
	}
	if needPad {
		if _, err := w.Write([]byte{0x00}); err != nil {
			return err
		}
	}
	return nil
}

func writeDelimiterTag(w io.Writer, elem uint16, itemLen uint32) error {
	var hdr [8]byte
	binary.LittleEndian.PutUint16(hdr[0:2], 0xFFFE)
	binary.LittleEndian.PutUint16(hdr[2:4], elem)
	binary.LittleEndian.PutUint32(hdr[4:8], itemLen)
	_, err := w.Write(hdr[:])
	return err
}

func copyExactChunked(w io.Writer, r io.Reader, n int64, buf []byte) error {
	lr := io.LimitReader(r, n)
	written, err := io.CopyBuffer(w, lr, buf)
	if err != nil {
		return err
	}
	if written != n {
		return errs.Wrap(errs.KindInternal, "dicom.short_blob_read", fmt.Sprintf("expected %d blob bytes, read %d", n, written), io.ErrUnexpectedEOF)
	}
	return nil
}

func encodeElementValueBytes(vr string, ej *ElementJSON) ([]byte, error) {
	if ej.InlineBinary != "" {
		return base64.StdEncoding.DecodeString(ej.InlineBinary)
	}
	switch vr {
	case "US":
		out := make([]byte, 0, len(ej.Value)*2)
		for _, v := range ej.Value {
			if n, ok := parseElemInt(v); ok {
				var b [2]byte
				binary.LittleEndian.PutUint16(b[:], uint16(n)) // #nosec G115 -- DICOM US value encoding
				out = append(out, b[:]...)
			}
		}
		return out, nil
	case "SS":
		out := make([]byte, 0, len(ej.Value)*2)
		for _, v := range ej.Value {
			if n, ok := parseElemInt(v); ok {
				var b [2]byte
				binary.LittleEndian.PutUint16(b[:], uint16(int16(n))) // #nosec G115 -- DICOM SS value encoding
				out = append(out, b[:]...)
			}
		}
		return out, nil
	case "UL":
		out := make([]byte, 0, len(ej.Value)*4)
		for _, v := range ej.Value {
			if n, ok := parseElemInt(v); ok {
				var b [4]byte
				binary.LittleEndian.PutUint32(b[:], uint32(n)) // #nosec G115 -- DICOM UL value encoding
				out = append(out, b[:]...)
			}
		}
		return out, nil
	case "SL":
		out := make([]byte, 0, len(ej.Value)*4)
		for _, v := range ej.Value {
			if n, ok := parseElemInt(v); ok {
				var b [4]byte
				binary.LittleEndian.PutUint32(b[:], uint32(int32(n))) // #nosec G115 -- DICOM SL value encoding
				out = append(out, b[:]...)
			}
		}
		return out, nil
	case "FL":
		out := make([]byte, 0, len(ej.Value)*4)
		for _, v := range ej.Value {
			if f, ok := parseElemFloat(v); ok {
				var b [4]byte
				binary.LittleEndian.PutUint32(b[:], math.Float32bits(float32(f)))
				out = append(out, b[:]...)
			}
		}
		return out, nil
	case "FD":
		out := make([]byte, 0, len(ej.Value)*8)
		for _, v := range ej.Value {
			if f, ok := parseElemFloat(v); ok {
				var b [8]byte
				binary.LittleEndian.PutUint64(b[:], math.Float64bits(f))
				out = append(out, b[:]...)
			}
		}
		return out, nil
	default:
		parts := make([]string, 0, len(ej.Value))
		for _, v := range ej.Value {
			switch x := v.(type) {
			case string:
				parts = append(parts, x)
			case float64:
				parts = append(parts, strconv.FormatFloat(x, 'f', -1, 64))
			case map[string]any:
				if alpha, ok := x["Alphabetic"].(string); ok {
					parts = append(parts, alpha)
				}
			}
		}
		return []byte(strings.Join(parts, `\`)), nil
	}
}

func parseElemInt(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		return int64(x), true
	case int:
		return int64(x), true
	case int64:
		return x, true
	case string:
		iv, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return iv, err == nil
	default:
		return 0, false
	}
}

func parseElemFloat(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		fv, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return fv, err == nil
	default:
		return 0, false
	}
}

func padUIValue(s string) []byte {
	b := []byte(s)
	if len(b)%2 == 1 {
		b = append(b, 0x00)
	}
	return b
}

func padTextValue(s string) []byte {
	b := []byte(s)
	if len(b)%2 == 1 {
		b = append(b, ' ')
	}
	return b
}

func isBinaryOrUI(vr string) bool {
	switch vr {
	case "OB", "OD", "OF", "OL", "OV", "OW", "UN", "UI":
		return true
	default:
		return false
	}
}
