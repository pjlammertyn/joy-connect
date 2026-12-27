// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	sdkdicom "github.com/suyashkumar/dicom"
	"github.com/suyashkumar/dicom/pkg/tag"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const (
	DefaultInlineLimit         = 64 * 1024
	DefaultMaxInlineValueBytes = 16 << 20  // 16 MiB cap for non-bulk/implicit VR inline values
	DefaultMaxEncapBytes       = 512 << 20 // 512 MiB cap for encapsulated PixelData stream
	DefaultMaxEncapFragments   = 100_000   // max encapsulated PixelData fragments
	maxUndefinedSkipDepth      = 32        // max nesting depth when skipping undefined-length elements
)

// Part10Options controls binary Part 10 parsing and bulk offloading.
type Part10Options struct {
	InlineLimit         int   // threshold in bytes above which OB/OW/PixelData offload to blob store (default 64 KiB)
	MaxInlineValueBytes int   // hard cap in bytes for non-bulk/implicit VR inline values (default 16 MiB)
	MaxEncapBytes       int64 // hard cap in bytes for encapsulated PixelData stream (default 512 MiB)
	MaxEncapFragments   int   // hard cap on encapsulated PixelData fragments (default 100,000)
}

// ParsePart10 reads a DICOM Part 10 stream via suyashkumar/dicom and builds a PS3.18 Document,
// offloading bulk binary values > InlineLimit to blobStore when provided.
func ParsePart10(ctx context.Context, r io.Reader, blobStore *blob.Store, opts Part10Options) (*Document, []blob.Ref, error) {
	if r == nil {
		return nil, nil, errs.New(errs.KindValidation, "dicom.nil_reader", "Part 10 reader must not be nil")
	}
	limit := opts.InlineLimit
	if limit <= 0 {
		limit = DefaultInlineLimit
	}

	ds, err := sdkdicom.ParseUntilEOF(
		r,
		nil,
		sdkdicom.SkipProcessingPixelDataValue(),
		sdkdicom.AllowUnknownSpecificCharacterSet(),
		sdkdicom.AllowMissingMetaElementGroupLength(),
	)
	if err != nil {
		return nil, nil, errs.Wrap(errs.KindValidation, "dicom.part10_parse_failed", "parse DICOM Part 10", err)
	}

	doc := NewDocument("")
	doc.Strict = false
	var refs []blob.Ref
	var specCharset string

	for _, el := range ds.Elements {
		if el == nil || el.Tag.Group == 0xFFFE {
			continue
		}
		tHex := FormatTag(el.Tag.Group, el.Tag.Element)
		vr := el.RawValueRepresentation
		if vr == "" {
			if _, defVR, err := ResolveTag(tHex); err == nil {
				vr = defVR
			} else {
				vr = "UN"
			}
		}
		if tHex == "00020010" && el.Value != nil {
			if ss := extractStrings(el.Value); len(ss) > 0 {
				doc.TransferSyntaxUID = strings.TrimSpace(ss[0])
			}
		}
		if tHex == "00080005" && el.Value != nil {
			if ss := extractStrings(el.Value); len(ss) > 0 {
				specCharset = ss[0]
			}
		}
		if el.Tag.Group == 0x0002 {
			// Group 0002 TransferSyntaxUID stored on Document; omit duplicate file meta from dataset JSON
			continue
		}

		ej, ref, err := elementToJSON(ctx, vr, el.Value, specCharset, limit, blobStore)
		if err != nil {
			return nil, nil, err
		}
		if ref != nil {
			refs = append(refs, *ref)
		}
		doc.Elements[tHex] = ej
	}
	return doc, refs, nil
}

// WritePart10 writes doc out in DICOM Part 10 binary format via suyashkumar/dicom,
// streaming any BulkDataURI elements back from blobStore.
func WritePart10(ctx context.Context, w io.Writer, doc *Document, blobStore *blob.Store) error {
	if w == nil || doc == nil {
		return errs.New(errs.KindValidation, "dicom.invalid_write_args", "writer and document required")
	}

	tsUID := doc.TransferSyntaxUID
	if tsUID == "" {
		tsUID = "1.2.840.10008.1.2.1"
	}
	sopClass := doc.SOPClass()
	if sopClass == "" {
		sopClass = "1.2.840.10008.5.1.4.1.1.2"
	}
	sopInst := doc.SOPInstance()
	if sopInst == "" {
		sopInst = NewUUIDDerivedUID()
	}

	var elements []*sdkdicom.Element
	addMeta := func(grp, el uint16, vr string, val any) {
		e, err := sdkdicom.NewElement(tag.Tag{Group: grp, Element: el}, val)
		if err == nil {
			e.RawValueRepresentation = vr
			elements = append(elements, e)
		}
	}
	addMeta(0x0002, 0x0001, "OB", []byte{0x00, 0x01})
	addMeta(0x0002, 0x0002, "UI", []string{sopClass})
	addMeta(0x0002, 0x0003, "UI", []string{sopInst})
	addMeta(0x0002, 0x0010, "UI", []string{tsUID})
	addMeta(0x0002, 0x0012, "UI", []string{"2.25.1098765432101234567890"})
	addMeta(0x0002, 0x0013, "SH", []string{"JOY_CONNECT_1"})

	tags := make([]string, 0, len(doc.Elements))
	for k := range doc.Elements {
		tags = append(tags, k)
	}
	sort.Strings(tags)

	for _, tHex := range tags {
		g, e, err := ParseTagUint16(tHex)
		if err != nil || g == 0x0002 {
			continue
		}
		ej := doc.Elements[tHex]
		if ej == nil {
			continue
		}
		el, err := jsonToElement(ctx, tag.Tag{Group: g, Element: e}, ej, blobStore)
		if err != nil {
			return err
		}
		if el != nil {
			elements = append(elements, el)
		}
	}

	return sdkdicom.Write(
		w,
		sdkdicom.Dataset{Elements: elements},
		sdkdicom.OverrideMissingTransferSyntax(tsUID),
		sdkdicom.SkipVRVerification(),
		sdkdicom.SkipValueTypeVerification(),
	)
}

func elementToJSON(ctx context.Context, vr string, val sdkdicom.Value, specCharset string, limit int, blobStore *blob.Store) (*ElementJSON, *blob.Ref, error) {
	if val == nil {
		return &ElementJSON{VR: vr}, nil, nil
	}
	switch val.ValueType() {
	case sdkdicom.PixelData:
		pdi := sdkdicom.MustGetPixelDataInfo(val)
		raw := pdi.UnprocessedValueData
		return packBinaryElement(ctx, vr, raw, limit, blobStore)
	case sdkdicom.Bytes:
		raw := sdkdicom.MustGetBytes(val)
		return packBinaryElement(ctx, vr, raw, limit, blobStore)
	case sdkdicom.Ints:
		ints := sdkdicom.MustGetInts(val)
		vals := make([]any, len(ints))
		for i, n := range ints {
			vals[i] = float64(n)
		}
		return &ElementJSON{VR: vr, Value: vals}, nil, nil
	case sdkdicom.Floats:
		flts := sdkdicom.MustGetFloats(val)
		vals := make([]any, len(flts))
		for i, f := range flts {
			vals[i] = f
		}
		return &ElementJSON{VR: vr, Value: vals}, nil, nil
	case sdkdicom.Strings:
		strs := sdkdicom.MustGetStrings(val)
		vals := make([]any, 0, len(strs))
		for _, s := range strs {
			if specCharset != "" {
				if dec, derr := DecodeString(specCharset, []byte(s)); derr == nil {
					s = dec
				}
			}
			if vr == "PN" {
				vals = append(vals, map[string]any{"Alphabetic": s})
			} else {
				vals = append(vals, s)
			}
		}
		return &ElementJSON{VR: vr, Value: vals}, nil, nil
	default:
		return &ElementJSON{VR: vr, Value: []any{fmt.Sprint(val.GetValue())}}, nil, nil
	}
}

func packBinaryElement(ctx context.Context, vr string, raw []byte, limit int, blobStore *blob.Store) (*ElementJSON, *blob.Ref, error) {
	if blobStore != nil && len(raw) > limit {
		ref, _, err := blobStore.Put(ctx, bytes.NewReader(raw), blob.PutOptions{
			Type:  "application/octet-stream",
			Owner: "dicom_bulk",
		})
		if err != nil {
			return nil, nil, err
		}
		return &ElementJSON{
			VR:          vr,
			BulkDataURI: ref.String(),
		}, &ref, nil
	}
	return &ElementJSON{
		VR:           vr,
		InlineBinary: base64.StdEncoding.EncodeToString(raw),
	}, nil, nil
}

func jsonToElement(ctx context.Context, t tag.Tag, ej *ElementJSON, blobStore *blob.Store) (*sdkdicom.Element, error) {
	if ej.BulkDataURI != "" {
		if blobStore == nil {
			return nil, errs.New(errs.KindInternal, "dicom.missing_blob_store", "BulkDataURI present without blob store")
		}
		ref, err := blob.ParseRef(ej.BulkDataURI)
		if err != nil {
			return nil, err
		}
		rc, err := blobStore.Open(ctx, ref)
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		return makeBinaryElement(t, ej.VR, raw)
	}
	if ej.InlineBinary != "" {
		raw, err := base64.StdEncoding.DecodeString(ej.InlineBinary)
		if err != nil {
			return nil, errs.Wrap(errs.KindValidation, "dicom.bad_inline_binary", "decode InlineBinary", err)
		}
		return makeBinaryElement(t, ej.VR, raw)
	}
	if t == tag.PixelData {
		return makeBinaryElement(t, ej.VR, nil)
	}

	switch ej.VR {
	case "US", "UL", "SS", "SL":
		ints := make([]int, 0, len(ej.Value))
		for _, v := range ej.Value {
			switch x := v.(type) {
			case float64:
				ints = append(ints, int(x))
			case string:
				if iv, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
					ints = append(ints, iv)
				}
			}
		}
		el, err := sdkdicom.NewElement(t, ints)
		if err != nil {
			return nil, err
		}
		el.RawValueRepresentation = ej.VR
		return el, nil
	default:
		strs := make([]string, 0, len(ej.Value))
		for _, v := range ej.Value {
			switch x := v.(type) {
			case string:
				strs = append(strs, x)
			case float64:
				strs = append(strs, strconv.FormatFloat(x, 'f', -1, 64))
			case map[string]any:
				if alpha, ok := x["Alphabetic"].(string); ok {
					strs = append(strs, alpha)
				}
			}
		}
		el, err := sdkdicom.NewElement(t, strs)
		if err != nil {
			return nil, err
		}
		el.RawValueRepresentation = ej.VR
		return el, nil
	}
}

func makeBinaryElement(t tag.Tag, vr string, raw []byte) (*sdkdicom.Element, error) {
	if t == tag.PixelData {
		pdi := sdkdicom.PixelDataInfo{
			IsEncapsulated:           false,
			IntentionallyUnprocessed: true,
			UnprocessedValueData:     raw,
		}
		el, err := sdkdicom.NewElement(t, pdi)
		if err != nil {
			return nil, err
		}
		if vr != "" {
			el.RawValueRepresentation = vr
		}
		return el, nil
	}
	el, err := sdkdicom.NewElement(t, raw)
	if err != nil {
		return nil, err
	}
	if vr != "" {
		el.RawValueRepresentation = vr
	}
	return el, nil
}

func extractStrings(v sdkdicom.Value) []string {
	if v != nil && v.ValueType() == sdkdicom.Strings {
		return sdkdicom.MustGetStrings(v)
	}
	return nil
}
