// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"encoding/json"
	"fmt"
	"iter"
	"sort"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// ElementJSON models a single attribute in PS3.18 Annex F Canonical DICOM JSON.
type ElementJSON struct {
	VR           string `json:"vr"`
	Value        []any  `json:"Value,omitempty"`
	InlineBinary string `json:"InlineBinary,omitempty"`
	BulkDataURI  string `json:"BulkDataURI,omitempty"`
}

// Document represents a DICOM dataset in canonical PS3.18 Annex F JSON form while implementing datatype.Document.
type Document struct {
	TransferSyntaxUID string                  `json:"-"`
	Elements          map[string]*ElementJSON `json:"elements"`
	Strict            bool                    `json:"-"`
}

// NewDocument creates an empty DICOM JSON document.
func NewDocument(transferSyntaxUID string) *Document {
	if transferSyntaxUID == "" {
		transferSyntaxUID = "1.2.840.10008.1.2.1" // Explicit VR LE
	}
	return &Document{
		TransferSyntaxUID: transferSyntaxUID,
		Elements:          make(map[string]*ElementJSON),
		Strict:            true,
	}
}

// ParseJSON parses PS3.18 Annex F DICOM JSON bytes into a Document.
func ParseJSON(raw []byte) (*Document, error) {
	var rawMap map[string]*ElementJSON
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return nil, errs.Wrap(errs.KindValidation, "dicom.invalid_json", "parse DICOM JSON", err)
	}
	elems := make(map[string]*ElementJSON, len(rawMap))
	for k, v := range rawMap {
		tag, _, err := ResolveTag(k)
		if err != nil {
			return nil, errs.Wrap(errs.KindValidation, "dicom.invalid_tag", "invalid DICOM JSON tag key", err)
		}
		if v != nil {
			elems[tag] = v
		}
	}
	doc := NewDocument("")
	doc.Elements = elems
	if ts, ok := doc.Get("TransferSyntaxUID"); ok && ts != "" {
		doc.TransferSyntaxUID = ts
	}
	return doc, nil
}

func (d *Document) Type() string { return datatype.TypeDICOM }

func (d *Document) SOPClass() string {
	v, _ := d.Get("SOPClassUID")
	return v
}

func (d *Document) SOPInstance() string {
	v, _ := d.Get("SOPInstanceUID")
	return v
}

func (d *Document) VR(path string) string {
	el, _ := d.lookupElement(path)
	if el == nil {
		return ""
	}
	return el.VR
}

func (d *Document) GetBulk(path string) string {
	el, _ := d.lookupElement(path)
	if el == nil {
		return ""
	}
	return el.BulkDataURI
}

// SetBulk attaches a BulkDataURI reference to path.
func (d *Document) SetBulk(path, bulkURI, vr string) error {
	tag, defVR, err := ResolveTag(path)
	if err != nil {
		return err
	}
	if vr == "" {
		vr = defVR
		if vr == "UN" {
			vr = "OB"
		}
	}
	d.Elements[tag] = &ElementJSON{VR: vr, BulkDataURI: bulkURI}
	return nil
}

func (d *Document) Get(path string) (string, bool) {
	vals := d.GetAll(path)
	if len(vals) == 0 {
		return "", false
	}
	return strings.Join(vals, `\`), true
}

func (d *Document) GetAll(path string) []string {
	el, err := d.lookupElement(path)
	if err != nil || el == nil || el.VR == "SQ" || el.BulkDataURI != "" {
		return nil
	}
	out := make([]string, 0, len(el.Value))
	for _, v := range el.Value {
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case float64:
			out = append(out, strconv.FormatFloat(x, 'f', -1, 64))
		case map[string]any:
			if alpha, ok := x["Alphabetic"].(string); ok {
				out = append(out, alpha)
			}
		}
	}
	return out
}

func (d *Document) Exists(path string) bool {
	el, err := d.lookupElement(path)
	return err == nil && el != nil
}

func (d *Document) Count(path string) int {
	el, err := d.lookupElement(path)
	if err != nil || el == nil {
		return 0
	}
	return len(el.Value)
}

type dicomNode struct {
	doc  *Document
	path string
}

func (n dicomNode) Get(rel string) (string, bool) { return n.doc.Get(n.path + "." + rel) }
func (n dicomNode) Path() string                  { return n.path }

func (d *Document) Each(path string) iter.Seq[datatype.Node] {
	return func(yield func(datatype.Node) bool) {
		cnt := d.Count(path)
		for i := 1; i <= cnt; i++ {
			if !yield(dicomNode{doc: d, path: fmt.Sprintf("%s[%d]", path, i)}) {
				return
			}
		}
	}
}

func (d *Document) Set(path, value string) error {
	return d.SetWithVR(path, value, "")
}

// SetWithVR sets an element with optional explicit VR override and strict VR validation.
func (d *Document) SetWithVR(path, value, vrOverride string) error {
	tag, defVR, err := ResolveTag(path)
	if err != nil {
		return errs.Wrap(errs.KindValidation, "dicom.bad_path", "resolve tag", err)
	}
	vr := vrOverride
	if vr == "" {
		if existing, ok := d.Elements[tag]; ok && existing.VR != "" {
			vr = existing.VR
		} else {
			vr = defVR
		}
	}
	parts := []string{value}
	if vr != "LT" && vr != "ST" && vr != "UT" && vr != "UR" && strings.Contains(value, `\`) {
		parts = strings.Split(value, `\`)
	}
	if d.Strict {
		for _, p := range parts {
			if err := ValidateVR(vr, p); err != nil {
				return errs.Wrap(errs.KindValidation, "dicom.invalid_vr", "VR value check", err)
			}
		}
	}

	vals := make([]any, 0, len(parts))
	for _, p := range parts {
		if vr == "PN" {
			vals = append(vals, map[string]any{"Alphabetic": p})
			continue
		}
		if (vr == "IS" || vr == "US" || vr == "UL" || vr == "SS" || vr == "SL") && p != "" {
			if iv, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64); err == nil {
				vals = append(vals, float64(iv))
				continue
			}
		}
		vals = append(vals, p)
	}
	d.Elements[tag] = &ElementJSON{VR: vr, Value: vals}
	return nil
}

func (d *Document) Delete(path string) error {
	tag, _, err := ResolveTag(path)
	if err != nil {
		return err
	}
	delete(d.Elements, tag)
	return nil
}

// RemovePrivate removes odd-group private tags except creator tags explicitly kept.
func (d *Document) RemovePrivate(keepCreators []string) int {
	keepSet := make(map[string]struct{}, len(keepCreators))
	for _, k := range keepCreators {
		keepSet[strings.TrimSpace(k)] = struct{}{}
	}
	removed := 0
	for tag := range d.Elements {
		if !IsPrivateTag(tag) {
			continue
		}
		if len(keepSet) > 0 {
			if val, ok := d.Get(tag); ok {
				if _, keep := keepSet[strings.TrimSpace(val)]; keep {
					continue
				}
			}
		}
		delete(d.Elements, tag)
		removed++
	}
	return removed
}

// Serialize encodes d as deterministic canonical PS3.18 Annex F JSON (sorted tags).
func (d *Document) Serialize() ([]byte, error) {
	tags := make([]string, 0, len(d.Elements))
	for t := range d.Elements {
		tags = append(tags, t)
	}
	sort.Strings(tags)

	var buf []byte
	buf = append(buf, '{')
	for i, tag := range tags {
		if i > 0 {
			buf = append(buf, ',')
		}
		keyBytes, _ := json.Marshal(tag)
		valBytes, err := json.Marshal(d.Elements[tag])
		if err != nil {
			return nil, err
		}
		buf = append(buf, keyBytes...)
		buf = append(buf, ':')
		buf = append(buf, valBytes...)
	}
	buf = append(buf, '}')
	return buf, nil
}

func (d *Document) Clone() datatype.Document {
	raw, _ := d.Serialize()
	cp, err := ParseJSON(raw)
	if err != nil {
		return NewDocument(d.TransferSyntaxUID)
	}
	cp.TransferSyntaxUID = d.TransferSyntaxUID
	cp.Strict = d.Strict
	return cp
}

func (d *Document) lookupElement(path string) (*ElementJSON, error) {
	segs := strings.Split(path, ".")
	if len(segs) == 1 {
		tag, _, err := ResolveTag(segs[0])
		if err != nil {
			return nil, err
		}
		return d.Elements[tag], nil
	}
	cur := d.Elements
	for i, seg := range segs {
		name, idx := parseSeqSeg(seg)
		tag, _, err := ResolveTag(name)
		if err != nil {
			return nil, err
		}
		el := cur[tag]
		if el == nil {
			return nil, nil
		}
		if i == len(segs)-1 {
			return el, nil
		}
		if idx < 1 || idx > len(el.Value) {
			return nil, nil
		}
		itemMap, ok := el.Value[idx-1].(map[string]any)
		if !ok {
			return nil, nil
		}
		next := make(map[string]*ElementJSON, len(itemMap))
		for k, rawV := range itemMap {
			rawB, _ := json.Marshal(rawV)
			var ej ElementJSON
			if json.Unmarshal(rawB, &ej) == nil {
				next[k] = &ej
			}
		}
		cur = next
	}
	return nil, nil
}

func parseSeqSeg(seg string) (string, int) {
	lb := strings.IndexByte(seg, '[')
	if lb < 0 || !strings.HasSuffix(seg, "]") {
		return seg, 1
	}
	n, err := strconv.Atoi(seg[lb+1 : len(seg)-1])
	if err != nil || n < 1 {
		n = 1
	}
	return seg[:lb], n
}
