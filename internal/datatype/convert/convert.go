// SPDX-License-Identifier: MPL-2.0

// Package convert implements cross-format conversions between HL7 v2, JSON, and
// XML Documents (SPEC §4.5 and docs/spec/script.md §10.4).
package convert

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/datatype/fhir"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	"github.com/pjlammertyn/joy-connect/internal/datatype/json"
	"github.com/pjlammertyn/joy-connect/internal/datatype/xml"
)

const (
	maxHL7FieldPos = hl7v2.DefaultMaxFields // 10,000
	maxHL7CompPos  = 1_000
	maxHL7SubPos   = 1_000
)

// HL7ToXML renders an HL7 v2 message into Mirth-style XML (`<HL7Message><MSH><MSH.1>...</MSH.1>...</MSH></HL7Message>`).
func HL7ToXML(m *hl7v2.Message) (*xml.Document, error) {
	if m == nil {
		return nil, hl7v2.ErrNoMSH
	}
	d := m.Delimiters()
	root := &xml.Element{Local: "HL7Message"}

	counts := make(map[string]int)
	for _, segName := range m.SegmentNames() {
		counts[segName]++
		occ := counts[segName]
		segPath := fmt.Sprintf("%s[%d]", segName, occ)
		segRaw, ok := m.GetRaw(segPath)
		if !ok {
			continue
		}
		segEl := &xml.Element{Local: segName}
		fields := splitHL7SegmentFields(segName, segRaw, d)
		for fNum, fVal := range fields {
			fIdx := fNum + 1
			if segName == "MSH" && (fIdx == 1 || fIdx == 2) {
				child := &xml.Element{
					Local:    fmt.Sprintf("%s.%d", segName, fIdx),
					Children: []xml.Node{{Kind: xml.NodeText, Text: fVal}},
				}
				segEl.Children = append(segEl.Children, xml.Node{Kind: xml.NodeElement, Elem: child})
				continue
			}
			reps := strings.Split(fVal, string(d.Repetition))
			for _, rep := range reps {
				fEl := &xml.Element{Local: fmt.Sprintf("%s.%d", segName, fIdx)}
				if strings.IndexByte(rep, d.Component) >= 0 || strings.IndexByte(rep, d.Subcomponent) >= 0 {
					comps := strings.Split(rep, string(d.Component))
					for cNum, comp := range comps {
						cEl := &xml.Element{Local: fmt.Sprintf("%s.%d.%d", segName, fIdx, cNum+1)}
						if strings.IndexByte(comp, d.Subcomponent) >= 0 {
							subs := strings.Split(comp, string(d.Subcomponent))
							for sNum, sub := range subs {
								sEl := &xml.Element{
									Local:    fmt.Sprintf("%s.%d.%d.%d", segName, fIdx, cNum+1, sNum+1),
									Children: []xml.Node{{Kind: xml.NodeText, Text: unescapeLeaf(sub, d)}},
								}
								cEl.Children = append(cEl.Children, xml.Node{Kind: xml.NodeElement, Elem: sEl})
							}
						} else if comp != "" {
							cEl.Children = []xml.Node{{Kind: xml.NodeText, Text: unescapeLeaf(comp, d)}}
						}
						fEl.Children = append(fEl.Children, xml.Node{Kind: xml.NodeElement, Elem: cEl})
					}
				} else if rep != "" {
					fEl.Children = []xml.Node{{Kind: xml.NodeText, Text: unescapeLeaf(rep, d)}}
				}
				segEl.Children = append(segEl.Children, xml.Node{Kind: xml.NodeElement, Elem: fEl})
			}
		}
		root.Children = append(root.Children, xml.Node{Kind: xml.NodeElement, Elem: segEl})
	}
	return &xml.Document{Root: root}, nil
}

func splitHL7SegmentFields(segName, segRaw string, d hl7v2.Delimiters) []string {
	sep := string(d.Field)
	if segName == "MSH" {
		if len(segRaw) < 4 {
			return nil
		}
		parts := strings.Split(segRaw[4:], sep)
		out := make([]string, 0, len(parts)+1)
		out = append(out, string(d.Field))
		out = append(out, parts...)
		return out
	}
	parts := strings.Split(segRaw, sep)
	if len(parts) <= 1 {
		return nil
	}
	return parts[1:]
}

func unescapeLeaf(raw string, d hl7v2.Delimiters) string {
	v, _ := hl7v2.Unescape(raw, d)
	return v
}

// XMLToHL7 reconstructs an *hl7v2.Message from Mirth-style XML (`HL7Message` root).
func XMLToHL7(doc *xml.Document) (*hl7v2.Message, error) {
	if doc == nil || doc.Root == nil {
		return nil, hl7v2.ErrNoMSH
	}
	d := hl7v2.DefaultDelimiters()
	var segLines []string

	for _, ch := range doc.Root.Children {
		if ch.Kind != xml.NodeElement || ch.Elem == nil {
			continue
		}
		segEl := ch.Elem
		segName := segEl.Local
		if segName == "MSH" {
			// Inspect MSH.1 and MSH.2 first if present
			for _, fCh := range segEl.Children {
				if fCh.Kind != xml.NodeElement || fCh.Elem == nil {
					continue
				}
				switch fCh.Elem.Local {
				case "MSH.1":
					t := fCh.Elem.DirectText()
					if len(t) == 1 {
						d.Field = t[0]
					}
				case "MSH.2":
					t := fCh.Elem.DirectText()
					if len(t) >= 4 {
						d.Component, d.Repetition, d.Escape, d.Subcomponent = t[0], t[1], t[2], t[3]
						if len(t) >= 5 {
							d.Truncation = t[4]
						}
					}
				}
			}
		}

		// Collect field positions (1-based) grouping multiple nodes of the same SEG.F as repetitions
		byPos := make(map[int][]string)
		maxPos := 0
		for _, fCh := range segEl.Children {
			if fCh.Kind != xml.NodeElement || fCh.Elem == nil {
				continue
			}
			pos, ok := trailingFieldIndex(fCh.Elem.Local, segName)
			if !ok {
				continue
			}
			if pos > maxHL7FieldPos {
				return nil, fmt.Errorf("XMLToHL7: field index %d exceeds max %d", pos, maxHL7FieldPos)
			}
			if pos > maxPos {
				maxPos = pos
			}
			val, err := encodeXMLField(fCh.Elem, segName, pos, d)
			if err != nil {
				return nil, err
			}
			byPos[pos] = append(byPos[pos], val)
		}

		if segName == "MSH" {
			var b strings.Builder
			b.WriteString("MSH")
			b.WriteByte(d.Field)
			b.WriteString(d.EncodingChars())
			for pos := 3; pos <= maxPos; pos++ {
				b.WriteByte(d.Field)
				if vals := byPos[pos]; len(vals) > 0 {
					b.WriteString(strings.Join(vals, string(d.Repetition)))
				}
			}
			segLines = append(segLines, b.String())
			continue
		}

		var b strings.Builder
		b.WriteString(segName)
		for pos := 1; pos <= maxPos; pos++ {
			b.WriteByte(d.Field)
			if vals := byPos[pos]; len(vals) > 0 {
				b.WriteString(strings.Join(vals, string(d.Repetition)))
			}
		}
		segLines = append(segLines, b.String())
	}

	raw := strings.Join(segLines, "\r") + "\r"
	return hl7v2.Parse([]byte(raw), hl7v2.ParseOptions{})
}

func trailingFieldIndex(tag, segName string) (int, bool) {
	prefix := segName + "."
	if !strings.HasPrefix(tag, prefix) {
		return 0, false
	}
	n, err := strconv.Atoi(tag[len(prefix):])
	if err != nil || n < 1 {
		return 0, false
	}
	return n, true
}

func encodeXMLField(el *xml.Element, segName string, fieldPos int, d hl7v2.Delimiters) (string, error) {
	if segName == "MSH" && (fieldPos == 1 || fieldPos == 2) {
		return el.DirectText(), nil
	}
	hasElemChild := false
	for _, c := range el.Children {
		if c.Kind == xml.NodeElement {
			hasElemChild = true
			break
		}
	}
	if !hasElemChild {
		return hl7v2.Escape(el.DirectText(), d), nil
	}
	byComp := make(map[int]string)
	maxComp := 0
	compPrefix := fmt.Sprintf("%s.%d.", segName, fieldPos)
	for _, c := range el.Children {
		if c.Kind != xml.NodeElement || c.Elem == nil {
			continue
		}
		if !strings.HasPrefix(c.Elem.Local, compPrefix) {
			continue
		}
		cIdx, err := strconv.Atoi(c.Elem.Local[len(compPrefix):])
		if err != nil || cIdx < 1 {
			continue
		}
		if cIdx > maxHL7CompPos {
			return "", fmt.Errorf("XMLToHL7: component index %d exceeds max %d", cIdx, maxHL7CompPos)
		}
		if cIdx > maxComp {
			maxComp = cIdx
		}
		encoded, err := encodeXMLComp(c.Elem, compPrefix+strconv.Itoa(cIdx)+".", d)
		if err != nil {
			return "", err
		}
		byComp[cIdx] = encoded
	}
	out := make([]string, maxComp)
	for i := 1; i <= maxComp; i++ {
		out[i-1] = byComp[i]
	}
	return strings.Join(out, string(d.Component)), nil
}

func encodeXMLComp(el *xml.Element, subPrefix string, d hl7v2.Delimiters) (string, error) {
	hasElem := false
	for _, c := range el.Children {
		if c.Kind == xml.NodeElement {
			hasElem = true
			break
		}
	}
	if !hasElem {
		return hl7v2.Escape(el.DirectText(), d), nil
	}
	bySub := make(map[int]string)
	maxSub := 0
	for _, c := range el.Children {
		if c.Kind != xml.NodeElement || c.Elem == nil || !strings.HasPrefix(c.Elem.Local, subPrefix) {
			continue
		}
		sIdx, err := strconv.Atoi(c.Elem.Local[len(subPrefix):])
		if err != nil || sIdx < 1 {
			continue
		}
		if sIdx > maxHL7SubPos {
			return "", fmt.Errorf("XMLToHL7: subcomponent index %d exceeds max %d", sIdx, maxHL7SubPos)
		}
		if sIdx > maxSub {
			maxSub = sIdx
		}
		bySub[sIdx] = hl7v2.Escape(c.Elem.DirectText(), d)
	}
	out := make([]string, maxSub)
	for i := 1; i <= maxSub; i++ {
		out[i-1] = bySub[i]
	}
	return strings.Join(out, string(d.Subcomponent)), nil
}

// HL7ToJSON encodes an HL7 v2 message into a hierarchical JSON object (`segments` + per-segment map).
func HL7ToJSON(m *hl7v2.Message) (*json.Document, error) {
	xmlDoc, err := HL7ToXML(m)
	if err != nil {
		return nil, err
	}
	return XMLToJSON(xmlDoc)
}

// XMLToJSON transforms an XML Document into JSON preserving attributes (`@attr`) and text (`#text`).
func XMLToJSON(doc *xml.Document) (*json.Document, error) {
	if doc == nil || doc.Root == nil {
		return nil, xml.ErrInvalidXML
	}
	out := json.New()
	obj := map[string]any{
		doc.Root.Local: elemToJSONValue(doc.Root),
	}
	if err := out.FromAny(obj); err != nil {
		return nil, err
	}
	return out, nil
}

func elemToJSONValue(el *xml.Element) any {
	hasChildElem := false
	for _, c := range el.Children {
		if c.Kind == xml.NodeElement {
			hasChildElem = true
			break
		}
	}
	txt := el.DirectText()
	if !hasChildElem && len(el.Attrs) == 0 {
		return txt
	}

	m := make(map[string]any)
	for _, a := range el.Attrs {
		m["@"+a.Local] = a.Value
	}
	if strings.TrimSpace(txt) != "" || (!hasChildElem && txt != "") {
		m["#text"] = txt
	}
	for _, c := range el.Children {
		if c.Kind != xml.NodeElement || c.Elem == nil {
			continue
		}
		val := elemToJSONValue(c.Elem)
		if existing, exists := m[c.Elem.Local]; exists {
			if slice, ok := existing.([]any); ok {
				m[c.Elem.Local] = append(slice, val)
			} else {
				m[c.Elem.Local] = []any{existing, val}
			}
		} else {
			m[c.Elem.Local] = val
		}
	}
	return m
}

// JSONToXML renders a JSON Document into an XML Document (`@attr` -> attributes, `#text` -> text content).
func JSONToXML(doc *json.Document) (*xml.Document, error) {
	if doc == nil {
		return nil, json.ErrInvalidJSON
	}
	rootName := "root"
	rootVal := doc.ToAny()
	if m, ok := doc.ToAny().(map[string]any); ok && len(m) == 1 {
		for k, v := range m {
			if !strings.HasPrefix(k, "@") && k != "#text" {
				rootName = k
				rootVal = v
			}
		}
	}
	root, err := anyToXMLElem(rootName, rootVal)
	if err != nil {
		return nil, err
	}
	return &xml.Document{Root: root}, nil
}

func anyToXMLElem(name string, v any) (*xml.Element, error) {
	if !xml.IsValidNCName(name) {
		return nil, fmt.Errorf("%w: invalid XML element name %q", xml.ErrInvalidXML, name)
	}
	el := &xml.Element{Local: name}
	switch x := v.(type) {
	case nil:
	case map[string]any:
		for k, val := range x {
			if strings.HasPrefix(k, "@") {
				attrName := k[1:]
				if !xml.IsValidNCName(attrName) {
					return nil, fmt.Errorf("%w: invalid XML attribute name %q", xml.ErrInvalidXML, attrName)
				}
				el.SetAttr(attrName, fmt.Sprint(val))
			} else if k == "#text" {
				el.Children = append(el.Children, xml.Node{Kind: xml.NodeText, Text: fmt.Sprint(val)})
			} else if arr, ok := val.([]any); ok {
				for _, item := range arr {
					child, err := anyToXMLElem(k, item)
					if err != nil {
						return nil, err
					}
					el.Children = append(el.Children, xml.Node{Kind: xml.NodeElement, Elem: child})
				}
			} else {
				child, err := anyToXMLElem(k, val)
				if err != nil {
					return nil, err
				}
				el.Children = append(el.Children, xml.Node{Kind: xml.NodeElement, Elem: child})
			}
		}
	case []any:
		for _, item := range x {
			child, err := anyToXMLElem("item", item)
			if err != nil {
				return nil, err
			}
			el.Children = append(el.Children, xml.Node{Kind: xml.NodeElement, Elem: child})
		}
	default:
		el.Children = append(el.Children, xml.Node{Kind: xml.NodeText, Text: fmt.Sprint(x)})
	}
	return el, nil
}

// FHIRToXML converts a FHIR JSON document into FHIR XML bytes (M10).
func FHIRToXML(doc *fhir.Document) ([]byte, error) {
	return fhir.ToXML(doc)
}

// XMLToFHIR converts FHIR XML bytes into a canonical FHIR JSON document (M10).
func XMLToFHIR(raw []byte, ver fhir.Version) (*fhir.Document, error) {
	return fhir.FromXML(raw, ver)
}
