// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const FHIRXMLNamespace = "http://hl7.org/fhir"

func isValidXMLNCName(name string) bool {
	if len(name) == 0 {
		return false
	}
	c0 := name[0]
	if !((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_') {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ToXML converts a FHIR JSON Document into canonical FHIR XML (http://hl7.org/fhir).
func ToXML(doc *Document) ([]byte, error) {
	if doc == nil {
		return nil, errs.New(errs.KindValidation, "fhir.nil_doc", "document must not be nil")
	}
	rawJSON, err := doc.Serialize()
	if err != nil {
		return nil, err
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, errs.Wrap(errs.KindValidation, "fhir.xml_encode", "decode JSON for XML conversion", err)
	}
	rt, _ := root["resourceType"].(string)
	if strings.TrimSpace(rt) == "" {
		return nil, errs.New(errs.KindValidation, "fhir.missing_resource_type", "resourceType required")
	}

	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	enc := xml.NewEncoder(&buf)
	if err := encodeFHIRResourceXML(enc, rt, root, true); err != nil {
		return nil, err
	}
	if err := enc.Flush(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeFHIRResourceXML(enc *xml.Encoder, elemName string, obj map[string]any, withNS bool) error {
	if !isValidXMLNCName(elemName) {
		return errs.New(errs.KindValidation, "fhir.invalid_xml_name", fmt.Sprintf("invalid XML element name %q", elemName))
	}
	start := xml.StartElement{Name: xml.Name{Local: elemName}}
	if withNS {
		start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: "xmlns"}, Value: FHIRXMLNamespace})
	}
	if err := enc.EncodeToken(start); err != nil {
		return err
	}

	keys := make([]string, 0, len(obj))
	for k := range obj {
		if k == "resourceType" || strings.HasPrefix(k, "_") {
			continue
		}
		keys = append(keys, k)
	}
	// Preserve any _field that has no companion primitive value.
	for k := range obj {
		if strings.HasPrefix(k, "_") {
			base := k[1:]
			if _, exists := obj[base]; !exists {
				keys = append(keys, base)
			}
		}
	}
	sort.Strings(keys)

	for _, k := range keys {
		val, hasVal := obj[k]
		extVal := obj["_"+k]
		if !hasVal {
			if err := encodeFHIRFieldXML(enc, k, nil, extVal); err != nil {
				return err
			}
			continue
		}
		if err := encodeFHIRFieldXML(enc, k, val, extVal); err != nil {
			return err
		}
	}
	return enc.EncodeToken(start.End())
}

func encodeFHIRFieldXML(enc *xml.Encoder, name string, val, extVal any) error {
	if arr, ok := val.([]any); ok {
		var extArr []any
		if ea, ok := extVal.([]any); ok {
			extArr = ea
		}
		for i, item := range arr {
			var itemExt any
			if i < len(extArr) {
				itemExt = extArr[i]
			}
			if err := encodeFHIRSingleXML(enc, name, item, itemExt); err != nil {
				return err
			}
		}
		return nil
	}
	return encodeFHIRSingleXML(enc, name, val, extVal)
}

func encodeFHIRSingleXML(enc *xml.Encoder, name string, val, extVal any) error {
	if !isValidXMLNCName(name) {
		return errs.New(errs.KindValidation, "fhir.invalid_xml_name", fmt.Sprintf("invalid XML element name %q", name))
	}
	// XHTML narrative div in Narrative.div.
	if name == "div" {
		if s, ok := val.(string); ok {
			start := xml.StartElement{
				Name: xml.Name{Local: "div"},
				Attr: []xml.Attr{{Name: xml.Name{Local: "xmlns"}, Value: "http://www.w3.org/1999/xhtml"}},
			}
			if err := enc.EncodeToken(start); err != nil {
				return err
			}
			if err := enc.EncodeToken(xml.CharData([]byte(s))); err != nil {
				return err
			}
			return enc.EncodeToken(start.End())
		}
	}

	if childObj, ok := val.(map[string]any); ok {
		// Contained / Bundle.entry.resource wrappers embed the child resource element.
		if childRT, hasRT := childObj["resourceType"].(string); hasRT && childRT != "" {
			wrapper := xml.StartElement{Name: xml.Name{Local: name}}
			if err := enc.EncodeToken(wrapper); err != nil {
				return err
			}
			if err := encodeFHIRResourceXML(enc, childRT, childObj, false); err != nil {
				return err
			}
			return enc.EncodeToken(wrapper.End())
		}
		start := xml.StartElement{Name: xml.Name{Local: name}}
		if urlStr, ok := childObj["url"].(string); ok && name == "extension" {
			start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: "url"}, Value: urlStr})
		}
		if err := enc.EncodeToken(start); err != nil {
			return err
		}
		keys := make([]string, 0, len(childObj))
		for k := range childObj {
			if (name == "extension" && k == "url") || strings.HasPrefix(k, "_") {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := encodeFHIRFieldXML(enc, k, childObj[k], childObj["_"+k]); err != nil {
				return err
			}
		}
		return enc.EncodeToken(start.End())
	}

	// Primitive element with value="..." attribute and optional _field extension children.
	start := xml.StartElement{Name: xml.Name{Local: name}}
	if val != nil {
		start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: "value"}, Value: primitiveToString(val)})
	}
	if err := enc.EncodeToken(start); err != nil {
		return err
	}
	if extMap, ok := extVal.(map[string]any); ok {
		keys := make([]string, 0, len(extMap))
		for k := range extMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := encodeFHIRFieldXML(enc, k, extMap[k], nil); err != nil {
				return err
			}
		}
	}
	return enc.EncodeToken(start.End())
}

func primitiveToString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(x)
	}
}

// FromXML decodes FHIR XML bytes into a canonical FHIR Document, rejecting DTD/XXE directives.
func FromXML(raw []byte, ver Version) (*Document, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errs.New(errs.KindValidation, "fhir.empty_xml", "empty FHIR XML input")
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	dec.Entity = map[string]string{} // disable external entities

	var rootStart *xml.StartElement
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errs.Wrap(errs.KindValidation, "fhir.invalid_xml", "parse FHIR XML", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			if strings.Contains(strings.ToUpper(string(t)), "DOCTYPE") || strings.Contains(strings.ToUpper(string(t)), "ENTITY") {
				return nil, errs.New(errs.KindValidation, "fhir.xxe_rejected", "XML DTD/ENTITY directives are forbidden")
			}
		case xml.StartElement:
			cp := t.Copy()
			rootStart = &cp
		}
		if rootStart != nil {
			break
		}
	}
	if rootStart == nil {
		return nil, errs.New(errs.KindValidation, "fhir.invalid_xml", "missing root XML element")
	}
	if !isValidXMLNCName(rootStart.Name.Local) {
		return nil, errs.New(errs.KindValidation, "fhir.invalid_xml_name", fmt.Sprintf("invalid XML element name %q", rootStart.Name.Local))
	}

	rootMap, err := decodeFHIRElement(dec, *rootStart, 0)
	if err != nil {
		return nil, err
	}
	obj, ok := rootMap.(map[string]any)
	if !ok {
		obj = map[string]any{}
	}
	obj["resourceType"] = rootStart.Name.Local
	jsonBytes, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	return Parse(jsonBytes, ParseOptions{Version: ver})
}

func decodeFHIRElement(dec *xml.Decoder, start xml.StartElement, depth int) (any, error) {
	if depth > 64 {
		return nil, errs.New(errs.KindValidation, "fhir.xml_max_depth", "FHIR XML exceeds max depth 64")
	}
	var valueAttr string
	hasValueAttr := false
	var urlAttr string
	for _, a := range start.Attr {
		switch a.Name.Local {
		case "value":
			valueAttr = a.Value
			hasValueAttr = true
		case "url":
			urlAttr = a.Value
		}
	}

	type childEntry struct {
		name string
		val  any
		ext  map[string]any
	}
	var children []childEntry
	var textBuf strings.Builder

	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, errs.Wrap(errs.KindValidation, "fhir.invalid_xml", "read XML token", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			if strings.Contains(strings.ToUpper(string(t)), "DOCTYPE") || strings.Contains(strings.ToUpper(string(t)), "ENTITY") {
				return nil, errs.New(errs.KindValidation, "fhir.xxe_rejected", "XML DTD/ENTITY directives are forbidden")
			}
		case xml.CharData:
			textBuf.Write(t)
		case xml.StartElement:
			subVal, err := decodeFHIRElement(dec, t.Copy(), depth+1)
			if err != nil {
				return nil, err
			}
			// Split primitive-with-extension marker returned as internal wrapper.
			if pw, ok := subVal.(primWithExt); ok {
				children = append(children, childEntry{name: t.Name.Local, val: pw.val, ext: pw.ext})
			} else {
				children = append(children, childEntry{name: t.Name.Local, val: subVal})
			}
		case xml.EndElement:
			if start.Name.Local == "div" {
				return strings.TrimSpace(textBuf.String()), nil
			}
			if hasValueAttr {
				coerced := coerceFHIRPrimitive(start.Name.Local, valueAttr)
				if len(children) == 0 {
					return coerced, nil
				}
				extObj := buildObjectFromChildren(children, "")
				return primWithExt{val: coerced, ext: extObj}, nil
			}
			return buildObjectFromChildren(children, urlAttr), nil
		}
	}
}

type primWithExt struct {
	val any
	ext map[string]any
}

func buildObjectFromChildren[T interface {
	~struct {
		name string
		val  any
		ext  map[string]any
	}
}](children []T, urlAttr string) map[string]any {
	out := make(map[string]any)
	if urlAttr != "" {
		out["url"] = urlAttr
	}
	counts := make(map[string]int, len(children))
	for _, c := range children {
		ce := struct {
			name string
			val  any
			ext  map[string]any
		}(c)
		counts[ce.name]++
	}
	for _, c := range children {
		ce := struct {
			name string
			val  any
			ext  map[string]any
		}(c)
		isArray := counts[ce.name] > 1 || knownArrayField(ce.name)
		if isArray {
			arr, _ := out[ce.name].([]any)
			out[ce.name] = append(arr, ce.val)
			if len(ce.ext) > 0 {
				earr, _ := out["_"+ce.name].([]any)
				out["_"+ce.name] = append(earr, ce.ext)
			}
		} else {
			out[ce.name] = ce.val
			if len(ce.ext) > 0 {
				out["_"+ce.name] = ce.ext
			}
		}
	}
	return out
}

func coerceFHIRPrimitive(fieldName, val string) any {
	if val == "true" || val == "false" {
		if fieldName == "active" || fieldName == "deceasedBoolean" || fieldName == "multipleBirthBoolean" || fieldName == "valueBoolean" {
			return val == "true"
		}
	}
	if fieldName == "valueDecimal" || fieldName == "value" {
		if f, err := strconv.ParseFloat(val, 64); err == nil {
			return f
		}
	}
	if fieldName == "valueInteger" || fieldName == "total" {
		if iv, err := strconv.ParseInt(val, 10, 64); err == nil {
			return iv
		}
	}
	return val
}

func knownArrayField(name string) bool {
	switch name {
	case "identifier", "name", "given", "prefix", "suffix", "telecom", "address", "line",
		"coding", "category", "extension", "modifierExtension", "entry", "link", "issue",
		"contained", "note", "profile", "tag", "security":
		return true
	default:
		return false
	}
}
