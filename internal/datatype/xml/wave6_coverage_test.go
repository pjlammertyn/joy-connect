// SPDX-License-Identifier: MPL-2.0

package xml

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
)

func TestNCNameAndNilElementHelpers(t *testing.T) {
	if IsValidNCName("") {
		t.Fatal("empty string must not be valid NCName")
	}
	if IsValidNCName("1bad") {
		t.Fatal("leading digit must not be valid NCName")
	}
	if !IsValidNCName("_ok.name-1") {
		t.Fatal("_ok.name-1 should be valid NCName")
	}

	var nilElem *Element
	if nilElem.TextContent() != "" {
		t.Fatal("nil TextContent should be empty")
	}
	if nilElem.DirectText() != "" {
		t.Fatal("nil DirectText should be empty")
	}
	if _, ok := nilElem.GetAttr("id"); ok {
		t.Fatal("nil GetAttr should return false")
	}

	el := &Element{
		Local: "root",
		Children: []Node{
			{Kind: NodeText, Text: "a"},
			{Kind: NodeElement, Elem: &Element{Local: "sub", Children: []Node{{Kind: NodeText, Text: "b"}}}},
		},
	}
	if got := el.TextContent(); got != "ab" {
		t.Fatalf("TextContent() = %q, want ab", got)
	}
	el.SetAttr("k", "v1")
	el.SetAttr("k", "v2")
	if got, ok := el.GetAttr("k"); !ok || got != "v2" {
		t.Fatalf("GetAttr(k) = %q, %v; want v2, true", got, ok)
	}

	setElementDirectText(el, "replaced")
	if got := el.DirectText(); got != "replaced" {
		t.Fatalf("DirectText after setElementDirectText = %q, want replaced", got)
	}
	if len(el.Children) != 2 || el.Children[0].Kind != NodeElement {
		t.Fatalf("expected child element preserved, got %#v", el.Children)
	}
}

func TestCloneSerializePrettyAndEscaping(t *testing.T) {
	var nilDoc *Document
	if cloned := nilDoc.Clone(); cloned == nil {
		t.Fatal("(*Document)(nil).Clone returned nil")
	}

	var buf bytes.Buffer
	writeEscapedAttr(&buf, `&<>"'`)
	if got := buf.String(); got != `&amp;&lt;&gt;&quot;&#39;` {
		t.Fatalf("writeEscapedAttr = %q", got)
	}

	doc := &Document{
		Header: `<?xml version="1.0" encoding="UTF-8"?>`,
		Root: &Element{
			Local:  "Envelope",
			Prefix: "soap",
			Attrs: []Attr{
				{Space: "xmlns", Local: "soap", Value: "http://example.com/soap"},
				{Local: "note", Value: `a&b<c>d"e'f`},
			},
			Children: []Node{
				{Kind: NodeElement, Elem: &Element{Local: "Body", Children: []Node{{Kind: NodeText, Text: "ok"}}}},
			},
		},
	}
	pretty, err := doc.SerializePretty("  ")
	if err != nil {
		t.Fatalf("SerializePretty failed: %v", err)
	}
	out := string(pretty)
	if !strings.Contains(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<soap:Envelope") {
		t.Fatalf("missing header newline: %q", out)
	}
	if !strings.Contains(out, `xmlns:soap="http://example.com/soap"`) {
		t.Fatalf("missing xmlns prefix attr: %q", out)
	}
	if !strings.Contains(out, `note="a&amp;b&lt;c&gt;d&quot;e&#39;f"`) {
		t.Fatalf("missing escaped attr: %q", out)
	}

	badCases := []*Document{
		{Root: &Element{Local: "1bad"}},
		{Root: &Element{Local: "ok", Prefix: "1bad"}},
		{Root: &Element{Local: "ok", Attrs: []Attr{{Local: "1bad", Value: "x"}}}},
	}
	for i, bc := range badCases {
		if _, err := bc.Serialize(); !errors.Is(err, ErrInvalidXML) {
			t.Errorf("case %d: expected ErrInvalidXML, got %v", i, err)
		}
	}
}

func TestInvalidXPathAndNodeGet(t *testing.T) {
	doc, err := Parse([]byte(`<root><item id="1"><name>alpha</name></item></root>`), datatype.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	bad := "/root[unclosed"
	if _, ok := doc.Get(bad); ok {
		t.Fatal("Get(bad) should be false")
	}
	if got := doc.GetAll(bad); got != nil {
		t.Fatalf("GetAll(bad) = %v, want nil", got)
	}
	if doc.Exists(bad) {
		t.Fatal("Exists(bad) should be false")
	}
	if got := doc.Count(bad); got != 0 {
		t.Fatalf("Count(bad) = %d, want 0", got)
	}

	for n := range doc.Each("/root/item") {
		if got, ok := n.Get("name"); !ok || got != "alpha" {
			t.Fatalf("elem node.Get(name) = %q, %v", got, ok)
		}
		if n.Path() == "" {
			t.Fatal("expected non-empty path")
		}
	}
	for n := range doc.Each("/root/item/@id") {
		if got, ok := n.Get(""); !ok || got != "1" {
			t.Fatalf("value node.Get(\"\") = %q, %v", got, ok)
		}
		if got, ok := n.Get("."); !ok || got != "1" {
			t.Fatalf("value node.Get(\".\") = %q, %v", got, ok)
		}
		if _, ok := n.Get("child"); ok {
			t.Fatal("value node.Get(child) should return false")
		}
	}
}
