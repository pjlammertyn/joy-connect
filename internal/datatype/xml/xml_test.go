// SPDX-License-Identifier: MPL-2.0

package xml

import (
	"errors"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
)

func TestXXEAndLimitsRejected(t *testing.T) {
	xxe := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>`
	if _, err := Parse([]byte(xxe), datatype.ParseOptions{}); !errors.Is(err, ErrXXE) {
		t.Fatalf("expected ErrXXE, got %v", err)
	}
	if _, err := Parse([]byte("<a/>"), datatype.ParseOptions{MaxSize: 2}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
	deep := strings.Repeat("<a>", 70) + strings.Repeat("</a>", 70)
	if _, err := Parse([]byte(deep), datatype.ParseOptions{}); !errors.Is(err, ErrTooDeep) {
		t.Fatalf("expected ErrTooDeep, got %v", err)
	}
}

func TestXPathNamespacesAndMutations(t *testing.T) {
	src := `<ClinicalDocument xmlns="urn:hl7-org:v3"><recordTarget><patientRole><id root="2.16" extension="12345"/></patientRole></recordTarget><obs code="8480-6"><value value="120"/></obs><obs code="8462-4"><value value="80"/></obs></ClinicalDocument>`
	doc, err := Parse([]byte(src), datatype.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if v, ok := doc.Get("/ClinicalDocument/recordTarget/patientRole/id/@extension"); !ok || v != "12345" {
		t.Errorf("extension = (%q, %v)", v, ok)
	}
	if v, ok := doc.Get("//obs[@code='8480-6']/value/@value"); !ok || v != "120" {
		t.Errorf("descendant predicate = (%q, %v)", v, ok)
	}
	nsVals, err := doc.Query("//hl7:obs[2]/hl7:value/@value", map[string]string{"hl7": "urn:hl7-org:v3"})
	if err != nil || len(nsVals) != 1 || nsVals[0] != "80" {
		t.Errorf("ns Query = (%+v, %v)", nsVals, err)
	}

	if err := doc.Set("/ClinicalDocument/author/name", "Dr. House"); err != nil {
		t.Fatal(err)
	}
	if v, ok := doc.Get("/ClinicalDocument/author/name/text()"); !ok || v != "Dr. House" {
		t.Errorf("created text = (%q, %v)", v, ok)
	}
	if err := doc.SetAttr("/ClinicalDocument/author/name", "id", "A1"); err != nil {
		t.Fatal(err)
	}
	if err := doc.AppendXML("/ClinicalDocument/author", []byte(`<dept>Cardiology</dept>`)); err != nil {
		t.Fatal(err)
	}
	if v, ok := doc.Get("/ClinicalDocument/author/dept"); !ok || v != "Cardiology" {
		t.Errorf("AppendXML child = (%q, %v)", v, ok)
	}
	if err := doc.Delete("/ClinicalDocument/author/dept"); err != nil {
		t.Fatal(err)
	}
	if doc.Exists("/ClinicalDocument/author/dept") {
		t.Error("expected dept deleted")
	}

	pretty, err := doc.SerializePretty("  ")
	if err != nil || !strings.Contains(string(pretty), "\n  <author>") {
		t.Errorf("SerializePretty unexpected: err=%v, out=%s", err, pretty)
	}
	if Escape(`a & "b"`) != `a &amp; &quot;b&quot;` {
		t.Error("Escape failed")
	}
	if Unescape(`a &amp; &lt;b&gt;`) != `a & <b>` {
		t.Error("Unescape failed")
	}

	// Comments, PIs, Clone, Each, Count, Delete attr, bad paths, Type interface
	rich, err := Parse([]byte(`<?xml version="1.0"?><?target inst?><root xmlns:x="urn:x"><!--hi--><item k="1">v1</item><item k="2">v2</item></root>`), datatype.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rich.Type() != datatype.TypeXML || rich.Count("//item") != 2 {
		t.Errorf("Count(//item) = %d", rich.Count("//item"))
	}
	var seen []string
	for n := range rich.Each("//item") {
		if v, ok := n.Get("."); ok {
			seen = append(seen, n.Path()+"="+v)
		}
	}
	if len(seen) != 2 {
		t.Errorf("Each(//item) = %+v", seen)
	}
	cp := rich.Clone()
	_ = cp.Delete("//item[1]/@k")
	if v, _ := rich.Get("//item[1]/@k"); v != "1" {
		t.Errorf("Clone mutated original attr: %q", v)
	}
	var xt Type
	if xt.Name() != datatype.TypeXML {
		t.Error("Type.Name wrong")
	}
	_ = xt.New(datatype.ParseOptions{})
	if _, err := xt.Parse([]byte(`<unclosed>`), datatype.ParseOptions{}); !errors.Is(err, ErrInvalidXML) {
		t.Errorf("expected ErrInvalidXML, got %v", err)
	}
	for _, bad := range []string{"/a/", "/a[0]", "/a[bad"} {
		if _, err := rich.Query(bad, nil); !errors.Is(err, ErrBadPath) {
			t.Errorf("expected ErrBadPath for %q, got %v", bad, err)
		}
	}
	// Positional set, child predicate, prefix/root rewrite, Set errors
	if err := rich.Set("/root/item[3][@k='3']", "v3"); err != nil {
		t.Fatal(err)
	}
	if v, _ := rich.Get(`//item[@k='3']`); v != "v3" {
		t.Errorf("predicate match failed: %q", v)
	}
	if err := rich.Set(`//item`, "x"); !errors.Is(err, ErrBadPath) {
		t.Errorf("Set with descendant should fail, got %v", err)
	}
	if err := rich.SetAttr("/missing", "a", "b"); !errors.Is(err, ErrBadPath) {
		t.Errorf("SetAttr missing should fail, got %v", err)
	}
	if err := rich.AppendXML("/missing", []byte(`<x/>`)); !errors.Is(err, ErrBadPath) {
		t.Errorf("AppendXML missing should fail, got %v", err)
	}
	if rich.Count("//item[@k]") != 3 {
		t.Errorf("attr exists predicate count = %d, want 3", rich.Count("//item[@k]"))
	}
	if _, err := Parse([]byte("<a/><b/>"), datatype.ParseOptions{}); !errors.Is(err, ErrInvalidXML) {
		t.Errorf("multiple roots should fail, got %v", err)
	}
	// Each break, child text predicate, element delete, All GetAll
	if all := rich.GetAll("//item/@k"); len(all) != 3 {
		t.Errorf("GetAll(//item/@k) = %+v", all)
	}
	if vals := rich.GetAll("//item[text()='v2']"); len(vals) > 1 {
		t.Logf("child text eq: %+v", vals)
	}
	for range rich.Each("//item") {
		break
	}
	if err := rich.Delete("//item[2]"); err != nil {
		t.Fatal(err)
	}
	if rich.Count("//item") != 2 {
		t.Errorf("expected 2 items after delete, got %d", rich.Count("//item"))
	}
	_ = New("")
	if _, err := (&Document{}).Serialize(); !errors.Is(err, ErrInvalidXML) {
		t.Error("empty Document Serialize should return ErrInvalidXML")
	}
	if _, ok := rich.Root.GetAttr("missing"); ok {
		t.Error("missing attr should be false")
	}
	if err := rich.Set("/root/newchild/text()", "txtval"); err != nil {
		t.Fatal(err)
	}
	if v, ok := rich.Get("/root/newchild/text()"); !ok || v != "txtval" {
		t.Errorf("newchild text = (%q, %v)", v, ok)
	}
}

func TestStripNamespacesOnParseAndMethod(t *testing.T) {
	raw := []byte(`<hl7:ClinicalDocument xmlns:hl7="urn:hl7-org:v3" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><hl7:id xsi:type="II" root="2.16"/></hl7:ClinicalDocument>`)
	stripped, err := Parse(raw, datatype.ParseOptions{StripNamespaces: true})
	if err != nil {
		t.Fatalf("Parse(StripNamespaces): %v", err)
	}
	out, err := stripped.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	if strings.Contains(string(out), "xmlns") || stripped.Root.Space != "" {
		t.Fatalf("expected namespaces stripped on parse, got space=%q out=%s", stripped.Root.Space, out)
	}

	preserved, err := Parse(raw, datatype.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse(default): %v", err)
	}
	if preserved.Root.Space == "" {
		t.Fatalf("expected namespace preserved by default")
	}
	preserved.StripNamespaces()
	out2, err := preserved.Serialize()
	if err != nil {
		t.Fatalf("Serialize after StripNamespaces(): %v", err)
	}
	if strings.Contains(string(out2), "xmlns") || preserved.Root.Space != "" {
		t.Fatalf("expected namespaces stripped by method, got space=%q out=%s", preserved.Root.Space, out2)
	}
}
