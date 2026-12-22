// SPDX-License-Identifier: MPL-2.0

package datatype_test

import (
	"errors"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
)

func TestRawDocumentAndType(t *testing.T) {
	rt := datatype.RawType{}
	if rt.Name() != datatype.TypeRaw {
		t.Fatalf("Name() = %q", rt.Name())
	}
	if _, err := rt.Parse([]byte("12345"), datatype.ParseOptions{MaxSize: 4}); !errors.Is(err, datatype.ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
	doc, err := rt.Parse([]byte("hello"), datatype.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if doc.Type() != datatype.TypeRaw || !doc.Exists("") || doc.Count(".") != 1 {
		t.Fatalf("unexpected raw doc state: type=%q exists=%v count=%d", doc.Type(), doc.Exists(""), doc.Count("."))
	}
	if v, ok := doc.Get(""); !ok || v != "hello" {
		t.Fatalf("Get(\"\") = (%q, %v)", v, ok)
	}
	if all := doc.GetAll("."); len(all) != 1 || all[0] != "hello" {
		t.Fatalf("GetAll(\".\") = %+v", all)
	}
	var nodes []string
	for n := range doc.Each(".") {
		if v, ok := n.Get(""); ok {
			nodes = append(nodes, n.Path()+":"+v)
		}
	}
	if len(nodes) != 1 || nodes[0] != ".:hello" {
		t.Fatalf("Each(\".\") = %+v", nodes)
	}
	if err := doc.Set("bad", "x"); !errors.Is(err, datatype.ErrBadPath) {
		t.Fatalf("expected ErrBadPath, got %v", err)
	}
	if err := doc.Set(".", "world"); err != nil {
		t.Fatal(err)
	}
	cp := doc.Clone()
	if err := doc.Delete("."); err != nil {
		t.Fatal(err)
	}
	if b, _ := cp.Serialize(); string(b) != "world" {
		t.Fatalf("Clone mutated or wrong value: %q", b)
	}
	if datatype.NormalizeType(" HL7V2 ") != datatype.TypeHL7v2 {
		t.Error("NormalizeType failed")
	}
}
