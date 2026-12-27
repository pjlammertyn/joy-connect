// SPDX-License-Identifier: MPL-2.0

package json

import (
	stdjson "encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
)

func TestTypeCodecAndNilDocumentMethods(t *testing.T) {
	var typ Type
	if typ.Name() != datatype.TypeJSON {
		t.Fatalf("Name() = %q, want %q", typ.Name(), datatype.TypeJSON)
	}
	emptyDoc := typ.New(datatype.ParseOptions{})
	if emptyDoc == nil {
		t.Fatal("Type.New returned nil")
	}
	parsed, err := typ.Parse([]byte(`{"k":"v"}`), datatype.ParseOptions{})
	if err != nil {
		t.Fatalf("Type.Parse failed: %v", err)
	}
	if got, ok := parsed.Get("k"); !ok || got != "v" {
		t.Fatalf("parsed.Get(k) = %q, %v", got, ok)
	}

	var nilDoc *Document
	if cloned := nilDoc.Clone(); cloned == nil {
		t.Fatal("(*Document)(nil).Clone returned nil")
	}
	if b, err := nilDoc.Serialize(); err != nil || string(b) != "{}" {
		t.Fatalf("(*Document)(nil).Serialize = %q, %v", b, err)
	}
	if b, err := nilDoc.SerializeIndent("  "); err != nil || string(b) != "{}" {
		t.Fatalf("(*Document)(nil).SerializeIndent = %q, %v", b, err)
	}
	m, ok := nilDoc.ToAny().(map[string]any)
	if !ok || len(m) != 0 {
		t.Fatalf("(*Document)(nil).ToAny = %#v", nilDoc.ToAny())
	}
}

func TestValueHelpersAndErrorBranches(t *testing.T) {
	var nilVal *value
	if nilVal.clone() != nil {
		t.Fatal("nil value clone should be nil")
	}
	if nilVal.toAny() != nil {
		t.Fatal("nil value toAny should be nil")
	}
	if got, err := nilVal.encode(""); err != nil || string(got) != "null" {
		t.Fatalf("nil value encode = %q, %v", got, err)
	}

	cases := []struct {
		v    *value
		want string
	}{
		{&value{kind: kindNull}, "null"},
		{&value{kind: kindBool, b: true}, "true"},
		{&value{kind: kindBool, b: false}, "false"},
		{&value{kind: kindNumber, rawNum: "42"}, "42"},
		{&value{kind: kindString, str: "hi"}, "hi"},
		{&value{kind: kind(99)}, ""},
	}
	for _, tc := range cases {
		if got := tc.v.asScalarString(); got != tc.want {
			t.Errorf("asScalarString(%v) = %q, want %q", tc.v.kind, got, tc.want)
		}
	}
	if (&value{kind: kind(99)}).toAny() != nil {
		t.Fatal("unknown kind toAny should be nil")
	}
	if findMember([]member{{key: "a"}}, "b") != -1 {
		t.Fatal("findMember should return -1 for missing key")
	}

	// valueFromAny edge cases.
	if _, err := valueFromAny("x", DefaultMaxDepth+1); !errors.Is(err, ErrTooDeep) {
		t.Fatalf("expected ErrTooDeep, got %v", err)
	}
	numVal, err := valueFromAny(stdjson.Number("123.45"), 0)
	if err != nil || numVal.rawNum != "123.45" {
		t.Fatalf("valueFromAny(Number) = %#v, %v", numVal, err)
	}
	if _, err := valueFromAny([]any{struct{}{}}, 0); !errors.Is(err, datatype.ErrInvalidValue) {
		t.Fatalf("expected ErrInvalidValue for slice elem, got %v", err)
	}
	if _, err := valueFromAny(map[string]any{"bad": struct{}{}}, 0); !errors.Is(err, datatype.ErrInvalidValue) {
		t.Fatalf("expected ErrInvalidValue for map elem, got %v", err)
	}
}

func TestInvalidPathsAndNodeMethods(t *testing.T) {
	doc, err := Parse([]byte(`{"items":[{"name":"first"}]}`), datatype.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	badPath := "items["
	if _, ok := doc.Get(badPath); ok {
		t.Fatal("Get(badPath) should return false")
	}
	if got := doc.GetAll(badPath); got != nil {
		t.Fatalf("GetAll(badPath) = %v, want nil", got)
	}
	if doc.Exists(badPath) {
		t.Fatal("Exists(badPath) should return false")
	}
	if got := doc.Count(badPath); got != 0 {
		t.Fatalf("Count(badPath) = %d, want 0", got)
	}

	var paths []string
	for n := range doc.Each("items[*]") {
		paths = append(paths, n.Path())
		if got, ok := n.Get("name"); !ok || got != "first" {
			t.Fatalf("node.Get(name) = %q, %v", got, ok)
		}
		if _, ok := n.Get("missing"); ok {
			t.Fatal("node.Get(missing) should return false")
		}
		if _, ok := n.Get(badPath); ok {
			t.Fatal("node.Get(badPath) should return false")
		}
	}
	if len(paths) != 1 || !strings.Contains(paths[0], "items") {
		t.Fatalf("unexpected Each paths: %v", paths)
	}
}
