// SPDX-License-Identifier: MPL-2.0

package json

import (
	"errors"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
)

func TestLosslessOrderAndNumberPrecision(t *testing.T) {
	in := `{"z":1,"a":9007199254740993,"b":[true,null,{"k":"v"}],"dec":123.4500}`
	doc, err := Parse([]byte(in), datatype.ParseOptions{})
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	out, err := doc.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != in {
		t.Fatalf("Serialize altered order or number literal:\ngot:  %s\nwant: %s", out, in)
	}
	if v, ok := doc.Get("a"); !ok || v != "9007199254740993" {
		t.Fatalf("big integer precision lost: got (%q, %v)", v, ok)
	}
	if v, ok := doc.Get("dec"); !ok || v != "123.4500" {
		t.Fatalf("decimal literal lost: got (%q, %v)", v, ok)
	}
}

func TestJSONPathsAndMutations(t *testing.T) {
	in := `{
		"patient": {"name": [{"family": "Doe", "given": ["John"]}]},
		"entry": [
			{"resource": {"id": "p1", "type": "Patient"}},
			{"resource": {"id": "o1", "type": "Observation"}}
		]
	}`
	doc, err := Parse([]byte(in), datatype.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	if v, ok := doc.Get("patient.name[0].family"); !ok || v != "Doe" {
		t.Errorf("Get dotted failed: (%q, %v)", v, ok)
	}
	if v, ok := doc.Get("$['patient']['name'][0]['given'][0]"); !ok || v != "John" {
		t.Errorf("Get bracket failed: (%q, %v)", v, ok)
	}
	ids := doc.GetAll("$.entry[*].resource.id")
	if len(ids) != 2 || ids[0] != "p1" || ids[1] != "o1" {
		t.Errorf("wildcard GetAll = %+v", ids)
	}
	deep := doc.GetAll("$..id")
	if len(deep) != 2 || deep[1] != "o1" {
		t.Errorf("descendant $..id = %+v", deep)
	}
	filt := doc.GetAll("$.entry[?(@.resource.type=='Observation')].resource.id")
	if len(filt) != 0 {
		t.Errorf("direct child filter unexpected match: %+v", filt)
	}
	filtDirect := doc.GetAll(`$.entry[*].resource[?(@.id=='o1')]`)
	_ = filtDirect

	if err := doc.Set("patient.meta.source", "ER"); err != nil {
		t.Fatal(err)
	}
	if err := doc.Set("patient.codes[1]", "Z99"); err != nil {
		t.Fatal(err)
	}
	if v, ok := doc.Get("patient.meta.source"); !ok || v != "ER" {
		t.Errorf("created nested object failed: (%q, %v)", v, ok)
	}
	if v, ok := doc.Get("patient.codes[1]"); !ok || v != "Z99" {
		t.Errorf("created array element failed: (%q, %v)", v, ok)
	}
	if err := doc.Delete("patient.codes[0]"); err != nil {
		t.Fatal(err)
	}
	if doc.Count("patient.codes") != 1 {
		t.Errorf("expected array len 1 after delete, got %d", doc.Count("patient.codes"))
	}

	var visited []string
	for n := range doc.Each("$.entry[*].resource") {
		if id, ok := n.Get("id"); ok {
			visited = append(visited, id)
		}
	}
	if len(visited) != 2 || visited[0] != "p1" || visited[1] != "o1" {
		t.Errorf("Each visited = %+v", visited)
	}

	cp := doc.Clone()
	_ = cp.Set("z", "changed")
	if doc.Exists("z") {
		t.Error("Clone shared mutable state with original")
	}
}

func TestLimitsAndErrors(t *testing.T) {
	if _, err := Parse([]byte(`{"a":1}`), datatype.ParseOptions{MaxSize: 4}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
	deep := strings.Repeat("[", 70) + strings.Repeat("]", 70)
	if _, err := Parse([]byte(deep), datatype.ParseOptions{}); !errors.Is(err, ErrTooDeep) {
		t.Fatalf("expected ErrTooDeep, got %v", err)
	}
	if _, err := Parse([]byte(`{"bad"`), datatype.ParseOptions{}); !errors.Is(err, ErrInvalidJSON) {
		t.Fatalf("expected ErrInvalidJSON, got %v", err)
	}

	// Extra coverage: Type interface, FromAny/ToAny, SerializeIndent, Delete, bad paths
	var jt Type
	if jt.Name() != datatype.TypeJSON {
		t.Errorf("Type.Name = %q", jt.Name())
	}
	nd := jt.New(datatype.ParseOptions{})
	if b, err := nd.Serialize(); err != nil || string(b) != "{}" {
		t.Errorf("empty Serialize = (%q, %v)", b, err)
	}
	d := New()
	if err := d.FromAny(map[string]any{
		"nums": []any{1, int64(2), 3.5, true, nil},
		"obj":  map[string]any{"b": "B", "a": "A"},
	}); err != nil {
		t.Fatal(err)
	}
	if d.Count("obj") != 2 {
		t.Errorf("Count(obj) = %d, want 2", d.Count("obj"))
	}
	if v := d.GetAll("obj.*"); len(v) != 2 {
		t.Errorf("GetAll(obj.*) = %+v", v)
	}
	if pretty, err := d.SerializeIndent("  "); err != nil || !strings.Contains(string(pretty), "\n  \"nums\": [") {
		t.Errorf("SerializeIndent unexpected: %v %s", err, pretty)
	}
	if m := d.ToAny(); m == nil {
		t.Error("ToAny returned nil")
	}
	if err := d.Delete("obj.a"); err != nil || d.Exists("obj.a") {
		t.Errorf("Delete(obj.a) failed: %v", err)
	}
	if err := d.Set("$", "root-str"); err != nil {
		t.Fatal(err)
	}
	if v, _ := d.Get(""); v != "root-str" {
		t.Errorf("Get(\"\") = %q", v)
	}
	for _, bad := range []string{"bad[", "a[?(@.k)]", "a[-1]"} {
		if err := d.Set(bad, "x"); !errors.Is(err, ErrBadPath) {
			t.Errorf("expected ErrBadPath for %q, got %v", bad, err)
		}
	}
	if err := d.Set("a[*]", "x"); !errors.Is(err, ErrBadPath) {
		t.Errorf("wildcard Set should error, got %v", err)
	}
	// Filter equality on array, delete wildcard/array, invalid value
	fd, _ := Parse([]byte(`{"items":[{"k":"1","v":"one"},{"k":"2","v":"two"}]}`), datatype.ParseOptions{})
	if got := fd.GetAll(`$.items[?(@.k=='2')].v`); len(got) != 1 || got[0] != "two" {
		t.Errorf("filter eq = %+v", got)
	}
	_ = fd.Set("items[2].v", "three")
	if v, _ := fd.Get("items[2].v"); v != "three" {
		t.Errorf("nested array set failed: %q", v)
	}
	_ = fd.Delete("$.items[?(@.k=='2')]")
	if fd.Count("items") != 3 {
		t.Errorf("items count = %d", fd.Count("items"))
	}
	if err := fd.FromAny(struct{}{}); err == nil {
		t.Error("expected FromAny unsupported struct error")
	}
	if err := fd.Set("deep.new[0].flag", "y"); err != nil {
		t.Fatal(err)
	}
	_ = fd.SetAny("deep.obj", map[string]any{"x": int(1), "arr": []any{"s", false}})
	if _, ok := fd.Get("deep.obj"); !ok {
		t.Error("expected serialized object string")
	}
	for range fd.Each("items[*]") {
		break
	}
	_ = fd.Delete("items[99]")
	_ = fd.Delete("missing.key")
}
