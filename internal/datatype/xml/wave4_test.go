// SPDX-License-Identifier: MPL-2.0

package xml

import (
	"strings"
	"testing"
)

func TestWave4XMLBoundsInjectionAndPathCaps(t *testing.T) {
	d := New("root")
	if err := d.Set("/root/item[10001]", "x"); err == nil {
		t.Fatal("expected error for Set position > 10000")
	}
	if err := d.Set("/root/bad><tag", "x"); err == nil {
		t.Fatal("expected error for invalid NCName in Set")
	}
	if err := d.SetAttr("/root", "bad=attr", "v"); err == nil {
		t.Fatal("expected error for invalid NCName in SetAttr")
	}

	// Serialize rejects -- in comment and ?> in PI.
	dComment := &Document{Root: &Element{
		Local:    "root",
		Children: []Node{{Kind: NodeComment, Text: "a -- b"}},
	}}
	if _, err := dComment.Serialize(); err == nil {
		t.Fatal("expected error for '--' in XML comment")
	}
	dPI := &Document{Root: &Element{
		Local:    "root",
		Children: []Node{{Kind: NodeProcInst, ProcName: "pi", Text: "x ?> y"}},
	}}
	if _, err := dPI.Serialize(); err == nil {
		t.Fatal("expected error for '?>' in XML PI")
	}

	// XPath step cap (> 64 steps) rejected.
	longPath := "/" + strings.Repeat("a/", 65) + "b"
	if _, err := d.Query(longPath, nil); err == nil {
		t.Fatal("expected error for XPath exceeding max steps")
	}
}
