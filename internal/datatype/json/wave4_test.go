// SPDX-License-Identifier: MPL-2.0

package json

import (
	"strings"
	"testing"
)

func TestWave4JSONSetIndexCapAndPathStepCap(t *testing.T) {
	d := New()
	if err := d.SetAny("$.items[10001]", "x"); err == nil {
		t.Fatal("expected error for SetAny index > 10000")
	}
	if err := d.SetAny("$.items[10]", "ok"); err != nil {
		t.Fatalf("expected valid index to succeed, got %v", err)
	}
	longPath := "$." + strings.Repeat("a.", 65) + "b"
	if _, err := parsePath(longPath); err == nil {
		t.Fatal("expected error for JSONPath exceeding max steps")
	}
}
