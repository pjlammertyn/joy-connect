// SPDX-License-Identifier: MPL-2.0

package file

import "testing"

func TestWave4ValidateDestConfigTempSuffix(t *testing.T) {
	for _, bad := range []string{"../tmp", "/tmp", `a\b`, "a..b"} {
		fe := ValidateDestConfig(DestConfig{
			FilenameTemplate: "out.txt",
			AtomicTempSuffix: bad,
		})
		if len(fe) == 0 {
			t.Fatalf("expected validation error for AtomicTempSuffix %q", bad)
		}
	}
	fe := ValidateDestConfig(DestConfig{
		FilenameTemplate: "out.txt",
		AtomicTempSuffix: ".part",
	})
	if len(fe) != 0 {
		t.Fatalf("expected valid AtomicTempSuffix to pass, got %+v", fe)
	}
}
