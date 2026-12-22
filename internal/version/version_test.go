// SPDX-License-Identifier: MPL-2.0

package version

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestGetAndString(t *testing.T) {
	info := Get("joy-connect-engine")
	if info.Component != "joy-connect-engine" || info.Variant != Variant {
		t.Fatalf("Component/Variant = (%q, %q), want (joy-connect-engine, %q)", info.Component, info.Variant, Variant)
	}
	if info.Version == "" || info.Commit == "" || info.BuildDate == "" {
		t.Fatalf("unexpected empty metadata: %+v", info)
	}
	if info.GoVersion == "" || info.OS == "" || info.Arch == "" {
		t.Fatalf("unexpected empty runtime fields: %+v", info)
	}

	s := info.String()
	if !strings.Contains(s, "joy-connect-engine") || !strings.Contains(s, info.Version) || !strings.Contains(s, info.Variant) {
		t.Fatalf("String() = %q, missing expected fields", s)
	}

	raw, err := json.Marshal(info)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded Info
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if decoded.Component != info.Component || decoded.Variant != info.Variant || decoded.Version != info.Version || !slices.Equal(decoded.SQLDrivers, info.SQLDrivers) {
		t.Fatalf("roundtrip = %+v, want %+v", decoded, info)
	}
}
