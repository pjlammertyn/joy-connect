// SPDX-License-Identifier: MPL-2.0

package mirthimport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/flows"
)

func TestH14WriteResultContainmentAndL4JDBCScrub(t *testing.T) {
	// L-4 scrubbing
	cases := []struct {
		in   string
		leak string
	}{
		{"jdbc:postgresql://admin:s3cr3t@db.internal:5432/his?password=pw1&ssl=true", "s3cr3t"},
		{"jdbc:postgresql://admin:s3cr3t@db.internal:5432/his?password=pw1&ssl=true", "pw1"},
		{"jdbc:sqlserver://db.internal:1433;databaseName=his;password=sqlpw;encrypt=true", "sqlpw"},
		{"https://api.example.org/x?token=tok123&secret=sec456", "tok123"},
		{"https://api.example.org/x?token=tok123&secret=sec456", "sec456"},
	}
	for _, tc := range cases {
		got := scrubJDBCURL(tc.in)
		if strings.Contains(got, tc.leak) {
			t.Errorf("scrubJDBCURL(%q) leaked %q in %q", tc.in, tc.leak, got)
		}
	}

	// H-14 containment
	outDir := t.TempDir()
	res := Result{
		Input:   flows.CreateInput{Name: "test_flow"},
		YAML:    []byte("apiVersion: joy-connect/v1\n"),
		Scripts: map[string]string{"../escape.lua": "evil"},
	}
	if err := WriteResult(res, outDir); err == nil {
		t.Fatal("expected WriteResult to reject path escaping outDir")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(outDir), "escape.lua")); !os.IsNotExist(err) {
		t.Fatal("escaped file should not exist")
	}
}
