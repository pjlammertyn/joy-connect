// SPDX-License-Identifier: MPL-2.0

//go:build !windows

package hardening

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHardenProcessAndCheckFilePermissions(t *testing.T) {
	if err := HardenProcess(); err != nil {
		t.Fatalf("HardenProcess failed: %v", err)
	}
	dir := t.TempDir()
	secureDir := filepath.Join(dir, "priv")
	if err := os.Mkdir(secureDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CheckFilePermissions(secureDir, true); err != nil {
		t.Fatalf("0700 dir should pass: %v", err)
	}
	openDir := filepath.Join(dir, "open")
	if err := os.Mkdir(openDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(openDir, 0o755)
	if err := CheckFilePermissions(openDir, true); err == nil {
		t.Fatal("0755 dir should fail permission check")
	}
	secureFile := filepath.Join(secureDir, "key")
	if err := os.WriteFile(secureFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckFilePermissions(secureFile, false); err != nil {
		t.Fatalf("0600 file should pass: %v", err)
	}
	openFile := filepath.Join(secureDir, "open.key")
	if err := os.WriteFile(openFile, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(openFile, 0o644)
	if err := CheckFilePermissions(openFile, false); err == nil {
		t.Fatal("0644 file should fail permission check")
	}
}
