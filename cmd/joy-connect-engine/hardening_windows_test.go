// SPDX-License-Identifier: MPL-2.0

//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func TestValidateWindowsDACLEntriesPolicy(t *testing.T) {
	const userSID = "S-1-5-21-1000-2000-3000-1001"
	good := []daclEntry{
		{SID: userSID, Mask: 0x001F01FF},
		{SID: "S-1-5-18", Mask: 0x001F01FF},
		{SID: "S-1-5-32-544", Mask: 0x001F01FF},
		{SID: "S-1-15-3-1024-999", Mask: traverseOnlyMask},
	}
	if err := validateWindowsDACLEntries("master.key", good, userSID); err != nil {
		t.Fatalf("expected strict ACL entries to pass, got %v", err)
	}

	for _, badSID := range []string{"S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-19", "S-1-5-20", "S-1-3-0"} {
		bad := append(append([]daclEntry(nil), good...), daclEntry{SID: badSID, Mask: 0x00120089})
		err := validateWindowsDACLEntries("master.key", bad, userSID)
		if !errs.HasKind(err, errs.KindValidation) {
			t.Fatalf("expected insecure_ntfs_acl error for SID %s, got %v", badSID, err)
		}
	}

	unsupported := []daclEntry{{AceType: 9, SID: userSID, Mask: 0x00120089}}
	if err := validateWindowsDACLEntries("master.key", unsupported, userSID); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected unsupported ACE type 9 to fail closed, got %v", err)
	}
}

func TestWindowsRealNTFSACLCheckRejectsEveryone(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	if err := os.WriteFile(keyPath, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkFilePermissions(keyPath, false); err != nil {
		t.Fatalf("expected private TempDir file to pass NTFS ACL check: %v", err)
	}
	if err := checkFilePermissions(dir, true); err != nil {
		t.Fatalf("expected private TempDir dir to pass NTFS ACL check: %v", err)
	}

	// Grant Everyone (*S-1-1-0) read permission via icacls and verify fail-closed rejection.
	if out, err := exec.Command("icacls", keyPath, "/grant", "*S-1-1-0:(R)").CombinedOutput(); err != nil {
		t.Skipf("icacls grant not permitted in sandbox (%v): %s", err, string(out))
	}
	if err := checkFilePermissions(keyPath, false); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected overly permissive Everyone ACL to fail startup check, got %v", err)
	}
}
