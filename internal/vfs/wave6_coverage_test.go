// SPDX-License-Identifier: MPL-2.0

package vfs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
)

func TestKerberosHelpersAndManagerErrors(t *testing.T) {
	if isKerberosErr(nil) {
		t.Fatal("nil error must not be kerberos err")
	}
	if isKerberosErr(errors.New("plain io error")) {
		t.Fatal("plain error must not be kerberos err")
	}
	for _, msg := range []string{"kerberos failure", "krb5 err", "spnego reject", "service ticket expired", "ap-req bad", "ap-rep bad"} {
		if !isKerberosErr(errors.New(msg)) {
			t.Errorf("expected isKerberosErr(%q) = true", msg)
		}
	}
	if !isKerberosErr(ErrAuth) {
		t.Fatal("ErrAuth must match isKerberosErr")
	}

	mgr := &kerberosClientManager{}
	mgr.Destroy()
	if _, err := mgr.initiator(context.Background()); !errors.Is(err, ErrAuth) {
		t.Fatalf("destroyed initiator err = %v, want ErrAuth", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := mgr.initiator(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled initiator err = %v, want Canceled", err)
	}

	// newKerberosClientManager fail-closed paths.
	if _, err := newKerberosClientManager(context.Background(), Config{Host: "h"}, nil); err == nil {
		t.Fatal("expected error for missing principal/realm")
	}
	if _, err := newKerberosClientManager(context.Background(), Config{
		Host: "h", Username: "alice@EXAMPLE.COM", Krb5Conf: "[libdefaults]\n default_realm = EXAMPLE.COM\n",
	}, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("expected ErrAuth for missing keytab/password, got %v", err)
	}
	if _, err := newKerberosClientManager(context.Background(), Config{
		Host: "h", Username: "alice@EXAMPLE.COM", Krb5Conf: "invalid-non-ini",
	}, nil); err == nil {
		t.Fatal("expected error for invalid krb5conf")
	}
}

func TestSMBAndSFTPHelpers(t *testing.T) {
	s := &smbFS{}
	if s.Scheme() != "smb" {
		t.Fatalf("Scheme() = %q", s.Scheme())
	}
	if !s.Capabilities().NoReplaceRename {
		t.Fatal("expected NoReplaceRename=true")
	}
	s.dropOnConnErr(ErrConnection)
	if err := s.Close(); err != nil {
		t.Fatalf("Close on empty smbFS = %v", err)
	}

	if isSFTPNotExist(nil) {
		t.Fatal("nil must not be not-exist")
	}
	if !isSFTPNotExist(os.ErrNotExist) {
		t.Fatal("os.ErrNotExist must match")
	}
	if !isSFTPNotExist(&sftp.StatusError{Code: 2}) {
		t.Fatal("sftp code 2 must match")
	}
	if isSFTPNotExist(&sftp.StatusError{Code: 1}) {
		t.Fatal("sftp code 1 must not match")
	}
	if isSFTPNotExist(errors.New("other")) {
		t.Fatal("other error must not match")
	}
}

func TestLocalCoverageEdges(t *testing.T) {
	if _, err := OpenLocal(""); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("OpenLocal empty = %v, want ErrInvalidPath", err)
	}
	tmpFile := filepath.Join(t.TempDir(), "notadir")
	if err := os.WriteFile(tmpFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLocal(tmpFile); !errors.Is(err, ErrNotDir) {
		t.Fatalf("OpenLocal file = %v, want ErrNotDir", err)
	}
	if _, err := OpenLocal(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, ErrNotExist) {
		t.Fatalf("OpenLocal missing = %v, want ErrNotExist", err)
	}

	base := t.TempDir()
	outside := t.TempDir()
	sub := filepath.Join(base, "sub")
	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "a.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sub, filepath.Join(base, "link_in")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(base, "link_out")); err != nil {
		t.Fatal(err)
	}

	noFollow, err := OpenLocal(base)
	if err != nil {
		t.Fatal(err)
	}
	defer noFollow.Close()

	// Symlink entries skipped when followSymlinks is false.
	entries, err := noFollow.List(context.Background(), "", ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name, "link_") {
			t.Fatalf("unexpected symlink %q when followSymlinks=false", e.Name)
		}
	}

	// Parent symlink denied when followSymlinks=false.
	if _, err := noFollow.Open(context.Background(), "link_in/a.txt"); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected ErrPermission for parent symlink, got %v", err)
	}

	// MaxEntries limit.
	if err := os.WriteFile(filepath.Join(base, "b.txt"), []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := noFollow.List(context.Background(), "", ListOptions{MaxEntries: 1}); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("expected ErrTooManyEntries, got %v", err)
	}

	// Canceled ctx.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := noFollow.List(canceled, "", ListOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected Canceled, got %v", err)
	}
	if _, err := noFollow.Create(canceled, "x.txt", FlagCreate|FlagTrunc, 0o600); !errors.Is(err, context.Canceled) {
		t.Fatalf("Create canceled = %v", err)
	}
	if err := noFollow.Rename(canceled, "a", "b", RenameReplace); !errors.Is(err, context.Canceled) {
		t.Fatalf("Rename canceled = %v", err)
	}
	if err := noFollow.Remove(canceled, "a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Remove canceled = %v", err)
	}
	if err := noFollow.MkdirAll(canceled, "d", 0o750); !errors.Is(err, context.Canceled) {
		t.Fatalf("MkdirAll canceled = %v", err)
	}
	if err := noFollow.SetModTime(canceled, "b.txt", time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatalf("SetModTime canceled = %v", err)
	}

	// FollowSymlinks=true allows a direct in-root file symlink and rejects escaping symlinks.
	if err := os.Symlink(filepath.Join(sub, "a.txt"), filepath.Join(base, "link_file.txt")); err != nil {
		t.Fatal(err)
	}
	follow, err := OpenLocal(base, WithFollowSymlinks(true))
	if err != nil {
		t.Fatal(err)
	}
	defer follow.Close()
	if _, err := follow.List(context.Background(), "", ListOptions{}); err != nil {
		t.Fatalf("follow List failed: %v", err)
	}
	rc, err := follow.Open(context.Background(), "link_file.txt")
	if err != nil {
		t.Fatalf("follow Open inside file symlink failed: %v", err)
	}
	_ = rc.Close()
	if _, err := follow.Open(context.Background(), "link_out/secret.txt"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("follow Open escaping symlink = %v, want ErrInvalidPath", err)
	}
	if err := follow.MkdirAll(context.Background(), "", 0o750); err != nil {
		t.Fatalf("MkdirAll empty rel = %v", err)
	}

	// Additional local error mappings & edge branches.
	if _, err := follow.Open(context.Background(), "sub"); !errors.Is(err, ErrIsDir) {
		t.Fatalf("Open dir = %v, want ErrIsDir", err)
	}
	if err := follow.Remove(context.Background(), "sub"); !errors.Is(err, ErrIsDir) {
		t.Fatalf("Remove dir = %v, want ErrIsDir", err)
	}
	if err := follow.Remove(context.Background(), ""); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("Remove empty = %v, want ErrInvalidPath", err)
	}
	if _, err := follow.Create(context.Background(), "", FlagCreate|FlagTrunc, 0); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("Create empty = %v, want ErrInvalidPath", err)
	}
	if err := follow.Rename(context.Background(), "", "dst.txt", RenameReplace); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("Rename empty src = %v, want ErrInvalidPath", err)
	}
	if err := follow.Rename(context.Background(), "b.txt", "", RenameReplace); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("Rename empty dst = %v, want ErrInvalidPath", err)
	}
	if err := follow.SetModTime(context.Background(), "nonexistent.txt", time.Now()); !errors.Is(err, ErrNotExist) {
		t.Fatalf("SetModTime missing = %v, want ErrNotExist", err)
	}
	if err := mapLocalErr(nil); err != nil {
		t.Fatalf("mapLocalErr(nil) = %v", err)
	}
	for msg, want := range map[string]error{
		"path escapes from parent": ErrInvalidPath,
		"not a directory":          ErrNotDir,
		"is a directory":           ErrIsDir,
		"sharing violation":        ErrLocked,
		"no space left on device":  ErrNoSpace,
	} {
		if got := mapLocalErr(errors.New(msg)); !errors.Is(got, want) {
			t.Errorf("mapLocalErr(%q) = %v, want %v", msg, got, want)
		}
	}
	if !isSubpath(base, base) {
		t.Fatal("isSubpath(base, base) should be true")
	}
	if isSubpath(base, outside) {
		t.Fatal("isSubpath(base, outside) should be false")
	}
	if err := (&localFS{}).Close(); err != nil {
		t.Fatalf("nil-root localFS Close = %v", err)
	}
	if _, err := noFollow.List(context.Background(), "../bad", ListOptions{}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("List traversal = %v, want ErrInvalidPath", err)
	}
	if _, err := noFollow.List(context.Background(), "link_in", ListOptions{}); !errors.Is(err, ErrPermission) {
		t.Fatalf("List symlink = %v, want ErrPermission", err)
	}
	if _, err := noFollow.List(context.Background(), "missing", ListOptions{}); !errors.Is(err, ErrNotExist) {
		t.Fatalf("List missing = %v, want ErrNotExist", err)
	}
}

func TestPolicyAndSanitizeEdges(t *testing.T) {
	(*Registry)(nil).SetPolicy(Policy{})
	base := t.TempDir()
	// Empty AllowedLocalRoots.
	if _, err := applyRegistryPolicy("local", Config{Scheme: "local", BasePath: base}, Policy{EnforceLocalRoots: true}); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected ErrPermission for empty allowed roots, got %v", err)
	}
	// Blank entries in AllowedLocalRoots/DeniedLocalPaths are skipped.
	if _, err := applyRegistryPolicy("local", Config{Scheme: "local", BasePath: base}, Policy{
		EnforceLocalRoots: true,
		AllowedLocalRoots: []string{"   ", base},
		DeniedLocalPaths:  []string{"   "},
	}); err != nil {
		t.Fatalf("unexpected error with blank policy entries: %v", err)
	}
	if _, err := SanitizeFilename("", false); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("SanitizeFilename empty = %v, want ErrInvalidPath", err)
	}
	if _, err := SanitizeFilename(".", false); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("SanitizeFilename dot = %v, want ErrInvalidPath", err)
	}
	// Denied local path.
	if _, err := applyRegistryPolicy("local", Config{Scheme: "local", BasePath: base}, Policy{
		EnforceLocalRoots: true,
		AllowedLocalRoots: []string{base},
		DeniedLocalPaths:  []string{base},
	}); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected ErrPermission for denied path, got %v", err)
	}
	// Outside allowed roots.
	if _, err := applyRegistryPolicy("local", Config{Scheme: "local", BasePath: base}, Policy{
		EnforceLocalRoots: true,
		AllowedLocalRoots: []string{filepath.Join(base, "other")},
	}); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected ErrPermission for outside allowed roots, got %v", err)
	}
	// SFTP TOFU default port 22.
	cfg, err := applyRegistryPolicy("sftp", Config{Scheme: "sftp", Host: "Example.COM", HostKeyVerification: "tofu"}, Policy{
		TOFUStateDir: base,
	})
	if err != nil || !strings.Contains(cfg.TOFUFile, "tofu-") {
		t.Fatalf("applyRegistryPolicy sftp tofu = %q, %v", cfg.TOFUFile, err)
	}
	// SMB arbitrary krb5_conf file path denied.
	if _, err := applyRegistryPolicy("smb", Config{Scheme: "smb", AuthMode: SMBAuthModeKerberos, Krb5Conf: "/etc/krb5.conf"}, Policy{}); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected ErrPermission for host krb5_conf path, got %v", err)
	}
	if _, err := resolveCanonicalHostPath("   "); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("resolveCanonicalHostPath blank = %v", err)
	}
	if _, err := SanitizeFilename("... ", true); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("SanitizeFilename dots windows = %v", err)
	}
	longExt := strings.Repeat("a", 10) + "." + strings.Repeat("e", 260)
	if got := truncateUTF8PreserveExt(longExt, 255); len(got) > 255 {
		t.Fatalf("truncateUTF8PreserveExt length = %d > 255", len(got))
	}
}
