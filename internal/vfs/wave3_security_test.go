// SPDX-License-Identifier: MPL-2.0

package vfs

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestRegistryPolicyConfinement(t *testing.T) {
	ctx := context.Background()
	allowed := t.TempDir()
	denied := filepath.Join(allowed, "denied")
	outside := t.TempDir()
	okDir := filepath.Join(allowed, "ok")
	if err := os.MkdirAll(denied, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(okDir, 0o750); err != nil {
		t.Fatal(err)
	}

	// Empty allowed_local_roots with EnforceLocalRoots=true rejects local VFS.
	regEmpty := NewRegistry(nil)
	regEmpty.SetPolicy(Policy{EnforceLocalRoots: true})
	if _, err := regEmpty.Open(ctx, Config{Scheme: "local", BasePath: okDir}); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected ErrPermission with empty allowed roots, got %v", err)
	}

	tofuDir := filepath.Join(t.TempDir(), "tofu-state")
	reg := NewRegistry(nil)
	reg.SetPolicy(Policy{
		AllowedLocalRoots:      []string{allowed},
		DeniedLocalPaths:       []string{denied},
		EnforceLocalRoots:      true,
		TOFUStateDir:           tofuDir,
		AllowArbitraryKrb5Conf: false,
	})

	if _, err := reg.Open(ctx, Config{Scheme: "local", BasePath: outside}); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected ErrPermission for outside root, got %v", err)
	}
	if _, err := reg.Open(ctx, Config{Scheme: "local", BasePath: denied}); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected ErrPermission for denied path, got %v", err)
	}
	fsys, err := reg.Open(ctx, Config{Scheme: "local", BasePath: okDir})
	if err != nil {
		t.Fatalf("expected allowed path to succeed, got %v", err)
	}
	_ = fsys.Close()

	// Kerberos host file path rejected when AllowArbitraryKrb5Conf=false.
	_, err = reg.Open(ctx, Config{
		Scheme:       "smb",
		Host:         "files.corp.local",
		Share:        "inbound",
		AuthMode:     SMBAuthModeKerberos,
		Username:     "svc",
		Realm:        "CORP.LOCAL",
		Krb5Conf:     "/etc/krb5.conf",
		KeytabBase64: "AA==",
	})
	if !errors.Is(err, ErrPermission) {
		t.Fatalf("expected ErrPermission for arbitrary krb5_conf file path, got %v", err)
	}

	// TOFUStateDir overrides arbitrary cfg.TOFUFile path safely inside TOFUStateDir.
	arbTOFU := filepath.Join(outside, "evil_tofu")
	pol := Policy{TOFUStateDir: tofuDir}
	derived, err := applyRegistryPolicy("sftp", Config{
		Scheme:              "sftp",
		Host:                "sftp.example.com",
		Port:                2222,
		HostKeyVerification: "tofu",
		TOFUFile:            arbTOFU,
	}, pol)
	if err != nil {
		t.Fatalf("applyRegistryPolicy sftp: %v", err)
	}
	if !isSubpath(tofuDir, derived.TOFUFile) {
		t.Fatalf("expected derived TOFUFile inside %q, got %q", tofuDir, derived.TOFUFile)
	}

	// Relative traversal in TOFUFile rejected.
	if _, err := buildHostKeyCallback(ctx, Config{
		HostKeyVerification: "tofu",
		TOFUFile:            "../escape.hosts",
	}, nil); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for relative traversal TOFUFile, got %v", err)
	}
}

func TestSMBH23DefaultsSigningAndReparseChecks(t *testing.T) {
	dialects, reqSign, err := ValidateSMBConfig(Config{Host: "srv", Share: "s", Username: "u"})
	if err != nil || !reqSign {
		t.Fatalf("default SMB config failed: (%v, %v, %v)", dialects, reqSign, err)
	}
	for _, d := range dialects {
		if d < smbDialect302 {
			t.Fatalf("default MinDialect must be >= 3.0.2, got 0x%04X", d)
		}
	}

	reqSignFalse := false
	if _, _, err := ValidateSMBConfig(Config{
		Host:           "srv",
		Share:          "s",
		Username:       "u",
		RequireSigning: &reqSignFalse,
	}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("expected ErrProtocol when disabling signing without i_understand, got %v", err)
	}

	root := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "base"), 0o750); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(root, "base", "reparse_dir")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	s := &smbFS{
		cfg:   Config{Scheme: "smb", Host: "files.local", Share: "hl7", BasePath: "base"},
		share: &mockSMBShare{root: root},
	}
	ctx := context.Background()
	if _, err := s.Open(ctx, "reparse_dir/secret.txt"); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected SMB Open ancestor reparse rejection, got %v", err)
	}
	if _, err := s.Create(ctx, "reparse_dir/out.txt", FlagCreate, 0o600); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected SMB Create ancestor reparse rejection, got %v", err)
	}
	if err := s.Rename(ctx, "reparse_dir/a", "b", RenameOverwrite); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected SMB Rename ancestor reparse rejection, got %v", err)
	}
	if err := s.Remove(ctx, "reparse_dir/a"); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected SMB Remove ancestor reparse rejection, got %v", err)
	}
	if err := s.MkdirAll(ctx, "reparse_dir/sub", 0o750); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected SMB MkdirAll ancestor reparse rejection, got %v", err)
	}
	if err := s.SetModTime(ctx, "reparse_dir/a", time.Now()); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected SMB SetModTime ancestor reparse rejection, got %v", err)
	}
}

func TestSFTPSymlinkAndConcurrentTOFU(t *testing.T) {
	ctx := context.Background()
	rootDir := t.TempDir()
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(rootDir, "linkdir")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	dialFn, signer, _ := startTestSFTPServer(t, rootDir)
	basePosix := filepath.ToSlash(rootDir)
	if !strings.HasPrefix(basePosix, "/") {
		basePosix = "/" + basePosix
	}
	fsys, err := OpenSFTP(ctx, Config{
		Scheme:              "sftp",
		Host:                "sftp.local",
		Port:                2222,
		Username:            "sftpuser",
		Password:            "s3cret",
		BasePath:            basePosix,
		HostKeyVerification: "pinned",
		PinnedFingerprint:   ssh.FingerprintSHA256(signer.PublicKey()),
		DialContext:         dialFn,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()

	if _, err := fsys.Open(ctx, "linkdir/secret.txt"); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected SFTP Open symlink rejection, got %v", err)
	}
	if _, err := fsys.Create(ctx, "linkdir/out.txt", FlagCreate, 0o600); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected SFTP Create symlink rejection, got %v", err)
	}
	if err := fsys.Rename(ctx, "linkdir/secret.txt", "dst.txt", RenameOverwrite); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected SFTP Rename symlink rejection, got %v", err)
	}
	if err := fsys.Remove(ctx, "linkdir/secret.txt"); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected SFTP Remove symlink rejection, got %v", err)
	}
	if err := fsys.MkdirAll(ctx, "linkdir/sub", 0o750); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected SFTP MkdirAll symlink rejection, got %v", err)
	}
	if err := fsys.SetModTime(ctx, "linkdir/secret.txt", time.Now()); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected SFTP SetModTime symlink rejection, got %v", err)
	}
	if _, err := fsys.Stat(ctx, "linkdir/secret.txt"); !errors.Is(err, ErrPermission) {
		t.Fatalf("expected SFTP Stat symlink rejection, got %v", err)
	}

	// Concurrent atomic TOFU writes under -race.
	tofuFile := filepath.Join(t.TempDir(), "known_tofu")
	cb := makeTOFUCallback(tofuFile, true)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		host := fmt.Sprintf("host-%d:22", i)
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sk, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func(h string, pk ssh.PublicKey) {
			defer wg.Done()
			if err := cb(h, nil, pk); err != nil {
				t.Errorf("TOFU(%s): %v", h, err)
			}
		}(host, sk.PublicKey())
	}
	wg.Wait()
	data, err := os.ReadFile(tofuFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 8 {
		t.Fatalf("expected 8 TOFU entries after concurrent writes, got %d:\n%s", len(lines), string(data))
	}
}
