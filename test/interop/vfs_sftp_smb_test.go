//go:build interop

// SPDX-License-Identifier: MPL-2.0

package interop_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/vfs"
)

func TestInteropSFTPLive(t *testing.T) {
	addr := requireTCP(t, "INTEROP_SFTP_ADDR", "127.0.0.1:2222")
	user := envOrDefault("INTEROP_SFTP_USER", "joytest")
	pass := envOrDefault("INTEROP_SFTP_PASS", "joypass")
	base := envOrDefault("INTEROP_SFTP_BASE", "/upload")

	host, portStr, _ := splitHostPortDefault(addr, 2222)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Verify pinned host-key mismatch fails closed with vfs.ErrHostKey.
	badFS, err := vfs.OpenSFTP(ctx, vfs.Config{
		Scheme:              "sftp",
		Host:                host,
		Port:                parsePortOrDefault(portStr, 2222),
		Username:            user,
		Password:            pass,
		BasePath:            base,
		HostKeyVerification: "pinned",
		PinnedFingerprint:   "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}, nil)
	if err == nil {
		_ = badFS.Close()
		t.Fatal("expected wrong pinned fingerprint to fail")
	}
	if !errors.Is(err, vfs.ErrHostKey) {
		t.Fatalf("expected vfs.ErrHostKey on mismatch, got %v", err)
	}

	// Open live SFTP session via TOFU auto-accept for throwaway test container.
	tofuPath := t.TempDir() + "/known_hosts_tofu"
	fs, err := vfs.OpenSFTP(ctx, vfs.Config{
		Scheme:              "sftp",
		Host:                host,
		Port:                parsePortOrDefault(portStr, 2222),
		Username:            user,
		Password:            pass,
		BasePath:            base,
		HostKeyVerification: "tofu",
		TOFUFile:            tofuPath,
		TOFUAutoAccept:      true,
	}, nil)
	if err != nil {
		t.Fatalf("OpenSFTP live: %v", err)
	}
	defer fs.Close()

	runVFSInteropSmoke(t, ctx, fs, "sftp-interop")
}

func TestInteropSMBLive(t *testing.T) {
	addr := requireTCP(t, "INTEROP_SMB_ADDR", "127.0.0.1:4445")
	user := envOrDefault("INTEROP_SMB_USER", "joytest")
	pass := envOrDefault("INTEROP_SMB_PASS", "joypass")
	share := envOrDefault("INTEROP_SMB_SHARE", "share")

	host, portStr, _ := splitHostPortDefault(addr, 4445)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	reqSign := true
	fs, err := vfs.OpenSMB(ctx, vfs.Config{
		Scheme:         "smb",
		Host:           host,
		Port:           parsePortOrDefault(portStr, 4445),
		Username:       user,
		Password:       pass,
		Share:          share,
		MinDialect:     "2.1",
		RequireSigning: &reqSign,
	}, nil)
	if err != nil {
		t.Fatalf("OpenSMB live (RequireSigning=true): %v", err)
	}
	defer fs.Close()

	runVFSInteropSmoke(t, ctx, fs, "smb-interop")
}

func runVFSInteropSmoke(t *testing.T, ctx context.Context, fs vfs.FS, prefix string) {
	t.Helper()
	subDir := fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	if err := fs.MkdirAll(ctx, subDir, 0o750); err != nil {
		t.Fatalf("MkdirAll(%q): %v", subDir, err)
	}
	t.Cleanup(func() { _ = fs.Remove(context.Background(), subDir) })

	tmpFile := subDir + "/payload.tmp"
	finalFile := subDir + "/payload.hl7"
	payload := []byte("MSH|^~\\&|VFS|INTEROP|JOY|TEST|20261213||ADT^A01|1|P|2.5.1\r")

	wc, err := fs.Create(ctx, tmpFile, vfs.FlagCreate|vfs.FlagTrunc, 0o640)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := wc.Write(payload); err != nil {
		_ = wc.Close()
		t.Fatalf("Write: %v", err)
	}
	if err := wc.Sync(); err != nil {
		_ = wc.Close()
		t.Fatalf("Sync: %v", err)
	}
	if err := wc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := fs.Rename(ctx, tmpFile, finalFile, vfs.RenameOverwrite); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	info, err := fs.Stat(ctx, finalFile)
	if err != nil || info.Size != int64(len(payload)) {
		t.Fatalf("Stat = (%+v, %v)", info, err)
	}
	rc, err := fs.Open(ctx, finalFile)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("read back mismatch: got %q, want %q (err=%v)", got, payload, err)
	}
	if sha256.Sum256(got) != sha256.Sum256(payload) {
		t.Fatal("sha256 mismatch")
	}
	if err := fs.Remove(ctx, finalFile); err != nil {
		t.Fatalf("Remove: %v", err)
	}
}

func splitHostPortDefault(addr string, defPort int) (string, string, int) {
	if idx := len(addr) - 1; idx >= 0 {
		for i := len(addr) - 1; i >= 0; i-- {
			if addr[i] == ':' {
				return addr[:i], addr[i+1:], parsePortOrDefault(addr[i+1:], defPort)
			}
		}
	}
	return addr, fmt.Sprintf("%d", defPort), defPort
}

func parsePortOrDefault(s string, def int) int {
	var p int
	if _, err := fmt.Sscanf(s, "%d", &p); err != nil || p <= 0 {
		return def
	}
	return p
}

var _ = os.ErrNotExist
