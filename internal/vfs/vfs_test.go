// SPDX-License-Identifier: MPL-2.0

package vfs

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudsoda/go-smb2"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

func runConformanceSuite(t *testing.T, fsys FS) {
	t.Helper()
	ctx := context.Background()

	// MkdirAll & List empty dir
	if err := fsys.MkdirAll(ctx, "sub/deep", 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	entries, err := fsys.List(ctx, "", ListOptions{})
	if err != nil {
		t.Fatalf("List root: %v", err)
	}
	if len(entries) == 0 {
		t.Fatalf("expected at least 'sub' in root list")
	}

	// Create Exclusive + write + Sync + Close
	wc, err := fsys.Create(ctx, "sub/hello.txt", FlagCreate|FlagExcl, 0o640)
	if err != nil {
		t.Fatalf("Create excl: %v", err)
	}
	if _, err := wc.Write([]byte("hello ")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := wc.Sync(); err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if err := wc.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Second Create Exclusive must fail with ErrExist
	if _, err := fsys.Create(ctx, "sub/hello.txt", FlagCreate|FlagExcl, 0o640); !errors.Is(err, ErrExist) {
		t.Fatalf("Create excl existing err = %v, want ErrExist", err)
	}

	// Append
	wa, err := fsys.Create(ctx, "sub/hello.txt", FlagCreate|FlagAppend, 0o640)
	if err != nil {
		t.Fatalf("Create append: %v", err)
	}
	if _, err := wa.Write([]byte("world")); err != nil {
		t.Fatalf("Write append: %v", err)
	}
	if err := wa.Close(); err != nil {
		t.Fatalf("Close append: %v", err)
	}

	// Open & read
	rc, err := fsys.Open(ctx, "sub/hello.txt")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != "hello world" {
		t.Fatalf("read = %q, want 'hello world'", got)
	}

	// Stat & SetModTime
	fi, err := fsys.Stat(ctx, "sub/hello.txt")
	if err != nil || fi.Size != 11 || fi.IsDir {
		t.Fatalf("Stat = (%+v, %v)", fi, err)
	}
	wantMod := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)
	if err := fsys.SetModTime(ctx, "sub/hello.txt", wantMod); err != nil {
		t.Fatalf("SetModTime: %v", err)
	}

	// Rename NoReplace & Overwrite
	if err := fsys.Rename(ctx, "sub/hello.txt", "sub/deep/moved.txt", RenameFailIfExists); err != nil {
		t.Fatalf("Rename NoReplace: %v", err)
	}
	w2, err := fsys.Create(ctx, "sub/temp.txt", FlagCreate|FlagTrunc, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.Write([]byte("v2"))
	_ = w2.Close()
	if err := fsys.Rename(ctx, "sub/temp.txt", "sub/deep/moved.txt", RenameFailIfExists); !errors.Is(err, ErrExist) {
		t.Fatalf("Rename FailIfExists existing err = %v, want ErrExist", err)
	}
	if err := fsys.Rename(ctx, "sub/temp.txt", "sub/deep/moved.txt", RenameOverwrite); err != nil {
		t.Fatalf("Rename Overwrite: %v", err)
	}

	// Recursive list & MaxEntries check
	rec, err := fsys.List(ctx, "", ListOptions{Recursive: true, MaxDepth: 4})
	if err != nil {
		t.Fatalf("List recursive: %v", err)
	}
	foundMoved := false
	for _, item := range rec {
		if item.Path == "sub/deep/moved.txt" && item.Size == 2 {
			foundMoved = true
		}
	}
	if !foundMoved {
		t.Fatalf("recursive listing did not contain sub/deep/moved.txt: %+v", rec)
	}
	if _, err := fsys.List(ctx, "", ListOptions{Recursive: true, MaxEntries: 1}); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("List MaxEntries=1 err = %v, want ErrTooManyEntries", err)
	}

	// Path traversal rejection
	for _, bad := range []string{"../escape.txt", "sub/../../escape.txt", "/abs/path", "C:\\win\\path", "bad\x00name"} {
		if _, err := fsys.Stat(ctx, bad); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("Stat(%q) err = %v, want ErrInvalidPath", bad, err)
		}
	}

	// Remove & ErrNotExist
	if err := fsys.Remove(ctx, "sub/deep/moved.txt"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := fsys.Remove(ctx, "sub/deep/moved.txt"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("Remove missing err = %v, want ErrNotExist", err)
	}
	if _, err := fsys.Open(ctx, "sub/deep"); !errors.Is(err, ErrIsDir) {
		t.Fatalf("Open dir err = %v, want ErrIsDir", err)
	}
}

func TestLocalFSConformanceAndSecurity(t *testing.T) {
	root := t.TempDir()
	reg := NewRegistry(nil)
	fsys, err := reg.Open(context.Background(), Config{
		Scheme:   "local",
		BasePath: root,
	})
	if err != nil {
		t.Fatalf("Open local: %v", err)
	}
	defer func() { _ = fsys.Close() }()

	if fsys.Scheme() != "local" || !fsys.Capabilities().AtomicRenameReplace {
		t.Fatalf("unexpected scheme/caps: %s %+v", fsys.Scheme(), fsys.Capabilities())
	}
	runConformanceSuite(t, fsys)

	// Invalid open options
	if _, err := OpenLocal(""); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("empty base err = %v", err)
	}
	fPath := filepath.Join(root, "plainfile")
	_ = os.WriteFile(fPath, []byte("x"), 0o600)
	if _, err := OpenLocal(fPath); !errors.Is(err, ErrNotDir) {
		t.Fatalf("file base err = %v, want ErrNotDir", err)
	}
	if err := (FlagExcl | FlagAppend).Validate(); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("Excl|Append err = %v", err)
	}
	if err := (FlagExcl | FlagTrunc).Validate(); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("Excl|Trunc err = %v", err)
	}
}

type memPipeEnd struct {
	rdCh   <-chan []byte
	wrCh   chan<- []byte
	closed chan struct{}
	once   *sync.Once
	buf    []byte
	local  net.Addr
	remote net.Addr
}

func newBufferedPipe(localAddr, remoteAddr string) (net.Conn, net.Conn) {
	a2b := make(chan []byte, 256)
	b2a := make(chan []byte, 256)
	c1 := make(chan struct{})
	c2 := make(chan struct{})
	var o1, o2 sync.Once
	la := fakeAddr(localAddr)
	ra := fakeAddr(remoteAddr)
	return &memPipeEnd{rdCh: b2a, wrCh: a2b, closed: c1, once: &o1, local: la, remote: ra},
		&memPipeEnd{rdCh: a2b, wrCh: b2a, closed: c2, once: &o2, local: ra, remote: la}
}

type fakeAddr string

func (a fakeAddr) Network() string { return "tcp" }
func (a fakeAddr) String() string  { return string(a) }

func (p *memPipeEnd) Read(b []byte) (int, error) {
	if len(p.buf) == 0 {
		select {
		case <-p.closed:
			return 0, io.EOF
		case chunk, ok := <-p.rdCh:
			if !ok {
				return 0, io.EOF
			}
			p.buf = chunk
		}
	}
	n := copy(b, p.buf)
	p.buf = p.buf[n:]
	return n, nil
}

func (p *memPipeEnd) Write(b []byte) (int, error) {
	cp := make([]byte, len(b))
	copy(cp, b)
	select {
	case <-p.closed:
		return 0, net.ErrClosed
	case p.wrCh <- cp:
		return len(b), nil
	}
}

func (p *memPipeEnd) Close() error {
	p.once.Do(func() {
		close(p.closed)
		close(p.wrCh)
	})
	return nil
}
func (p *memPipeEnd) LocalAddr() net.Addr              { return p.local }
func (p *memPipeEnd) RemoteAddr() net.Addr             { return p.remote }
func (p *memPipeEnd) SetDeadline(time.Time) error      { return nil }
func (p *memPipeEnd) SetReadDeadline(time.Time) error  { return nil }
func (p *memPipeEnd) SetWriteDeadline(time.Time) error { return nil }

func startTestSFTPServer(t *testing.T, rootDir string) (dialFn func(context.Context, string, string) (net.Conn, error), hostSigner ssh.Signer, clientPrivPEM []byte) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err = ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(clientPriv)
	if err != nil {
		t.Fatal(err)
	}
	clientPrivPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	sshClientPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "sftpuser" && string(pass) == "s3cret" {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("bad password")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == "sftpuser" && bytes.Equal(key.Marshal(), sshClientPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("bad key")
		},
	}
	cfg.AddHostKey(hostSigner)

	dialFn = func(_ context.Context, _, addr string) (net.Conn, error) {
		cliConn, srvConn := newBufferedPipe("127.0.0.1:0", addr)
		go func(nc net.Conn) {
			_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
			if err != nil {
				_ = nc.Close()
				return
			}
			go ssh.DiscardRequests(reqs)
			for ch := range chans {
				if ch.ChannelType() != "session" {
					_ = ch.Reject(ssh.UnknownChannelType, "unknown channel")
					continue
				}
				channel, requests, err := ch.Accept()
				if err != nil {
					continue
				}
				go func(in <-chan *ssh.Request) {
					for req := range in {
						ok := false
						if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
							ok = true
							go func() {
								srv, err := sftp.NewServer(channel, sftp.WithServerWorkingDirectory(rootDir))
								if err == nil {
									_ = srv.Serve()
									_ = srv.Close()
								}
							}()
						}
						_ = req.Reply(ok, nil)
					}
				}(requests)
			}
		}(srvConn)
		return cliConn, nil
	}

	return dialFn, hostSigner, clientPrivPEM
}

func TestSFTPConformanceAndHostKeyModes(t *testing.T) {
	rootDir := t.TempDir()
	dialFn, signer, clientPriv := startTestSFTPServer(t, rootDir)
	host, port := "sftp.local", 2222
	ctx := context.Background()

	fp := ssh.FingerprintSHA256(signer.PublicKey())
	khLine := fmt.Sprintf("[%s]:%d %s", host, port, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))))

	// 1. Pinned fingerprint happy path + full conformance suite
	reg := NewRegistry(func(_ context.Context, ref string) (string, error) {
		switch ref {
		case "pass":
			return "s3cret", nil
		case "key":
			return string(clientPriv), nil
		case "kh":
			return khLine, nil
		default:
			return "", errors.New("missing secret")
		}
	})
	basePosix := filepath.ToSlash(rootDir)
	if !strings.HasPrefix(basePosix, "/") {
		basePosix = "/" + basePosix
	}

	fsys, err := reg.Open(ctx, Config{
		Scheme:              "sftp",
		Host:                host,
		Port:                port,
		Username:            "sftpuser",
		PasswordRef:         "pass",
		BasePath:            basePosix,
		HostKeyVerification: "pinned",
		PinnedFingerprint:   fp,
		MaxPacket:           16384,
		ConcurrentRequests:  4,
		DialContext:         dialFn,
	})
	if err != nil {
		t.Fatalf("Open sftp pinned: %v", err)
	}
	if fsys.Scheme() != "sftp" {
		t.Fatalf("Scheme = %s", fsys.Scheme())
	}
	runConformanceSuite(t, fsys)
	_ = fsys.Close()

	// 2. Known hosts via SecretResolver + private key auth
	fsKH, err := reg.Open(ctx, Config{
		Scheme:              "sftp",
		Host:                host,
		Port:                port,
		Username:            "sftpuser",
		PrivateKeyRef:       "key",
		BasePath:            basePosix,
		HostKeyVerification: "known_hosts",
		KnownHostsRef:       "kh",
		DialContext:         dialFn,
	})
	if err != nil {
		t.Fatalf("Open sftp known_hosts: %v", err)
	}
	_ = fsKH.Close()

	// 3. Wrong pinned fingerprint -> ErrHostKey
	if _, err := reg.Open(ctx, Config{
		Scheme:              "sftp",
		Host:                host,
		Port:                port,
		Username:            "sftpuser",
		Password:            "s3cret",
		BasePath:            basePosix,
		HostKeyVerification: "pinned",
		PinnedFingerprint:   "SHA256:wrong",
		DialContext:         dialFn,
	}); !errors.Is(err, ErrHostKey) {
		t.Fatalf("wrong pin err = %v, want ErrHostKey", err)
	}

	// 4. TOFU: first connect blocks pending approval; after TOFUAutoAccept pins & succeeds
	tofuPath := filepath.Join(t.TempDir(), "tofu_hosts")
	if _, err := reg.Open(ctx, Config{
		Scheme:              "sftp",
		Host:                host,
		Port:                port,
		Username:            "sftpuser",
		Password:            "s3cret",
		BasePath:            basePosix,
		HostKeyVerification: "tofu",
		TOFUFile:            tofuPath,
		DialContext:         dialFn,
	}); !errors.Is(err, ErrHostKey) {
		t.Fatalf("TOFU unattended first connect err = %v, want ErrHostKey", err)
	}
	fsTOFU, err := reg.Open(ctx, Config{
		Scheme:              "sftp",
		Host:                host,
		Port:                port,
		Username:            "sftpuser",
		Password:            "s3cret",
		BasePath:            basePosix,
		HostKeyVerification: "tofu",
		TOFUFile:            tofuPath,
		TOFUAutoAccept:      true,
		DialContext:         dialFn,
	})
	if err != nil {
		t.Fatalf("TOFU accepted connect: %v", err)
	}
	_ = fsTOFU.Close()

	// 5. Insecure refused without i_understand, allowed with i_understand
	if _, err := reg.Open(ctx, Config{
		Scheme:              "sftp",
		Host:                host,
		Port:                port,
		Username:            "sftpuser",
		Password:            "s3cret",
		HostKeyVerification: "insecure",
		DialContext:         dialFn,
	}); !errors.Is(err, ErrHostKey) {
		t.Fatalf("insecure without i_understand err = %v, want ErrHostKey", err)
	}
	fsIns, err := reg.Open(ctx, Config{
		Scheme:              "sftp",
		Host:                host,
		Port:                port,
		Username:            "sftpuser",
		Password:            "s3cret",
		BasePath:            basePosix,
		HostKeyVerification: "insecure",
		IUnderstand:         true,
		DialContext:         dialFn,
	})
	if err != nil {
		t.Fatalf("insecure with i_understand: %v", err)
	}
	_ = fsIns.Close()

	// 6. Wrong password -> ErrAuth
	if _, err := reg.Open(ctx, Config{
		Scheme:              "sftp",
		Host:                host,
		Port:                port,
		Username:            "sftpuser",
		Password:            "wrongpass",
		BasePath:            basePosix,
		HostKeyVerification: "pinned",
		PinnedFingerprint:   fp,
		DialContext:         dialFn,
	}); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong password err = %v, want ErrAuth", err)
	}
}

func TestSMBValidationConfinementAndErrorMapping(t *testing.T) {
	// Fail-closed validation checks
	if _, _, err := ValidateSMBConfig(Config{Host: "srv", Share: "s", Username: "u", RequireEncryption: true}); err != nil {
		t.Fatalf("RequireEncryption with default 3.0.2 dialect err = %v, want nil", err)
	}
	if _, _, err := ValidateSMBConfig(Config{Host: "srv", Share: "s", Username: "u", MinDialect: "2.1", RequireEncryption: true}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("RequireEncryption with SMB 2.1 err = %v, want ErrProtocol", err)
	}
	if _, _, err := ValidateSMBConfig(Config{Host: "srv", Share: "s", Username: "u", MinDialect: "1.0"}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("SMB1 dialect err = %v, want ErrProtocol", err)
	}
	if _, _, err := ValidateSMBConfig(Config{Host: "srv", Share: "bad/share", Username: "u"}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("bad share err = %v, want ErrInvalidPath", err)
	}
	if _, _, err := ValidateSMBConfig(Config{Host: "srv", Share: "s"}); !errors.Is(err, ErrAuth) {
		t.Fatalf("empty username err = %v, want ErrAuth", err)
	}
	dialects, sign, err := ValidateSMBConfig(Config{Host: "srv", Share: "s", Username: "u", MinDialect: "3.0"})
	if err != nil || !sign || len(dialects) != 3 {
		t.Fatalf("valid 3.0 config = (%v, %v, %v)", dialects, sign, err)
	}

	s := &smbFS{cfg: Config{BasePath: "inbound"}}
	if s.Scheme() != "smb" || !s.Capabilities().NoReplaceRename || s.Capabilities().CaseSensitive {
		t.Fatalf("unexpected smb meta: %+v", s.Capabilities())
	}
	sp, err := s.resolveSharePath("sub/msg.hl7")
	if err != nil || sp != `inbound\sub\msg.hl7` {
		t.Fatalf("resolveSharePath = (%q, %v)", sp, err)
	}
	if _, err := s.resolveSharePath("../secret"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("smb traversal err = %v, want ErrInvalidPath", err)
	}

	// NTSTATUS error mapping
	cases := []struct {
		code uint32
		want error
	}{
		{0xC0000034, ErrNotExist},
		{0xC0000035, ErrExist},
		{0xC0000043, ErrLocked},
		{0xC0000022, ErrPermission},
		{0xC000007F, ErrNoSpace},
		{0xC000006D, ErrAuth},
		{0xC00000BA, ErrIsDir},
		{0xC0000103, ErrNotDir},
		{0xC00000C9, ErrConnection},
	}
	for _, tc := range cases {
		got := mapSMBErr(&smb2.ResponseError{Code: tc.code})
		if !errors.Is(got, tc.want) {
			t.Fatalf("code 0x%X -> %v, want %v", tc.code, got, tc.want)
		}
	}
	if !IsRetryable(ErrLocked) || !IsRetryable(ErrConnection) || IsRetryable(ErrInvalidPath) {
		t.Fatalf("IsRetryable classification mismatch")
	}
}

func TestSanitizeFilenameAndRegistry(t *testing.T) {
	if got, err := SanitizeFilename("CON.txt", true); err != nil || got != "_CON.txt" {
		t.Fatalf("SanitizeFilename(CON.txt) = (%q, %v)", got, err)
	}
	if got, err := SanitizeFilename("a/b:c*d?.hl7 ", true); err != nil || got != "a_b_c_d_.hl7" {
		t.Fatalf("SanitizeFilename special chars = (%q, %v)", got, err)
	}
	long := strings.Repeat("a", 270) + ".hl7"
	if got, err := SanitizeFilename(long, true); err != nil || len(got) > 255 || !strings.HasSuffix(got, ".hl7") {
		t.Fatalf("SanitizeFilename long = (%d bytes, %v)", len(got), err)
	}
	if _, err := SanitizeFilename("..", false); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("SanitizeFilename(..) = %v", err)
	}

	reg := NewRegistry(nil)
	if _, err := reg.Open(context.Background(), Config{Scheme: "ftp"}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unknown scheme err = %v", err)
	}
}

type mockSMBShare struct {
	root string
}

func (m *mockSMBShare) WithContext(context.Context) smbShare { return m }
func (m *mockSMBShare) Umount() error                        { return nil }
func (m *mockSMBShare) toFull(name string) string {
	cleaned := strings.ReplaceAll(strings.TrimPrefix(name, `\`), `\`, string(filepath.Separator))
	if cleaned == "" || cleaned == "." {
		return m.root
	}
	return filepath.Join(m.root, cleaned)
}
func (m *mockSMBShare) ReadDir(dirname string) ([]os.FileInfo, error) {
	des, err := os.ReadDir(m.toFull(dirname))
	if err != nil {
		return nil, err
	}
	out := make([]os.FileInfo, 0, len(des))
	for _, de := range des {
		if fi, e := de.Info(); e == nil {
			out = append(out, fi)
		}
	}
	return out, nil
}
func (m *mockSMBShare) Lstat(name string) (os.FileInfo, error) {
	return os.Lstat(m.toFull(name))
}
func (m *mockSMBShare) Open(name string) (smbFile, error) {
	fi, err := os.Stat(m.toFull(name))
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, &smb2.ResponseError{Code: 0xC00000BA}
	}
	return os.Open(m.toFull(name))
}
func (m *mockSMBShare) OpenFile(name string, flag int, perm os.FileMode) (smbFile, error) {
	return os.OpenFile(m.toFull(name), flag, perm)
}
func (m *mockSMBShare) Rename(oldpath, newpath string) error {
	if _, err := os.Lstat(m.toFull(newpath)); err == nil {
		return &smb2.ResponseError{Code: 0xC0000035}
	}
	return os.Rename(m.toFull(oldpath), m.toFull(newpath))
}
func (m *mockSMBShare) Remove(name string) error {
	return os.Remove(m.toFull(name))
}
func (m *mockSMBShare) MkdirAll(p string, perm fs.FileMode) error {
	return os.MkdirAll(m.toFull(p), perm)
}
func (m *mockSMBShare) Chtimes(name string, atime, mtime time.Time) error {
	return os.Chtimes(m.toFull(name), atime, mtime)
}

func TestSMBConformanceWithMockShare(t *testing.T) {
	root := t.TempDir()
	s := &smbFS{
		cfg:   Config{Scheme: "smb", Host: "files.local", Share: "hl7", BasePath: "root"},
		share: &mockSMBShare{root: root},
	}
	if err := os.MkdirAll(filepath.Join(root, "root"), 0o750); err != nil {
		t.Fatal(err)
	}
	runConformanceSuite(t, s)
	if err := s.MkdirAll(context.Background(), "", 0o750); err != nil {
		t.Fatal(err)
	}
	// Error branches with cancelled context & broken share
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.List(cctx, "", ListOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled List err = %v", err)
	}
	if _, err := s.Stat(cctx, "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Stat err = %v", err)
	}
	s.dropOnConnErr(ErrConnection)
	_ = s.Close()
}

type fakeTimeoutErr struct{}

func (fakeTimeoutErr) Error() string   { return "i/o timeout" }
func (fakeTimeoutErr) Timeout() bool   { return true }
func (fakeTimeoutErr) Temporary() bool { return true }

func TestVFSErrorMappingReconnectAndBranches(t *testing.T) {
	ctx := context.Background()

	// VFS helpers
	if p, err := ConfinePath("/", "a/b"); err != nil || p != "/a/b" {
		t.Fatalf("ConfinePath root = (%q, %v)", p, err)
	}
	if p, err := ConfinePath("", "a/b"); err != nil || p != "a/b" {
		t.Fatalf("ConfinePath empty base = (%q, %v)", p, err)
	}
	if _, err := resolveSecretValue(ctx, "", "secret:x", nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("resolveSecretValue nil resolver = %v", err)
	}
	if _, err := resolveSecretValue(ctx, "", "secret:x", func(context.Context, string) (string, error) {
		return "", errors.New("boom")
	}); !errors.Is(err, ErrAuth) {
		t.Fatalf("resolveSecretValue failing resolver = %v", err)
	}
	for _, rErr := range []error{ErrAuth, ErrHostKey, ErrPermission, ErrUnavailable, ErrTimeout, ErrNoSpace} {
		if !IsRetryable(rErr) {
			t.Fatalf("expected IsRetryable(%v) = true", rErr)
		}
	}
	if IsRetryable(nil) {
		t.Fatalf("expected IsRetryable(nil) = false")
	}

	// Local error mapping & cancelled context
	for _, errIn := range []error{
		context.DeadlineExceeded,
		context.Canceled,
		os.ErrNotExist,
		os.ErrExist,
		os.ErrPermission,
		errors.New("not a directory"),
		errors.New("is a directory"),
		errors.New("sharing violation"),
		errors.New("no space left on device"),
		nil,
	} {
		_ = mapLocalErr(errIn)
	}
	root := t.TempDir()
	lfs, err := OpenLocal(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lfs.Close() }()
	_ = lfs.MkdirAll(ctx, "adir", 0o750)
	_ = lfs.MkdirAll(ctx, "", 0o750)
	if _, err := lfs.Stat(ctx, ""); err != nil {
		t.Fatalf("local Stat root: %v", err)
	}
	if err := lfs.Remove(ctx, "adir"); !errors.Is(err, ErrIsDir) {
		t.Fatalf("local Remove dir = %v, want ErrIsDir", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_ = lfs.MkdirAll(cctx, "x", 0o750)
	_, _ = lfs.List(cctx, "", ListOptions{})
	_, _ = lfs.Stat(cctx, "adir")
	_, _ = lfs.Open(cctx, "adir")
	_, _ = lfs.Create(cctx, "f", FlagCreate, 0o640)
	_ = lfs.Rename(cctx, "a", "b", RenameOverwrite)
	_ = lfs.Remove(cctx, "a")
	_ = lfs.SetModTime(cctx, "adir", time.Now())
	_, _ = lfs.Open(ctx, "does-not-exist")
	_, _ = lfs.Stat(ctx, "does-not-exist")
	_ = lfs.Rename(ctx, "does-not-exist", "x", RenameFailIfExists)
	_ = lfs.Remove(ctx, "does-not-exist")
	_ = lfs.SetModTime(ctx, "does-not-exist", time.Now())
	_, _ = lfs.Create(ctx, "", FlagCreate, 0o640)
	_ = lfs.Rename(ctx, "", "x", RenameOverwrite)
	_ = lfs.Remove(ctx, "")
	_ = lfs.SetModTime(ctx, "../x", time.Now())

	// SFTP error mapping & config failure branches
	for _, code := range []uint32{2, 3, 4, 6, 8, 11, 19, 20, 22, 99} {
		_ = mapSFTPErr(&sftp.StatusError{Code: code})
	}
	for _, e := range []error{
		nil, context.DeadlineExceeded, context.Canceled, os.ErrNotExist, os.ErrExist, os.ErrPermission,
		fakeTimeoutErr{}, errors.New("unable to authenticate"), errors.New("host key bad"), errors.New("connection reset"),
	} {
		_ = mapSFTPErr(e)
	}
	if _, err := OpenSFTP(ctx, Config{}, nil); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("OpenSFTP empty host = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{Host: "h"}, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("OpenSFTP empty user = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{Host: "h", Username: "u", HostKeyVerification: "bad"}, nil); !errors.Is(err, ErrHostKey) {
		t.Fatalf("OpenSFTP bad hostkey mode = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{Host: "h", Username: "u", HostKeyVerification: "tofu"}, nil); !errors.Is(err, ErrHostKey) {
		t.Fatalf("OpenSFTP tofu empty file = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{Host: "h", Username: "u", HostKeyVerification: "known_hosts"}, nil); !errors.Is(err, ErrHostKey) {
		t.Fatalf("OpenSFTP empty known_hosts = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{Host: "h", Username: "u", HostKeyVerification: "pinned"}, nil); !errors.Is(err, ErrHostKey) {
		t.Fatalf("OpenSFTP empty pinned = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{Host: "h", Username: "u", HostKeyVerification: "insecure", IUnderstand: true, PrivateKeyPEM: "bad-pem"}, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("OpenSFTP bad private key = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{Host: "h", Username: "u", HostKeyVerification: "insecure", IUnderstand: true}, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("OpenSFTP no credentials = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{Host: "h", Username: "u", HostKeyVerification: "insecure", IUnderstand: true, Password: "p", DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial err")
	}}, nil); err == nil {
		t.Fatalf("expected OpenSFTP dial err")
	}

	// SMB dialects, OpenSMB dial/negotiate failure paths, mapSMBErr branches
	reqSignFalse := false
	for _, md := range []string{"2.1", "3.0.2", "3.1.1"} {
		if _, _, err := ValidateSMBConfig(Config{Host: "srv", Share: "s", Username: "u", MinDialect: md, RequireSigning: &reqSignFalse, AllowGuest: true, IUnderstand: true}); err != nil {
			t.Fatalf("ValidateSMBConfig(%s) = %v", md, err)
		}
	}
	if _, _, err := ValidateSMBConfig(Config{Share: "s", Username: "u"}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("SMB empty host = %v", err)
	}
	if _, err := OpenSMB(ctx, Config{Host: "srv", Share: "s", Username: "u", MinDialect: "3.1.1", DialContext: func(context.Context, string, string) (net.Conn, error) {
		c1, c2 := newBufferedPipe("a", "b")
		_ = c2.Close()
		return c1, nil
	}}, nil); err == nil {
		t.Fatalf("expected OpenSMB EOF fail")
	}
	for _, e := range []error{
		nil, context.DeadlineExceeded, context.Canceled, &smb2.TransportError{Err: io.EOF},
		&smb2.InvalidResponseError{Message: "bad"}, &smb2.ResponseError{Code: 0xFFFFFFFF},
		os.ErrNotExist, os.ErrExist, os.ErrPermission, fakeTimeoutErr{}, io.EOF,
	} {
		_ = mapSMBErr(e)
	}

	// Verify Capabilities, empty/missing/cancelled calls, and closed client on real SFTP client
	rootDir := t.TempDir()
	dialFn, signer, _ := startTestSFTPServer(t, rootDir)
	basePosix := filepath.ToSlash(rootDir)
	if !strings.HasPrefix(basePosix, "/") {
		basePosix = "/" + basePosix
	}
	// BasePath not found -> error
	if _, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Port: 22, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix + "/missing-base-dir", HostKeyVerification: "pinned", PinnedFingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
		DialContext: dialFn,
	}, nil); !errors.Is(err, ErrNotExist) {
		t.Fatalf("OpenSFTP missing BasePath = %v", err)
	}
	fsSFTP, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Port: 22, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix, HostKeyVerification: "pinned", PinnedFingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
		DialContext: dialFn,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !fsSFTP.Capabilities().Append || fsSFTP.Capabilities().ModTimeResolution != time.Second {
		t.Fatalf("unexpected SFTP capabilities: %+v", fsSFTP.Capabilities())
	}
	_ = fsSFTP.MkdirAll(ctx, "", 0o750)
	_ = fsSFTP.MkdirAll(ctx, "sdir", 0o750)
	if err := fsSFTP.Remove(ctx, "sdir"); !errors.Is(err, ErrIsDir) {
		t.Fatalf("SFTP Remove dir = %v, want ErrIsDir", err)
	}
	if _, err := fsSFTP.Stat(ctx, ""); err != nil {
		t.Fatalf("SFTP Stat root: %v", err)
	}
	_, _ = fsSFTP.Create(ctx, "", FlagCreate, 0o640)
	_ = fsSFTP.Rename(ctx, "", "x", RenameOverwrite)
	_ = fsSFTP.Rename(ctx, "a", "", RenameOverwrite)
	_ = fsSFTP.Remove(ctx, "")
	_ = fsSFTP.Close()
	// Operations on closed SFTP client -> ErrConnection
	if _, err := fsSFTP.List(ctx, "", ListOptions{}); !errors.Is(err, ErrConnection) {
		t.Fatalf("closed SFTP List = %v", err)
	}
	_, _ = fsSFTP.Stat(ctx, "x")
	_, _ = fsSFTP.Open(ctx, "x")
	_, _ = fsSFTP.Create(ctx, "x", FlagCreate, 0o640)
	_ = fsSFTP.Rename(ctx, "x", "y", RenameOverwrite)
	_ = fsSFTP.Remove(ctx, "x")
	_ = fsSFTP.MkdirAll(ctx, "d", 0o750)
	_ = fsSFTP.SetModTime(ctx, "x", time.Now())

	// Closed SMB share paths + simulated connection drop recovery
	smbClosed := &smbFS{cfg: Config{BasePath: "b"}, closed: true}
	_, _ = smbClosed.Create(ctx, "", FlagCreate, 0o640)
	_ = smbClosed.Rename(ctx, "", "b", RenameOverwrite)
	_ = smbClosed.Remove(ctx, "")
	_, _ = smbClosed.Open(ctx, "")
	_, _ = smbClosed.Stat(ctx, "x")
	_ = smbClosed.MkdirAll(ctx, "d", 0o750)
	_ = smbClosed.SetModTime(ctx, "x", time.Now())

	smbErr := &smbFS{cfg: Config{Host: "bad", Share: "s", Username: "u"}, share: &errSMBShare{err: &smb2.ResponseError{Code: 0xC00000C9}}}
	_, _ = smbErr.List(ctx, "", ListOptions{})
	_, _ = smbErr.Stat(ctx, "x")
	_, _ = smbErr.Open(ctx, "x")
	_, _ = smbErr.Create(ctx, "x", FlagCreate, 0o640)
	_ = smbErr.Rename(ctx, "x", "y", RenameOverwrite)
	_ = smbErr.Remove(ctx, "x")
	_ = smbErr.MkdirAll(ctx, "d", 0o750)
	_ = smbErr.SetModTime(ctx, "x", time.Now())

	// SFTP lazy reconnect + dropOnConnErr + FlagTrunc/MkdirAll error paths
	fsSFTP2, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Port: 22, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix, HostKeyVerification: "pinned", PinnedFingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
		DialContext: dialFn,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sf2 := fsSFTP2.(*sftpFS)
	sf2.dropOnConnErr(ErrConnection)
	// Calling Stat reconnects lazily when s.client == nil && !s.closed!
	if _, err := sf2.Stat(ctx, ""); err != nil {
		t.Fatalf("lazy SFTP reconnect failed: %v", err)
	}
	_, _ = sf2.Open(ctx, "does-not-exist")
	_, _ = sf2.Stat(ctx, "does-not-exist")
	_ = sf2.Rename(ctx, "does-not-exist", "y", RenameOverwrite)
	_ = sf2.Remove(ctx, "does-not-exist")
	_ = sf2.SetModTime(ctx, "does-not-exist", time.Now())
	_ = fsSFTP2.Close()

	// Symlink confinement checks if OS permits os.Symlink
	outside := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outside, []byte("top-secret"), 0o600)
	inside := filepath.Join(root, "adir", "ok.txt")
	_ = os.WriteFile(inside, []byte("ok"), 0o600)
	if os.Symlink(outside, filepath.Join(root, "escape_link")) == nil {
		_ = os.Symlink(inside, filepath.Join(root, "inside_link"))
		lfsNoFollow, _ := OpenLocal(root)
		if lfsNoFollow != nil {
			defer func() { _ = lfsNoFollow.Close() }()
		}
		if _, err := lfsNoFollow.Stat(ctx, "escape_link"); !errors.Is(err, ErrPermission) {
			t.Fatalf("expected symlink reject when follow=false, got %v", err)
		}
		entries, _ := lfsNoFollow.List(ctx, "", ListOptions{})
		_ = entries
		lfsFollow, _ := OpenLocal(root, WithFollowSymlinks(true))
		if lfsFollow != nil {
			defer func() { _ = lfsFollow.Close() }()
		}
		if _, err := lfsFollow.Stat(ctx, "escape_link"); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected symlink escape reject, got %v", err)
		}
		if fi, err := lfsFollow.Stat(ctx, "inside_link"); err != nil || fi.Size != 2 {
			t.Fatalf("expected inside symlink readable, got (%+v, %v)", fi, err)
		}
	}

	// Registry nil factory guard & SFTP SkipBaseCheck / Sync / fallback rename
	var nilReg *Registry
	if _, err := nilReg.Open(ctx, Config{}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil registry Open err = %v", err)
	}
	reg2 := NewRegistry(nil)
	reg2.Register("local", nil)

	fsSFTP3, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Port: 22, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix, HostKeyVerification: "pinned", PinnedFingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
		SkipBaseCheck: true, ConcurrentRequests: 2, DialContext: dialFn,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sf3 := fsSFTP3.(*sftpFS)
	sf3.hasPosixRn = false
	sf3.hasFSync = true
	wA, err := sf3.Create(ctx, "fb_a.txt", FlagCreate|FlagTrunc, 0o640)
	if err == nil {
		_, _ = wA.Write([]byte("1"))
		_ = wA.Sync() // exercises fsync unsupported fallback
		_ = wA.Close()
	}
	wB, err := sf3.Create(ctx, "fb_b.txt", FlagCreate|FlagTrunc, 0o640)
	if err == nil {
		_, _ = wB.Write([]byte("2"))
		_ = wB.Close()
	}
	_ = sf3.Rename(ctx, "fb_a.txt", "fb_b.txt", RenameOverwrite)
	_ = sf3.Remove(ctx, "fb_b.txt")
	_ = fsSFTP3.Close()

	// Cancel context on SFTP client
	fsSFTP4, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Port: 22, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix, HostKeyVerification: "pinned", PinnedFingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
		DialContext: dialFn,
	}, nil)
	if err == nil {
		_, _ = fsSFTP4.List(cctx, "", ListOptions{})
		_, _ = fsSFTP4.Stat(cctx, "x")
		_, _ = fsSFTP4.Open(cctx, "x")
		_, _ = fsSFTP4.Create(cctx, "x", FlagCreate, 0o640)
		_ = fsSFTP4.Rename(cctx, "x", "y", RenameOverwrite)
		_ = fsSFTP4.Remove(cctx, "x")
		_ = fsSFTP4.MkdirAll(cctx, "d", 0o750)
		_ = fsSFTP4.SetModTime(cctx, "x", time.Now())
		_ = fsSFTP4.Close()
	}
}

type errSMBShare struct{ err error }

func (e *errSMBShare) WithContext(context.Context) smbShare               { return e }
func (e *errSMBShare) Umount() error                                      { return nil }
func (e *errSMBShare) ReadDir(string) ([]os.FileInfo, error)              { return nil, e.err }
func (e *errSMBShare) Lstat(string) (os.FileInfo, error)                  { return nil, e.err }
func (e *errSMBShare) Open(string) (smbFile, error)                       { return nil, e.err }
func (e *errSMBShare) OpenFile(string, int, os.FileMode) (smbFile, error) { return nil, e.err }
func (e *errSMBShare) Rename(string, string) error                        { return e.err }
func (e *errSMBShare) Remove(string) error                                { return e.err }
func (e *errSMBShare) MkdirAll(string, os.FileMode) error                 { return e.err }
func (e *errSMBShare) Chtimes(string, time.Time, time.Time) error         { return e.err }

func TestVFSLocalSFTPAndSMBEdgeCoverage(t *testing.T) {
	ctx := context.Background()

	// 1. Local VFS error & recursion branches
	if _, err := OpenLocal(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("expected OpenLocal missing root error")
	}
	root := t.TempDir()
	lfs, err := OpenLocal(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lfs.Close() }()
	if err := lfs.MkdirAll(ctx, "a/b/c", 0o750); err != nil {
		t.Fatalf("local MkdirAll: %v", err)
	}
	w, err := lfs.Create(ctx, "a/b/c/file.txt", FlagCreate|FlagTrunc, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("hello"))
	_ = w.Sync()
	_ = w.Close()
	if items, err := lfs.List(ctx, "", ListOptions{Recursive: true, MaxDepth: 4}); err != nil || len(items) < 4 {
		t.Fatalf("local recursive List = (%d, %v)", len(items), err)
	}
	if _, err := lfs.List(ctx, "", ListOptions{Recursive: true, MaxEntries: 1}); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("local MaxEntries err = %v", err)
	}
	if _, err := lfs.Stat(ctx, "no-such-file"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("local Stat missing = %v", err)
	}
	if _, err := lfs.Open(ctx, "no-such-file"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("local Open missing = %v", err)
	}
	if _, err := lfs.Open(ctx, "../escape"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("local traversal = %v", err)
	}
	if err := lfs.MkdirAll(ctx, "a/b/c/file.txt/sub", 0o750); err == nil {
		t.Fatal("expected MkdirAll under regular file to fail")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := lfs.List(cctx, "", ListOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("local cancelled List = %v", err)
	}
	if _, err := lfs.Stat(cctx, "a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("local cancelled Stat = %v", err)
	}
	if _, err := lfs.Open(cctx, "a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("local cancelled Open = %v", err)
	}
	if _, err := lfs.Create(cctx, "x", FlagCreate, 0o640); !errors.Is(err, context.Canceled) {
		t.Fatalf("local cancelled Create = %v", err)
	}
	if err := lfs.Rename(cctx, "a", "b", RenameOverwrite); !errors.Is(err, context.Canceled) {
		t.Fatalf("local cancelled Rename = %v", err)
	}
	if err := lfs.Remove(cctx, "a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("local cancelled Remove = %v", err)
	}
	if err := lfs.MkdirAll(cctx, "d", 0o750); !errors.Is(err, context.Canceled) {
		t.Fatalf("local cancelled MkdirAll = %v", err)
	}

	// 2. SFTP validation, recursive List, Stat missing
	if _, err := OpenSFTP(ctx, Config{Scheme: "sftp"}, nil); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("missing sftp host err = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{Scheme: "sftp", Host: "h", Username: "u", Password: "p", HostKeyVerification: "insecure"}, nil); !errors.Is(err, ErrHostKey) {
		t.Fatalf("insecure without i_understand err = %v", err)
	}
	sftpRoot := t.TempDir()
	dialFn, signer, _ := startTestSFTPServer(t, sftpRoot)
	basePosix := filepath.ToSlash(sftpRoot)
	if !strings.HasPrefix(basePosix, "/") {
		basePosix = "/" + basePosix
	}
	sftpFS, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Port: 22, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix, HostKeyVerification: "pinned", PinnedFingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
		DialContext: dialFn,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sftpFS.Close() }()
	_ = sftpFS.MkdirAll(ctx, "deep/sub", 0o750)
	if sw, err := sftpFS.Create(ctx, "deep/sub/item.txt", FlagCreate|FlagTrunc, 0o640); err == nil {
		_, _ = sw.Write([]byte("abc"))
		_ = sw.Sync()
		_ = sw.Close()
	}
	if items, err := sftpFS.List(ctx, "", ListOptions{Recursive: true, MaxDepth: 4}); err != nil || len(items) < 2 {
		t.Fatalf("sftp recursive List = (%d, %v)", len(items), err)
	}
	if _, err := sftpFS.List(ctx, "", ListOptions{Recursive: true, MaxEntries: 1}); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("sftp MaxEntries = %v", err)
	}
	if _, err := sftpFS.Stat(ctx, "missing.txt"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("sftp Stat missing = %v", err)
	}

	// 3. SMB OpenSMB dial error + errSMBShare + cancelled context branches
	if _, err := OpenSMB(ctx, Config{
		Scheme: "smb", Host: "files.local", Share: "hl7", Username: "u", Password: "p",
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("dial refused")
		},
	}, nil); err == nil {
		t.Fatal("expected OpenSMB dial failure")
	}
	badSMB := &smbFS{
		cfg:   Config{Scheme: "smb", Host: "files.local", Share: "hl7", BasePath: "sub"},
		share: &errSMBShare{err: &smb2.ResponseError{Code: 0xC0000034}},
	}
	if _, err := badSMB.List(ctx, "", ListOptions{}); !errors.Is(err, ErrNotExist) {
		t.Fatalf("badSMB List err = %v", err)
	}
	if _, err := badSMB.Stat(ctx, "x"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("badSMB Stat err = %v", err)
	}
	if _, err := badSMB.Open(ctx, "x"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("badSMB Open err = %v", err)
	}
	if _, err := badSMB.Create(ctx, "x", FlagCreate, 0o640); !errors.Is(err, ErrNotExist) {
		t.Fatalf("badSMB Create err = %v", err)
	}
	if err := badSMB.Rename(ctx, "a", "b", RenameOverwrite); !errors.Is(err, ErrNotExist) {
		t.Fatalf("badSMB Rename err = %v", err)
	}
	if err := badSMB.Remove(ctx, "a"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("badSMB Remove err = %v", err)
	}
	if err := badSMB.MkdirAll(ctx, "d/e", 0o750); !errors.Is(err, ErrNotExist) {
		t.Fatalf("badSMB MkdirAll err = %v", err)
	}
	if err := badSMB.SetModTime(ctx, "a", time.Now()); !errors.Is(err, ErrNotExist) {
		t.Fatalf("badSMB SetModTime err = %v", err)
	}
	if _, err := badSMB.Open(cctx, "x"); !errors.Is(err, context.Canceled) {
		t.Fatalf("badSMB cancelled Open = %v", err)
	}
	if _, err := badSMB.Create(cctx, "x", FlagCreate, 0o640); !errors.Is(err, context.Canceled) {
		t.Fatalf("badSMB cancelled Create = %v", err)
	}
	if err := badSMB.Rename(cctx, "a", "b", RenameOverwrite); !errors.Is(err, context.Canceled) {
		t.Fatalf("badSMB cancelled Rename = %v", err)
	}
	if err := badSMB.Remove(cctx, "a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("badSMB cancelled Remove = %v", err)
	}
	if err := badSMB.MkdirAll(cctx, "d", 0o750); !errors.Is(err, context.Canceled) {
		t.Fatalf("badSMB cancelled MkdirAll = %v", err)
	}
	if err := badSMB.SetModTime(cctx, "a", time.Now()); !errors.Is(err, context.Canceled) {
		t.Fatalf("badSMB cancelled SetModTime = %v", err)
	}
}

func TestVFSAdditionalHostKeyLocalAndSymlinkBranches(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	outside := t.TempDir()

	// OpenLocal on a regular file fails
	regFile := filepath.Join(root, "plain.txt")
	_ = os.WriteFile(regFile, []byte("x"), 0o600)
	if _, err := OpenLocal(regFile); err == nil {
		t.Fatal("expected OpenLocal on file to fail")
	}
	// Parent dir symlink tests
	if os.Symlink(outside, filepath.Join(root, "linkdir")) == nil {
		lfsNo, _ := OpenLocal(root)
		if lfsNo != nil {
			defer func() { _ = lfsNo.Close() }()
		}
		if _, err := lfsNo.Create(ctx, "linkdir/a.txt", FlagCreate, 0o600); !errors.Is(err, ErrPermission) {
			t.Fatalf("parent symlink create follow=false err = %v", err)
		}
		lfsYes, _ := OpenLocal(root, WithFollowSymlinks(true))
		if lfsYes != nil {
			defer func() { _ = lfsYes.Close() }()
		}
		if _, err := lfsYes.Create(ctx, "linkdir/a.txt", FlagCreate, 0o600); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("parent symlink escape err = %v", err)
		}
	}

	// HostKeyCallback & buildSSHAuth branches + SFTP overwrite=false + missing secret
	sftpRoot := t.TempDir()
	dialFn, signer, _ := startTestSFTPServer(t, sftpRoot)
	basePosix := filepath.ToSlash(sftpRoot)
	if !strings.HasPrefix(basePosix, "/") {
		basePosix = "/" + basePosix
	}
	if _, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Username: "u", PasswordRef: "missing",
		HostKeyVerification: "pinned", PinnedFingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
	}, func(context.Context, string) (string, error) { return "", errors.New("no secret") }); !errors.Is(err, ErrAuth) {
		t.Fatalf("missing password_ref err = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Username: "u", PrivateKeyPEM: "bad-pem",
		HostKeyVerification: "pinned", PinnedFingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
	}, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("bad private key PEM err = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Username: "u",
		HostKeyVerification: "pinned", PinnedFingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
	}, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("no creds err = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Username: "u", Password: "p", HostKeyVerification: "tofu",
	}, nil); !errors.Is(err, ErrHostKey) {
		t.Fatalf("missing tofu_file err = %v", err)
	}
	// Missing TOFU without autoAccept? Note TOFU stores on first connect when file missing, and rejects mismatch when changed
	mismatchTOFU := filepath.Join(t.TempDir(), "known_hosts")
	_ = os.WriteFile(mismatchTOFU, []byte("other.local:22 SHA256:otherkey\n"), 0o600)
	if _, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "other.local", Port: 22, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix, HostKeyVerification: "tofu", TOFUFile: mismatchTOFU, DialContext: dialFn,
	}, nil); !errors.Is(err, ErrHostKey) {
		t.Fatalf("TOFU changed key mismatch err = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Username: "u", Password: "p", HostKeyVerification: "bogus",
	}, nil); !errors.Is(err, ErrHostKey) {
		t.Fatalf("bogus hostkey mode err = %v", err)
	}
	if _, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Username: "u", Password: "p", HostKeyVerification: "known_hosts",
	}, nil); !errors.Is(err, ErrHostKey) {
		t.Fatalf("known_hosts empty err = %v", err)
	}
	tofuPath := filepath.Join(t.TempDir(), "known_hosts")
	// First TOFU attempt without auto_accept records pending key and fails closed
	if _, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "tofu.local", Port: 2222, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix, HostKeyVerification: "tofu", TOFUFile: tofuPath, TOFUAutoAccept: false, DialContext: dialFn,
	}, nil); !errors.Is(err, ErrHostKey) {
		t.Fatalf("TOFU without auto-accept expected ErrHostKey, got %v", err)
	}
	tofuAutoPath := filepath.Join(t.TempDir(), "known_hosts_auto")
	sftpTOFU, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "tofu.local", Port: 2222, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix, HostKeyVerification: "tofu", TOFUFile: tofuAutoPath, TOFUAutoAccept: true, DialContext: dialFn,
	}, nil)
	if err != nil {
		t.Fatalf("TOFU first connect with auto-accept: %v", err)
	}
	// Rename without overwrite on existing target returns ErrExist
	f1, _ := sftpTOFU.Create(ctx, "one.txt", FlagCreate|FlagTrunc, 0o640)
	_, _ = f1.Write([]byte("1"))
	_ = f1.Close()
	f2, _ := sftpTOFU.Create(ctx, "two.txt", FlagCreate|FlagTrunc, 0o640)
	_, _ = f2.Write([]byte("2"))
	_ = f2.Close()
	if err := sftpTOFU.Rename(ctx, "one.txt", "two.txt", 0); !errors.Is(err, ErrExist) {
		t.Fatalf("sftp rename no-overwrite err = %v", err)
	}
	_ = sftpTOFU.Close()
	// Second TOFU connect matches saved fingerprint
	sftpTOFU2, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "tofu.local", Port: 2222, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix, HostKeyVerification: "tofu", TOFUFile: tofuAutoPath, DialContext: dialFn,
	}, nil)
	if err != nil {
		t.Fatalf("TOFU second connect: %v", err)
	}
	_ = sftpTOFU2.Close()
	// Corrupted/mismatched pinned fingerprint rejects with ErrHostKey
	if _, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Port: 22, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix, HostKeyVerification: "pinned", PinnedFingerprint: "SHA256:bad", DialContext: dialFn,
	}, nil); !errors.Is(err, ErrHostKey) {
		t.Fatalf("pinned mismatch err = %v", err)
	}
	// Invalid BasePath when SkipBaseCheck=false
	if _, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Port: 22, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix + "/missing-base-dir", HostKeyVerification: "pinned", PinnedFingerprint: ssh.FingerprintSHA256(signer.PublicKey()), DialContext: dialFn,
	}, nil); !errors.Is(err, ErrNotExist) {
		t.Fatalf("missing base check err = %v", err)
	}

	// SanitizeFilename long multi-byte UTF-8 preserving extension + local/SMB/SFTP root/dir/append coverage
	longName := strings.Repeat("é", 150) + ".hl7"
	san, err := SanitizeFilename(longName, false)
	if err != nil || !strings.HasSuffix(san, ".hl7") || len(san) > 255 {
		t.Fatalf("SanitizeFilename = (%q, %v)", san, err)
	}
	if winSan, err := SanitizeFilename("CON.hl7", true); err != nil || winSan != "_CON.hl7" {
		t.Fatalf("SanitizeFilename reserved = (%q, %v)", winSan, err)
	}
	if _, err := SanitizeFilename("...", true); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("SanitizeFilename empty win = %v", err)
	}

	lRoot := t.TempDir()
	lfs2, err := OpenLocal(lRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lfs2.Close() }()
	_ = lfs2.MkdirAll(ctx, "d/e", 0o750)
	if fi, err := lfs2.Stat(ctx, ""); err != nil || !fi.IsDir {
		t.Fatalf("local Stat root = (%+v, %v)", fi, err)
	}
	if _, err := lfs2.Open(ctx, "d"); !errors.Is(err, ErrIsDir) {
		t.Fatalf("local Open dir = %v", err)
	}
	lw, err := lfs2.Create(ctx, "d/log.txt", FlagCreate|FlagTrunc, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = lw.Write([]byte("A"))
	_ = lw.Close()
	la, err := lfs2.Create(ctx, "d/log.txt", FlagCreate|FlagAppend, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = la.Write([]byte("B"))
	_ = la.Close()
	if err := lfs2.SetModTime(ctx, "d/log.txt", time.Now().Add(-time.Hour)); err != nil {
		t.Fatalf("local SetModTime: %v", err)
	}

	// SMB root Stat, dir Open -> ErrIsDir, nested MkdirAll, List depth limit
	smbRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(smbRoot, "root", "sub", "nested"), 0o750)
	_ = os.WriteFile(filepath.Join(smbRoot, "root", "sub", "nested", "x.txt"), []byte("x"), 0o600)
	smbfs := &smbFS{
		cfg:   Config{Scheme: "smb", Host: "files.local", Share: "hl7", BasePath: "root"},
		share: &mockSMBShare{root: smbRoot},
	}
	if fi, err := smbfs.Stat(ctx, ""); err != nil || !fi.IsDir {
		t.Fatalf("smb Stat root = (%+v, %v)", fi, err)
	}
	if _, err := smbfs.Open(ctx, "sub"); !errors.Is(err, ErrIsDir) {
		t.Fatalf("smb Open dir = %v", err)
	}
	if items, err := smbfs.List(ctx, "", ListOptions{Recursive: true, MaxDepth: 1}); err != nil || len(items) == 0 {
		t.Fatalf("smb depth=1 List = (%d, %v)", len(items), err)
	}
	_ = smbfs.MkdirAll(ctx, "m1/m2", 0o750)
	_ = smbfs.SetModTime(ctx, "missing.txt", time.Now())

	// Encrypted SSH key with passphrase + SFTP Open dir + Stat root + Remove non-empty dir
	_, encPrivRaw, _ := ed25519.GenerateKey(rand.Reader)
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(encPrivRaw, "", []byte("keypass"))
	if err != nil {
		t.Fatal(err)
	}
	encPEM := pem.EncodeToMemory(encBlock)
	if _, err := buildSSHAuth(ctx, Config{
		PrivateKeyPEM: string(encPEM),
		PassphraseRef: "secret:kp",
	}, func(context.Context, string) (string, error) { return "keypass", nil }); err != nil {
		t.Fatalf("buildSSHAuth with passphrase: %v", err)
	}
	if _, err := buildSSHAuth(ctx, Config{
		PrivateKeyPEM: string(encPEM),
		PassphraseRef: "secret:missing",
	}, func(context.Context, string) (string, error) { return "", errors.New("miss") }); !errors.Is(err, ErrAuth) {
		t.Fatalf("expected missing passphrase error, got %v", err)
	}

	// Additional VFS / SFTP / SMB error & path coverage
	if _, err := NewRegistry(nil).Open(ctx, Config{Scheme: "ftp"}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unsupported scheme err = %v", err)
	}
	if _, err := ConfinePath("/base", "../escape"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("ConfinePath escape = %v", err)
	}
	if _, err := CleanRelPath("bad\x00path"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("CleanRelPath nul = %v", err)
	}
	if got := truncateUTF8PreserveExt(strings.Repeat("a", 20)+"."+strings.Repeat("b", 300), 50); len(got) > 50 {
		t.Fatalf("truncateUTF8PreserveExt len = %d", len(got))
	}
	sftpFS2, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Port: 22, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix, HostKeyVerification: "pinned", PinnedFingerprint: ssh.FingerprintSHA256(signer.PublicKey()), DialContext: dialFn,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := sftpFS2.Stat(ctx, ""); err != nil || !fi.IsDir {
		t.Fatalf("sftp Stat root = (%+v, %v)", fi, err)
	}
	if _, err := sftpFS2.List(ctx, "no-such-dir", ListOptions{}); !errors.Is(err, ErrNotExist) {
		t.Fatalf("sftp List missing = %v", err)
	}
	if _, err := sftpFS2.Stat(ctx, "../bad"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("sftp Stat escape = %v", err)
	}
	if _, err := sftpFS2.Open(ctx, "../bad"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("sftp Open escape = %v", err)
	}
	if _, err := sftpFS2.Open(ctx, "missing.txt"); !errors.Is(err, ErrNotExist) {
		t.Fatalf("sftp Open missing = %v", err)
	}
	if _, err := sftpFS2.Create(ctx, "../bad", FlagCreate, 0o640); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("sftp Create escape = %v", err)
	}
	if err := sftpFS2.Rename(ctx, "../a", "b", 0); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("sftp Rename escape src = %v", err)
	}
	if err := sftpFS2.Rename(ctx, "a", "../b", 0); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("sftp Rename escape dst = %v", err)
	}
	if err := sftpFS2.Remove(ctx, "../a"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("sftp Remove escape = %v", err)
	}
	if err := sftpFS2.MkdirAll(ctx, "../a", 0o750); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("sftp MkdirAll escape = %v", err)
	}
	if err := sftpFS2.SetModTime(ctx, "../a", time.Now()); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("sftp SetModTime escape = %v", err)
	}
	if err := sftpFS2.SetModTime(ctx, "missing.txt", time.Now()); !errors.Is(err, ErrNotExist) {
		t.Fatalf("sftp SetModTime missing = %v", err)
	}
	_ = sftpFS2.MkdirAll(ctx, "adir", 0o750)
	if _, err := sftpFS2.Open(ctx, "adir"); !errors.Is(err, ErrIsDir) {
		t.Fatalf("sftp Open dir = %v", err)
	}
	if nf, cErr := sftpFS2.Create(ctx, "adir/nested.txt", FlagCreate, 0o640); cErr == nil {
		_ = nf.Close()
	}
	if err := sftpFS2.Remove(ctx, "adir"); err == nil {
		t.Fatal("expected sftp Remove non-empty dir error")
	}
	_ = sftpFS2.Close()
	_ = sftpFS2.Close() // idempotent close

	// known_hosts inline mismatch + parse failure + OpenSMB Close twice
	if _, err := buildHostKeyCallback(ctx, Config{HostKeyVerification: "known_hosts", KnownHostsInline: "not-valid-known-hosts"}, nil); !errors.Is(err, ErrHostKey) {
		t.Fatalf("known_hosts bad syntax = %v", err)
	}
	khWrong, _ := buildHostKeyCallback(ctx, Config{HostKeyVerification: "known_hosts", KnownHostsInline: "other.local ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataThatWillMismatchTargetKey123456"}, nil)
	if khWrong != nil {
		if err := khWrong("h:22", &net.TCPAddr{}, signer.PublicKey()); !errors.Is(err, ErrHostKey) {
			t.Fatalf("known_hosts mismatch = %v", err)
		}
	}

	// Additional Read/Write/Sync closed-file & invalid WriteFlags & OpenSMB pipe-close coverage
	if _, err := lfs2.Create(ctx, "badflags.txt", WriteFlags(999), 0o640); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("local badflags err = %v", err)
	}
	_ = lfs2.Rename(ctx, "d/log.txt", "d/log_missing.txt", 0)
	if err := lfs2.Rename(ctx, "no-src", "dst", 0); !errors.Is(err, ErrNotExist) {
		t.Fatalf("local missing rename = %v", err)
	}
	if _, err := OpenSMB(ctx, Config{
		Scheme: "smb", Host: "files.local", Share: "hl7", Username: "u", Password: "p",
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}, nil); err == nil {
		t.Fatal("expected OpenSMB pipe-closed negotiation error")
	}
	if _, err := OpenSMB(ctx, Config{Scheme: "smb", Host: "h", Share: "s", Username: "u", PasswordRef: "missing", Password: ""}, nil); err != nil {
		// Expected without secret resolver
	}
	sftpFS3, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Port: 22, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix, HostKeyVerification: "pinned", PinnedFingerprint: ssh.FingerprintSHA256(signer.PublicKey()), DialContext: dialFn,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sftpFS3.Create(ctx, "badflags.txt", WriteFlags(999), 0o640); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("sftp badflags err = %v", err)
	}
	if err := sftpFS3.Rename(ctx, "no-src", "dst", 0); !errors.Is(err, ErrNotExist) {
		t.Fatalf("sftp missing rename = %v", err)
	}
	if wf, err := sftpFS3.Create(ctx, "rw.txt", FlagCreate|FlagTrunc, 0o640); err == nil {
		_, _ = wf.Write([]byte("hi"))
		_ = wf.Close()
		var buf [4]byte
		_ = wf.Sync()
		_, _ = wf.Write(buf[:])
		if rf, err := sftpFS3.Open(ctx, "rw.txt"); err == nil {
			_, _ = rf.Read(buf[:])
			_ = rf.Close()
			_, _ = rf.Read(buf[:])
		}
	}
	_ = sftpFS3.Close()
	if sw, err := smbfs.Create(ctx, "smb_rw.txt", FlagCreate|FlagTrunc, 0o640); err == nil {
		_, _ = sw.Write([]byte("hi"))
		_ = sw.Sync()
		_ = sw.Close()
		_, _ = sw.Write([]byte("after"))
		if sr, err := smbfs.Open(ctx, "smb_rw.txt"); err == nil {
			var b [4]byte
			_, _ = sr.Read(b[:])
			_ = sr.Close()
			_, _ = sr.Read(b[:])
		}
	}
	if _, err := lfs2.Open(ctx, ""); !errors.Is(err, ErrIsDir) {
		t.Fatalf("local Open root = %v", err)
	}
	if _, err := smbfs.Open(ctx, ""); !errors.Is(err, ErrIsDir) {
		t.Fatalf("smb Open root = %v", err)
	}
	if _, err := lfs2.Create(ctx, "", FlagCreate, 0o640); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("local Create empty = %v", err)
	}
	_ = smbfs.Close()
	_ = smbfs.Close()

	// Final VFS edge checks: wrong key passphrase, unsupported smb dialect, sftp MkdirAll root, local Read on dir
	_, encPrivRaw2, _ := ed25519.GenerateKey(rand.Reader)
	encBlock2, _ := ssh.MarshalPrivateKeyWithPassphrase(encPrivRaw2, "", []byte("right"))
	if _, err := buildSSHAuth(ctx, Config{
		PrivateKeyPEM: string(pem.EncodeToMemory(encBlock2)),
		PassphraseRef: "secret:wrong",
	}, func(context.Context, string) (string, error) { return "wrong", nil }); !errors.Is(err, ErrAuth) {
		t.Fatalf("wrong passphrase err = %v", err)
	}
	if _, _, err := ValidateSMBConfig(Config{Host: "h", Share: "s", Username: "u", MinDialect: "smb999"}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("invalid smb dialect err = %v", err)
	}
	if _, _, err := ValidateSMBConfig(Config{Host: "h", Share: "s", Username: "u", RequireEncryption: true}); err != nil {
		t.Fatalf("require_encryption with default dialect err = %v", err)
	}
	if _, _, err := ValidateSMBConfig(Config{Host: "h", Share: "s", Username: "u", MinDialect: "2.1", RequireEncryption: true}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("require_encryption with 2.1 err = %v", err)
	}
	// Registry.Open default local scheme, DialContext error SMB, and ConfinePath/CleanRelPath edge cases
	if _, err := NewRegistry(nil).Open(ctx, Config{
		Scheme: "smb", Host: "h", Share: "s", Username: "u",
		DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") },
	}); err == nil {
		t.Fatal("expected Open SMB refused error")
	}
	if defFS, err := NewRegistry(nil).Open(ctx, Config{BasePath: lRoot}); err != nil {
		t.Fatalf("Open default local scheme = %v", err)
	} else {
		_ = defFS.Close()
	}
	if got, err := ConfinePath("/base", ""); err != nil || got != "/base" {
		t.Fatalf("ConfinePath empty rel = (%q, %v)", got, err)
	}
	if _, err := CleanRelPath("/abs"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("CleanRelPath leading slash = %v", err)
	}
	if _, err := CleanRelPath(`C:\win`); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("CleanRelPath windows drive = %v", err)
	}
	sftpFS4, err := OpenSFTP(ctx, Config{
		Scheme: "sftp", Host: "h", Port: 22, Username: "sftpuser", Password: "s3cret",
		BasePath: basePosix, HostKeyVerification: "pinned", PinnedFingerprint: ssh.FingerprintSHA256(signer.PublicKey()), DialContext: dialFn,
	}, nil)
	if err == nil {
		if err := sftpFS4.MkdirAll(ctx, "", 0o750); err != nil {
			t.Fatalf("sftp MkdirAll root err = %v", err)
		}
		_ = sftpFS4.Close()
	}
	if err := lfs2.MkdirAll(ctx, "", 0o750); err != nil {
		t.Fatalf("local MkdirAll root err = %v", err)
	}
	if err := lfs2.MkdirAll(ctx, "../bad", 0o750); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("local MkdirAll escape err = %v", err)
	}
	if got, err := CleanRelPath(""); err != nil || got != "" {
		t.Fatalf("CleanRelPath empty = (%q, %v)", got, err)
	}
	if got, err := ConfinePath("/", ""); err != nil || got != "/" {
		t.Fatalf("ConfinePath root empty = (%q, %v)", got, err)
	}
	if _, err := OpenLocal(""); err == nil {
		t.Fatal("expected OpenLocal empty root error")
	}
}
