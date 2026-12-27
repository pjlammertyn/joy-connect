// SPDX-License-Identifier: MPL-2.0

package vfs

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudsoda/go-smb2"
)

const (
	smbDialect210 uint16 = 0x0210
	smbDialect300 uint16 = 0x0300
	smbDialect302 uint16 = 0x0302
	smbDialect311 uint16 = 0x0311

	smb2CmdSessionSetup        uint16 = 0x0001
	smb2CmdTreeConnect         uint16 = 0x0003
	smb2FlagResponse           uint32 = 0x0001
	smb2SessionFlagEncryptData uint16 = 0x0004
	smb2ShareFlagEncryptData   uint32 = 0x0800
)

type smbFS struct {
	mu      sync.Mutex
	cfg     Config
	secrets SecretResolver

	dialects       []uint16
	requireSigning bool

	tcpConn net.Conn
	encConn *smbEncryptConn
	session *smb2.Session
	share   smbShare
	krb     *kerberosClientManager
	closed  bool
}

// smbEncryptConn wraps net.Conn to verify negotiated SMB3 encryption flags during
// handshake and enforce that all subsequent frames use the SMB3 transform header (\xFDSMB).
type smbEncryptConn struct {
	net.Conn

	sessionEncrypted atomic.Bool
	shareEncrypted   atomic.Bool
	sawEncrypted     atomic.Bool
	enforce          atomic.Bool

	readMu      sync.Mutex
	rdHdr       [4]byte
	rdHdrGot    int
	rdRemaining int64
	rdFrameBuf  []byte
	rdCheckedID bool

	writeMu     sync.Mutex
	wrHdr       [4]byte
	wrHdrGot    int
	wrProto     [4]byte
	wrProtoGot  int
	wrRemaining int64
	wrApproved  bool
}

func newSMBEncryptConn(c net.Conn) *smbEncryptConn {
	return &smbEncryptConn{
		Conn:       c,
		rdFrameBuf: make([]byte, 0, 72),
	}
}

func (c *smbEncryptConn) IsEncrypted() bool {
	return c.sessionEncrypted.Load() || c.shareEncrypted.Load() || c.sawEncrypted.Load()
}

func (c *smbEncryptConn) SessionEncrypted() bool {
	return c.sessionEncrypted.Load()
}

func (c *smbEncryptConn) EnforceEncryption() {
	c.enforce.Store(true)
}

func (c *smbEncryptConn) AllowTeardown() {
	c.enforce.Store(false)
}

func isSMB3TransformID(b []byte) bool {
	return len(b) >= 4 && b[0] == 0xFD && b[1] == 'S' && b[2] == 'M' && b[3] == 'B'
}

func isSMB2ProtoID(b []byte) bool {
	return len(b) >= 4 && b[0] == 0xFE && b[1] == 'S' && b[2] == 'M' && b[3] == 'B'
}

func (c *smbEncryptConn) inspectInboundFrameLocked(buf []byte) {
	if !isSMB2ProtoID(buf) || len(buf) < 68 {
		return
	}
	status := binary.LittleEndian.Uint32(buf[8:12])
	cmd := binary.LittleEndian.Uint16(buf[12:14])
	flags := binary.LittleEndian.Uint32(buf[16:20])
	if flags&smb2FlagResponse == 0 || status != 0 {
		return
	}
	switch cmd {
	case smb2CmdSessionSetup:
		sessFlags := binary.LittleEndian.Uint16(buf[66:68])
		if sessFlags&smb2SessionFlagEncryptData != 0 {
			c.sessionEncrypted.Store(true)
		}
	case smb2CmdTreeConnect:
		if len(buf) >= 72 {
			shareFlags := binary.LittleEndian.Uint32(buf[68:72])
			if shareFlags&smb2ShareFlagEncryptData != 0 {
				c.shareEncrypted.Store(true)
			}
		}
	}
}

func (c *smbEncryptConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.readMu.Lock()
		data := p[:n]
		for len(data) > 0 {
			if c.rdRemaining == 0 {
				need := 4 - c.rdHdrGot
				take := min(need, len(data))
				copy(c.rdHdr[c.rdHdrGot:], data[:take])
				c.rdHdrGot += take
				data = data[take:]
				if c.rdHdrGot < 4 {
					continue
				}
				c.rdHdrGot = 0
				c.rdRemaining = int64(c.rdHdr[1])<<16 | int64(c.rdHdr[2])<<8 | int64(c.rdHdr[3])
				c.rdFrameBuf = c.rdFrameBuf[:0]
				c.rdCheckedID = false
				continue
			}
			take := int(min(c.rdRemaining, int64(len(data))))
			chunk := data[:take]
			if len(c.rdFrameBuf) < 72 {
				want := min(72-len(c.rdFrameBuf), len(chunk))
				c.rdFrameBuf = append(c.rdFrameBuf, chunk[:want]...)
			}
			if !c.rdCheckedID && len(c.rdFrameBuf) >= 4 {
				c.rdCheckedID = true
				if isSMB3TransformID(c.rdFrameBuf) {
					c.sawEncrypted.Store(true)
				} else if c.enforce.Load() {
					c.readMu.Unlock()
					_ = c.Conn.Close()
					return 0, fmt.Errorf("%w: unencrypted SMB frame received while require_encryption=true", ErrProtocol)
				}
			}
			c.rdRemaining -= int64(take)
			data = data[take:]
			if len(c.rdFrameBuf) == 72 || c.rdRemaining == 0 {
				c.inspectInboundFrameLocked(c.rdFrameBuf)
			}
		}
		c.readMu.Unlock()
	}
	return n, err
}

func (c *smbEncryptConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	totalWritten := 0
	rem := p
	for len(rem) > 0 {
		if !c.enforce.Load() {
			// Track NetBIOS framing passively during handshake so post-Mount enforcement starts aligned.
			n, err := c.Conn.Write(rem)
			totalWritten += n
			c.advanceWriteFramingLocked(rem[:n])
			if err != nil {
				return totalWritten, err
			}
			return totalWritten, nil
		}

		// Enforced mode: verify the 4-byte protocol ID before emitting any frame bytes.
		if c.wrRemaining == 0 && !c.wrApproved {
			if c.wrHdrGot < 4 {
				take := min(4-c.wrHdrGot, len(rem))
				copy(c.wrHdr[c.wrHdrGot:], rem[:take])
				c.wrHdrGot += take
				rem = rem[take:]
				totalWritten += take
				if c.wrHdrGot < 4 {
					continue
				}
				c.wrRemaining = int64(c.wrHdr[1])<<16 | int64(c.wrHdr[2])<<8 | int64(c.wrHdr[3])
				c.wrProtoGot = 0
				c.wrApproved = false
				if c.wrRemaining == 0 {
					c.wrHdrGot = 0
				}
				continue
			}
		}
		if !c.wrApproved {
			take := min(4-c.wrProtoGot, len(rem))
			copy(c.wrProto[c.wrProtoGot:], rem[:take])
			c.wrProtoGot += take
			rem = rem[take:]
			totalWritten += take
			c.wrRemaining -= int64(take)
			if c.wrProtoGot < 4 {
				if c.wrRemaining == 0 {
					// Truncated frame cannot be an encrypted SMB3 transform message.
					_ = c.Conn.Close()
					return 0, fmt.Errorf("%w: refusing to send unencrypted SMB frame while require_encryption=true", ErrProtocol)
				}
				continue
			}
			if !isSMB3TransformID(c.wrProto[:4]) {
				_ = c.Conn.Close()
				return 0, fmt.Errorf("%w: refusing to send unencrypted SMB frame while require_encryption=true", ErrProtocol)
			}
			var prefix [8]byte
			copy(prefix[0:4], c.wrHdr[:])
			copy(prefix[4:8], c.wrProto[:])
			if _, err := c.Conn.Write(prefix[:]); err != nil {
				return totalWritten, err
			}
			c.wrApproved = true
			if c.wrRemaining == 0 {
				c.wrHdrGot = 0
				c.wrProtoGot = 0
				c.wrApproved = false
			}
			continue
		}

		// Frame header already verified as \xFDSMB; forward remaining frame payload.
		take := int(min(c.wrRemaining, int64(len(rem))))
		n, err := c.Conn.Write(rem[:take])
		totalWritten += n
		rem = rem[n:]
		c.wrRemaining -= int64(n)
		if c.wrRemaining == 0 {
			c.wrHdrGot = 0
			c.wrProtoGot = 0
			c.wrApproved = false
		}
		if err != nil {
			return totalWritten, err
		}
	}
	return totalWritten, nil
}

func (c *smbEncryptConn) advanceWriteFramingLocked(data []byte) {
	for len(data) > 0 {
		if c.wrRemaining == 0 && !c.wrApproved {
			take := min(4-c.wrHdrGot, len(data))
			copy(c.wrHdr[c.wrHdrGot:], data[:take])
			c.wrHdrGot += take
			data = data[take:]
			if c.wrHdrGot < 4 {
				return
			}
			c.wrRemaining = int64(c.wrHdr[1])<<16 | int64(c.wrHdr[2])<<8 | int64(c.wrHdr[3])
			c.wrProtoGot = 0
			c.wrApproved = true
			if c.wrRemaining == 0 {
				c.wrHdrGot = 0
				c.wrApproved = false
			}
			continue
		}
		take := int(min(c.wrRemaining, int64(len(data))))
		data = data[take:]
		c.wrRemaining -= int64(take)
		if c.wrRemaining == 0 {
			c.wrHdrGot = 0
			c.wrProtoGot = 0
			c.wrApproved = false
		}
	}
}

type smbShare interface {
	WithContext(ctx context.Context) smbShare
	ReadDir(dirname string) ([]os.FileInfo, error)
	Lstat(name string) (os.FileInfo, error)
	Open(name string) (smbFile, error)
	OpenFile(name string, flag int, perm os.FileMode) (smbFile, error)
	Rename(oldpath, newpath string) error
	Remove(name string) error
	MkdirAll(path string, perm os.FileMode) error
	Chtimes(name string, atime time.Time, mtime time.Time) error
	Umount() error
}

type smbFile interface {
	io.ReadWriteCloser
	Sync() error
}

type realSMBShare struct{ s *smb2.Share }

func (r realSMBShare) WithContext(ctx context.Context) smbShare {
	return realSMBShare{s: r.s.WithContext(ctx)}
}
func (r realSMBShare) ReadDir(dirname string) ([]os.FileInfo, error) { return r.s.ReadDir(dirname) }
func (r realSMBShare) Lstat(name string) (os.FileInfo, error)        { return r.s.Lstat(name) }
func (r realSMBShare) Open(name string) (smbFile, error)             { return r.s.Open(name) }
func (r realSMBShare) OpenFile(name string, flag int, perm os.FileMode) (smbFile, error) {
	return r.s.OpenFile(name, flag, perm)
}
func (r realSMBShare) Rename(oldpath, newpath string) error         { return r.s.Rename(oldpath, newpath) }
func (r realSMBShare) Remove(name string) error                     { return r.s.Remove(name) }
func (r realSMBShare) MkdirAll(path string, perm os.FileMode) error { return r.s.MkdirAll(path, perm) }
func (r realSMBShare) Chtimes(name string, atime, mtime time.Time) error {
	return r.s.Chtimes(name, atime, mtime)
}
func (r realSMBShare) Umount() error { return r.s.Umount() }

// ValidateSMBConfig enforces fail-closed SMB2/3 security requirements (docs/spec/file.md §7.1–7.2).
func ValidateSMBConfig(cfg Config) ([]uint16, bool, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, false, fmt.Errorf("%w: smb host is required", ErrInvalidPath)
	}
	share := strings.TrimSpace(cfg.Share)
	if share == "" || strings.ContainsAny(share, `/\`) {
		return nil, false, fmt.Errorf("%w: valid smb share name (no slashes) is required", ErrInvalidPath)
	}
	authMode, err := normalizeSMBAuthMode(cfg.AuthMode)
	if err != nil {
		return nil, false, err
	}
	if authMode == SMBAuthModeKerberos {
		if cfg.AllowGuest {
			return nil, false, fmt.Errorf("%w: anonymous/guest smb access is prohibited when auth_mode=kerberos", ErrAuth)
		}
		_, realm, err := resolveKerberosPrincipalAndRealm(cfg)
		if err != nil {
			return nil, false, err
		}
		if _, err := ResolveAndValidateSPN(cfg.SPN, cfg.Host, realm); err != nil {
			return nil, false, err
		}
		if strings.TrimSpace(cfg.Krb5Conf) == "" {
			return nil, false, fmt.Errorf("%w: krb5_conf is required when auth_mode=kerberos", ErrAuth)
		}
		hasCreds := strings.TrimSpace(cfg.KeytabSecret) != "" ||
			strings.TrimSpace(cfg.KeytabBase64) != "" ||
			strings.TrimSpace(cfg.Password) != "" ||
			strings.TrimSpace(cfg.PasswordRef) != ""
		if !hasCreds {
			return nil, false, fmt.Errorf("%w: kerberos auth requires keytab_secret, keytab_base64, or password", ErrAuth)
		}
	} else if strings.TrimSpace(cfg.Username) == "" && !(cfg.AllowGuest && cfg.IUnderstand) {
		return nil, false, fmt.Errorf("%w: smb username is required (anonymous/guest blocked unless allow_guest && i_understand)", ErrAuth)
	}

	minDialect := strings.TrimSpace(cfg.MinDialect)
	if minDialect == "" {
		minDialect = "3.0.2"
	}
	if cfg.RequireEncryption && minDialect == "2.1" {
		return nil, false, fmt.Errorf("%w: smb require_encryption requires min_dialect >= 3.0", ErrProtocol)
	}
	var allowed []uint16
	switch minDialect {
	case "2.1":
		allowed = []uint16{smbDialect311, smbDialect302, smbDialect300, smbDialect210}
	case "3.0":
		allowed = []uint16{smbDialect311, smbDialect302, smbDialect300}
	case "3.0.2":
		allowed = []uint16{smbDialect311, smbDialect302}
	case "3.1.1":
		allowed = []uint16{smbDialect311}
	default:
		return nil, false, fmt.Errorf("%w: unsupported or insecure smb min_dialect %q (allowed: 2.1, 3.0, 3.0.2, 3.1.1)", ErrProtocol, minDialect)
	}

	requireSigning := true
	if cfg.RequireSigning != nil {
		requireSigning = *cfg.RequireSigning
		if !requireSigning && !cfg.IUnderstand {
			return nil, false, fmt.Errorf("%w: disabling smb require_signing requires i_understand=true", ErrProtocol)
		}
	}
	return allowed, requireSigning, nil
}

// OpenSMB dials an SMB2/3 share enforcing dialect and signing constraints.
func OpenSMB(ctx context.Context, cfg Config, secrets SecretResolver) (FS, error) {
	dialects, reqSign, err := ValidateSMBConfig(cfg)
	if err != nil {
		return nil, err
	}
	s := &smbFS{
		cfg:            cfg,
		secrets:        secrets,
		dialects:       dialects,
		requireSigning: reqSign,
	}
	if err := s.connect(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *smbFS) connect(ctx context.Context) error {
	port := s.cfg.Port
	if port <= 0 {
		port = 445
	}
	timeout := s.cfg.ConnectTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	authMode, err := normalizeSMBAuthMode(s.cfg.AuthMode)
	if err != nil {
		return err
	}

	var password string
	if authMode == SMBAuthModeKerberos {
		if s.krb == nil {
			mgr, err := newKerberosClientManager(ctx, s.cfg, s.secrets)
			if err != nil {
				return err
			}
			s.krb = mgr
		}
	} else {
		var err error
		password, err = resolveSecretValue(ctx, s.cfg.Password, s.cfg.PasswordRef, s.secrets)
		if err != nil {
			return err
		}
	}

	addr := net.JoinHostPort(s.cfg.Host, fmt.Sprintf("%d", port))
	dialFn := s.cfg.DialContext
	if dialFn == nil {
		d := &net.Dialer{Timeout: timeout}
		dialFn = d.DialContext
	}
	var lastErr error
	for _, dialect := range s.dialects {
		var initiator smb2.Initiator
		if authMode == SMBAuthModeKerberos {
			var iErr error
			initiator, iErr = s.krb.initiator(ctx)
			if iErr != nil {
				return iErr
			}
		} else {
			initiator = &smb2.NTLMInitiator{
				User:     s.cfg.Username,
				Password: password,
				Domain:   s.cfg.Domain,
			}
		}

		tcpConn, dErr := dialFn(ctx, "tcp", addr)
		if dErr != nil {
			return mapSMBErr(dErr)
		}

		var connForDial net.Conn = tcpConn
		var encConn *smbEncryptConn
		if s.cfg.RequireEncryption {
			encConn = newSMBEncryptConn(tcpConn)
			connForDial = encConn
		}
		smbDialer := &smb2.Dialer{
			Negotiator: smb2.Negotiator{
				RequireMessageSigning: s.requireSigning,
				SpecifiedDialect:      dialect,
			},
			Initiator: initiator,
		}
		sess, sErr := smbDialer.DialConn(ctx, connForDial, addr)
		if sErr != nil {
			_ = tcpConn.Close()
			if authMode == SMBAuthModeKerberos && isKerberosErr(sErr) {
				return fmt.Errorf("%w: kerberos smb session failed (no NTLM fallback): %v", ErrAuth, sErr)
			}
			lastErr = mapSMBErr(sErr)
			if errors.Is(lastErr, ErrAuth) {
				return lastErr
			}
			continue
		}
		share, mErr := sess.WithContext(ctx).Mount(s.cfg.Share)
		if mErr != nil {
			_ = sess.Logoff()
			_ = tcpConn.Close()
			return mapSMBErr(mErr)
		}
		if encConn != nil {
			if !encConn.IsEncrypted() {
				_ = share.Umount()
				_ = sess.Logoff()
				_ = tcpConn.Close()
				return fmt.Errorf("%w: smb server/share did not negotiate SMB3 transport encryption", ErrProtocol)
			}
			encConn.EnforceEncryption()
		}
		s.tcpConn = tcpConn
		s.encConn = encConn
		s.session = sess
		s.share = realSMBShare{s: share}
		return nil
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("%w: failed to negotiate SMB dialect", ErrProtocol)
}

func (s *smbFS) ensureShare(ctx context.Context) (smbShare, error) {
	if err := ctx.Err(); err != nil {
		return nil, mapSMBErr(err)
	}
	if s.closed {
		return nil, fmt.Errorf("%w: smb client is closed", ErrConnection)
	}
	if s.share == nil {
		if err := s.connect(ctx); err != nil {
			return nil, err
		}
	}
	return s.share.WithContext(ctx), nil
}

func (s *smbFS) dropOnConnErr(err error) {
	if errors.Is(err, ErrConnection) || errors.Is(err, ErrTimeout) {
		if s.share != nil {
			_ = s.share.Umount()
			s.share = nil
		}
		if s.encConn != nil && !s.encConn.SessionEncrypted() {
			s.encConn.AllowTeardown()
		}
		if s.session != nil {
			_ = s.session.Logoff()
			s.session = nil
		}
		if s.tcpConn != nil {
			_ = s.tcpConn.Close()
			s.tcpConn = nil
		}
		s.encConn = nil
	}
}

func (s *smbFS) Scheme() string { return "smb" }

func (s *smbFS) Capabilities() Capabilities {
	return Capabilities{
		AtomicRenameReplace: false, // go-smb2 Share.Rename sets ReplaceIfExists=0
		NoReplaceRename:     true,
		Append:              true,
		SetModTime:          true,
		CaseSensitive:       false,
		ModTimeResolution:   100 * time.Nanosecond,
	}
}

func (s *smbFS) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	var firstErr error
	if s.share != nil {
		firstErr = s.share.Umount()
		s.share = nil
	}
	if s.encConn != nil && !s.encConn.SessionEncrypted() {
		s.encConn.AllowTeardown()
	}
	if s.session != nil {
		if err := s.session.Logoff(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.session = nil
	}
	if s.tcpConn != nil {
		if err := s.tcpConn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.tcpConn = nil
	}
	s.encConn = nil
	if s.krb != nil {
		s.krb.Destroy()
		s.krb = nil
	}
	return firstErr
}

// resolveSharePath returns the confined backslash-separated share-relative path.
func (s *smbFS) resolveSharePath(rel string) (string, error) {
	base, err := CleanRelPath(s.cfg.BasePath)
	if err != nil {
		return "", err
	}
	confined, err := ConfinePath(base, rel)
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(confined, "/", "\\"), nil
}

// verifySMBNoReparse checks ancestors and leaf (when checkLeaf is true) for SMB reparse points/symlinks.
func (s *smbFS) verifySMBNoReparse(sh smbShare, sharePath string, checkLeaf bool) error {
	if sharePath == "" || sharePath == "." {
		return nil
	}
	norm := strings.ReplaceAll(sharePath, "\\", "/")
	parts := strings.Split(norm, "/")
	cur := ""
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if i == len(parts)-1 && !checkLeaf {
			break
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "\\" + seg
		}
		fi, err := sh.Lstat(cur)
		if err != nil {
			mapped := mapSMBErr(err)
			if errors.Is(mapped, ErrNotExist) {
				break
			}
			return mapped
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: smb reparse point/symlink not allowed at %q", ErrPermission, cur)
		}
	}
	return nil
}

func (s *smbFS) List(ctx context.Context, dir string, opts ListOptions) ([]FileInfo, error) {
	opts = normalizeListOpts(opts)
	cleanDir, err := CleanRelPath(dir)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	sh, err := s.ensureShare(ctx)
	if err != nil {
		return nil, err
	}
	var out []FileInfo
	if err := s.walkDir(ctx, sh, cleanDir, 1, opts, &out); err != nil {
		s.dropOnConnErr(err)
		return nil, err
	}
	return out, nil
}

func (s *smbFS) walkDir(ctx context.Context, sh smbShare, relDir string, depth int, opts ListOptions, out *[]FileInfo) error {
	if err := ctx.Err(); err != nil {
		return mapSMBErr(err)
	}
	shareDir, err := s.resolveSharePath(relDir)
	if err != nil {
		return err
	}
	if shareDir == "" {
		shareDir = "."
	}
	entries, err := sh.ReadDir(shareDir)
	if err != nil {
		return mapSMBErr(err)
	}
	for _, fi := range entries {
		name := fi.Name()
		if name == "." || name == ".." || strings.ContainsRune(name, 0) {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			continue // skip SMB reparse points per spec §3.2
		}
		entryRel := name
		if relDir != "" {
			entryRel = relDir + "/" + name
		}
		if len(*out) >= opts.MaxEntries {
			return ErrTooManyEntries
		}
		*out = append(*out, FileInfo{
			Name:    name,
			Path:    entryRel,
			Size:    fi.Size(),
			ModTime: fi.ModTime().UTC(),
			IsDir:   fi.IsDir(),
			Mode:    fi.Mode(),
		})
		if fi.IsDir() && opts.Recursive && depth < opts.MaxDepth {
			if err := s.walkDir(ctx, sh, entryRel, depth+1, opts, out); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *smbFS) Stat(ctx context.Context, p string) (FileInfo, error) {
	cleanRel, err := CleanRelPath(p)
	if err != nil {
		return FileInfo{}, err
	}
	sharePath, err := s.resolveSharePath(cleanRel)
	if err != nil {
		return FileInfo{}, err
	}
	if sharePath == "" {
		sharePath = "."
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	sh, err := s.ensureShare(ctx)
	if err != nil {
		return FileInfo{}, err
	}
	fi, err := sh.Lstat(sharePath)
	if err != nil {
		mapped := mapSMBErr(err)
		s.dropOnConnErr(mapped)
		return FileInfo{}, mapped
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return FileInfo{}, fmt.Errorf("%w: reparse point skipped", ErrPermission)
	}
	name := path.Base(cleanRel)
	if cleanRel == "" {
		name = "."
	}
	return FileInfo{
		Name:    name,
		Path:    cleanRel,
		Size:    fi.Size(),
		ModTime: fi.ModTime().UTC(),
		IsDir:   fi.IsDir(),
		Mode:    fi.Mode(),
	}, nil
}

func (s *smbFS) Open(ctx context.Context, p string) (io.ReadCloser, error) {
	sharePath, err := s.resolveSharePath(p)
	if err != nil {
		return nil, err
	}
	if sharePath == "" {
		return nil, ErrIsDir
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	sh, err := s.ensureShare(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.verifySMBNoReparse(sh, sharePath, true); err != nil {
		s.dropOnConnErr(err)
		return nil, err
	}
	f, err := sh.Open(sharePath)
	if err != nil {
		mapped := mapSMBErr(err)
		s.dropOnConnErr(mapped)
		return nil, mapped
	}
	return &smbFileWrapper{f: f}, nil
}

func (s *smbFS) Create(ctx context.Context, p string, flags WriteFlags, perm fs.FileMode) (WriteCloser, error) {
	if err := flags.Validate(); err != nil {
		return nil, err
	}
	cleanRel, err := CleanRelPath(p)
	if err != nil || cleanRel == "" {
		return nil, fmt.Errorf("%w: invalid smb target %q", ErrInvalidPath, p)
	}
	sharePath, err := s.resolveSharePath(cleanRel)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	sh, err := s.ensureShare(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.verifySMBNoReparse(sh, sharePath, true); err != nil {
		s.dropOnConnErr(err)
		return nil, err
	}
	if perm == 0 {
		perm = 0o640
	}
	osFlags := os.O_WRONLY | os.O_CREATE
	if flags&FlagExcl != 0 {
		osFlags |= os.O_EXCL
	}
	if flags&FlagTrunc != 0 {
		osFlags |= os.O_TRUNC
	}
	if flags&FlagAppend != 0 {
		osFlags |= os.O_APPEND
	}
	f, err := sh.OpenFile(sharePath, osFlags, perm)
	if err != nil {
		mapped := mapSMBErr(err)
		s.dropOnConnErr(mapped)
		return nil, mapped
	}
	return &smbFileWrapper{f: f}, nil
}

func (s *smbFS) Rename(ctx context.Context, from, to string, mode RenameMode) error {
	fromClean, err := CleanRelPath(from)
	if err != nil || fromClean == "" {
		return fmt.Errorf("%w: invalid from path %q", ErrInvalidPath, from)
	}
	toClean, err := CleanRelPath(to)
	if err != nil || toClean == "" {
		return fmt.Errorf("%w: invalid to path %q", ErrInvalidPath, to)
	}
	rFrom, err := s.resolveSharePath(fromClean)
	if err != nil {
		return err
	}
	rTo, err := s.resolveSharePath(toClean)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	sh, err := s.ensureShare(ctx)
	if err != nil {
		return err
	}
	if err := s.verifySMBNoReparse(sh, rFrom, true); err != nil {
		s.dropOnConnErr(err)
		return err
	}
	if err := s.verifySMBNoReparse(sh, rTo, true); err != nil {
		s.dropOnConnErr(err)
		return err
	}
	err = sh.Rename(rFrom, rTo)
	if err != nil && mode == RenameOverwrite {
		mapped := mapSMBErr(err)
		if errors.Is(mapped, ErrExist) {
			_ = sh.Remove(rTo)
			err = sh.Rename(rFrom, rTo)
		}
	}
	if err != nil {
		mapped := mapSMBErr(err)
		s.dropOnConnErr(mapped)
		return mapped
	}
	return nil
}

func (s *smbFS) Remove(ctx context.Context, p string) error {
	cleanRel, err := CleanRelPath(p)
	if err != nil || cleanRel == "" {
		return fmt.Errorf("%w: invalid remove path %q", ErrInvalidPath, p)
	}
	sharePath, err := s.resolveSharePath(cleanRel)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	sh, err := s.ensureShare(ctx)
	if err != nil {
		return err
	}
	if err := s.verifySMBNoReparse(sh, sharePath, true); err != nil {
		s.dropOnConnErr(err)
		return err
	}
	if err := sh.Remove(sharePath); err != nil {
		mapped := mapSMBErr(err)
		s.dropOnConnErr(mapped)
		return mapped
	}
	return nil
}

func (s *smbFS) MkdirAll(ctx context.Context, dir string, perm fs.FileMode) error {
	cleanRel, err := CleanRelPath(dir)
	if err != nil {
		return err
	}
	if cleanRel == "" {
		return nil
	}
	sharePath, err := s.resolveSharePath(cleanRel)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	sh, err := s.ensureShare(ctx)
	if err != nil {
		return err
	}
	if err := s.verifySMBNoReparse(sh, sharePath, true); err != nil {
		s.dropOnConnErr(err)
		return err
	}
	if perm == 0 {
		perm = 0o750
	}
	if err := sh.MkdirAll(sharePath, perm); err != nil {
		mapped := mapSMBErr(err)
		s.dropOnConnErr(mapped)
		return mapped
	}
	return nil
}

func (s *smbFS) SetModTime(ctx context.Context, p string, t time.Time) error {
	sharePath, err := s.resolveSharePath(p)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	sh, err := s.ensureShare(ctx)
	if err != nil {
		return err
	}
	if err := s.verifySMBNoReparse(sh, sharePath, true); err != nil {
		s.dropOnConnErr(err)
		return err
	}
	if err := sh.Chtimes(sharePath, t, t); err != nil {
		mapped := mapSMBErr(err)
		s.dropOnConnErr(mapped)
		return mapped
	}
	return nil
}

type smbFileWrapper struct {
	f smbFile
}

func (w *smbFileWrapper) Read(p []byte) (int, error) {
	n, err := w.f.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, mapSMBErr(err)
	}
	return n, err
}

func (w *smbFileWrapper) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	if err != nil {
		return n, mapSMBErr(err)
	}
	return n, nil
}

func (w *smbFileWrapper) Sync() error  { return mapSMBErr(w.f.Sync()) }
func (w *smbFileWrapper) Close() error { return mapSMBErr(w.f.Close()) }

// mapSMBErr maps go-smb2 NTSTATUS, transport, and OS errors to vfs sentinels (docs/spec/file.md §7.3).
func mapSMBErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %v", ErrTimeout, err)
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	var respErr *smb2.ResponseError
	if errors.As(err, &respErr) {
		switch respErr.Code {
		case 0xC0000034, 0xC000003A, 0xC000000F, 0xC00000CC: // OBJECT_NAME_NOT_FOUND, OBJECT_PATH_NOT_FOUND, NO_SUCH_FILE, BAD_NETWORK_NAME
			return fmt.Errorf("%w: %v", ErrNotExist, err)
		case 0xC0000035: // OBJECT_NAME_COLLISION
			return fmt.Errorf("%w: %v", ErrExist, err)
		case 0xC0000043, 0xC0000056: // SHARING_VIOLATION, DELETE_PENDING
			return fmt.Errorf("%w: %v", ErrLocked, err)
		case 0xC0000022: // ACCESS_DENIED
			return fmt.Errorf("%w: %v", ErrPermission, err)
		case 0xC000007F, 0xC0000044: // DISK_FULL, QUOTA_EXCEEDED
			return fmt.Errorf("%w: %v", ErrNoSpace, err)
		case 0xC000006D, 0xC000006E, 0xC0000070, 0xC0000071, 0xC0000072: // LOGON_FAILURE, ACCOUNT_*
			return fmt.Errorf("%w: %v", ErrAuth, err)
		case 0xC00000BA: // FILE_IS_A_DIRECTORY
			return fmt.Errorf("%w: %v", ErrIsDir, err)
		case 0xC0000103: // NOT_A_DIRECTORY
			return fmt.Errorf("%w: %v", ErrNotDir, err)
		case 0xC00000C9: // NETWORK_NAME_DELETED
			return fmt.Errorf("%w: %v", ErrConnection, err)
		default:
			return fmt.Errorf("%w: %v", ErrProtocol, err)
		}
	}
	var transErr *smb2.TransportError
	if errors.As(err, &transErr) {
		return fmt.Errorf("%w: %v", ErrConnection, err)
	}
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %v", ErrNotExist, err)
	}
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%w: %v", ErrExist, err)
	}
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%w: %v", ErrPermission, err)
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return fmt.Errorf("%w: %v", ErrTimeout, err)
		}
		return fmt.Errorf("%w: %v", ErrConnection, err)
	}
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: %v", ErrConnection, err)
	}
	return err
}
