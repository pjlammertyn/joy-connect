// SPDX-License-Identifier: MPL-2.0

package vfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/cloudsoda/go-smb2"
)

const (
	smbDialect210 uint16 = 0x0210
	smbDialect300 uint16 = 0x0300
	smbDialect302 uint16 = 0x0302
	smbDialect311 uint16 = 0x0311
)

type smbFS struct {
	mu      sync.Mutex
	cfg     Config
	secrets SecretResolver

	dialects       []uint16
	requireSigning bool

	tcpConn net.Conn
	session *smb2.Session
	share   smbShare
	krb     *kerberosClientManager
	closed  bool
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

	// Never silently downgrade encryption: go-smb2 v1.1.0 cannot verify or enforce transport encryption.
	if cfg.RequireEncryption {
		return nil, false, fmt.Errorf("%w: cannot verify require_encryption with go-smb2 v1.1.0", ErrUnsupported)
	}

	minDialect := strings.TrimSpace(cfg.MinDialect)
	if minDialect == "" {
		minDialect = "3.0.2"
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

		smbDialer := &smb2.Dialer{
			Negotiator: smb2.Negotiator{
				RequireMessageSigning: s.requireSigning,
				SpecifiedDialect:      dialect,
			},
			Initiator: initiator,
		}
		sess, sErr := smbDialer.DialConn(ctx, tcpConn, addr)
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
		s.tcpConn = tcpConn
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
		if s.session != nil {
			_ = s.session.Logoff()
			s.session = nil
		}
		if s.tcpConn != nil {
			_ = s.tcpConn.Close()
			s.tcpConn = nil
		}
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
