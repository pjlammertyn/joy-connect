// SPDX-License-Identifier: MPL-2.0

package vfs

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type sftpFS struct {
	mu      sync.Mutex
	cfg     Config
	secrets SecretResolver

	sshClient  *ssh.Client
	client     *sftp.Client
	basePosix  string
	hasPosixRn bool
	hasFSync   bool
	closed     bool
}

// OpenSFTP connects to an SFTP server, validates host keys and base path, and returns a confined FS.
func OpenSFTP(ctx context.Context, cfg Config, secrets SecretResolver) (FS, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, fmt.Errorf("%w: sftp host is required", ErrInvalidPath)
	}
	if strings.TrimSpace(cfg.Username) == "" {
		return nil, fmt.Errorf("%w: sftp username is required", ErrAuth)
	}
	if _, err := buildHostKeyCallback(ctx, cfg, secrets); err != nil {
		return nil, err
	}
	s := &sftpFS{
		cfg:     cfg,
		secrets: secrets,
	}
	if err := s.connect(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *sftpFS) connect(ctx context.Context) error {
	port := s.cfg.Port
	if port <= 0 {
		port = 22
	}
	timeout := s.cfg.ConnectTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	hostKeyCb, err := buildHostKeyCallback(ctx, s.cfg, s.secrets)
	if err != nil {
		return err
	}

	authMethods, err := buildSSHAuth(ctx, s.cfg, s.secrets)
	if err != nil {
		return err
	}

	sshCfg := &ssh.ClientConfig{
		User:              s.cfg.Username,
		Auth:              authMethods,
		HostKeyCallback:   hostKeyCb,
		HostKeyAlgorithms: s.cfg.HostKeyAlgorithms,
		Timeout:           timeout,
	}

	addr := net.JoinHostPort(s.cfg.Host, fmt.Sprintf("%d", port))
	dialFn := s.cfg.DialContext
	if dialFn == nil {
		d := &net.Dialer{Timeout: timeout}
		dialFn = d.DialContext
	}
	rawConn, err := dialFn(ctx, "tcp", addr)
	if err != nil {
		return mapSFTPErr(err)
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return mapSFTPErr(err)
	}
	sshClient := ssh.NewClient(sshConn, chans, reqs)

	var opts []sftp.ClientOption
	if s.cfg.MaxPacket > 0 {
		if s.cfg.MaxPacket > 32768 {
			opts = append(opts, sftp.MaxPacketUnchecked(s.cfg.MaxPacket))
		} else {
			opts = append(opts, sftp.MaxPacket(s.cfg.MaxPacket))
		}
	}
	if s.cfg.ConcurrentRequests > 0 {
		opts = append(opts, sftp.MaxConcurrentRequestsPerFile(s.cfg.ConcurrentRequests))
	}

	sc, err := sftp.NewClient(sshClient, opts...)
	if err != nil {
		_ = sshClient.Close()
		return mapSFTPErr(err)
	}

	base := strings.TrimSpace(s.cfg.BasePath)
	if base == "" {
		base = "."
	}
	base = strings.ReplaceAll(base, "\\", "/")
	if !s.cfg.SkipBaseCheck {
		realBase, rErr := sc.RealPath(base)
		if rErr != nil {
			_ = sc.Close()
			_ = sshClient.Close()
			return mapSFTPErr(rErr)
		}
		fi, sErr := sc.Stat(realBase)
		if sErr != nil {
			_ = sc.Close()
			_ = sshClient.Close()
			return mapSFTPErr(sErr)
		}
		if !fi.IsDir() {
			_ = sc.Close()
			_ = sshClient.Close()
			return fmt.Errorf("%w: sftp base path %q is not a directory", ErrNotDir, base)
		}
		base = path.Clean(realBase)
	} else {
		base = path.Clean(base)
	}

	s.sshClient = sshClient
	s.client = sc
	s.basePosix = base
	_, s.hasPosixRn = sc.HasExtension("posix-rename@openssh.com")
	if v, ok := sc.HasExtension("fsync@openssh.com"); ok && v == "1" {
		s.hasFSync = true
	}
	return nil
}

func (s *sftpFS) ensureClient(ctx context.Context) (*sftp.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, mapSFTPErr(err)
	}
	if s.closed {
		return nil, fmt.Errorf("%w: sftp client is closed", ErrConnection)
	}
	if s.client == nil {
		if err := s.connect(ctx); err != nil {
			return nil, err
		}
	}
	return s.client, nil
}

func (s *sftpFS) dropOnConnErr(err error) {
	if errors.Is(err, ErrConnection) || errors.Is(err, ErrTimeout) {
		if s.client != nil {
			_ = s.client.Close()
			s.client = nil
		}
		if s.sshClient != nil {
			_ = s.sshClient.Close()
			s.sshClient = nil
		}
	}
}

func (s *sftpFS) Scheme() string { return "sftp" }

func (s *sftpFS) Capabilities() Capabilities {
	s.mu.Lock()
	posixRn := s.hasPosixRn
	s.mu.Unlock()
	return Capabilities{
		AtomicRenameReplace: posixRn,
		NoReplaceRename:     true,
		Append:              true,
		SetModTime:          true,
		CaseSensitive:       !strings.EqualFold(s.cfg.ServerPathStyle, "windows"),
		ModTimeResolution:   time.Second,
	}
}

func (s *sftpFS) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	var firstErr error
	if s.client != nil {
		firstErr = s.client.Close()
		s.client = nil
	}
	if s.sshClient != nil {
		if err := s.sshClient.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.sshClient = nil
	}
	return firstErr
}

func (s *sftpFS) resolveRemote(rel string) (string, error) {
	return ConfinePath(s.basePosix, rel)
}

func isSFTPNotExist(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	var st *sftp.StatusError
	return errors.As(err, &st) && st.Code == 2
}

// verifyRemotePath enforces ancestor and optional leaf symlink checks with RealPath containment
// against s.basePosix, returning the confined remote path to operate on.
func (s *sftpFS) verifyRemotePath(c *sftp.Client, rel string, checkLeaf bool) (string, error) {
	cleanRel, err := CleanRelPath(rel)
	if err != nil {
		return "", err
	}
	remote, err := s.resolveRemote(cleanRel)
	if err != nil {
		return "", err
	}
	if cleanRel == "" {
		return remote, nil
	}
	parts := strings.Split(cleanRel, "/")
	cur := s.basePosix
	for i, seg := range parts {
		if i == len(parts)-1 && !checkLeaf {
			break
		}
		if cur == "/" {
			cur = "/" + seg
		} else if cur == "" || cur == "." {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		lfi, lErr := c.Lstat(cur)
		if lErr != nil {
			if isSFTPNotExist(lErr) {
				break
			}
			return "", mapSFTPErr(lErr)
		}
		if lfi.Mode()&os.ModeSymlink != 0 {
			if !s.cfg.FollowSymlinks {
				return "", fmt.Errorf("%w: symlink not allowed at %q", ErrPermission, cleanRel)
			}
			realP, rErr := c.RealPath(cur)
			if rErr != nil {
				return "", mapSFTPErr(rErr)
			}
			cleanReal := path.Clean(realP)
			if cleanReal != s.basePosix && !strings.HasPrefix(cleanReal, s.basePosix+"/") {
				return "", fmt.Errorf("%w: symlink escapes base path", ErrInvalidPath)
			}
			cur = cleanReal
		}
	}
	if !checkLeaf {
		// Still ensure the target parent resolved inside basePosix and append leaf segment.
		leaf := parts[len(parts)-1]
		if cur == "/" {
			return "/" + leaf, nil
		}
		return cur + "/" + leaf, nil
	}
	return remote, nil
}

func (s *sftpFS) List(ctx context.Context, dir string, opts ListOptions) ([]FileInfo, error) {
	opts = normalizeListOpts(opts)
	cleanDir, err := CleanRelPath(dir)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	c, err := s.ensureClient(ctx)
	if err != nil {
		return nil, err
	}
	var out []FileInfo
	if err := s.walkDir(ctx, c, cleanDir, 1, opts, &out); err != nil {
		s.dropOnConnErr(err)
		return nil, err
	}
	return out, nil
}

func (s *sftpFS) walkDir(ctx context.Context, c *sftp.Client, relDir string, depth int, opts ListOptions, out *[]FileInfo) error {
	if err := ctx.Err(); err != nil {
		return mapSFTPErr(err)
	}
	remoteDir, err := s.resolveRemote(relDir)
	if err != nil {
		return err
	}
	entries, err := c.ReadDir(remoteDir)
	if err != nil {
		return mapSFTPErr(err)
	}
	for _, fi := range entries {
		name := fi.Name()
		if name == "." || name == ".." || strings.Contains(name, "/") || strings.ContainsRune(name, 0) {
			continue
		}
		isLink := fi.Mode()&os.ModeSymlink != 0
		entryRel := name
		if relDir != "" {
			entryRel = relDir + "/" + name
		}
		entryRemote := remoteDir + "/" + name
		if isLink {
			if !s.cfg.FollowSymlinks {
				continue
			}
			realP, rErr := c.RealPath(entryRemote)
			if rErr != nil {
				continue
			}
			cleanReal := path.Clean(realP)
			if cleanReal != s.basePosix && !strings.HasPrefix(cleanReal, s.basePosix+"/") {
				continue
			}
			if sfi, sErr := c.Stat(cleanReal); sErr == nil {
				fi = sfi
			}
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
			if err := s.walkDir(ctx, c, entryRel, depth+1, opts, out); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *sftpFS) Stat(ctx context.Context, p string) (FileInfo, error) {
	cleanRel, err := CleanRelPath(p)
	if err != nil {
		return FileInfo{}, err
	}
	if _, err := s.resolveRemote(cleanRel); err != nil {
		return FileInfo{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	c, err := s.ensureClient(ctx)
	if err != nil {
		return FileInfo{}, err
	}
	remote, err := s.verifyRemotePath(c, cleanRel, true)
	if err != nil {
		s.dropOnConnErr(err)
		return FileInfo{}, err
	}
	lfi, err := c.Lstat(remote)
	if err != nil {
		mapped := mapSFTPErr(err)
		s.dropOnConnErr(mapped)
		return FileInfo{}, mapped
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		if !s.cfg.FollowSymlinks {
			return FileInfo{}, fmt.Errorf("%w: symlink not allowed", ErrPermission)
		}
		realP, rErr := c.RealPath(remote)
		if rErr != nil {
			return FileInfo{}, mapSFTPErr(rErr)
		}
		cleanReal := path.Clean(realP)
		if cleanReal != s.basePosix && !strings.HasPrefix(cleanReal, s.basePosix+"/") {
			return FileInfo{}, fmt.Errorf("%w: symlink escapes base path", ErrInvalidPath)
		}
		lfi, err = c.Stat(cleanReal)
		if err != nil {
			return FileInfo{}, mapSFTPErr(err)
		}
	}
	name := lfi.Name()
	if cleanRel == "" {
		name = "."
	}
	return FileInfo{
		Name:    name,
		Path:    cleanRel,
		Size:    lfi.Size(),
		ModTime: lfi.ModTime().UTC(),
		IsDir:   lfi.IsDir(),
		Mode:    lfi.Mode(),
	}, nil
}

func (s *sftpFS) Open(ctx context.Context, p string) (io.ReadCloser, error) {
	cleanRel, err := CleanRelPath(p)
	if err != nil {
		return nil, err
	}
	if _, err := s.resolveRemote(cleanRel); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	c, err := s.ensureClient(ctx)
	if err != nil {
		return nil, err
	}
	remote, err := s.verifyRemotePath(c, cleanRel, true)
	if err != nil {
		s.dropOnConnErr(err)
		return nil, err
	}
	fi, err := c.Stat(remote)
	if err != nil {
		mapped := mapSFTPErr(err)
		s.dropOnConnErr(mapped)
		return nil, mapped
	}
	if fi.IsDir() {
		return nil, ErrIsDir
	}
	f, err := c.Open(remote)
	if err != nil {
		mapped := mapSFTPErr(err)
		s.dropOnConnErr(mapped)
		return nil, mapped
	}
	return &sftpFileWrapper{fs: s, f: f}, nil
}

func (s *sftpFS) Create(ctx context.Context, p string, flags WriteFlags, perm fs.FileMode) (WriteCloser, error) {
	if err := flags.Validate(); err != nil {
		return nil, err
	}
	cleanRel, err := CleanRelPath(p)
	if err != nil || cleanRel == "" {
		return nil, fmt.Errorf("%w: invalid path %q", ErrInvalidPath, p)
	}
	if _, err := s.resolveRemote(cleanRel); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	c, err := s.ensureClient(ctx)
	if err != nil {
		return nil, err
	}
	remote, err := s.verifyRemotePath(c, cleanRel, true)
	if err != nil {
		s.dropOnConnErr(err)
		return nil, err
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
	f, err := c.OpenFile(remote, osFlags)
	if err != nil {
		mapped := mapSFTPErr(err)
		s.dropOnConnErr(mapped)
		return nil, mapped
	}
	if flags&FlagAppend != 0 {
		if _, sErr := f.Seek(0, io.SeekEnd); sErr != nil {
			_ = f.Close()
			return nil, mapSFTPErr(sErr)
		}
	}
	if perm != 0 {
		if chErr := c.Chmod(remote, perm); chErr != nil {
			_ = f.Close()
			mapped := mapSFTPErr(chErr)
			s.dropOnConnErr(mapped)
			return nil, mapped
		}
	}
	return &sftpFileWrapper{fs: s, f: f}, nil
}

func (s *sftpFS) Rename(ctx context.Context, from, to string, mode RenameMode) error {
	fromClean, err := CleanRelPath(from)
	if err != nil || fromClean == "" {
		return fmt.Errorf("%w: invalid from path %q", ErrInvalidPath, from)
	}
	toClean, err := CleanRelPath(to)
	if err != nil || toClean == "" {
		return fmt.Errorf("%w: invalid to path %q", ErrInvalidPath, to)
	}
	if _, err := s.resolveRemote(fromClean); err != nil {
		return err
	}
	if _, err := s.resolveRemote(toClean); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	c, err := s.ensureClient(ctx)
	if err != nil {
		return err
	}
	rFrom, err := s.verifyRemotePath(c, fromClean, true)
	if err != nil {
		s.dropOnConnErr(err)
		return err
	}
	rTo, err := s.verifyRemotePath(c, toClean, false)
	if err != nil {
		s.dropOnConnErr(err)
		return err
	}
	if mode == RenameOverwrite {
		if s.hasPosixRn {
			err = c.PosixRename(rFrom, rTo)
		} else {
			err = c.Rename(rFrom, rTo)
			if err != nil {
				// SFTP v3 rename refuses overwrite on conforming servers; remove then rename.
				_ = c.Remove(rTo)
				err = c.Rename(rFrom, rTo)
			}
		}
	} else {
		if _, stErr := c.Lstat(rTo); stErr == nil {
			return ErrExist
		}
		err = c.Rename(rFrom, rTo)
	}
	if err != nil {
		mapped := mapSFTPErr(err)
		s.dropOnConnErr(mapped)
		return mapped
	}
	return nil
}

func (s *sftpFS) Remove(ctx context.Context, p string) error {
	cleanRel, err := CleanRelPath(p)
	if err != nil || cleanRel == "" {
		return fmt.Errorf("%w: invalid remove path %q", ErrInvalidPath, p)
	}
	if _, err := s.resolveRemote(cleanRel); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	c, err := s.ensureClient(ctx)
	if err != nil {
		return err
	}
	remote, err := s.verifyRemotePath(c, cleanRel, true)
	if err != nil {
		s.dropOnConnErr(err)
		return err
	}
	if fi, stErr := c.Lstat(remote); stErr == nil && fi.IsDir() {
		return ErrIsDir
	}
	if err := c.Remove(remote); err != nil {
		mapped := mapSFTPErr(err)
		s.dropOnConnErr(mapped)
		return mapped
	}
	return nil
}

func (s *sftpFS) MkdirAll(ctx context.Context, dir string, perm fs.FileMode) error {
	cleanRel, err := CleanRelPath(dir)
	if err != nil {
		return err
	}
	if cleanRel == "" {
		return nil
	}
	if _, err := s.resolveRemote(cleanRel); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	c, err := s.ensureClient(ctx)
	if err != nil {
		return err
	}
	remote, err := s.verifyRemotePath(c, cleanRel, true)
	if err != nil {
		s.dropOnConnErr(err)
		return err
	}
	if err := c.MkdirAll(remote); err != nil {
		mapped := mapSFTPErr(err)
		s.dropOnConnErr(mapped)
		return mapped
	}
	if perm != 0 {
		if chErr := c.Chmod(remote, perm); chErr != nil {
			mapped := mapSFTPErr(chErr)
			s.dropOnConnErr(mapped)
			return mapped
		}
	}
	return nil
}

func (s *sftpFS) SetModTime(ctx context.Context, p string, t time.Time) error {
	cleanRel, err := CleanRelPath(p)
	if err != nil {
		return err
	}
	if _, err := s.resolveRemote(cleanRel); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	c, err := s.ensureClient(ctx)
	if err != nil {
		return err
	}
	remote, err := s.verifyRemotePath(c, cleanRel, true)
	if err != nil {
		s.dropOnConnErr(err)
		return err
	}
	if err := c.Chtimes(remote, t, t); err != nil {
		mapped := mapSFTPErr(err)
		s.dropOnConnErr(mapped)
		return mapped
	}
	return nil
}

type sftpFileWrapper struct {
	fs *sftpFS
	f  *sftp.File
}

func (w *sftpFileWrapper) Read(p []byte) (int, error) {
	n, err := w.f.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, mapSFTPErr(err)
	}
	return n, err
}

func (w *sftpFileWrapper) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	if err != nil {
		return n, mapSFTPErr(err)
	}
	return n, nil
}

func (w *sftpFileWrapper) Sync() error {
	w.fs.mu.Lock()
	has := w.fs.hasFSync
	w.fs.mu.Unlock()
	if !has {
		return nil
	}
	err := w.f.Sync()
	if err == nil {
		return nil
	}
	var st *sftp.StatusError
	if errors.As(err, &st) && st.Code == 8 { // ssh_fx_op_unsupported
		return nil
	}
	return mapSFTPErr(err)
}

func (w *sftpFileWrapper) Close() error {
	return mapSFTPErr(w.f.Close())
}

func buildSSHAuth(ctx context.Context, cfg Config, secrets SecretResolver) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	privPEM, err := resolveSecretValue(ctx, cfg.PrivateKeyPEM, cfg.PrivateKeyRef, secrets)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(privPEM) != "" {
		passphrase, pErr := resolveSecretValue(ctx, "", cfg.PassphraseRef, secrets)
		if pErr != nil {
			return nil, pErr
		}
		var signer ssh.Signer
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(privPEM), []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(privPEM))
		}
		if err != nil {
			return nil, fmt.Errorf("%w: parse private key: %v", ErrAuth, err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	password, err := resolveSecretValue(ctx, cfg.Password, cfg.PasswordRef, secrets)
	if err != nil {
		return nil, err
	}
	if password != "" {
		methods = append(methods, ssh.Password(password))
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("%w: no ssh password or private key configured", ErrAuth)
	}
	return methods, nil
}

func buildHostKeyCallback(ctx context.Context, cfg Config, secrets SecretResolver) (ssh.HostKeyCallback, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.HostKeyVerification))
	if mode == "" {
		mode = "known_hosts"
	}

	switch mode {
	case "insecure":
		if !cfg.IUnderstand {
			return nil, fmt.Errorf("%w: host_key_verification=insecure requires i_understand=true", ErrHostKey)
		}
		return ssh.InsecureIgnoreHostKey(), nil // #nosec G106 -- explicit opt-in InsecureHostKey requires IUnderstand: true

	case "pinned":
		pinned := strings.TrimSpace(cfg.PinnedFingerprint)
		if pinned == "" {
			return nil, fmt.Errorf("%w: pinned_fingerprint is required when host_key_verification=pinned", ErrHostKey)
		}
		return func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got := ssh.FingerprintSHA256(key)
			if subtle.ConstantTimeCompare([]byte(got), []byte(pinned)) != 1 {
				return fmt.Errorf("%w: pinned mismatch (got %s, want %s)", ErrHostKey, got, pinned)
			}
			return nil
		}, nil

	case "known_hosts":
		khText, err := resolveSecretValue(ctx, cfg.KnownHostsInline, cfg.KnownHostsRef, secrets)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(khText) == "" {
			return nil, fmt.Errorf("%w: known_hosts data is required (fail-closed)", ErrHostKey)
		}
		tmp, err := os.CreateTemp("", "joy-kh-*")
		if err != nil {
			return nil, err
		}
		tmpName := tmp.Name()
		defer func() { _ = os.Remove(tmpName) }()
		if _, err := tmp.WriteString(khText); err != nil {
			_ = tmp.Close()
			return nil, err
		}
		if err := tmp.Close(); err != nil {
			return nil, err
		}
		cb, err := knownhosts.New(tmpName)
		if err != nil {
			return nil, fmt.Errorf("%w: parse known_hosts: %v", ErrHostKey, err)
		}
		return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if err := cb(hostname, remote, key); err != nil {
				return fmt.Errorf("%w: %v", ErrHostKey, err)
			}
			return nil
		}, nil

	case "tofu":
		tofuPath := strings.TrimSpace(cfg.TOFUFile)
		if tofuPath == "" {
			return nil, fmt.Errorf("%w: tofu_file is required when host_key_verification=tofu", ErrHostKey)
		}
		if !filepath.IsAbs(tofuPath) {
			for _, seg := range strings.Split(filepath.ToSlash(tofuPath), "/") {
				if seg == ".." {
					return nil, fmt.Errorf("%w: relative tofu_file must not contain '..' traversal", ErrInvalidPath)
				}
			}
		}
		return makeTOFUCallback(tofuPath, cfg.TOFUAutoAccept), nil

	default:
		return nil, fmt.Errorf("%w: unsupported host_key_verification mode %q", ErrHostKey, mode)
	}
}

var tofuFileMu sync.Mutex

func makeTOFUCallback(tofuFile string, autoAccept bool) ssh.HostKeyCallback {
	return func(hostname string, _ net.Addr, key ssh.PublicKey) error {
		tofuFileMu.Lock()
		defer tofuFileMu.Unlock()

		fp := ssh.FingerprintSHA256(key)
		dir := filepath.Dir(tofuFile)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("%w: create tofu dir: %v", ErrHostKey, err)
		}
		data, err := os.ReadFile(tofuFile) // #nosec G304 -- operator-configured SFTP TOFU known_hosts file
		if err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				fields := strings.Fields(strings.TrimSpace(line))
				if len(fields) >= 2 && fields[0] == hostname {
					if strings.HasPrefix(fields[1], "pending:") {
						if !autoAccept {
							return fmt.Errorf("%w: host key for %s pending operator approval (%s)", ErrHostKey, hostname, fp)
						}
						break
					}
					if subtle.ConstantTimeCompare([]byte(fields[1]), []byte(fp)) != 1 {
						return fmt.Errorf("%w: HOST KEY CHANGED for %s (got %s, pinned %s)", ErrHostKey, hostname, fp, fields[1])
					}
					return nil
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: read tofu file: %v", ErrHostKey, err)
		}

		statusVal := "pending:" + fp
		if autoAccept {
			statusVal = fp
		}
		var out bytes.Buffer
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 && fields[0] == hostname {
				continue
			}
			out.WriteString(trimmed + "\n")
		}
		out.WriteString(hostname + " " + statusVal + "\n")
		if err := writeFileAtomic(tofuFile, out.Bytes(), 0o600); err != nil {
			return fmt.Errorf("%w: persist tofu entry: %v", ErrHostKey, err)
		}
		if !autoAccept {
			return fmt.Errorf("%w: recorded pending TOFU host key for %s (%s); operator approval required", ErrHostKey, hostname, fp)
		}
		return nil
	}
}

func writeFileAtomic(target string, data []byte, perm fs.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".tofu-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func mapSFTPErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %v", ErrTimeout, err)
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	if errors.Is(err, ErrHostKey) || errors.Is(err, ErrAuth) || errors.Is(err, ErrInvalidPath) {
		return err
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

	var st *sftp.StatusError
	if errors.As(err, &st) {
		switch st.Code {
		case 2: // ssh_fx_no_such_file
			return fmt.Errorf("%w: %v", ErrNotExist, err)
		case 3: // ssh_fx_permission_denied
			return fmt.Errorf("%w: %v", ErrPermission, err)
		case 6, 7: // ssh_fx_no_connection / ssh_fx_connection_lost
			return fmt.Errorf("%w: %v", ErrConnection, err)
		case 8: // ssh_fx_op_unsupported
			return fmt.Errorf("%w: %v", ErrUnsupported, err)
		case 11: // ssh_fx_file_already_exists
			return fmt.Errorf("%w: %v", ErrExist, err)
		case 19: // ssh_fx_file_is_a_directory
			return fmt.Errorf("%w: %v", ErrIsDir, err)
		case 20: // ssh_fx_not_a_directory
			return fmt.Errorf("%w: %v", ErrNotDir, err)
		case 22: // ssh_fx_invalid_filename
			return fmt.Errorf("%w: %v", ErrInvalidPath, err)
		case 4: // ssh_fx_failure
			msg := strings.ToLower(st.Error())
			switch {
			case strings.Contains(msg, "exist"):
				return fmt.Errorf("%w: %v", ErrExist, err)
			case strings.Contains(msg, "space") || strings.Contains(msg, "quota"):
				return fmt.Errorf("%w: %v", ErrNoSpace, err)
			case strings.Contains(msg, "not a directory"):
				return fmt.Errorf("%w: %v", ErrNotDir, err)
			default:
				return fmt.Errorf("%w: %v", ErrProtocol, err)
			}
		default:
			return fmt.Errorf("%w: %v", ErrProtocol, err)
		}
	}

	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return fmt.Errorf("%w: %v", ErrTimeout, err)
		}
		return fmt.Errorf("%w: %v", ErrConnection, err)
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "unable to authenticate") || strings.Contains(msg, "no supported methods remain"):
		return fmt.Errorf("%w: %v", ErrAuth, err)
	case strings.Contains(msg, "host key"):
		return fmt.Errorf("%w: %v", ErrHostKey, err)
	case strings.Contains(msg, "eof") || strings.Contains(msg, "connection"):
		return fmt.Errorf("%w: %v", ErrConnection, err)
	}
	return err
}
