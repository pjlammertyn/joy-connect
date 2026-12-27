// SPDX-License-Identifier: MPL-2.0

// Package vfs provides a confined virtual filesystem abstraction over local,
// SFTP, and SMB2/3 storage backends conforming to docs/spec/file.md.
package vfs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Sentinel errors returned across all vfs backends.
var (
	ErrNotExist       = errors.New("vfs: file does not exist")
	ErrExist          = errors.New("vfs: file already exists")
	ErrPermission     = errors.New("vfs: permission denied")
	ErrLocked         = errors.New("vfs: file is locked")
	ErrNotDir         = errors.New("vfs: not a directory")
	ErrIsDir          = errors.New("vfs: is a directory")
	ErrNoSpace        = errors.New("vfs: no space left on device")
	ErrTooLarge       = errors.New("vfs: file exceeds maximum allowed size")
	ErrTooManyEntries = errors.New("vfs: directory listing exceeds maximum entries")
	ErrUnsupported    = errors.New("vfs: operation not supported")
	ErrAuth           = errors.New("vfs: authentication failed")
	ErrHostKey        = errors.New("vfs: host key verification failed")
	ErrProtocol       = errors.New("vfs: protocol error")
	ErrTimeout        = errors.New("vfs: operation timed out")
	ErrConnection     = errors.New("vfs: connection failed")
	ErrUnavailable    = errors.New("vfs: backend unavailable")
	ErrInvalidPath    = errors.New("vfs: invalid or unconfined path")
)

// IsRetryable classifies transient and auth/connection vfs errors that may succeed on retry.
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, ErrConnection) ||
		errors.Is(err, ErrTimeout) ||
		errors.Is(err, ErrLocked) ||
		errors.Is(err, ErrNoSpace) ||
		errors.Is(err, ErrUnavailable) ||
		errors.Is(err, ErrPermission) ||
		errors.Is(err, ErrAuth) ||
		errors.Is(err, ErrHostKey)
}

// WriteFlags controls how Create opens/creates a destination file.
type WriteFlags uint32

const (
	// FlagCreate creates the file if it does not exist.
	FlagCreate WriteFlags = 1 << iota
	// FlagExcl fails with ErrExist if the file already exists.
	FlagExcl
	// FlagTrunc truncates an existing file to zero length.
	FlagTrunc
	// FlagAppend appends writes to the end of the file.
	FlagAppend
)

// Validate checks flag compatibility (Excl|Append is invalid).
func (f WriteFlags) Validate() error {
	if f&FlagExcl != 0 && f&FlagAppend != 0 {
		return fmt.Errorf("%w: Excl and Append flags are mutually exclusive", ErrInvalidPath)
	}
	if f&FlagExcl != 0 && f&FlagTrunc != 0 {
		return fmt.Errorf("%w: Excl and Trunc flags are mutually exclusive", ErrInvalidPath)
	}
	return nil
}

// RenameMode specifies overwrite behaviour during Rename.
type RenameMode int

const (
	// RenameFailIfExists refuses to overwrite an existing destination path (alias RenameNoReplace).
	RenameFailIfExists RenameMode = iota
	// RenameOverwrite atomically replaces (or removes-then-renames) an existing destination.
	RenameOverwrite
)

// Aliases matching docs/spec/file.md terminology.
const (
	RenameNoReplace = RenameFailIfExists
	RenameReplace   = RenameOverwrite
)

// FileInfo describes one entry on a VFS backend using slash-separated relative paths.
type FileInfo struct {
	Name    string      `json:"name"`
	Path    string      `json:"path"`
	Size    int64       `json:"size"`
	ModTime time.Time   `json:"mod_time"`
	IsDir   bool        `json:"is_dir"`
	Mode    fs.FileMode `json:"mode"`
	FileID  uint64      `json:"file_id,omitempty"`
}

// ListOptions controls directory listing traversal.
type ListOptions struct {
	Recursive  bool
	MaxDepth   int
	MaxEntries int
}

// WriteCloser extends io.WriteCloser with Sync durability flush.
type WriteCloser interface {
	io.WriteCloser
	Sync() error
}

// Capabilities reports backend-specific semantics.
type Capabilities struct {
	AtomicRenameReplace bool          `json:"atomic_rename_replace"`
	NoReplaceRename     bool          `json:"no_replace_rename"`
	Append              bool          `json:"append"`
	SetModTime          bool          `json:"set_mod_time"`
	CaseSensitive       bool          `json:"case_sensitive"`
	ModTimeResolution   time.Duration `json:"mod_time_resolution"`
	FileID              bool          `json:"file_id"`
}

// FS defines the backend-neutral confined filesystem contract.
type FS interface {
	Scheme() string
	List(ctx context.Context, dir string, opts ListOptions) ([]FileInfo, error)
	Stat(ctx context.Context, p string) (FileInfo, error)
	Open(ctx context.Context, p string) (io.ReadCloser, error)
	Create(ctx context.Context, p string, flags WriteFlags, perm fs.FileMode) (WriteCloser, error)
	Rename(ctx context.Context, from, to string, mode RenameMode) error
	Remove(ctx context.Context, p string) error
	MkdirAll(ctx context.Context, dir string, perm fs.FileMode) error
	SetModTime(ctx context.Context, p string, t time.Time) error
	Capabilities() Capabilities
	Close() error
}

// SecretResolver fetches secrets referenced by config fields (e.g. "secret:my_pass").
type SecretResolver func(ctx context.Context, ref string) (string, error)

// Config configures a local, SFTP, or SMB VFS backend.
type Config struct {
	Scheme         string `json:"scheme" toml:"scheme"` // local | sftp | smb
	BasePath       string `json:"base_path" toml:"base_path"`
	FollowSymlinks bool   `json:"follow_symlinks,omitempty" toml:"follow_symlinks"`

	// Shared remote connection options
	Host           string        `json:"host,omitempty" toml:"host"`
	Port           int           `json:"port,omitempty" toml:"port"`
	Username       string        `json:"username,omitempty" toml:"username"`
	Password       string        `json:"password,omitempty" toml:"password"`
	PasswordRef    string        `json:"password_ref,omitempty" toml:"password_ref"`
	ConnectTimeout time.Duration `json:"connect_timeout,omitempty" toml:"connect_timeout"`
	OpTimeout      time.Duration `json:"op_timeout,omitempty" toml:"op_timeout"`

	// SFTP options
	AuthMethod          string   `json:"auth_method,omitempty" toml:"auth_method"` // password | private_key
	PrivateKeyPEM       string   `json:"private_key_pem,omitempty" toml:"private_key_pem"`
	PrivateKeyRef       string   `json:"private_key_ref,omitempty" toml:"private_key_ref"`
	PassphraseRef       string   `json:"passphrase_ref,omitempty" toml:"passphrase_ref"`
	HostKeyVerification string   `json:"host_key_verification,omitempty" toml:"host_key_verification"` // known_hosts | pinned | tofu | insecure
	KnownHostsInline    string   `json:"known_hosts_inline,omitempty" toml:"known_hosts_inline"`
	KnownHostsRef       string   `json:"known_hosts_ref,omitempty" toml:"known_hosts_ref"`
	PinnedFingerprint   string   `json:"pinned_fingerprint,omitempty" toml:"pinned_fingerprint"`
	TOFUFile            string   `json:"tofu_file,omitempty" toml:"tofu_file"`
	TOFUAutoAccept      bool     `json:"tofu_auto_accept,omitempty" toml:"tofu_auto_accept"`
	IUnderstand         bool     `json:"i_understand,omitempty" toml:"i_understand"`
	HostKeyAlgorithms   []string `json:"host_key_algorithms,omitempty" toml:"host_key_algorithms"`
	MaxPacket           int      `json:"max_packet,omitempty" toml:"max_packet"`
	ConcurrentRequests  int      `json:"concurrent_requests,omitempty" toml:"concurrent_requests"`
	ServerPathStyle     string   `json:"server_path_style,omitempty" toml:"server_path_style"` // posix | windows
	SkipBaseCheck       bool     `json:"skip_base_check,omitempty" toml:"skip_base_check"`

	// SMB options
	Share             string `json:"share,omitempty" toml:"share"`
	Domain            string `json:"domain,omitempty" toml:"domain"`
	AuthMode          string `json:"auth_mode,omitempty" toml:"auth_mode"`         // ntlm (default) | kerberos
	Realm             string `json:"realm,omitempty" toml:"realm"`                 // Kerberos realm (e.g. CORP.EXAMPLE.COM)
	SPN               string `json:"spn,omitempty" toml:"spn"`                     // Target SPN (e.g. cifs/fileserver.corp.example.com)
	Krb5Conf          string `json:"krb5_conf,omitempty" toml:"krb5_conf"`         // Path to krb5.conf or inline krb5.conf content
	KeytabSecret      string `json:"keytab_secret,omitempty" toml:"keytab_secret"` // Secret ref resolving base64 or raw keytab bytes
	KeytabBase64      string `json:"keytab_base64,omitempty" toml:"keytab_base64"` // Inline base64-encoded keytab (test/dev; prefer keytab_secret)
	MinDialect        string `json:"min_dialect,omitempty" toml:"min_dialect"`     // 2.1 | 3.0 | 3.0.2 | 3.1.1
	RequireSigning    *bool  `json:"require_signing,omitempty" toml:"require_signing"`
	RequireEncryption bool   `json:"require_encryption,omitempty" toml:"require_encryption"`
	AllowGuest        bool   `json:"allow_guest,omitempty" toml:"allow_guest"`
	DisablePAFXFAST   bool   `json:"disable_pa_fx_fast,omitempty" toml:"disable_pa_fx_fast"`
	// Test/transport override for in-memory or custom dialing
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-" toml:"-"`
}
type Factory func(ctx context.Context, cfg Config, secrets SecretResolver) (FS, error)

// Policy configures optional server-side host-path, TOFU, and Kerberos confinement on Registry.
type Policy struct {
	AllowedLocalRoots      []string
	DeniedLocalPaths       []string
	EnforceLocalRoots      bool
	TOFUStateDir           string
	AllowArbitraryKrb5Conf bool
}

// Registry dispatches VFS construction by scheme with optional secret resolution and host-path policy.
type Registry struct {
	mu        sync.RWMutex
	factories map[string]Factory
	secrets   SecretResolver
	policySet bool
	policy    Policy
}

// NewRegistry creates a Registry pre-populated with local, sftp, and smb backends.
func NewRegistry(secrets SecretResolver) *Registry {
	r := &Registry{
		factories: make(map[string]Factory),
		secrets:   secrets,
	}
	r.Register("local", func(_ context.Context, cfg Config, _ SecretResolver) (FS, error) {
		return OpenLocal(cfg.BasePath, WithFollowSymlinks(cfg.FollowSymlinks))
	})
	r.Register("sftp", OpenSFTP)
	r.Register("smb", OpenSMB)
	return r
}

// SetPolicy configures fail-closed host-path, TOFU, and Kerberos config confinement enforced by Open.
func (r *Registry) SetPolicy(p Policy) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.policy = p
	r.policy.AllowedLocalRoots = append([]string(nil), p.AllowedLocalRoots...)
	r.policy.DeniedLocalPaths = append([]string(nil), p.DeniedLocalPaths...)
	r.policySet = true
	r.mu.Unlock()
}

// Register binds or overrides a scheme factory.
func (r *Registry) Register(scheme string, f Factory) {
	if r == nil || f == nil {
		return
	}
	r.mu.Lock()
	r.factories[strings.ToLower(strings.TrimSpace(scheme))] = f
	r.mu.Unlock()
}

// Open instantiates the backend configured in cfg.
func (r *Registry) Open(ctx context.Context, cfg Config) (FS, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil vfs registry", ErrUnavailable)
	}
	scheme := strings.ToLower(strings.TrimSpace(cfg.Scheme))
	if scheme == "" {
		scheme = "local"
	}
	r.mu.RLock()
	f, ok := r.factories[scheme]
	sec := r.secrets
	pol := r.policy
	polSet := r.policySet
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: unknown vfs scheme %q", ErrUnsupported, scheme)
	}
	if polSet {
		var err error
		cfg, err = applyRegistryPolicy(scheme, cfg, pol)
		if err != nil {
			return nil, err
		}
	}
	return f(ctx, cfg, sec)
}

func applyRegistryPolicy(scheme string, cfg Config, pol Policy) (Config, error) {
	switch scheme {
	case "local":
		if pol.EnforceLocalRoots {
			if len(pol.AllowedLocalRoots) == 0 {
				return cfg, fmt.Errorf("%w: local vfs disabled because allowed_local_roots is empty", ErrPermission)
			}
			resolvedBase, err := resolveCanonicalHostPath(cfg.BasePath)
			if err != nil {
				return cfg, err
			}
			for _, denied := range pol.DeniedLocalPaths {
				if strings.TrimSpace(denied) == "" {
					continue
				}
				resolvedDenied, dErr := resolveCanonicalHostPath(denied)
				if dErr != nil {
					continue
				}
				if isSubpath(resolvedDenied, resolvedBase) {
					return cfg, fmt.Errorf("%w: local base_path %q is inside denied path", ErrPermission, cfg.BasePath)
				}
			}
			allowed := false
			for _, root := range pol.AllowedLocalRoots {
				if strings.TrimSpace(root) == "" {
					continue
				}
				resolvedRoot, rErr := resolveCanonicalHostPath(root)
				if rErr != nil {
					continue
				}
				if isSubpath(resolvedRoot, resolvedBase) {
					allowed = true
					break
				}
			}
			if !allowed {
				return cfg, fmt.Errorf("%w: local base_path %q is outside allowed_local_roots", ErrPermission, cfg.BasePath)
			}
		}

	case "sftp":
		if strings.EqualFold(strings.TrimSpace(cfg.HostKeyVerification), "tofu") && strings.TrimSpace(pol.TOFUStateDir) != "" {
			stateDir, err := filepath.Abs(strings.TrimSpace(pol.TOFUStateDir))
			if err != nil {
				return cfg, fmt.Errorf("%w: invalid tofu_state_dir: %v", ErrInvalidPath, err)
			}
			port := cfg.Port
			if port <= 0 {
				port = 22
			}
			key := fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSpace(cfg.Host)), port)
			sum := sha256.Sum256([]byte(key))
			cfg.TOFUFile = filepath.Join(stateDir, "tofu-"+hex.EncodeToString(sum[:16])+".hosts")
		}

	case "smb":
		if !pol.AllowArbitraryKrb5Conf && strings.EqualFold(strings.TrimSpace(cfg.AuthMode), SMBAuthModeKerberos) {
			spec := strings.TrimSpace(cfg.Krb5Conf)
			if spec != "" && !strings.ContainsAny(spec, "\n\r[") {
				return cfg, fmt.Errorf("%w: arbitrary host krb5_conf file paths are prohibited by server policy; provide inline krb5.conf", ErrPermission)
			}
		}
	}
	return cfg, nil
}

func resolveCanonicalHostPath(p string) (string, error) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty host path", ErrInvalidPath)
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: resolve path %q: %v", ErrInvalidPath, p, err)
	}
	if realP, err := filepath.EvalSymlinks(abs); err == nil {
		return realP, nil
	}
	return filepath.Clean(abs), nil
}

// ConfinePath resolves a relative path against a slash-normalized base directory,
// failing closed with ErrInvalidPath on NUL bytes, drive letters, leading slashes, or ".." escapes.
func ConfinePath(base, rel string) (string, error) {
	base = normalizeBase(base)
	cleanRel, err := CleanRelPath(rel)
	if err != nil {
		return "", err
	}
	if base == "" || base == "." {
		return cleanRel, nil
	}
	if cleanRel == "" {
		return base, nil
	}
	joined := path.Join(base, cleanRel)
	if base == "/" {
		if !strings.HasPrefix(joined, "/") {
			return "", fmt.Errorf("%w: unconfined path %q", ErrInvalidPath, rel)
		}
		return joined, nil
	}
	if joined != base && !strings.HasPrefix(joined, base+"/") {
		return "", fmt.Errorf("%w: path %q escapes base %q", ErrInvalidPath, rel, base)
	}
	return joined, nil
}

// CleanRelPath normalizes a connector-level path relative to the backend base directory.
func CleanRelPath(rel string) (string, error) {
	if strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("%w: path contains NUL byte", ErrInvalidPath)
	}
	s := strings.ReplaceAll(strings.TrimSpace(rel), "\\", "/")
	if s == "" || s == "." {
		return "", nil
	}
	if strings.HasPrefix(s, "/") {
		return "", fmt.Errorf("%w: absolute path not allowed: %q", ErrInvalidPath, rel)
	}
	if len(s) >= 2 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' {
		return "", fmt.Errorf("%w: drive-letter path not allowed: %q", ErrInvalidPath, rel)
	}
	parts := strings.Split(s, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", fmt.Errorf("%w: parent traversal '..' not allowed in %q", ErrInvalidPath, rel)
		}
		out = append(out, seg)
	}
	return strings.Join(out, "/"), nil
}

func normalizeBase(base string) string {
	b := strings.ReplaceAll(strings.TrimSpace(base), "\\", "/")
	if b == "" {
		return ""
	}
	return path.Clean(b)
}

var reservedWinNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {}, "COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {}, "LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

// SanitizeFilename cleans a destination filename per docs/spec/file.md §3.3.
func SanitizeFilename(name string, windowsSafe bool) (string, error) {
	s := strings.TrimSpace(name)
	if s == "" {
		return "", fmt.Errorf("%w: empty filename", ErrInvalidPath)
	}
	if s == "." || s == ".." {
		return "", fmt.Errorf("%w: reserved path segment %q", ErrInvalidPath, name)
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '/' || r == '\\' || r < 0x20 || r == 0x7F:
			b.WriteByte('_')
		case windowsSafe && strings.ContainsRune(`<>:"|?*`, r):
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if windowsSafe {
		out = strings.TrimRight(out, " .")
		if out == "" {
			return "", fmt.Errorf("%w: filename empty after Windows sanitization", ErrInvalidPath)
		}
		stem := out
		if idx := strings.IndexByte(stem, '.'); idx >= 0 {
			stem = stem[:idx]
		}
		if _, reserved := reservedWinNames[strings.ToUpper(stem)]; reserved {
			out = "_" + out
		}
	}
	if out == "." || out == ".." {
		return "", fmt.Errorf("%w: sanitized filename resolves to %q", ErrInvalidPath, out)
	}
	out = truncateUTF8PreserveExt(out, 255)
	return out, nil
}

func truncateUTF8PreserveExt(name string, maxBytes int) string {
	if len(name) <= maxBytes {
		return name
	}
	ext := path.Ext(name)
	if len(ext) >= maxBytes-1 {
		ext = ""
	}
	stemMax := maxBytes - len(ext)
	stem := name[:len(name)-len(ext)]
	for len(stem) > stemMax {
		_, size := utf8.DecodeLastRuneInString(stem)
		if size <= 0 {
			break
		}
		stem = stem[:len(stem)-size]
	}
	return stem + ext
}

func resolveSecretValue(ctx context.Context, directVal, ref string, resolver SecretResolver) (string, error) {
	if strings.TrimSpace(ref) != "" {
		if resolver == nil {
			return "", fmt.Errorf("%w: secret reference %q provided but no secret resolver configured", ErrAuth, ref)
		}
		val, err := resolver(ctx, ref)
		if err != nil {
			return "", fmt.Errorf("%w: resolve secret %q: %v", ErrAuth, ref, err)
		}
		return val, nil
	}
	return directVal, nil
}

func normalizeListOpts(opts ListOptions) ListOptions {
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = 8
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = 100_000
	}
	return opts
}
