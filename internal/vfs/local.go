// SPDX-License-Identifier: MPL-2.0

package vfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// LocalOption configures OpenLocal.
type LocalOption func(*localFS)

// WithFollowSymlinks allows following symlinks whose resolved target stays inside basePath.
func WithFollowSymlinks(follow bool) LocalOption {
	return func(l *localFS) {
		l.followSymlinks = follow
	}
}

type localFS struct {
	baseReal       string
	root           *os.Root
	followSymlinks bool
	caps           Capabilities
}

// OpenLocal opens a confined local filesystem rooted at basePath using os.Root for kernel-enforced containment.
func OpenLocal(basePath string, opts ...LocalOption) (FS, error) {
	trimmed := strings.TrimSpace(basePath)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: base path must not be empty", ErrInvalidPath)
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, mapLocalErr(err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, mapLocalErr(err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: base path %q is not a directory", ErrNotDir, basePath)
	}
	realBase, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, mapLocalErr(err)
	}
	root, err := os.OpenRoot(realBase)
	if err != nil {
		return nil, mapLocalErr(err)
	}

	lfs := &localFS{
		baseReal: realBase,
		root:     root,
		caps: Capabilities{
			AtomicRenameReplace: true,
			NoReplaceRename:     false,
			Append:              true,
			SetModTime:          true,
			CaseSensitive:       runtime.GOOS != "windows" && runtime.GOOS != "darwin",
			ModTimeResolution:   time.Nanosecond,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(lfs)
		}
	}
	return lfs, nil
}

func (l *localFS) Scheme() string             { return "local" }
func (l *localFS) Capabilities() Capabilities { return l.caps }
func (l *localFS) Close() error {
	if l.root != nil {
		return l.root.Close()
	}
	return nil
}

// resolveRel validates rel and checks symlink policy, returning a path relative to l.root.
func (l *localFS) resolveRel(rel string, checkExistingSymlink bool) (string, error) {
	cleanRel, err := CleanRelPath(rel)
	if err != nil {
		return "", err
	}
	if cleanRel == "" {
		return ".", nil
	}
	osRel := filepath.FromSlash(cleanRel)
	if err := l.verifyAncestorsRel(osRel); err != nil {
		return "", err
	}
	if !checkExistingSymlink {
		return osRel, nil
	}
	if fi, err := l.root.Lstat(osRel); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if !l.followSymlinks {
			return "", fmt.Errorf("%w: symlink not allowed at %q", ErrPermission, cleanRel)
		}
		full := filepath.Join(l.baseReal, osRel)
		resolved, rErr := filepath.EvalSymlinks(full)
		if rErr != nil {
			return "", mapLocalErr(rErr)
		}
		if !isSubpath(l.baseReal, resolved) {
			return "", fmt.Errorf("%w: symlink target escapes base directory", ErrInvalidPath)
		}
		relToRoot, err := filepath.Rel(l.baseReal, resolved)
		if err != nil || !isSubpath(l.baseReal, resolved) {
			return "", fmt.Errorf("%w: symlink target escapes base directory", ErrInvalidPath)
		}
		return relToRoot, nil
	}
	return osRel, nil
}

func (l *localFS) verifyAncestorsRel(osRel string) error {
	dir := filepath.Dir(osRel)
	if dir == "." || dir == "" {
		return nil
	}
	parts := strings.Split(dir, string(filepath.Separator))
	cur := ""
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = filepath.Join(cur, seg)
		}
		fi, err := l.root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if !l.followSymlinks {
				return fmt.Errorf("%w: parent symlink not allowed", ErrPermission)
			}
			resolved, rErr := filepath.EvalSymlinks(filepath.Join(l.baseReal, cur))
			if rErr != nil {
				return mapLocalErr(rErr)
			}
			if !isSubpath(l.baseReal, resolved) {
				return fmt.Errorf("%w: parent symlink escapes root", ErrInvalidPath)
			}
		}
	}
	return nil
}

func isSubpath(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (l *localFS) List(ctx context.Context, dir string, opts ListOptions) ([]FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, mapLocalErr(err)
	}
	opts = normalizeListOpts(opts)
	cleanDir, err := CleanRelPath(dir)
	if err != nil {
		return nil, err
	}
	osDir, err := l.resolveRel(cleanDir, true)
	if err != nil {
		return nil, err
	}
	var out []FileInfo
	if err := l.walkDir(ctx, osDir, cleanDir, 1, opts, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (l *localFS) walkDir(ctx context.Context, osDir, relDir string, depth int, opts ListOptions, out *[]FileInfo) error {
	if err := ctx.Err(); err != nil {
		return mapLocalErr(err)
	}
	f, err := l.root.Open(osDir)
	if err != nil {
		return mapLocalErr(err)
	}
	entries, err := f.ReadDir(-1)
	_ = f.Close()
	if err != nil {
		return mapLocalErr(err)
	}
	for _, de := range entries {
		if err := ctx.Err(); err != nil {
			return mapLocalErr(err)
		}
		entryOS := de.Name()
		if osDir != "." {
			entryOS = filepath.Join(osDir, de.Name())
		}
		lfi, lErr := l.root.Lstat(entryOS)
		if lErr != nil {
			continue
		}
		isLink := lfi.Mode()&os.ModeSymlink != 0
		nextOS := entryOS
		if isLink {
			if !l.followSymlinks {
				continue
			}
			resolved, rErr := filepath.EvalSymlinks(filepath.Join(l.baseReal, entryOS))
			if rErr != nil || !isSubpath(l.baseReal, resolved) {
				continue
			}
			relTarget, relErr := filepath.Rel(l.baseReal, resolved)
			if relErr != nil {
				continue
			}
			if sfi, sErr := l.root.Stat(relTarget); sErr == nil {
				lfi = sfi
				nextOS = relTarget
			}
		}

		entryRel := de.Name()
		if relDir != "" {
			entryRel = relDir + "/" + de.Name()
		}
		if len(*out) >= opts.MaxEntries {
			return ErrTooManyEntries
		}
		*out = append(*out, FileInfo{
			Name:    de.Name(),
			Path:    entryRel,
			Size:    lfi.Size(),
			ModTime: lfi.ModTime().UTC(),
			IsDir:   lfi.IsDir(),
			Mode:    lfi.Mode(),
		})
		if lfi.IsDir() && opts.Recursive && depth < opts.MaxDepth {
			if err := l.walkDir(ctx, nextOS, entryRel, depth+1, opts, out); err != nil {
				return err
			}
		}
	}
	return nil
}

func (l *localFS) Stat(ctx context.Context, p string) (FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return FileInfo{}, mapLocalErr(err)
	}
	cleanRel, err := CleanRelPath(p)
	if err != nil {
		return FileInfo{}, err
	}
	osRel, err := l.resolveRel(cleanRel, true)
	if err != nil {
		return FileInfo{}, err
	}
	fi, err := l.root.Stat(osRel)
	if err != nil {
		return FileInfo{}, mapLocalErr(err)
	}
	name := fi.Name()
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

func (l *localFS) Open(ctx context.Context, p string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, mapLocalErr(err)
	}
	osRel, err := l.resolveRel(p, true)
	if err != nil {
		return nil, err
	}
	fi, err := l.root.Stat(osRel)
	if err != nil {
		return nil, mapLocalErr(err)
	}
	if fi.IsDir() {
		return nil, ErrIsDir
	}
	f, err := l.root.Open(osRel)
	if err != nil {
		return nil, mapLocalErr(err)
	}
	return f, nil
}

func (l *localFS) Create(ctx context.Context, p string, flags WriteFlags, perm fs.FileMode) (WriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, mapLocalErr(err)
	}
	if err := flags.Validate(); err != nil {
		return nil, err
	}
	cleanRel, err := CleanRelPath(p)
	if err != nil || cleanRel == "" {
		return nil, fmt.Errorf("%w: invalid target path %q", ErrInvalidPath, p)
	}
	osRel, err := l.resolveRel(cleanRel, true)
	if err != nil {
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
	f, err := l.root.OpenFile(osRel, osFlags, perm)
	if err != nil {
		return nil, mapLocalErr(err)
	}
	return f, nil
}

func (l *localFS) Rename(ctx context.Context, from, to string, mode RenameMode) error {
	if err := ctx.Err(); err != nil {
		return mapLocalErr(err)
	}
	fromClean, err := CleanRelPath(from)
	if err != nil || fromClean == "" {
		return fmt.Errorf("%w: invalid source path %q", ErrInvalidPath, from)
	}
	toClean, err := CleanRelPath(to)
	if err != nil || toClean == "" {
		return fmt.Errorf("%w: invalid destination path %q", ErrInvalidPath, to)
	}
	relFrom, err := l.resolveRel(fromClean, true)
	if err != nil {
		return err
	}
	relTo, err := l.resolveRel(toClean, false)
	if err != nil {
		return err
	}
	if mode == RenameFailIfExists {
		if _, statErr := l.root.Lstat(relTo); statErr == nil {
			return ErrExist
		}
	}
	if err := l.root.Rename(relFrom, relTo); err != nil {
		return mapLocalErr(err)
	}
	return nil
}

func (l *localFS) Remove(ctx context.Context, p string) error {
	if err := ctx.Err(); err != nil {
		return mapLocalErr(err)
	}
	cleanRel, err := CleanRelPath(p)
	if err != nil || cleanRel == "" {
		return fmt.Errorf("%w: invalid remove path %q", ErrInvalidPath, p)
	}
	osRel, err := l.resolveRel(cleanRel, true)
	if err != nil {
		return err
	}
	if fi, err := l.root.Lstat(osRel); err == nil && fi.IsDir() {
		return ErrIsDir
	}
	if err := l.root.Remove(osRel); err != nil {
		return mapLocalErr(err)
	}
	return nil
}

func (l *localFS) MkdirAll(ctx context.Context, dir string, perm fs.FileMode) error {
	if err := ctx.Err(); err != nil {
		return mapLocalErr(err)
	}
	cleanRel, err := CleanRelPath(dir)
	if err != nil {
		return err
	}
	if cleanRel == "" {
		return nil
	}
	osRel, err := l.resolveRel(cleanRel, false)
	if err != nil {
		return err
	}
	if perm == 0 {
		perm = 0o750
	}
	if err := l.root.MkdirAll(osRel, perm); err != nil {
		return mapLocalErr(err)
	}
	return nil
}

func (l *localFS) SetModTime(ctx context.Context, p string, t time.Time) error {
	if err := ctx.Err(); err != nil {
		return mapLocalErr(err)
	}
	osRel, err := l.resolveRel(p, true)
	if err != nil {
		return err
	}
	if err := l.root.Chtimes(osRel, t, t); err != nil {
		return mapLocalErr(err)
	}
	return nil
}

func mapLocalErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w: %v", ErrTimeout, err)
	case errors.Is(err, context.Canceled):
		return err
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%w: %v", ErrNotExist, err)
	case errors.Is(err, os.ErrExist):
		return fmt.Errorf("%w: %v", ErrExist, err)
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("%w: %v", ErrPermission, err)
	default:
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "escapes from parent") {
			return fmt.Errorf("%w: %v", ErrInvalidPath, err)
		}
		if strings.Contains(msg, "not a directory") {
			return fmt.Errorf("%w: %v", ErrNotDir, err)
		}
		if strings.Contains(msg, "is a directory") {
			return fmt.Errorf("%w: %v", ErrIsDir, err)
		}
		if strings.Contains(msg, "sharing violation") || strings.Contains(msg, "used by another process") {
			return fmt.Errorf("%w: %v", ErrLocked, err)
		}
		if strings.Contains(msg, "no space left") {
			return fmt.Errorf("%w: %v", ErrNoSpace, err)
		}
		return err
	}
}
