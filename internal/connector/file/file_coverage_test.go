// SPDX-License-Identifier: MPL-2.0

package file

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/vfs"
)

type faultWriteCloser struct {
	writeErr error
	syncErr  error
	closeErr error
}

func (f *faultWriteCloser) Write(p []byte) (int, error) {
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return len(p), nil
}

func (f *faultWriteCloser) Sync() error {
	return f.syncErr
}

func (f *faultWriteCloser) Close() error {
	return f.closeErr
}

type faultVFS struct {
	base      vfs.FS
	mkdirErr  error
	createErr error
	openErr   error
	removeErr error
	renameErr error
	wc        *faultWriteCloser
	rc        io.ReadCloser
}

func (f *faultVFS) Scheme() string { return f.base.Scheme() }
func (f *faultVFS) List(ctx context.Context, dir string, opts vfs.ListOptions) ([]vfs.FileInfo, error) {
	return f.base.List(ctx, dir, opts)
}
func (f *faultVFS) Stat(ctx context.Context, p string) (vfs.FileInfo, error) {
	return f.base.Stat(ctx, p)
}
func (f *faultVFS) Open(ctx context.Context, p string) (io.ReadCloser, error) {
	if f.openErr != nil {
		return nil, f.openErr
	}
	if f.rc != nil {
		return f.rc, nil
	}
	return f.base.Open(ctx, p)
}
func (f *faultVFS) Create(ctx context.Context, p string, flags vfs.WriteFlags, perm fs.FileMode) (vfs.WriteCloser, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	if f.wc != nil {
		return f.wc, nil
	}
	return f.base.Create(ctx, p, flags, perm)
}
func (f *faultVFS) Rename(ctx context.Context, from, to string, mode vfs.RenameMode) error {
	if f.renameErr != nil {
		return f.renameErr
	}
	return f.base.Rename(ctx, from, to, mode)
}
func (f *faultVFS) Remove(ctx context.Context, p string) error {
	if f.removeErr != nil {
		return f.removeErr
	}
	return f.base.Remove(ctx, p)
}
func (f *faultVFS) MkdirAll(ctx context.Context, dir string, perm fs.FileMode) error {
	if f.mkdirErr != nil {
		return f.mkdirErr
	}
	return f.base.MkdirAll(ctx, dir, perm)
}
func (f *faultVFS) SetModTime(ctx context.Context, p string, t time.Time) error {
	return f.base.SetModTime(ctx, p, t)
}
func (f *faultVFS) Capabilities() vfs.Capabilities { return f.base.Capabilities() }
func (f *faultVFS) Close() error                   { return f.base.Close() }

type errReadCloser struct{ err error }

func (e errReadCloser) Read([]byte) (int, error) { return 0, e.err }
func (e errReadCloser) Close() error             { return nil }

func TestWriterErrorBranchesAndDefaults(t *testing.T) {
	ctx := context.Background()
	base, err := vfs.OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })

	boom := errors.New("boom")

	// NewWriter nil fsys and invalid config
	if _, err := NewWriter(nil, nil, nil, DestConfig{}); err == nil {
		t.Fatal("expected error for nil fsys")
	}
	if _, err := NewWriter(base, nil, nil, DestConfig{WriteMode: "bogus"}); err == nil {
		t.Fatal("expected error for invalid write_mode")
	}
	// NewWriter defaults applied when fields omitted
	wDefault, err := NewWriter(base, nil, nil, DestConfig{FilenameTemplate: "x.dat"})
	if err != nil {
		t.Fatalf("NewWriter defaults: %v", err)
	}
	if wDefault.cfg.WriteMode != WriteCreate || wDefault.cfg.DefaultExt != "dat" || wDefault.cfg.AtomicTempSuffix != ".tmp" {
		t.Fatalf("unexpected defaults: %+v", wDefault.cfg)
	}

	// Bad directory traversal
	wBadDir := &Writer{fsys: base, clk: clock.Real(), cfg: DestConfig{Directory: "../escape", WriteMode: WriteCreate}}
	if _, _, err := wBadDir.Write(ctx, []byte("x"), nil); err == nil {
		t.Fatal("expected error for bad dir")
	}

	// Bad filename template
	wBadName, err := NewWriter(base, nil, nil, DestConfig{FilenameTemplate: "ok.txt", Directory: "out"})
	if err != nil {
		t.Fatal(err)
	}
	wBadName.cfg.FilenameTemplate = ".."
	if _, _, err := wBadName.Write(ctx, []byte("x"), nil); err == nil {
		t.Fatal("expected error for bad filename")
	}

	// Append error branches: mkdir, create, write, sync, close
	for _, tc := range []struct {
		name string
		fsys *faultVFS
	}{
		{"mkdir", &faultVFS{base: base, mkdirErr: boom}},
		{"create", &faultVFS{base: base, createErr: boom}},
		{"write", &faultVFS{base: base, wc: &faultWriteCloser{writeErr: boom}}},
		{"sync", &faultVFS{base: base, wc: &faultWriteCloser{syncErr: boom}}},
		{"close", &faultVFS{base: base, wc: &faultWriteCloser{closeErr: boom}}},
	} {
		t.Run("append_"+tc.name, func(t *testing.T) {
			w, err := NewWriter(tc.fsys, nil, nil, DestConfig{Directory: "app", FilenameTemplate: "a.txt", WriteMode: WriteAppend})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := w.Write(ctx, []byte("hi"), nil); !errors.Is(err, boom) {
				t.Fatalf("got err=%v, want %v", err, boom)
			}
		})
	}

	// Atomic create error branches: create, write, sync, close, rename
	for _, tc := range []struct {
		name string
		fsys *faultVFS
	}{
		{"create", &faultVFS{base: base, createErr: boom}},
		{"write", &faultVFS{base: base, wc: &faultWriteCloser{writeErr: boom}}},
		{"sync", &faultVFS{base: base, wc: &faultWriteCloser{syncErr: boom}}},
		{"close", &faultVFS{base: base, wc: &faultWriteCloser{closeErr: boom}}},
		{"rename", &faultVFS{base: base, renameErr: boom}},
	} {
		t.Run("atomic_"+tc.name, func(t *testing.T) {
			w, err := NewWriter(tc.fsys, nil, nil, DestConfig{Directory: "at", FilenameTemplate: "b.txt", WriteMode: WriteCreate})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := w.Write(ctx, []byte("hi"), nil); !errors.Is(err, boom) {
				t.Fatalf("got err=%v, want %v", err, boom)
			}
		})
	}
}

func TestPollerAndPostProcessErrorBranches(t *testing.T) {
	ctx := context.Background()
	db := openTestSQLite(t)
	seen, err := NewSeenStore(db)
	if err != nil {
		t.Fatal(err)
	}
	fc := clock.NewFake(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))

	base, err := vfs.OpenLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })

	// Helper to drop a file
	writeFile := func(rel string, data []byte) vfs.FileInfo {
		wc, err := base.Create(ctx, rel, vfs.FlagCreate|vfs.FlagTrunc, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = wc.Write(data)
		_ = wc.Close()
		fi, err := base.Stat(ctx, rel)
		if err != nil {
			t.Fatal(err)
		}
		return fi
	}

	// NewPoller validation errors
	noopHandler := func(context.Context, []byte, IngestMetadata) error { return nil }
	if _, err := NewPoller(nil, seen, fc, "f", "n", SourceConfig{}, noopHandler); err == nil {
		t.Fatal("expected nil fsys error")
	}
	if _, err := NewPoller(base, seen, fc, "f", "n", SourceConfig{}, nil); err == nil {
		t.Fatal("expected nil handler error")
	}

	// processEntry: seen "error" skipped, seen "done" resumes post-process
	errEntry := writeFile("err.txt", []byte("bad"))
	_ = seen.MarkError(ctx, "f1", "n1", errEntry.Path, errEntry.Size, errEntry.ModTime.UTC().UnixNano(), "prev", fc.Now().UnixNano())
	p, err := NewPoller(base, seen, fc, "f1", "n1", SourceConfig{PostProcess: PostDelete}, noopHandler)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.processEntry(ctx, errEntry); err != nil {
		t.Fatalf("expected nil on previously errored entry, got %v", err)
	}

	// processEntry: seen "done" resumes delete (including ErrNotExist tolerance)
	doneEntry := writeFile("done.txt", []byte("ok"))
	_, _ = seen.TryClaim(ctx, "f1", "n1", doneEntry.Path, doneEntry.Size, doneEntry.ModTime.UTC().UnixNano(), "", fc.Now().UnixNano())
	_ = seen.MarkDone(ctx, "f1", "n1", doneEntry.Path, doneEntry.Size, doneEntry.ModTime.UTC().UnixNano(), fc.Now().UnixNano())
	_ = base.Remove(ctx, doneEntry.Path) // already removed -> ErrNotExist returns nil
	if err := p.processEntry(ctx, doneEntry); err != nil {
		t.Fatalf("expected ErrNotExist tolerated in runPostProcess delete, got %v", err)
	}

	// processEntry: open error and read error mark seen error
	boom := errors.New("io boom")
	openFailFS := &faultVFS{base: base, openErr: boom}
	openEntry := writeFile("openfail.txt", []byte("data"))
	pOpen, err := NewPoller(openFailFS, seen, fc, "f1", "n2", SourceConfig{PostProcess: PostNone}, noopHandler)
	if err != nil {
		t.Fatal(err)
	}
	if err := pOpen.processEntry(ctx, openEntry); !errors.Is(err, boom) {
		t.Fatalf("open fail: got %v, want %v", err, boom)
	}

	readFailFS := &faultVFS{base: base, rc: errReadCloser{err: boom}}
	readEntry := writeFile("readfail.txt", []byte("data"))
	pRead, err := NewPoller(readFailFS, seen, fc, "f1", "n3", SourceConfig{PostProcess: PostNone}, noopHandler)
	if err != nil {
		t.Fatal(err)
	}
	if err := pRead.processEntry(ctx, readEntry); !errors.Is(err, boom) {
		t.Fatalf("read fail: got %v, want %v", err, boom)
	}

	// processEntry: oversized file quarantined / marked error
	bigEntry := writeFile("big.txt", []byte("0123456789abcdef"))
	pBig, err := NewPoller(base, seen, fc, "f1", "n4", SourceConfig{MaxFileSize: 4, PostProcess: PostMove, MoveToDir: "done", ErrorDir: "err"}, noopHandler)
	if err != nil {
		t.Fatal(err)
	}
	if err := pBig.processEntry(ctx, bigEntry); !errors.Is(err, vfs.ErrTooLarge) {
		t.Fatalf("big entry: got %v, want ErrTooLarge", err)
	}

	// processEntry: invalid batch split marks error
	badJSON := writeFile("bad.json", []byte("{not json"))
	pBatch, err := NewPoller(base, seen, fc, "f1", "n5", SourceConfig{BatchMode: BatchJSONArray, PostProcess: PostNone}, noopHandler)
	if err != nil {
		t.Fatal(err)
	}
	if err := pBatch.processEntry(ctx, badJSON); err == nil {
		t.Fatal("expected batch split error")
	}

	// runPostProcess: move with collision policies overwrite and fail, plus unknown policy
	if err := p.runPostProcess(ctx, doneEntry); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
	pUnk := &Poller{fsys: base, cfg: SourceConfig{PostProcess: "custom_noop"}}
	if err := pUnk.runPostProcess(ctx, doneEntry); err != nil {
		t.Fatalf("unknown post_process: %v", err)
	}

	_ = base.MkdirAll(ctx, "arch", 0o750)
	writeFile("arch/dup.txt", []byte("old"))
	mv1 := writeFile("dup.txt", []byte("new1"))
	pFail := &Poller{fsys: base, cfg: SourceConfig{PostProcess: PostMove, MoveToDir: "arch", CollisionPolicy: CollisionFail}}
	if err := pFail.runPostProcess(ctx, mv1); !errors.Is(err, vfs.ErrExist) {
		t.Fatalf("collision fail: got %v, want ErrExist", err)
	}
	pOver := &Poller{fsys: base, cfg: SourceConfig{PostProcess: PostMove, MoveToDir: "arch", CollisionPolicy: CollisionOverwrite}}
	if err := pOver.runPostProcess(ctx, mv1); err != nil {
		t.Fatalf("collision overwrite: %v", err)
	}
	if err := pOver.moveWithCollision(ctx, mv1, "../bad", CollisionSuffix); err == nil {
		t.Fatal("expected bad targetDir error")
	}
}

func TestParseConfigsMsAliasesAndErrors(t *testing.T) {
	if _, err := ParseSourceConfig(json.RawMessage(`{bad`)); err == nil {
		t.Fatal("expected error for invalid source json")
	}
	srcCfg, err := ParseSourceConfig(json.RawMessage(`{
		"scheme": "sftp",
		"poll_interval_ms": 250,
		"quiet_period_ms": 100,
		"vfs": {"connect_timeout_ms": 3000, "op_timeout_ms": 4000}
	}`))
	if err != nil {
		t.Fatalf("ParseSourceConfig: %v", err)
	}
	if srcCfg.VFS.Scheme != "sftp" || srcCfg.PollInterval != 250*time.Millisecond || srcCfg.QuietPeriod != 100*time.Millisecond ||
		srcCfg.VFS.ConnectTimeout != 3*time.Second || srcCfg.VFS.OpTimeout != 4*time.Second {
		t.Fatalf("unexpected srcCfg: %+v", srcCfg)
	}

	if _, err := ParseDestConfig(json.RawMessage(`{bad`)); err == nil {
		t.Fatal("expected error for invalid dest json")
	}
	dstCfg, err := ParseDestConfig(json.RawMessage(`{
		"scheme": "ftp",
		"vfs": {"connect_timeout_ms": 1500, "op_timeout_ms": 2500}
	}`))
	if err != nil {
		t.Fatalf("ParseDestConfig: %v", err)
	}
	if dstCfg.VFS.Scheme != "ftp" || dstCfg.VFS.ConnectTimeout != 1500*time.Millisecond || dstCfg.VFS.OpTimeout != 2500*time.Millisecond {
		t.Fatalf("unexpected dstCfg: %+v", dstCfg)
	}

	// Verify SplitBatch error on unknown mode
	if _, err := SplitBatch("json_array", []byte(strings.Repeat(" ", 1)+"not-array"), 0); err == nil {
		t.Fatal("expected error on invalid json array")
	}
}
