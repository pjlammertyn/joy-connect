// SPDX-License-Identifier: MPL-2.0

package file

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
	"github.com/pjlammertyn/joy-connect/internal/vfs"
)

func openTestSQLite(t *testing.T) *sqlite.Store {
	t.Helper()
	st, err := sqlite.Open(context.Background(), sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "fileconn.db"),
		Durability: sqlite.DurabilityNormal,
		ReaderPool: 2,
		Clock:      clock.NewFake(time.Unix(1700000000, 0)),
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestConfigValidationAndBatchSplitting(t *testing.T) {
	if _, err := ParseSourceConfig([]byte(`{"directory":"in"}`)); err != nil {
		t.Fatalf("ParseSourceConfig: %v", err)
	}
	if _, err := ParseDestConfig([]byte(`{"directory":"out"}`)); err != nil {
		t.Fatalf("ParseDestConfig: %v", err)
	}
	badSrc := SourceConfig{BatchMode: "weird", PostProcess: "move", CollisionPolicy: "bad", IncludeRegex: "[", ExcludeRegex: "[", MaxFileSize: -1}
	if fe := ValidateSourceConfig(badSrc); len(fe) < 6 {
		t.Fatalf("expected >= 6 validation errors, got %+v", fe)
	}
	badDst := DestConfig{WriteMode: "bogus", FilenameTemplate: ""}
	if fe := ValidateDestConfig(badDst); len(fe) < 2 {
		t.Fatalf("expected >= 2 dest validation errors, got %+v", fe)
	}

	// Batch: none
	parts, err := SplitBatch(BatchNone, []byte("abc"), 0)
	if err != nil || len(parts) != 1 || string(parts[0]) != "abc" {
		t.Fatalf("BatchNone = (%v, %v)", parts, err)
	}
	// Batch: lines
	parts, err = SplitBatch(BatchLines, []byte("line1\r\n\n  \r\nline2\n"), 0)
	if err != nil || len(parts) != 2 || string(parts[1]) != "line2" {
		t.Fatalf("BatchLines = (%v, %v)", parts, err)
	}
	// Batch: hl7v2 with FHS/BHS/BTS/FTS wrappers
	hl7 := "FHS|^~\\&\rBHS|^~\\&\rMSH|^~\\&|A|B|C|D|20250101||ADT^A01|1|P|2.5\rPID|1||101\rMSH|^~\\&|A|B|C|D|20250101||ORU^R01|2|P|2.5\rPID|1||102\rBTS|2\rFTS|1\r"
	parts, err = SplitBatch(BatchHL7v2, []byte(hl7), 0)
	if err != nil || len(parts) != 2 {
		t.Fatalf("BatchHL7v2 = (%d parts, %v)", len(parts), err)
	}
	if _, err := SplitBatch(BatchHL7v2, []byte("PID|1||no-msh"), 0); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("empty hl7 batch err = %v", err)
	}
	// Batch: json_array
	parts, err = SplitBatch(BatchJSONArray, []byte(`[{"id":1},{"id":2.50}]`), 0)
	if err != nil || len(parts) != 2 || string(parts[1]) != `{"id":2.50}` {
		t.Fatalf("BatchJSONArray = (%q, %v)", parts, err)
	}
	if _, err := SplitBatch(BatchJSONArray, []byte(`{"not":"array"}`), 0); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("non-array json err = %v", err)
	}
	if _, err := SplitBatch(BatchLines, []byte("a\nb\nc"), 2); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("maxItems err = %v", err)
	}
}

func TestPollerQuietPeriodIdempotencyFilteringAndPostProcess(t *testing.T) {
	ctx := context.Background()
	db := openTestSQLite(t)
	seen, err := NewSeenStore(db)
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(time.Unix(1700000000, 0))
	root := t.TempDir()
	fsys, err := vfs.OpenLocal(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()

	if err := os.MkdirAll(filepath.Join(root, "in"), 0o750); err != nil {
		t.Fatal(err)
	}
	// Seed files: 1 valid, 1 temp ignored, 1 excluded glob, 1 oversized
	if err := os.WriteFile(filepath.Join(root, "in", "a.hl7"), []byte("line1\nline2\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "in", "draft.hl7.tmp"), []byte("ignore"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "in", "skip.bak"), []byte("ignore"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "in", "big.hl7"), []byte("01234567890123456789"), 0o640); err != nil {
		t.Fatal(err)
	}

	var count atomic.Int32
	poller, err := NewPoller(fsys, seen, clk, "f1", "in1", SourceConfig{
		Directory:       "in",
		IncludeGlob:     "*.hl7",
		ExcludeGlob:     "skip.*",
		QuietPeriod:     10 * time.Second,
		MaxFileSize:     16,
		BatchMode:       BatchLines,
		PostProcess:     PostMove,
		MoveToDir:       "archive",
		CollisionPolicy: CollisionSuffix,
		ErrorDir:        "errdir",
	}, func(_ context.Context, payload []byte, meta IngestMetadata) error {
		count.Add(1)
		if meta.BatchSize != 2 {
			return fmt.Errorf("unexpected batch size %d", meta.BatchSize)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Poll 1: observed, not quiet yet -> 0 processed
	if err := poller.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce #1: %v", err)
	}
	if count.Load() != 0 {
		t.Fatalf("count after poll #1 = %d, want 0 (quiet period)", count.Load())
	}

	// Advance clock past quiet period -> Poll 2 processes a.hl7 (2 lines) and quarantines big.hl7
	clk.Advance(15 * time.Second)
	if err := poller.PollOnce(ctx); err != nil {
		t.Fatalf("PollOnce #2: %v", err)
	}
	if count.Load() != 2 {
		t.Fatalf("count after poll #2 = %d, want 2", count.Load())
	}
	if _, err := fsys.Stat(ctx, "archive/a.hl7"); err != nil {
		t.Fatalf("expected archived file: %v", err)
	}
	if _, err := fsys.Stat(ctx, "errdir/big.hl7"); err != nil {
		t.Fatalf("expected quarantined big.hl7: %v", err)
	}

	// Simulate crash recovery: place an identical-size/mtime file that was already marked 'done' -> must NOT duplicate ingest, only resume post-process move with _1 suffix
	fiArch, _ := fsys.Stat(ctx, "archive/a.hl7")
	dupPath := filepath.Join(root, "in", "a.hl7")
	_ = os.WriteFile(dupPath, []byte("line1\nline2\n"), 0o640)
	_ = os.Chtimes(dupPath, fiArch.ModTime, fiArch.ModTime)

	pNoQuiet, err := NewPoller(fsys, seen, clk, "f1", "in1", SourceConfig{
		Directory:       "in",
		IncludeGlob:     "*.hl7",
		BatchMode:       BatchLines,
		PostProcess:     PostMove,
		MoveToDir:       "archive",
		CollisionPolicy: CollisionSuffix,
	}, func(_ context.Context, _ []byte, _ IngestMetadata) error {
		count.Add(1)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pNoQuiet.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if count.Load() != 2 {
		t.Fatalf("idempotent replay re-ingested duplicate (count=%d)", count.Load())
	}
	if _, err := fsys.Stat(ctx, "archive/a_1.hl7"); err != nil {
		t.Fatalf("expected suffix-deduped move archive/a_1.hl7: %v", err)
	}

	// Prune old file_seen rows
	pruned, err := seen.PruneOlderThan(ctx, "f1", "in1", clk.Now().Add(time.Hour).UnixNano())
	if err != nil || pruned < 1 {
		t.Fatalf("PruneOlderThan = (%d, %v)", pruned, err)
	}
}

func TestWriterAtomicCreateOverwriteAppendAndCleanup(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 5, 1, 10, 20, 30, 0, time.UTC))
	root := t.TempDir()
	fsys, err := vfs.OpenLocal(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()

	// WriteMode = create (fail if exists)
	wCreate, err := NewWriter(fsys, clk, nil, DestConfig{
		Directory:        "out",
		FilenameTemplate: "{flow_id}_{message_id}_{ts}.{ext}",
		WriteMode:        WriteCreate,
		DefaultExt:       "hl7",
	})
	if err != nil {
		t.Fatal(err)
	}
	p1, retryable, err := wCreate.Write(ctx, []byte("msg-1"), map[string]string{"flow_id": "f1", "message_id": "10"})
	if err != nil || retryable || p1 != "out/f1_10_20260501T102030Z.hl7" {
		t.Fatalf("Write create = (%q, %v, %v)", p1, retryable, err)
	}
	// Collision in create mode -> ErrExist (permanent, not retryable)
	if _, r2, err := wCreate.Write(ctx, []byte("msg-1b"), map[string]string{"flow_id": "f1", "message_id": "10"}); !errors.Is(err, vfs.ErrExist) || r2 {
		t.Fatalf("second Write create = (retryable=%v, err=%v)", r2, err)
	}

	// Verify no orphan .tmp files remain
	entries, _ := fsys.List(ctx, "out", vfs.ListOptions{})
	for _, e := range entries {
		if filepath.Ext(e.Name) == ".tmp" {
			t.Fatalf("leftover temp file %q", e.Name)
		}
	}

	// WriteMode = overwrite
	wOver, _ := NewWriter(fsys, clk, nil, DestConfig{
		Directory:        "out",
		FilenameTemplate: "{flow_id}_{message_id}_{ts}.{ext}",
		WriteMode:        WriteOverwrite,
		DefaultExt:       "hl7",
	})
	if _, _, err := wOver.Write(ctx, []byte("msg-2"), map[string]string{"flow_id": "f1", "message_id": "10"}); err != nil {
		t.Fatalf("Write overwrite: %v", err)
	}
	data, _ := os.ReadFile(filepath.Join(root, "out", "f1_10_20260501T102030Z.hl7"))
	if string(data) != "msg-2" {
		t.Fatalf("overwritten content = %q", data)
	}

	// WriteMode = append
	wApp, _ := NewWriter(fsys, clk, nil, DestConfig{
		Directory:        "out",
		FilenameTemplate: "log.txt",
		WriteMode:        WriteAppend,
	})
	_, _, _ = wApp.Write(ctx, []byte("a\n"), nil)
	_, _, _ = wApp.Write(ctx, []byte("b\n"), nil)
	appData, _ := os.ReadFile(filepath.Join(root, "out", "log.txt"))
	if string(appData) != "a\nb\n" {
		t.Fatalf("appended content = %q", appData)
	}

	// Start/Stop smoke
	poller, _ := NewPoller(fsys, nil, clk, "f1", "in1", SourceConfig{
		Directory:    "out",
		PollInterval: 20 * time.Millisecond,
		PostProcess:  PostNone,
	}, func(_ context.Context, _ []byte, _ IngestMetadata) error { return nil })
	poller.Start(ctx)
	time.Sleep(35 * time.Millisecond)
	poller.Stop()
}

func TestFileConnectorEdgeCasesAndPostProcessing(t *testing.T) {
	ctx := context.Background()
	if _, err := NewSeenStore(nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("NewSeenStore(nil) = %v", err)
	}
	if _, err := NewPoller(nil, nil, nil, "f", "n", SourceConfig{}, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("NewPoller(nil) = %v", err)
	}
	root := t.TempDir()
	fsys, err := vfs.OpenLocal(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsys.Close() }()

	if _, err := NewPoller(fsys, nil, nil, "f", "n", SourceConfig{}, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("NewPoller(nil handler) = %v", err)
	}
	if _, err := NewPoller(fsys, nil, nil, "f", "n", SourceConfig{BatchMode: "invalid"}, func(_ context.Context, _ []byte, _ IngestMetadata) error { return nil }); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("NewPoller(invalid cfg) = %v", err)
	}
	if _, err := NewWriter(nil, nil, nil, DestConfig{}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("NewWriter(nil) = %v", err)
	}
	if _, err := NewWriter(fsys, nil, nil, DestConfig{WriteMode: "bad", FilenameTemplate: "x"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("NewWriter(invalid cfg) = %v", err)
	}

	// Regex filter + PostDelete + CollisionOverwrite + CollisionFail
	_ = os.MkdirAll(filepath.Join(root, "del"), 0o750)
	_ = os.WriteFile(filepath.Join(root, "del", "keep.txt"), []byte("hello"), 0o640)
	_ = os.WriteFile(filepath.Join(root, "del", "skip.txt"), []byte("ignore"), 0o640)
	pDel, err := NewPoller(fsys, nil, nil, "f", "n1", SourceConfig{
		Directory:    "del",
		IncludeRegex: `^keep\.txt$`,
		ExcludeRegex: `^skip`,
		PostProcess:  PostDelete,
	}, func(_ context.Context, _ []byte, _ IngestMetadata) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := pDel.PollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := fsys.Stat(ctx, "del/keep.txt"); !errors.Is(err, vfs.ErrNotExist) {
		t.Fatalf("PostDelete keep.txt still exists: %v", err)
	}

	// CollisionOverwrite + handler failure -> ErrorDir
	_ = os.MkdirAll(filepath.Join(root, "mv"), 0o750)
	_ = os.MkdirAll(filepath.Join(root, "dst"), 0o750)
	_ = os.WriteFile(filepath.Join(root, "dst", "x.dat"), []byte("old"), 0o640)
	_ = os.WriteFile(filepath.Join(root, "mv", "x.dat"), []byte("new"), 0o640)
	pOver, _ := NewPoller(fsys, nil, nil, "f", "n2", SourceConfig{
		Directory:       "mv",
		PostProcess:     PostMove,
		MoveToDir:       "dst",
		CollisionPolicy: CollisionOverwrite,
	}, func(_ context.Context, _ []byte, _ IngestMetadata) error { return nil })
	_ = pOver.PollOnce(ctx)
	gotOver, _ := os.ReadFile(filepath.Join(root, "dst", "x.dat"))
	if string(gotOver) != "new" {
		t.Fatalf("CollisionOverwrite = %q, want new", gotOver)
	}

	// Handler returns error -> moved to ErrorDir
	_ = os.WriteFile(filepath.Join(root, "mv", "bad.dat"), []byte("boom"), 0o640)
	pErr, _ := NewPoller(fsys, nil, nil, "f", "n3", SourceConfig{
		Directory:   "mv",
		PostProcess: PostNone,
		ErrorDir:    "errq",
	}, func(_ context.Context, _ []byte, _ IngestMetadata) error { return errors.New("downstream boom") })
	_ = pErr.PollOnce(ctx)
	if _, err := fsys.Stat(ctx, "errq/bad.dat"); err != nil {
		t.Fatalf("expected bad.dat in errq: %v", err)
	}
}
