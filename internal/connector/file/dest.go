// SPDX-License-Identifier: MPL-2.0

package file

import (
	"context"
	"fmt"
	"path"
	"strings"

	jclk "github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/vfs"
)

// Writer writes outbound payloads over vfs.FS atomically using temp file + Sync + Rename.
type Writer struct {
	fsys vfs.FS
	clk  jclk.Clock
	idg  *ids.Generator
	cfg  DestConfig
}

// NewWriter validates DestConfig and constructs a Writer.
func NewWriter(fsys vfs.FS, clk jclk.Clock, idg *ids.Generator, cfg DestConfig) (*Writer, error) {
	if fsys == nil {
		return nil, errs.New(errs.KindValidation, "nil_vfs", "VFS filesystem is required")
	}
	if fe := ValidateDestConfig(cfg); len(fe) > 0 {
		return nil, errs.Validation("invalid file destination configuration", fe...)
	}
	if clk == nil {
		clk = jclk.Real()
	}
	if idg == nil {
		idg = ids.NewGenerator(clk, nil)
	}
	if cfg.FilenameTemplate == "" {
		cfg.FilenameTemplate = "{message_id}_{ts}.{ext}"
	}
	if cfg.WriteMode == "" {
		cfg.WriteMode = WriteCreate
	}
	if cfg.AtomicTempSuffix == "" {
		cfg.AtomicTempSuffix = ".tmp"
	}
	if cfg.DefaultExt == "" {
		cfg.DefaultExt = "dat"
	}
	return &Writer{
		fsys: fsys,
		clk:  clk,
		idg:  idg,
		cfg:  cfg,
	}, nil
}

// Write delivers payload according to WriteMode, returning relative writtenPath and retryable classification.
func (w *Writer) Write(ctx context.Context, payload []byte, vars map[string]string) (string, bool, error) {
	dir, err := vfs.CleanRelPath(w.cfg.Directory)
	if err != nil {
		return "", false, err
	}
	createDirs := true
	if w.cfg.CreateDirs != nil {
		createDirs = *w.cfg.CreateDirs
	}
	if createDirs && dir != "" {
		if err := w.fsys.MkdirAll(ctx, dir, 0o750); err != nil {
			return "", vfs.IsRetryable(err), err
		}
	}

	rawName := w.renderFilename(vars)
	winSafe := w.fsys.Scheme() == "smb" || !w.fsys.Capabilities().CaseSensitive
	cleanName, err := vfs.SanitizeFilename(rawName, winSafe)
	if err != nil {
		return "", false, err
	}

	targetPath := cleanName
	if dir != "" {
		targetPath = dir + "/" + cleanName
	}

	mode := strings.ToLower(strings.TrimSpace(w.cfg.WriteMode))
	if mode == WriteAppend {
		wc, err := w.fsys.Create(ctx, targetPath, vfs.FlagCreate|vfs.FlagAppend, 0o640)
		if err != nil {
			return "", vfs.IsRetryable(err), err
		}
		if _, wErr := wc.Write(payload); wErr != nil {
			_ = wc.Close()
			return "", vfs.IsRetryable(wErr), wErr
		}
		if sErr := wc.Sync(); sErr != nil {
			_ = wc.Close()
			return "", vfs.IsRetryable(sErr), sErr
		}
		if cErr := wc.Close(); cErr != nil {
			return "", vfs.IsRetryable(cErr), cErr
		}
		return targetPath, false, nil
	}

	uid, err := w.idg.New()
	if err != nil {
		return "", true, err
	}
	tmpName := fmt.Sprintf(".%s.%s%s", cleanName, string(uid), w.cfg.AtomicTempSuffix)
	tmpPath := tmpName
	if dir != "" {
		tmpPath = dir + "/" + tmpName
	}

	wc, err := w.fsys.Create(ctx, tmpPath, vfs.FlagCreate|vfs.FlagExcl, 0o640)
	if err != nil {
		return "", vfs.IsRetryable(err), err
	}
	if _, wErr := wc.Write(payload); wErr != nil {
		_ = wc.Close()
		_ = w.fsys.Remove(ctx, tmpPath)
		return "", vfs.IsRetryable(wErr), wErr
	}
	if sErr := wc.Sync(); sErr != nil {
		_ = wc.Close()
		_ = w.fsys.Remove(ctx, tmpPath)
		return "", vfs.IsRetryable(sErr), sErr
	}
	if cErr := wc.Close(); cErr != nil {
		_ = w.fsys.Remove(ctx, tmpPath)
		return "", vfs.IsRetryable(cErr), cErr
	}

	rnMode := vfs.RenameFailIfExists
	if mode == WriteOverwrite {
		rnMode = vfs.RenameOverwrite
	}
	if rErr := w.fsys.Rename(ctx, tmpPath, targetPath, rnMode); rErr != nil {
		_ = w.fsys.Remove(ctx, tmpPath)
		return "", vfs.IsRetryable(rErr), rErr
	}
	return targetPath, false, nil
}

func (w *Writer) renderFilename(vars map[string]string) string {
	now := w.clk.Now().UTC()
	ts := now.Format("20060102T150405Z")
	ext := w.cfg.DefaultExt
	msgID := ""
	flowID := ""
	nodeID := ""
	if vars != nil {
		if v := vars["ext"]; v != "" {
			ext = strings.TrimPrefix(v, ".")
		}
		msgID = vars["message_id"]
		flowID = vars["flow_id"]
		nodeID = vars["node_id"]
	}
	repl := strings.NewReplacer(
		"{message_id}", msgID,
		"{flow_id}", flowID,
		"{node_id}", nodeID,
		"{ts}", ts,
		"{ext}", ext,
		"${message.id}", msgID,
		"${timestamp}", ts,
	)
	out := repl.Replace(w.cfg.FilenameTemplate)
	out = strings.ReplaceAll(out, "/", "_")
	out = strings.ReplaceAll(out, "\\", "_")
	return path.Base(out)
}
