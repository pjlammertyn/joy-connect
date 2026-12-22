// SPDX-License-Identifier: MPL-2.0

package file

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	jclk "github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/vfs"
)

// IngestMetadata accompanies every payload dispatched by Poller.
type IngestMetadata struct {
	Path       string
	Name       string
	Size       int64
	ModTimeNs  int64
	BatchIndex int
	BatchSize  int
}

// MessageHandler processes one ingested payload (file or batch item).
type MessageHandler func(ctx context.Context, payload []byte, meta IngestMetadata) error

type obsState struct {
	size      int64
	mtimeNs   int64
	firstSeen time.Time
}

// Poller periodically lists a confined VFS directory, checks file stability using
// local observation time, splits batches, tracks file_seen idempotency, and runs post-processing.
type Poller struct {
	fsys    vfs.FS
	seen    *SeenStore
	clk     jclk.Clock
	flowID  string
	nodeID  string
	cfg     SourceConfig
	handler MessageHandler

	incRe *regexp.Regexp
	excRe *regexp.Regexp

	mu       sync.Mutex
	observed map[string]obsState
	cancel   context.CancelFunc
	done     chan struct{}
}

// NewPoller validates SourceConfig and builds a Poller.
func NewPoller(fsys vfs.FS, seen *SeenStore, clk jclk.Clock, flowID, nodeID string, cfg SourceConfig, handler MessageHandler) (*Poller, error) {
	if fsys == nil {
		return nil, errs.New(errs.KindValidation, "nil_vfs", "VFS filesystem is required")
	}
	if handler == nil {
		return nil, errs.New(errs.KindValidation, "nil_handler", "message handler is required")
	}
	if fe := ValidateSourceConfig(cfg); len(fe) > 0 {
		return nil, errs.Validation("invalid file source configuration", fe...)
	}
	if clk == nil {
		clk = jclk.Real()
	}
	if cfg.MaxFileSize <= 0 {
		cfg.MaxFileSize = DefaultMaxFileSize
	}
	var incRe, excRe *regexp.Regexp
	var err error
	if cfg.IncludeRegex != "" {
		if incRe, err = regexp.Compile(cfg.IncludeRegex); err != nil {
			return nil, err
		}
	}
	if cfg.ExcludeRegex != "" {
		if excRe, err = regexp.Compile(cfg.ExcludeRegex); err != nil {
			return nil, err
		}
	}
	return &Poller{
		fsys:     fsys,
		seen:     seen,
		clk:      clk,
		flowID:   flowID,
		nodeID:   nodeID,
		cfg:      cfg,
		handler:  handler,
		incRe:    incRe,
		excRe:    excRe,
		observed: make(map[string]obsState),
	}, nil
}

// Start runs background polling until Stop is called or ctx is cancelled.
func (p *Poller) Start(ctx context.Context) {
	p.mu.Lock()
	if p.cancel != nil {
		p.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	p.cancel = cancel
	p.done = done
	p.mu.Unlock()

	interval := p.cfg.PollInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}

	go func() {
		defer close(done)
		_ = p.PollOnce(runCtx)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				_ = p.PollOnce(runCtx)
			}
		}
	}()
}

// Stop cancels polling and waits for any active PollOnce to exit.
func (p *Poller) Stop() {
	p.mu.Lock()
	cancel := p.cancel
	done := p.done
	p.cancel = nil
	p.done = nil
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// PollOnce performs one sequential poll cycle without overlapping.
func (p *Poller) PollOnce(ctx context.Context) error {
	dir, err := vfs.CleanRelPath(p.cfg.Directory)
	if err != nil {
		return err
	}
	entries, err := p.fsys.List(ctx, dir, vfs.ListOptions{})
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })

	present := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry.IsDir || !p.matchesFilters(entry.Name) {
			continue
		}
		present[entry.Path] = struct{}{}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_ = p.processEntry(ctx, entry)
	}

	// Prune missing files from local observation cache.
	p.mu.Lock()
	for k := range p.observed {
		if _, ok := present[k]; !ok {
			delete(p.observed, k)
		}
	}
	p.mu.Unlock()
	return nil
}

func (p *Poller) matchesFilters(name string) bool {
	if strings.HasSuffix(name, ".tmp") || strings.HasSuffix(name, ".part") || strings.HasSuffix(name, ".lock") ||
		strings.HasPrefix(name, ".") || strings.HasPrefix(name, "~") {
		return false
	}
	if p.cfg.ExcludeGlob != "" {
		for _, pat := range strings.Split(p.cfg.ExcludeGlob, ";") {
			pat = strings.TrimSpace(pat)
			if pat == "" {
				continue
			}
			if ok, _ := path.Match(pat, name); ok {
				return false
			}
		}
	}
	if p.excRe != nil && p.excRe.MatchString(name) {
		return false
	}
	if p.cfg.IncludeGlob != "" {
		ok, _ := path.Match(p.cfg.IncludeGlob, name)
		if !ok {
			return false
		}
	}
	if p.incRe != nil && !p.incRe.MatchString(name) {
		return false
	}
	return true
}

func (p *Poller) isReady(entry vfs.FileInfo) bool {
	if p.cfg.QuietPeriod <= 0 {
		return true
	}
	now := p.clk.Now()
	mtimeNs := entry.ModTime.UTC().UnixNano()

	p.mu.Lock()
	defer p.mu.Unlock()
	obs, ok := p.observed[entry.Path]
	if !ok || obs.size != entry.Size || obs.mtimeNs != mtimeNs {
		p.observed[entry.Path] = obsState{
			size:      entry.Size,
			mtimeNs:   mtimeNs,
			firstSeen: now,
		}
		return false
	}
	return now.Sub(obs.firstSeen) >= p.cfg.QuietPeriod
}

func (p *Poller) processEntry(ctx context.Context, entry vfs.FileInfo) error {
	if !p.isReady(entry) {
		return nil
	}
	mtimeNs := entry.ModTime.UTC().UnixNano()

	if p.seen != nil {
		st, err := p.seen.Status(ctx, p.flowID, p.nodeID, entry.Path, entry.Size, mtimeNs)
		if err != nil {
			return err
		}
		if st == "done" {
			// A previous run stored the message but crashed before post-process completed: resume post-process cleanly.
			return p.runPostProcess(ctx, entry)
		}
		if st == "error" {
			return nil
		}
	}

	if entry.Size > p.cfg.MaxFileSize {
		err := fmt.Errorf("%w: size %d exceeds max_file_size %d", vfs.ErrTooLarge, entry.Size, p.cfg.MaxFileSize)
		p.quarantineOrMarkError(ctx, entry, mtimeNs, err)
		return err
	}

	if p.seen != nil {
		claimed, err := p.seen.TryClaim(ctx, p.flowID, p.nodeID, entry.Path, entry.Size, mtimeNs, "", p.clk.Now().UnixNano())
		if err != nil || !claimed {
			return err
		}
	}

	rc, err := p.fsys.Open(ctx, entry.Path)
	if err != nil {
		if p.seen != nil {
			_ = p.seen.MarkError(ctx, p.flowID, p.nodeID, entry.Path, entry.Size, mtimeNs, err.Error(), p.clk.Now().UnixNano())
		}
		return err
	}
	data, readErr := io.ReadAll(io.LimitReader(rc, p.cfg.MaxFileSize+1))
	_ = rc.Close()
	if readErr != nil {
		if p.seen != nil {
			_ = p.seen.MarkError(ctx, p.flowID, p.nodeID, entry.Path, entry.Size, mtimeNs, readErr.Error(), p.clk.Now().UnixNano())
		}
		return readErr
	}
	if int64(len(data)) > p.cfg.MaxFileSize {
		err := fmt.Errorf("%w: read bytes exceed max_file_size", vfs.ErrTooLarge)
		p.quarantineOrMarkError(ctx, entry, mtimeNs, err)
		return err
	}

	// Re-stat guard: detect concurrent writer modification mid-read.
	if after, stErr := p.fsys.Stat(ctx, entry.Path); stErr == nil {
		if after.Size != entry.Size || after.ModTime.UTC().UnixNano() != mtimeNs {
			return nil
		}
	}

	parts, err := SplitBatch(p.cfg.BatchMode, data, p.cfg.MaxBatchItems)
	if err != nil {
		p.quarantineOrMarkError(ctx, entry, mtimeNs, err)
		return err
	}

	for idx, part := range parts {
		meta := IngestMetadata{
			Path:       entry.Path,
			Name:       entry.Name,
			Size:       entry.Size,
			ModTimeNs:  mtimeNs,
			BatchIndex: idx,
			BatchSize:  len(parts),
		}
		if err := p.handler(ctx, part, meta); err != nil {
			p.quarantineOrMarkError(ctx, entry, mtimeNs, err)
			return err
		}
	}

	if p.seen != nil {
		if err := p.seen.MarkDone(ctx, p.flowID, p.nodeID, entry.Path, entry.Size, mtimeNs, p.clk.Now().UnixNano()); err != nil {
			return err
		}
	}
	return p.runPostProcess(ctx, entry)
}

func (p *Poller) quarantineOrMarkError(ctx context.Context, entry vfs.FileInfo, mtimeNs int64, cause error) {
	if p.seen != nil {
		_ = p.seen.MarkError(ctx, p.flowID, p.nodeID, entry.Path, entry.Size, mtimeNs, cause.Error(), p.clk.Now().UnixNano())
	}
	if strings.TrimSpace(p.cfg.ErrorDir) != "" {
		_ = p.moveWithCollision(ctx, entry, p.cfg.ErrorDir, CollisionSuffix)
	}
}

func (p *Poller) runPostProcess(ctx context.Context, entry vfs.FileInfo) error {
	switch strings.ToLower(p.cfg.PostProcess) {
	case PostNone:
		return nil
	case "", PostDelete:
		err := p.fsys.Remove(ctx, entry.Path)
		if errors.Is(err, vfs.ErrNotExist) {
			return nil
		}
		return err
	case PostMove:
		return p.moveWithCollision(ctx, entry, p.cfg.MoveToDir, p.cfg.CollisionPolicy)
	default:
		return nil
	}
}

func (p *Poller) moveWithCollision(ctx context.Context, entry vfs.FileInfo, targetDir, policy string) error {
	cleanDir, err := vfs.CleanRelPath(targetDir)
	if err != nil {
		return err
	}
	if cleanDir != "" {
		if err := p.fsys.MkdirAll(ctx, cleanDir, 0o750); err != nil {
			return err
		}
	}
	dst := entry.Name
	if cleanDir != "" {
		dst = cleanDir + "/" + entry.Name
	}

	switch strings.ToLower(policy) {
	case CollisionOverwrite:
		return p.fsys.Rename(ctx, entry.Path, dst, vfs.RenameOverwrite)
	case CollisionFail:
		return p.fsys.Rename(ctx, entry.Path, dst, vfs.RenameFailIfExists)
	default: // suffix
		if err := p.fsys.Rename(ctx, entry.Path, dst, vfs.RenameFailIfExists); err == nil || !errors.Is(err, vfs.ErrExist) {
			return err
		}
		ext := path.Ext(entry.Name)
		stem := strings.TrimSuffix(entry.Name, ext)
		for i := 1; i <= 1000; i++ {
			candName := fmt.Sprintf("%s_%d%s", stem, i, ext)
			cand := candName
			if cleanDir != "" {
				cand = cleanDir + "/" + candName
			}
			err := p.fsys.Rename(ctx, entry.Path, cand, vfs.RenameFailIfExists)
			if err == nil || !errors.Is(err, vfs.ErrExist) {
				return err
			}
		}
		return fmt.Errorf("%w: exhausted unique filename suffixes for %q", vfs.ErrExist, entry.Name)
	}
}
