// SPDX-License-Identifier: MPL-2.0

package msglog

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// CompactOptions controls compaction merging, tombstone stripping, and target file sizes.
type CompactOptions struct {
	MaxSourceFiles  int
	TargetBytes     int64   // when > 0 and no tombstones exist, skip files >= TargetBytes
	Tiered          bool    // when true, group candidates by size tier and UTC date partition to avoid write amplification
	MinTierFiles    int     // minimum files in a size tier before compacting an active-day partition (default 6)
	TierBoundaries  []int64 // ascending size tier upper bounds in bytes (default [4 MiB, 32 MiB]; TargetBytes caps top tier)
	EncryptContent  bool
	EncryptMetadata bool
	KeyRing         *secrets.KeyRing
	TrigramStages   []string
}

// CompactResult summarizes a compaction run.
type CompactResult struct {
	CompactedFiles int       `json:"compacted_files"`
	OutputFiles    int       `json:"output_files,omitempty"`
	RowsKept       int       `json:"rows_kept"`
	RowsPurged     int       `json:"rows_purged"`
	Replacement    *FileInfo `json:"replacement,omitempty"`
}

// Compactor handles M5 Parquet file compaction, tombstone erasure purge, retention, and reindexing.
type Compactor struct {
	catalog *Catalog
	writer  Writer
	reader  Reader
	blobs   *blob.Store
	clk     clock.Clock
	idg     *ids.Generator
}

// ContentPurgeResult summarizes tier-1 payload-only purge and blob reclamation.
type ContentPurgeResult struct {
	PurgedFiles    int `json:"purged_files"`
	RowsScrubbed   int `json:"rows_scrubbed"`
	BlobsReclaimed int `json:"blobs_reclaimed"`
}

// TwoTierRetentionResult combines tier-1 content purge and tier-2 full metadata deletion.
type TwoTierRetentionResult struct {
	ContentPurgedFiles int `json:"content_purged_files"`
	RowsScrubbed       int `json:"rows_scrubbed"`
	BlobsReclaimed     int `json:"blobs_reclaimed"`
	DeletedFiles       int `json:"deleted_files"`
}

// SetBlobStore binds the optional external blob store so content retention unlinks and GCs expired payloads.
func (c *Compactor) SetBlobStore(b *blob.Store) {
	if c != nil {
		c.blobs = b
	}
}

// NewCompactor constructs a Compactor over catalog, writer, and reader.
func NewCompactor(cat *Catalog, w Writer, r Reader, clk clock.Clock, idg *ids.Generator) (*Compactor, error) {
	if cat == nil || w == nil || r == nil {
		return nil, errs.New(errs.KindValidation, "invalid_compactor_deps", "catalog, writer, and reader are required")
	}
	if clk == nil {
		clk = clock.Real()
	}
	if idg == nil {
		idg = ids.NewGenerator(clk, nil)
	}
	return &Compactor{catalog: cat, writer: w, reader: r, clk: clk, idg: idg}, nil
}

type compactionBatch struct {
	dateUTC string
	files   []FileInfo
}

func fileDatePartition(fi FileInfo, fallback time.Time) string {
	norm := strings.ReplaceAll(fi.Path, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if strings.HasPrefix(seg, "date=") {
			d := strings.TrimPrefix(seg, "date=")
			if len(d) == 10 {
				if _, err := time.Parse("2006-01-02", d); err == nil {
					return d
				}
			}
		}
	}
	if fi.MinTs > 0 {
		return time.Unix(0, fi.MinTs).UTC().Format("2006-01-02")
	}
	return fallback.UTC().Format("2006-01-02")
}

func fileHasTombstone(fi FileInfo, tombstones map[int64]map[string]struct{}) bool {
	if len(tombstones) == 0 {
		return false
	}
	if fi.MinMessageID == 0 && fi.MaxMessageID == 0 {
		return true
	}
	for msgID := range tombstones {
		if msgID >= fi.MinMessageID && msgID <= fi.MaxMessageID {
			return true
		}
	}
	return false
}

func tierIndexForSize(size int64, bounds []int64) int {
	for i, b := range bounds {
		if size < b {
			return i
		}
	}
	return len(bounds)
}

func packBatches(dateUTC string, files []FileInfo, maxSrc int, targetBytes int64, minFilesPerBatch int) []compactionBatch {
	if len(files) < minFilesPerBatch {
		return nil
	}
	var out []compactionBatch
	for start := 0; start < len(files); {
		end := start
		var totalBytes int64
		for end < len(files) {
			if maxSrc > 0 && end-start >= maxSrc {
				break
			}
			if targetBytes > 0 && end-start >= minFilesPerBatch && totalBytes >= targetBytes {
				break
			}
			totalBytes += files[end].SizeBytes
			end++
		}
		if end-start < minFilesPerBatch {
			break
		}
		out = append(out, compactionBatch{
			dateUTC: dateUTC,
			files:   files[start:end],
		})
		start = end
	}
	return out
}

func selectCompactionBatches(files []FileInfo, tombstones map[int64]map[string]struct{}, now time.Time, opts CompactOptions) []compactionBatch {
	if len(files) == 0 {
		return nil
	}
	todayUTC := now.UTC().Format("2006-01-02")
	byDate := make(map[string][]FileInfo)
	for _, fi := range files {
		d := fileDatePartition(fi, now)
		byDate[d] = append(byDate[d], fi)
	}
	dates := make([]string, 0, len(byDate))
	for d := range byDate {
		dates = append(dates, d)
	}
	slices.Sort(dates)

	target := opts.TargetBytes
	if opts.Tiered && target <= 0 {
		target = 256 << 20
	}
	minTierFiles := opts.MinTierFiles
	if minTierFiles <= 0 {
		minTierFiles = 6
	}
	maxSrc := opts.MaxSourceFiles
	if opts.Tiered && maxSrc <= 0 {
		maxSrc = 64
	}

	rawBounds := opts.TierBoundaries
	if len(rawBounds) == 0 {
		rawBounds = []int64{4 << 20, 32 << 20}
	}
	var bounds []int64
	for _, b := range rawBounds {
		if b > 0 && (target <= 0 || b < target) {
			bounds = append(bounds, b)
		}
	}
	slices.Sort(bounds)
	bounds = slices.Compact(bounds)

	var batches []compactionBatch
	for _, d := range dates {
		part := byDate[d]
		slices.SortFunc(part, func(a, b FileInfo) int {
			if c := cmp.Compare(a.MinTs, b.MinTs); c != 0 {
				return c
			}
			return strings.Compare(a.FileID, b.FileID)
		})

		// Tombstone path: purge matching files (even single-file batches).
		if len(tombstones) > 0 {
			var affected []FileInfo
			if opts.Tiered {
				for _, fi := range part {
					if fileHasTombstone(fi, tombstones) {
						affected = append(affected, fi)
					}
				}
			} else {
				affected = part
			}
			if len(affected) > 0 {
				batches = append(batches, packBatches(d, affected, maxSrc, 0, 1)...)
			}
			continue
		}

		if !opts.Tiered {
			candidates := part
			if target > 0 {
				filtered := make([]FileInfo, 0, len(part))
				for _, fi := range part {
					if fi.SizeBytes < target {
						filtered = append(filtered, fi)
					}
				}
				candidates = filtered
			}
			if len(candidates) <= 1 {
				continue
			}
			if maxSrc > 0 && len(candidates) > maxSrc {
				candidates = candidates[:maxSrc]
			}
			batches = append(batches, compactionBatch{dateUTC: d, files: candidates})
			continue
		}

		// Tiered mode: skip already-sealed files >= target.
		candidates := make([]FileInfo, 0, len(part))
		for _, fi := range part {
			if fi.SizeBytes < target {
				candidates = append(candidates, fi)
			}
		}
		if len(candidates) <= 1 {
			continue
		}

		// Past UTC day partition: finalize once into minimal <= target files.
		if d < todayUTC {
			batches = append(batches, packBatches(d, candidates, maxSrc, target, 2)...)
			continue
		}

		// Active day partition: bucket by size tier so small flushes never rewrite larger files.
		numTiers := len(bounds) + 1
		tiers := make([][]FileInfo, numTiers)
		for _, fi := range candidates {
			ti := tierIndexForSize(fi.SizeBytes, bounds)
			tiers[ti] = append(tiers[ti], fi)
		}
		for ti, bucket := range tiers {
			if len(bucket) <= 1 {
				continue
			}
			var totalBytes int64
			for _, fi := range bucket {
				totalBytes += fi.SizeBytes
			}
			topTierMerge := ti == len(bounds) && len(bucket) >= 2 && totalBytes >= target/2
			if len(bucket) < minTierFiles && !topTierMerge {
				continue
			}
			batches = append(batches, packBatches(d, bucket, maxSrc, target, 2)...)
		}
	}
	return batches
}

// CompactFlow merges active files for flowID per UTC date partition (and per size tier when
// opts.Tiered is true), permanently purging tombstoned rows and removing obsolete files.
func (c *Compactor) CompactFlow(ctx context.Context, flowID string, opts CompactOptions) (CompactResult, error) {
	if flowID == "" {
		return CompactResult{}, errs.New(errs.KindValidation, "invalid_flow_id", "flow_id is required")
	}
	files, err := c.catalog.ListActiveFiles(ctx, flowID)
	if err != nil {
		return CompactResult{}, err
	}
	tombstones, err := c.catalog.ListTombstones(ctx, flowID)
	if err != nil {
		return CompactResult{}, err
	}
	batches := selectCompactionBatches(files, tombstones, c.clk.Now().UTC(), opts)
	if len(batches) == 0 {
		return CompactResult{}, nil
	}

	schema, err := c.catalog.GetSchema(ctx, flowID)
	if err != nil {
		return CompactResult{}, err
	}
	schema.FlowID = flowID

	var agg CompactResult
	for _, batch := range batches {
		if ctx.Err() != nil {
			return agg, ctx.Err()
		}
		res, bErr := c.compactBatch(ctx, flowID, schema, batch, tombstones, opts)
		if bErr != nil {
			return agg, bErr
		}
		agg.CompactedFiles += res.CompactedFiles
		agg.OutputFiles += res.OutputFiles
		agg.RowsKept += res.RowsKept
		agg.RowsPurged += res.RowsPurged
		if res.Replacement != nil {
			agg.Replacement = res.Replacement
		}
	}
	return agg, nil
}

func (c *Compactor) compactBatch(
	ctx context.Context,
	flowID string,
	schema Schema,
	batch compactionBatch,
	tombstones map[int64]map[string]struct{},
	opts CompactOptions,
) (CompactResult, error) {
	files := batch.files
	type rowKey struct {
		msgID  int64
		nodeID string
	}
	seen := make(map[rowKey]struct{})
	var merged []Row
	purged := 0
	oldIDs := make([]string, 0, len(files))
	oldPaths := make([]string, 0, len(files))

	var hasEncryptedInput bool
	var hasEncryptedMeta bool
	var preserveEncKeyID uint32
	for _, fi := range files {
		if fi.EncKeyID != 0 {
			hasEncryptedInput = true
			if preserveEncKeyID == 0 {
				preserveEncKeyID = fi.EncKeyID
			}
		}
	}
	if hasEncryptedInput {
		// Fail-closed encryption monotonicity: never silently rewrite encrypted PHI in plaintext.
		opts.EncryptContent = true
		if opts.KeyRing == nil {
			return CompactResult{}, ErrKeyUnavailable
		}
	}

	for _, fi := range files {
		oldIDs = append(oldIDs, fi.FileID)
		oldPaths = append(oldPaths, fi.AbsPath)
		fh, err := c.reader.Open(fi.AbsPath)
		if err != nil {
			return CompactResult{}, err
		}
		if fh.Schema().KeyValues["joyconnect.enc_metadata"] == "1" {
			hasEncryptedMeta = true
		}
		for _, rg := range fh.RowGroups() {
			rows, rErr := fh.ReadAllRows(ctx, rg.Index, opts.KeyRing)
			if rErr != nil {
				_ = fh.Close()
				return CompactResult{}, rErr
			}
			for _, r := range rows {
				if IsTombstoned(tombstones, r.MessageID, r.NodeID) {
					purged++
					continue
				}
				k := rowKey{msgID: r.MessageID, nodeID: r.NodeID}
				if _, dup := seen[k]; dup {
					continue
				}
				seen[k] = struct{}{}
				merged = append(merged, r)
			}
		}
		_ = fh.Close()
	}

	if hasEncryptedMeta {
		opts.EncryptMetadata = true
	}

	var replacement *FileInfo
	outputFiles := 0
	if len(merged) > 0 {
		trigrams := opts.TrigramStages
		if trigrams == nil && !opts.EncryptContent {
			trigrams = []string{"raw"}
		}
		pending, err := c.writer.WriteFile(ctx, schema, merged, WriteOptions{
			DataDir:                   c.catalog.DataDir(),
			EncryptContent:            opts.EncryptContent,
			EncryptMetadata:           opts.EncryptMetadata,
			PreserveTokenizedMetadata: hasEncryptedMeta,
			PreserveEncKeyID:          preserveEncKeyID,
			KeyRing:                   opts.KeyRing,
			TrigramStages:             trigrams,
			Clock:                     c.clk,
			IDGen:                     c.idg,
			OverrideDateUTC:           batch.dateUTC,
		})
		if err != nil {
			return CompactResult{}, err
		}
		if err := pending.Commit(); err != nil {
			_ = pending.Abort()
			return CompactResult{}, err
		}
		infoCopy := pending.Info
		replacement = &infoCopy
		outputFiles = 1
	}

	if err := c.catalog.ReplaceFilesAndDeleteObsolete(ctx, flowID, replacement, oldIDs); err != nil {
		return CompactResult{}, err
	}
	for _, p := range oldPaths {
		if p != "" {
			if contained, cErr := ensureContainedPath(c.catalog.DataDir(), p); cErr == nil {
				_ = os.Remove(contained)
			}
		}
	}
	return CompactResult{
		CompactedFiles: len(oldIDs),
		OutputFiles:    outputFiles,
		RowsKept:       len(merged),
		RowsPurged:     purged,
		Replacement:    replacement,
	}, nil
}

// EnforceRetention deletes expired active Parquet files whose max_ts < now - retention.
func (c *Compactor) EnforceRetention(ctx context.Context, flowID string, retention time.Duration) (int, error) {
	if retention <= 0 {
		return 0, nil
	}
	cutoffNs := c.clk.Now().Add(-retention).UnixNano()
	files, err := c.catalog.ListActiveFiles(ctx, flowID)
	if err != nil {
		return 0, err
	}
	var expiredIDs []string
	var expiredPaths []string
	for _, fi := range files {
		if fi.MaxTs > 0 && fi.MaxTs < cutoffNs {
			expiredIDs = append(expiredIDs, fi.FileID)
			expiredPaths = append(expiredPaths, fi.AbsPath)
		}
	}
	if len(expiredIDs) == 0 {
		return 0, nil
	}
	if err := c.catalog.ReplaceFilesAndDeleteObsolete(ctx, flowID, nil, expiredIDs); err != nil {
		return 0, err
	}
	for _, p := range expiredPaths {
		if p != "" {
			if contained, cErr := ensureContainedPath(c.catalog.DataDir(), p); cErr == nil {
				_ = os.Remove(contained)
			}
		}
	}
	return len(expiredIDs), nil
}

// EnforceContentRetention performs tier-1 content-only expiration (§16.1.10):
// active Parquet files older than contentRetention have payload columns and payload trigram blooms
// scrubbed to NULL while retaining all timeline and typed metadata columns, then unlinks & GCs external blobs.
func (c *Compactor) EnforceContentRetention(ctx context.Context, flowID string, contentRetention time.Duration, kr *secrets.KeyRing) (ContentPurgeResult, error) {
	if contentRetention <= 0 {
		return ContentPurgeResult{}, nil
	}
	if flowID == "" {
		return ContentPurgeResult{}, errs.New(errs.KindValidation, "invalid_flow_id", "flow_id is required")
	}
	now := c.clk.Now()
	nowNs := now.UnixNano()
	cutoffNs := now.Add(-contentRetention).UnixNano()

	files, err := c.catalog.ListActiveFiles(ctx, flowID)
	if err != nil {
		return ContentPurgeResult{}, err
	}
	var schema Schema
	var loadedSchema bool

	var out ContentPurgeResult
	for _, fi := range files {
		if fi.ContentPurged || fi.MaxTs <= 0 || fi.MaxTs >= cutoffNs {
			continue
		}
		if !loadedSchema {
			schema, err = c.catalog.GetSchema(ctx, flowID)
			if err != nil {
				return out, err
			}
			schema.FlowID = flowID
			loadedSchema = true
		}

		if fi.EncKeyID != 0 && kr == nil {
			return out, ErrKeyUnavailable
		}
		fh, err := c.reader.Open(fi.AbsPath)
		if err != nil {
			return out, err
		}
		hasEncMeta := fh.Schema().KeyValues["joyconnect.enc_metadata"] == "1"
		var scrubbed []Row
		for _, rg := range fh.RowGroups() {
			rows, rErr := fh.ReadAllRows(ctx, rg.Index, kr)
			if rErr != nil {
				_ = fh.Close()
				return out, rErr
			}
			for _, r := range rows {
				for idx := range r.Payloads {
					r.Payloads[idx] = nil
				}
				r.MapsJSON = nil
				r.ErrorTrace = nil
				scrubbed = append(scrubbed, r)
			}
		}
		_ = fh.Close()

		var replacement *FileInfo
		if len(scrubbed) > 0 {
			var preserveKID uint32
			if hasEncMeta {
				preserveKID = fi.EncKeyID
			}
			pending, wErr := c.writer.WriteFile(ctx, schema, scrubbed, WriteOptions{
				DataDir:                   c.catalog.DataDir(),
				EncryptContent:            false,
				EncryptMetadata:           hasEncMeta,
				PreserveTokenizedMetadata: hasEncMeta,
				PreserveEncKeyID:          preserveKID,
				KeyRing:                   kr,
				TrigramStages:             []string{},
				Clock:                     c.clk,
				IDGen:                     c.idg,
			})
			if wErr != nil {
				return out, wErr
			}
			if cErr := pending.Commit(); cErr != nil {
				_ = pending.Abort()
				return out, cErr
			}
			infoCopy := pending.Info
			infoCopy.ContentPurged = true
			infoCopy.ContentPurgedAt = nowNs
			infoCopy.Trigrams = nil
			replacement = &infoCopy
		}

		if repErr := c.catalog.ReplaceFilesAndDeleteObsolete(ctx, flowID, replacement, []string{fi.FileID}); repErr != nil {
			return out, repErr
		}
		if fi.AbsPath != "" {
			if contained, cErr := ensureContainedPath(c.catalog.DataDir(), fi.AbsPath); cErr == nil {
				_ = os.Remove(contained)
			}
		}
		if c.blobs != nil {
			for _, r := range scrubbed {
				_ = c.blobs.Unlink(ctx, "message", fmt.Sprintf("%s/%d/%d", flowID, r.MessageID, r.NodeSeq))
				if r.NodeID != "" {
					_ = c.blobs.Unlink(ctx, "message", fmt.Sprintf("%s/%d/%s", flowID, r.MessageID, r.NodeID))
				}
			}
		}
		out.PurgedFiles++
		out.RowsScrubbed += len(scrubbed)
	}

	if c.blobs != nil && out.PurgedFiles > 0 {
		if reclaimed, gcErr := c.blobs.GC(ctx, 0); gcErr == nil {
			out.BlobsReclaimed = reclaimed
		}
	}
	return out, nil
}

// EnforceTwoTierRetention executes tier-1 content purge (when contentRetention > 0 and shorter than metadataRetention)
// followed by tier-2 full metadata deletion (when metadataRetention > 0).
func (c *Compactor) EnforceTwoTierRetention(ctx context.Context, flowID string, contentRetention, metadataRetention time.Duration, kr *secrets.KeyRing) (TwoTierRetentionResult, error) {
	if contentRetention > 0 && metadataRetention > 0 && contentRetention >= metadataRetention {
		return TwoTierRetentionResult{}, errs.New(errs.KindValidation, "invalid_two_tier_retention",
			"content retention window must be shorter than full metadata retention window")
	}
	var res TwoTierRetentionResult
	if contentRetention > 0 {
		cRes, err := c.EnforceContentRetention(ctx, flowID, contentRetention, kr)
		if err != nil {
			return res, err
		}
		res.ContentPurgedFiles = cRes.PurgedFiles
		res.RowsScrubbed = cRes.RowsScrubbed
		res.BlobsReclaimed = cRes.BlobsReclaimed
	}
	if metadataRetention > 0 {
		deleted, err := c.EnforceRetention(ctx, flowID, metadataRetention)
		if err != nil {
			return res, err
		}
		res.DeletedFiles = deleted
	}
	return res, nil
}

// ReindexFlow recomputes field and (unencrypted-only) trigram catalog indexes from active Parquet files.
func (c *Compactor) ReindexFlow(ctx context.Context, flowID string, trigramStages []string) (int, error) {
	if flowID == "" {
		return 0, errs.New(errs.KindValidation, "invalid_flow_id", "flow_id is required")
	}
	files, err := c.catalog.ListActiveFiles(ctx, flowID)
	if err != nil {
		return 0, err
	}
	reindexed := make([]FileInfo, 0, len(files))
	for _, fi := range files {
		if len(trigramStages) > 0 && fi.EncKeyID != 0 {
			return 0, errs.New(errs.KindValidation, "trigrams_forbidden_encrypted", "cannot build plaintext trigram indexes on encrypted parquet files")
		}
		info, _, err := InspectParquetFile(ctx, c.reader, c.catalog.DataDir(), filepath.ToSlash(fi.Path), trigramStages)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		if err == nil {
			info.AbsPath = fi.AbsPath
			reindexed = append(reindexed, info)
		}
	}
	if len(reindexed) == 0 {
		return 0, nil
	}
	err = c.catalog.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			for _, fi := range reindexed {
				if err := insertFileCatalogTx(ctx, tx, fi); err != nil {
					return err
				}
			}
			return nil
		},
	})
	if err != nil {
		return 0, errs.Wrap(errs.KindInternal, "reindex_failed", "persist reindexed catalog entries", err)
	}
	return len(reindexed), nil
}
