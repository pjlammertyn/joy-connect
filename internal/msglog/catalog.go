// SPDX-License-Identifier: MPL-2.0

package msglog

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

var rePathSegment = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

func validatePathSegment(label, val string) error {
	if val == "" || strings.Contains(val, "..") || strings.ContainsAny(val, `/\`+"\x00") || !rePathSegment.MatchString(val) {
		return errs.New(errs.KindValidation, "invalid_path_segment", fmt.Sprintf("invalid %s %q", label, val))
	}
	return nil
}

func ensureContainedPath(baseDir, targetPath string) (string, error) {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", errs.Wrap(errs.KindValidation, "invalid_data_dir", "resolve archive base directory", err)
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return "", errs.Wrap(errs.KindValidation, "invalid_archive_path", "resolve archive target path", err)
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errs.New(errs.KindValidation, "path_traversal_blocked", "archive path escapes data directory")
	}
	return absTarget, nil
}

// Catalog manages the SQLite metadata/Bloom/trigram/schema/tombstone index for Parquet files.
type Catalog struct {
	db      *sqlite.Store
	clk     clock.Clock
	dataDir string
}

// NewCatalog constructs a Catalog backed by db and root archive directory dataDir.
func NewCatalog(db *sqlite.Store, clk clock.Clock, dataDir string) (*Catalog, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "nil_sqlite_store", "sqlite store must not be nil")
	}
	if clk == nil {
		clk = clock.Real()
	}
	return &Catalog{
		db:      db,
		clk:     clk,
		dataDir: dataDir,
	}, nil
}

// DataDir returns the configured Parquet root directory.
func (c *Catalog) DataDir() string { return c.dataDir }

// UpsertSchemaFields registers or updates dynamic metadata schema fields for flowID.
func (c *Catalog) UpsertSchemaFields(ctx context.Context, flowID string, fields []FieldDef) (Schema, error) {
	if flowID == "" {
		return Schema{}, errs.New(errs.KindValidation, "invalid_flow_id", "flow_id is required")
	}
	for _, f := range fields {
		if f.Name == "" || IsReservedColumn(f.Name) {
			return Schema{}, errs.New(errs.KindValidation, "reserved_field_name", fmt.Sprintf("invalid or reserved field name %q", f.Name))
		}
	}
	nowNs := c.clk.Now().UnixNano()
	err := c.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			for _, f := range fields {
				idx := boolToInt(f.Indexed)
				ci := boolToInt(f.CaseInsens)
				sens := boolToInt(f.Sensitive)
				act := 1
				if !f.Active {
					// Preserve explicit deactivation only if field already exists; new fields default active unless explicitly passed.
					var cnt int
					_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM flow_schema_fields WHERE flow_id=? AND field_name=?`, flowID, f.Name).Scan(&cnt)
					if cnt > 0 {
						act = 0
					}
				}
				added := f.AddedAtNs
				if added == 0 {
					added = nowNs
				}
				ft := f.Type
				if ft == "" {
					ft = FieldString
				}
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO flow_schema_fields(flow_id, field_name, field_type, indexed, case_insensitive, sensitive, active, added_at_ns)
					VALUES(?, ?, ?, ?, ?, ?, ?, ?)
					ON CONFLICT(flow_id, field_name) DO UPDATE SET
						indexed=excluded.indexed,
						case_insensitive=excluded.case_insensitive,
						sensitive=excluded.sensitive,
						active=excluded.active`,
					flowID, f.Name, string(ft), idx, ci, sens, act, added); err != nil {
					return err
				}
			}
			return nil
		},
	})
	if err != nil {
		return Schema{}, errs.Wrap(errs.KindInternal, "upsert_schema_failed", "upsert schema fields", err)
	}
	return c.GetSchema(ctx, flowID)
}

// GetSchema returns the current Schema for flowID ordered stably by (added_at_ns, field_name).
func (c *Catalog) GetSchema(ctx context.Context, flowID string) (Schema, error) {
	rows, err := c.db.Reader().QueryContext(ctx, `
		SELECT field_name, field_type, indexed, case_insensitive, sensitive, active, added_at_ns
		FROM flow_schema_fields
		WHERE flow_id=? AND active=1
		ORDER BY added_at_ns ASC, field_name ASC`, flowID)
	if err != nil {
		return Schema{}, errs.Wrap(errs.KindInternal, "get_schema_failed", "query schema fields", err)
	}
	defer rows.Close()

	var fields []FieldDef
	for rows.Next() {
		var f FieldDef
		var ft string
		var idx, ci, sens, act int
		if err := rows.Scan(&f.Name, &ft, &idx, &ci, &sens, &act, &f.AddedAtNs); err != nil {
			return Schema{}, err
		}
		f.Type = FieldType(ft)
		f.Indexed = idx != 0
		f.CaseInsens = ci != 0
		f.Sensitive = sens != 0
		f.Active = act != 0
		fields = append(fields, f)
	}
	if err := rows.Err(); err != nil {
		return Schema{}, err
	}
	return Schema{
		FlowID:  flowID,
		Version: len(fields),
		Fields:  fields,
	}, nil
}

// RegisterFileAndDeleteLive atomically inserts Parquet catalog metadata and removes flushed messages from the live store.
func (c *Catalog) RegisterFileAndDeleteLive(ctx context.Context, info FileInfo, flushedMessageIDs []int64) error {
	nowNs := c.clk.Now().UnixNano()
	if info.CreatedAt == 0 {
		info.CreatedAt = nowNs
	}
	err := c.db.Submit(ctx, sqlite.Unit{
		Flow: info.FlowID,
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if err := insertFileCatalogTx(ctx, tx, info); err != nil {
				return err
			}
			return deleteLiveMessagesTx(ctx, tx, info.FlowID, flushedMessageIDs)
		},
	})
	if err != nil {
		return errs.Wrap(errs.KindInternal, "register_parquet_failed", "register parquet file and purge live rows", err)
	}
	return nil
}

// ReplaceFilesAndDeleteObsolete atomically registers replacementFile (if non-nil) and marks oldFileIDs obsolete.
func (c *Catalog) ReplaceFilesAndDeleteObsolete(ctx context.Context, flowID string, replacement *FileInfo, oldFileIDs []string) error {
	nowNs := c.clk.Now().UnixNano()
	err := c.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var repID sql.NullString
			if replacement != nil {
				if replacement.CreatedAt == 0 {
					replacement.CreatedAt = nowNs
				}
				if err := insertFileCatalogTx(ctx, tx, *replacement); err != nil {
					return err
				}
				repID = sql.NullString{String: replacement.FileID, Valid: true}
			}
			for _, oldID := range oldFileIDs {
				if _, err := tx.ExecContext(ctx, `
					UPDATE parquet_files SET state='obsolete', obsolete_at=?, replaced_by=?
					WHERE file_id=? AND flow_id=?`,
					nowNs, repID, oldID, flowID); err != nil {
					return err
				}
			}
			return nil
		},
	})
	if err != nil {
		return errs.Wrap(errs.KindInternal, "replace_parquet_failed", "update compacted/expired catalog state", err)
	}
	return nil
}

func insertFileCatalogTx(ctx context.Context, tx *sql.Tx, info FileInfo) error {
	hasErr := 0
	if info.HasErrors {
		hasErr = 1
	}
	relPath := filepath.ToSlash(info.Path)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO parquet_files(
			file_id, flow_id, file_path, schema_version,
			min_ts, max_ts, max_completed_ts, row_count, message_count,
			min_message_id, max_message_id, file_size_bytes, status_mask, has_errors, enc_key_id,
			content_purged, content_purged_at,
			state, created_at, format_version
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, 1)
		ON CONFLICT(file_id) DO UPDATE SET
			file_path=excluded.file_path,
			schema_version=excluded.schema_version,
			min_ts=excluded.min_ts,
			max_ts=excluded.max_ts,
			max_completed_ts=excluded.max_completed_ts,
			row_count=excluded.row_count,
			message_count=excluded.message_count,
			min_message_id=excluded.min_message_id,
			max_message_id=excluded.max_message_id,
			file_size_bytes=excluded.file_size_bytes,
			status_mask=excluded.status_mask,
			has_errors=excluded.has_errors,
			enc_key_id=excluded.enc_key_id,
			content_purged=excluded.content_purged,
			content_purged_at=excluded.content_purged_at`,
		info.FileID, info.FlowID, relPath, info.SchemaVersion,
		info.MinTs, info.MaxTs, info.MaxCompletedTs, info.Rows, info.Messages,
		info.MinMessageID, info.MaxMessageID, info.SizeBytes, int64(info.StatusMask), hasErr, int64(info.EncKeyID),
		boolToInt(info.ContentPurged), info.ContentPurgedAt,
		info.CreatedAt); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM parquet_file_fields WHERE file_id=?`, info.FileID); err != nil {
		return err
	}
	for _, f := range info.Fields {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO parquet_file_fields(
				file_id, field_name, null_count, distinct_est,
				min_i, max_i, min_f, max_f, min_s, max_s,
				bloom, bloom_k, bloom_bits
			) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			info.FileID, f.FieldName, f.NullCount, f.DistinctEst,
			f.MinI, f.MaxI, f.MinF, f.MaxF, f.MinS, f.MaxS,
			f.Bloom, nullInt(f.BloomK), nullInt(f.BloomBits)); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM parquet_file_trigrams WHERE file_id=?`, info.FileID); err != nil {
		return err
	}
	for _, t := range info.Trigrams {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO parquet_file_trigrams(file_id, stage, trigram_count, bloom, bloom_k, bloom_bits)
			VALUES(?, ?, ?, ?, ?, ?)`,
			info.FileID, t.Stage, t.TrigramCount, t.Bloom, nullInt(t.BloomK), nullInt(t.BloomBits)); err != nil {
			return err
		}
	}
	return nil
}

func deleteLiveMessagesTx(ctx context.Context, tx *sql.Tx, flowID string, msgIDs []int64) error {
	if len(msgIDs) == 0 {
		return nil
	}
	const chunk = 200
	tables := []string{"live_content", "live_maps", "live_metadata", "live_node_messages", "live_messages"}
	for start := 0; start < len(msgIDs); start += chunk {
		end := start + chunk
		if end > len(msgIDs) {
			end = len(msgIDs)
		}
		part := msgIDs[start:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		args := make([]any, 0, 1+len(part))
		args = append(args, flowID)
		for _, id := range part {
			args = append(args, id)
		}
		for _, tbl := range tables {
			q := "DELETE FROM " + tbl + " WHERE flow_id=? AND message_id IN (" + ph + ")" // #nosec G202 -- table name is from a fixed allowlist slice and placeholders are '?'
			if _, err := tx.ExecContext(ctx, q, args...); err != nil {
				return err
			}
		}
	}
	return nil
}

// ListActiveFiles returns all active Parquet catalog files for flowID with their field/trigram stats loaded.
func (c *Catalog) ListActiveFiles(ctx context.Context, flowID string) ([]FileInfo, error) {
	return c.listFiles(ctx, flowID, "active")
}

// ListAllFiles returns active and obsolete Parquet files for flowID (pass state="" for both).
func (c *Catalog) ListAllFiles(ctx context.Context, flowID string) ([]FileInfo, error) {
	return c.listFiles(ctx, flowID, "")
}

func (c *Catalog) listFiles(ctx context.Context, flowID, stateFilter string) ([]FileInfo, error) {
	if flowID != "" {
		if err := validatePathSegment("flow_id", flowID); err != nil {
			return nil, err
		}
	}
	q := `SELECT file_id, flow_id, file_path, schema_version, min_ts, max_ts, max_completed_ts,
		row_count, message_count, min_message_id, max_message_id, file_size_bytes, status_mask,
		has_errors, enc_key_id, content_purged, content_purged_at, state, COALESCE(replaced_by, ''), created_at
		FROM parquet_files WHERE 1=1`
	var args []any
	if flowID != "" {
		q += ` AND flow_id=?`
		args = append(args, flowID)
	}
	if stateFilter != "" {
		q += ` AND state=?`
		args = append(args, stateFilter)
	}
	q += ` ORDER BY min_ts ASC, min_message_id ASC, file_id ASC`

	rows, err := c.db.Reader().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "list_parquet_files_failed", "query parquet_files", err)
	}
	defer rows.Close()

	var out []FileInfo
	for rows.Next() {
		var fi FileInfo
		var mask, encKid int64
		var hasErr, contentPurged int
		if err := rows.Scan(
			&fi.FileID, &fi.FlowID, &fi.Path, &fi.SchemaVersion, &fi.MinTs, &fi.MaxTs, &fi.MaxCompletedTs,
			&fi.Rows, &fi.Messages, &fi.MinMessageID, &fi.MaxMessageID, &fi.SizeBytes, &mask,
			&hasErr, &encKid, &contentPurged, &fi.ContentPurgedAt, &fi.State, &fi.ReplacedBy, &fi.CreatedAt,
		); err != nil {
			return nil, err
		}
		fi.StatusMask = uint32(mask) // #nosec G115 -- SQLite stores non-negative uint32 bitmask/key ID as int64
		fi.HasErrors = hasErr != 0
		fi.EncKeyID = uint32(encKid) // #nosec G115 -- SQLite stores non-negative uint32 bitmask/key ID as int64
		fi.ContentPurged = contentPurged != 0
		if c.dataDir != "" {
			cand := filepath.Join(c.dataDir, filepath.FromSlash(fi.Path))
			contained, cErr := ensureContainedPath(c.dataDir, cand)
			if cErr != nil {
				return nil, cErr
			}
			fi.AbsPath = contained
		}
		out = append(out, fi)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}
	fieldsByFile, err := c.loadFieldsBulk(ctx, flowID, stateFilter)
	if err != nil {
		return nil, err
	}
	trigsByFile, err := c.loadTrigramsBulk(ctx, flowID, stateFilter)
	if err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Fields = fieldsByFile[out[i].FileID]
		out[i].Trigrams = trigsByFile[out[i].FileID]
	}
	return out, nil
}

func (c *Catalog) loadFieldsBulk(ctx context.Context, flowID, stateFilter string) (map[string][]FieldStats, error) {
	q := `SELECT f.file_id, f.field_name, f.null_count, COALESCE(f.distinct_est, -1),
		f.min_i, f.max_i, f.min_f, f.max_f, f.min_s, f.max_s, f.bloom, COALESCE(f.bloom_k, 0), COALESCE(f.bloom_bits, 0)
		FROM parquet_file_fields f
		JOIN parquet_files pf ON pf.file_id = f.file_id
		WHERE 1=1`
	var args []any
	if flowID != "" {
		q += ` AND pf.flow_id=?`
		args = append(args, flowID)
	}
	if stateFilter != "" {
		q += ` AND pf.state=?`
		args = append(args, stateFilter)
	}
	rows, err := c.db.Reader().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string][]FieldStats)
	for rows.Next() {
		var fileID string
		var fs FieldStats
		var minI, maxI sql.NullInt64
		var minF, maxF sql.NullFloat64
		if err := rows.Scan(
			&fileID, &fs.FieldName, &fs.NullCount, &fs.DistinctEst,
			&minI, &maxI, &minF, &maxF, &fs.MinS, &fs.MaxS, &fs.Bloom, &fs.BloomK, &fs.BloomBits,
		); err != nil {
			return nil, err
		}
		if minI.Valid {
			v := minI.Int64
			fs.MinI = &v
		}
		if maxI.Valid {
			v := maxI.Int64
			fs.MaxI = &v
		}
		if minF.Valid {
			v := minF.Float64
			fs.MinF = &v
		}
		if maxF.Valid {
			v := maxF.Float64
			fs.MaxF = &v
		}
		out[fileID] = append(out[fileID], fs)
	}
	return out, rows.Err()
}

func (c *Catalog) loadTrigramsBulk(ctx context.Context, flowID, stateFilter string) (map[string][]TrigramStats, error) {
	q := `SELECT t.file_id, t.stage, t.trigram_count, t.bloom, COALESCE(t.bloom_k, 0), COALESCE(t.bloom_bits, 0)
		FROM parquet_file_trigrams t
		JOIN parquet_files pf ON pf.file_id = t.file_id
		WHERE 1=1`
	var args []any
	if flowID != "" {
		q += ` AND pf.flow_id=?`
		args = append(args, flowID)
	}
	if stateFilter != "" {
		q += ` AND pf.state=?`
		args = append(args, stateFilter)
	}
	rows, err := c.db.Reader().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string][]TrigramStats)
	for rows.Next() {
		var fileID string
		var ts TrigramStats
		if err := rows.Scan(&fileID, &ts.Stage, &ts.TrigramCount, &ts.Bloom, &ts.BloomK, &ts.BloomBits); err != nil {
			return nil, err
		}
		out[fileID] = append(out[fileID], ts)
	}
	return out, rows.Err()
}

// AddTombstone marks a message (nodeID == "") or single node execution erased from search visibility.
func (c *Catalog) AddTombstone(ctx context.Context, flowID string, messageID int64, nodeID, reason string) error {
	if flowID == "" || messageID <= 0 {
		return errs.New(errs.KindValidation, "invalid_tombstone", "flow_id and positive message_id are required")
	}
	nowNs := c.clk.Now().UnixNano()
	return c.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO message_tombstones(flow_id, message_id, node_id, created_at, reason)
				VALUES(?, ?, ?, ?, ?)
				ON CONFLICT(flow_id, message_id, node_id) DO UPDATE SET created_at=excluded.created_at, reason=excluded.reason`,
				flowID, messageID, nodeID, nowNs, reason)
			return err
		},
	})
}

// TombstoneKey identifies a whole-message (NodeID == "") or node-specific erasure entry.
type TombstoneKey struct {
	MessageID int64  `json:"message_id"`
	NodeID    string `json:"node_id,omitempty"`
	Reason    string `json:"reason,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

// ListTombstones returns all tombstones for flowID keyed by (message_id, node_id).
func (c *Catalog) ListTombstones(ctx context.Context, flowID string) (map[int64]map[string]struct{}, error) {
	rows, err := c.db.Reader().QueryContext(ctx, `
		SELECT message_id, node_id FROM message_tombstones WHERE flow_id=?`, flowID)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "list_tombstones_failed", "query message_tombstones", err)
	}
	defer rows.Close()
	out := make(map[int64]map[string]struct{})
	for rows.Next() {
		var mid int64
		var nid string
		if err := rows.Scan(&mid, &nid); err != nil {
			return nil, err
		}
		m, ok := out[mid]
		if !ok {
			m = make(map[string]struct{})
			out[mid] = m
		}
		m[nid] = struct{}{}
	}
	return out, rows.Err()
}

// IsTombstoned reports whether (messageID, nodeID) is hidden by a whole-message or node-specific tombstone.
func IsTombstoned(tb map[int64]map[string]struct{}, messageID int64, nodeID string) bool {
	if len(tb) == 0 {
		return false
	}
	m, ok := tb[messageID]
	if !ok {
		return false
	}
	if _, whole := m[""]; whole {
		return true
	}
	_, exact := m[nodeID]
	return exact
}

// RecoverOrphans removes uncommitted *.tmp files, adopts valid uncataloged .parquet files, and deletes corrupt ones.
func (c *Catalog) RecoverOrphans(ctx context.Context, rdr Reader, trigramStages []string) (adopted int, removedTmp int, removedCorrupt int, err error) {
	if c.dataDir == "" {
		return 0, 0, 0, nil
	}
	if _, stErr := os.Stat(c.dataDir); errors.Is(stErr, os.ErrNotExist) {
		return 0, 0, 0, nil
	}
	existing, err := c.ListAllFiles(ctx, "")
	if err != nil {
		return 0, 0, 0, err
	}
	knownPaths := make(map[string]struct{}, len(existing))
	for _, f := range existing {
		knownPaths[filepath.ToSlash(f.Path)] = struct{}{}
	}

	root, rootErr := os.OpenRoot(c.dataDir)
	if rootErr != nil {
		return 0, 0, 0, rootErr
	}
	defer func() { _ = root.Close() }()

	err = filepath.WalkDir(c.dataDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".tmp") {
			if rel, rErr := filepath.Rel(c.dataDir, path); rErr == nil {
				_ = root.Remove(rel)
				removedTmp++
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".parquet") {
			return nil
		}
		if _, cErr := ensureContainedPath(c.dataDir, path); cErr != nil {
			return cErr
		}
		rel, rErr := filepath.Rel(c.dataDir, path)
		if rErr != nil {
			return rErr
		}
		relSlash := filepath.ToSlash(rel)
		if _, known := knownPaths[relSlash]; known {
			return nil
		}
		if rdr == nil {
			return nil
		}
		info, msgIDs, inspectErr := InspectParquetFile(ctx, rdr, c.dataDir, relSlash, trigramStages)
		if inspectErr != nil {
			_ = root.Remove(rel)
			removedCorrupt++
			return nil
		}
		if regErr := c.RegisterFileAndDeleteLive(ctx, info, msgIDs); regErr != nil {
			return regErr
		}
		adopted++
		return nil
	})
	return adopted, removedTmp, removedCorrupt, err
}

// RescanFiles clears and rebuilds catalog rows and Blooms directly from all valid .parquet files under dataDir.
func (c *Catalog) RescanFiles(ctx context.Context, rdr Reader, flowID string, trigramStages []string) (int, error) {
	if c.dataDir == "" || rdr == nil {
		return 0, errs.New(errs.KindValidation, "invalid_rescan_args", "data_dir and reader are required")
	}
	var infos []FileInfo
	root := c.dataDir
	if flowID != "" {
		if err := validatePathSegment("flow_id", flowID); err != nil {
			return 0, err
		}
		cand, err := ensureContainedPath(c.dataDir, filepath.Join(c.dataDir, "flow_id="+flowID))
		if err != nil {
			return 0, err
		}
		if _, err := os.Stat(cand); errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		root = cand
	}
	if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".parquet") {
			return walkErr
		}
		if _, cErr := ensureContainedPath(c.dataDir, path); cErr != nil {
			return cErr
		}
		rel, rErr := filepath.Rel(c.dataDir, path)
		if rErr != nil {
			return rErr
		}
		info, _, iErr := InspectParquetFile(ctx, rdr, c.dataDir, filepath.ToSlash(rel), trigramStages)
		if iErr != nil {
			return iErr
		}
		if flowID == "" || info.FlowID == flowID {
			infos = append(infos, info)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}

	txErr := c.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if flowID != "" {
				if _, err := tx.ExecContext(ctx, `DELETE FROM parquet_files WHERE flow_id=?`, flowID); err != nil {
					return err
				}
			} else {
				if _, err := tx.ExecContext(ctx, `DELETE FROM parquet_files`); err != nil {
					return err
				}
			}
			for _, fi := range infos {
				if err := insertFileCatalogTx(ctx, tx, fi); err != nil {
					return err
				}
			}
			return nil
		},
	})
	if txErr != nil {
		return 0, errs.Wrap(errs.KindInternal, "rescan_failed", "rebuild catalog during rescan", txErr)
	}
	return len(infos), nil
}

// PruneObsoleteFiles removes obsolete catalog entries older than grace (cascading to
// parquet_file_fields and parquet_file_trigrams) and deletes any leftover files on disk.
func (c *Catalog) PruneObsoleteFiles(ctx context.Context, grace time.Duration) (int64, error) {
	if grace < 0 {
		grace = 0
	}
	cutoffNs := c.clk.Now().Add(-grace).UnixNano()
	rows, err := c.db.Reader().QueryContext(ctx, `
		SELECT file_id, file_path
		FROM parquet_files
		WHERE state='obsolete' AND obsolete_at IS NOT NULL AND obsolete_at <= ?`, cutoffNs)
	if err != nil {
		return 0, errs.Wrap(errs.KindInternal, "list_obsolete_parquet_failed", "list obsolete parquet files", err)
	}
	defer rows.Close()

	type obsFile struct {
		id   string
		path string
	}
	var obsolete []obsFile
	for rows.Next() {
		var f obsFile
		if sErr := rows.Scan(&f.id, &f.path); sErr != nil {
			return 0, sErr
		}
		obsolete = append(obsolete, f)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(obsolete) == 0 {
		return 0, nil
	}

	// Best-effort cleanup of any leftover physical files under dataDir.
	for _, f := range obsolete {
		if f.path == "" {
			continue
		}
		abs := filepath.Join(c.dataDir, filepath.FromSlash(f.path))
		if contained, cErr := ensureContainedPath(c.dataDir, abs); cErr == nil {
			if rmErr := os.Remove(contained); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				// Ignore transient removal error so catalog cleanup can proceed cleanly.
				_ = rmErr
			}
		}
	}

	var deleted int64
	if err := c.db.Submit(ctx, sqlite.Unit{
		Prio: sqlite.PrioLow,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, dErr := tx.ExecContext(ctx, `
				DELETE FROM parquet_files
				WHERE state='obsolete' AND obsolete_at IS NOT NULL AND obsolete_at <= ?`, cutoffNs)
			if dErr != nil {
				return dErr
			}
			deleted, _ = res.RowsAffected()
			return nil
		},
	}); err != nil {
		return 0, errs.Wrap(errs.KindInternal, "prune_obsolete_parquet_failed", "delete obsolete parquet catalog rows", err)
	}
	return deleted, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullInt(v int) sql.NullInt64 {
	if v <= 0 {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(v), Valid: true}
}
