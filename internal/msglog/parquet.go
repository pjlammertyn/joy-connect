// SPDX-License-Identifier: MPL-2.0

package msglog

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/parquet-go/parquet-go"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
)

const encTextColPrefix = "JCEMSG02:"

// DecryptTextColumn decrypts a JCEMSG02:-prefixed text column value (e.g., error_trace, maps_json).
// Values without the prefix are returned unchanged.
func DecryptTextColumn(kr *secrets.KeyRing, flowID, fileID, col string, msgID int64, nodeID, raw string) (string, error) {
	if !strings.HasPrefix(raw, encTextColPrefix) {
		return raw, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(raw, encTextColPrefix))
	if err != nil {
		return "", errs.Wrap(errs.KindValidation, "invalid_encrypted_"+col, "decode encrypted "+col, err)
	}
	plain, err := DecryptPayload(kr, flowID, fileID, col, msgID, nodeID, decoded)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// WriteOptions controls formatting, encryption, and Bloom limits during Parquet file generation.
type WriteOptions struct {
	DataDir                   string
	EncryptContent            bool
	EncryptMetadata           bool
	PreserveTokenizedMetadata bool
	PreserveEncKeyID          uint32
	KeyRing                   *secrets.KeyRing
	TrigramStages             []string
	FieldBloomFPR             float64
	TrigramBloomFPR           float64
	MaxFieldBloomBytes        int
	MaxTrigramBytes           int
	RowGroupRows              int64
	GeneratorVersion          string
	Clock                     clock.Clock
	IDGen                     *ids.Generator
	OverrideFileID            string
	OverrideDateUTC           string
}

// PendingFile represents a fsynced `.tmp` Parquet file awaiting atomic Commit or Abort.
type PendingFile struct {
	Info      FileInfo
	tmpPath   string
	finalPath string
	committed bool
	aborted   bool
}

// Commit atomically renames the temporary file to its final `.parquet` path and syncs the directory.
func (p *PendingFile) Commit() error {
	if p == nil || p.committed {
		return nil
	}
	if p.aborted {
		return errs.New(errs.KindConflict, "pending_aborted", "cannot commit aborted pending parquet file")
	}
	if err := os.Rename(p.tmpPath, p.finalPath); err != nil {
		return errs.Wrap(errs.KindInternal, "commit_parquet_failed", "rename tmp parquet file", err)
	}
	if dir, err := os.Open(filepath.Dir(p.finalPath)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	p.committed = true
	return nil
}

// Abort deletes an uncommitted temporary Parquet file cleanly.
func (p *PendingFile) Abort() error {
	if p == nil || p.committed || p.aborted {
		return nil
	}
	p.aborted = true
	if err := os.Remove(p.tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// FileSchema describes the footer schema and key/value metadata of an opened Parquet file.
type FileSchema struct {
	FlowID        string
	FileID        string
	SchemaVersion int
	EncKeyID      uint32
	Fields        []FieldDef
	KeyValues     map[string]string
	HasColumns    map[string]bool
}

// RowGroupInfo summarizes a row group within an opened Parquet file.
type RowGroupInfo struct {
	Index        int
	NumRows      int64
	HasTsBounds  bool
	MinTs        int64
	MaxTs        int64
	HasMsgBounds bool
	MinMessageID int64
	MaxMessageID int64
}

// ColumnData holds decoded values for a single Parquet column in a row group using flat typed slices.
type ColumnData struct {
	Kind    parquet.Kind
	HasNull bool
	Null    []bool
	I       []int64
	F       []float64
	Bool    []bool
	S       []string
}

// ValueAt converts row idx of this column into a typed msglog.Value using fType.
func (c *ColumnData) ValueAt(idx int, fType FieldType) Value {
	if c == nil || idx < 0 {
		return Value{Type: fType, Null: true}
	}
	if c.HasNull && idx < len(c.Null) && c.Null[idx] {
		return Value{Type: fType, Null: true}
	}
	switch fType {
	case FieldInt, FieldTimestamp:
		if idx < len(c.I) {
			return Value{Type: fType, I: c.I[idx]}
		}
		return Value{Type: fType, Null: true}
	case FieldDouble:
		if idx < len(c.F) {
			return Value{Type: FieldDouble, F: c.F[idx]}
		}
		return Value{Type: FieldDouble, Null: true}
	case FieldBool:
		if idx < len(c.Bool) {
			var bi int64
			if c.Bool[idx] {
				bi = 1
			}
			return Value{Type: FieldBool, I: bi}
		}
		return Value{Type: FieldBool, Null: true}
	default:
		if idx < len(c.S) {
			return Value{Type: FieldString, S: c.S[idx]}
		}
		return Value{Type: FieldString, Null: true}
	}
}

// File represents an opened immutable Parquet file supporting column projection and late materialization.
type File interface {
	Schema() FileSchema
	RowGroups() []RowGroupInfo
	// ReadColumns reads only the specified columns in rowGroupIdx into parallel row records (length NumRows).
	ReadColumns(ctx context.Context, rowGroupIdx int, cols []string) ([]map[string]parquetValueCell, error)
	// ReadColumnar reads the specified columns into flat typed slices with minimal allocations.
	ReadColumnar(ctx context.Context, rowGroupIdx int, cols []string) (map[string]*ColumnData, int, error)
	// ReadColumnarAt reads only the specified row indices from the requested columns into flat typed slices.
	// Returned slices are aligned with rowIndices (length len(rowIndices)).
	ReadColumnarAt(ctx context.Context, rowGroupIdx int, cols []string, rowIndices []int) (map[string]*ColumnData, error)
	// ReadPayload reads a single payload column ONLY at specific row indices inside rowGroupIdx (late materialization).
	ReadPayload(ctx context.Context, rowGroupIdx int, col string, rowIndices []int) ([][]byte, error)
	// ReadAllRows decodes complete msglog.Row entries from rowGroupIdx (reconstructing payloads & metadata).
	ReadAllRows(ctx context.Context, rowGroupIdx int, kr *secrets.KeyRing) ([]Row, error)
	Close() error
}

// Reader opens Parquet files on disk.
type Reader interface {
	Open(path string) (File, error)
}

// Writer writes immutable Parquet files with dynamic schemas, stats, and Blooms.
type Writer interface {
	WriteFile(ctx context.Context, s Schema, rows []Row, o WriteOptions) (*PendingFile, error)
}

// ParquetCodec implements both Writer and Reader using github.com/parquet-go/parquet-go.
type ParquetCodec struct{}

// NewParquetCodec constructs the Parquet Writer/Reader.
func NewParquetCodec() *ParquetCodec { return &ParquetCodec{} }

type parquetValueCell struct {
	Null bool
	S    string
	B    []byte
	I    int64
	F    float64
	Bool bool
}

func buildParquetSchema(s Schema, encryptContent, encryptMetadata bool) (*parquet.Schema, error) {
	group := parquet.Group{
		"message_id":          parquet.Compressed(parquet.Encoded(parquet.Int(64), &parquet.DeltaBinaryPacked), &parquet.Zstd),
		"node_seq":            parquet.Compressed(parquet.Encoded(parquet.Int(32), &parquet.RLEDictionary), &parquet.Zstd),
		"node_id":             parquet.Compressed(parquet.Encoded(parquet.String(), &parquet.RLEDictionary), &parquet.Zstd),
		"node_kind":           parquet.Compressed(parquet.Encoded(parquet.String(), &parquet.RLEDictionary), &parquet.Zstd),
		"node_name":           parquet.Compressed(parquet.Encoded(parquet.String(), &parquet.RLEDictionary), &parquet.Zstd),
		"ts_ns":               parquet.Compressed(parquet.Encoded(parquet.Int(64), &parquet.DeltaBinaryPacked), &parquet.Zstd),
		"completed_ts_ns":     parquet.Compressed(parquet.Encoded(parquet.Int(64), &parquet.DeltaBinaryPacked), &parquet.Zstd),
		"status":              parquet.Compressed(parquet.Encoded(parquet.String(), &parquet.RLEDictionary), &parquet.Zstd),
		"message_type":        parquet.Compressed(parquet.Encoded(parquet.Optional(parquet.String()), &parquet.RLEDictionary), &parquet.Zstd),
		"original_message_id": parquet.Compressed(parquet.Optional(parquet.Int(64)), &parquet.Zstd),
		"send_attempts":       parquet.Compressed(parquet.Int(32), &parquet.Zstd),
		"server_id":           parquet.Compressed(parquet.Encoded(parquet.String(), &parquet.RLEDictionary), &parquet.Zstd),
		"error_trace":         parquet.Compressed(parquet.Optional(parquet.String()), &parquet.Zstd),
		"maps_json":           parquet.Compressed(parquet.Optional(parquet.String()), &parquet.Zstd),
	}

	for _, stage := range stageNames {
		leaf := parquet.Optional(parquet.Leaf(parquet.ByteArrayType))
		if encryptContent {
			group[stage] = parquet.Compressed(leaf, &parquet.Uncompressed)
		} else {
			group[stage] = parquet.Compressed(leaf, &parquet.Zstd)
		}
	}

	for _, f := range s.Fields {
		if IsReservedColumn(f.Name) {
			return nil, errs.New(errs.KindValidation, "reserved_column", fmt.Sprintf("reserved field name %q", f.Name))
		}
		var n parquet.Node
		if encryptMetadata {
			n = parquet.Compressed(parquet.Optional(parquet.String()), &parquet.Zstd)
		} else {
			switch f.Type {
			case FieldInt:
				n = parquet.Compressed(parquet.Optional(parquet.Int(64)), &parquet.Zstd)
			case FieldDouble:
				n = parquet.Compressed(parquet.Optional(parquet.Leaf(parquet.DoubleType)), &parquet.Zstd)
			case FieldBool:
				n = parquet.Compressed(parquet.Optional(parquet.Leaf(parquet.BooleanType)), &parquet.Zstd)
			case FieldTimestamp:
				n = parquet.Compressed(parquet.Optional(parquet.Timestamp(parquet.Nanosecond)), &parquet.Zstd)
			default:
				n = parquet.Compressed(parquet.Optional(parquet.String()), &parquet.Zstd)
			}
		}
		group[f.Name] = n
	}
	return parquet.NewSchema("joyconnect_msglog", group), nil
}

// WriteFile sorts rows, writes a fsynced `.tmp` Parquet file with dynamic schema and Bloom stats,
// and returns a PendingFile ready for Commit or Abort.
func (c *ParquetCodec) WriteFile(ctx context.Context, s Schema, rows []Row, o WriteOptions) (*PendingFile, error) {
	if err := validatePathSegment("flow_id", s.FlowID); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errs.New(errs.KindValidation, "empty_rows", "cannot write empty parquet file")
	}
	if o.DataDir == "" {
		return nil, errs.New(errs.KindValidation, "invalid_data_dir", "data_dir is required")
	}
	clk := o.Clock
	if clk == nil {
		clk = clock.Real()
	}
	idg := o.IDGen
	if idg == nil {
		idg = ids.NewGenerator(clk, nil)
	}
	fileID := o.OverrideFileID
	if fileID == "" {
		uid, err := idg.New()
		if err != nil {
			return nil, errs.Wrap(errs.KindInternal, "ulid_failed", "allocate parquet file id", err)
		}
		fileID = string(uid)
	}
	if err := validatePathSegment("file_id", fileID); err != nil {
		return nil, err
	}
	now := clk.Now().UTC()
	dateStr := o.OverrideDateUTC
	if dateStr == "" {
		dateStr = now.Format("2006-01-02")
	}
	if err := validatePathSegment("date", dateStr); err != nil {
		return nil, err
	}

	relDir := filepath.Join("flow_id="+s.FlowID, "date="+dateStr)
	absDir, err := ensureContainedPath(o.DataDir, filepath.Join(o.DataDir, relDir))
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return nil, errs.Wrap(errs.KindInternal, "mkdir_parquet_failed", "create parquet partition dir", err)
	}
	fileName := fmt.Sprintf("part-%s.parquet", fileID)
	relPath := filepath.ToSlash(filepath.Join(relDir, fileName))
	finalPath, err := ensureContainedPath(o.DataDir, filepath.Join(absDir, fileName))
	if err != nil {
		return nil, err
	}
	tmpPath := finalPath + ".tmp"

	// Sort deterministically per msglog.md §3.4.
	sorted := make([]Row, len(rows))
	copy(sorted, rows)
	slices.SortFunc(sorted, func(a, b Row) int {
		if d := cmp.Compare(a.TsNs, b.TsNs); d != 0 {
			return d
		}
		if d := cmp.Compare(a.MessageID, b.MessageID); d != 0 {
			return d
		}
		if d := cmp.Compare(a.NodeSeq, b.NodeSeq); d != 0 {
			return d
		}
		return strings.Compare(a.NodeID, b.NodeID)
	})

	pqSchema, err := buildParquetSchema(s, o.EncryptContent, o.EncryptMetadata)
	if err != nil {
		return nil, err
	}

	rgRows := o.RowGroupRows
	if rgRows <= 0 {
		rgRows = 4096
	}
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- internal msglog parquet archive path
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "open_parquet_tmp_failed", "create tmp parquet file", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	pqWriter := parquet.NewWriter(
		f,
		pqSchema,
		parquet.MaxRowsPerRowGroup(rgRows),
		parquet.PageBufferSize(256*1024),
		parquet.CreatedBy("joy-connect", valueOr(o.GeneratorVersion, "0.1.0"), ""),
	)

	// Prepare accumulators for catalog stats & Blooms.
	minTs, maxTs, maxCompTs := sorted[0].TsNs, sorted[0].TsNs, sorted[0].CompletedTsNs
	minMsgID, maxMsgID := sorted[0].MessageID, sorted[0].MessageID
	distinctMsgs := make(map[int64]struct{}, len(sorted))
	statusMask := uint32(0)
	hasErrors := false
	encKeyID := o.PreserveEncKeyID

	// Field stats accumulators for system + dynamic fields.
	metaCols := make([]FieldDef, 0, 2+len(s.Fields))
	metaCols = append(metaCols,
		FieldDef{Name: "message_type", Type: FieldString, Indexed: true, Active: true},
		FieldDef{Name: "node_name", Type: FieldString, Indexed: true, Active: true},
	)
	metaCols = append(metaCols, s.Fields...)
	accum := make(map[string]*fieldStatsBuilder, len(metaCols))
	for _, mc := range metaCols {
		accum[mc.Name] = newFieldStatsBuilder(mc, o.FieldBloomFPR, o.MaxFieldBloomBytes)
	}

	// Trigram accumulators only when unencrypted.
	trigramSet := make(map[string]map[uint64]struct{})
	if !o.EncryptContent {
		for _, stName := range o.TrigramStages {
			if StageIndex(stName) >= 0 {
				trigramSet[strings.ToLower(strings.TrimSpace(stName))] = make(map[uint64]struct{})
			}
		}
	}

	// Map schema column paths to ColumnIndex + MaxDefinitionLevel for fast parquet.Row construction.
	cols := pqSchema.Columns()
	colIdxMap := make(map[string]parquet.LeafColumn, len(cols))
	for _, path := range cols {
		if len(path) == 1 {
			if lc, ok := pqSchema.Lookup(path[0]); ok {
				colIdxMap[path[0]] = lc
			}
		}
	}

	pqRows := make([]parquet.Row, 0, len(sorted))
	for _, r := range sorted {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if r.TsNs < minTs {
			minTs = r.TsNs
		}
		if r.TsNs > maxTs {
			maxTs = r.TsNs
		}
		if r.CompletedTsNs > maxCompTs {
			maxCompTs = r.CompletedTsNs
		}
		if r.MessageID < minMsgID {
			minMsgID = r.MessageID
		}
		if r.MessageID > maxMsgID {
			maxMsgID = r.MessageID
		}
		distinctMsgs[r.MessageID] = struct{}{}
		statusMask |= StatusMaskBit(r.Status)
		if strings.EqualFold(r.Status, "ERROR") {
			hasErrors = true
		}

		// Record system field stats.
		if r.MessageType == nil || *r.MessageType == "" {
			accum["message_type"].Add(Value{Type: FieldString, Null: true})
		} else {
			accum["message_type"].Add(Value{Type: FieldString, S: *r.MessageType})
		}
		if r.NodeName == "" {
			accum["node_name"].Add(Value{Type: FieldString, S: r.NodeID})
		} else {
			accum["node_name"].Add(Value{Type: FieldString, S: r.NodeName})
		}

		// Prepare encoded/encrypted payloads + record trigram hashes from plaintext BEFORE encryption.
		var encodedPayloads [7][]byte
		for idx := 0; idx < 7; idx++ {
			rawBytes := r.Payloads[idx]
			if rawBytes == nil {
				continue
			}
			stName := stageNames[idx]
			if tMap, ok := trigramSet[stName]; ok && !o.EncryptContent {
				ExtractTrigramHashes(rawBytes, tMap)
			}
			if o.EncryptContent {
				sealed, kid, err := EncryptPayload(o.KeyRing, s.FlowID, fileID, stName, r.MessageID, r.NodeID, rawBytes)
				if err != nil {
					return nil, err
				}
				encKeyID = kid
				encodedPayloads[idx] = sealed
			} else {
				encodedPayloads[idx] = rawBytes
			}
		}

		// Build parquet.Row matching sorted schema column order.
		rowVals := make(parquet.Row, len(cols))
		for colIdx, path := range cols {
			colName := path[0]
			lc := colIdxMap[colName]
			val, err := cellToParquetValue(colName, lc, r, encodedPayloads, s, fileID, o, accum, &encKeyID)
			if err != nil {
				return nil, err
			}
			rowVals[colIdx] = val
		}
		pqRows = append(pqRows, rowVals)
	}

	if _, err := pqWriter.WriteRows(pqRows); err != nil {
		return nil, errs.Wrap(errs.KindInternal, "write_parquet_rows_failed", "write parquet rows", err)
	}

	fieldStats := make([]FieldStats, 0, len(metaCols))
	for _, mc := range metaCols {
		fieldStats = append(fieldStats, accum[mc.Name].Finalize())
	}
	var trigramStats []TrigramStats
	for stName, hset := range trigramSet {
		ts := buildTrigramStats(stName, hset, o.TrigramBloomFPR, o.MaxTrigramBytes)
		trigramStats = append(trigramStats, ts)
	}
	slices.SortFunc(trigramStats, func(a, b TrigramStats) int {
		return strings.Compare(a.Stage, b.Stage)
	})

	info := FileInfo{
		FileID:         fileID,
		FlowID:         s.FlowID,
		Path:           relPath,
		AbsPath:        finalPath,
		SchemaVersion:  s.Version,
		MinTs:          minTs,
		MaxTs:          maxTs,
		MaxCompletedTs: maxCompTs,
		MinMessageID:   minMsgID,
		MaxMessageID:   maxMsgID,
		Rows:           len(sorted),
		Messages:       len(distinctMsgs),
		StatusMask:     statusMask,
		HasErrors:      hasErrors,
		State:          "active",
		CreatedAt:      now.UnixNano(),
		EncKeyID:       encKeyID,
		Fields:         fieldStats,
		Trigrams:       trigramStats,
	}

	// Attach mandatory joyconnect.* footer metadata (msglog.md §3.6).
	fieldsJSON, _ := json.Marshal(s.Fields)
	footerStats := make([]footerFieldSummary, 0, len(fieldStats))
	for _, fs := range fieldStats {
		footerStats = append(footerStats, footerFieldSummary{
			FieldName:   fs.FieldName,
			NullCount:   fs.NullCount,
			DistinctEst: fs.DistinctEst,
			BloomBits:   fs.BloomBits,
			BloomK:      fs.BloomK,
		})
	}
	statsJSON, _ := json.Marshal(footerStats)

	kv := map[string]string{
		"joyconnect.format_version":   "1",
		"joyconnect.file_id":          info.FileID,
		"joyconnect.flow_id":          info.FlowID,
		"joyconnect.schema_version":   strconv.Itoa(info.SchemaVersion),
		"joyconnect.fields":           string(fieldsJSON),
		"joyconnect.min_ts":           strconv.FormatInt(info.MinTs, 10),
		"joyconnect.max_ts":           strconv.FormatInt(info.MaxTs, 10),
		"joyconnect.max_completed_ts": strconv.FormatInt(info.MaxCompletedTs, 10),
		"joyconnect.min_message_id":   strconv.FormatInt(info.MinMessageID, 10),
		"joyconnect.max_message_id":   strconv.FormatInt(info.MaxMessageID, 10),
		"joyconnect.rows":             strconv.Itoa(info.Rows),
		"joyconnect.messages":         strconv.Itoa(info.Messages),
		"joyconnect.status_mask":      strconv.FormatUint(uint64(info.StatusMask), 10),
		"joyconnect.has_errors":       strconv.FormatBool(info.HasErrors),
		"joyconnect.created_at":       strconv.FormatInt(info.CreatedAt, 10),
		"joyconnect.stats":            string(statsJSON),
		"joyconnect.generator":        "joy-connect/" + valueOr(o.GeneratorVersion, "0.1.0"),
	}
	if encKeyID != 0 {
		kv["joyconnect.enc_key_id"] = strconv.FormatUint(uint64(encKeyID), 10)
	}
	if o.EncryptMetadata {
		kv["joyconnect.enc_metadata"] = "1"
	}
	for k, v := range kv {
		pqWriter.SetKeyValueMetadata(k, v)
	}

	if err := pqWriter.Close(); err != nil {
		return nil, errs.Wrap(errs.KindInternal, "close_parquet_writer_failed", "finalize parquet writer", err)
	}
	if err := f.Sync(); err != nil {
		return nil, errs.Wrap(errs.KindInternal, "sync_parquet_failed", "fsync tmp parquet file", err)
	}
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	info.SizeBytes = st.Size()
	if err := f.Close(); err != nil {
		return nil, err
	}
	cleanupTmp = false

	return &PendingFile{
		Info:      info,
		tmpPath:   tmpPath,
		finalPath: finalPath,
	}, nil
}

type footerFieldSummary struct {
	FieldName   string `json:"field_name"`
	NullCount   int64  `json:"null_count"`
	DistinctEst int64  `json:"distinct_est"`
	BloomBits   int    `json:"bloom_bits,omitempty"`
	BloomK      int    `json:"bloom_k,omitempty"`
}

func cellToParquetValue(
	colName string,
	lc parquet.LeafColumn,
	r Row,
	payloads [7][]byte,
	s Schema,
	fileID string,
	o WriteOptions,
	accum map[string]*fieldStatsBuilder,
	encKeyID *uint32,
) (parquet.Value, error) {
	def := lc.MaxDefinitionLevel
	idx := lc.ColumnIndex
	switch colName {
	case "message_id":
		return parquet.Int64Value(r.MessageID).Level(0, def, idx), nil
	case "node_seq":
		return parquet.Int32Value(r.NodeSeq).Level(0, def, idx), nil
	case "node_id":
		return parquet.ByteArrayValue([]byte(r.NodeID)).Level(0, def, idx), nil
	case "node_kind":
		return parquet.ByteArrayValue([]byte(r.NodeKind)).Level(0, def, idx), nil
	case "node_name":
		return parquet.ByteArrayValue([]byte(valueOr(r.NodeName, r.NodeID))).Level(0, def, idx), nil
	case "ts_ns":
		return parquet.Int64Value(r.TsNs).Level(0, def, idx), nil
	case "completed_ts_ns":
		return parquet.Int64Value(r.CompletedTsNs).Level(0, def, idx), nil
	case "status":
		return parquet.ByteArrayValue([]byte(r.Status)).Level(0, def, idx), nil
	case "message_type":
		if r.MessageType == nil {
			return parquet.NullValue().Level(0, 0, idx), nil
		}
		return parquet.ByteArrayValue([]byte(*r.MessageType)).Level(0, def, idx), nil
	case "original_message_id":
		if r.OriginalMessageID <= 0 {
			return parquet.NullValue().Level(0, 0, idx), nil
		}
		return parquet.Int64Value(r.OriginalMessageID).Level(0, def, idx), nil
	case "send_attempts":
		return parquet.Int32Value(r.SendAttempts).Level(0, def, idx), nil
	case "server_id":
		return parquet.ByteArrayValue([]byte(r.ServerID)).Level(0, def, idx), nil
	case "error_trace":
		if r.ErrorTrace == nil {
			return parquet.NullValue().Level(0, 0, idx), nil
		}
		val := *r.ErrorTrace
		if o.EncryptContent {
			sealed, kid, err := EncryptPayload(o.KeyRing, s.FlowID, fileID, "error_trace", r.MessageID, r.NodeID, []byte(val))
			if err != nil {
				return parquet.Value{}, err
			}
			*encKeyID = kid
			val = encTextColPrefix + base64.StdEncoding.EncodeToString(sealed)
		}
		return parquet.ByteArrayValue([]byte(val)).Level(0, def, idx), nil
	case "maps_json":
		if r.MapsJSON == nil {
			return parquet.NullValue().Level(0, 0, idx), nil
		}
		val := *r.MapsJSON
		if o.EncryptContent {
			sealed, kid, err := EncryptPayload(o.KeyRing, s.FlowID, fileID, "maps_json", r.MessageID, r.NodeID, []byte(val))
			if err != nil {
				return parquet.Value{}, err
			}
			*encKeyID = kid
			val = encTextColPrefix + base64.StdEncoding.EncodeToString(sealed)
		}
		return parquet.ByteArrayValue([]byte(val)).Level(0, def, idx), nil
	}

	if sIdx := StageIndex(colName); sIdx >= 0 {
		if payloads[sIdx] == nil {
			return parquet.NullValue().Level(0, 0, idx), nil
		}
		return parquet.ByteArrayValue(payloads[sIdx]).Level(0, def, idx), nil
	}

	// Dynamic metadata column
	var fd FieldDef
	for _, f := range s.Fields {
		if f.Name == colName {
			fd = f
			break
		}
	}
	v, ok := r.Meta[colName]
	if !ok || v.Null {
		accum[colName].Add(Value{Type: fd.Type, Null: true})
		return parquet.NullValue().Level(0, 0, idx), nil
	}
	if o.EncryptMetadata {
		if o.PreserveTokenizedMetadata {
			accum[colName].AddToken(v.S)
			return parquet.ByteArrayValue([]byte(v.S)).Level(0, def, idx), nil
		}
		if o.KeyRing == nil {
			return parquet.Value{}, ErrKeyUnavailable
		}
		norm, normOK := NormalizeFieldValue(v, fd.CaseInsens)
		if !normOK {
			return parquet.Value{}, errs.New(errs.KindValidation, "metadata_normalize_failed", fmt.Sprintf("cannot normalize metadata field %q for encryption", colName))
		}
		tok, kid, err := HMACMetadata(o.KeyRing, s.FlowID, colName, norm)
		if err != nil {
			return parquet.Value{}, err
		}
		*encKeyID = kid
		accum[colName].AddToken(tok)
		return parquet.ByteArrayValue([]byte(tok)).Level(0, def, idx), nil
	}
	accum[colName].Add(v)

	switch fd.Type {
	case FieldInt, FieldTimestamp:
		return parquet.Int64Value(v.I).Level(0, def, idx), nil
	case FieldDouble:
		return parquet.DoubleValue(v.F).Level(0, def, idx), nil
	case FieldBool:
		return parquet.BooleanValue(v.I != 0).Level(0, def, idx), nil
	default:
		return parquet.ByteArrayValue([]byte(v.S)).Level(0, def, idx), nil
	}
}

type fieldStatsBuilder struct {
	def      FieldDef
	fpr      float64
	maxBytes int
	nullCnt  int64
	distinct map[uint64]struct{}
	overflow bool
	hasInt   bool
	minI     int64
	maxI     int64
	hasFloat bool
	minF     float64
	maxF     float64
	hasStr   bool
	minS     []byte
	maxS     []byte
}

func newFieldStatsBuilder(def FieldDef, fpr float64, maxBytes int) *fieldStatsBuilder {
	if fpr <= 0 {
		fpr = DefaultFieldFPR
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBloomBytes
	}
	return &fieldStatsBuilder{
		def:      def,
		fpr:      fpr,
		maxBytes: maxBytes,
		distinct: make(map[uint64]struct{}),
	}
}

func (b *fieldStatsBuilder) AddToken(tok string) {
	h := FNV1a64([]byte(tok))
	if !b.overflow {
		if len(b.distinct) >= DefaultDistinctCap {
			b.overflow = true
			b.distinct = nil
		} else {
			b.distinct[h] = struct{}{}
		}
	}
}

func (b *fieldStatsBuilder) Add(v Value) {
	if v.Null {
		b.nullCnt++
		return
	}
	if norm, ok := NormalizeFieldValue(v, b.def.CaseInsens); ok {
		h := FNV1a64(norm)
		if !b.overflow {
			if _, seen := b.distinct[h]; !seen {
				if len(b.distinct) >= DefaultDistinctCap {
					b.overflow = true
					b.distinct = nil
				} else {
					b.distinct[h] = struct{}{}
				}
			}
		}
	}

	switch b.def.Type {
	case FieldInt, FieldTimestamp, FieldBool:
		if !b.hasInt {
			b.minI, b.maxI, b.hasInt = v.I, v.I, true
		} else {
			if v.I < b.minI {
				b.minI = v.I
			}
			if v.I > b.maxI {
				b.maxI = v.I
			}
		}
	case FieldDouble:
		if v.F != v.F { // NaN excluded per §6.6
			return
		}
		if !b.hasFloat {
			b.minF, b.maxF, b.hasFloat = v.F, v.F, true
		} else {
			if v.F < b.minF {
				b.minF = v.F
			}
			if v.F > b.maxF {
				b.maxF = v.F
			}
		}
	default:
		if b.def.Sensitive {
			return // Sensitive fields omit plaintext min_s/max_s per §6.6.
		}
		raw := []byte(v.S)
		if !b.hasStr {
			b.minS = append([]byte(nil), raw...)
			b.maxS = append([]byte(nil), raw...)
			b.hasStr = true
		} else {
			if string(raw) < string(b.minS) {
				b.minS = append([]byte(nil), raw...)
			}
			if string(raw) > string(b.maxS) {
				b.maxS = append([]byte(nil), raw...)
			}
		}
	}
}

func (b *fieldStatsBuilder) Finalize() FieldStats {
	fs := FieldStats{
		FieldName: b.def.Name,
		NullCount: b.nullCnt,
	}
	if b.overflow {
		fs.DistinctEst = -1
	} else {
		fs.DistinctEst = int64(len(b.distinct))
	}
	if b.hasInt {
		minV, maxV := b.minI, b.maxI
		fs.MinI, fs.MaxI = &minV, &maxV
	}
	if b.hasFloat {
		minV, maxV := b.minF, b.maxF
		fs.MinF, fs.MaxF = &minV, &maxV
	}
	if b.hasStr {
		fs.MinS = truncateMinString(b.minS, 64)
		fs.MaxS = truncateMaxString(b.maxS, 64)
	}
	if b.def.Indexed && !b.overflow && len(b.distinct) > 0 && b.def.Type != FieldDouble {
		if m, k, ok := SizeBloom(len(b.distinct), b.fpr, b.maxBytes); ok {
			bl := NewBloom(m, k)
			for h := range b.distinct {
				bl.AddHash(h)
			}
			fs.Bloom = bl.MarshalBinary()
			fs.BloomK = int(k)
			fs.BloomBits = int(m)
		}
	}
	return fs
}

func truncateMinString(s []byte, n int) []byte {
	if len(s) <= n {
		return s
	}
	return append([]byte(nil), s[:n]...)
}

func truncateMaxString(s []byte, n int) []byte {
	if len(s) <= n {
		return s
	}
	out := make([]byte, n+1)
	copy(out[:n], s[:n])
	out[n] = 0xFF
	return out
}

func buildTrigramStats(stage string, hashes map[uint64]struct{}, fpr float64, maxBytes int) TrigramStats {
	ts := TrigramStats{
		Stage:        stage,
		TrigramCount: int64(len(hashes)),
	}
	if len(hashes) == 0 {
		return ts
	}
	if fpr <= 0 {
		fpr = DefaultTrigramFPR
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBloomBytes
	}
	if m, k, ok := SizeBloom(len(hashes), fpr, maxBytes); ok {
		bl := NewBloom(m, k)
		for h := range hashes {
			bl.AddHash(h)
		}
		ts.Bloom = bl.MarshalBinary()
		ts.BloomK = int(k)
		ts.BloomBits = int(m)
	}
	return ts
}

type parquetFileHandle struct {
	f      *os.File
	pf     *parquet.File
	schema FileSchema
}

// Open opens path for column-projected reading and late materialization.
func (c *ParquetCodec) Open(path string) (File, error) {
	f, err := os.Open(path) // #nosec G304 -- internal msglog parquet archive path
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	pf, err := parquet.OpenFile(f, st.Size())
	if err != nil {
		_ = f.Close()
		return nil, errs.Wrap(errs.KindValidation, "invalid_parquet_file", "open parquet file", err)
	}

	kv := make(map[string]string)
	for _, entry := range pf.Metadata().KeyValueMetadata {
		if entry.Value != "" {
			kv[entry.Key] = entry.Value
		}
	}
	if kv["joyconnect.format_version"] != "1" {
		_ = f.Close()
		return nil, errs.New(errs.KindValidation, "invalid_parquet_footer", "missing joyconnect.format_version=1 metadata")
	}

	var fields []FieldDef
	if rawFields := kv["joyconnect.fields"]; rawFields != "" {
		_ = json.Unmarshal([]byte(rawFields), &fields)
	}
	schemaVer, _ := strconv.Atoi(kv["joyconnect.schema_version"])
	encKid, _ := strconv.ParseUint(kv["joyconnect.enc_key_id"], 10, 32)
	hasCols := make(map[string]bool)
	for _, col := range pf.Schema().Columns() {
		if len(col) == 1 {
			hasCols[col[0]] = true
		}
	}

	return &parquetFileHandle{
		f:  f,
		pf: pf,
		schema: FileSchema{
			FlowID:        kv["joyconnect.flow_id"],
			FileID:        kv["joyconnect.file_id"],
			SchemaVersion: schemaVer,
			EncKeyID:      uint32(encKid),
			Fields:        fields,
			KeyValues:     kv,
			HasColumns:    hasCols,
		},
	}, nil
}

func (h *parquetFileHandle) Schema() FileSchema { return h.schema }

func extractInt64ColBounds(pf *parquet.File, rgIdx int, colName string) (minVal, maxVal int64, ok bool) {
	pqSchema := pf.Schema()
	lc, found := pqSchema.Lookup(colName)
	if !found || lc.ColumnIndex < 0 {
		return 0, 0, false
	}
	meta := pf.Metadata()
	if meta != nil && rgIdx >= 0 && rgIdx < len(meta.RowGroups) {
		cols := meta.RowGroups[rgIdx].Columns
		if lc.ColumnIndex < len(cols) {
			st := cols[lc.ColumnIndex].MetaData.Statistics
			rawMin := st.MinValue
			if len(rawMin) != 8 {
				rawMin = st.Min
			}
			rawMax := st.MaxValue
			if len(rawMax) != 8 {
				rawMax = st.Max
			}
			if len(rawMin) == 8 && len(rawMax) == 8 {
				return int64(binary.LittleEndian.Uint64(rawMin)), int64(binary.LittleEndian.Uint64(rawMax)), true
			}
		}
	}
	// Fall back to ColumnIndex page bounds if footer Statistics are absent.
	rgs := pf.RowGroups()
	if rgIdx >= 0 && rgIdx < len(rgs) {
		chunks := rgs[rgIdx].ColumnChunks()
		if lc.ColumnIndex < len(chunks) {
			if ci, err := chunks[lc.ColumnIndex].ColumnIndex(); err == nil && ci != nil {
				nPages := ci.NumPages()
				has := false
				for p := 0; p < nPages; p++ {
					if ci.NullPage(p) {
						continue
					}
					pMin := ci.MinValue(p)
					pMax := ci.MaxValue(p)
					if pMin.IsNull() || pMax.IsNull() {
						continue
					}
					mn := pMin.Int64()
					mx := pMax.Int64()
					if !has {
						minVal, maxVal, has = mn, mx, true
					} else {
						if mn < minVal {
							minVal = mn
						}
						if mx > maxVal {
							maxVal = mx
						}
					}
				}
				if has {
					return minVal, maxVal, true
				}
			}
		}
	}
	return 0, 0, false
}

func (h *parquetFileHandle) RowGroups() []RowGroupInfo {
	rgs := h.pf.RowGroups()
	out := make([]RowGroupInfo, len(rgs))
	for i, rg := range rgs {
		info := RowGroupInfo{Index: i, NumRows: rg.NumRows()}
		if mn, mx, ok := extractInt64ColBounds(h.pf, i, "ts_ns"); ok {
			info.HasTsBounds = true
			info.MinTs = mn
			info.MaxTs = mx
		}
		if mn, mx, ok := extractInt64ColBounds(h.pf, i, "message_id"); ok {
			info.HasMsgBounds = true
			info.MinMessageID = mn
			info.MaxMessageID = mx
		}
		out[i] = info
	}
	return out
}

func (h *parquetFileHandle) Close() error {
	if h.f != nil {
		err := h.f.Close()
		h.f = nil
		return err
	}
	return nil
}

func (h *parquetFileHandle) ReadColumns(ctx context.Context, rowGroupIdx int, cols []string) ([]map[string]parquetValueCell, error) {
	rgs := h.pf.RowGroups()
	if rowGroupIdx < 0 || rowGroupIdx >= len(rgs) {
		return nil, errs.New(errs.KindValidation, "invalid_row_group", "row group index out of bounds")
	}
	rg := rgs[rowGroupIdx]
	nRows := int(rg.NumRows())
	out := make([]map[string]parquetValueCell, nRows)
	for i := range out {
		out[i] = make(map[string]parquetValueCell, len(cols))
	}
	if nRows == 0 || len(cols) == 0 {
		return out, nil
	}

	pqSchema := h.pf.Schema()
	chunks := rg.ColumnChunks()
	for _, colName := range cols {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lc, ok := pqSchema.Lookup(colName)
		if !ok || lc.ColumnIndex < 0 || lc.ColumnIndex >= len(chunks) {
			continue
		}
		vals, err := readChunkAllValues(chunks[lc.ColumnIndex], nRows)
		if err != nil {
			return nil, err
		}
		for i, v := range vals {
			out[i][colName] = parquetValToCell(v)
		}
	}
	return out, nil
}

func allocColumnData(kind parquet.Kind, n int) *ColumnData {
	cd := &ColumnData{Kind: kind}
	switch kind {
	case parquet.Boolean:
		cd.Bool = make([]bool, n)
	case parquet.Int32, parquet.Int64:
		cd.I = make([]int64, n)
	case parquet.Float, parquet.Double:
		cd.F = make([]float64, n)
	default:
		cd.S = make([]string, n)
	}
	return cd
}

func storeParquetValue(cd *ColumnData, idx int, v parquet.Value) {
	if v.IsNull() {
		if !cd.HasNull {
			cd.Null = make([]bool, lenColumnData(cd))
			cd.HasNull = true
		}
		cd.Null[idx] = true
		return
	}
	switch cd.Kind {
	case parquet.Boolean:
		cd.Bool[idx] = v.Boolean()
	case parquet.Int32:
		cd.I[idx] = int64(v.Int32())
	case parquet.Int64:
		cd.I[idx] = v.Int64()
	case parquet.Float:
		cd.F[idx] = float64(v.Float())
	case parquet.Double:
		cd.F[idx] = v.Double()
	default:
		cd.S[idx] = string(v.ByteArray())
	}
}

func lenColumnData(cd *ColumnData) int {
	switch cd.Kind {
	case parquet.Boolean:
		return len(cd.Bool)
	case parquet.Int32, parquet.Int64:
		return len(cd.I)
	case parquet.Float, parquet.Double:
		return len(cd.F)
	default:
		return len(cd.S)
	}
}

func (h *parquetFileHandle) ReadColumnar(ctx context.Context, rowGroupIdx int, cols []string) (map[string]*ColumnData, int, error) {
	rgs := h.pf.RowGroups()
	if rowGroupIdx < 0 || rowGroupIdx >= len(rgs) {
		return nil, 0, errs.New(errs.KindValidation, "invalid_row_group", "row group index out of bounds")
	}
	rg := rgs[rowGroupIdx]
	nRows := int(rg.NumRows())
	out := make(map[string]*ColumnData, len(cols))
	if nRows == 0 || len(cols) == 0 {
		return out, nRows, nil
	}

	pqSchema := h.pf.Schema()
	chunks := rg.ColumnChunks()
	buf := make([]parquet.Value, 1024)
	for _, colName := range cols {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		lc, ok := pqSchema.Lookup(colName)
		if !ok || lc.ColumnIndex < 0 || lc.ColumnIndex >= len(chunks) {
			continue
		}
		chunk := chunks[lc.ColumnIndex]
		cd := allocColumnData(chunk.Type().Kind(), nRows)
		vr := parquet.NewColumnChunkValueReader(chunk)
		idx := 0
		for idx < nRows {
			n, err := vr.ReadValues(buf)
			for i := 0; i < n && idx < nRows; i++ {
				storeParquetValue(cd, idx, buf[i])
				idx++
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				_ = vr.Close()
				return nil, 0, err
			}
			if n == 0 {
				break
			}
		}
		_ = vr.Close()
		out[colName] = cd
	}
	return out, nRows, nil
}

func (h *parquetFileHandle) ReadColumnarAt(ctx context.Context, rowGroupIdx int, cols []string, rowIndices []int) (map[string]*ColumnData, error) {
	rgs := h.pf.RowGroups()
	if rowGroupIdx < 0 || rowGroupIdx >= len(rgs) {
		return nil, errs.New(errs.KindValidation, "invalid_row_group", "row group index out of bounds")
	}
	out := make(map[string]*ColumnData, len(cols))
	if len(rowIndices) == 0 || len(cols) == 0 {
		return out, nil
	}
	rg := rgs[rowGroupIdx]
	nRows := int(rg.NumRows())

	// Ensure ascending order for sequential seeks/streaming; remap back if caller passed unsorted indices.
	sortedIdx := rowIndices
	var origPos []int
	isSorted := true
	for i := 1; i < len(rowIndices); i++ {
		if rowIndices[i] < rowIndices[i-1] {
			isSorted = false
			break
		}
	}
	if !isSorted {
		order := make([]int, len(rowIndices))
		for i := range order {
			order[i] = i
		}
		slices.SortFunc(order, func(a, b int) int {
			return cmp.Compare(rowIndices[a], rowIndices[b])
		})
		sortedIdx = make([]int, len(rowIndices))
		origPos = make([]int, len(rowIndices))
		for i, o := range order {
			sortedIdx[i] = rowIndices[o]
			origPos[i] = o
		}
	}

	pqSchema := h.pf.Schema()
	chunks := rg.ColumnChunks()
	useSeek := len(sortedIdx)*8 <= nRows
	var buf []parquet.Value
	if useSeek {
		buf = make([]parquet.Value, 1)
	} else {
		buf = make([]parquet.Value, 1024)
	}

	for _, colName := range cols {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lc, ok := pqSchema.Lookup(colName)
		if !ok || lc.ColumnIndex < 0 || lc.ColumnIndex >= len(chunks) {
			continue
		}
		chunk := chunks[lc.ColumnIndex]
		cd := allocColumnData(chunk.Type().Kind(), len(rowIndices))
		vr := parquet.NewColumnChunkValueReader(chunk)
		if useSeek {
			for i, rowIdx := range sortedIdx {
				if ctx.Err() != nil {
					_ = vr.Close()
					return nil, ctx.Err()
				}
				dest := i
				if origPos != nil {
					dest = origPos[i]
				}
				if err := vr.SeekToRow(int64(rowIdx)); err != nil {
					_ = vr.Close()
					return nil, err
				}
				n, err := vr.ReadValues(buf)
				if err != nil && !errors.Is(err, io.EOF) {
					_ = vr.Close()
					return nil, err
				}
				if n > 0 {
					storeParquetValue(cd, dest, buf[0])
				} else {
					storeParquetValue(cd, dest, parquet.NullValue())
				}
			}
		} else {
			cursor := 0
			rowPos := 0
			for rowPos < nRows && cursor < len(sortedIdx) {
				n, err := vr.ReadValues(buf)
				for i := 0; i < n && rowPos < nRows && cursor < len(sortedIdx); i++ {
					for cursor < len(sortedIdx) && sortedIdx[cursor] == rowPos {
						dest := cursor
						if origPos != nil {
							dest = origPos[cursor]
						}
						storeParquetValue(cd, dest, buf[i])
						cursor++
					}
					rowPos++
				}
				if err != nil {
					if errors.Is(err, io.EOF) {
						break
					}
					_ = vr.Close()
					return nil, err
				}
				if n == 0 {
					break
				}
			}
		}
		_ = vr.Close()
		out[colName] = cd
	}
	return out, nil
}

func (h *parquetFileHandle) ReadPayload(ctx context.Context, rowGroupIdx int, col string, rowIndices []int) ([][]byte, error) {
	rgs := h.pf.RowGroups()
	if rowGroupIdx < 0 || rowGroupIdx >= len(rgs) {
		return nil, errs.New(errs.KindValidation, "invalid_row_group", "row group index out of bounds")
	}
	rg := rgs[rowGroupIdx]
	lc, ok := h.pf.Schema().Lookup(col)
	chunks := rg.ColumnChunks()
	res := make([][]byte, len(rowIndices))
	if !ok || lc.ColumnIndex < 0 || lc.ColumnIndex >= len(chunks) || len(rowIndices) == 0 {
		return res, nil
	}

	vr := parquet.NewColumnChunkValueReader(chunks[lc.ColumnIndex])
	defer vr.Close()
	buf := make([]parquet.Value, 1)
	for i, rowIdx := range rowIndices {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err := vr.SeekToRow(int64(rowIdx)); err != nil {
			return nil, err
		}
		n, err := vr.ReadValues(buf)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if n > 0 && !buf[0].IsNull() {
			raw := buf[0].ByteArray()
			cp := make([]byte, len(raw))
			copy(cp, raw)
			res[i] = cp
		}
	}
	return res, nil
}

func (h *parquetFileHandle) ReadAllRows(ctx context.Context, rowGroupIdx int, kr *secrets.KeyRing) ([]Row, error) {
	allCols := make([]string, 0, 21+len(h.schema.Fields))
	for _, path := range h.pf.Schema().Columns() {
		if len(path) == 1 {
			allCols = append(allCols, path[0])
		}
	}
	cells, err := h.ReadColumns(ctx, rowGroupIdx, allCols)
	if err != nil {
		return nil, err
	}
	fieldTypes := make(map[string]FieldType, len(h.schema.Fields))
	for _, f := range h.schema.Fields {
		fieldTypes[f.Name] = f.Type
	}
	rows := make([]Row, 0, len(cells))
	for _, rowMap := range cells {
		r := Row{
			MessageID:         rowMap["message_id"].I,
			OriginalMessageID: rowMap["original_message_id"].I,
			NodeSeq:           int32(rowMap["node_seq"].I), // #nosec G115 -- parquet column stores int32 field in int64 cell
			NodeID:            rowMap["node_id"].S,
			NodeKind:          rowMap["node_kind"].S,
			NodeName:          rowMap["node_name"].S,
			TsNs:              rowMap["ts_ns"].I,
			CompletedTsNs:     rowMap["completed_ts_ns"].I,
			Status:            rowMap["status"].S,
			SendAttempts:      int32(rowMap["send_attempts"].I), // #nosec G115 -- parquet column stores int32 field in int64 cell
			ServerID:          rowMap["server_id"].S,
			Meta:              make(map[string]Value),
		}
		if c, ok := rowMap["message_type"]; ok && !c.Null {
			s := c.S
			r.MessageType = &s
		}
		if c, ok := rowMap["error_trace"]; ok && !c.Null {
			s, dErr := DecryptTextColumn(kr, h.schema.FlowID, h.schema.FileID, "error_trace", r.MessageID, r.NodeID, c.S)
			if dErr != nil {
				return nil, dErr
			}
			r.ErrorTrace = &s
		}
		if c, ok := rowMap["maps_json"]; ok && !c.Null {
			s, dErr := DecryptTextColumn(kr, h.schema.FlowID, h.schema.FileID, "maps_json", r.MessageID, r.NodeID, c.S)
			if dErr != nil {
				return nil, dErr
			}
			r.MapsJSON = &s
		}
		for idx, stName := range stageNames {
			if c, ok := rowMap[stName]; ok && !c.Null {
				raw := c.B
				if h.schema.EncKeyID != 0 {
					dec, err := DecryptPayload(kr, h.schema.FlowID, h.schema.FileID, stName, r.MessageID, r.NodeID, raw)
					if err != nil {
						return nil, err
					}
					raw = dec
				}
				r.Payloads[idx] = raw
			}
		}
		encMeta := h.schema.KeyValues["joyconnect.enc_metadata"] == "1"
		for _, f := range h.schema.Fields {
			c, ok := rowMap[f.Name]
			if !ok || c.Null {
				continue
			}
			if encMeta {
				r.Meta[f.Name] = Value{Type: FieldString, S: c.S}
				continue
			}
			switch f.Type {
			case FieldInt, FieldTimestamp:
				r.Meta[f.Name] = Value{Type: f.Type, I: c.I}
			case FieldDouble:
				r.Meta[f.Name] = Value{Type: FieldDouble, F: c.F}
			case FieldBool:
				var bv int64
				if c.Bool {
					bv = 1
				}
				r.Meta[f.Name] = Value{Type: FieldBool, I: bv}
			default:
				r.Meta[f.Name] = Value{Type: FieldString, S: c.S}
			}
		}
		rows = append(rows, r)
	}
	return rows, nil
}

func readChunkAllValues(chunk parquet.ColumnChunk, nRows int) ([]parquet.Value, error) {
	vr := parquet.NewColumnChunkValueReader(chunk)
	defer vr.Close()
	out := make([]parquet.Value, 0, nRows)
	buf := make([]parquet.Value, 1024)
	for len(out) < nRows {
		n, err := vr.ReadValues(buf)
		for i := 0; i < n; i++ {
			out = append(out, buf[i].Clone())
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		if n == 0 {
			break
		}
	}
	return out, nil
}

func parquetValToCell(v parquet.Value) parquetValueCell {
	if v.IsNull() {
		return parquetValueCell{Null: true}
	}
	switch v.Kind() {
	case parquet.Boolean:
		return parquetValueCell{Bool: v.Boolean()}
	case parquet.Int32:
		return parquetValueCell{I: int64(v.Int32())}
	case parquet.Int64:
		return parquetValueCell{I: v.Int64()}
	case parquet.Float:
		return parquetValueCell{F: float64(v.Float())}
	case parquet.Double:
		return parquetValueCell{F: v.Double()}
	default:
		b := v.ByteArray()
		cp := make([]byte, len(b))
		copy(cp, b)
		return parquetValueCell{B: cp, S: string(cp)}
	}
}

// CellAsValue converts an internal parquetValueCell into a typed msglog.Value using fType.
func CellAsValue(c parquetValueCell, fType FieldType) Value {
	if c.Null {
		return Value{Type: fType, Null: true}
	}
	switch fType {
	case FieldInt, FieldTimestamp:
		return Value{Type: fType, I: c.I}
	case FieldDouble:
		return Value{Type: FieldDouble, F: c.F}
	case FieldBool:
		var bi int64
		if c.Bool {
			bi = 1
		}
		return Value{Type: FieldBool, I: bi}
	default:
		return Value{Type: FieldString, S: c.S}
	}
}

// ReadCellValue exposes a decoded cell map's raw value by field type for search filtering.
func ExportCellValue(c map[string]parquetValueCell, col string, fType FieldType) Value {
	cell, ok := c[col]
	if !ok {
		return Value{Type: fType, Null: true}
	}
	return CellAsValue(cell, fType)
}

// InspectParquetFile opens relPath under dataDir, validates footer metadata, and recomputes
// exact field/trigram statistics + Bloom filters (used by crash-recovery adoption & rescan).
func InspectParquetFile(ctx context.Context, rdr Reader, dataDir, relPath string, trigramStages []string) (FileInfo, []int64, error) {
	abs := filepath.Join(dataDir, filepath.FromSlash(relPath))
	st, err := os.Stat(abs)
	if err != nil {
		return FileInfo{}, nil, err
	}
	fh, err := rdr.Open(abs)
	if err != nil {
		return FileInfo{}, nil, err
	}
	defer fh.Close()

	sc := fh.Schema()
	if sc.FlowID == "" || sc.FileID == "" {
		return FileInfo{}, nil, errs.New(errs.KindValidation, "missing_footer_ids", "parquet file missing flow_id or file_id footer")
	}

	var allRows []Row
	for _, rg := range fh.RowGroups() {
		rgRows, err := fh.ReadAllRows(ctx, rg.Index, nil)
		// If payloads were encrypted and KeyRing wasn't passed, still allow metadata/envelope scan via ReadColumns!
		if errors.Is(err, ErrKeyUnavailable) {
			return inspectWithoutPayloads(ctx, fh, relPath, st.Size())
		}
		if err != nil {
			return FileInfo{}, nil, err
		}
		allRows = append(allRows, rgRows...)
	}
	return summarizeRowsToFileInfo(sc, relPath, abs, st.Size(), allRows, trigramStages)
}

func inspectWithoutPayloads(ctx context.Context, fh File, relPath string, sizeBytes int64) (FileInfo, []int64, error) {
	sc := fh.Schema()
	cols := []string{"message_id", "ts_ns", "completed_ts_ns", "status", "message_type", "node_name"}
	for _, f := range sc.Fields {
		cols = append(cols, f.Name)
	}
	metaCols := append([]FieldDef{
		{Name: "message_type", Type: FieldString, Indexed: true, Active: true},
		{Name: "node_name", Type: FieldString, Indexed: true, Active: true},
	}, sc.Fields...)
	accum := make(map[string]*fieldStatsBuilder, len(metaCols))
	for _, mc := range metaCols {
		accum[mc.Name] = newFieldStatsBuilder(mc, DefaultFieldFPR, DefaultMaxBloomBytes)
	}
	var minTs, maxTs, maxCompTs, minMsg, maxMsg int64
	var mask uint32
	hasErr := false
	rowCnt := 0
	msgSet := make(map[int64]struct{})

	for _, rg := range fh.RowGroups() {
		cells, err := fh.ReadColumns(ctx, rg.Index, cols)
		if err != nil {
			return FileInfo{}, nil, err
		}
		for _, cMap := range cells {
			mid := cMap["message_id"].I
			ts := cMap["ts_ns"].I
			comp := cMap["completed_ts_ns"].I
			stStr := cMap["status"].S
			if rowCnt == 0 {
				minTs, maxTs, maxCompTs = ts, ts, comp
				minMsg, maxMsg = mid, mid
			} else {
				if ts < minTs {
					minTs = ts
				}
				if ts > maxTs {
					maxTs = ts
				}
				if comp > maxCompTs {
					maxCompTs = comp
				}
				if mid < minMsg {
					minMsg = mid
				}
				if mid > maxMsg {
					maxMsg = mid
				}
			}
			rowCnt++
			msgSet[mid] = struct{}{}
			mask |= StatusMaskBit(stStr)
			if strings.EqualFold(stStr, "ERROR") {
				hasErr = true
			}
			for _, mc := range metaCols {
				accum[mc.Name].Add(ExportCellValue(cMap, mc.Name, mc.Type))
			}
		}
	}
	fStats := make([]FieldStats, 0, len(metaCols))
	for _, mc := range metaCols {
		fStats = append(fStats, accum[mc.Name].Finalize())
	}
	msgIDs := make([]int64, 0, len(msgSet))
	for id := range msgSet {
		msgIDs = append(msgIDs, id)
	}
	createdAt, _ := strconv.ParseInt(sc.KeyValues["joyconnect.created_at"], 10, 64)
	return FileInfo{
		FileID: sc.FileID, FlowID: sc.FlowID, Path: relPath, SchemaVersion: sc.SchemaVersion,
		MinTs: minTs, MaxTs: maxTs, MaxCompletedTs: maxCompTs, MinMessageID: minMsg, MaxMessageID: maxMsg,
		Rows: rowCnt, Messages: len(msgIDs), SizeBytes: sizeBytes, StatusMask: mask, HasErrors: hasErr,
		State: "active", CreatedAt: createdAt, EncKeyID: sc.EncKeyID, Fields: fStats,
	}, msgIDs, nil
}

func summarizeRowsToFileInfo(sc FileSchema, relPath, abs string, sizeBytes int64, rows []Row, trigramStages []string) (FileInfo, []int64, error) {
	if len(rows) == 0 {
		return FileInfo{}, nil, errs.New(errs.KindValidation, "empty_parquet_file", "parquet file contains zero rows")
	}
	metaCols := append([]FieldDef{
		{Name: "message_type", Type: FieldString, Indexed: true, Active: true},
		{Name: "node_name", Type: FieldString, Indexed: true, Active: true},
	}, sc.Fields...)
	accum := make(map[string]*fieldStatsBuilder, len(metaCols))
	for _, mc := range metaCols {
		accum[mc.Name] = newFieldStatsBuilder(mc, DefaultFieldFPR, DefaultMaxBloomBytes)
	}
	trigramSet := make(map[string]map[uint64]struct{})
	if sc.EncKeyID == 0 {
		for _, s := range trigramStages {
			if StageIndex(s) >= 0 {
				trigramSet[strings.ToLower(strings.TrimSpace(s))] = make(map[uint64]struct{})
			}
		}
	}
	minTs, maxTs, maxCompTs := rows[0].TsNs, rows[0].TsNs, rows[0].CompletedTsNs
	minMsg, maxMsg := rows[0].MessageID, rows[0].MessageID
	msgSet := make(map[int64]struct{}, len(rows))
	var mask uint32
	hasErr := false
	for _, r := range rows {
		if r.TsNs < minTs {
			minTs = r.TsNs
		}
		if r.TsNs > maxTs {
			maxTs = r.TsNs
		}
		if r.CompletedTsNs > maxCompTs {
			maxCompTs = r.CompletedTsNs
		}
		if r.MessageID < minMsg {
			minMsg = r.MessageID
		}
		if r.MessageID > maxMsg {
			maxMsg = r.MessageID
		}
		msgSet[r.MessageID] = struct{}{}
		mask |= StatusMaskBit(r.Status)
		if strings.EqualFold(r.Status, "ERROR") {
			hasErr = true
		}
		if r.MessageType == nil || *r.MessageType == "" {
			accum["message_type"].Add(Value{Type: FieldString, Null: true})
		} else {
			accum["message_type"].Add(Value{Type: FieldString, S: *r.MessageType})
		}
		accum["node_name"].Add(Value{Type: FieldString, S: valueOr(r.NodeName, r.NodeID)})
		for _, f := range sc.Fields {
			if v, ok := r.Meta[f.Name]; ok {
				accum[f.Name].Add(v)
			} else {
				accum[f.Name].Add(Value{Type: f.Type, Null: true})
			}
		}
		for idx, stName := range stageNames {
			if r.Payloads[idx] != nil {
				if tMap, ok := trigramSet[stName]; ok {
					ExtractTrigramHashes(r.Payloads[idx], tMap)
				}
			}
		}
	}
	fStats := make([]FieldStats, 0, len(metaCols))
	for _, mc := range metaCols {
		fStats = append(fStats, accum[mc.Name].Finalize())
	}
	var tStats []TrigramStats
	for stName, hset := range trigramSet {
		tStats = append(tStats, buildTrigramStats(stName, hset, DefaultTrigramFPR, DefaultMaxBloomBytes))
	}
	slices.SortFunc(tStats, func(a, b TrigramStats) int { return strings.Compare(a.Stage, b.Stage) })
	msgIDs := make([]int64, 0, len(msgSet))
	for id := range msgSet {
		msgIDs = append(msgIDs, id)
	}
	createdAt, _ := strconv.ParseInt(sc.KeyValues["joyconnect.created_at"], 10, 64)
	return FileInfo{
		FileID: sc.FileID, FlowID: sc.FlowID, Path: relPath, AbsPath: abs, SchemaVersion: sc.SchemaVersion,
		MinTs: minTs, MaxTs: maxTs, MaxCompletedTs: maxCompTs, MinMessageID: minMsg, MaxMessageID: maxMsg,
		Rows: len(rows), Messages: len(msgIDs), SizeBytes: sizeBytes, StatusMask: mask, HasErrors: hasErr,
		State: "active", CreatedAt: createdAt, EncKeyID: sc.EncKeyID, Fields: fStats, Trigrams: tStats,
	}, msgIDs, nil
}

func valueOr(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}
