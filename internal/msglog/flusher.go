// SPDX-License-Identifier: MPL-2.0

package msglog

import (
	"context"
	"database/sql"
	"encoding/json"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// FlushOptions configures one FlushFlow execution.
type FlushOptions struct {
	ServerID        string
	BatchSize       int
	MinMessages     int           // optional minimum eligible message count before flushing (unless MaxAge reached)
	MaxAge          time.Duration // optional max age of oldest eligible message before forcing flush when MinMessages > 0
	ErrorHold       time.Duration
	Preset          flows.StoragePreset
	EncryptContent  bool
	EncryptMetadata bool
	KeyRing         *secrets.KeyRing
	TrigramStages   []string
	AllowedStages   map[string]bool // optional override; if empty all non-disabled stages matching Preset are written
	SchemaFields    []FieldDef      // optional declared metadata fields to sync into flow_schema_fields before flushing
}

// FlushOptionsFromFlow builds FlushOptions reflecting a flow's storage preset, encryption, metadata columns, and trigram settings.
func FlushOptionsFromFlow(fl flows.Flow, serverID string, errorHold time.Duration, ring *secrets.KeyRing, batchSize int) FlushOptions {
	st := fl.Definition.Storage
	encContent := st.EncryptContent && ring != nil
	encMeta := st.EncryptMetadata && ring != nil
	var schemaFields []FieldDef
	if len(st.MetadataColumns) > 0 {
		schemaFields = make([]FieldDef, 0, len(st.MetadataColumns))
		for _, mc := range st.MetadataColumns {
			name := strings.TrimSpace(mc.Name)
			if name == "" || IsReservedColumn(name) {
				continue
			}
			ft := FieldType(mc.Type)
			if ft == "" {
				ft = FieldString
			}
			schemaFields = append(schemaFields, FieldDef{
				Name:       name,
				Type:       ft,
				Indexed:    mc.Indexed,
				CaseInsens: mc.CaseInsensitive,
				Sensitive:  mc.Sensitive,
				Active:     true,
			})
		}
	}
	var trigramStages []string
	if !encContent {
		if len(st.PayloadTrigramStages) > 0 {
			trigramStages = append([]string(nil), st.PayloadTrigramStages...)
		} else {
			trigramStages = AllStages()
		}
	}
	return FlushOptions{
		ServerID:        serverID,
		BatchSize:       batchSize,
		ErrorHold:       errorHold,
		Preset:          st.Preset,
		EncryptContent:  encContent,
		EncryptMetadata: encMeta,
		KeyRing:         ring,
		TrigramStages:   trigramStages,
		SchemaFields:    schemaFields,
	}
}

// CleanupTempFiles removes any orphaned *.parquet.tmp files left under dataDir after an unclean shutdown.
func CleanupTempFiles(dataDir string) int {
	if strings.TrimSpace(dataDir) == "" {
		return 0
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return 0
	}
	defer func() { _ = root.Close() }()
	removed := 0
	_ = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".parquet.tmp") {
			if rmErr := root.Remove(rel); rmErr == nil {
				removed++
			}
		}
		return nil
	})
	return removed
}

// FlushResult summarizes the outcome of FlushFlow.
type FlushResult struct {
	MessagesFlushed int       `json:"messages_flushed"`
	RowsWritten     int       `json:"rows_written"`
	File            *FileInfo `json:"file,omitempty"`
}

// Flusher drains eligible completed messages from the SQLite live store to immutable Parquet archives.
type Flusher struct {
	db      *sqlite.Store
	catalog *Catalog
	writer  Writer
	clk     clock.Clock
	idg     *ids.Generator
}

// NewFlusher constructs a Flusher coordinating livestore reads, Parquet writes, and Catalog registration.
func NewFlusher(db *sqlite.Store, cat *Catalog, w Writer, clk clock.Clock, idg *ids.Generator) (*Flusher, error) {
	if db == nil || cat == nil || w == nil {
		return nil, errs.New(errs.KindValidation, "invalid_flusher_deps", "db, catalog, and writer are required")
	}
	if clk == nil {
		clk = clock.Real()
	}
	if idg == nil {
		idg = ids.NewGenerator(clk, nil)
	}
	return &Flusher{db: db, catalog: cat, writer: w, clk: clk, idg: idg}, nil
}

// FlushFlow atomically archives eligible whole messages for flowID and deletes them from live tables.
func (f *Flusher) FlushFlow(ctx context.Context, flowID string, opts FlushOptions) (FlushResult, error) {
	if flowID == "" {
		return FlushResult{}, errs.New(errs.KindValidation, "invalid_flow_id", "flow_id is required")
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 5000
	}
	nowNs := f.clk.Now().UnixNano()
	holdCutoffNs := nowNs - int64(opts.ErrorHold)

	// Optional batching gate: skip flush when fewer than MinMessages are eligible unless the oldest has reached MaxAge.
	if opts.MinMessages > 0 {
		var eligibleCount int
		var oldestTsNs int64
		err := f.db.Reader().QueryRowContext(ctx, `
			SELECT COUNT(*), COALESCE(MIN(m.received_at_ns), 0)
			FROM live_messages m
			WHERE m.flow_id=? AND NOT EXISTS (
				SELECT 1 FROM live_node_messages c
				WHERE c.flow_id=m.flow_id AND c.message_id=m.message_id
				AND NOT (
					(c.status IN ('TRANSFORMED', 'SENT', 'FILTERED') AND (c.queue_state IS NULL OR c.queue_state = ''))
					OR (c.status='ERROR'
						AND NOT EXISTS (
							SELECT 1 FROM live_ordering_paused_keys pk
							WHERE pk.flow_id=c.flow_id AND pk.node_id=c.node_id AND pk.message_id=c.message_id
						)
						AND (c.resolved=1 OR ? <= 0 OR c.updated_at_ns < ?))
				)
			)`, flowID, int64(opts.ErrorHold), holdCutoffNs).Scan(&eligibleCount, &oldestTsNs)
		if err != nil {
			return FlushResult{}, errs.Wrap(errs.KindInternal, "flush_count_failed", "count flush-eligible messages", err)
		}
		if eligibleCount == 0 {
			return FlushResult{}, nil
		}
		if eligibleCount < opts.MinMessages && (opts.MaxAge <= 0 || oldestTsNs <= 0 || nowNs-oldestTsNs < int64(opts.MaxAge)) {
			return FlushResult{}, nil
		}
	}

	// 1. Select whole messages where EVERY node execution row is terminal or aged error.
	mRows, err := f.db.Reader().QueryContext(ctx, `
		SELECT m.message_id, m.received_at_ns, m.message_type
		FROM live_messages m
		WHERE m.flow_id=? AND NOT EXISTS (
			SELECT 1 FROM live_node_messages c
			WHERE c.flow_id=m.flow_id AND c.message_id=m.message_id
			AND NOT (
				(c.status IN ('TRANSFORMED', 'SENT', 'FILTERED') AND (c.queue_state IS NULL OR c.queue_state = ''))
				OR (c.status='ERROR'
					AND NOT EXISTS (
						SELECT 1 FROM live_ordering_paused_keys pk
						WHERE pk.flow_id=c.flow_id AND pk.node_id=c.node_id AND pk.message_id=c.message_id
					)
					AND (c.resolved=1 OR ? <= 0 OR c.updated_at_ns < ?))
			)
		)
		ORDER BY m.received_at_ns ASC, m.message_id ASC
		LIMIT ?`, flowID, int64(opts.ErrorHold), holdCutoffNs, opts.BatchSize)
	if err != nil {
		return FlushResult{}, errs.Wrap(errs.KindInternal, "flush_select_failed", "query flush-eligible messages", err)
	}
	defer mRows.Close()

	type msgHdr struct {
		id    int64
		tsNs  int64
		mType string
	}
	var hdrs []msgHdr
	msgIDs := make([]int64, 0, opts.BatchSize)
	for mRows.Next() {
		var h msgHdr
		if err := mRows.Scan(&h.id, &h.tsNs, &h.mType); err != nil {
			return FlushResult{}, err
		}
		hdrs = append(hdrs, h)
		msgIDs = append(msgIDs, h.id)
	}
	if err := mRows.Err(); err != nil {
		return FlushResult{}, err
	}
	if len(hdrs) == 0 {
		return FlushResult{}, nil
	}

	// PresetDisabled discards live rows directly without writing Parquet.
	if opts.Preset == flows.PresetDisabled {
		if err := f.db.Submit(ctx, sqlite.Unit{
			Flow: flowID,
			Prio: sqlite.PrioHigh,
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				return deleteLiveMessagesTx(ctx, tx, flowID, msgIDs)
			},
		}); err != nil {
			return FlushResult{}, err
		}
		return FlushResult{MessagesFlushed: len(msgIDs)}, nil
	}

	// Bulk-load nodes, maps, content stages, and raw metadata in chunked queries (no N+1 per message/node).
	nodesByMsg, err := f.loadNodesBulk(ctx, flowID, msgIDs)
	if err != nil {
		return FlushResult{}, err
	}
	mapsByKey := f.loadMapsBulk(ctx, flowID, msgIDs, opts.KeyRing)
	var contentByKey map[flushNodeKey][7][]byte
	if opts.Preset != flows.PresetMetadataOnly {
		contentByKey = f.loadContentBulk(ctx, flowID, msgIDs, opts.AllowedStages, opts.KeyRing)
	}
	metaRawByKey := f.loadMetaRawBulk(ctx, flowID, msgIDs)

	// Sync declared and dynamically observed metadata columns into flow_schema_fields so Parquet preserves them.
	schema, err := f.catalog.GetSchema(ctx, flowID)
	if err != nil {
		return FlushResult{}, err
	}
	schema.FlowID = flowID
	fieldByName := make(map[string]FieldDef, len(schema.Fields))
	for _, sf := range schema.Fields {
		fieldByName[sf.Name] = sf
	}
	var toUpsert []FieldDef
	seenUpsert := make(map[string]bool)
	for _, df := range opts.SchemaFields {
		name := strings.TrimSpace(df.Name)
		if name == "" || IsReservedColumn(name) {
			continue
		}
		if cur, ok := fieldByName[name]; !ok || !cur.Active || cur.Type != df.Type || cur.Indexed != df.Indexed || cur.CaseInsens != df.CaseInsens || cur.Sensitive != df.Sensitive {
			df.Name = name
			df.Active = true
			if df.Type == "" {
				df.Type = FieldString
			}
			toUpsert = append(toUpsert, df)
			seenUpsert[name] = true
			fieldByName[name] = df
		}
	}
	for _, rawMap := range metaRawByKey {
		for k := range rawMap {
			name := strings.TrimSpace(k)
			if name == "" || IsReservedColumn(name) || seenUpsert[name] {
				continue
			}
			if _, ok := fieldByName[name]; !ok {
				fd := FieldDef{Name: name, Type: FieldString, Indexed: true, Active: true}
				toUpsert = append(toUpsert, fd)
				seenUpsert[name] = true
				fieldByName[name] = fd
			}
		}
	}
	if len(toUpsert) > 0 {
		if updated, uErr := f.catalog.UpsertSchemaFields(ctx, flowID, toUpsert); uErr != nil {
			return FlushResult{}, uErr
		} else {
			schema = updated
			schema.FlowID = flowID
			fieldByName = make(map[string]FieldDef, len(schema.Fields))
			for _, sf := range schema.Fields {
				fieldByName[sf.Name] = sf
			}
		}
	}

	var pqRows []Row
	serverID := valueOr(opts.ServerID, "node-1")

	for _, h := range hdrs {
		for _, nr := range nodesByMsg[h.id] {
			nk := flushNodeKey{msgID: h.id, nodeID: nr.nodeID}
			r := Row{
				MessageID:     h.id,
				NodeSeq:       nr.nodeSeq,
				NodeID:        nr.nodeID,
				NodeKind:      nr.nodeKind,
				NodeName:      nr.nodeID,
				TsNs:          h.tsNs,
				CompletedTsNs: nr.compNs,
				Status:        nr.status,
				SendAttempts:  nr.attempts,
				ServerID:      serverID,
				Meta:          make(map[string]Value),
			}
			if h.mType != "" {
				mt := h.mType
				r.MessageType = &mt
			}
			if nr.errTrace != "" {
				et := nr.errTrace
				r.ErrorTrace = &et
			}
			if mj, ok := mapsByKey[nk]; ok {
				r.MapsJSON = mj
			}
			if contentByKey != nil {
				if payloads, ok := contentByKey[nk]; ok {
					r.Payloads = payloads
				}
			}
			if rawMeta, ok := metaRawByKey[nk]; ok {
				for k, raw := range rawMeta {
					fd, exists := fieldByName[k]
					if !exists {
						continue
					}
					if val, valid := CoerceValue(raw, fd.Type); valid {
						r.Meta[k] = val
					}
				}
			}
			pqRows = append(pqRows, r)
		}
	}
	if len(pqRows) == 0 {
		// Orphan live_messages row with no nodes: clean up directly.
		if err := f.db.Submit(ctx, sqlite.Unit{
			Flow: flowID, Prio: sqlite.PrioNormal,
			Fn: func(ctx context.Context, tx *sql.Tx) error { return deleteLiveMessagesTx(ctx, tx, flowID, msgIDs) },
		}); err != nil {
			return FlushResult{}, err
		}
		return FlushResult{MessagesFlushed: len(msgIDs)}, nil
	}

	trigramStages := opts.TrigramStages
	if trigramStages == nil && !opts.EncryptContent {
		trigramStages = []string{"raw"}
	}
	pending, err := f.writer.WriteFile(ctx, schema, pqRows, WriteOptions{
		DataDir:         f.catalog.DataDir(),
		EncryptContent:  opts.EncryptContent,
		EncryptMetadata: opts.EncryptMetadata,
		KeyRing:         opts.KeyRing,
		TrigramStages:   trigramStages,
		Clock:           f.clk,
		IDGen:           f.idg,
	})
	if err != nil {
		return FlushResult{}, err
	}
	if err := pending.Commit(); err != nil {
		_ = pending.Abort()
		return FlushResult{}, err
	}
	if err := f.catalog.RegisterFileAndDeleteLive(ctx, pending.Info, msgIDs); err != nil {
		return FlushResult{}, err
	}
	infoCopy := pending.Info
	return FlushResult{
		MessagesFlushed: len(msgIDs),
		RowsWritten:     len(pqRows),
		File:            &infoCopy,
	}, nil
}

type flushNodeKey struct {
	msgID  int64
	nodeID string
}

type flushNodeRow struct {
	nodeID   string
	nodeKind string
	nodeSeq  int32
	status   string
	attempts int32
	errTrace string
	compNs   int64
}

const flushChunkSize = 200

func (f *Flusher) loadNodesBulk(ctx context.Context, flowID string, msgIDs []int64) (map[int64][]flushNodeRow, error) {
	out := make(map[int64][]flushNodeRow, len(msgIDs))
	for start := 0; start < len(msgIDs); start += flushChunkSize {
		end := min(start+flushChunkSize, len(msgIDs))
		part := msgIDs[start:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		args := make([]any, 0, 1+len(part))
		args = append(args, flowID)
		for _, id := range part {
			args = append(args, id)
		}
		rows, err := f.db.Reader().QueryContext(ctx, `
			SELECT message_id, node_id, node_kind, node_seq, status, send_attempts, error_trace, updated_at_ns
			FROM live_node_messages
			WHERE flow_id=? AND message_id IN (`+ph+`)
			ORDER BY message_id ASC, node_seq ASC, node_id ASC`, args...)
		if err != nil {
			return nil, errs.Wrap(errs.KindInternal, "flush_nodes_failed", "query live_node_messages bulk", err)
		}
		for rows.Next() {
			var mid int64
			var nr flushNodeRow
			if err := rows.Scan(&mid, &nr.nodeID, &nr.nodeKind, &nr.nodeSeq, &nr.status, &nr.attempts, &nr.errTrace, &nr.compNs); err != nil {
				_ = rows.Close()
				return nil, err
			}
			out[mid] = append(out[mid], nr)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}
	return out, nil
}

func (f *Flusher) loadMapsBulk(ctx context.Context, flowID string, msgIDs []int64, kr *secrets.KeyRing) map[flushNodeKey]*string {
	byNode := make(map[flushNodeKey]map[string]json.RawMessage)
	for start := 0; start < len(msgIDs); start += flushChunkSize {
		end := min(start+flushChunkSize, len(msgIDs))
		part := msgIDs[start:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		args := make([]any, 0, 1+len(part))
		args = append(args, flowID)
		for _, id := range part {
			args = append(args, id)
		}
		rows, err := f.db.Reader().QueryContext(ctx, `
			SELECT message_id, node_id, map_kind, data_json
			FROM live_maps
			WHERE flow_id=? AND message_id IN (`+ph+`)`, args...)
		if err != nil {
			continue
		}
		for rows.Next() {
			var mid int64
			var nid, k, raw string
			if rows.Scan(&mid, &nid, &k, &raw) == nil {
				plain, decErr := livestore.OpenLiveMapJSON(kr, flowID, mid, nid, k, raw)
				if decErr != nil {
					continue
				}
				nk := flushNodeKey{msgID: mid, nodeID: nid}
				m := byNode[nk]
				if m == nil {
					m = make(map[string]json.RawMessage)
					byNode[nk] = m
				}
				m[k] = json.RawMessage(plain)
			}
		}
		_ = rows.Close()
	}
	out := make(map[flushNodeKey]*string, len(byNode))
	for nk, combined := range byNode {
		if len(combined) == 0 {
			continue
		}
		if b, err := json.Marshal(combined); err == nil {
			s := string(b)
			out[nk] = &s
		}
	}
	return out
}

func (f *Flusher) loadContentBulk(ctx context.Context, flowID string, msgIDs []int64, allowed map[string]bool, kr *secrets.KeyRing) map[flushNodeKey][7][]byte {
	out := make(map[flushNodeKey][7][]byte)
	for start := 0; start < len(msgIDs); start += flushChunkSize {
		end := min(start+flushChunkSize, len(msgIDs))
		part := msgIDs[start:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		args := make([]any, 0, 1+len(part))
		args = append(args, flowID)
		for _, id := range part {
			args = append(args, id)
		}
		rows, err := f.db.Reader().QueryContext(ctx, `
			SELECT message_id, node_id, stage, payload
			FROM live_content
			WHERE flow_id=? AND message_id IN (`+ph+`)`, args...)
		if err != nil {
			continue
		}
		for rows.Next() {
			var mid int64
			var nid, stage string
			var payload []byte
			if rows.Scan(&mid, &nid, &stage, &payload) == nil {
				norm := strings.ToLower(strings.TrimSpace(stage))
				if len(allowed) > 0 && !allowed[norm] {
					continue
				}
				idx := StageIndex(norm)
				if idx < 0 {
					continue
				}
				plain, decErr := livestore.OpenLiveBytes(kr, "live_content", flowID, mid, nid, stage, payload)
				if decErr != nil {
					continue
				}
				nk := flushNodeKey{msgID: mid, nodeID: nid}
				arr := out[nk]
				cp := make([]byte, len(plain))
				copy(cp, plain)
				arr[idx] = cp
				out[nk] = arr
			}
		}
		_ = rows.Close()
	}
	return out
}

func (f *Flusher) loadMetaRawBulk(ctx context.Context, flowID string, msgIDs []int64) map[flushNodeKey]map[string]string {
	out := make(map[flushNodeKey]map[string]string)
	for start := 0; start < len(msgIDs); start += flushChunkSize {
		end := min(start+flushChunkSize, len(msgIDs))
		part := msgIDs[start:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		args := make([]any, 0, 1+len(part))
		args = append(args, flowID)
		for _, id := range part {
			args = append(args, id)
		}
		rows, err := f.db.Reader().QueryContext(ctx, `
			SELECT message_id, node_id, col_name, col_value
			FROM live_metadata
			WHERE flow_id=? AND message_id IN (`+ph+`)`, args...)
		if err != nil {
			continue
		}
		for rows.Next() {
			var mid int64
			var nid, k, raw string
			if rows.Scan(&mid, &nid, &k, &raw) == nil {
				nk := flushNodeKey{msgID: mid, nodeID: nid}
				m := out[nk]
				if m == nil {
					m = make(map[string]string)
					out[nk] = m
				}
				m[k] = raw
			}
		}
		_ = rows.Close()
	}
	return out
}
