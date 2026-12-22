// SPDX-License-Identifier: MPL-2.0

package msglog

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// FlushOptions configures one FlushFlow execution.
type FlushOptions struct {
	ServerID        string
	BatchSize       int
	ErrorHold       time.Duration
	Preset          flows.StoragePreset
	EncryptContent  bool
	EncryptMetadata bool
	KeyRing         *secrets.KeyRing
	TrigramStages   []string
	AllowedStages   map[string]bool // optional override; if empty all non-disabled stages matching Preset are written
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

	// 1. Select whole messages where EVERY node execution row is terminal or aged error.
	mRows, err := f.db.Reader().QueryContext(ctx, `
		SELECT m.message_id, m.received_at_ns, m.message_type
		FROM live_messages m
		WHERE m.flow_id=? AND NOT EXISTS (
			SELECT 1 FROM live_node_messages c
			WHERE c.flow_id=m.flow_id AND c.message_id=m.message_id
			AND NOT (
				(c.status IN ('TRANSFORMED', 'SENT', 'FILTERED') AND (c.queue_state IS NULL OR c.queue_state = ''))
				OR (c.status='ERROR' AND (c.resolved=1 OR c.updated_at_ns < ?))
			)
		)
		ORDER BY m.received_at_ns ASC, m.message_id ASC
		LIMIT ?`, flowID, holdCutoffNs, opts.BatchSize)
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

	schema, err := f.catalog.GetSchema(ctx, flowID)
	if err != nil {
		return FlushResult{}, err
	}
	schema.FlowID = flowID
	fieldByName := make(map[string]FieldDef, len(schema.Fields))
	for _, sf := range schema.Fields {
		fieldByName[sf.Name] = sf
	}

	var pqRows []Row
	serverID := valueOr(opts.ServerID, "node-1")

	for _, h := range hdrs {
		nodeRows, err := f.db.Reader().QueryContext(ctx, `
			SELECT node_id, node_kind, node_seq, status, send_attempts, error_trace, updated_at_ns
			FROM live_node_messages
			WHERE flow_id=? AND message_id=?
			ORDER BY node_seq ASC, node_id ASC`, flowID, h.id)
		if err != nil {
			return FlushResult{}, err
		}
		for nodeRows.Next() {
			var nid, nkind, st, errTrace string
			var nseq, attempts int32
			var compNs int64
			if err := nodeRows.Scan(&nid, &nkind, &nseq, &st, &attempts, &errTrace, &compNs); err != nil {
				_ = nodeRows.Close()
				return FlushResult{}, err
			}
			r := Row{
				MessageID:     h.id,
				NodeSeq:       nseq,
				NodeID:        nid,
				NodeKind:      nkind,
				NodeName:      nid,
				TsNs:          h.tsNs,
				CompletedTsNs: compNs,
				Status:        st,
				SendAttempts:  attempts,
				ServerID:      serverID,
				Meta:          make(map[string]Value),
			}
			if h.mType != "" {
				mt := h.mType
				r.MessageType = &mt
			}
			if errTrace != "" {
				et := errTrace
				r.ErrorTrace = &et
			}
			r.MapsJSON = f.loadNodeMapsJSON(ctx, flowID, h.id, nid)
			f.loadNodeContentStages(ctx, flowID, h.id, nid, &r.Payloads, opts.AllowedStages)
			f.loadNodeMeta(ctx, flowID, h.id, nid, fieldByName, r.Meta)
			pqRows = append(pqRows, r)
		}
		_ = nodeRows.Close()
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

func (f *Flusher) loadNodeMapsJSON(ctx context.Context, flowID string, msgID int64, nodeID string) *string {
	rows, err := f.db.Reader().QueryContext(ctx, `
		SELECT map_kind, data_json FROM live_maps WHERE flow_id=? AND message_id=? AND node_id=?`,
		flowID, msgID, nodeID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	combined := make(map[string]json.RawMessage)
	for rows.Next() {
		var k, raw string
		if rows.Scan(&k, &raw) == nil {
			combined[k] = json.RawMessage(raw)
		}
	}
	if len(combined) == 0 {
		return nil
	}
	b, err := json.Marshal(combined)
	if err != nil {
		return nil
	}
	s := string(b)
	return &s
}

func (f *Flusher) loadNodeContentStages(ctx context.Context, flowID string, msgID int64, nodeID string, dst *[7][]byte, allowed map[string]bool) {
	rows, err := f.db.Reader().QueryContext(ctx, `
		SELECT stage, payload FROM live_content WHERE flow_id=? AND message_id=? AND node_id=?`,
		flowID, msgID, nodeID)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var stage string
		var payload []byte
		if rows.Scan(&stage, &payload) == nil {
			norm := strings.ToLower(strings.TrimSpace(stage))
			if len(allowed) > 0 && !allowed[norm] {
				continue
			}
			if idx := StageIndex(norm); idx >= 0 {
				cp := make([]byte, len(payload))
				copy(cp, payload)
				dst[idx] = cp
			}
		}
	}
}

func (f *Flusher) loadNodeMeta(ctx context.Context, flowID string, msgID int64, nodeID string, fields map[string]FieldDef, dst map[string]Value) {
	rows, err := f.db.Reader().QueryContext(ctx, `
		SELECT col_name, col_value FROM live_metadata WHERE flow_id=? AND message_id=? AND node_id=?`,
		flowID, msgID, nodeID)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var k, raw string
		if rows.Scan(&k, &raw) == nil {
			fd, ok := fields[k]
			if !ok {
				continue
			}
			if val, valid := CoerceValue(raw, fd.Type); valid {
				dst[k] = val
			}
		}
	}
}
