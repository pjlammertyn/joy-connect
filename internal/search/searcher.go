// SPDX-License-Identifier: MPL-2.0

package search

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/msglog"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// Searcher executes pruned queries seamlessly across live SQLite storage and Parquet archives.
type Searcher struct {
	db      *sqlite.Store
	catalog *msglog.Catalog
	reader  msglog.Reader
	kr      *secrets.KeyRing
}

// NewSearcher constructs a unified Searcher.
func NewSearcher(db *sqlite.Store, cat *msglog.Catalog, rdr msglog.Reader, kr *secrets.KeyRing) (*Searcher, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "nil_sqlite_store", "sqlite store must not be nil")
	}
	return &Searcher{db: db, catalog: cat, reader: rdr, kr: kr}, nil
}

// Search queries both live tables and Parquet archives matching q, returning deterministically sorted Hits.
func (s *Searcher) Search(ctx context.Context, q Query) (*Result, error) {
	start := time.Now()
	if q.FlowID == "" {
		return nil, errs.New(errs.KindValidation, "invalid_flow_id", "flow_id is required")
	}
	if q.Direction == "" {
		q.Direction = DirDesc
	}
	if q.Limit <= 0 {
		q.Limit = 50
	} else if q.Limit > 1000 {
		q.Limit = 1000
	}
	cp, hasCursor, err := decodeCursor(q.Cursor)
	if err != nil {
		return nil, err
	}
	if q.Budget.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, q.Budget.Timeout)
		defer cancel()
	}

	var tombstones map[int64]map[string]struct{}
	var schema msglog.Schema
	if s.catalog != nil {
		tombstones, err = s.catalog.ListTombstones(ctx, q.FlowID)
		if err != nil {
			return nil, err
		}
		schema, err = s.catalog.GetSchema(ctx, q.FlowID)
		if err != nil {
			return nil, err
		}
	}
	fieldDefs := make(map[string]msglog.FieldDef, len(schema.Fields))
	for _, f := range schema.Fields {
		fieldDefs[f.Name] = f
	}

	wantPayloads := RequestedPayloadStages(q.Project)
	if q.Payload != nil {
		st := normalizeStage(q.Payload.Stage)
		if msglog.StageIndex(st) < 0 {
			return nil, errs.New(errs.KindValidation, "invalid_payload_stage", "unknown payload stage in predicate")
		}
	}

	res := &Result{}
	var allHits []Hit
	seenKey := make(map[rowKey]struct{})

	// 1. Scan live store first.
	liveHits, liveTrunc, liveErr := s.queryLiveWithBudget(ctx, q, fieldDefs, tombstones, wantPayloads, &res.Stats)
	if liveErr != nil {
		return nil, liveErr
	}
	if liveTrunc {
		res.Truncated = true
	}
	for _, h := range liveHits {
		allHits = append(allHits, h)
		seenKey[rowKey{h.MessageID, h.NodeID}] = struct{}{}
	}

	// 2. Scan catalog + Parquet archive files with pruning and late materialization.
	if s.catalog != nil && s.reader != nil {
		files, fErr := s.catalog.ListActiveFiles(ctx, q.FlowID)
		if fErr != nil {
			return nil, fErr
		}
		if q.Direction == DirDesc {
			slices.SortFunc(files, func(a, b msglog.FileInfo) int {
				return cmp.Compare(b.MaxTs, a.MaxTs)
			})
		} else {
			slices.SortFunc(files, func(a, b msglog.FileInfo) int {
				return cmp.Compare(a.MinTs, b.MinTs)
			})
		}

		for _, fi := range files {
			if ctx.Err() != nil {
				res.Truncated = true
				break
			}
			res.Stats.FilesConsidered++
			if reason := pruneFile(fi, q, fieldDefs, s.kr); reason != "" {
				switch reason {
				case "time":
					res.Stats.FilesPrunedTime++
				case "status":
					res.Stats.FilesPrunedStatus++
				case "field":
					res.Stats.FilesPrunedField++
				case "bloom":
					res.Stats.FilesPrunedBloom++
				case "trigram", "content_purged":
					res.Stats.FilesPrunedTrigram++
				}
				continue
			}
			if q.Budget.MaxFilesOpened > 0 && res.Stats.FilesOpened >= q.Budget.MaxFilesOpened {
				res.Truncated = true
				break
			}
			if q.Budget.MaxPayloadBytes > 0 && res.Stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
				res.Truncated = true
				break
			}

			fileHits, trunc, err := s.scanParquetFile(ctx, fi, q, fieldDefs, tombstones, wantPayloads, &res.Stats)
			if err != nil {
				return nil, err
			}
			if trunc {
				res.Truncated = true
			}
			for _, h := range fileHits {
				k := rowKey{h.MessageID, h.NodeID}
				if _, dup := seenKey[k]; dup {
					continue
				}
				seenKey[k] = struct{}{}
				allHits = append(allHits, h)
			}
		}
	}

	// 3. Deterministic global sort, cursor filtering, and limit slicing.
	slices.SortFunc(allHits, func(a, b Hit) int {
		d := compareHit(a, b)
		if q.Direction == DirDesc {
			return -d
		}
		return d
	})

	if hasCursor {
		filtered := allHits[:0]
		for _, h := range allHits {
			d := cmp.Or(cmp.Compare(h.TsNs, cp.TsNs), cmp.Compare(h.MessageID, cp.MessageID), cmp.Compare(h.NodeSeq, cp.NodeSeq))
			if (q.Direction == DirDesc && d < 0) || (q.Direction == DirAsc && d > 0) {
				filtered = append(filtered, h)
			}
		}
		allHits = filtered
	}

	if len(allHits) > q.Limit {
		res.Rows = allHits[:q.Limit]
		res.NextCursor = encodeCursor(res.Rows[len(res.Rows)-1])
	} else {
		res.Rows = allHits
	}
	res.Stats.Elapsed = time.Since(start)
	return res, nil
}

// Get retrieves all non-tombstoned node hits for a single messageID across live and archived stores.
func (s *Searcher) Get(ctx context.Context, flowID string, messageID int64, project []string) ([]Hit, error) {
	if flowID == "" || messageID <= 0 {
		return nil, errs.New(errs.KindValidation, "invalid_get_args", "flow_id and positive message_id are required")
	}
	wantStages := RequestedPayloadStages(project)
	var tombstones map[int64]map[string]struct{}
	var schema msglog.Schema
	var err error
	if s.catalog != nil {
		tombstones, _ = s.catalog.ListTombstones(ctx, flowID)
		schema, _ = s.catalog.GetSchema(ctx, flowID)
	}
	fieldDefs := make(map[string]msglog.FieldDef, len(schema.Fields))
	for _, f := range schema.Fields {
		fieldDefs[f.Name] = f
	}

	var out []Hit
	seen := make(map[rowKey]struct{})
	stats := &Stats{}

	liveRows, _, err := s.queryLiveWithBudget(ctx, Query{FlowID: flowID, Direction: DirAsc}, fieldDefs, tombstones, wantStages, stats)
	if err != nil {
		return nil, err
	}
	for _, h := range liveRows {
		if h.MessageID == messageID {
			out = append(out, h)
			seen[rowKey{h.MessageID, h.NodeID}] = struct{}{}
		}
	}

	if s.catalog != nil && s.reader != nil {
		files, err := s.catalog.ListActiveFiles(ctx, flowID)
		if err != nil {
			return nil, err
		}
		for _, fi := range files {
			if messageID < fi.MinMessageID || messageID > fi.MaxMessageID {
				continue
			}
			hits, _, err := s.scanParquetFile(ctx, fi, Query{FlowID: flowID, Project: project}, fieldDefs, tombstones, wantStages, stats)
			if err != nil {
				return nil, err
			}
			for _, h := range hits {
				if h.MessageID == messageID {
					k := rowKey{h.MessageID, h.NodeID}
					if _, dup := seen[k]; !dup {
						seen[k] = struct{}{}
						out = append(out, h)
					}
				}
			}
		}
	}

	slices.SortFunc(out, func(a, b Hit) int { return compareHit(a, b) })
	return out, nil
}

type rowKey struct {
	msgID  int64
	nodeID string
}

func compareHit(a, b Hit) int {
	return cmp.Or(
		cmp.Compare(a.TsNs, b.TsNs),
		cmp.Compare(a.MessageID, b.MessageID),
		cmp.Compare(a.NodeSeq, b.NodeSeq),
		strings.Compare(a.NodeID, b.NodeID),
	)
}

func (s *Searcher) queryLive(
	ctx context.Context,
	q Query,
	fieldDefs map[string]msglog.FieldDef,
	tombstones map[int64]map[string]struct{},
	wantStages []string,
	stats *Stats,
) ([]Hit, error) {
	hits, _, err := s.queryLiveWithBudget(ctx, q, fieldDefs, tombstones, wantStages, stats)
	return hits, err
}

func (s *Searcher) queryLiveWithBudget(
	ctx context.Context,
	q Query,
	fieldDefs map[string]msglog.FieldDef,
	tombstones map[int64]map[string]struct{},
	wantStages []string,
	stats *Stats,
) ([]Hit, bool, error) {
	var args []any
	args = append(args, q.FlowID)
	sqlStr := `
		SELECT m.message_id, m.received_at_ns, m.message_type,
			n.node_id, n.node_kind, n.node_seq, n.status, n.updated_at_ns
		FROM live_messages m
		JOIN live_node_messages n ON n.flow_id=m.flow_id AND n.message_id=m.message_id
		WHERE m.flow_id=?`
	if q.From > 0 {
		sqlStr += ` AND m.received_at_ns >= ?`
		args = append(args, q.From)
	}
	if q.To > 0 {
		sqlStr += ` AND m.received_at_ns < ?`
		args = append(args, q.To)
	}
	if len(q.Status) > 0 {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(q.Status)), ",")
		sqlStr += ` AND UPPER(n.status) IN (` + ph + `)`
		for _, st := range q.Status {
			args = append(args, strings.ToUpper(st))
		}
	}
	if len(q.Connector) > 0 {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(q.Connector)), ",")
		sqlStr += ` AND n.node_id IN (` + ph + `)`
		for _, cn := range q.Connector {
			args = append(args, cn)
		}
	}
	if len(q.MessageType) > 0 {
		ph := strings.TrimSuffix(strings.Repeat("?,", len(q.MessageType)), ",")
		sqlStr += ` AND m.message_type IN (` + ph + `)`
		for _, mt := range q.MessageType {
			args = append(args, mt)
		}
	}

	rows, err := s.db.Reader().QueryContext(ctx, sqlStr, args...)
	if err != nil {
		if ctx.Err() != nil {
			return nil, true, nil
		}
		return nil, false, errs.Wrap(errs.KindInternal, "query_live_search_failed", "query live store", err)
	}
	defer rows.Close()

	type liveCandidate struct {
		mid, tsNs, compNs int64
		mType             string
		nid, nkind, st    string
		nseq              int32
	}
	truncated := false
	var cands []liveCandidate
	for rows.Next() {
		if ctx.Err() != nil {
			truncated = true
			break
		}
		var lc liveCandidate
		if err := rows.Scan(&lc.mid, &lc.tsNs, &lc.mType, &lc.nid, &lc.nkind, &lc.nseq, &lc.st, &lc.compNs); err != nil {
			return nil, false, err
		}
		stats.LiveRows++
		if msglog.IsTombstoned(tombstones, lc.mid, lc.nid) {
			continue
		}
		if q.From > 0 && lc.tsNs < q.From {
			continue
		}
		if q.To > 0 && lc.tsNs >= q.To {
			continue
		}
		if len(q.Status) > 0 && !containsIgnoreCase(q.Status, lc.st) {
			continue
		}
		if len(q.Connector) > 0 && !containsExact(q.Connector, lc.nid) {
			continue
		}
		if len(q.MessageType) > 0 && !containsExact(q.MessageType, lc.mType) {
			continue
		}
		cands = append(cands, lc)
	}
	if err := rows.Err(); err != nil && !truncated {
		return nil, false, err
	}

	var hits []Hit
	for _, lc := range cands {
		if ctx.Err() != nil {
			truncated = true
			break
		}
		if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
			truncated = true
			break
		}
		metaMap, err := s.loadLiveTypedMeta(ctx, q.FlowID, lc.mid, lc.nid, fieldDefs)
		if err != nil {
			if ctx.Err() != nil {
				truncated = true
				break
			}
			return nil, false, err
		}
		if !matchPreds(q.Preds, metaMap, fieldDefs) {
			continue
		}
		stats.RowsMatchedMeta++

		var payloads map[string]string
		if q.Payload != nil || len(wantStages) > 0 {
			stageMap, err := s.loadLiveStages(ctx, q.FlowID, lc.mid, lc.nid)
			if err != nil {
				if ctx.Err() != nil {
					truncated = true
					break
				}
				return nil, false, err
			}
			if q.Payload != nil {
				st := normalizeStage(q.Payload.Stage)
				raw, ok := stageMap[st]
				if ok {
					stats.PayloadBytesDecompressed += int64(len(raw))
				}
				if !ok || !matchPayloadBytes(raw, q.Payload) {
					if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
						truncated = true
						break
					}
					continue
				}
				stats.RowsMatchedPayload++
			}
			if len(wantStages) > 0 {
				payloads = make(map[string]string)
				for _, st := range wantStages {
					if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
						truncated = true
						break
					}
					if raw, ok := stageMap[st]; ok {
						payloads[st] = string(raw)
						if q.Payload == nil || st != normalizeStage(q.Payload.Stage) {
							stats.PayloadBytesDecompressed += int64(len(raw))
						}
					}
				}
			}
		}

		hits = append(hits, Hit{
			FlowID:        q.FlowID,
			MessageID:     lc.mid,
			NodeSeq:       lc.nseq,
			NodeID:        lc.nid,
			NodeKind:      lc.nkind,
			NodeName:      lc.nid,
			TsNs:          lc.tsNs,
			CompletedTsNs: lc.compNs,
			Status:        lc.st,
			MessageType:   lc.mType,
			Source:        "live",
			Meta:          metaMap,
			Payloads:      payloads,
		})
		if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
			truncated = true
			break
		}
	}
	return hits, truncated, nil
}

func (s *Searcher) loadLiveTypedMeta(ctx context.Context, flowID string, msgID int64, nodeID string, defs map[string]msglog.FieldDef) (map[string]msglog.Value, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT col_name, col_value FROM live_metadata WHERE flow_id=? AND message_id=? AND node_id=?`,
		flowID, msgID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]msglog.Value)
	for rows.Next() {
		var k, raw string
		if err := rows.Scan(&k, &raw); err != nil {
			return nil, err
		}
		ft := msglog.FieldString
		if fd, ok := defs[k]; ok && fd.Type != "" {
			ft = fd.Type
		}
		if v, valid := msglog.CoerceValue(raw, ft); valid {
			out[k] = v
		}
	}
	return out, rows.Err()
}

func (s *Searcher) loadLiveStages(ctx context.Context, flowID string, msgID int64, nodeID string) (map[string][]byte, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT stage, payload FROM live_content WHERE flow_id=? AND message_id=? AND node_id=?`,
		flowID, msgID, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string][]byte)
	for rows.Next() {
		var st string
		var b []byte
		if err := rows.Scan(&st, &b); err != nil {
			return nil, err
		}
		out[strings.ToLower(strings.TrimSpace(st))] = b
	}
	return out, rows.Err()
}

func pruneFile(fi msglog.FileInfo, q Query, defs map[string]msglog.FieldDef, kr *secrets.KeyRing) string {
	// 0. Content-purged files have nulled payloads/trigrams (§16.1.10); skip payload queries without opening Parquet.
	if q.Payload != nil && fi.ContentPurged {
		return "content_purged"
	}

	// 1. Time interval pruning: file [min_ts, max_ts] disjoint from [From, To).
	if q.From > 0 && fi.MaxTs < q.From {
		return "time"
	}
	if q.To > 0 && fi.MinTs >= q.To {
		return "time"
	}

	// 2. Status mask pruning.
	if len(q.Status) > 0 && fi.StatusMask != 0 {
		var wantMask uint32
		allKnown := true
		for _, st := range q.Status {
			bit := msglog.StatusMaskBit(st)
			if bit == 0 {
				allKnown = false
				break
			}
			wantMask |= bit
		}
		if allKnown && (fi.StatusMask&wantMask) == 0 {
			return "status"
		}
	}

	// Build catalog field stat lookup.
	fieldStats := make(map[string]msglog.FieldStats, len(fi.Fields))
	for _, f := range fi.Fields {
		fieldStats[f.FieldName] = f
	}

	// MessageType / Connector catalog Bloom/min-max pruning.
	if len(q.MessageType) > 0 {
		if fs, ok := fieldStats["message_type"]; ok && fs.Bloom != nil {
			if bl, err := msglog.UnmarshalBloom(fs.Bloom); err == nil {
				any := false
				for _, mt := range q.MessageType {
					if bl.MightContain([]byte(mt)) {
						any = true
						break
					}
				}
				if !any {
					return "bloom"
				}
			}
		}
	}
	if len(q.Connector) > 0 {
		if fs, ok := fieldStats["node_name"]; ok && fs.Bloom != nil {
			if bl, err := msglog.UnmarshalBloom(fs.Bloom); err == nil {
				any := false
				for _, cn := range q.Connector {
					if bl.MightContain([]byte(cn)) {
						any = true
						break
					}
				}
				if !any {
					return "bloom"
				}
			}
		}
	}

	// 3. Field stats & Bloom filter pruning for every AND predicate.
	for _, p := range q.Preds {
		fs, ok := fieldStats[p.Field]
		if !ok {
			// Column was never in this file -> every row in this file has NULL for p.Field!
			if p.Op != OpIsNull {
				return "field"
			}
			continue
		}
		fd := defs[p.Field]
		if p.Op == OpIsNull {
			if fs.NullCount == 0 {
				return "field"
			}
			continue
		}
		// Any non-IsNull predicate cannot match a file where all rows are null.
		if int64(fi.Rows) > 0 && fs.NullCount >= int64(fi.Rows) {
			return "field"
		}
		if p.Op == OpNotNull {
			continue
		}

		// When metadata was HMAC-encrypted, only equality Bloom pruning on HMAC tokens is valid.
		if fi.EncKeyID != 0 && fd.Sensitive && (p.Op == OpEq || p.Op == OpIn) && fs.Bloom != nil && kr != nil {
			if bl, err := msglog.UnmarshalBloom(fs.Bloom); err == nil {
				any := false
				for _, v := range p.Values {
					if norm, ok := msglog.NormalizeFieldValue(v, fd.CaseInsens); ok {
						if tok, _, err := msglog.HMACMetadata(kr, q.FlowID, p.Field, norm); err == nil && bl.MightContain([]byte(tok)) {
							any = true
							break
						}
					}
				}
				if !any {
					return "bloom"
				}
			}
			continue
		}

		// Numeric/Timestamp min/max pruning.
		switch fd.Type {
		case msglog.FieldInt, msglog.FieldTimestamp, msglog.FieldBool:
			if fs.MinI != nil && fs.MaxI != nil {
				if pruneIntStats(*fs.MinI, *fs.MaxI, p) {
					return "field"
				}
			}
		case msglog.FieldDouble:
			if fs.MinF != nil && fs.MaxF != nil {
				if pruneFloatStats(*fs.MinF, *fs.MaxF, p) {
					return "field"
				}
			}
		case msglog.FieldString, "":
			if len(fs.MinS) > 0 && len(fs.MaxS) > 0 && !fd.Sensitive && !fd.CaseInsens {
				if pruneStringStats(string(fs.MinS), string(fs.MaxS), p) {
					return "field"
				}
			}
		}

		// Metadata Bloom pruning for Eq / In.
		if (p.Op == OpEq || p.Op == OpIn) && fs.Bloom != nil {
			if bl, err := msglog.UnmarshalBloom(fs.Bloom); err == nil {
				any := false
				for _, v := range p.Values {
					if norm, ok := msglog.NormalizeFieldValue(v, fd.CaseInsens); ok {
						if bl.MightContain(norm) {
							any = true
							break
						}
					}
				}
				if !any {
					return "bloom"
				}
			}
		}
	}

	// 4. Payload trigram Bloom pruning (when len(Contains) >= 3 on unencrypted indexed stage).
	if q.Payload != nil && len(q.Payload.Contains) >= 3 && fi.EncKeyID == 0 {
		st := normalizeStage(q.Payload.Stage)
		for _, ts := range fi.Trigrams {
			if ts.Stage == st && ts.Bloom != nil {
				if bl, err := msglog.UnmarshalBloom(ts.Bloom); err == nil {
					need := make(map[uint64]struct{})
					msglog.ExtractTrigramHashes([]byte(q.Payload.Contains), need)
					for h := range need {
						if !bl.MightContainHash(h) {
							return "trigram"
						}
					}
				}
				break
			}
		}
	}
	return ""
}

func (s *Searcher) scanParquetFile(
	ctx context.Context,
	fi msglog.FileInfo,
	q Query,
	fieldDefs map[string]msglog.FieldDef,
	tombstones map[int64]map[string]struct{},
	wantStages []string,
	stats *Stats,
) ([]Hit, bool, error) {
	fh, err := s.reader.Open(fi.AbsPath)
	if err != nil {
		return nil, false, err
	}
	defer fh.Close()
	stats.FilesOpened++

	sc := fh.Schema()
	fileFields := make(map[string]msglog.FieldDef, len(sc.Fields))
	for _, f := range sc.Fields {
		fileFields[f.Name] = f
	}

	// Envelope + predicate columns ONLY (payloads omitted for late materialization).
	colsToRead := []string{
		"message_id", "original_message_id", "node_seq", "node_id", "node_kind", "node_name",
		"ts_ns", "completed_ts_ns", "status", "message_type",
	}
	for _, f := range sc.Fields {
		colsToRead = append(colsToRead, f.Name)
	}

	var hits []Hit
	truncated := false
	needPayloadFilter := q.Payload != nil && q.Payload.Contains != ""
	var filterStage string
	if needPayloadFilter {
		filterStage = normalizeStage(q.Payload.Stage)
	}

	for _, rg := range fh.RowGroups() {
		if ctx.Err() != nil {
			truncated = true
			break
		}
		if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
			truncated = true
			break
		}
		stats.RowGroupsRead++
		rowCells, err := fh.ReadColumns(ctx, rg.Index, colsToRead)
		if err != nil {
			if ctx.Err() != nil {
				truncated = true
				break
			}
			return nil, false, err
		}

		// Filter envelope + metadata in-memory before ever touching payload chunks.
		var candidateIndices []int
		candidateRows := make([]Hit, 0)
		for rIdx, cells := range rowCells {
			if ctx.Err() != nil {
				truncated = true
				break
			}
			mid := cells["message_id"].I
			nid := cells["node_id"].S
			if msglog.IsTombstoned(tombstones, mid, nid) {
				continue
			}
			tsNs := cells["ts_ns"].I
			if q.From > 0 && tsNs < q.From {
				continue
			}
			if q.To > 0 && tsNs >= q.To {
				continue
			}
			st := cells["status"].S
			if len(q.Status) > 0 && !containsIgnoreCase(q.Status, st) {
				continue
			}
			nName := cells["node_name"].S
			if len(q.Connector) > 0 && !containsExact(q.Connector, nid) && !containsExact(q.Connector, nName) {
				continue
			}
			mType := ""
			if c, ok := cells["message_type"]; ok && !c.Null {
				mType = c.S
			}
			if len(q.MessageType) > 0 && !containsExact(q.MessageType, mType) {
				continue
			}

			metaMap := make(map[string]msglog.Value, len(sc.Fields))
			for _, f := range sc.Fields {
				v := msglog.ExportCellValue(cells, f.Name, f.Type)
				if !v.Null {
					metaMap[f.Name] = v
				}
			}
			preds := q.Preds
			if fi.EncKeyID != 0 && s.kr != nil && len(preds) > 0 {
				preds = rewriteEncryptedPreds(preds, q.FlowID, fieldDefs, s.kr)
			}
			if !matchPreds(preds, metaMap, fieldDefs) {
				continue
			}
			stats.RowsMatchedMeta++

			candidateIndices = append(candidateIndices, rIdx)
			candidateRows = append(candidateRows, Hit{
				FlowID:            q.FlowID,
				MessageID:         mid,
				OriginalMessageID: cells["original_message_id"].I,
				NodeSeq:           int32(cells["node_seq"].I), // #nosec G115 -- parquet column stores int32 node_seq in int64 cell
				NodeID:            nid,
				NodeKind:          cells["node_kind"].S,
				NodeName:          nName,
				TsNs:              tsNs,
				CompletedTsNs:     cells["completed_ts_ns"].I,
				Status:            st,
				MessageType:       mType,
				Source:            "archive",
				Meta:              metaMap,
			})
		}

		if len(candidateIndices) == 0 {
			continue
		}

		// Late materialization: load filter payload column ONLY for metadata-matched rows!
		if needPayloadFilter {
			rawCol, err := fh.ReadPayload(ctx, rg.Index, filterStage, candidateIndices)
			if err != nil {
				if ctx.Err() != nil {
					truncated = true
					break
				}
				return nil, false, err
			}
			var keptIdx []int
			var keptHits []Hit
			for i, raw := range rawCol {
				if ctx.Err() != nil {
					truncated = true
					break
				}
				if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
					truncated = true
					break
				}
				if raw == nil {
					continue
				}
				if fi.EncKeyID != 0 {
					dec, err := msglog.DecryptPayload(s.kr, q.FlowID, fi.FileID, filterStage, candidateRows[i].MessageID, candidateRows[i].NodeID, raw)
					if errors.Is(err, msglog.ErrKeyUnavailable) {
						stats.UndecryptableRows++
						continue
					}
					if err != nil {
						return nil, false, err
					}
					raw = dec
				}
				stats.PayloadBytesDecompressed += int64(len(raw))
				if matchPayloadBytes(raw, q.Payload) {
					stats.RowsMatchedPayload++
					if containsExact(wantStages, filterStage) {
						if candidateRows[i].Payloads == nil {
							candidateRows[i].Payloads = make(map[string]string)
						}
						candidateRows[i].Payloads[filterStage] = string(raw)
					}
					keptIdx = append(keptIdx, candidateIndices[i])
					keptHits = append(keptHits, candidateRows[i])
				}
			}
			candidateIndices = keptIdx
			candidateRows = keptHits
		}

		if len(candidateIndices) > 0 && len(wantStages) > 0 && !truncated {
			for _, stName := range wantStages {
				if ctx.Err() != nil {
					truncated = true
					break
				}
				if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
					truncated = true
					break
				}
				if needPayloadFilter && stName == filterStage {
					continue
				}
				rawCol, err := fh.ReadPayload(ctx, rg.Index, stName, candidateIndices)
				if err != nil {
					if ctx.Err() != nil {
						truncated = true
						break
					}
					return nil, false, err
				}
				for i, raw := range rawCol {
					if ctx.Err() != nil {
						truncated = true
						break
					}
					if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
						truncated = true
						break
					}
					if raw == nil {
						continue
					}
					if fi.EncKeyID != 0 {
						dec, err := msglog.DecryptPayload(s.kr, q.FlowID, fi.FileID, stName, candidateRows[i].MessageID, candidateRows[i].NodeID, raw)
						if errors.Is(err, msglog.ErrKeyUnavailable) {
							stats.UndecryptableRows++
							continue
						}
						if err != nil {
							return nil, false, err
						}
						raw = dec
					}
					stats.PayloadBytesDecompressed += int64(len(raw))
					if candidateRows[i].Payloads == nil {
						candidateRows[i].Payloads = make(map[string]string)
					}
					candidateRows[i].Payloads[stName] = string(raw)
				}
				if truncated {
					break
				}
			}
		}

		hits = append(hits, candidateRows...)
	}
	return hits, truncated, nil
}

func matchPreds(preds []Pred, meta map[string]msglog.Value, defs map[string]msglog.FieldDef) bool {
	for _, p := range preds {
		v, ok := meta[p.Field]
		isNull := !ok || v.Null
		if p.Op == OpIsNull {
			if !isNull {
				return false
			}
			continue
		}
		if p.Op == OpNotNull {
			if isNull {
				return false
			}
			continue
		}
		if isNull {
			return false
		}
		ci := defs[p.Field].CaseInsens
		if !matchValue(v, p, ci) {
			return false
		}
	}
	return true
}

func matchValue(v msglog.Value, p Pred, ci bool) bool {
	switch p.Op {
	case OpEq:
		return len(p.Values) > 0 && compareValues(v, p.Values[0], ci) == 0
	case OpIn:
		for _, tgt := range p.Values {
			if compareValues(v, tgt, ci) == 0 {
				return true
			}
		}
		return false
	case OpLt:
		return len(p.Values) > 0 && compareValues(v, p.Values[0], false) < 0
	case OpLe:
		return len(p.Values) > 0 && compareValues(v, p.Values[0], false) <= 0
	case OpGt:
		return len(p.Values) > 0 && compareValues(v, p.Values[0], false) > 0
	case OpGe:
		return len(p.Values) > 0 && compareValues(v, p.Values[0], false) >= 0
	case OpBetween:
		return len(p.Values) >= 2 && compareValues(v, p.Values[0], false) >= 0 && compareValues(v, p.Values[1], false) <= 0
	case OpPrefix:
		if len(p.Values) == 0 || v.Type != msglog.FieldString {
			return false
		}
		a, b := v.S, p.Values[0].S
		if ci {
			a, b = strings.ToLower(a), strings.ToLower(b)
		}
		return strings.HasPrefix(a, b)
	case OpContains:
		if len(p.Values) == 0 || v.Type != msglog.FieldString {
			return false
		}
		a, b := v.S, p.Values[0].S
		if ci {
			a, b = strings.ToLower(a), strings.ToLower(b)
		}
		return strings.Contains(a, b)
	default:
		return false
	}
}

func compareValues(a, b msglog.Value, ci bool) int {
	switch a.Type {
	case msglog.FieldInt, msglog.FieldTimestamp, msglog.FieldBool:
		return cmp.Compare(a.I, b.I)
	case msglog.FieldDouble:
		return cmp.Compare(a.F, b.F)
	default:
		if ci {
			return strings.Compare(strings.ToLower(a.S), strings.ToLower(b.S))
		}
		return strings.Compare(a.S, b.S)
	}
}

func pruneIntStats(minI, maxI int64, p Pred) bool {
	if len(p.Values) == 0 {
		return false
	}
	v0 := p.Values[0].I
	switch p.Op {
	case OpEq:
		return v0 < minI || v0 > maxI
	case OpIn:
		for _, v := range p.Values {
			if v.I >= minI && v.I <= maxI {
				return false
			}
		}
		return true
	case OpLt:
		return minI >= v0
	case OpLe:
		return minI > v0
	case OpGt:
		return maxI <= v0
	case OpGe:
		return maxI < v0
	case OpBetween:
		if len(p.Values) < 2 {
			return false
		}
		return maxI < p.Values[0].I || minI > p.Values[1].I
	}
	return false
}

func pruneFloatStats(minF, maxF float64, p Pred) bool {
	if len(p.Values) == 0 {
		return false
	}
	v0 := p.Values[0].F
	switch p.Op {
	case OpEq:
		return v0 < minF || v0 > maxF
	case OpIn:
		for _, v := range p.Values {
			if v.F >= minF && v.F <= maxF {
				return false
			}
		}
		return true
	case OpLt:
		return minF >= v0
	case OpLe:
		return minF > v0
	case OpGt:
		return maxF <= v0
	case OpGe:
		return maxF < v0
	case OpBetween:
		if len(p.Values) < 2 {
			return false
		}
		return maxF < p.Values[0].F || minF > p.Values[1].F
	}
	return false
}

func pruneStringStats(minS, maxS string, p Pred) bool {
	if len(p.Values) == 0 {
		return false
	}
	v0 := p.Values[0].S
	switch p.Op {
	case OpEq:
		return v0 < minS || v0 > maxS
	case OpIn:
		for _, v := range p.Values {
			if v.S >= minS && v.S <= maxS {
				return false
			}
		}
		return true
	case OpLt:
		return minS >= v0
	case OpLe:
		return minS > v0
	case OpGt:
		return maxS <= v0
	case OpGe:
		return maxS < v0
	case OpBetween:
		if len(p.Values) < 2 {
			return false
		}
		return maxS < p.Values[0].S || minS > p.Values[1].S
	case OpPrefix:
		return maxS < v0
	}
	return false
}

func matchPayloadBytes(raw []byte, p *PayloadPred) bool {
	if p == nil || p.Contains == "" {
		return true
	}
	if p.CaseInsensitive {
		return bytes.Contains(bytes.ToLower(raw), bytes.ToLower([]byte(p.Contains)))
	}
	return bytes.Contains(raw, []byte(p.Contains))
}

// RequestedPayloadStages returns the deduplicated, normalized payload stage names
// explicitly requested in project. Empty or whitespace-only entries are ignored
// (never defaulted to "raw") so projection callers cannot silently materialize PHI.
func RequestedPayloadStages(project []string) []string {
	var out []string
	for _, p := range project {
		st := strings.ToLower(strings.TrimSpace(p))
		if st == "" {
			continue
		}
		if msglog.StageIndex(st) >= 0 && !containsExact(out, st) {
			out = append(out, st)
		}
	}
	return out
}

func normalizeStage(stage string) string {
	s := strings.ToLower(strings.TrimSpace(stage))
	if s == "" {
		return "raw"
	}
	return s
}

func containsIgnoreCase(list []string, v string) bool {
	for _, item := range list {
		if strings.EqualFold(item, v) {
			return true
		}
	}
	return false
}

func containsExact(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

func rewriteEncryptedPreds(preds []Pred, flowID string, defs map[string]msglog.FieldDef, kr *secrets.KeyRing) []Pred {
	out := make([]Pred, len(preds))
	copy(out, preds)
	for i, p := range out {
		fd := defs[p.Field]
		if !fd.Sensitive || (p.Op != OpEq && p.Op != OpIn) {
			continue
		}
		vals := make([]msglog.Value, len(p.Values))
		for j, v := range p.Values {
			if norm, ok := msglog.NormalizeFieldValue(v, fd.CaseInsens); ok {
				if tok, _, err := msglog.HMACMetadata(kr, flowID, p.Field, norm); err == nil {
					vals[j] = msglog.Value{Type: msglog.FieldString, S: tok}
					continue
				}
			}
			vals[j] = v
		}
		out[i].Values = vals
	}
	return out
}
