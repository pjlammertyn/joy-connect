// SPDX-License-Identifier: MPL-2.0

package search

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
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
	sortBy, err := normalizeSortBy(q.SortBy)
	if err != nil {
		return nil, err
	}
	q.SortBy = sortBy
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

	predLogic, err := normalizePredLogic(q.PredLogic)
	if err != nil {
		return nil, err
	}
	q.PredLogic = predLogic
	normPreds, err := normalizeAndCoercePreds(q.Preds, fieldDefs)
	if err != nil {
		return nil, err
	}
	q.Preds = normPreds

	wantPayloads := RequestedPayloadStages(q.Project)
	payloadPreds := effectivePayloadPreds(q)
	for _, pp := range payloadPreds {
		st := normalizeStage(pp.Stage)
		if st != stageAll && msglog.StageIndex(st) < 0 {
			return nil, errs.New(errs.KindValidation, "invalid_payload_stage", "unknown payload stage in predicate")
		}
	}

	res := &Result{}
	var attachedIDs map[int64]struct{}
	if q.HasAttachment {
		attachedIDs, err = s.loadAttachedMessageIDs(ctx, q.FlowID)
		if err != nil {
			return nil, err
		}
		if len(attachedIDs) == 0 {
			res.MetadataKeys = s.listAvailableMetadataKeys(ctx, q.FlowID, schema)
			res.Stats.Elapsed = time.Since(start)
			return res, nil
		}
	}

	var allHits []Hit
	seenKey := make(map[rowKey]struct{})

	// 1. Scan live store first (pushing cursor/ORDER BY/metadata SQL and streaming in message-aligned batches).
	liveHits, liveTrunc, liveErr := s.queryLiveWithBudget(ctx, q, cp, hasCursor, fieldDefs, tombstones, attachedIDs, wantPayloads, &res.Stats)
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

	// 2. Scan catalog + Parquet archive files with pruning, watermark early-stop, and late materialization.
	if s.catalog != nil && s.reader != nil {
		files, fErr := s.catalog.ListActiveFiles(ctx, q.FlowID)
		if fErr != nil {
			return nil, fErr
		}
		if q.SortBy == "message_id" {
			if q.Direction == DirDesc {
				slices.SortFunc(files, func(a, b msglog.FileInfo) int {
					return cmp.Compare(b.MaxMessageID, a.MaxMessageID)
				})
			} else {
				slices.SortFunc(files, func(a, b msglog.FileInfo) int {
					return cmp.Compare(a.MinMessageID, b.MinMessageID)
				})
			}
		} else if q.Direction == DirDesc {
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
			// Watermark early-stop (msglog.md §8.4): when exact count is not requested, stop opening
			// files once Limit+1 cursor-eligible messages/rows are already strictly ahead of fi's time bound.
			if q.SkipCount && hasReachedWatermark(allHits, fi, q, cp, hasCursor) {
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

			fileHits, trunc, err := s.scanParquetFile(ctx, fi, q, cp, hasCursor, fieldDefs, tombstones, attachedIDs, wantPayloads, &res.Stats)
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
	if q.GroupByMessage {
		bucketMap := make(map[int64]*msgBucket)
		for _, h := range allHits {
			b := bucketMap[h.MessageID]
			if b == nil {
				b = &msgBucket{msgID: h.MessageID, tsNs: h.TsNs}
				bucketMap[h.MessageID] = b
			} else if h.TsNs < b.tsNs {
				b.tsNs = h.TsNs
			}
			b.hits = append(b.hits, h)
		}
		buckets := make([]*msgBucket, 0, len(bucketMap))
		for _, b := range bucketMap {
			slices.SortFunc(b.hits, func(a, b Hit) int {
				return cmp.Or(
					cmp.Compare(a.NodeSeq, b.NodeSeq),
					cmp.Compare(a.TsNs, b.TsNs),
					strings.Compare(a.NodeID, b.NodeID),
				)
			})
			populateBucketSummary(b)
			buckets = append(buckets, b)
		}
		if !q.SkipCount {
			res.TotalMessages = len(buckets)
		}
		slices.SortFunc(buckets, func(a, b *msgBucket) int {
			d := compareSortKey(q.SortBy, bucketSortKey(q.SortBy, a, fieldDefs), bucketSortKey(q.SortBy, b, fieldDefs))
			if q.Direction == DirDesc {
				return -d
			}
			return d
		})
		if hasCursor {
			ck := cursorSortKey(q.SortBy, cp)
			filtered := buckets[:0]
			for _, b := range buckets {
				d := compareSortKey(q.SortBy, bucketSortKey(q.SortBy, b, fieldDefs), ck)
				if (q.Direction == DirDesc && d < 0) || (q.Direction == DirAsc && d > 0) {
					filtered = append(filtered, b)
				}
			}
			buckets = filtered
		}
		if len(buckets) > q.Limit {
			last := buckets[q.Limit-1]
			res.NextCursor = encodeSortCursor(sortKeyToCursor(q.SortBy, bucketSortKey(q.SortBy, last, fieldDefs)))
			buckets = buckets[:q.Limit]
		}
		var groupedRows []Hit
		for _, b := range buckets {
			groupedRows = append(groupedRows, b.hits...)
		}
		res.Rows = groupedRows
		res.MetadataKeys = s.listAvailableMetadataKeys(ctx, q.FlowID, schema)
		res.Stats.Elapsed = time.Since(start)
		return res, nil
	}

	slices.SortFunc(allHits, func(a, b Hit) int {
		d := compareSortKey(q.SortBy, hitSortKey(q.SortBy, a, fieldDefs), hitSortKey(q.SortBy, b, fieldDefs))
		if q.Direction == DirDesc {
			return -d
		}
		return d
	})

	if hasCursor {
		ck := cursorSortKey(q.SortBy, cp)
		filtered := allHits[:0]
		for _, h := range allHits {
			d := compareSortKey(q.SortBy, hitSortKey(q.SortBy, h, fieldDefs), ck)
			if (q.Direction == DirDesc && d < 0) || (q.Direction == DirAsc && d > 0) {
				filtered = append(filtered, h)
			}
		}
		allHits = filtered
	}

	if len(allHits) > q.Limit {
		res.Rows = allHits[:q.Limit]
		last := res.Rows[len(res.Rows)-1]
		res.NextCursor = encodeSortCursor(sortKeyToCursor(q.SortBy, hitSortKey(q.SortBy, last, fieldDefs)))
	} else {
		res.Rows = allHits
	}
	res.MetadataKeys = s.listAvailableMetadataKeys(ctx, q.FlowID, schema)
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

	liveRows, _, err := s.queryLiveWithBudget(ctx, Query{
		FlowID:       flowID,
		Direction:    DirAsc,
		MinMessageID: &messageID,
		MaxMessageID: &messageID,
	}, cursorPos{}, false, fieldDefs, tombstones, nil, wantStages, stats)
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
			hits, _, err := s.scanParquetFile(ctx, fi, Query{
				FlowID:       flowID,
				MinMessageID: &messageID,
				MaxMessageID: &messageID,
				Project:      project,
			}, cursorPos{}, false, fieldDefs, tombstones, nil, wantStages, stats)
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

type archivedNodeExtras struct {
	errorTrace string
	mapsJSON   string
}

// GetMessageDetail retrieves a message's envelope, node execution graph, maps, error traces,
// and optional decrypted stage payloads from the Parquet archive.
func (s *Searcher) GetMessageDetail(ctx context.Context, flowID string, messageID int64, includeContent bool) (*livestore.MessageDetail, error) {
	if flowID == "" || messageID <= 0 {
		return nil, errs.New(errs.KindValidation, "invalid_get_args", "flow_id and positive message_id are required")
	}
	if s.catalog == nil || s.reader == nil {
		return nil, errs.New(errs.KindNotFound, "message_not_found", fmt.Sprintf("message %d not found in flow %q", messageID, flowID))
	}

	files, err := s.catalog.ListActiveFiles(ctx, flowID)
	if err != nil {
		return nil, err
	}
	tombstones, _ := s.catalog.ListTombstones(ctx, flowID)
	schema, _ := s.catalog.GetSchema(ctx, flowID)
	fieldDefs := make(map[string]msglog.FieldDef, len(schema.Fields))
	for _, f := range schema.Fields {
		fieldDefs[f.Name] = f
	}

	var project []string
	var wantStages []string
	if includeContent {
		project = msglog.AllStages()
		wantStages = msglog.AllStages()
	}

	var hits []Hit
	seen := make(map[string]struct{})
	extrasByNode := make(map[string]archivedNodeExtras)
	stats := &Stats{}
	q := Query{
		FlowID:       flowID,
		MinMessageID: &messageID,
		MaxMessageID: &messageID,
		Project:      project,
	}
	for _, fi := range files {
		if messageID < fi.MinMessageID || messageID > fi.MaxMessageID {
			continue
		}
		fileHits, _, err := s.scanParquetFile(ctx, fi, q, cursorPos{}, false, fieldDefs, tombstones, nil, wantStages, stats)
		if err != nil {
			return nil, err
		}
		if len(fileHits) == 0 {
			continue
		}
		extras, err := s.loadArchivedMessageExtras(ctx, fi, flowID, messageID)
		if err != nil {
			return nil, err
		}
		for _, h := range fileHits {
			if h.MessageID != messageID {
				continue
			}
			if _, dup := seen[h.NodeID]; dup {
				continue
			}
			seen[h.NodeID] = struct{}{}
			hits = append(hits, h)
			if ex, ok := extras[h.NodeID]; ok {
				extrasByNode[h.NodeID] = ex
			}
		}
	}
	if len(hits) == 0 {
		return nil, errs.New(errs.KindNotFound, "message_not_found", fmt.Sprintf("message %d not found in flow %q", messageID, flowID))
	}

	slices.SortFunc(hits, func(a, b Hit) int {
		if d := cmp.Compare(a.NodeSeq, b.NodeSeq); d != 0 {
			return d
		}
		return strings.Compare(a.NodeID, b.NodeID)
	})

	env := livestore.MessageSummary{
		FlowID:       flowID,
		MessageID:    messageID,
		ReceivedAtNs: hits[0].TsNs,
		SourceNodeID: hits[0].NodeID,
	}
	srcIdx := 0
	for i, h := range hits {
		if h.TsNs > 0 && (env.ReceivedAtNs == 0 || h.TsNs < env.ReceivedAtNs) {
			env.ReceivedAtNs = h.TsNs
		}
		if strings.EqualFold(h.NodeKind, "input") || strings.EqualFold(h.NodeKind, "source") {
			env.SourceNodeID = h.NodeID
			srcIdx = i
			break
		}
	}
	if hits[srcIdx].MessageType != "" {
		env.MessageType = hits[srcIdx].MessageType
	}
	if len(hits[srcIdx].Meta) > 0 {
		env.Metadata = formatMetaMap(hits[srcIdx].Meta)
	}

	nodes := make([]livestore.NodeDetail, 0, len(hits))
	for _, h := range hits {
		if env.MessageType == "" && h.MessageType != "" {
			env.MessageType = h.MessageType
		}
		env.Status = higherMessageStatus(env.Status, h.Status)
		ex := extrasByNode[h.NodeID]
		errText := summaryErrorText("", ex.errorTrace)
		if env.ErrorSummary == "" && errText != "" {
			env.ErrorSummary = errText
		}
		updatedAt := h.CompletedTsNs
		if updatedAt == 0 {
			updatedAt = h.TsNs
		}
		nd := livestore.NodeDetail{
			NodeID:       h.NodeID,
			NodeKind:     h.NodeKind,
			NodeSeq:      int(h.NodeSeq),
			Status:       h.Status,
			SendAttempts: int(h.SendAttempts),
			ErrorText:    errText,
			ErrorTrace:   ex.errorTrace,
			UpdatedAtNs:  updatedAt,
		}
		if len(h.Meta) > 0 {
			nd.Metadata = formatMetaMap(h.Meta)
		}
		if ex.mapsJSON != "" {
			var parsedMaps map[string]map[string]any
			if jErr := json.Unmarshal([]byte(ex.mapsJSON), &parsedMaps); jErr == nil && len(parsedMaps) > 0 {
				nd.Maps = parsedMaps
			}
		}
		if includeContent && len(h.Payloads) > 0 {
			nd.Content = make(map[string]livestore.ContentPayloadDTO, len(h.Payloads))
			for st, payload := range h.Payloads {
				nd.Content[strings.ToUpper(st)] = livestore.ContentPayloadDTO{
					DataType: inferPayloadDataType(payload),
					Payload:  payload,
				}
			}
		}
		nodes = append(nodes, nd)
	}

	return &livestore.MessageDetail{
		Envelope: env,
		Nodes:    nodes,
	}, nil
}

func (s *Searcher) loadArchivedMessageExtras(ctx context.Context, fi msglog.FileInfo, flowID string, messageID int64) (map[string]archivedNodeExtras, error) {
	fh, err := s.reader.Open(fi.AbsPath)
	if err != nil {
		return nil, err
	}
	defer fh.Close()

	sc := fh.Schema()
	hasMaps := sc.HasColumns["maps_json"]
	hasErr := sc.HasColumns["error_trace"]
	if !hasMaps && !hasErr {
		return nil, nil
	}
	extraCols := []string{"node_id"}
	if hasMaps {
		extraCols = append(extraCols, "maps_json")
	}
	if hasErr {
		extraCols = append(extraCols, "error_trace")
	}

	out := make(map[string]archivedNodeExtras)
	for _, rg := range fh.RowGroups() {
		if rg.HasMsgBounds && (messageID < rg.MinMessageID || messageID > rg.MaxMessageID) {
			continue
		}
		idCols, nRows, err := fh.ReadColumnar(ctx, rg.Index, []string{"message_id"})
		if err != nil {
			return nil, err
		}
		midCol := idCols["message_id"]
		if midCol == nil {
			continue
		}
		var matchIdx []int
		for rIdx := 0; rIdx < nRows; rIdx++ {
			if (!midCol.HasNull || !midCol.Null[rIdx]) && midCol.I[rIdx] == messageID {
				matchIdx = append(matchIdx, rIdx)
			}
		}
		if len(matchIdx) == 0 {
			continue
		}
		cols, err := fh.ReadColumnarAt(ctx, rg.Index, extraCols, matchIdx)
		if err != nil {
			return nil, err
		}
		nidCol := cols["node_id"]
		errCol := cols["error_trace"]
		mapsCol := cols["maps_json"]
		for i := range matchIdx {
			nid := nidCol.ValueAt(i, msglog.FieldString).S
			var ex archivedNodeExtras
			if hasErr && errCol != nil {
				ev := errCol.ValueAt(i, msglog.FieldString)
				if !ev.Null {
					if strings.HasPrefix(ev.S, "JCEMSG02:") {
						if s.kr != nil {
							dec, dErr := msglog.DecryptTextColumn(s.kr, flowID, fi.FileID, "error_trace", messageID, nid, ev.S)
							if dErr != nil {
								return nil, dErr
							}
							ex.errorTrace = dec
						} else {
							ex.errorTrace = "encrypted error trace unavailable"
						}
					} else {
						ex.errorTrace = ev.S
					}
				}
			}
			if hasMaps && mapsCol != nil {
				mv := mapsCol.ValueAt(i, msglog.FieldString)
				if !mv.Null {
					if strings.HasPrefix(mv.S, "JCEMSG02:") {
						if s.kr != nil {
							dec, dErr := msglog.DecryptTextColumn(s.kr, flowID, fi.FileID, "maps_json", messageID, nid, mv.S)
							if dErr != nil {
								return nil, dErr
							}
							ex.mapsJSON = dec
						}
					} else {
						ex.mapsJSON = mv.S
					}
				}
			}
			out[nid] = ex
		}
	}
	return out, nil
}

func formatMetaMap(in map[string]msglog.Value) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		if v.Null {
			continue
		}
		switch v.Type {
		case msglog.FieldInt, msglog.FieldTimestamp:
			out[k] = strconv.FormatInt(v.I, 10)
		case msglog.FieldDouble:
			out[k] = strconv.FormatFloat(v.F, 'g', -1, 64)
		case msglog.FieldBool:
			if v.I != 0 {
				out[k] = "true"
			} else {
				out[k] = "false"
			}
		default:
			out[k] = v.S
		}
	}
	return out
}

func higherMessageStatus(cur, cand string) string {
	rank := func(s string) int {
		switch strings.ToUpper(strings.TrimSpace(s)) {
		case "ERROR":
			return 6
		case "QUEUED":
			return 5
		case "SENT":
			return 4
		case "FILTERED":
			return 3
		case "TRANSFORMED":
			return 2
		case "RECEIVED":
			return 1
		default:
			return 0
		}
	}
	if rank(cand) > rank(cur) || cur == "" {
		return strings.ToUpper(strings.TrimSpace(cand))
	}
	return cur
}

func inferPayloadDataType(payload string) string {
	trimmed := strings.TrimSpace(payload)
	switch {
	case strings.HasPrefix(trimmed, "MSH|"):
		return "hl7v2"
	case strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "["):
		return "json"
	case strings.HasPrefix(trimmed, "<"):
		return "xml"
	default:
		return "raw"
	}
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
	hits, _, err := s.queryLiveWithBudget(ctx, q, cursorPos{}, false, fieldDefs, tombstones, nil, wantStages, stats)
	return hits, err
}

type msgBucket struct {
	msgID       int64
	tsNs        int64
	status      string
	messageType string
	connector   string
	meta        map[string]msglog.Value
	hits        []Hit
}

type sortKeyVal struct {
	isNum   bool
	num     float64
	str     string
	tsNs    int64
	msgID   int64
	nodeSeq int32
}

func populateBucketSummary(b *msgBucket) {
	if len(b.hits) == 0 {
		return
	}
	srcIdx := 0
	for i, h := range b.hits {
		if strings.EqualFold(h.NodeKind, "input") || strings.EqualFold(h.NodeKind, "source") {
			srcIdx = i
			break
		}
	}
	src := b.hits[srcIdx]
	if src.NodeName != "" {
		b.connector = src.NodeName
	} else {
		b.connector = src.NodeID
	}
	b.messageType = src.MessageType
	b.meta = make(map[string]msglog.Value, len(src.Meta))
	for k, v := range src.Meta {
		b.meta[k] = v
	}
	for _, h := range b.hits {
		b.status = higherMessageStatus(b.status, h.Status)
		if b.messageType == "" && h.MessageType != "" {
			b.messageType = h.MessageType
		}
		for k, v := range h.Meta {
			if _, ok := b.meta[k]; !ok {
				b.meta[k] = v
			}
		}
	}
}

func valueToSortKey(v msglog.Value, fd msglog.FieldDef, ok bool) (bool, float64, string) {
	if !ok || v.Null {
		return false, 0, ""
	}
	switch fd.Type {
	case msglog.FieldInt, msglog.FieldTimestamp:
		return true, float64(v.I), ""
	case msglog.FieldDouble:
		return true, v.F, ""
	}
	switch v.Type {
	case msglog.FieldInt, msglog.FieldTimestamp:
		return true, float64(v.I), ""
	case msglog.FieldDouble:
		return true, v.F, ""
	default:
		return false, 0, msglog.FormatValueString(v)
	}
}

func bucketSortKey(sortBy string, b *msgBucket, defs map[string]msglog.FieldDef) sortKeyVal {
	sk := sortKeyVal{tsNs: b.tsNs, msgID: b.msgID, nodeSeq: 0}
	switch sortBy {
	case "connector":
		sk.str = b.connector
	case "message_type":
		sk.str = b.messageType
	case "status":
		sk.str = b.status
	default:
		if strings.HasPrefix(sortBy, "meta:") {
			key := strings.TrimPrefix(sortBy, "meta:")
			v, ok := b.meta[key]
			sk.isNum, sk.num, sk.str = valueToSortKey(v, defs[key], ok)
		}
	}
	return sk
}

func hitSortKey(sortBy string, h Hit, defs map[string]msglog.FieldDef) sortKeyVal {
	sk := sortKeyVal{tsNs: h.TsNs, msgID: h.MessageID, nodeSeq: h.NodeSeq}
	switch sortBy {
	case "connector":
		if h.NodeName != "" {
			sk.str = h.NodeName
		} else {
			sk.str = h.NodeID
		}
	case "message_type":
		sk.str = h.MessageType
	case "status":
		sk.str = h.Status
	default:
		if strings.HasPrefix(sortBy, "meta:") {
			key := strings.TrimPrefix(sortBy, "meta:")
			v, ok := h.Meta[key]
			sk.isNum, sk.num, sk.str = valueToSortKey(v, defs[key], ok)
		}
	}
	return sk
}

func cursorSortKey(sortBy string, cp cursorPos) sortKeyVal {
	sk := sortKeyVal{tsNs: cp.TsNs, msgID: cp.MessageID, nodeSeq: cp.NodeSeq, str: cp.SortStr}
	if cp.SortNum != nil {
		sk.isNum = true
		sk.num = *cp.SortNum
	}
	_ = sortBy
	return sk
}

func sortKeyToCursor(sortBy string, sk sortKeyVal) cursorPos {
	cp := cursorPos{
		TsNs:      sk.tsNs,
		MessageID: sk.msgID,
		NodeSeq:   sk.nodeSeq,
	}
	if sortBy != "" && sortBy != "ts_ns" && sortBy != "message_id" {
		cp.SortBy = sortBy
		if sk.isNum {
			n := sk.num
			cp.SortNum = &n
		} else {
			cp.SortStr = sk.str
		}
	}
	return cp
}

func compareSortKey(sortBy string, a, b sortKeyVal) int {
	switch sortBy {
	case "", "ts_ns":
		return cmp.Or(cmp.Compare(a.tsNs, b.tsNs), cmp.Compare(a.msgID, b.msgID), cmp.Compare(a.nodeSeq, b.nodeSeq))
	case "message_id":
		return cmp.Or(cmp.Compare(a.msgID, b.msgID), cmp.Compare(a.nodeSeq, b.nodeSeq))
	default:
		if a.isNum || b.isNum {
			if a.isNum != b.isNum {
				if !a.isNum {
					return -1
				}
				return 1
			}
			if c := cmp.Compare(a.num, b.num); c != 0 {
				return c
			}
		} else {
			if c := strings.Compare(strings.ToLower(a.str), strings.ToLower(b.str)); c != 0 {
				return c
			}
			if c := strings.Compare(a.str, b.str); c != 0 {
				return c
			}
		}
		return cmp.Or(cmp.Compare(a.msgID, b.msgID), cmp.Compare(a.nodeSeq, b.nodeSeq))
	}
}

func hasReachedWatermark(hits []Hit, fi msglog.FileInfo, q Query, cp cursorPos, hasCursor bool) bool {
	if q.SortBy != "" && q.SortBy != "ts_ns" && q.SortBy != "message_id" {
		return false
	}
	target := q.Limit + 1
	if target <= 0 {
		return false
	}
	if q.SortBy == "message_id" {
		if q.GroupByMessage {
			seen := make(map[int64]struct{})
			ahead := 0
			for _, h := range hits {
				if _, dup := seen[h.MessageID]; dup {
					continue
				}
				seen[h.MessageID] = struct{}{}
				if hasCursor {
					if (q.Direction == DirDesc && h.MessageID >= cp.MessageID) || (q.Direction == DirAsc && h.MessageID <= cp.MessageID) {
						continue
					}
				}
				if (q.Direction == DirDesc && h.MessageID > fi.MaxMessageID) || (q.Direction == DirAsc && h.MessageID < fi.MinMessageID) {
					ahead++
					if ahead >= target {
						return true
					}
				}
			}
			return false
		}
		ahead := 0
		for _, h := range hits {
			if hasCursor {
				d := cmp.Or(cmp.Compare(h.MessageID, cp.MessageID), cmp.Compare(h.NodeSeq, cp.NodeSeq))
				if (q.Direction == DirDesc && d >= 0) || (q.Direction == DirAsc && d <= 0) {
					continue
				}
			}
			if (q.Direction == DirDesc && h.MessageID > fi.MaxMessageID) || (q.Direction == DirAsc && h.MessageID < fi.MinMessageID) {
				ahead++
				if ahead >= target {
					return true
				}
			}
		}
		return false
	}
	if q.GroupByMessage {
		// Track minimum ts_ns per message ID (same key used for bucket ordering).
		minTs := make(map[int64]int64)
		for _, h := range hits {
			if prev, ok := minTs[h.MessageID]; !ok || h.TsNs < prev {
				minTs[h.MessageID] = h.TsNs
			}
		}
		ahead := 0
		for mid, ts := range minTs {
			if hasCursor {
				d := cmp.Or(cmp.Compare(ts, cp.TsNs), cmp.Compare(mid, cp.MessageID))
				if (q.Direction == DirDesc && d >= 0) || (q.Direction == DirAsc && d <= 0) {
					continue
				}
			}
			if (q.Direction == DirDesc && ts > fi.MaxTs) || (q.Direction == DirAsc && ts < fi.MinTs) {
				ahead++
				if ahead >= target {
					return true
				}
			}
		}
		return false
	}
	ahead := 0
	for _, h := range hits {
		if hasCursor {
			d := cmp.Or(cmp.Compare(h.TsNs, cp.TsNs), cmp.Compare(h.MessageID, cp.MessageID), cmp.Compare(h.NodeSeq, cp.NodeSeq))
			if (q.Direction == DirDesc && d >= 0) || (q.Direction == DirAsc && d <= 0) {
				continue
			}
		}
		if (q.Direction == DirDesc && h.TsNs > fi.MaxTs) || (q.Direction == DirAsc && h.TsNs < fi.MinTs) {
			ahead++
			if ahead >= target {
				return true
			}
		}
	}
	return false
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func buildSingleMetaSQL(p Pred, defs map[string]msglog.FieldDef) (string, []any, bool) {
	fd, hasDef := defs[p.Field]
	if p.Field == "message_type" {
		ci := p.IgnoreCase || fd.CaseInsens
		switch p.Op {
		case OpIsNull:
			return `m.message_type = ''`, nil, true
		case OpNotNull:
			return `m.message_type != ''`, nil, true
		case OpEq:
			if len(p.Values) == 0 || p.Values[0].Null {
				return "", nil, false
			}
			val := msglog.FormatValueString(p.Values[0])
			if val == "" {
				return "", nil, false
			}
			if ci {
				if !isASCIIString(val) {
					return "", nil, false
				}
				return `LOWER(m.message_type) = ?`, []any{strings.ToLower(val)}, true
			}
			return `m.message_type = ?`, []any{val}, true
		case OpIn:
			if len(p.Values) == 0 {
				return "", nil, false
			}
			vals := make([]any, 0, len(p.Values))
			for _, v := range p.Values {
				if v.Null {
					continue
				}
				s := msglog.FormatValueString(v)
				if s == "" {
					continue
				}
				if ci {
					if !isASCIIString(s) {
						return "", nil, false
					}
					vals = append(vals, strings.ToLower(s))
				} else {
					vals = append(vals, s)
				}
			}
			if len(vals) == 0 {
				return "", nil, false
			}
			ph := strings.TrimSuffix(strings.Repeat("?,", len(vals)), ",")
			if ci {
				return `LOWER(m.message_type) IN (` + ph + `)`, vals, true
			}
			return `m.message_type IN (` + ph + `)`, vals, true
		case OpPrefix:
			if len(p.Values) == 0 || p.Values[0].Null {
				return "", nil, false
			}
			val := msglog.FormatValueString(p.Values[0])
			if ci {
				if !isASCIIString(val) {
					return "", nil, false
				}
				return `m.message_type != '' AND INSTR(LOWER(m.message_type), ?) = 1`, []any{strings.ToLower(val)}, true
			}
			return `m.message_type != '' AND INSTR(m.message_type, ?) = 1`, []any{val}, true
		case OpContains:
			if len(p.Values) == 0 || p.Values[0].Null {
				return "", nil, false
			}
			val := msglog.FormatValueString(p.Values[0])
			if ci {
				if !isASCIIString(val) {
					return "", nil, false
				}
				return `m.message_type != '' AND INSTR(LOWER(m.message_type), ?) > 0`, []any{strings.ToLower(val)}, true
			}
			return `m.message_type != '' AND INSTR(m.message_type, ?) > 0`, []any{val}, true
		default:
			return "", nil, false
		}
	}

	if hasDef && fd.Type != "" && fd.Type != msglog.FieldString {
		return "", nil, false
	}
	ci := p.IgnoreCase || fd.CaseInsens
	const existsPrefix = `EXISTS (SELECT 1 FROM live_metadata lm WHERE lm.flow_id=n.flow_id AND lm.message_id=n.message_id AND lm.node_id=n.node_id AND lm.col_name=?`
	switch p.Op {
	case OpIsNull:
		return `NOT ` + existsPrefix + `)`, []any{p.Field}, true
	case OpNotNull:
		return existsPrefix + `)`, []any{p.Field}, true
	case OpEq:
		if len(p.Values) == 0 || p.Values[0].Null {
			return "", nil, false
		}
		val := msglog.FormatValueString(p.Values[0])
		if ci {
			if !isASCIIString(val) {
				return "", nil, false
			}
			return existsPrefix + ` AND LOWER(lm.col_value)=?)`, []any{p.Field, strings.ToLower(val)}, true
		}
		return existsPrefix + ` AND lm.col_value=?)`, []any{p.Field, val}, true
	case OpIn:
		if len(p.Values) == 0 {
			return "", nil, false
		}
		args := []any{p.Field}
		for _, v := range p.Values {
			if v.Null {
				continue
			}
			s := msglog.FormatValueString(v)
			if ci {
				if !isASCIIString(s) {
					return "", nil, false
				}
				args = append(args, strings.ToLower(s))
			} else {
				args = append(args, s)
			}
		}
		if len(args) == 1 {
			return "", nil, false
		}
		ph := strings.TrimSuffix(strings.Repeat("?,", len(args)-1), ",")
		if ci {
			return existsPrefix + ` AND LOWER(lm.col_value) IN (` + ph + `))`, args, true
		}
		return existsPrefix + ` AND lm.col_value IN (` + ph + `))`, args, true
	case OpPrefix:
		if len(p.Values) == 0 || p.Values[0].Null {
			return "", nil, false
		}
		val := msglog.FormatValueString(p.Values[0])
		if ci {
			if !isASCIIString(val) {
				return "", nil, false
			}
			return existsPrefix + ` AND INSTR(LOWER(lm.col_value), ?) = 1)`, []any{p.Field, strings.ToLower(val)}, true
		}
		return existsPrefix + ` AND INSTR(lm.col_value, ?) = 1)`, []any{p.Field, val}, true
	case OpContains:
		if len(p.Values) == 0 || p.Values[0].Null {
			return "", nil, false
		}
		val := msglog.FormatValueString(p.Values[0])
		if ci {
			if !isASCIIString(val) {
				return "", nil, false
			}
			return existsPrefix + ` AND INSTR(LOWER(lm.col_value), ?) > 0)`, []any{p.Field, strings.ToLower(val)}, true
		}
		return existsPrefix + ` AND INSTR(lm.col_value, ?) > 0)`, []any{p.Field, val}, true
	default:
		return "", nil, false
	}
}

func buildLiveMetaSQL(preds []Pred, logic PredLogic, defs map[string]msglog.FieldDef) (string, []any) {
	if len(preds) == 0 {
		return "", nil
	}
	var clauses []string
	var args []any
	for _, p := range preds {
		c, a, ok := buildSingleMetaSQL(p, defs)
		if !ok {
			if logic == PredLogicOr {
				// Cannot safely push partial OR clause without risking false negatives.
				return "", nil
			}
			continue
		}
		clauses = append(clauses, "("+c+")")
		args = append(args, a...)
	}
	if len(clauses) == 0 {
		return "", nil
	}
	sep := " AND "
	if logic == PredLogicOr {
		sep = " OR "
	}
	return " AND (" + strings.Join(clauses, sep) + ")", args
}

func (s *Searcher) queryLiveWithBudget(
	ctx context.Context,
	q Query,
	cp cursorPos,
	hasCursor bool,
	fieldDefs map[string]msglog.FieldDef,
	tombstones map[int64]map[string]struct{},
	attachedIDs map[int64]struct{},
	wantStages []string,
	stats *Stats,
) ([]Hit, bool, error) {
	// Live rows do not carry original_message_id (set only on reprocessed/archived rows).
	if q.MinOriginalMessageID != nil || q.MaxOriginalMessageID != nil {
		return nil, false, nil
	}

	var args []any
	args = append(args, q.FlowID)
	sqlStr := `
		SELECT m.message_id, m.received_at_ns, m.message_type, m.error_summary,
			n.node_id, n.node_kind, n.node_seq, n.status, n.updated_at_ns,
			n.send_attempts, n.error_text, n.error_trace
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
	canPushOrder := q.SortBy == "" || q.SortBy == "ts_ns" || q.SortBy == "message_id"
	if hasCursor && canPushOrder {
		if q.SortBy == "message_id" {
			if q.GroupByMessage {
				if q.Direction == DirAsc {
					sqlStr += ` AND m.message_id > ?`
				} else {
					sqlStr += ` AND m.message_id < ?`
				}
				args = append(args, cp.MessageID)
			} else {
				if q.Direction == DirAsc {
					sqlStr += ` AND (m.message_id > ? OR (m.message_id = ? AND n.node_seq > ?))`
				} else {
					sqlStr += ` AND (m.message_id < ? OR (m.message_id = ? AND n.node_seq < ?))`
				}
				args = append(args, cp.MessageID, cp.MessageID, cp.NodeSeq)
			}
		} else if q.GroupByMessage {
			if q.Direction == DirAsc {
				sqlStr += ` AND (m.received_at_ns > ? OR (m.received_at_ns = ? AND m.message_id > ?))`
			} else {
				sqlStr += ` AND (m.received_at_ns < ? OR (m.received_at_ns = ? AND m.message_id < ?))`
			}
			args = append(args, cp.TsNs, cp.TsNs, cp.MessageID)
		} else {
			if q.Direction == DirAsc {
				sqlStr += ` AND (m.received_at_ns > ? OR (m.received_at_ns = ? AND (m.message_id > ? OR (m.message_id = ? AND n.node_seq > ?))))`
			} else {
				sqlStr += ` AND (m.received_at_ns < ? OR (m.received_at_ns = ? AND (m.message_id < ? OR (m.message_id = ? AND n.node_seq < ?))))`
			}
			args = append(args, cp.TsNs, cp.TsNs, cp.MessageID, cp.MessageID, cp.NodeSeq)
		}
	}
	if q.MinMessageID != nil {
		sqlStr += ` AND m.message_id >= ?`
		args = append(args, *q.MinMessageID)
	}
	if q.MaxMessageID != nil {
		sqlStr += ` AND m.message_id <= ?`
		args = append(args, *q.MaxMessageID)
	}
	if q.MinSendAttempts != nil {
		sqlStr += ` AND n.send_attempts >= ?`
		args = append(args, *q.MinSendAttempts)
	}
	if q.MaxSendAttempts != nil {
		sqlStr += ` AND n.send_attempts <= ?`
		args = append(args, *q.MaxSendAttempts)
	}
	if q.HasError {
		sqlStr += ` AND (UPPER(n.status) = 'ERROR' OR n.error_text != '' OR n.error_trace != '')`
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
	if metaClause, metaArgs := buildLiveMetaSQL(q.Preds, q.PredLogic, fieldDefs); metaClause != "" {
		sqlStr += metaClause
		args = append(args, metaArgs...)
	}
	if q.SortBy == "message_id" {
		if q.Direction == DirAsc {
			sqlStr += ` ORDER BY m.message_id ASC, n.node_seq ASC`
		} else {
			sqlStr += ` ORDER BY m.message_id DESC, n.node_seq ASC`
		}
	} else if q.Direction == DirAsc {
		sqlStr += ` ORDER BY m.received_at_ns ASC, m.message_id ASC, n.node_seq ASC`
	} else {
		sqlStr += ` ORDER BY m.received_at_ns DESC, m.message_id DESC, n.node_seq ASC`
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
		mid, tsNs, compNs  int64
		mType, errSummary  string
		nid, nkind, st     string
		nseq, sendAttempts int32
		errText, errTrace  string
	}

	payloadPreds := effectivePayloadPreds(q)
	needStages := len(payloadPreds) > 0 || len(wantStages) > 0
	earlyStopTarget := 0
	if canPushOrder && q.SkipCount && q.Limit > 0 {
		earlyStopTarget = q.Limit + 1
	}
	chunkMsgTarget := 200
	if earlyStopTarget > 0 && earlyStopTarget < chunkMsgTarget {
		chunkMsgTarget = earlyStopTarget
		if chunkMsgTarget < 32 {
			chunkMsgTarget = 32
		}
	}

	truncated := false
	var hits []Hit
	matchedMsgs := make(map[int64]struct{})

	processChunk := func(chunk []liveCandidate) (bool, error) {
		if len(chunk) == 0 {
			return false, nil
		}
		seenMID := make(map[int64]struct{}, len(chunk))
		chunkMsgIDs := make([]int64, 0, len(chunk))
		for _, lc := range chunk {
			if _, ok := seenMID[lc.mid]; !ok {
				seenMID[lc.mid] = struct{}{}
				chunkMsgIDs = append(chunkMsgIDs, lc.mid)
			}
		}

		// 1 bulk query for metadata across the entire message chunk (eliminating N+1!).
		metaBulk, err := s.loadLiveTypedMetaBulk(ctx, q.FlowID, chunkMsgIDs, fieldDefs)
		if err != nil {
			if ctx.Err() != nil {
				truncated = true
				return true, nil
			}
			return false, err
		}

		var metaPassed []liveCandidate
		passedMsgSet := make(map[int64]struct{})
		var passedMsgIDs []int64
		for _, lc := range chunk {
			metaMap := metaBulk[rowKey{lc.mid, lc.nid}]
			if !matchPredsForRow(q.Preds, q.PredLogic, metaMap, lc.mType, fieldDefs) {
				continue
			}
			stats.RowsMatchedMeta++
			metaPassed = append(metaPassed, lc)
			if needStages {
				if _, ok := passedMsgSet[lc.mid]; !ok {
					passedMsgSet[lc.mid] = struct{}{}
					passedMsgIDs = append(passedMsgIDs, lc.mid)
				}
			}
		}
		if len(metaPassed) == 0 {
			return false, nil
		}

		// 1 bulk query for payload stages across metadata-matched rows only.
		var stagesBulk map[rowKey]map[string][]byte
		if needStages {
			stagesBulk, err = s.loadLiveStagesBulk(ctx, q.FlowID, passedMsgIDs, stats)
			if err != nil {
				if ctx.Err() != nil {
					truncated = true
					return true, nil
				}
				return false, err
			}
		}

		for _, lc := range metaPassed {
			if ctx.Err() != nil {
				truncated = true
				return true, nil
			}
			if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
				truncated = true
				return true, nil
			}
			rk := rowKey{lc.mid, lc.nid}
			metaMap := metaBulk[rk]
			var payloads map[string]string
			if needStages {
				stageMap := stagesBulk[rk]
				counted := make(map[string]bool)
				allMatched := true
				for i := range payloadPreds {
					pp := &payloadPreds[i]
					st := normalizeStage(pp.Stage)
					matched := false
					if st == stageAll {
						for _, candStage := range msglog.AllStages() {
							raw, ok := stageMap[candStage]
							if !ok {
								continue
							}
							if !counted[candStage] {
								if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
									truncated = true
									break
								}
								stats.PayloadBytesDecompressed += int64(len(raw))
								counted[candStage] = true
							}
							if matchPayloadBytes(raw, pp) {
								matched = true
								break
							}
						}
						if truncated && !matched {
							allMatched = false
							break
						}
					} else {
						raw, ok := stageMap[st]
						if ok {
							if !counted[st] {
								stats.PayloadBytesDecompressed += int64(len(raw))
								counted[st] = true
							}
							matched = matchPayloadBytes(raw, pp)
						}
					}
					if !matched {
						if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
							truncated = true
						}
						allMatched = false
						break
					}
				}
				if !allMatched {
					if truncated {
						return true, nil
					}
					continue
				}
				if len(payloadPreds) > 0 {
					stats.RowsMatchedPayload++
				}
				if len(wantStages) > 0 {
					payloads = make(map[string]string)
					for _, st := range wantStages {
						if !counted[st] && q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
							truncated = true
							break
						}
						if raw, ok := stageMap[st]; ok {
							payloads[st] = string(raw)
							if !counted[st] {
								stats.PayloadBytesDecompressed += int64(len(raw))
								counted[st] = true
							}
						}
					}
				}
			}

			errText := summaryErrorText(lc.errText, lc.errTrace)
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
				SendAttempts:  lc.sendAttempts,
				ErrorText:     errText,
				AckCode:       extractAckCodeFromText(lc.errText),
				HasAttachment: attachedIDs != nil,
				Source:        "live",
				Meta:          metaMap,
				Payloads:      payloads,
			})
			matchedMsgs[lc.mid] = struct{}{}
			if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
				truncated = true
				return true, nil
			}
		}
		if earlyStopTarget > 0 {
			if q.GroupByMessage && len(matchedMsgs) >= earlyStopTarget {
				return true, nil
			}
			if !q.GroupByMessage && len(hits) >= earlyStopTarget {
				return true, nil
			}
		}
		return false, nil
	}

	var chunk []liveCandidate
	chunkMsgs := 0
	var lastMsgID int64
	hasLastMsg := false
	stop := false

	for rows.Next() {
		if ctx.Err() != nil {
			truncated = true
			break
		}
		var lc liveCandidate
		if err := rows.Scan(
			&lc.mid, &lc.tsNs, &lc.mType, &lc.errSummary,
			&lc.nid, &lc.nkind, &lc.nseq, &lc.st, &lc.compNs,
			&lc.sendAttempts, &lc.errText, &lc.errTrace,
		); err != nil {
			return nil, false, err
		}
		stats.LiveRows++
		if msglog.IsTombstoned(tombstones, lc.mid, lc.nid) {
			continue
		}
		if attachedIDs != nil {
			if _, ok := attachedIDs[lc.mid]; !ok {
				continue
			}
		}
		if q.From > 0 && lc.tsNs < q.From {
			continue
		}
		if q.To > 0 && lc.tsNs >= q.To {
			continue
		}
		if q.MinMessageID != nil && lc.mid < *q.MinMessageID {
			continue
		}
		if q.MaxMessageID != nil && lc.mid > *q.MaxMessageID {
			continue
		}
		if q.MinSendAttempts != nil && lc.sendAttempts < *q.MinSendAttempts {
			continue
		}
		if q.MaxSendAttempts != nil && lc.sendAttempts > *q.MaxSendAttempts {
			continue
		}
		if q.HasError && !strings.EqualFold(lc.st, "ERROR") && lc.errText == "" && lc.errTrace == "" {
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

		// Flush message-aligned chunk when we cross chunkMsgTarget messages (never splitting a message across chunks).
		if hasLastMsg && lc.mid != lastMsgID {
			if chunkMsgs >= chunkMsgTarget {
				var pErr error
				stop, pErr = processChunk(chunk)
				if pErr != nil {
					return nil, false, pErr
				}
				chunk = chunk[:0]
				chunkMsgs = 0
				if stop {
					break
				}
			}
			chunkMsgs++
		} else if !hasLastMsg {
			chunkMsgs = 1
			hasLastMsg = true
		}
		lastMsgID = lc.mid
		chunk = append(chunk, lc)
	}
	if err := rows.Err(); err != nil && !truncated && !stop {
		return nil, false, err
	}
	if !stop && len(chunk) > 0 {
		if _, pErr := processChunk(chunk); pErr != nil {
			return nil, false, pErr
		}
	}
	return hits, truncated, nil
}

const liveBulkChunkSize = 200

func (s *Searcher) loadLiveTypedMetaBulk(ctx context.Context, flowID string, msgIDs []int64, defs map[string]msglog.FieldDef) (map[rowKey]map[string]msglog.Value, error) {
	out := make(map[rowKey]map[string]msglog.Value, len(msgIDs)*2)
	for start := 0; start < len(msgIDs); start += liveBulkChunkSize {
		end := min(start+liveBulkChunkSize, len(msgIDs))
		part := msgIDs[start:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		args := make([]any, 0, 1+len(part))
		args = append(args, flowID)
		for _, id := range part {
			args = append(args, id)
		}
		rows, err := s.db.Reader().QueryContext(ctx, `
			SELECT message_id, node_id, col_name, col_value
			FROM live_metadata
			WHERE flow_id=? AND message_id IN (`+ph+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var mid int64
			var nid, k, raw string
			if err := rows.Scan(&mid, &nid, &k, &raw); err != nil {
				_ = rows.Close()
				return nil, err
			}
			ft := msglog.FieldString
			if fd, ok := defs[k]; ok && fd.Type != "" {
				ft = fd.Type
			}
			if v, valid := msglog.CoerceValue(raw, ft); valid {
				rk := rowKey{mid, nid}
				m := out[rk]
				if m == nil {
					m = make(map[string]msglog.Value)
					out[rk] = m
				}
				m[k] = v
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}
	return out, nil
}

func (s *Searcher) loadLiveStagesBulk(ctx context.Context, flowID string, msgIDs []int64, stats *Stats) (map[rowKey]map[string][]byte, error) {
	out := make(map[rowKey]map[string][]byte, len(msgIDs)*2)
	for start := 0; start < len(msgIDs); start += liveBulkChunkSize {
		end := min(start+liveBulkChunkSize, len(msgIDs))
		part := msgIDs[start:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")
		args := make([]any, 0, 1+len(part))
		args = append(args, flowID)
		for _, id := range part {
			args = append(args, id)
		}
		rows, err := s.db.Reader().QueryContext(ctx, `
			SELECT message_id, node_id, stage, payload
			FROM live_content
			WHERE flow_id=? AND message_id IN (`+ph+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var mid int64
			var nid, st string
			var b []byte
			if err := rows.Scan(&mid, &nid, &st, &b); err != nil {
				_ = rows.Close()
				return nil, err
			}
			dec, decErr := livestore.OpenLiveBytes(s.kr, "live_content", flowID, mid, nid, st, b)
			if decErr != nil {
				if errors.Is(decErr, &errs.Error{Kind: errs.KindForbidden, Code: "livestore_key_unavailable"}) {
					if stats != nil {
						stats.UndecryptableRows++
					}
					continue
				}
				_ = rows.Close()
				return nil, decErr
			}
			rk := rowKey{mid, nid}
			m := out[rk]
			if m == nil {
				m = make(map[string][]byte)
				out[rk] = m
			}
			m[strings.ToLower(strings.TrimSpace(st))] = dec
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}
	return out, nil
}

func pruneFile(fi msglog.FileInfo, q Query, defs map[string]msglog.FieldDef, kr *secrets.KeyRing) string {
	payloadPreds := effectivePayloadPreds(q)
	// 0. Content-purged files have nulled payloads/trigrams (§16.1.10); skip payload queries without opening Parquet.
	if len(payloadPreds) > 0 && fi.ContentPurged {
		return "content_purged"
	}

	// 1. Time interval pruning: file [min_ts, max_ts] disjoint from [From, To).
	if q.From > 0 && fi.MaxTs < q.From {
		return "time"
	}
	if q.To > 0 && fi.MinTs >= q.To {
		return "time"
	}

	// 1b. Message ID range pruning.
	if q.MinMessageID != nil && fi.MaxMessageID > 0 && fi.MaxMessageID < *q.MinMessageID {
		return "field"
	}
	if q.MaxMessageID != nil && fi.MinMessageID > 0 && fi.MinMessageID > *q.MaxMessageID {
		return "field"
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

	// 3. Field stats & Bloom filter pruning for metadata predicates.
	if len(q.Preds) > 0 {
		if q.PredLogic == PredLogicOr {
			allPruned := true
			anyBloom := false
			for _, p := range q.Preds {
				reason := pruneFileForPred(fi, q.FlowID, fieldStats, p, defs, kr)
				if reason == "" {
					allPruned = false
					break
				}
				if reason == "bloom" {
					anyBloom = true
				}
			}
			if allPruned {
				if anyBloom {
					return "bloom"
				}
				return "field"
			}
		} else {
			for _, p := range q.Preds {
				if reason := pruneFileForPred(fi, q.FlowID, fieldStats, p, defs, kr); reason != "" {
					return reason
				}
			}
		}
	}

	// 4. Payload trigram Bloom pruning (when len(Contains) >= 3 on unencrypted indexed stage).
	if fi.EncKeyID == 0 && len(payloadPreds) > 0 {
		allStages := msglog.AllStages()
		triByStage := make(map[string]msglog.TrigramStats, len(fi.Trigrams))
		for _, ts := range fi.Trigrams {
			triByStage[ts.Stage] = ts
		}
		for _, pp := range payloadPreds {
			if len(pp.Contains) < 3 {
				continue
			}
			st := normalizeStage(pp.Stage)
			need := make(map[uint64]struct{})
			msglog.ExtractTrigramHashes([]byte(pp.Contains), need)
			bloomMatches := func(ts msglog.TrigramStats) bool {
				if ts.Bloom == nil {
					return true
				}
				bl, err := msglog.UnmarshalBloom(ts.Bloom)
				if err != nil {
					return true
				}
				for h := range need {
					if !bl.MightContainHash(h) {
						return false
					}
				}
				return true
			}
			if st == stageAll {
				allPresentAndRejected := len(allStages) > 0
				for _, sn := range allStages {
					ts, ok := triByStage[sn]
					if !ok || ts.Bloom == nil || bloomMatches(ts) {
						allPresentAndRejected = false
						break
					}
				}
				if allPresentAndRejected {
					return "trigram"
				}
			} else if ts, ok := triByStage[st]; ok && ts.Bloom != nil {
				if !bloomMatches(ts) {
					return "trigram"
				}
			}
		}
	}
	return ""
}

func (s *Searcher) decryptErrorTrace(flowID, fileID string, mid int64, nid, raw string) string {
	if !strings.HasPrefix(raw, "JCEMSG02:") {
		return raw
	}
	if s.kr != nil {
		if dec, dErr := msglog.DecryptTextColumn(s.kr, flowID, fileID, "error_trace", mid, nid, raw); dErr == nil {
			return dec
		}
	}
	return "encrypted error trace unavailable"
}

func (s *Searcher) scanParquetFile(
	ctx context.Context,
	fi msglog.FileInfo,
	q Query,
	cp cursorPos,
	hasCursor bool,
	fieldDefs map[string]msglog.FieldDef,
	tombstones map[int64]map[string]struct{},
	attachedIDs map[int64]struct{},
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
	hasCol := func(name string) bool {
		return len(sc.HasColumns) == 0 || sc.HasColumns[name]
	}

	payloadPreds := effectivePayloadPreds(q)
	canPushOrder := q.SortBy == "" || q.SortBy == "ts_ns" || q.SortBy == "message_id"
	enableTopK := q.SkipCount && canPushOrder && len(payloadPreds) == 0 && q.Limit > 0
	topKTarget := q.Limit + 1

	// Rewrite encrypted predicates once per file rather than per row.
	preds := q.Preds
	if fi.EncKeyID != 0 && s.kr != nil && len(preds) > 0 {
		preds = rewriteEncryptedPreds(preds, q.FlowID, fieldDefs, s.kr)
	}

	// Build Phase A (filter-only) column set and Phase B (display-only) column set.
	filterSet := map[string]bool{
		"message_id": true,
		"ts_ns":      true,
		"node_id":    true,
	}
	if q.MinOriginalMessageID != nil || q.MaxOriginalMessageID != nil {
		filterSet["original_message_id"] = true
	}
	if q.MinSendAttempts != nil || q.MaxSendAttempts != nil {
		filterSet["send_attempts"] = true
	}
	if len(q.Status) > 0 || q.HasError {
		filterSet["status"] = true
	}
	if q.HasError && hasCol("error_trace") {
		filterSet["error_trace"] = true
	}
	if len(q.Connector) > 0 {
		filterSet["node_name"] = true
	}
	needNodeSeqFilter := enableTopK && !q.GroupByMessage && hasCursor
	if needNodeSeqFilter {
		filterSet["node_seq"] = true
	}
	if len(q.MessageType) > 0 {
		filterSet["message_type"] = true
	}
	scFieldSet := make(map[string]msglog.FieldDef, len(sc.Fields))
	for _, f := range sc.Fields {
		scFieldSet[f.Name] = f
	}
	for _, p := range preds {
		if strings.EqualFold(p.Field, "message_type") {
			filterSet["message_type"] = true
		} else if _, ok := scFieldSet[p.Field]; ok {
			filterSet[p.Field] = true
		}
	}

	filterCols := make([]string, 0, len(filterSet))
	for col := range filterSet {
		filterCols = append(filterCols, col)
	}

	allEnvelope := []string{
		"message_id", "original_message_id", "node_seq", "node_id", "node_kind", "node_name",
		"ts_ns", "completed_ts_ns", "status", "message_type",
	}
	if hasCol("send_attempts") {
		allEnvelope = append(allEnvelope, "send_attempts")
	}
	if hasCol("error_trace") {
		allEnvelope = append(allEnvelope, "error_trace")
	}
	var displayCols []string
	for _, col := range allEnvelope {
		if !filterSet[col] {
			displayCols = append(displayCols, col)
		}
	}
	for _, f := range sc.Fields {
		if !filterSet[f.Name] {
			displayCols = append(displayCols, f.Name)
		}
	}

	// Order row groups to match requested sort direction for early termination.
	rgs := fh.RowGroups()
	if q.SortBy == "message_id" {
		slices.SortFunc(rgs, func(a, b msglog.RowGroupInfo) int {
			if a.HasMsgBounds && b.HasMsgBounds {
				if q.Direction == DirDesc {
					return cmp.Compare(b.MaxMessageID, a.MaxMessageID)
				}
				return cmp.Compare(a.MinMessageID, b.MinMessageID)
			}
			if q.Direction == DirDesc {
				return cmp.Compare(b.Index, a.Index)
			}
			return cmp.Compare(a.Index, b.Index)
		})
	} else if canPushOrder {
		slices.SortFunc(rgs, func(a, b msglog.RowGroupInfo) int {
			if a.HasTsBounds && b.HasTsBounds {
				if q.Direction == DirDesc {
					return cmp.Compare(b.MaxTs, a.MaxTs)
				}
				return cmp.Compare(a.MinTs, b.MinTs)
			}
			if q.Direction == DirDesc {
				return cmp.Compare(b.Index, a.Index)
			}
			return cmp.Compare(a.Index, b.Index)
		})
	}

	var hits []Hit
	truncated := false

	// Helper to check whether accumulated hits already satisfy top-K strictly ahead of nextRG.
	reachedRGWatermark := func(nextRG msglog.RowGroupInfo) bool {
		if !enableTopK {
			return false
		}
		if q.SortBy == "message_id" {
			if !nextRG.HasMsgBounds {
				return false
			}
			if q.GroupByMessage {
				seen := make(map[int64]struct{}, len(hits))
				ahead := 0
				for _, h := range hits {
					if _, dup := seen[h.MessageID]; dup {
						continue
					}
					seen[h.MessageID] = struct{}{}
					if (q.Direction == DirDesc && h.MessageID > nextRG.MaxMessageID) ||
						(q.Direction == DirAsc && h.MessageID < nextRG.MinMessageID) {
						ahead++
						if ahead >= topKTarget {
							return true
						}
					}
				}
				return false
			}
			ahead := 0
			for _, h := range hits {
				if (q.Direction == DirDesc && h.MessageID > nextRG.MaxMessageID) ||
					(q.Direction == DirAsc && h.MessageID < nextRG.MinMessageID) {
					ahead++
					if ahead >= topKTarget {
						return true
					}
				}
			}
			return false
		}
		if !nextRG.HasTsBounds {
			return false
		}
		if q.GroupByMessage {
			minTs := make(map[int64]int64, len(hits))
			for _, h := range hits {
				if prev, ok := minTs[h.MessageID]; !ok || h.TsNs < prev {
					minTs[h.MessageID] = h.TsNs
				}
			}
			ahead := 0
			for _, ts := range minTs {
				if (q.Direction == DirDesc && ts > nextRG.MaxTs) ||
					(q.Direction == DirAsc && ts < nextRG.MinTs) {
					ahead++
					if ahead >= topKTarget {
						return true
					}
				}
			}
			return false
		}
		ahead := 0
		for _, h := range hits {
			if (q.Direction == DirDesc && h.TsNs > nextRG.MaxTs) ||
				(q.Direction == DirAsc && h.TsNs < nextRG.MinTs) {
				ahead++
				if ahead >= topKTarget {
					return true
				}
			}
		}
		return false
	}

	var predFieldList []msglog.FieldDef
	for _, f := range sc.Fields {
		if filterSet[f.Name] {
			predFieldList = append(predFieldList, f)
		}
	}

	for _, rg := range rgs {
		if ctx.Err() != nil {
			truncated = true
			break
		}
		if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
			truncated = true
			break
		}

		// Footer-based row-group pruning (time, message ID range, and cursor bound).
		if rg.HasTsBounds {
			if q.From > 0 && rg.MaxTs < q.From {
				continue
			}
			if q.To > 0 && rg.MinTs >= q.To {
				continue
			}
		}
		if rg.HasMsgBounds {
			if q.MinMessageID != nil && rg.MaxMessageID < *q.MinMessageID {
				continue
			}
			if q.MaxMessageID != nil && rg.MinMessageID > *q.MaxMessageID {
				continue
			}
		}
		if q.SkipCount && hasCursor && canPushOrder {
			if q.SortBy == "message_id" && rg.HasMsgBounds {
				if q.GroupByMessage {
					if q.Direction == DirDesc && rg.MinMessageID >= cp.MessageID {
						continue
					}
					if q.Direction == DirAsc && rg.MaxMessageID <= cp.MessageID {
						continue
					}
				} else {
					if q.Direction == DirDesc && rg.MinMessageID > cp.MessageID {
						continue
					}
					if q.Direction == DirAsc && rg.MaxMessageID < cp.MessageID {
						continue
					}
				}
			} else if q.SortBy != "message_id" && rg.HasTsBounds {
				// Use strict > / < so rows tied on cp.TsNs with differing message_id are never skipped.
				if q.Direction == DirDesc && rg.MinTs > cp.TsNs {
					continue
				}
				if q.Direction == DirAsc && rg.MaxTs < cp.TsNs {
					continue
				}
			}
		}
		if reachedRGWatermark(rg) {
			break
		}

		stats.RowGroupsRead++
		fCols, nRows, err := fh.ReadColumnar(ctx, rg.Index, filterCols)
		if err != nil {
			if ctx.Err() != nil {
				truncated = true
				break
			}
			return nil, false, err
		}

		midCol := fCols["message_id"]
		tsCol := fCols["ts_ns"]
		nidCol := fCols["node_id"]
		origCol := fCols["original_message_id"]
		attCol := fCols["send_attempts"]
		stCol := fCols["status"]
		errCol := fCols["error_trace"]
		nNameCol := fCols["node_name"]
		mTypeCol := fCols["message_type"]
		nSeqCol := fCols["node_seq"]

		// Phase A: filter over flat columnar slices with minimal allocations.
		var candidateIndices []int
		errTraceCache := make(map[int]string)
		for rIdx := 0; rIdx < nRows; rIdx++ {
			if ctx.Err() != nil {
				truncated = true
				break
			}
			mid := midCol.I[rIdx]
			nid := nidCol.S[rIdx]
			if msglog.IsTombstoned(tombstones, mid, nid) {
				continue
			}
			if attachedIDs != nil {
				if _, ok := attachedIDs[mid]; !ok {
					continue
				}
			}
			if q.MinMessageID != nil && mid < *q.MinMessageID {
				continue
			}
			if q.MaxMessageID != nil && mid > *q.MaxMessageID {
				continue
			}
			tsNs := tsCol.I[rIdx]
			if q.From > 0 && tsNs < q.From {
				continue
			}
			if q.To > 0 && tsNs >= q.To {
				continue
			}
			if q.SkipCount && hasCursor && canPushOrder {
				if q.SortBy == "message_id" {
					if q.GroupByMessage {
						if (q.Direction == DirDesc && mid >= cp.MessageID) || (q.Direction == DirAsc && mid <= cp.MessageID) {
							continue
						}
					} else {
						var nseq int32
						if nSeqCol != nil {
							nseq = int32(nSeqCol.I[rIdx]) // #nosec G115 -- parquet column stores int32 node_seq
						}
						d := cmp.Or(cmp.Compare(mid, cp.MessageID), cmp.Compare(nseq, cp.NodeSeq))
						if (q.Direction == DirDesc && d >= 0) || (q.Direction == DirAsc && d <= 0) {
							continue
						}
					}
				} else {
					if q.GroupByMessage {
						d := cmp.Or(cmp.Compare(tsNs, cp.TsNs), cmp.Compare(mid, cp.MessageID))
						if (q.Direction == DirDesc && d >= 0) || (q.Direction == DirAsc && d <= 0) {
							continue
						}
					} else {
						if (q.Direction == DirDesc && tsNs > cp.TsNs) || (q.Direction == DirAsc && tsNs < cp.TsNs) {
							continue
						}
					}
				}
			}
			if q.MinOriginalMessageID != nil || q.MaxOriginalMessageID != nil {
				isNull := origCol == nil || (origCol.HasNull && origCol.Null[rIdx])
				if q.MinOriginalMessageID != nil && (isNull || origCol.I[rIdx] < *q.MinOriginalMessageID) {
					continue
				}
				if q.MaxOriginalMessageID != nil && (isNull || origCol.I[rIdx] > *q.MaxOriginalMessageID) {
					continue
				}
			}
			if q.MinSendAttempts != nil || q.MaxSendAttempts != nil {
				var sendAtt int32
				if attCol != nil {
					sendAtt = int32(attCol.I[rIdx]) // #nosec G115 -- parquet column stores int32 send_attempts
				}
				if q.MinSendAttempts != nil && sendAtt < *q.MinSendAttempts {
					continue
				}
				if q.MaxSendAttempts != nil && sendAtt > *q.MaxSendAttempts {
					continue
				}
			}
			if len(q.Status) > 0 {
				var st string
				if stCol != nil {
					st = stCol.S[rIdx]
				}
				if !containsIgnoreCase(q.Status, st) {
					continue
				}
			}
			if q.HasError {
				var st string
				if stCol != nil {
					st = stCol.S[rIdx]
				}
				errTrace := ""
				if errCol != nil && (!errCol.HasNull || !errCol.Null[rIdx]) {
					errTrace = s.decryptErrorTrace(q.FlowID, fi.FileID, mid, nid, errCol.S[rIdx])
					errTraceCache[rIdx] = errTrace
				}
				if !strings.EqualFold(st, "ERROR") && errTrace == "" {
					continue
				}
			}
			if len(q.Connector) > 0 {
				var nName string
				if nNameCol != nil {
					nName = nNameCol.S[rIdx]
				}
				if !containsExact(q.Connector, nid) && !containsExact(q.Connector, nName) {
					continue
				}
			}
			mType := ""
			if mTypeCol != nil && (!mTypeCol.HasNull || !mTypeCol.Null[rIdx]) {
				mType = mTypeCol.S[rIdx]
			}
			if len(q.MessageType) > 0 && !containsExact(q.MessageType, mType) {
				continue
			}
			if len(preds) > 0 {
				predMeta := make(map[string]msglog.Value, len(predFieldList))
				for _, f := range predFieldList {
					if cd := fCols[f.Name]; cd != nil {
						v := cd.ValueAt(rIdx, f.Type)
						if !v.Null {
							predMeta[f.Name] = v
						}
					}
				}
				if !matchPredsForRow(preds, q.PredLogic, predMeta, mType, fieldDefs) {
					continue
				}
			}
			stats.RowsMatchedMeta++
			candidateIndices = append(candidateIndices, rIdx)
		}

		if len(candidateIndices) == 0 {
			continue
		}

		// In-row-group top-K trim before materializing display columns.
		if enableTopK {
			if q.GroupByMessage {
				type msgKey struct {
					mid   int64
					minTs int64
				}
				byMsg := make(map[int64]msgKey)
				for _, rIdx := range candidateIndices {
					mid := midCol.I[rIdx]
					ts := tsCol.I[rIdx]
					if prev, ok := byMsg[mid]; !ok {
						byMsg[mid] = msgKey{mid: mid, minTs: ts}
					} else if ts < prev.minTs {
						prev.minTs = ts
						byMsg[mid] = prev
					}
				}
				if len(byMsg) > topKTarget {
					keys := make([]msgKey, 0, len(byMsg))
					for _, k := range byMsg {
						keys = append(keys, k)
					}
					slices.SortFunc(keys, func(a, b msgKey) int {
						var d int
						if q.SortBy == "message_id" {
							d = cmp.Compare(a.mid, b.mid)
						} else {
							d = cmp.Or(cmp.Compare(a.minTs, b.minTs), cmp.Compare(a.mid, b.mid))
						}
						if q.Direction == DirDesc {
							return -d
						}
						return d
					})
					keep := make(map[int64]struct{}, topKTarget)
					for _, k := range keys[:topKTarget] {
						keep[k.mid] = struct{}{}
					}
					trimmed := candidateIndices[:0]
					for _, rIdx := range candidateIndices {
						if _, ok := keep[midCol.I[rIdx]]; ok {
							trimmed = append(trimmed, rIdx)
						}
					}
					candidateIndices = trimmed
				}
			} else if len(candidateIndices) > topKTarget {
				slices.SortFunc(candidateIndices, func(a, b int) int {
					var d int
					if q.SortBy == "message_id" {
						d = cmp.Compare(midCol.I[a], midCol.I[b])
					} else {
						d = cmp.Or(cmp.Compare(tsCol.I[a], tsCol.I[b]), cmp.Compare(midCol.I[a], midCol.I[b]))
					}
					if q.Direction == DirDesc {
						return -d
					}
					return d
				})
				candidateIndices = candidateIndices[:topKTarget]
				slices.Sort(candidateIndices)
			}
		}

		// Phase B: fetch remaining display columns ONLY for winning candidateIndices.
		dCols, err := fh.ReadColumnarAt(ctx, rg.Index, displayCols, candidateIndices)
		if err != nil {
			if ctx.Err() != nil {
				truncated = true
				break
			}
			return nil, false, err
		}

		pickCol := func(name string) (*msglog.ColumnData, bool) {
			if cd, ok := dCols[name]; ok {
				return cd, false
			}
			return fCols[name], true
		}

		origD, origFromF := pickCol("original_message_id")
		nSeqD, nSeqFromF := pickCol("node_seq")
		nKindD, nKindFromF := pickCol("node_kind")
		nNameD, nNameFromF := pickCol("node_name")
		compD, compFromF := pickCol("completed_ts_ns")
		stD, stFromF := pickCol("status")
		mTypeD, mTypeFromF := pickCol("message_type")
		attD, attFromF := pickCol("send_attempts")
		errD, errFromF := pickCol("error_trace")

		colIdx := func(fromF bool, i, rIdx int) int {
			if fromF {
				return rIdx
			}
			return i
		}

		candidateRows := make([]Hit, len(candidateIndices))
		for i, rIdx := range candidateIndices {
			mid := midCol.I[rIdx]
			nid := nidCol.S[rIdx]
			tsNs := tsCol.I[rIdx]

			var origID int64
			if origD != nil {
				idx := colIdx(origFromF, i, rIdx)
				if !origD.HasNull || !origD.Null[idx] {
					origID = origD.I[idx]
				}
			}
			var nSeq int32
			if nSeqD != nil {
				nSeq = int32(nSeqD.I[colIdx(nSeqFromF, i, rIdx)]) // #nosec G115 -- parquet column stores int32 node_seq
			}
			var nKind string
			if nKindD != nil {
				nKind = nKindD.S[colIdx(nKindFromF, i, rIdx)]
			}
			var nName string
			if nNameD != nil {
				nName = nNameD.S[colIdx(nNameFromF, i, rIdx)]
			}
			var compNs int64
			if compD != nil {
				compNs = compD.I[colIdx(compFromF, i, rIdx)]
			}
			var st string
			if stD != nil {
				st = stD.S[colIdx(stFromF, i, rIdx)]
			}
			var mType string
			if mTypeD != nil {
				idx := colIdx(mTypeFromF, i, rIdx)
				if !mTypeD.HasNull || !mTypeD.Null[idx] {
					mType = mTypeD.S[idx]
				}
			}
			var sendAtt int32
			if attD != nil {
				sendAtt = int32(attD.I[colIdx(attFromF, i, rIdx)]) // #nosec G115 -- parquet column stores int32 send_attempts
			}
			errTrace := errTraceCache[rIdx]
			if errTrace == "" && errD != nil {
				idx := colIdx(errFromF, i, rIdx)
				if !errD.HasNull || !errD.Null[idx] {
					errTrace = s.decryptErrorTrace(q.FlowID, fi.FileID, mid, nid, errD.S[idx])
				}
			}

			metaMap := make(map[string]msglog.Value, len(sc.Fields))
			for _, f := range sc.Fields {
				cd, fromF := pickCol(f.Name)
				if cd == nil {
					continue
				}
				v := cd.ValueAt(colIdx(fromF, i, rIdx), f.Type)
				if !v.Null {
					metaMap[f.Name] = v
				}
			}

			candidateRows[i] = Hit{
				FlowID:            q.FlowID,
				MessageID:         mid,
				OriginalMessageID: origID,
				NodeSeq:           nSeq,
				NodeID:            nid,
				NodeKind:          nKind,
				NodeName:          nName,
				TsNs:              tsNs,
				CompletedTsNs:     compNs,
				Status:            st,
				MessageType:       mType,
				SendAttempts:      sendAtt,
				ErrorText:         summaryErrorText("", errTrace),
				AckCode:           extractAckCodeFromText(errTrace),
				HasAttachment:     attachedIDs != nil,
				Source:            "archive",
				Meta:              metaMap,
			}
		}

		// Late materialization cache per row group so each stage is read, decrypted, and accounted once.
		stageCache := make(map[string]map[int][]byte)
		loadStageForRows := func(stName string, rowIndices []int, hitsByIdx map[int]Hit) error {
			cached := stageCache[stName]
			if cached == nil {
				cached = make(map[int][]byte)
				stageCache[stName] = cached
			}
			var toRead []int
			for _, rIdx := range rowIndices {
				if _, ok := cached[rIdx]; !ok {
					toRead = append(toRead, rIdx)
				}
			}
			if len(toRead) == 0 {
				return nil
			}
			rawCol, err := fh.ReadPayload(ctx, rg.Index, stName, toRead)
			if err != nil {
				return err
			}
			for j, raw := range rawCol {
				if ctx.Err() != nil {
					truncated = true
					return nil
				}
				if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
					truncated = true
					return nil
				}
				rIdx := toRead[j]
				if raw == nil {
					cached[rIdx] = nil
					continue
				}
				if fi.EncKeyID != 0 {
					h := hitsByIdx[rIdx]
					dec, err := msglog.DecryptPayload(s.kr, q.FlowID, fi.FileID, stName, h.MessageID, h.NodeID, raw)
					if errors.Is(err, msglog.ErrKeyUnavailable) {
						stats.UndecryptableRows++
						cached[rIdx] = nil
						continue
					}
					if err != nil {
						return err
					}
					raw = dec
				}
				stats.PayloadBytesDecompressed += int64(len(raw))
				cached[rIdx] = raw
			}
			return nil
		}

		hitsByIdx := make(map[int]Hit, len(candidateIndices))
		for i, rIdx := range candidateIndices {
			hitsByIdx[rIdx] = candidateRows[i]
		}

		for i := range payloadPreds {
			if len(candidateIndices) == 0 || truncated {
				break
			}
			pp := &payloadPreds[i]
			stFilter := normalizeStage(pp.Stage)
			matchedFlags := make([]bool, len(candidateIndices))
			stagesToScan := []string{stFilter}
			if stFilter == stageAll {
				stagesToScan = msglog.AllStages()
			}
			for _, stName := range stagesToScan {
				if ctx.Err() != nil {
					truncated = true
					break
				}
				if q.Budget.MaxPayloadBytes > 0 && stats.PayloadBytesDecompressed >= q.Budget.MaxPayloadBytes {
					truncated = true
					break
				}
				var checkIdx []int
				for ci, rIdx := range candidateIndices {
					if !matchedFlags[ci] {
						checkIdx = append(checkIdx, rIdx)
					}
				}
				if len(checkIdx) == 0 {
					break
				}
				if err := loadStageForRows(stName, checkIdx, hitsByIdx); err != nil {
					if ctx.Err() != nil {
						truncated = true
						break
					}
					return nil, false, err
				}
				cached := stageCache[stName]
				for ci, rIdx := range candidateIndices {
					if matchedFlags[ci] {
						continue
					}
					raw, ok := cached[rIdx]
					if !ok || raw == nil {
						continue
					}
					if matchPayloadBytes(raw, pp) {
						matchedFlags[ci] = true
					}
				}
				if truncated {
					break
				}
			}
			var keptIdx []int
			var keptHits []Hit
			for ci, ok := range matchedFlags {
				if ok {
					keptIdx = append(keptIdx, candidateIndices[ci])
					keptHits = append(keptHits, candidateRows[ci])
				}
			}
			candidateIndices = keptIdx
			candidateRows = keptHits
		}
		if len(payloadPreds) > 0 && len(candidateIndices) > 0 {
			stats.RowsMatchedPayload += len(candidateIndices)
		}

		if len(candidateIndices) > 0 && len(wantStages) > 0 && !truncated {
			for _, stName := range wantStages {
				if ctx.Err() != nil {
					truncated = true
					break
				}
				if err := loadStageForRows(stName, candidateIndices, hitsByIdx); err != nil {
					if ctx.Err() != nil {
						truncated = true
						break
					}
					return nil, false, err
				}
				cached := stageCache[stName]
				for ci, rIdx := range candidateIndices {
					raw := cached[rIdx]
					if raw == nil {
						continue
					}
					if candidateRows[ci].Payloads == nil {
						candidateRows[ci].Payloads = make(map[string]string)
					}
					candidateRows[ci].Payloads[stName] = string(raw)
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

func pruneFileForPred(fi msglog.FileInfo, flowID string, fieldStats map[string]msglog.FieldStats, p Pred, defs map[string]msglog.FieldDef, kr *secrets.KeyRing) string {
	fs, ok := fieldStats[p.Field]
	if !ok {
		// Older archive files may omit catalog stats for virtual message_type; avoid false pruning.
		if p.Field == "message_type" {
			return ""
		}
		// Column was never in this file -> every row in this file has NULL for p.Field!
		if p.Op != OpIsNull {
			return "field"
		}
		return ""
	}
	fd := defs[p.Field]
	ciQuery := fd.CaseInsens || p.IgnoreCase
	if p.Op == OpIsNull {
		if fs.NullCount == 0 {
			return "field"
		}
		return ""
	}
	// Any non-IsNull predicate cannot match a file where all rows are null.
	if int64(fi.Rows) > 0 && fs.NullCount >= int64(fi.Rows) {
		return "field"
	}
	if p.Op == OpNotNull {
		return ""
	}

	// When a query asks for case-insensitive matching against a case-sensitive column,
	// skip case-sensitive min/max and Bloom pruning so matching rows are never falsely pruned.
	if p.IgnoreCase && !fd.CaseInsens {
		return ""
	}

	// When metadata was HMAC-encrypted, only equality Bloom pruning on HMAC tokens is valid.
	if fi.EncKeyID != 0 && fd.Sensitive && (p.Op == OpEq || p.Op == OpIn) && fs.Bloom != nil && kr != nil {
		if bl, err := msglog.UnmarshalBloom(fs.Bloom); err == nil {
			any := false
			for _, v := range p.Values {
				if v.Null {
					continue
				}
				if norm, ok := msglog.NormalizeFieldValue(v, fd.CaseInsens); ok {
					if tok, _, err := msglog.HMACMetadata(kr, flowID, p.Field, norm); err == nil && bl.MightContain([]byte(tok)) {
						any = true
						break
					}
				}
			}
			if !any {
				return "bloom"
			}
		}
		return ""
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
		if len(fs.MinS) > 0 && len(fs.MaxS) > 0 && !fd.Sensitive && !ciQuery {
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
				if v.Null {
					continue
				}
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
	return ""
}

func normalizeAndCoercePreds(preds []Pred, defs map[string]msglog.FieldDef) ([]Pred, error) {
	if len(preds) == 0 {
		return nil, nil
	}
	out := make([]Pred, 0, len(preds))
	for _, p := range preds {
		field := strings.TrimSpace(p.Field)
		if field == "" {
			return nil, errs.New(errs.KindValidation, "invalid_pred_field", "metadata predicate field must not be empty")
		}
		op, ok := normalizeOp(p.Op)
		if !ok {
			return nil, errs.New(errs.KindValidation, "invalid_pred_op", "unknown metadata predicate operator: "+string(p.Op))
		}
		np := Pred{Field: field, Op: op, IgnoreCase: p.IgnoreCase}
		if op == OpIsNull || op == OpNotNull {
			out = append(out, np)
			continue
		}
		targetType := msglog.FieldString
		if fd, exists := defs[field]; exists && fd.Type != "" {
			targetType = fd.Type
		}
		vals := make([]msglog.Value, 0, len(p.Values))
		for _, v := range p.Values {
			if v.Null {
				vals = append(vals, msglog.Value{Type: targetType, Null: true})
				continue
			}
			switch {
			case v.Type == targetType:
				vals = append(vals, v)
			case v.Type == msglog.FieldString || v.Type == "":
				cv, valid := msglog.CoerceValue(v.S, targetType)
				if !valid {
					return nil, errs.New(errs.KindValidation, "invalid_pred_value", "invalid value for metadata field "+field)
				}
				vals = append(vals, cv)
			case targetType == msglog.FieldString:
				vals = append(vals, msglog.Value{Type: msglog.FieldString, S: msglog.FormatValueString(v)})
			case targetType == msglog.FieldDouble && v.Type == msglog.FieldInt:
				vals = append(vals, msglog.Value{Type: msglog.FieldDouble, F: float64(v.I)})
			default:
				cv, valid := msglog.CoerceValue(msglog.FormatValueString(v), targetType)
				if !valid {
					return nil, errs.New(errs.KindValidation, "invalid_pred_value", "invalid value for metadata field "+field)
				}
				vals = append(vals, cv)
			}
		}
		np.Values = vals
		out = append(out, np)
	}
	return out, nil
}

func (s *Searcher) listAvailableMetadataKeys(ctx context.Context, flowID string, schema msglog.Schema) []string {
	keySet := make(map[string]struct{}, len(schema.Fields))
	for _, f := range schema.Fields {
		if name := strings.TrimSpace(f.Name); name != "" {
			keySet[name] = struct{}{}
		}
	}
	if s.db != nil && s.db.Reader() != nil {
		// Recursive CTE index skip-scan over idx_live_metadata_search (O(K log N) instead of full scan).
		const skipScanSQL = `
			WITH RECURSIVE distinct_cols(col_name) AS (
				SELECT MIN(col_name) FROM live_metadata WHERE flow_id = ?
				UNION ALL
				SELECT (
					SELECT MIN(col_name) FROM live_metadata
					WHERE flow_id = ? AND col_name > distinct_cols.col_name
				)
				FROM distinct_cols
				WHERE distinct_cols.col_name IS NOT NULL
			)
			SELECT col_name FROM distinct_cols WHERE col_name IS NOT NULL`
		rows, err := s.db.Reader().QueryContext(ctx, skipScanSQL, flowID, flowID)
		if err != nil {
			rows, err = s.db.Reader().QueryContext(ctx, `SELECT DISTINCT col_name FROM live_metadata WHERE flow_id=?`, flowID)
		}
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var k string
				if err := rows.Scan(&k); err == nil {
					if name := strings.TrimSpace(k); name != "" {
						keySet[name] = struct{}{}
					}
				}
			}
		}
	}
	if len(keySet) == 0 {
		return nil
	}
	out := make([]string, 0, len(keySet))
	for k := range keySet {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func matchPreds(preds []Pred, meta map[string]msglog.Value, defs map[string]msglog.FieldDef) bool {
	return matchPredsWithLogic(preds, PredLogicAnd, meta, defs)
}

func matchPredsWithLogic(preds []Pred, logic PredLogic, meta map[string]msglog.Value, defs map[string]msglog.FieldDef) bool {
	return matchPredsForRow(preds, logic, meta, "", defs)
}

func matchPredsForRow(preds []Pred, logic PredLogic, meta map[string]msglog.Value, messageType string, defs map[string]msglog.FieldDef) bool {
	if len(preds) == 0 {
		return true
	}
	if logic == PredLogicOr {
		for _, p := range preds {
			if matchSinglePredForRow(p, meta, messageType, defs) {
				return true
			}
		}
		return false
	}
	for _, p := range preds {
		if !matchSinglePredForRow(p, meta, messageType, defs) {
			return false
		}
	}
	return true
}

func matchSinglePred(p Pred, meta map[string]msglog.Value, defs map[string]msglog.FieldDef) bool {
	return matchSinglePredForRow(p, meta, "", defs)
}

func matchSinglePredForRow(p Pred, meta map[string]msglog.Value, messageType string, defs map[string]msglog.FieldDef) bool {
	var v msglog.Value
	var ok bool
	if p.Field == "message_type" {
		if existing, exists := meta[p.Field]; exists && !existing.Null {
			v, ok = existing, true
		} else if messageType != "" {
			v, ok = msglog.Value{Type: msglog.FieldString, S: messageType}, true
		} else {
			ok = false
		}
	} else {
		v, ok = meta[p.Field]
	}
	isNull := !ok || v.Null
	if p.Op == OpIsNull {
		return isNull
	}
	if p.Op == OpNotNull {
		return !isNull
	}
	if isNull {
		return false
	}
	ci := defs[p.Field].CaseInsens || p.IgnoreCase
	return matchValue(v, p, ci)
}

func matchValue(v msglog.Value, p Pred, ci bool) bool {
	switch p.Op {
	case OpEq:
		return len(p.Values) > 0 && !p.Values[0].Null && compareValues(v, p.Values[0], ci) == 0
	case OpIn:
		for _, tgt := range p.Values {
			if tgt.Null {
				continue
			}
			if compareValues(v, tgt, ci) == 0 {
				return true
			}
		}
		return false
	case OpLt:
		return len(p.Values) > 0 && !p.Values[0].Null && compareValues(v, p.Values[0], ci) < 0
	case OpLe:
		return len(p.Values) > 0 && !p.Values[0].Null && compareValues(v, p.Values[0], ci) <= 0
	case OpGt:
		return len(p.Values) > 0 && !p.Values[0].Null && compareValues(v, p.Values[0], ci) > 0
	case OpGe:
		return len(p.Values) > 0 && !p.Values[0].Null && compareValues(v, p.Values[0], ci) >= 0
	case OpBetween:
		return len(p.Values) >= 2 && !p.Values[0].Null && !p.Values[1].Null && compareValues(v, p.Values[0], ci) >= 0 && compareValues(v, p.Values[1], ci) <= 0
	case OpPrefix:
		if len(p.Values) == 0 || p.Values[0].Null || v.Type != msglog.FieldString {
			return false
		}
		a, b := v.S, p.Values[0].S
		if ci {
			a, b = strings.ToLower(a), strings.ToLower(b)
		}
		return strings.HasPrefix(a, b)
	case OpContains:
		if len(p.Values) == 0 || p.Values[0].Null || v.Type != msglog.FieldString {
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
		if p.Values[0].Null {
			return false
		}
		return v0 < minI || v0 > maxI
	case OpIn:
		for _, v := range p.Values {
			if v.Null {
				continue
			}
			if v.I >= minI && v.I <= maxI {
				return false
			}
		}
		return true
	case OpLt:
		if p.Values[0].Null {
			return false
		}
		return minI >= v0
	case OpLe:
		if p.Values[0].Null {
			return false
		}
		return minI > v0
	case OpGt:
		if p.Values[0].Null {
			return false
		}
		return maxI <= v0
	case OpGe:
		if p.Values[0].Null {
			return false
		}
		return maxI < v0
	case OpBetween:
		if len(p.Values) < 2 || p.Values[0].Null || p.Values[1].Null {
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
		if p.Values[0].Null {
			return false
		}
		return v0 < minF || v0 > maxF
	case OpIn:
		for _, v := range p.Values {
			if v.Null {
				continue
			}
			if v.F >= minF && v.F <= maxF {
				return false
			}
		}
		return true
	case OpLt:
		if p.Values[0].Null {
			return false
		}
		return minF >= v0
	case OpLe:
		if p.Values[0].Null {
			return false
		}
		return minF > v0
	case OpGt:
		if p.Values[0].Null {
			return false
		}
		return maxF <= v0
	case OpGe:
		if p.Values[0].Null {
			return false
		}
		return maxF < v0
	case OpBetween:
		if len(p.Values) < 2 || p.Values[0].Null || p.Values[1].Null {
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
		if p.Values[0].Null {
			return false
		}
		return v0 < minS || v0 > maxS
	case OpIn:
		for _, v := range p.Values {
			if v.Null {
				continue
			}
			if v.S >= minS && v.S <= maxS {
				return false
			}
		}
		return true
	case OpLt:
		if p.Values[0].Null {
			return false
		}
		return minS >= v0
	case OpLe:
		if p.Values[0].Null {
			return false
		}
		return minS > v0
	case OpGt:
		if p.Values[0].Null {
			return false
		}
		return maxS <= v0
	case OpGe:
		if p.Values[0].Null {
			return false
		}
		return maxS < v0
	case OpBetween:
		if len(p.Values) < 2 || p.Values[0].Null || p.Values[1].Null {
			return false
		}
		return maxS < p.Values[0].S || minS > p.Values[1].S
	case OpPrefix:
		if p.Values[0].Null {
			return false
		}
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

const stageAll = "all"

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

func effectivePayloadPreds(q Query) []PayloadPred {
	var out []PayloadPred
	if q.Payload != nil && q.Payload.Contains != "" {
		out = append(out, *q.Payload)
	}
	for _, pp := range q.Payloads {
		if pp.Contains != "" {
			out = append(out, pp)
		}
	}
	return out
}

var ackCodeRe = regexp.MustCompile(`(?i)\b(?:MSA\|(AA|AE|AR|CA|CE|CR)\b|(?:ACK|NACK)\s*\(?(AA|AE|AR|CA|CE|CR)\)?\b)`)

func extractAckCodeFromText(text string) string {
	if text == "" {
		return ""
	}
	m := ackCodeRe.FindStringSubmatch(text)
	if len(m) < 3 {
		return ""
	}
	if m[1] != "" {
		return strings.ToUpper(m[1])
	}
	return strings.ToUpper(m[2])
}

func summaryErrorText(errText, errTrace string) string {
	src := strings.TrimSpace(errText)
	if src == "" {
		src = strings.TrimSpace(errTrace)
	}
	if src == "" {
		return ""
	}
	if idx := strings.IndexAny(src, "\r\n"); idx >= 0 {
		src = strings.TrimSpace(src[:idx])
	}
	if len(src) > 240 {
		return src[:240] + "…"
	}
	return src
}

func escapeLikePattern(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func (s *Searcher) loadAttachedMessageIDs(ctx context.Context, flowID string) (map[int64]struct{}, error) {
	prefix := flowID + "/"
	likePat := escapeLikePattern(prefix) + "%"
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT DISTINCT owner_id FROM blob_refs
		WHERE owner_kind = 'message' AND owner_id LIKE ? ESCAPE '\'`, likePat)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "query_attachments_failed", "query blob_refs for attachments", err)
	}
	defer rows.Close()
	out := make(map[int64]struct{})
	for rows.Next() {
		var ownerID string
		if err := rows.Scan(&ownerID); err != nil {
			return nil, err
		}
		rest := strings.TrimPrefix(ownerID, prefix)
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			rest = rest[:slash]
		}
		if mid, err := strconv.ParseInt(rest, 10, 64); err == nil && mid > 0 {
			out[mid] = struct{}{}
		}
	}
	return out, rows.Err()
}

func rewriteEncryptedPreds(preds []Pred, flowID string, defs map[string]msglog.FieldDef, kr *secrets.KeyRing) []Pred {
	out := make([]Pred, len(preds))
	copy(out, preds)
	for i, p := range out {
		fd := defs[p.Field]
		if !fd.Sensitive || (p.Op != OpEq && p.Op != OpIn) || (p.IgnoreCase && !fd.CaseInsens) {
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
