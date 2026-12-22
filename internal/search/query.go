// SPDX-License-Identifier: MPL-2.0

// Package search implements unified message search across the SQLite live store
// and archived Parquet files with catalog/stat/Bloom/trigram pruning,
// late-materialization payload filtering, tombstones, and cursor pagination.
package search

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/msglog"
)

// Op enumerates supported metadata predicate operators.
type Op string

const (
	OpEq       Op = "eq"
	OpIn       Op = "in"
	OpLt       Op = "lt"
	OpLe       Op = "le"
	OpGt       Op = "gt"
	OpGe       Op = "ge"
	OpBetween  Op = "between"
	OpPrefix   Op = "prefix"
	OpContains Op = "contains"
	OpIsNull   Op = "is_null"
	OpNotNull  Op = "not_null"
)

// Dir selects result ordering across (TsNs, MessageID, NodeSeq).
type Dir string

const (
	DirDesc Dir = "desc"
	DirAsc  Dir = "asc"
)

// Pred defines a single typed metadata filter predicate.
type Pred struct {
	Field  string         `json:"field"`
	Op     Op             `json:"op"`
	Values []msglog.Value `json:"values,omitempty"`
}

// PayloadPred filters rows by byte-substring match on a stored payload stage column.
type PayloadPred struct {
	Stage           string `json:"stage"`
	Contains        string `json:"contains"`
	CaseInsensitive bool   `json:"case_insensitive,omitempty"`
}

// Budget bounds resource consumption per search invocation.
type Budget struct {
	MaxPayloadBytes int64         `json:"max_payload_bytes,omitempty"`
	MaxFilesOpened  int           `json:"max_files_opened,omitempty"`
	Timeout         time.Duration `json:"timeout,omitempty"`
}

// Query specifies a unified live + Parquet search request.
type Query struct {
	FlowID      string       `json:"flow_id"`
	From        int64        `json:"from_ns,omitempty"` // inclusive
	To          int64        `json:"to_ns,omitempty"`   // exclusive (0 = unbounded)
	Status      []string     `json:"status,omitempty"`
	Connector   []string     `json:"connector,omitempty"`
	MessageType []string     `json:"message_type,omitempty"`
	Preds       []Pred       `json:"preds,omitempty"`
	Payload     *PayloadPred `json:"payload,omitempty"`
	Direction   Dir          `json:"direction,omitempty"`
	Limit       int          `json:"limit,omitempty"`
	Cursor      string       `json:"cursor,omitempty"`
	Project     []string     `json:"project,omitempty"`
	Budget      Budget       `json:"budget,omitempty"`
}

// Hit represents one matched row (live or archived).
type Hit struct {
	FlowID            string                  `json:"flow_id"`
	MessageID         int64                   `json:"message_id"`
	OriginalMessageID int64                   `json:"original_message_id,omitempty"`
	NodeSeq           int32                   `json:"node_seq"`
	NodeID            string                  `json:"node_id"`
	NodeKind          string                  `json:"node_kind"`
	NodeName          string                  `json:"node_name"`
	TsNs              int64                   `json:"ts_ns"`
	CompletedTsNs     int64                   `json:"completed_ts_ns"`
	Status            string                  `json:"status"`
	MessageType       string                  `json:"message_type,omitempty"`
	Source            string                  `json:"source"` // "live" | "archive"
	Meta              map[string]msglog.Value `json:"metadata,omitempty"`
	Payloads          map[string]string       `json:"payloads,omitempty"`
}

// Stats records execution metrics and catalog pruning counters for observability and tests.
type Stats struct {
	LiveRows                 int           `json:"live_rows"`
	FilesConsidered          int           `json:"files_considered"`
	FilesPrunedTime          int           `json:"files_pruned_time"`
	FilesPrunedStatus        int           `json:"files_pruned_status"`
	FilesPrunedField         int           `json:"files_pruned_field"`
	FilesPrunedBloom         int           `json:"files_pruned_bloom"`
	FilesPrunedTrigram       int           `json:"files_pruned_trigram"`
	FilesOpened              int           `json:"files_opened"`
	RowGroupsRead            int           `json:"row_groups_read"`
	RowGroupsSkipped         int           `json:"row_groups_skipped"`
	RowsMatchedMeta          int           `json:"rows_matched_meta"`
	RowsMatchedPayload       int           `json:"rows_matched_payload"`
	UndecryptableRows        int           `json:"undecryptable_rows,omitempty"`
	PayloadBytesDecompressed int64         `json:"payload_bytes_decompressed"`
	Elapsed                  time.Duration `json:"elapsed_ns"`
}

// Result holds matched rows, pagination cursor, budget truncation status, and pruning stats.
type Result struct {
	Rows       []Hit  `json:"rows"`
	NextCursor string `json:"next_cursor,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	Stats      Stats  `json:"stats"`
}

type cursorPos struct {
	TsNs      int64 `json:"t"`
	MessageID int64 `json:"m"`
	NodeSeq   int32 `json:"s"`
}

func encodeCursor(h Hit) string {
	b, _ := json.Marshal(cursorPos{TsNs: h.TsNs, MessageID: h.MessageID, NodeSeq: h.NodeSeq})
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(raw string) (cursorPos, bool, error) {
	if strings.TrimSpace(raw) == "" {
		return cursorPos{}, false, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return cursorPos{}, false, errs.New(errs.KindValidation, "invalid_cursor", "malformed search cursor")
	}
	var cp cursorPos
	if err := json.Unmarshal(b, &cp); err != nil {
		return cursorPos{}, false, errs.New(errs.KindValidation, "invalid_cursor", "corrupt search cursor payload")
	}
	return cp, true, nil
}
