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

// PredLogic selects how multiple metadata predicates are combined.
type PredLogic string

const (
	PredLogicAnd PredLogic = "and"
	PredLogicOr  PredLogic = "or"
)

func normalizeOp(op Op) (Op, bool) {
	switch Op(strings.ToLower(strings.TrimSpace(string(op)))) {
	case OpEq:
		return OpEq, true
	case OpIn:
		return OpIn, true
	case OpLt:
		return OpLt, true
	case OpLe, "lte":
		return OpLe, true
	case OpGt:
		return OpGt, true
	case OpGe, "gte":
		return OpGe, true
	case OpBetween:
		return OpBetween, true
	case OpPrefix:
		return OpPrefix, true
	case OpContains:
		return OpContains, true
	case OpIsNull:
		return OpIsNull, true
	case OpNotNull, "exists":
		return OpNotNull, true
	default:
		return "", false
	}
}

func normalizePredLogic(l PredLogic) (PredLogic, error) {
	switch PredLogic(strings.ToLower(strings.TrimSpace(string(l)))) {
	case "", PredLogicAnd:
		return PredLogicAnd, nil
	case PredLogicOr:
		return PredLogicOr, nil
	default:
		return "", errs.New(errs.KindValidation, "invalid_pred_logic", "pred_logic must be 'and' or 'or'")
	}
}

// Dir selects result ordering across (TsNs, MessageID, NodeSeq).
type Dir string

const (
	DirDesc Dir = "desc"
	DirAsc  Dir = "asc"
)

// Pred defines a single typed metadata filter predicate.
type Pred struct {
	Field      string         `json:"field"`
	Op         Op             `json:"op"`
	Values     []msglog.Value `json:"values,omitempty"`
	IgnoreCase bool           `json:"ignore_case,omitempty"`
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
	FlowID               string        `json:"flow_id"`
	From                 int64         `json:"from_ns,omitempty"` // inclusive
	To                   int64         `json:"to_ns,omitempty"`   // exclusive (0 = unbounded)
	Status               []string      `json:"status,omitempty"`
	Connector            []string      `json:"connector,omitempty"`
	MessageType          []string      `json:"message_type,omitempty"`
	MinMessageID         *int64        `json:"min_message_id,omitempty"`
	MaxMessageID         *int64        `json:"max_message_id,omitempty"`
	MinOriginalMessageID *int64        `json:"min_original_message_id,omitempty"`
	MaxOriginalMessageID *int64        `json:"max_original_message_id,omitempty"`
	MinSendAttempts      *int32        `json:"min_send_attempts,omitempty"`
	MaxSendAttempts      *int32        `json:"max_send_attempts,omitempty"`
	HasError             bool          `json:"has_error,omitempty"`
	HasAttachment        bool          `json:"has_attachment,omitempty"`
	Preds                []Pred        `json:"preds,omitempty"`
	PredLogic            PredLogic     `json:"pred_logic,omitempty"`
	Payload              *PayloadPred  `json:"payload,omitempty"`
	Payloads             []PayloadPred `json:"payloads,omitempty"`
	SortBy               string        `json:"sort_by,omitempty"`
	Direction            Dir           `json:"direction,omitempty"`
	Limit                int           `json:"limit,omitempty"`
	Cursor               string        `json:"cursor,omitempty"`
	GroupByMessage       bool          `json:"group_by_message,omitempty"`
	SkipCount            bool          `json:"skip_count,omitempty"`
	Project              []string      `json:"project,omitempty"`
	Budget               Budget        `json:"budget,omitempty"`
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
	SendAttempts      int32                   `json:"send_attempts,omitempty"`
	ErrorText         string                  `json:"error_text,omitempty"`
	AckCode           string                  `json:"ack_code,omitempty"`
	HasAttachment     bool                    `json:"has_attachment,omitempty"`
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
	Rows          []Hit    `json:"rows"`
	NextCursor    string   `json:"next_cursor,omitempty"`
	TotalMessages int      `json:"total_messages,omitempty"`
	Truncated     bool     `json:"truncated,omitempty"`
	MetadataKeys  []string `json:"metadata_keys,omitempty"`
	Stats         Stats    `json:"stats"`
}

type cursorPos struct {
	TsNs      int64    `json:"t"`
	MessageID int64    `json:"m"`
	NodeSeq   int32    `json:"s"`
	SortBy    string   `json:"sb,omitempty"`
	SortStr   string   `json:"ss,omitempty"`
	SortNum   *float64 `json:"sn,omitempty"`
}

func normalizeSortBy(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "ts_ns" {
		return "ts_ns", nil
	}
	switch s {
	case "message_id", "connector", "message_type", "status":
		return s, nil
	default:
		if strings.HasPrefix(s, "meta:") && strings.TrimSpace(strings.TrimPrefix(s, "meta:")) != "" {
			return "meta:" + strings.TrimSpace(strings.TrimPrefix(s, "meta:")), nil
		}
		return "", errs.New(errs.KindValidation, "invalid_sort_by", "unsupported sort_by column: "+s)
	}
}

func encodeSortCursor(cp cursorPos) string {
	b, _ := json.Marshal(cp)
	return base64.RawURLEncoding.EncodeToString(b)
}

func encodeCursor(h Hit) string {
	return encodeSortCursor(cursorPos{TsNs: h.TsNs, MessageID: h.MessageID, NodeSeq: h.NodeSeq})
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
