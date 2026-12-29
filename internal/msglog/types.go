// SPDX-License-Identifier: MPL-2.0

// Package msglog implements immutable Parquet message-log archives, SQLite
// catalog indexing, spec-exact FNV-1a/SplitMix64 metadata and payload trigram
// Bloom filters, encrypted payload envelopes, flushing, compaction, retention,
// reindexing, and crash recovery.
package msglog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
)

// FieldType defines the typed storage representation of a dynamic metadata column.
type FieldType string

const (
	FieldString    FieldType = "string"
	FieldInt       FieldType = "int"
	FieldDouble    FieldType = "double"
	FieldBool      FieldType = "bool"
	FieldTimestamp FieldType = "timestamp"
)

// Stage indices into Row.Payloads.
const (
	StageIdxRaw                 = 0
	StageIdxProcessedRaw        = 1
	StageIdxTransformed         = 2
	StageIdxEncoded             = 3
	StageIdxSent                = 4
	StageIdxResponse            = 5
	StageIdxResponseTransformed = 6
)

var stageNames = [7]string{
	"raw",
	"processed_raw",
	"transformed",
	"encoded",
	"sent",
	"response",
	"response_transformed",
}

// StageName returns the canonical stage column name for idx, or "".
func StageName(idx int) string {
	if idx < 0 || idx >= len(stageNames) {
		return ""
	}
	return stageNames[idx]
}

// StageIndex returns the 0..6 index for stage (case-insensitive) or -1 if unknown.
func StageIndex(stage string) int {
	norm := strings.ToLower(strings.TrimSpace(stage))
	for i, s := range stageNames {
		if s == norm {
			return i
		}
	}
	return -1
}

// AllStages returns all 7 payload stage names in canonical column order.
func AllStages() []string {
	out := make([]string, len(stageNames))
	copy(out, stageNames[:])
	return out
}

// StatusOrdinal maps a canonical message/node status string to its status_mask bit ordinal (msglog.md §7.1).
func StatusOrdinal(status string) (uint, bool) {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "RECEIVED":
		return 0, true
	case "FILTERED":
		return 1, true
	case "TRANSFORMED":
		return 2, true
	case "SENT":
		return 3, true
	case "QUEUED":
		return 4, true
	case "ERROR":
		return 5, true
	case "PENDING":
		return 6, true
	default:
		return 0, false
	}
}

// StatusMaskBit returns the bitmask for status, or 0 if unknown.
func StatusMaskBit(status string) uint32 {
	if ord, ok := StatusOrdinal(status); ok {
		return 1 << ord
	}
	return 0
}

// Value stores a typed dynamic metadata cell. Null indicates SQL/Parquet NULL.
type Value struct {
	Type FieldType `json:"type"`
	Null bool      `json:"null,omitempty"`
	S    string    `json:"s,omitempty"`
	I    int64     `json:"i,omitempty"` // Int, Timestamp (ns since UTC epoch), Bool (0/1)
	F    float64   `json:"f,omitempty"`
}

// UnmarshalJSON accepts either the structured {type,null,s,i,f} object form or
// scalar JSON literals (string, integer, float, boolean, null).
func (v *Value) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("msglog.Value: empty JSON input")
	}
	if bytes.Equal(trimmed, []byte("null")) {
		*v = Value{Null: true}
		return nil
	}
	switch trimmed[0] {
	case '{':
		type valueAlias Value
		var a valueAlias
		if err := json.Unmarshal(trimmed, &a); err != nil {
			return err
		}
		if a.Type == "" && !a.Null {
			switch {
			case a.I != 0:
				a.Type = FieldInt
			case a.F != 0:
				a.Type = FieldDouble
			default:
				a.Type = FieldString
			}
		}
		*v = Value(a)
		return nil
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*v = Value{Type: FieldString, S: s}
		return nil
	case 't', 'f':
		var b bool
		if err := json.Unmarshal(trimmed, &b); err != nil {
			return err
		}
		var iv int64
		if b {
			iv = 1
		}
		*v = Value{Type: FieldBool, I: iv}
		return nil
	default:
		if trimmed[0] == '-' || (trimmed[0] >= '0' && trimmed[0] <= '9') {
			raw := string(trimmed)
			if i, err := strconv.ParseInt(raw, 10, 64); err == nil {
				*v = Value{Type: FieldInt, I: i}
				return nil
			}
			if f, err := strconv.ParseFloat(raw, 64); err == nil {
				*v = Value{Type: FieldDouble, F: f}
				return nil
			}
		}
		return fmt.Errorf("msglog.Value: cannot unmarshal %s", string(trimmed))
	}
}

// FieldDef defines one dynamic metadata field in a flow schema.
type FieldDef struct {
	Name       string    `json:"name"`
	Type       FieldType `json:"type"`
	Indexed    bool      `json:"indexed"`
	CaseInsens bool      `json:"case_insens"`
	Sensitive  bool      `json:"sensitive"`
	Active     bool      `json:"active"`
	AddedAtNs  int64     `json:"added_at_ns,omitempty"`
}

// Schema defines the versioned metadata schema for a Flow.
type Schema struct {
	FlowID  string     `json:"flow_id"`
	Version int        `json:"version"`
	Fields  []FieldDef `json:"fields"`
}

// Row represents a single visited node row in the archived message log.
type Row struct {
	MessageID         int64
	OriginalMessageID int64
	NodeSeq           int32
	NodeID            string
	NodeKind          string
	NodeName          string
	TsNs              int64
	CompletedTsNs     int64
	Status            string
	MessageType       *string
	SendAttempts      int32
	ServerID          string
	ErrorTrace        *string
	MapsJSON          *string
	Payloads          [7][]byte
	Meta              map[string]Value
}

// FieldStats summarizes column statistics and optional Bloom filter for one cataloged field.
type FieldStats struct {
	FieldName   string
	NullCount   int64
	DistinctEst int64
	MinI        *int64
	MaxI        *int64
	MinF        *float64
	MaxF        *float64
	MinS        []byte
	MaxS        []byte
	Bloom       []byte
	BloomK      int
	BloomBits   int
}

// TrigramStats summarizes payload trigram Bloom statistics for one payload stage.
type TrigramStats struct {
	Stage        string
	TrigramCount int64
	Bloom        []byte
	BloomK       int
	BloomBits    int
}

// FileInfo mirrors one row in parquet_files plus its field and trigram statistics.
type FileInfo struct {
	FileID          string         `json:"file_id"`
	FlowID          string         `json:"flow_id"`
	Path            string         `json:"path"` // path relative to data_dir (forward slashes)
	AbsPath         string         `json:"-"`    // resolved local filesystem path
	SchemaVersion   int            `json:"schema_version"`
	MinTs           int64          `json:"min_ts"`
	MaxTs           int64          `json:"max_ts"`
	MaxCompletedTs  int64          `json:"max_completed_ts"`
	MinMessageID    int64          `json:"min_message_id"`
	MaxMessageID    int64          `json:"max_message_id"`
	Rows            int            `json:"rows"`
	Messages        int            `json:"messages"`
	SizeBytes       int64          `json:"size_bytes"`
	StatusMask      uint32         `json:"status_mask"`
	HasErrors       bool           `json:"has_errors"`
	State           string         `json:"state,omitempty"`
	ReplacedBy      string         `json:"replaced_by,omitempty"`
	CreatedAt       int64          `json:"created_at"`
	EncKeyID        uint32         `json:"enc_key_id,omitempty"`
	ContentPurged   bool           `json:"content_purged,omitempty"`
	ContentPurgedAt int64          `json:"content_purged_at,omitempty"`
	Fields          []FieldStats   `json:"-"`
	Trigrams        []TrigramStats `json:"-"`
}

var reservedCols = map[string]struct{}{
	"message_id": {}, "node_seq": {}, "node_id": {}, "node_kind": {}, "node_name": {},
	"ts_ns": {}, "completed_ts_ns": {}, "status": {}, "message_type": {}, "original_message_id": {},
	"send_attempts": {}, "server_id": {}, "error_trace": {}, "maps_json": {},
	"raw": {}, "processed_raw": {}, "transformed": {}, "encoded": {}, "sent": {}, "response": {}, "response_transformed": {},
}

// IsReservedColumn reports whether name collides with fixed Parquet columns or the joyconnect_ prefix.
func IsReservedColumn(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || strings.HasPrefix(low, "joyconnect_") {
		return true
	}
	_, ok := reservedCols[low]
	return ok
}

// CoerceValue converts a string metadata value (from live_metadata) into target FieldType per msglog.md §5.
func CoerceValue(raw string, target FieldType) (Value, bool) {
	switch target {
	case FieldString, "":
		return Value{Type: FieldString, S: raw}, true
	case FieldInt:
		v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil {
			// Also accept boolean strings -> 0/1 or integral float strings cleanly? Strict int per §5.
			return Value{Type: FieldInt, Null: true}, false
		}
		return Value{Type: FieldInt, I: v}, true
	case FieldDouble:
		v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil {
			return Value{Type: FieldDouble, Null: true}, false
		}
		return Value{Type: FieldDouble, F: v}, true
	case FieldBool:
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "true", "1", "yes":
			return Value{Type: FieldBool, I: 1}, true
		case "false", "0", "no":
			return Value{Type: FieldBool, I: 0}, true
		default:
			return Value{Type: FieldBool, Null: true}, false
		}
	case FieldTimestamp:
		trim := strings.TrimSpace(raw)
		if ts, err := hl7v2.ParseTS(trim, time.UTC); err == nil {
			return Value{Type: FieldTimestamp, I: ts.Time.UTC().UnixNano()}, true
		}
		if t, err := time.Parse(time.RFC3339Nano, trim); err == nil {
			return Value{Type: FieldTimestamp, I: t.UTC().UnixNano()}, true
		}
		if secs, err := strconv.ParseInt(trim, 10, 64); err == nil {
			return Value{Type: FieldTimestamp, I: secs * int64(time.Second)}, true
		}
		return Value{Type: FieldTimestamp, Null: true}, false
	default:
		return Value{Type: target, Null: true}, false
	}
}

// FormatValueString formats a non-null Value as normalized decimal/RFC3339/bool text.
func FormatValueString(v Value) string {
	if v.Null {
		return ""
	}
	switch v.Type {
	case FieldString:
		return v.S
	case FieldInt, FieldTimestamp:
		return strconv.FormatInt(v.I, 10)
	case FieldBool:
		if v.I != 0 {
			return "1"
		}
		return "0"
	case FieldDouble:
		return strconv.FormatFloat(v.F, 'g', -1, 64)
	default:
		return fmt.Sprint(v.S)
	}
}
