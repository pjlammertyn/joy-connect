// SPDX-License-Identifier: MPL-2.0

package message

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
)

const maxSafeJSInt int64 = 1 << 53

// FlowID identifies a Flow (lowercase UUID).
type FlowID string

// NodeID identifies a connector node within a Flow DAG.
type NodeID string

// MessageID is a per-flow monotonic int64 identifier.
// Per api.md §2.2, JSON renders as a number when |id| <= 2^53 and as a string when |id| > 2^53.
type MessageID int64

func (id MessageID) MarshalJSON() ([]byte, error) {
	v := int64(id)
	if v > maxSafeJSInt || v < -maxSafeJSInt {
		return json.Marshal(strconv.FormatInt(v, 10))
	}
	return json.Marshal(v)
}

func (id *MessageID) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty MessageID JSON")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return fmt.Errorf("unmarshal MessageID string: %w", err)
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return fmt.Errorf("parse MessageID %q: %w", s, err)
		}
		*id = MessageID(v)
		return nil
	}
	var v int64
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return fmt.Errorf("unmarshal MessageID number: %w", err)
	}
	*id = MessageID(v)
	return nil
}

// Message represents one ingested unit at the Flow level.
type Message struct {
	FlowID            FlowID        `json:"flow_id"`
	MessageID         MessageID     `json:"message_id"`
	OriginalMessageID MessageID     `json:"original_message_id,omitempty"`
	ReceivedAtNs      int64         `json:"received_ts_ns"`
	CompletedAtNs     int64         `json:"completed_ts_ns,omitempty"`
	ServerID          string        `json:"server_id"`
	Status            Status        `json:"status"`
	MessageType       string        `json:"message_type,omitempty"`
	Nodes             []NodeMessage `json:"nodes,omitempty"`
}

// NodeMessage represents the state of a message at a single DAG connector node.
type NodeMessage struct {
	FlowID        FlowID                  `json:"flow_id"`
	MessageID     MessageID               `json:"message_id"`
	NodeSeq       int32                   `json:"node_seq"`
	NodeID        NodeID                  `json:"node_id"`
	NodeKind      NodeKind                `json:"node_kind"`
	NodeName      string                  `json:"node_name"`
	Status        Status                  `json:"status"`
	QueueState    QueueState              `json:"queue_state,omitempty"`
	SendAttempts  int32                   `json:"send_attempts"`
	NextAttemptNs int64                   `json:"next_attempt_ns,omitempty"`
	OrderingKey   string                  `json:"ordering_key,omitempty"`
	Resolved      bool                    `json:"resolved,omitempty"`
	ErrorText     string                  `json:"error_text,omitempty"`
	ErrorTrace    string                  `json:"error_trace,omitempty"`
	Contents      map[ContentStage][]byte `json:"contents,omitempty"`
	Maps          *Maps                   `json:"maps,omitempty"`
	Metadata      map[string]any          `json:"metadata,omitempty"`
	UpdatedAtNs   int64                   `json:"updated_at_ns,omitempty"`
}

// Maps stores per-message script-visible maps (SPEC §3.4).
type Maps struct {
	SourceMap   map[string]any `json:"source_map,omitempty"`
	FlowMap     map[string]any `json:"flow_map,omitempty"`
	NodeMap     map[string]any `json:"node_map,omitempty"`
	ResponseMap map[string]any `json:"response_map,omitempty"`
}
