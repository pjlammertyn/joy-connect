// SPDX-License-Identifier: MPL-2.0

package audit

import (
	"crypto/sha256"
	"encoding/json"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/logging"
)

// Outcome classifies the result of an audited action.
type Outcome string

const (
	OutcomeSuccess Outcome = "success"
	OutcomeDenied  Outcome = "denied"
	OutcomeError   Outcome = "error"
)

// ExportFormat selects the output encoding for Export.
type ExportFormat string

const (
	FormatNDJSON ExportFormat = "ndjson"
	FormatCSV    ExportFormat = "csv"
)

// Event is the caller-supplied input describing an auditable action.
type Event struct {
	ActorType      string
	ActorID        string
	ActorName      string
	IP             string
	UserAgentClass string
	RequestID      string
	Action         string
	TargetType     string
	TargetID       string
	FlowID         string
	Outcome        Outcome
	Reason         string
	Detail         map[string]any
}

// Record is a persisted, hash-chained audit event row.
type Record struct {
	ID             int64   `json:"id"`
	TsNs           int64   `json:"ts_ns"`
	ActorType      string  `json:"actor_type"`
	ActorID        string  `json:"actor_id"`
	ActorName      string  `json:"actor_name"`
	IP             string  `json:"ip,omitempty"`
	UserAgentClass string  `json:"user_agent_class,omitempty"`
	RequestID      string  `json:"request_id,omitempty"`
	Action         string  `json:"action"`
	TargetType     string  `json:"target_type"`
	TargetID       string  `json:"target_id,omitempty"`
	FlowID         string  `json:"flow_id,omitempty"`
	Outcome        Outcome `json:"outcome"`
	Reason         string  `json:"reason,omitempty"`
	DetailJSON     string  `json:"detail_json"`
	PrevHash       []byte  `json:"prev_hash"`
	Hash           []byte  `json:"hash"`
}

// Checkpoint records a contiguous head-pruning retention boundary so chain verification stays valid.
type Checkpoint struct {
	ID              int64  `json:"id"`
	CreatedAtNs     int64  `json:"created_at_ns"`
	UpToEventID     int64  `json:"up_to_event_id"`
	LastDeletedHash []byte `json:"last_deleted_hash"`
	DeletedCount    int64  `json:"deleted_count"`
}

// HeadAnchor captures the expected chain tip for external truncation detection (api.md §9.2).
type HeadAnchor struct {
	TimestampNs int64  `json:"timestamp_ns"`
	LastID      int64  `json:"last_id"`
	LastHash    []byte `json:"last_hash"`
}

// QueryFilter selects audit records for querying or export.
type QueryFilter struct {
	FromNs      int64
	ToNs        int64
	ActorID     string
	Action      string
	Actions     []string
	FlowID      string
	Search      string
	SortBy      string
	SortDir     string
	NewestFirst bool
	Limit       int
	Offset      int
}

// VerifyReport summarizes hash-chain verification results.
type VerifyReport struct {
	VerifiedEvents int64  `json:"verified_events"`
	FromID         int64  `json:"from_id"`
	LastID         int64  `json:"last_id"`
	LastHash       []byte `json:"last_hash,omitempty"`
	Valid          bool   `json:"valid"`
	Error          string `json:"error,omitempty"`
}

// ComputeHash computes SHA-256(prev_hash || canonical_json(record without prev_hash/hash)).
func ComputeHash(prevHash []byte, rec Record) []byte {
	// Struct fields in Go's encoding/json serialize in fixed declaration order with sorted map keys.
	// Using a dedicated canonical struct guarantees deterministic field ordering without PrevHash/Hash.
	canonical := struct {
		ID             int64   `json:"id"`
		TsNs           int64   `json:"ts_ns"`
		ActorType      string  `json:"actor_type"`
		ActorID        string  `json:"actor_id"`
		ActorName      string  `json:"actor_name"`
		IP             string  `json:"ip"`
		UserAgentClass string  `json:"user_agent_class"`
		RequestID      string  `json:"request_id"`
		Action         string  `json:"action"`
		TargetType     string  `json:"target_type"`
		TargetID       string  `json:"target_id"`
		FlowID         string  `json:"flow_id"`
		Outcome        Outcome `json:"outcome"`
		Reason         string  `json:"reason"`
		DetailJSON     string  `json:"detail_json"`
	}{
		ID:             rec.ID,
		TsNs:           rec.TsNs,
		ActorType:      rec.ActorType,
		ActorID:        rec.ActorID,
		ActorName:      rec.ActorName,
		IP:             rec.IP,
		UserAgentClass: rec.UserAgentClass,
		RequestID:      rec.RequestID,
		Action:         rec.Action,
		TargetType:     rec.TargetType,
		TargetID:       rec.TargetID,
		FlowID:         rec.FlowID,
		Outcome:        rec.Outcome,
		Reason:         rec.Reason,
		DetailJSON:     rec.DetailJSON,
	}
	payload, _ := json.Marshal(canonical)
	h := sha256.New()
	h.Write(prevHash)
	h.Write(payload)
	return h.Sum(nil)
}

// Typed event builders (m0-g0.md WP0.9: callers cannot omit required fields).

// NewAuthEvent builds an authentication audit event.
func NewAuthEvent(actorType, actorID, actorName, ip, reqID, action string, outcome Outcome, detail map[string]any) Event {
	return Event{
		ActorType:  actorType,
		ActorID:    actorID,
		ActorName:  actorName,
		IP:         ip,
		RequestID:  reqID,
		Action:     action,
		TargetType: "user",
		TargetID:   actorID,
		Outcome:    outcome,
		Detail:     detail,
	}
}

// NewAuthzDeniedEvent builds an authorization denial (403) audit event.
func NewAuthzDeniedEvent(actorType, actorID, actorName, ip, reqID, targetType, targetID, flowID, perm string) Event {
	return Event{
		ActorType:  actorType,
		ActorID:    actorID,
		ActorName:  actorName,
		IP:         ip,
		RequestID:  reqID,
		Action:     "authz.denied",
		TargetType: targetType,
		TargetID:   targetID,
		FlowID:     flowID,
		Outcome:    OutcomeDenied,
		Detail:     map[string]any{"permission": perm},
	}
}

// NewFlowEvent builds a flow lifecycle or definition mutation audit event.
func NewFlowEvent(actorType, actorID, actorName, ip, reqID, action, flowID string, outcome Outcome, detail map[string]any) Event {
	return Event{
		ActorType:  actorType,
		ActorID:    actorID,
		ActorName:  actorName,
		IP:         ip,
		RequestID:  reqID,
		Action:     action,
		TargetType: "flow",
		TargetID:   flowID,
		FlowID:     flowID,
		Outcome:    outcome,
		Detail:     detail,
	}
}

// NewPHIAccessEvent builds a PHI message/blob/export audit event with optional access reason.
func NewPHIAccessEvent(actorType, actorID, actorName, ip, reqID, action, flowID, targetID, reason string, outcome Outcome, detail map[string]any) Event {
	return Event{
		ActorType:  actorType,
		ActorID:    actorID,
		ActorName:  actorName,
		IP:         ip,
		RequestID:  reqID,
		Action:     action,
		TargetType: "message",
		TargetID:   targetID,
		FlowID:     flowID,
		Outcome:    outcome,
		Reason:     reason,
		Detail:     detail,
	}
}

// NewSecretEvent builds a secret/certificate operation event (names only; values never stored).
func NewSecretEvent(actorType, actorID, actorName, ip, reqID, action, secretName string, outcome Outcome) Event {
	return Event{
		ActorType:  actorType,
		ActorID:    actorID,
		ActorName:  actorName,
		IP:         ip,
		RequestID:  reqID,
		Action:     action,
		TargetType: "secret",
		TargetID:   secretName,
		Outcome:    outcome,
	}
}

// NewUserRoleEvent builds a user, role, binding, or token change audit event.
func NewUserRoleEvent(actorType, actorID, actorName, ip, reqID, action, targetType, targetID string, outcome Outcome, detail map[string]any) Event {
	return Event{
		ActorType:  actorType,
		ActorID:    actorID,
		ActorName:  actorName,
		IP:         ip,
		RequestID:  reqID,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Outcome:    outcome,
		Detail:     detail,
	}
}

// NewAuditExportEvent builds an audit export/verify self-audit event.
func NewAuditExportEvent(actorType, actorID, actorName, ip, reqID, action string, outcome Outcome, detail map[string]any) Event {
	return Event{
		ActorType:  actorType,
		ActorID:    actorID,
		ActorName:  actorName,
		IP:         ip,
		RequestID:  reqID,
		Action:     action,
		TargetType: "audit",
		Outcome:    outcome,
		Detail:     detail,
	}
}

func sanitizeDetailJSON(detail map[string]any) string {
	if len(detail) == 0 {
		return "{}"
	}
	clean := sanitizeMap(detail)
	raw, err := json.Marshal(clean)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

func sanitizeMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if isForbiddenAuditKey(k) {
			out[k] = logging.RedactedValue
			continue
		}
		out[k] = sanitizeValue(v)
	}
	return out
}

func sanitizeValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return sanitizeMap(tv)
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = sanitizeValue(item)
		}
		return out
	case []map[string]any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = sanitizeMap(item)
		}
		return out
	case string:
		return logging.ScrubText(tv)
	default:
		return v
	}
}

func isForbiddenAuditKey(k string) bool {
	lk := strings.ToLower(k)
	for _, needle := range []string{
		"password", "passwd", "passphrase", "secret", "token", "payload", "raw",
		"content", "authorization", "cookie", "private_key", "privatekey",
		"master_key", "api_key", "apikey", "access_key", "signing_key",
		"credential", "csrf", "session_id", "recovery_code", "totp",
		"dsn", "keytab", "pin_sha256", "cert_pem", "key_pem", "setup_token",
	} {
		if strings.Contains(lk, needle) {
			return true
		}
	}
	return false
}
