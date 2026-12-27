// SPDX-License-Identifier: MPL-2.0

package script

import (
	"errors"
	"fmt"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	jdoc "github.com/pjlammertyn/joy-connect/internal/datatype/json"
	"github.com/pjlammertyn/joy-connect/internal/datatype/xml"
)

// WireError serializes a structured *script.Error across WASM or subprocess sandbox boundaries.
type WireError struct {
	Kind    ErrKind `json:"kind"`
	Script  string  `json:"script,omitempty"`
	Line    int     `json:"line,omitempty"`
	Message string  `json:"message"`
	Trace   string  `json:"trace,omitempty"`
}

// ToWireError converts an error into a WireError.
func ToWireError(err error) *WireError {
	if err == nil {
		return nil
	}
	var se *Error
	if errors.As(err, &se) {
		return &WireError{
			Kind:    se.Kind,
			Script:  se.Script,
			Line:    se.Line,
			Message: se.Message,
			Trace:   se.Trace,
		}
	}
	return &WireError{
		Kind:    ErrInternal,
		Message: err.Error(),
	}
}

// FromWireError converts a WireError back to *script.Error.
func FromWireError(we *WireError) error {
	if we == nil {
		return nil
	}
	return &Error{
		Kind:    we.Kind,
		Script:  we.Script,
		Line:    we.Line,
		Message: we.Message,
		Trace:   we.Trace,
	}
}

// WireRunRequest carries a complete script (and optional debug session) invocation payload to a sandbox guest.
type WireRunRequest struct {
	Debug         bool                         `json:"debug,omitempty"`
	DebugTarget   BreakpointTarget             `json:"debug_target,omitempty"`
	Breakpoints   []BreakpointTarget           `json:"breakpoints,omitempty"`
	StopOnEntry   bool                         `json:"stop_on_entry,omitempty"`
	Source        Source                       `json:"source"`
	Limits        Limits                       `json:"limits"`
	NowUnixNano   int64                        `json:"now_unix_nano,omitempty"`
	Lookups       map[string]map[string]string `json:"lookups,omitempty"`
	MessageID     int64                        `json:"message_id"`
	ConnectorID   int64                        `json:"connector_id"`
	FlowID        string                       `json:"flow_id,omitempty"`
	FlowName      string                       `json:"flow_name,omitempty"`
	ConnectorName string                       `json:"connector_name,omitempty"`
	ReceivedAtNs  int64                        `json:"received_at_ns,omitempty"`
	InboundType   string                       `json:"inbound_type,omitempty"`
	OutboundType  string                       `json:"outbound_type,omitempty"`
	DocType       string                       `json:"doc_type,omitempty"`
	DocRaw        []byte                       `json:"doc_raw,omitempty"`
	RawString     string                       `json:"raw_string,omitempty"`
	RespStatus    string                       `json:"resp_status,omitempty"`
	RespText      string                       `json:"resp_text,omitempty"`
	AckCode       string                       `json:"ack_code,omitempty"`
	AckText       string                       `json:"ack_text,omitempty"`
	SourceMap     map[string]any               `json:"source_map,omitempty"`
	FlowMap       map[string]any               `json:"flow_map,omitempty"`
	ConnectorMap  map[string]any               `json:"connector_map,omitempty"`
	ResponseMap   map[string]string            `json:"response_map,omitempty"`
	ConfigMap     map[string]any               `json:"config_map,omitempty"`
	DisableGlobal bool                         `json:"disable_global_map,omitempty"`
	DryRun        bool                         `json:"dry_run,omitempty"`
	MetaSchema    MetadataSchema               `json:"metadata_schema,omitempty"`
}

// WireLogEntry mirrors LogEntry with integer nanoseconds for deterministic wire marshaling.
type WireLogEntry struct {
	Level   string `json:"level"`
	Message string `json:"message"`
	TimeNs  int64  `json:"time_ns"`
}

// WireRunResponse returns the execution result or error from a sandbox guest.
type WireRunResponse struct {
	Accepted       bool           `json:"accepted,omitempty"`
	DocType        string         `json:"doc_type,omitempty"`
	RawOutput      []byte         `json:"raw_output,omitempty"`
	RawString      string         `json:"raw_string,omitempty"`
	HasRawString   bool           `json:"has_raw_string,omitempty"`
	ResponseStatus string         `json:"response_status,omitempty"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	FlowMap        map[string]any `json:"flow_map,omitempty"`
	ConnectorMap   map[string]any `json:"connector_map,omitempty"`
	Logs           []WireLogEntry `json:"logs,omitempty"`
	Error          *WireError     `json:"error,omitempty"`
}

// WireHostCallReq triggers synchronous shared-map operations from guest to host.
type WireHostCallReq struct {
	Scope string `json:"scope"` // "global_flow" | "global"
	Op    string `json:"op"`    // "get" | "set" | "delete" | "has" | "keys"
	Key   string `json:"key,omitempty"`
	Value any    `json:"value,omitempty"`
}

// WireHostCallResp returns a host map call result to the guest.
type WireHostCallResp struct {
	Found bool     `json:"found,omitempty"`
	Value any      `json:"value,omitempty"`
	Keys  []string `json:"keys,omitempty"`
	Error string   `json:"error,omitempty"`
}

// WireDbgPauseReq sends either a newly hit pause snapshot or an eval result from the paused guest.
type WireDbgPauseReq struct {
	Snapshot   *DebugPauseSnapshot `json:"snapshot,omitempty"`
	EvalResult *EvalResult         `json:"eval_result,omitempty"`
}

// WireDbgPauseResp instructs the paused guest to evaluate a watch expression or step/continue/stop.
type WireDbgPauseResp struct {
	Action      string             `json:"action"` // "eval" | "cmd"
	Expr        string             `json:"expr,omitempty"`
	Command     DebugCommand       `json:"command,omitempty"`
	Breakpoints []BreakpointTarget `json:"breakpoints,omitempty"`
	HasBPs      bool               `json:"has_bps,omitempty"`
}

// EncodeDocumentToWire serializes an inbound Input.Document value to type + bytes.
func EncodeDocumentToWire(v any) (string, []byte, error) {
	if v == nil {
		return "", nil, nil
	}
	doc := normalizeDocInput(v)
	raw, err := doc.Serialize()
	if err != nil {
		return "", nil, err
	}
	return doc.Type(), raw, nil
}

// DecodeDocumentFromWire parses typed wire document bytes back into a datatype.Document.
func DecodeDocumentFromWire(docType string, raw []byte, lim Limits) (datatype.Document, error) {
	if len(raw) == 0 && docType == "" {
		return nil, nil
	}
	norm := datatype.NormalizeType(docType)
	switch norm {
	case datatype.TypeHL7v2:
		m, err := hl7v2.Parse(raw, hl7v2.ParseOptions{MaxSize: lim.MaxOutputBytes})
		if err != nil {
			return nil, fmt.Errorf("parse hl7v2 document: %w", err)
		}
		return m.AsDocument(), nil
	case datatype.TypeJSON:
		return jdoc.Parse(raw, datatype.ParseOptions{MaxSize: lim.MaxJSONBytes, MaxDepth: lim.MaxJSONDepth})
	case datatype.TypeXML:
		return xml.Parse(raw, datatype.ParseOptions{MaxSize: lim.MaxOutputBytes, MaxDepth: lim.MaxJSONDepth})
	default:
		return datatype.NewRaw(raw), nil
	}
}

func buildWireRunRequest(e *Engine, lim Limits, in Input, src Source, dbg *DebugRunRequest) (WireRunRequest, error) {
	dt, rawDoc, err := EncodeDocumentToWire(in.Document)
	if err != nil {
		return WireRunRequest{}, err
	}
	if dt == "" && in.InboundType != "" {
		dt = datatype.NormalizeType(in.InboundType)
	}
	recNs := int64(0)
	if !in.ReceivedAt.IsZero() {
		recNs = in.ReceivedAt.UTC().UnixNano()
	}
	req := WireRunRequest{
		Source:        src,
		Limits:        lim,
		NowUnixNano:   e.clock.Now().UTC().UnixNano(),
		Lookups:       e.lookups.Snapshot(),
		MessageID:     in.MessageID,
		ConnectorID:   in.ConnectorID,
		FlowID:        in.FlowID,
		FlowName:      in.FlowName,
		ConnectorName: in.ConnectorName,
		ReceivedAtNs:  recNs,
		InboundType:   in.InboundType,
		OutboundType:  in.OutboundType,
		DocType:       dt,
		DocRaw:        rawDoc,
		RawString:     in.RawString,
		RespStatus:    in.RespStatus,
		RespText:      in.RespText,
		AckCode:       in.AckCode,
		AckText:       in.AckText,
		SourceMap:     in.SourceMap,
		FlowMap:       in.FlowMap,
		ConnectorMap:  in.ConnectorMap,
		ResponseMap:   in.ResponseMap,
		ConfigMap:     in.ConfigMap,
		DisableGlobal: in.DisableGlobalMap,
		DryRun:        in.DryRun,
		MetaSchema:    in.MetadataSchema,
	}
	if dbg != nil && dbg.Controller != nil {
		req.Debug = true
		req.DebugTarget = dbg.Target
		req.Breakpoints = dbg.Controller.Breakpoints()
		dbg.Controller.mu.RLock()
		req.StopOnEntry = dbg.Controller.stopOnEntry
		dbg.Controller.mu.RUnlock()
	}
	return req, nil
}

func outputFromWireResponse(resp WireRunResponse, lim Limits) (Output, error) {
	if resp.Error != nil {
		return Output{}, FromWireError(resp.Error)
	}
	out := Output{
		Accepted:       resp.Accepted,
		RawOutput:      resp.RawOutput,
		RawString:      resp.RawString,
		HasRawString:   resp.HasRawString,
		ResponseStatus: resp.ResponseStatus,
		Metadata:       resp.Metadata,
		FlowMap:        resp.FlowMap,
		ConnectorMap:   resp.ConnectorMap,
		Logs:           make([]LogEntry, 0, len(resp.Logs)),
	}
	for _, l := range resp.Logs {
		out.Logs = append(out.Logs, LogEntry{
			Level:   l.Level,
			Message: l.Message,
			Time:    time.Unix(0, l.TimeNs).UTC(),
		})
	}
	if resp.DocType != "" || len(resp.RawOutput) > 0 {
		doc, err := DecodeDocumentFromWire(resp.DocType, resp.RawOutput, lim)
		if err != nil {
			return Output{}, &Error{Kind: ErrRuntime, Message: err.Error(), Cause: err}
		}
		out.Document = doc
	}
	return out, nil
}
