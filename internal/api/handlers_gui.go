// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// GUIRouteDeps configures G2–G4 connector registry, workspace, flow-link, correlation trace, and client error endpoints.
type GUIRouteDeps struct {
	DB          *sqlite.Store
	Flows       *flows.Store
	Live        *livestore.Store
	Authz       *authz.Evaluator
	Audit       *audit.Store
	Clock       clock.Clock
	IDGen       *ids.Generator
	Logger      *slog.Logger
	SSE         *SSEHub
	MaxBodySize int64
}

// ConnectorFieldSchema describes one JSON-Schema-like property for the Designer schema-form inspector.
type ConnectorFieldSchema struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"` // string | integer | boolean | enum | text | secret-ref | profile-ref
	Label       string   `json:"label"`
	Required    bool     `json:"required,omitempty"`
	Default     any      `json:"default,omitempty"`
	Enum        []string `json:"enum,omitempty"`
	Group       string   `json:"group,omitempty"`
	Help        string   `json:"help,omitempty"`
	ProfileType string   `json:"profile_type,omitempty"`
}

// ConnectorDescriptor describes a built-in connector for the Designer palette and schema inspector.
type ConnectorDescriptor struct {
	Type        string                 `json:"type"`
	Kind        string                 `json:"kind"` // input | internal | output
	Label       string                 `json:"label"`
	Category    string                 `json:"category"`
	Description string                 `json:"description"`
	Defaults    map[string]any         `json:"defaults,omitempty"`
	Fields      []ConnectorFieldSchema `json:"fields"`
}

// ConnectorListResponse wraps the connector catalog.
type ConnectorListResponse struct {
	Items []ConnectorDescriptor `json:"items"`
}

// WorkspaceRecord represents a persisted Workspace Map layout (gui.md §7.6).
type WorkspaceRecord struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Owner     string          `json:"owner"`
	Shared    bool            `json:"shared"`
	Layout    json.RawMessage `json:"layout"`
	Revision  int             `json:"revision"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// WorkspaceListResponse wraps saved workspaces plus the built-in All Flows workspace.
type WorkspaceListResponse struct {
	Items []WorkspaceRecord `json:"items"`
}

// UpsertWorkspaceRequest creates or updates a workspace layout.
type UpsertWorkspaceRequest struct {
	Name   string          `json:"name"`
	Shared bool            `json:"shared"`
	Layout json.RawMessage `json:"layout"`
}

// CreateFlowLinkRequest atomically wires a cross-flow link from source flow to target flow (gui.md §9).
type CreateFlowLinkRequest struct {
	From               string `json:"from"`
	To                 string `json:"to"`
	WriterNodeID       string `json:"writer_node_id,omitempty"`
	WriterName         string `json:"writer_name,omitempty"`
	AckMode            string `json:"ack_mode,omitempty"` // stored | processed
	EnsureTargetReader bool   `json:"ensure_target_reader"`
}

// FlowLinkResponse reports both updated flow revisions after transactional link mutation.
type FlowLinkResponse struct {
	LinkID         string `json:"link_id"`
	FromFlowID     string `json:"from_flow_id"`
	FromRevision   int    `json:"from_revision"`
	ToFlowID       string `json:"to_flow_id"`
	ToRevision     int    `json:"to_revision"`
	WriterNodeID   string `json:"writer_node_id"`
	TargetReaderID string `json:"target_reader_id,omitempty"`
}

// ClientErrorRequest captures a bounded, PHI-free frontend error report.
type ClientErrorRequest struct {
	Route   string `json:"route"`
	Code    string `json:"code"`
	Message string `json:"message"`
	App     string `json:"app,omitempty"`
}

// RelatedMessageEntry summarizes one hop in a cross-flow correlation chain.
type RelatedMessageEntry struct {
	FlowID        string `json:"flow_id"`
	FlowName      string `json:"flow_name"`
	MessageID     int64  `json:"message_id"`
	CorrelationID string `json:"correlation_id"`
	Status        string `json:"status"`
	ReceivedAtNs  int64  `json:"received_at_ns"`
}

// RelatedMessagesResponse wraps correlated messages across flows.
type RelatedMessagesResponse struct {
	CorrelationID string                `json:"correlation_id"`
	Items         []RelatedMessageEntry `json:"items"`
}

var builtInConnectors = []ConnectorDescriptor{
	{
		Type: "mllp", Kind: "input", Label: "MLLP Listener", Category: "HL7 v2",
		Description: "Receive HL7 v2 messages over TCP/TLS MLLP with ACK policy.",
		Defaults:    map[string]any{"listen_address": "127.0.0.1", "port": 6661, "ack_policy": "ON_RECEIPT_STORED"},
		Fields: []ConnectorFieldSchema{
			{Name: "listen_address", Type: "string", Label: "Listen Address", Default: "127.0.0.1", Required: true},
			{Name: "port", Type: "integer", Label: "Port", Default: 6661, Required: true},
			{Name: "ack_policy", Type: "enum", Label: "ACK Policy", Default: "ON_RECEIPT_STORED", Enum: []string{"ON_RECEIPT_STORED", "AFTER_SOURCE_PROCESSING", "AFTER_ALL_DESTINATIONS"}},
		},
	},
	{
		Type: "file", Kind: "input", Label: "File / SFTP / SMB Reader", Category: "Files",
		Description: "Poll local, SFTP, or SMB directories atomically with idempotency.",
		Defaults:    map[string]any{"scheme": "local", "directory": "/var/lib/joy-connect/inbox", "poll_interval_ms": 5000},
		Fields: []ConnectorFieldSchema{
			{Name: "scheme", Type: "enum", Label: "VFS Scheme", Default: "local", Enum: []string{"local", "sftp", "smb"}},
			{Name: "directory", Type: "string", Label: "Directory", Required: true},
			{Name: "poll_interval_ms", Type: "integer", Label: "Poll Interval (ms)", Default: 5000},
		},
	},
	{
		Type: "http-listener", Kind: "input", Label: "HTTP / SOAP / gRPC Listener", Category: "Web Services",
		Description: "Receive REST, Webhook, SOAP 1.1/1.2, DICOMweb STOW-RS, or unary gRPC calls.",
		Defaults:    map[string]any{"base_path": "/ingest", "protocol": "rest"},
		Fields: []ConnectorFieldSchema{
			{Name: "base_path", Type: "string", Label: "Base Path", Default: "/ingest", Required: true},
			{Name: "protocol", Type: "enum", Label: "Protocol", Default: "rest", Enum: []string{"rest", "webhook", "soap", "grpc", "dicomweb"}},
		},
	},
	{
		Type: "fhir-listener", Kind: "input", Label: "FHIR Write Listener", Category: "FHIR",
		Description: "Write-only FHIR R4/R4B/R5 ingestion endpoint with CapabilityStatement and optional XML.",
		Defaults:    map[string]any{"base_path": "/fhir", "version": "R4", "allow_xml": false},
		Fields: []ConnectorFieldSchema{
			{Name: "base_path", Type: "string", Label: "Base Path", Default: "/fhir", Required: true},
			{Name: "version", Type: "enum", Label: "FHIR Version", Default: "R4", Enum: []string{"R4", "R4B", "R5"}},
			{Name: "allow_xml", Type: "boolean", Label: "Allow FHIR XML", Default: false},
		},
	},
	{
		Type: "fhir-bulk", Kind: "input", Label: "FHIR Bulk Data ($export)", Category: "FHIR",
		Description: "Asynchronous FHIR Bulk Data Access IG NDJSON poller with checkpoint resume.",
		Defaults:    map[string]any{"scope": "", "commit_batch": 100},
		Fields: []ConnectorFieldSchema{
			{Name: "base_url", Type: "string", Label: "FHIR Base URL", Required: true},
			{Name: "scope", Type: "string", Label: "Export Scope (e.g. Group/1)"},
			{Name: "commit_batch", Type: "integer", Label: "Commit Batch Lines", Default: 100},
		},
	},
	{
		Type: "dicom-scp", Kind: "input", Label: "DICOM Storage / MWL / Commit / MPPS SCP", Category: "DICOM",
		Description: "Receive DICOM C-STORE, C-ECHO, Modality Worklist C-FIND, Storage Commitment (N-ACTION), and MPPS (N-CREATE/N-SET).",
		Defaults:    map[string]any{"called_ae": "JOY_CONNECT_SCP", "port": 11112, "worklist_provider": false, "storage_commitment": false, "mpps_provider": false},
		Fields: []ConnectorFieldSchema{
			{Name: "called_ae", Type: "string", Label: "Called AE Title", Default: "JOY_CONNECT_SCP", Required: true},
			{Name: "port", Type: "integer", Label: "Port", Default: 11112, Required: true},
			{Name: "worklist_provider", Type: "boolean", Label: "Enable MWL C-FIND Provider", Default: false},
			{Name: "storage_commitment", Type: "boolean", Label: "Enable Storage Commitment Push Model SCP", Default: false},
			{Name: "mpps_provider", Type: "boolean", Label: "Enable MPPS SCP (N-CREATE / N-SET)", Default: false},
		},
	},
	{
		Type: "flow-reader", Kind: "input", Label: "Flow Reader", Category: "Cross-Flow",
		Description: "Receive durable, deduplicated hand-offs from upstream Flows.",
		Defaults:    map[string]any{"accept_from": []string{}},
		Fields: []ConnectorFieldSchema{
			{Name: "accept_from", Type: "string", Label: "Accept From Flows (CSV)"},
		},
	},
	{
		Type: "script-source", Kind: "input", Label: "Script Poller", Category: "Scripting",
		Description: "Custom Lua poll(ctx) source with durable SQLite checkpoints.",
		Defaults:    map[string]any{"interval_ms": 60000},
		Fields: []ConnectorFieldSchema{
			{Name: "interval_ms", Type: "integer", Label: "Interval (ms)", Default: 60000},
			{Name: "code", Type: "text", Label: "Lua poll(ctx) Script"},
		},
	},
	{
		Type: "script", Kind: "internal", Label: "Lua Transform / Filter", Category: "Transform",
		Description: "Sandboxed Lua 5.1 filter and transformation stage with std.* libraries.",
		Defaults:    map[string]any{},
		Fields: []ConnectorFieldSchema{
			{Name: "outbound_type", Type: "enum", Label: "Outbound Data Type", Default: "hl7v2", Enum: []string{"hl7v2", "json", "xml", "fhir", "dicom", "raw"}},
		},
	},
	{
		Type: "hl7-to-fhir", Kind: "internal", Label: "HL7 v2 -> FHIR Mapper", Category: "Transform",
		Description: "Convert HL7 v2 ADT/ORU/ORM into FHIR R4 Bundles via std.v2tofhir.",
		Defaults:    map[string]any{"fhir_version": "R4"},
		Fields: []ConnectorFieldSchema{
			{Name: "fhir_version", Type: "enum", Label: "FHIR Version", Default: "R4", Enum: []string{"R4", "R4B", "R5"}},
		},
	},
	{
		Type: "dicom-deidentify", Kind: "internal", Label: "DICOM De-identifier (PS3.15)", Category: "DICOM",
		Description: "Apply PS3.15 Basic Application Level Confidentiality Profile with keyed UID/date mapping.",
		Defaults:    map[string]any{"profile": "basic", "reject_burned_in": true, "date_shift_days": 30},
		Fields: []ConnectorFieldSchema{
			{Name: "secret_ref", Type: "secret-ref", Label: "HMAC Secret Ref", Required: true},
			{Name: "retain_uids", Type: "boolean", Label: "Retain UIDs", Default: false},
			{Name: "retain_long_modif_dates", Type: "boolean", Label: "Shift Longitudinal Dates", Default: false},
			{Name: "date_shift_days", Type: "integer", Label: "Max Date Shift (days)", Default: 30},
			{Name: "reject_burned_in", Type: "boolean", Label: "Reject BurnedInAnnotation=YES", Default: true},
		},
	},
	{
		Type: "mllp", Kind: "output", Label: "MLLP Sender", Category: "HL7 v2",
		Description: "Deliver HL7 v2 messages over TCP/TLS MLLP with ACK verification.",
		Defaults:    map[string]any{"host": "127.0.0.1", "port": 6661},
		Fields: []ConnectorFieldSchema{
			{Name: "host", Type: "string", Label: "Remote Host", Required: true},
			{Name: "port", Type: "integer", Label: "Remote Port", Default: 6661, Required: true},
		},
	},
	{
		Type: "file", Kind: "output", Label: "File / SFTP / SMB Writer", Category: "Files",
		Description: "Write files atomically to local, SFTP, or SMB destinations.",
		Defaults:    map[string]any{"scheme": "local", "directory": "/var/lib/joy-connect/outbox"},
		Fields: []ConnectorFieldSchema{
			{Name: "scheme", Type: "enum", Label: "VFS Scheme", Default: "local", Enum: []string{"local", "sftp", "smb"}},
			{Name: "directory", Type: "string", Label: "Directory", Required: true},
		},
	},
	{
		Type: "http-sender", Kind: "output", Label: "HTTP / SOAP / GraphQL / gRPC Sender", Category: "Web Services",
		Description: "Send outbound REST, SOAP 1.1/1.2 (WS-Security), GraphQL, or unary gRPC requests.",
		Defaults:    map[string]any{"method": "POST", "content_type": "application/json"},
		Fields: []ConnectorFieldSchema{
			{Name: "url", Type: "string", Label: "Target URL", Required: true},
			{Name: "method", Type: "enum", Label: "HTTP Method", Default: "POST", Enum: []string{"POST", "PUT", "PATCH", "GET", "DELETE"}},
			{Name: "content_type", Type: "string", Label: "Content-Type", Default: "application/json"},
		},
	},
	{
		Type: "fhir-sender", Kind: "output", Label: "FHIR REST Sender", Category: "FHIR",
		Description: "Send FHIR R4/R4B/R5 resources or Bundles in JSON or XML format.",
		Defaults:    map[string]any{"version": "R4", "format": "json"},
		Fields: []ConnectorFieldSchema{
			{Name: "base_url", Type: "string", Label: "FHIR Base URL", Required: true},
			{Name: "version", Type: "enum", Label: "FHIR Version", Default: "R4", Enum: []string{"R4", "R4B", "R5"}},
			{Name: "format", Type: "enum", Label: "Wire Format", Default: "json", Enum: []string{"json", "xml"}},
			{Name: "if_none_exist", Type: "string", Label: "If-None-Exist Search"},
		},
	},
	{
		Type: "dicom-sender", Kind: "output", Label: "DICOM C-STORE SCU", Category: "DICOM",
		Description: "Transmit DICOM instances to a remote AE via DIMSE C-STORE.",
		Defaults:    map[string]any{"calling_ae": "JOY_CONNECT"},
		Fields: []ConnectorFieldSchema{
			{Name: "calling_ae", Type: "string", Label: "Calling AE", Default: "JOY_CONNECT", Required: true},
			{Name: "called_ae", Type: "string", Label: "Called AE", Required: true},
			{Name: "addr", Type: "string", Label: "Remote host:port", Required: true},
		},
	},
	{
		Type: "dicom-worklist", Kind: "output", Label: "DICOM Worklist Upsert", Category: "DICOM",
		Description: "Feed the local Modality Worklist SCP store (upsert / cancel / delete).",
		Defaults:    map[string]any{"operation": "upsert"},
		Fields: []ConnectorFieldSchema{
			{Name: "operation", Type: "enum", Label: "Operation", Default: "upsert", Enum: []string{"upsert", "cancel", "delete"}},
		},
	},
	{
		Type: "dicom-commit", Kind: "output", Label: "DICOM Storage Commitment SCU", Category: "DICOM",
		Description: "Request Storage Commitment (N-ACTION) from a remote AE and receive N-EVENT-REPORT status.",
		Defaults:    map[string]any{"calling_ae": "JOY_CONNECT", "wait_same_assoc": true},
		Fields: []ConnectorFieldSchema{
			{Name: "calling_ae", Type: "string", Label: "Calling AE", Default: "JOY_CONNECT", Required: true},
			{Name: "called_ae", Type: "string", Label: "Called AE", Required: true},
			{Name: "addr", Type: "string", Label: "Remote host:port", Required: true},
			{Name: "wait_same_assoc", Type: "boolean", Label: "Wait Same Association N-EVENT-REPORT", Default: true},
		},
	},
	{
		Type: "dicom-mpps", Kind: "output", Label: "DICOM MPPS SCU", Category: "DICOM",
		Description: "Send Modality Performed Procedure Step (N-CREATE / N-SET) exam & dose updates to a remote RIS/PACS AE.",
		Defaults:    map[string]any{"calling_ae": "JOY_CONNECT", "action": "create"},
		Fields: []ConnectorFieldSchema{
			{Name: "calling_ae", Type: "string", Label: "Calling AE", Default: "JOY_CONNECT", Required: true},
			{Name: "called_ae", Type: "string", Label: "Called AE", Required: true},
			{Name: "addr", Type: "string", Label: "Remote host:port", Required: true},
			{Name: "action", Type: "enum", Label: "DIMSE-N Action", Default: "create", Enum: []string{"create", "set"}},
			{Name: "sop_instance_uid", Type: "string", Label: "MPPS SOP Instance UID (optional)"},
		},
	},
	{
		Type: "dicomweb-sender", Kind: "output", Label: "DICOMweb STOW-RS Sender", Category: "DICOM",
		Description: "Stream DICOM Part 10 instances over multipart/related STOW-RS.",
		Defaults:    map[string]any{"partial_ok": false},
		Fields: []ConnectorFieldSchema{
			{Name: "base_url", Type: "string", Label: "DICOMweb Base URL", Required: true},
			{Name: "study_uid", Type: "string", Label: "Study UID (optional)"},
			{Name: "partial_ok", Type: "boolean", Label: "Accept 202 Partial Success", Default: false},
		},
	},
	{
		Type: "flow-writer", Kind: "output", Label: "Flow Writer", Category: "Cross-Flow",
		Description: "Hand off messages durably to a downstream Flow Reader.",
		Defaults:    map[string]any{"ack_mode": "stored"},
		Fields: []ConnectorFieldSchema{
			{Name: "target_flow_id", Type: "string", Label: "Target Flow ID", Required: true},
			{Name: "target_node_id", Type: "string", Label: "Target Input Node ID"},
			{Name: "ack_mode", Type: "enum", Label: "ACK Mode", Default: "stored", Enum: []string{"stored", "processed"}},
		},
	},
	{
		Type: "script-dest", Kind: "output", Label: "Script Destination", Category: "Scripting",
		Description: "Custom Lua send(msg, ctx) destination connector.",
		Defaults:    map[string]any{},
		Fields: []ConnectorFieldSchema{
			{Name: "code", Type: "text", Label: "Lua send(msg, ctx) Script", Required: true},
		},
	},
}

// RegisterGUIRoutes mounts G2–G4 connector registry, workspace, flow-link, correlation trace, and client error routes.
func RegisterGUIRoutes(reg *Registry, deps GUIRouteDeps) error {
	if reg == nil {
		return errs.New(errs.KindValidation, "nil_route_registry", "route registry must not be nil")
	}
	clk := deps.Clock
	if clk == nil {
		clk = clock.Real()
	}
	idg := deps.IDGen
	if idg == nil {
		idg = ids.NewGenerator(clk, nil)
	}
	maxBody := deps.MaxBodySize
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}

	routes := []Route{
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/connectors",
			ID:           "listConnectors",
			Summary:      "List built-in connector metadata and JSON Schemas for palette & inspector",
			Tags:         []string{"gui", "connectors"},
			Permission:   authz.PermFlowRead,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(ConnectorListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				kindFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
				out := make([]ConnectorDescriptor, 0, len(builtInConnectors))
				for _, c := range builtInConnectors {
					if kindFilter != "" && c.Kind != kindFilter {
						continue
					}
					out = append(out, c)
				}
				WriteJSON(w, http.StatusOK, ConnectorListResponse{Items: out})
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/connectors/{type}/schema",
			ID:           "getConnectorSchema",
			Summary:      "Fetch JSON Schema metadata for a single connector type",
			Tags:         []string{"gui", "connectors"},
			Permission:   authz.PermFlowRead,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(ConnectorDescriptor{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				typ := strings.ToLower(strings.TrimSpace(r.PathValue("type")))
				kind := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
				for _, c := range builtInConnectors {
					if c.Type == typ && (kind == "" || c.Kind == kind) {
						WriteJSON(w, http.StatusOK, c)
						return
					}
				}
				WriteProblem(w, r, errs.New(errs.KindNotFound, "connector_not_found", fmt.Sprintf("connector %q not found", typ)))
			}),
		},
		{
			Method:       http.MethodGet,
			Pattern:      "/api/v1/workspaces",
			ID:           "listWorkspaces",
			Summary:      "List personal and shared workspace layouts",
			Tags:         []string{"gui", "workspaces"},
			Permission:   authz.PermFlowRead,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(WorkspaceListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				items := []WorkspaceRecord{
					{ID: "all", Name: "All flows", Owner: "system", Shared: true, Layout: json.RawMessage(`{"nodes":{},"groups":[],"notes":[]}`), Revision: 1, UpdatedAt: clk.Now().UTC()},
				}
				if deps.DB != nil {
					owner := actorIDFromReq(r)
					rows, err := deps.DB.Reader().QueryContext(r.Context(), `
						SELECT id, name, owner, shared, layout_json, revision, updated_at_ns
						FROM workspaces
						WHERE shared = 1 OR owner = ?
						ORDER BY name ASC`, owner)
					if err != nil {
						WriteProblem(w, r, err)
						return
					}
					defer func() { _ = rows.Close() }()
					for rows.Next() {
						var ws WorkspaceRecord
						var sharedInt int
						var layoutStr string
						var upNs int64
						if err := rows.Scan(&ws.ID, &ws.Name, &ws.Owner, &sharedInt, &layoutStr, &ws.Revision, &upNs); err != nil {
							WriteProblem(w, r, err)
							return
						}
						ws.Shared = sharedInt != 0
						ws.Layout = json.RawMessage(layoutStr)
						ws.UpdatedAt = time.Unix(0, upNs).UTC()
						items = append(items, ws)
					}
				}
				WriteJSON(w, http.StatusOK, WorkspaceListResponse{Items: items})
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/workspaces",
			ID:           "createWorkspace",
			Summary:      "Create a personal or shared workspace map",
			Tags:         []string{"gui", "workspaces"},
			Permission:   authz.PermFlowWrite,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditAsync,
			AuditAction:  "workspace.create",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(UpsertWorkspaceRequest{}),
			Responses:    map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(WorkspaceRecord{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.DB == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "workspaces_not_configured", "database not configured"))
					return
				}
				var req UpsertWorkspaceRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if strings.TrimSpace(req.Name) == "" {
					WriteProblem(w, r, errs.New(errs.KindValidation, "workspace.empty_name", "workspace name required"))
					return
				}
				if req.Shared && !hasGlobalPerm(r, deps.Authz, authz.PermConfigWrite) {
					WriteProblem(w, r, errs.New(errs.KindForbidden, "workspace.shared_forbidden", "config:write required to create shared workspaces"))
					return
				}
				layout := normalizeJSONObj(req.Layout)
				uid, _ := idg.New()
				now := clk.Now().UTC()
				ws := WorkspaceRecord{
					ID:        uid.String(),
					Name:      strings.TrimSpace(req.Name),
					Owner:     actorIDFromReq(r),
					Shared:    req.Shared,
					Layout:    layout,
					Revision:  1,
					UpdatedAt: now,
				}
				sharedInt := 0
				if ws.Shared {
					sharedInt = 1
				}
				if err := deps.DB.Submit(r.Context(), sqlite.Unit{
					Flow: "_workspaces",
					Fn: func(ctx context.Context, tx *sql.Tx) error {
						_, err := tx.ExecContext(ctx,
							`INSERT INTO workspaces(id, name, owner, shared, layout_json, revision, updated_at_ns) VALUES (?, ?, ?, ?, ?, 1, ?)`,
							ws.ID, ws.Name, ws.Owner, sharedInt, string(ws.Layout), now.UnixNano())
						return err
					},
				}); err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusCreated, ws)
			}),
		},
		{
			Method:       http.MethodPut,
			Pattern:      "/api/v1/workspaces/{id}",
			ID:           "updateWorkspace",
			Summary:      "Update workspace layout and sharing flags",
			Tags:         []string{"gui", "workspaces"},
			Permission:   authz.PermFlowWrite,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditAsync,
			AuditAction:  "workspace.update",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(UpsertWorkspaceRequest{}),
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(WorkspaceRecord{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.DB == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "workspaces_not_configured", "database not configured"))
					return
				}
				id := strings.TrimSpace(r.PathValue("id"))
				var req UpsertWorkspaceRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if req.Shared && !hasGlobalPerm(r, deps.Authz, authz.PermConfigWrite) {
					WriteProblem(w, r, errs.New(errs.KindForbidden, "workspace.shared_forbidden", "config:write required to edit shared workspaces"))
					return
				}
				actor := actorIDFromReq(r)
				layout := normalizeJSONObj(req.Layout)
				now := clk.Now().UTC()
				var updated WorkspaceRecord
				if err := deps.DB.Submit(r.Context(), sqlite.Unit{
					Flow: "_workspaces",
					Fn: func(ctx context.Context, tx *sql.Tx) error {
						var owner string
						var curShared, curRev int
						err := tx.QueryRowContext(ctx, `SELECT owner, shared, revision FROM workspaces WHERE id = ?`, id).Scan(&owner, &curShared, &curRev)
						if err == sql.ErrNoRows {
							return errs.New(errs.KindNotFound, "workspace_not_found", fmt.Sprintf("workspace %q not found", id))
						}
						if err != nil {
							return err
						}
						if (curShared != 0 || owner != actor) && !hasGlobalPerm(r, deps.Authz, authz.PermConfigWrite) {
							return errs.New(errs.KindForbidden, "workspace.not_owner", "cannot modify this workspace")
						}
						name := strings.TrimSpace(req.Name)
						if name == "" {
							name = id
						}
						sh := 0
						if req.Shared {
							sh = 1
						}
						nextRev := curRev + 1
						_, err = tx.ExecContext(ctx,
							`UPDATE workspaces SET name = ?, shared = ?, layout_json = ?, revision = ?, updated_at_ns = ? WHERE id = ?`,
							name, sh, string(layout), nextRev, now.UnixNano(), id)
						if err != nil {
							return err
						}
						updated = WorkspaceRecord{ID: id, Name: name, Owner: owner, Shared: req.Shared, Layout: layout, Revision: nextRev, UpdatedAt: now}
						return nil
					},
				}); err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, updated)
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/workspaces/{id}",
			ID:           "deleteWorkspace",
			Summary:      "Delete a workspace layout",
			Tags:         []string{"gui", "workspaces"},
			Permission:   authz.PermFlowWrite,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditAsync,
			AuditAction:  "workspace.delete",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.DB == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "workspaces_not_configured", "database not configured"))
					return
				}
				id := strings.TrimSpace(r.PathValue("id"))
				actor := actorIDFromReq(r)
				if err := deps.DB.Submit(r.Context(), sqlite.Unit{
					Flow: "_workspaces",
					Fn: func(ctx context.Context, tx *sql.Tx) error {
						var owner string
						var sharedInt int
						err := tx.QueryRowContext(ctx, `SELECT owner, shared FROM workspaces WHERE id = ?`, id).Scan(&owner, &sharedInt)
						if err == sql.ErrNoRows {
							return errs.New(errs.KindNotFound, "workspace_not_found", fmt.Sprintf("workspace %q not found", id))
						}
						if err != nil {
							return err
						}
						if (sharedInt != 0 || owner != actor) && !hasGlobalPerm(r, deps.Authz, authz.PermConfigWrite) {
							return errs.New(errs.KindForbidden, "workspace.delete_forbidden", "not permitted to delete this workspace")
						}
						_, err = tx.ExecContext(ctx, `DELETE FROM workspaces WHERE id = ?`, id)
						return err
					},
				}); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/flow-links",
			ID:           "createFlowLink",
			Summary:      "Transactionally create a cross-flow link (flow-writer + target accept_from)",
			Tags:         []string{"gui", "flows"},
			Permission:   authz.PermFlowWrite,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "flow_link.create",
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(CreateFlowLinkRequest{}),
			Responses:    map[int]reflect.Type{http.StatusCreated: reflect.TypeOf(FlowLinkResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Flows == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "flows_not_configured", "flow store not configured"))
					return
				}
				var req CreateFlowLinkRequest
				if err := DecodeJSON(r, &req, maxBody); err != nil {
					WriteProblem(w, r, err)
					return
				}
				ac, _ := AuthFromContext(r.Context())
				res, err := createCrossFlowLinkAuthorized(r.Context(), deps.Flows, deps.Authz, ac.Principal, req, actorIDFromReq(r))
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusCreated, res)
			}),
		},
		{
			Method:       http.MethodDelete,
			Pattern:      "/api/v1/flow-links/{id}",
			ID:           "deleteFlowLink",
			Summary:      "Remove a cross-flow link (<srcFlowID>:<writerNodeID>) from both flows",
			Tags:         []string{"gui", "flows"},
			Permission:   authz.PermFlowWrite,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "flow_link.delete",
			RateClass:    RateDefault,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Flows == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "flows_not_configured", "flow store not configured"))
					return
				}
				ac, _ := AuthFromContext(r.Context())
				linkID := strings.TrimSpace(r.PathValue("id"))
				if err := deleteCrossFlowLinkAuthorized(r.Context(), deps.Flows, deps.Authz, ac.Principal, linkID, actorIDFromReq(r)); err != nil {
					WriteProblem(w, r, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}),
		},
		{
			Method:       http.MethodPost,
			Pattern:      "/api/v1/client-errors",
			ID:           "reportClientError",
			Summary:      "Record a bounded, PHI-free frontend error telemetry event",
			Tags:         []string{"gui"},
			Permission:   authz.PermFlowRead,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Request:      reflect.TypeOf(ClientErrorRequest{}),
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req ClientErrorRequest
				if err := DecodeJSON(r, &req, 8*1024); err != nil {
					WriteProblem(w, r, err)
					return
				}
				if deps.Logger != nil {
					deps.Logger.Warn("gui client error",
						"app", truncateStr(req.App, 32),
						"route", truncateStr(req.Route, 128),
						"code", truncateStr(req.Code, 64),
						"message", truncateStr(req.Message, 256),
					)
				}
				w.WriteHeader(http.StatusAccepted)
			}),
		},
		{
			Method:        http.MethodGet,
			Pattern:       "/api/v1/flows/{id}/messages/{mid}/related",
			ID:            "getRelatedMessages",
			Summary:       "Return messages sharing the same correlation_id across flows (Flow Trace)",
			Tags:          []string{"gui", "messages"},
			Permission:    authz.PermMessageReadMeta,
			ResourceKind:  authz.ResourceMessage,
			ScopeResolver: flowScopeResolverOrNil(deps.Flows),
			Audit:         AuditNone,
			RateClass:     RateDefault,
			Responses:     map[int]reflect.Type{http.StatusOK: reflect.TypeOf(RelatedMessagesResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.DB == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "live_not_configured", "database not configured"))
					return
				}
				flowID := strings.TrimSpace(r.PathValue("id"))
				mid, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("mid")), 10, 64)
				if err != nil || mid <= 0 {
					WriteProblem(w, r, errs.New(errs.KindValidation, "invalid_message_id", "message id must be a positive integer"))
					return
				}
				ac, _ := AuthFromContext(r.Context())
				resp, err := loadRelatedMessagesScoped(r.Context(), deps.DB, deps.Flows, flowID, mid, ac.ScopeFilter)
				if err != nil {
					WriteProblem(w, r, err)
					return
				}
				WriteJSON(w, http.StatusOK, resp)
			}),
		},
	}

	return reg.Register(routes...)
}

func flowScopeResolverOrNil(store *flows.Store) ScopeResolver {
	if store == nil {
		return nil
	}
	return flowScopeResolver(store)
}

func createCrossFlowLink(ctx context.Context, store *flows.Store, req CreateFlowLinkRequest, actor string, scope authz.FlowScopeFilter) (FlowLinkResponse, error) {
	return createCrossFlowLinkAuthorized(ctx, store, nil, authz.Principal{}, req, actor)
}

func createCrossFlowLinkAuthorized(ctx context.Context, store *flows.Store, eval *authz.Evaluator, caller authz.Principal, req CreateFlowLinkRequest, actor string) (FlowLinkResponse, error) {
	fromID := strings.TrimSpace(req.From)
	toID := strings.TrimSpace(req.To)
	if fromID == "" || toID == "" {
		return FlowLinkResponse{}, errs.New(errs.KindValidation, "flow_link.invalid", "from and to flow IDs are required")
	}
	if fromID == toID {
		return FlowLinkResponse{}, errs.New(errs.KindValidation, "flow_link.self_loop", "cannot link a flow to itself")
	}

	srcFlow, err := store.Get(ctx, fromID)
	if err != nil {
		return FlowLinkResponse{}, err
	}
	if eval != nil {
		res := authz.Resource{Kind: authz.ResourceFlow, FlowID: srcFlow.ID, FlowTags: srcFlow.Tags, FlowGroup: srcFlow.Group}
		if err := eval.Authorize(caller, authz.PermFlowWrite, res); err != nil {
			return FlowLinkResponse{}, err
		}
	}
	dstFlow, err := store.Get(ctx, toID)
	if err != nil {
		return FlowLinkResponse{}, err
	}
	if eval != nil {
		res := authz.Resource{Kind: authz.ResourceFlow, FlowID: dstFlow.ID, FlowTags: dstFlow.Tags, FlowGroup: dstFlow.Group}
		if err := eval.Authorize(caller, authz.PermFlowWrite, res); err != nil {
			return FlowLinkResponse{}, err
		}
	}

	// Perform cycle check across full flow graph internally without disclosing out-of-scope flow names (C-4).
	allFlows, err := store.List(ctx, flows.ListFilter{}, authz.AllFlowsScope())
	if err != nil {
		return FlowLinkResponse{}, err
	}
	if wouldCreateCrossFlowCycle(allFlows, fromID, toID) {
		return FlowLinkResponse{}, errs.New(errs.KindValidation, "flow_link.cycle", "linking these flows would create a cross-flow cycle")
	}

	// Ensure target has a flow-reader input node (or update existing accept_from).
	readerIdx := -1
	for i, n := range dstFlow.Definition.Nodes {
		if n.Kind == flows.NodeInput && n.Type == "flow-reader" {
			readerIdx = i
			break
		}
	}
	var readerID string
	if readerIdx < 0 {
		if !req.EnsureTargetReader {
			return FlowLinkResponse{}, errs.New(errs.KindValidation, "flow_link.missing_reader", "target flow has no flow-reader input node (set ensure_target_reader=true)")
		}
		readerID = uniqueNodeID(dstFlow.Definition.Nodes, "flow-reader")
		props, _ := json.Marshal(map[string]any{"accept_from": []string{fromID}})
		dstFlow.Definition.Nodes = append(dstFlow.Definition.Nodes, flows.Node{
			ID:         readerID,
			Name:       "Flow Reader",
			Kind:       flows.NodeInput,
			Type:       "flow-reader",
			Properties: props,
		})
	} else {
		readerID = dstFlow.Definition.Nodes[readerIdx].ID
		props := map[string]any{}
		_ = json.Unmarshal(dstFlow.Definition.Nodes[readerIdx].Properties, &props)
		accept := toStringSlice(props["accept_from"])
		if !slices.Contains(accept, fromID) {
			accept = append(accept, fromID)
		}
		props["accept_from"] = accept
		dstFlow.Definition.Nodes[readerIdx].Properties, _ = json.Marshal(props)
	}

	writerID := strings.TrimSpace(req.WriterNodeID)
	if writerID == "" {
		writerID = uniqueNodeID(srcFlow.Definition.Nodes, "to-"+sanitizeID(dstFlow.Name))
	}
	writerName := strings.TrimSpace(req.WriterName)
	if writerName == "" {
		writerName = "To " + dstFlow.Name
	}
	ackMode := strings.TrimSpace(req.AckMode)
	if ackMode == "" {
		ackMode = "stored"
	}
	wProps, _ := json.Marshal(map[string]any{
		"target_flow_id": toID,
		"target_node_id": readerID,
		"ack_mode":       ackMode,
	})
	srcFlow.Definition.Nodes = append(srcFlow.Definition.Nodes, flows.Node{
		ID:         writerID,
		Name:       writerName,
		Kind:       flows.NodeOutput,
		Type:       "flow-writer",
		Properties: wProps,
	})
	// Connect first input node in source flow to the new writer if available.
	for _, n := range srcFlow.Definition.Nodes {
		if n.Kind == flows.NodeInput {
			srcFlow.Definition.Edges = append(srcFlow.Definition.Edges, flows.Edge{From: n.ID, To: writerID})
			break
		}
	}

	updDst, err := store.Update(ctx, dstFlow.ID, dstFlow.Revision, flows.UpdateInput{
		Name:        dstFlow.Name,
		Description: dstFlow.Description,
		Enabled:     dstFlow.Enabled,
		Group:       dstFlow.Group,
		Tags:        dstFlow.Tags,
		Definition:  dstFlow.Definition,
		Comment:     fmt.Sprintf("Accept flow-link from %s", srcFlow.Name),
		ActorID:     actor,
	})
	if err != nil {
		return FlowLinkResponse{}, err
	}
	updSrc, err := store.Update(ctx, srcFlow.ID, srcFlow.Revision, flows.UpdateInput{
		Name:        srcFlow.Name,
		Description: srcFlow.Description,
		Enabled:     srcFlow.Enabled,
		Group:       srcFlow.Group,
		Tags:        srcFlow.Tags,
		Definition:  srcFlow.Definition,
		Comment:     fmt.Sprintf("Add flow-link to %s (%s)", dstFlow.Name, writerID),
		ActorID:     actor,
	})
	if err != nil {
		return FlowLinkResponse{}, err
	}

	return FlowLinkResponse{
		LinkID:         fromID + ":" + writerID,
		FromFlowID:     updSrc.ID,
		FromRevision:   updSrc.Revision,
		ToFlowID:       updDst.ID,
		ToRevision:     updDst.Revision,
		WriterNodeID:   writerID,
		TargetReaderID: readerID,
	}, nil
}

func deleteCrossFlowLink(ctx context.Context, store *flows.Store, linkID, actor string) error {
	return deleteCrossFlowLinkAuthorized(ctx, store, nil, authz.Principal{}, linkID, actor)
}

func deleteCrossFlowLinkAuthorized(ctx context.Context, store *flows.Store, eval *authz.Evaluator, caller authz.Principal, linkID, actor string) error {
	srcID, writerID, ok := strings.Cut(linkID, ":")
	if !ok || srcID == "" || writerID == "" {
		return errs.New(errs.KindValidation, "flow_link.bad_id", "link id must be <srcFlowID>:<writerNodeID>")
	}
	srcFlow, err := store.Get(ctx, srcID)
	if err != nil {
		return err
	}
	if eval != nil {
		res := authz.Resource{Kind: authz.ResourceFlow, FlowID: srcFlow.ID, FlowTags: srcFlow.Tags, FlowGroup: srcFlow.Group}
		if err := eval.Authorize(caller, authz.PermFlowWrite, res); err != nil {
			return err
		}
	}
	var targetFlowID string
	var keptNodes []flows.Node
	found := false
	for _, n := range srcFlow.Definition.Nodes {
		if n.ID == writerID && (n.Type == "flow-writer" || n.Type == "flow") {
			found = true
			var p struct {
				TargetFlowID string `json:"target_flow_id"`
			}
			_ = json.Unmarshal(n.Properties, &p)
			targetFlowID = p.TargetFlowID
			continue
		}
		keptNodes = append(keptNodes, n)
	}
	if !found {
		return errs.New(errs.KindNotFound, "flow_link.not_found", fmt.Sprintf("flow link %q not found", linkID))
	}
	var dstFlow *flows.Flow
	if targetFlowID != "" {
		if df, dErr := store.Get(ctx, targetFlowID); dErr == nil {
			if eval != nil {
				res := authz.Resource{Kind: authz.ResourceFlow, FlowID: df.ID, FlowTags: df.Tags, FlowGroup: df.Group}
				if err := eval.Authorize(caller, authz.PermFlowWrite, res); err != nil {
					return err
				}
			}
			dstFlow = &df
		}
	}
	var keptEdges []flows.Edge
	for _, e := range srcFlow.Definition.Edges {
		if e.From == writerID || e.To == writerID {
			continue
		}
		keptEdges = append(keptEdges, e)
	}
	srcFlow.Definition.Nodes = keptNodes
	srcFlow.Definition.Edges = keptEdges

	if _, err := store.Update(ctx, srcFlow.ID, srcFlow.Revision, flows.UpdateInput{
		Name:        srcFlow.Name,
		Description: srcFlow.Description,
		Enabled:     srcFlow.Enabled,
		Group:       srcFlow.Group,
		Tags:        srcFlow.Tags,
		Definition:  srcFlow.Definition,
		Comment:     fmt.Sprintf("Remove flow-link %s", writerID),
		ActorID:     actor,
	}); err != nil {
		return err
	}

	// Clean up unused accept_from entry on target flow if no other writer targets it.
	if targetFlowID != "" && dstFlow != nil {
		stillLinked := false
		for _, n := range srcFlow.Definition.Nodes {
			if n.Type == "flow-writer" || n.Type == "flow" {
				var p struct {
					TargetFlowID string `json:"target_flow_id"`
				}
				_ = json.Unmarshal(n.Properties, &p)
				if p.TargetFlowID == targetFlowID {
					stillLinked = true
					break
				}
			}
		}
		if !stillLinked {
			changed := false
			for i, n := range dstFlow.Definition.Nodes {
				if n.Kind == flows.NodeInput && n.Type == "flow-reader" {
					props := map[string]any{}
					_ = json.Unmarshal(n.Properties, &props)
					accept := toStringSlice(props["accept_from"])
					filtered := make([]string, 0, len(accept))
					for _, a := range accept {
						if a != srcID {
							filtered = append(filtered, a)
						} else {
							changed = true
						}
					}
					props["accept_from"] = filtered
					dstFlow.Definition.Nodes[i].Properties, _ = json.Marshal(props)
				}
			}
			if changed {
				_, _ = store.Update(ctx, dstFlow.ID, dstFlow.Revision, flows.UpdateInput{
					Name:        dstFlow.Name,
					Description: dstFlow.Description,
					Enabled:     dstFlow.Enabled,
					Group:       dstFlow.Group,
					Tags:        dstFlow.Tags,
					Definition:  dstFlow.Definition,
					Comment:     fmt.Sprintf("Remove accept_from %s", srcID),
					ActorID:     actor,
				})
			}
		}
	}
	return nil
}

func wouldCreateCrossFlowCycle(allFlows []flows.Flow, fromID, toID string) bool {
	adj := make(map[string][]string)
	for _, f := range allFlows {
		for _, n := range f.Definition.Nodes {
			if n.Kind == flows.NodeOutput && (n.Type == "flow-writer" || n.Type == "flow") {
				var p struct {
					TargetFlowID string `json:"target_flow_id"`
				}
				_ = json.Unmarshal(n.Properties, &p)
				if p.TargetFlowID != "" {
					adj[f.ID] = append(adj[f.ID], p.TargetFlowID)
				}
			}
		}
	}
	adj[fromID] = append(adj[fromID], toID)
	// BFS from toID looking for fromID.
	visited := map[string]bool{toID: true}
	queue := []string{toID}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur == fromID {
			return true
		}
		for _, next := range adj[cur] {
			if !visited[next] {
				visited[next] = true
				queue = append(queue, next)
			}
		}
	}
	return false
}

func loadRelatedMessages(ctx context.Context, db *sqlite.Store, flowID string, mid int64) (RelatedMessagesResponse, error) {
	return loadRelatedMessagesScoped(ctx, db, nil, flowID, mid, authz.AllFlowsScope())
}

func loadRelatedMessagesScoped(ctx context.Context, db *sqlite.Store, flowStore *flows.Store, flowID string, mid int64, scope authz.FlowScopeFilter) (RelatedMessagesResponse, error) {
	var corrID string
	err := db.Reader().QueryRowContext(ctx,
		`SELECT COALESCE(correlation_id, '') FROM live_messages WHERE flow_id = ? AND message_id = ?`,
		flowID, mid).Scan(&corrID)
	if err == sql.ErrNoRows {
		return RelatedMessagesResponse{}, errs.New(errs.KindNotFound, "message_not_found", "message not found")
	}
	if err != nil {
		return RelatedMessagesResponse{}, err
	}
	if strings.TrimSpace(corrID) == "" {
		return RelatedMessagesResponse{CorrelationID: "", Items: []RelatedMessageEntry{}}, nil
	}

	rows, err := db.Reader().QueryContext(ctx, `
		SELECT m.flow_id, COALESCE(f.name, m.flow_id), m.message_id, COALESCE(m.correlation_id, ''), m.status, m.received_at_ns
		FROM live_messages m
		LEFT JOIN flows f ON f.id = m.flow_id
		WHERE m.correlation_id = ?
		ORDER BY m.received_at_ns ASC, m.message_id ASC
		LIMIT 200`, corrID)
	if err != nil {
		return RelatedMessagesResponse{}, err
	}
	defer func() { _ = rows.Close() }()

	flowCache := make(map[string]bool)
	var items []RelatedMessageEntry
	for rows.Next() {
		var e RelatedMessageEntry
		if err := rows.Scan(&e.FlowID, &e.FlowName, &e.MessageID, &e.CorrelationID, &e.Status, &e.ReceivedAtNs); err != nil {
			return RelatedMessagesResponse{}, err
		}
		allowed, cached := flowCache[e.FlowID]
		if !cached {
			if flowStore != nil {
				if fl, fErr := flowStore.Get(ctx, e.FlowID); fErr == nil {
					allowed = scope.Allows(fl.ID, fl.Tags, fl.Group)
				} else {
					allowed = false
				}
			} else {
				allowed = scope.Allows(e.FlowID, nil, "")
			}
			flowCache[e.FlowID] = allowed
		}
		if !allowed {
			continue
		}
		items = append(items, e)
	}
	if items == nil {
		items = []RelatedMessageEntry{}
	}
	return RelatedMessagesResponse{CorrelationID: corrID, Items: items}, rows.Err()
}

func actorIDFromReq(r *http.Request) string {
	if ac, ok := AuthFromContext(r.Context()); ok && ac.Principal.ID != "" {
		return ac.Principal.ID
	}
	return "system"
}

func actorNameFromReq(r *http.Request) string {
	if ac, ok := AuthFromContext(r.Context()); ok && ac.Principal.Name != "" {
		return ac.Principal.Name
	}
	return "system"
}

func hasGlobalPerm(r *http.Request, eval *authz.Evaluator, perm authz.Perm) bool {
	if eval == nil {
		return false
	}
	ac, ok := AuthFromContext(r.Context())
	if !ok {
		return false
	}
	return eval.Authorize(ac.Principal, perm, authz.Resource{Kind: authz.ResourceSystem}) == nil
}

func normalizeJSONObj(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || !json.Valid(raw) {
		return json.RawMessage(`{}`)
	}
	return raw
}

func uniqueNodeID(nodes []flows.Node, base string) string {
	used := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		used[n.ID] = true
	}
	if !used[base] {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !used[cand] {
			return cand
		}
	}
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "flow"
	}
	return b.String()
}

func toStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
