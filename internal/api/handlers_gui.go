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

	"github.com/pjlammertyn/joy-connect/examples/flows"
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

// ConnectorFieldOption represents one labelled choice for radio or enum fields.
type ConnectorFieldOption struct {
	Value any    `json:"value"` // DO NOT add omitempty — false must serialize!
	Label string `json:"label"`
}

// ConnectorFieldCondition matches another field's effective value against any element in Values.
type ConnectorFieldCondition struct {
	Field  string `json:"field"`
	Values []any  `json:"values"` // slice avoids omitempty dropping boolean false
}

// ConnectorFieldSchema describes one JSON-Schema-like property for the Designer schema-form inspector.
type ConnectorFieldSchema struct {
	Name           string                    `json:"name"`
	Type           string                    `json:"type"` // string | integer | boolean | enum | radio | text | code | secret-ref | profile-ref
	Label          string                    `json:"label"`
	Required       bool                      `json:"required,omitempty"`
	Default        any                       `json:"default,omitempty"`
	Enum           []string                  `json:"enum,omitempty"`
	Options        []ConnectorFieldOption    `json:"options,omitempty"`
	Group          string                    `json:"group,omitempty"`
	Help           string                    `json:"help,omitempty"`
	ProfileType    string                    `json:"profile_type,omitempty"`
	VisibleWhen    []ConnectorFieldCondition `json:"visible_when,omitempty"`
	WarningWhen    []ConnectorFieldCondition `json:"warning_when,omitempty"`
	WarningMessage string                    `json:"warning_message,omitempty"`
}

// ConnectorDescriptor describes a built-in connector for the Designer palette and schema inspector.
type ConnectorDescriptor struct {
	Type                string                 `json:"type"`
	Kind                string                 `json:"kind"` // input | internal | output
	Label               string                 `json:"label"`
	Category            string                 `json:"category"`
	Description         string                 `json:"description"`
	DefaultInboundType  string                 `json:"default_inbound_type,omitempty"`
	DefaultOutboundType string                 `json:"default_outbound_type,omitempty"`
	Defaults            map[string]any         `json:"defaults,omitempty"`
	Fields              []ConnectorFieldSchema `json:"fields"`
}

// ConnectorListResponse wraps the connector catalog.
type ConnectorListResponse struct {
	Items []ConnectorDescriptor `json:"items"`
}

// DataTypeDescriptor describes configurable inbound and outbound properties for a canonical data type.
type DataTypeDescriptor struct {
	Type             string                 `json:"type"`
	Label            string                 `json:"label"`
	Description      string                 `json:"description"`
	InboundDefaults  map[string]any         `json:"inbound_defaults,omitempty"`
	InboundFields    []ConnectorFieldSchema `json:"inbound_fields"`
	OutboundDefaults map[string]any         `json:"outbound_defaults,omitempty"`
	OutboundFields   []ConnectorFieldSchema `json:"outbound_fields"`
}

// DataTypeListResponse wraps the built-in data type configuration catalog.
type DataTypeListResponse struct {
	Items []DataTypeDescriptor `json:"items"`
}

var builtInDataTypes = []DataTypeDescriptor{
	{
		Type:        "hl7v2",
		Label:       "HL7 v2.x",
		Description: "Pipe-delimited HL7 v2 messages (ADT, ORU, ORM, MDM, SIU, etc.).",
		InboundDefaults: map[string]any{
			"convert_line_breaks": true,
			"segment_delimiter":   `\r`,
			"max_size_bytes":      16777216,
			"max_segments":        100000,
			"batch_enabled":       false,
			"split_batch_by":      "msh_segment",
			"ack_mode":            "original",
			"ack_success_code":    "AA",
			"ack_error_code":      "AE",
			"ack_reject_code":     "AR",
			"ack_date_format":     "YYYYMMDDHHMMSS",
		},
		InboundFields: []ConnectorFieldSchema{
			{Name: "convert_line_breaks", Type: "boolean", Label: "Convert Line Breaks", Default: true, Group: "Serialization", Help: "Normalize LF/CRLF line breaks to CR when parsing."},
			{Name: "segment_delimiter", Type: "string", Label: "Segment Delimiter", Default: `\r`, Group: "Serialization", Help: `Use \r (default), \n, or \r\n.`},
			{Name: "max_size_bytes", Type: "integer", Label: "Max Message Size (bytes)", Default: 16777216, Group: "Serialization"},
			{Name: "max_segments", Type: "integer", Label: "Max Segments", Default: 100000, Group: "Serialization"},
			{Name: "batch_enabled", Type: "boolean", Label: "Split Batch Messages", Default: false, Group: "Batch"},
			{Name: "split_batch_by", Type: "enum", Label: "Split Batch By", Default: "msh_segment", Enum: []string{"msh_segment"}, Group: "Batch", VisibleWhen: []ConnectorFieldCondition{{Field: "batch_enabled", Values: []any{true}}}},
			{Name: "ack_mode", Type: "enum", Label: "ACK Mode", Default: "original", Enum: []string{"original", "enhanced", "auto"}, Group: "Response Generation", Help: "original (AA/AE/AR), enhanced (CA/CE/CR), or auto (MSH-15/MSH-16)."},
			{Name: "ack_success_code", Type: "enum", Label: "Successful ACK Code", Default: "AA", Enum: []string{"AA", "CA"}, Group: "Response Generation"},
			{Name: "ack_success_message", Type: "string", Label: "Successful ACK Message", Group: "Response Generation"},
			{Name: "ack_error_code", Type: "enum", Label: "Error ACK Code", Default: "AE", Enum: []string{"AE", "CE"}, Group: "Response Generation"},
			{Name: "ack_error_message", Type: "string", Label: "Error ACK Message", Group: "Response Generation"},
			{Name: "ack_reject_code", Type: "enum", Label: "Rejected ACK Code", Default: "AR", Enum: []string{"AR", "CR"}, Group: "Response Generation"},
			{Name: "ack_reject_message", Type: "string", Label: "Rejected ACK Message", Group: "Response Generation"},
			{Name: "ack_date_format", Type: "enum", Label: "Date Format", Default: "YYYYMMDDHHMMSS", Enum: []string{"YYYYMMDDHHMMSS", "YYYYMMDDHHMMSS.SSS", "YYYYMMDDHHMMSS+ZZZZ"}, Group: "Response Generation"},
		},
		OutboundDefaults: map[string]any{
			"segment_delimiter":   `\r`,
			"convert_line_breaks": true,
		},
		OutboundFields: []ConnectorFieldSchema{
			{Name: "segment_delimiter", Type: "string", Label: "Segment Delimiter", Default: `\r`, Group: "Serialization", Help: `Use \r (default), \n, or \r\n.`},
			{Name: "convert_line_breaks", Type: "boolean", Label: "Convert Line Breaks", Default: true, Group: "Serialization"},
		},
	},
	{
		Type:        "xml",
		Label:       "XML",
		Description: "XML documents with XXE protection and optional namespace stripping.",
		InboundDefaults: map[string]any{
			"strip_namespaces": false,
			"max_size_bytes":   16777216,
			"max_depth":        128,
			"batch_enabled":    false,
			"split_batch_by":   "element_name",
			"batch_level":      1,
		},
		InboundFields: []ConnectorFieldSchema{
			{Name: "strip_namespaces", Type: "boolean", Label: "Strip Namespaces", Default: false, Group: "Serialization", Help: "Remove xmlns declarations and element/attribute namespace URIs during parse."},
			{Name: "max_size_bytes", Type: "integer", Label: "Max Document Size (bytes)", Default: 16777216, Group: "Serialization"},
			{Name: "max_depth", Type: "integer", Label: "Max Element Depth", Default: 128, Group: "Serialization"},
			{Name: "batch_enabled", Type: "boolean", Label: "Split Batch XML", Default: false, Group: "Batch"},
			{Name: "split_batch_by", Type: "enum", Label: "Split Batch By", Default: "element_name", Enum: []string{"element_name", "level", "xpath"}, Group: "Batch", VisibleWhen: []ConnectorFieldCondition{{Field: "batch_enabled", Values: []any{true}}}},
			{Name: "batch_element_name", Type: "string", Label: "Element Name", Group: "Batch", VisibleWhen: []ConnectorFieldCondition{{Field: "batch_enabled", Values: []any{true}}, {Field: "split_batch_by", Values: []any{"element_name"}}}},
			{Name: "batch_level", Type: "integer", Label: "Level", Default: 1, Group: "Batch", VisibleWhen: []ConnectorFieldCondition{{Field: "batch_enabled", Values: []any{true}}, {Field: "split_batch_by", Values: []any{"level"}}}},
			{Name: "batch_xpath", Type: "string", Label: "XPath Query", Group: "Batch", VisibleWhen: []ConnectorFieldCondition{{Field: "batch_enabled", Values: []any{true}}, {Field: "split_batch_by", Values: []any{"xpath"}}}},
		},
		OutboundDefaults: map[string]any{
			"strip_namespaces": false,
		},
		OutboundFields: []ConnectorFieldSchema{
			{Name: "strip_namespaces", Type: "boolean", Label: "Strip Namespaces", Default: false, Group: "Serialization", Help: "Remove xmlns declarations and namespace URIs when serializing outbound XML."},
		},
	},
	{
		Type:        "json",
		Label:       "JSON",
		Description: "Lossless JSON documents preserving key order and numeric literals.",
		InboundDefaults: map[string]any{
			"max_size_bytes": 16777216,
			"max_depth":      128,
		},
		InboundFields: []ConnectorFieldSchema{
			{Name: "max_size_bytes", Type: "integer", Label: "Max Document Size (bytes)", Default: 16777216, Group: "Serialization"},
			{Name: "max_depth", Type: "integer", Label: "Max Nesting Depth", Default: 128, Group: "Serialization"},
		},
		OutboundDefaults: map[string]any{
			"pretty_print": false,
		},
		OutboundFields: []ConnectorFieldSchema{
			{Name: "pretty_print", Type: "boolean", Label: "Pretty-Print JSON", Default: false, Group: "Serialization"},
		},
	},
	{
		Type:        "fhir",
		Label:       "FHIR",
		Description: "HL7 FHIR R4, R4B, or R5 resources and Bundles in JSON or XML format.",
		InboundDefaults: map[string]any{
			"fhir_version":       "R4",
			"wire_format":        "json",
			"validate_structure": false,
			"max_size_bytes":     16777216,
			"max_depth":          128,
		},
		InboundFields: []ConnectorFieldSchema{
			{Name: "fhir_version", Type: "enum", Label: "FHIR Version", Default: "R4", Enum: []string{"R4", "R4B", "R5"}, Group: "Serialization"},
			{Name: "wire_format", Type: "enum", Label: "Wire Format", Default: "json", Enum: []string{"json", "xml"}, Group: "Serialization"},
			{Name: "validate_structure", Type: "boolean", Label: "Validate Structure on Parse", Default: false, Group: "Validation"},
			{Name: "max_size_bytes", Type: "integer", Label: "Max Resource Size (bytes)", Default: 16777216, Group: "Serialization"},
			{Name: "max_depth", Type: "integer", Label: "Max Nesting Depth", Default: 128, Group: "Serialization"},
		},
		OutboundDefaults: map[string]any{
			"fhir_version": "R4",
			"wire_format":  "json",
		},
		OutboundFields: []ConnectorFieldSchema{
			{Name: "fhir_version", Type: "enum", Label: "FHIR Version", Default: "R4", Enum: []string{"R4", "R4B", "R5"}, Group: "Serialization"},
			{Name: "wire_format", Type: "enum", Label: "Wire Format", Default: "json", Enum: []string{"json", "xml"}, Group: "Serialization"},
		},
	},
	{
		Type:        "dicom",
		Label:       "DICOM",
		Description: "DICOM Part 10 binary datasets and PS3.18 Annex F Canonical DICOM JSON.",
		InboundDefaults: map[string]any{
			"strict_vr":              true,
			"inline_limit_bytes":     65536,
			"max_inline_value_bytes": 16777216,
			"strip_private_tags":     false,
		},
		InboundFields: []ConnectorFieldSchema{
			{Name: "strict_vr", Type: "boolean", Label: "Strict VR Validation", Default: true, Group: "Serialization"},
			{Name: "inline_limit_bytes", Type: "integer", Label: "Bulk Data Offload Threshold (bytes)", Default: 65536, Group: "Serialization"},
			{Name: "max_inline_value_bytes", Type: "integer", Label: "Max Inline Value Size (bytes)", Default: 16777216, Group: "Serialization"},
			{Name: "strip_private_tags", Type: "boolean", Label: "Strip Private Tags", Default: false, Group: "Privacy"},
		},
		OutboundDefaults: map[string]any{
			"transfer_syntax_uid": "1.2.840.10008.1.2.1",
			"strict_vr":           true,
			"strip_private_tags":  false,
		},
		OutboundFields: []ConnectorFieldSchema{
			{Name: "transfer_syntax_uid", Type: "string", Label: "Default Transfer Syntax UID", Default: "1.2.840.10008.1.2.1", Group: "Serialization"},
			{Name: "strict_vr", Type: "boolean", Label: "Strict VR Validation", Default: true, Group: "Serialization"},
			{Name: "strip_private_tags", Type: "boolean", Label: "Strip Private Tags", Default: false, Group: "Privacy"},
		},
	},
	{
		Type:        "raw",
		Label:       "Raw / Unparsed",
		Description: "Opaque byte payloads passed through without structured parsing.",
		InboundDefaults: map[string]any{
			"charset":        "UTF-8",
			"max_size_bytes": 16777216,
		},
		InboundFields: []ConnectorFieldSchema{
			{Name: "charset", Type: "enum", Label: "Character Set", Default: "UTF-8", Enum: []string{"UTF-8", "ISO-8859-1", "windows-1252"}, Group: "Serialization"},
			{Name: "max_size_bytes", Type: "integer", Label: "Max Payload Size (bytes)", Default: 16777216, Group: "Serialization"},
		},
		OutboundDefaults: map[string]any{
			"charset": "UTF-8",
		},
		OutboundFields: []ConnectorFieldSchema{
			{Name: "charset", Type: "enum", Label: "Character Set", Default: "UTF-8", Enum: []string{"UTF-8", "ISO-8859-1", "windows-1252"}, Group: "Serialization"},
		},
	},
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

// InstallDemosResponse returns the created or updated demo flows.
type InstallDemosResponse struct {
	Items []flows.Flow `json:"items"`
}

func dbConnectionFields() []ConnectorFieldSchema {
	return []ConnectorFieldSchema{
		{Name: "connection_profile", Type: "string", Label: "Connection Profile (optional)", Group: "Database Connection", Help: "Name of a saved db connection profile. Overrides host/port/database/username when set."},
		{Name: "driver", Type: "enum", Label: "Driver", Default: "postgres", Enum: []string{"postgres", "mysql", "mssql", "sqlite"}, Group: "Database Connection"},
		{Name: "host", Type: "string", Label: "Host", Group: "Database Connection", VisibleWhen: []ConnectorFieldCondition{{Field: "driver", Values: []any{"postgres", "mysql", "mssql"}}}},
		{Name: "port", Type: "integer", Label: "Port", Group: "Database Connection", Help: "Default: 5432 (postgres), 3306 (mysql), 1433 (mssql).", VisibleWhen: []ConnectorFieldCondition{{Field: "driver", Values: []any{"postgres", "mysql", "mssql"}}}},
		{Name: "database", Type: "string", Label: "Database / File Path", Required: true, Group: "Database Connection"},
		{Name: "username", Type: "string", Label: "Username", Group: "Database Connection", VisibleWhen: []ConnectorFieldCondition{{Field: "driver", Values: []any{"postgres", "mysql", "mssql"}}}},
		{Name: "password_ref", Type: "secret-ref", Label: "Password (secret ref)", Group: "Database Connection", Help: "Use ${secret:db_password}. Plaintext passwords are rejected.", VisibleWhen: []ConnectorFieldCondition{{Field: "driver", Values: []any{"postgres", "mysql", "mssql"}}}},
		{
			Name: "encrypt", Type: "radio", Label: "TLS / Encryption", Default: true, Group: "Database Connection",
			Options: []ConnectorFieldOption{
				{Value: true, Label: "Enabled (verify server TLS — recommended)"},
				{Value: false, Label: "Disabled (plaintext — insecure)"},
			},
			VisibleWhen:    []ConnectorFieldCondition{{Field: "driver", Values: []any{"postgres", "mysql", "mssql"}}},
			WarningWhen:    []ConnectorFieldCondition{{Field: "encrypt", Values: []any{false}}},
			WarningMessage: "Security warning: Database transport encryption is disabled. Credentials and query results (including PHI) will travel in plaintext.",
		},
		{Name: "keep_connection_open", Type: "boolean", Label: "Keep Connection Open", Default: true, Group: "Database Connection"},
		{Name: "query_timeout_ms", Type: "integer", Label: "Query Timeout (ms)", Default: 10000, Group: "Database Connection"},
		{Name: "retries", Type: "integer", Label: "# of Retries on Error", Default: 3, Group: "Database Connection"},
		{Name: "retry_interval_ms", Type: "integer", Label: "Retry Interval (ms)", Default: 10000, Group: "Database Connection"},
	}
}

func vfsTransportFields(group string) []ConnectorFieldSchema {
	return []ConnectorFieldSchema{
		{Name: "vfs.scheme", Type: "enum", Label: "Method / VFS Scheme", Default: "local", Enum: []string{"local", "sftp", "smb"}, Group: group},
		{Name: "vfs.base_path", Type: "string", Label: "Base Path / Root", Group: group, Help: "Confined root directory on local disk, SFTP server, or SMB share."},
		{Name: "directory", Type: "string", Label: "Subdirectory", Required: true, Group: group},
		{Name: "vfs.host", Type: "string", Label: "Remote Host", Group: group, VisibleWhen: []ConnectorFieldCondition{{Field: "vfs.scheme", Values: []any{"sftp", "smb"}}}},
		{Name: "vfs.port", Type: "integer", Label: "Remote Port", Group: group, Help: "Default: 22 (SFTP), 445 (SMB).", VisibleWhen: []ConnectorFieldCondition{{Field: "vfs.scheme", Values: []any{"sftp", "smb"}}}},
		{Name: "vfs.username", Type: "string", Label: "Username", Group: group, VisibleWhen: []ConnectorFieldCondition{{Field: "vfs.scheme", Values: []any{"sftp", "smb"}}}},
		{Name: "vfs.password_ref", Type: "secret-ref", Label: "Password (secret ref)", Group: group, VisibleWhen: []ConnectorFieldCondition{{Field: "vfs.scheme", Values: []any{"sftp", "smb"}}}},
		{Name: "vfs.auth_method", Type: "enum", Label: "SFTP Auth Method", Default: "password", Enum: []string{"password", "private_key"}, Group: group, VisibleWhen: []ConnectorFieldCondition{{Field: "vfs.scheme", Values: []any{"sftp"}}}},
		{Name: "vfs.private_key_ref", Type: "secret-ref", Label: "SFTP Private Key (secret ref)", Group: group, VisibleWhen: []ConnectorFieldCondition{{Field: "vfs.scheme", Values: []any{"sftp"}}, {Field: "vfs.auth_method", Values: []any{"private_key"}}}},
		{
			Name: "vfs.host_key_verification", Type: "enum", Label: "Host Key Verification", Default: "known_hosts", Enum: []string{"known_hosts", "pinned", "tofu", "insecure"}, Group: group,
			VisibleWhen:    []ConnectorFieldCondition{{Field: "vfs.scheme", Values: []any{"sftp"}}},
			WarningWhen:    []ConnectorFieldCondition{{Field: "vfs.host_key_verification", Values: []any{"insecure"}}},
			WarningMessage: "Security warning: SFTP host key verification is disabled. This connection is vulnerable to man-in-the-middle attacks.",
		},
		{Name: "vfs.share", Type: "string", Label: "SMB Share", Group: group, VisibleWhen: []ConnectorFieldCondition{{Field: "vfs.scheme", Values: []any{"smb"}}}},
		{Name: "vfs.domain", Type: "string", Label: "SMB Domain", Group: group, VisibleWhen: []ConnectorFieldCondition{{Field: "vfs.scheme", Values: []any{"smb"}}}},
		{Name: "vfs.require_encryption", Type: "boolean", Label: "Require SMB Encryption", Default: true, Group: group, VisibleWhen: []ConnectorFieldCondition{{Field: "vfs.scheme", Values: []any{"smb"}}}},
		{Name: "vfs.connect_timeout_ms", Type: "integer", Label: "Connect Timeout (ms)", Default: 10000, Group: group, VisibleWhen: []ConnectorFieldCondition{{Field: "vfs.scheme", Values: []any{"sftp", "smb"}}}},
		{Name: "vfs.op_timeout_ms", Type: "integer", Label: "Operation Timeout (ms)", Default: 30000, Group: group, VisibleWhen: []ConnectorFieldCondition{{Field: "vfs.scheme", Values: []any{"sftp", "smb"}}}},
	}
}

func serverTLSFields(labelPrefix, warnMsg string) []ConnectorFieldSchema {
	return []ConnectorFieldSchema{
		{
			Name: "tls.enabled", Type: "radio", Label: labelPrefix + " over TLS", Default: true, Group: "TLS & Security",
			Options: []ConnectorFieldOption{
				{Value: true, Label: "Enabled (TLS — recommended)"},
				{Value: false, Label: "Disabled (Plaintext — insecure)"},
			},
			WarningWhen:    []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{false}}},
			WarningMessage: warnMsg,
		},
		{Name: "tls.cert_ref", Type: "secret-ref", Label: "Server Certificate (secret ref or PEM path)", Required: true, Group: "TLS & Security", VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}}},
		{Name: "tls.key_ref", Type: "secret-ref", Label: "Server Private Key (secret ref or PEM path)", Required: true, Group: "TLS & Security", VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}}},
		{Name: "tls.min_version", Type: "enum", Label: "Minimum TLS Version", Default: "1.2", Enum: []string{"1.2", "1.3"}, Group: "TLS & Security", VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}}},
		{
			Name: "tls.client_auth", Type: "radio", Label: "Mutual TLS (mTLS) Client Auth", Default: "none", Group: "TLS & Security",
			Options: []ConnectorFieldOption{
				{Value: "none", Label: "Disabled (server TLS only)"},
				{Value: "request", Label: "Optional (verify if presented)"},
				{Value: "require", Label: "Required (enforce client cert)"},
			},
			VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}},
		},
		{Name: "tls.client_ca_ref", Type: "secret-ref", Label: "Client CA Bundle (secret ref or PEM path)", Required: true, Group: "TLS & Security", VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}, {Field: "tls.client_auth", Values: []any{"request", "require"}}}},
	}
}

func clientTLSFields(labelPrefix, warnMsg string) []ConnectorFieldSchema {
	return []ConnectorFieldSchema{
		{
			Name: "tls.enabled", Type: "radio", Label: labelPrefix + " over TLS", Default: true, Group: "TLS & Security",
			Options: []ConnectorFieldOption{
				{Value: true, Label: "Enabled (TLS — recommended)"},
				{Value: false, Label: "Disabled (Plaintext — insecure)"},
			},
			WarningWhen:    []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{false}}},
			WarningMessage: warnMsg,
		},
		{Name: "tls.ca_ref", Type: "secret-ref", Label: "Trusted CA Bundle (optional)", Group: "TLS & Security", VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}}},
		{Name: "tls.server_name", Type: "string", Label: "TLS Server Name / SNI (optional)", Group: "TLS & Security", VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}}},
		{Name: "tls.min_version", Type: "enum", Label: "Minimum TLS Version", Default: "1.2", Enum: []string{"1.2", "1.3"}, Group: "TLS & Security", VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}}},
		{Name: "tls.mtls_enabled", Type: "boolean", Label: "Enable Mutual TLS (mTLS) Client Cert", Default: false, Group: "TLS & Security", VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}}},
		{Name: "tls.client_cert_ref", Type: "secret-ref", Label: "Client Certificate (secret ref or PEM path)", Required: true, Group: "TLS & Security", VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}, {Field: "tls.mtls_enabled", Values: []any{true}}}},
		{Name: "tls.client_key_ref", Type: "secret-ref", Label: "Client Private Key (secret ref or PEM path)", Required: true, Group: "TLS & Security", VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}, {Field: "tls.mtls_enabled", Values: []any{true}}}},
	}
}

func appendFields(groups ...[]ConnectorFieldSchema) []ConnectorFieldSchema {
	var out []ConnectorFieldSchema
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

var builtInConnectors = []ConnectorDescriptor{
	{
		Type: "mllp", Kind: "input", Label: "MLLP Listener", Category: "HL7 v2",
		Description:        "Receive HL7 v2 messages over TCP/TLS MLLP with ACK policy.",
		DefaultInboundType: "hl7v2",
		Defaults: map[string]any{
			"listen_address":   "127.0.0.1",
			"port":             6661,
			"ack_policy":       "ON_RECEIPT_STORED",
			"ack_mode":         "original",
			"expect_ack":       true,
			"max_connections":  64,
			"max_message_size": 16777216,
			"tls": map[string]any{
				"enabled":     true,
				"min_version": "1.2",
				"client_auth": "none",
			},
		},
		Fields: []ConnectorFieldSchema{
			{Name: "listen_address", Type: "string", Label: "Listen Address", Default: "127.0.0.1", Required: true, Group: "Listener Settings"},
			{Name: "port", Type: "integer", Label: "Port", Default: 6661, Required: true, Group: "Listener Settings"},
			{Name: "max_connections", Type: "integer", Label: "Max Connections", Default: 64, Group: "Listener Settings"},
			{Name: "max_conns_per_ip", Type: "integer", Label: "Max Connections per IP", Default: 16, Group: "Listener Settings"},
			{Name: "max_message_size", Type: "integer", Label: "Max Message Size (bytes)", Default: 16777216, Group: "Listener Settings"},
			{Name: "allowed_cidrs", Type: "string", Label: "Allowed CIDRs (CSV, optional)", Group: "Listener Settings"},
			{Name: "idle_timeout_ms", Type: "integer", Label: "Idle Timeout (ms)", Default: 0, Group: "Timeouts"},
			{Name: "receive_timeout_ms", Type: "integer", Label: "Receive Timeout (ms)", Default: 30000, Group: "Timeouts"},
			{Name: "write_timeout_ms", Type: "integer", Label: "Write Timeout (ms)", Default: 10000, Group: "Timeouts"},
			{Name: "ack_policy", Type: "enum", Label: "ACK Policy", Default: "ON_RECEIPT_STORED", Enum: []string{"ON_RECEIPT_STORED", "AFTER_SOURCE_PROCESSING", "AFTER_ALL_DESTINATIONS"}, Group: "HL7 v2 ACK Settings"},
			{Name: "ack_mode", Type: "enum", Label: "ACK Mode", Default: "original", Enum: []string{"original", "enhanced", "auto"}, Group: "HL7 v2 ACK Settings"},
			{Name: "expect_ack", Type: "boolean", Label: "Respond with ACK", Default: true, Group: "HL7 v2 ACK Settings"},
			{Name: "nak_on_error", Type: "enum", Label: "NAK Code on Error", Default: "AE", Enum: []string{"AE", "AR"}, Group: "HL7 v2 ACK Settings"},
			{Name: "ack_error_detail", Type: "boolean", Label: "Include Error Detail in ACK", Default: false, Group: "HL7 v2 ACK Settings"},
			{
				Name: "tls.enabled", Type: "radio", Label: "MLLP over TLS", Default: true, Group: "TLS & Security",
				Options: []ConnectorFieldOption{
					{Value: true, Label: "Enabled (MLLP over TLS — recommended)"},
					{Value: false, Label: "Disabled (Plaintext TCP — insecure)"},
				},
				WarningWhen:    []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{false}}},
				WarningMessage: "Security warning: MLLP over TLS is disabled. HL7 v2 messages (including PHI) will be transmitted in plaintext without encryption or transport authentication. Only disable TLS on isolated loopback links or behind joy-connect-mllp-proxy.",
			},
			{
				Name: "tls.cert_ref", Type: "secret-ref", Label: "Server Certificate (secret ref or PEM path)", Required: true, Group: "TLS & Security",
				Help:        "Secret ref (${secret:mllp_server_cert}) or path to PEM certificate chain.",
				VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}},
			},
			{
				Name: "tls.key_ref", Type: "secret-ref", Label: "Server Private Key (secret ref or PEM path)", Required: true, Group: "TLS & Security",
				Help:        "Secret ref (${secret:mllp_server_key}) or path to PEM private key.",
				VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}},
			},
			{
				Name: "tls.min_version", Type: "enum", Label: "Minimum TLS Version", Default: "1.2", Enum: []string{"1.2", "1.3"}, Group: "TLS & Security",
				VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}},
			},
			{
				Name: "tls.client_auth", Type: "radio", Label: "Mutual TLS (mTLS) Client Authentication", Default: "none", Group: "TLS & Security",
				Options: []ConnectorFieldOption{
					{Value: "none", Label: "Disabled (server TLS only)"},
					{Value: "request", Label: "Optional (verify client certificate if presented)"},
					{Value: "require", Label: "Required (enforce client certificate)"},
				},
				Help:        "Optional mutual TLS: verify client certificates against a trusted CA bundle.",
				VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}},
			},
			{
				Name: "tls.client_ca_ref", Type: "secret-ref", Label: "Client CA Bundle (secret ref or PEM path)", Required: true, Group: "TLS & Security",
				Help:        "Trusted CA PEM bundle used to verify client certificates for mTLS.",
				VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}, {Field: "tls.client_auth", Values: []any{"request", "require"}}},
			},
			{
				Name: "tls.allow_peers", Type: "string", Label: "Allowed Peer Matchers (optional)", Group: "TLS & Security",
				Help:        "Optional comma-separated allow-list (e.g. cn=ehr-sender, san=ehr.local, sha256=<64-hex>).",
				VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}, {Field: "tls.client_auth", Values: []any{"require"}}},
			},
		},
	},
	{
		Type: "file", Kind: "input", Label: "File / SFTP / SMB Reader", Category: "Files",
		Description:        "Poll local, SFTP, or SMB directories atomically with idempotency.",
		DefaultInboundType: "raw",
		Defaults: map[string]any{
			"vfs":              map[string]any{"scheme": "local"},
			"directory":        "/var/lib/joy-connect/inbox",
			"poll_interval_ms": 5000,
			"batch_mode":       "none",
			"post_process":     "delete",
			"collision_policy": "suffix",
		},
		Fields: appendFields(
			vfsTransportFields("Connection & Transport"),
			[]ConnectorFieldSchema{
				{Name: "poll_interval_ms", Type: "integer", Label: "Poll Interval (ms)", Default: 5000, Group: "Polling & Filtering"},
				{Name: "quiet_period_ms", Type: "integer", Label: "File Age / Quiet Period (ms)", Default: 1000, Group: "Polling & Filtering"},
				{Name: "include_glob", Type: "string", Label: "Filename Include Glob", Default: "*", Group: "Polling & Filtering"},
				{Name: "exclude_glob", Type: "string", Label: "Filename Exclude Glob", Group: "Polling & Filtering"},
				{Name: "include_regex", Type: "string", Label: "Filename Include RegEx", Group: "Polling & Filtering"},
				{Name: "exclude_regex", Type: "string", Label: "Filename Exclude RegEx", Group: "Polling & Filtering"},
				{Name: "max_file_size", Type: "integer", Label: "Max File Size (bytes)", Default: 67108864, Group: "Polling & Filtering"},
				{Name: "batch_mode", Type: "enum", Label: "Batch Split Mode", Default: "none", Enum: []string{"none", "hl7v2", "lines", "json_array"}, Group: "Polling & Filtering"},
				{Name: "max_batch_items", Type: "integer", Label: "Max Batch Items", Default: 0, Group: "Polling & Filtering", VisibleWhen: []ConnectorFieldCondition{{Field: "batch_mode", Values: []any{"hl7v2", "lines", "json_array"}}}},
				{Name: "post_process", Type: "enum", Label: "After Processing Action", Default: "delete", Enum: []string{"delete", "move", "none"}, Group: "After Processing & Errors"},
				{Name: "move_to_dir", Type: "string", Label: "Move-to Directory", Required: true, Group: "After Processing & Errors", VisibleWhen: []ConnectorFieldCondition{{Field: "post_process", Values: []any{"move"}}}},
				{Name: "collision_policy", Type: "enum", Label: "Collision Policy", Default: "suffix", Enum: []string{"suffix", "overwrite", "fail"}, Group: "After Processing & Errors", VisibleWhen: []ConnectorFieldCondition{{Field: "post_process", Values: []any{"move"}}}},
				{Name: "error_dir", Type: "string", Label: "Error Move-to Directory", Group: "After Processing & Errors"},
				{Name: "seen_retention_days", Type: "integer", Label: "Seen File Retention (days)", Default: 30, Group: "After Processing & Errors"},
			},
		),
	},
	{
		Type: "db-reader", Kind: "input", Label: "Database Reader", Category: "Database",
		Description:        "Poll PostgreSQL, MySQL, MSSQL, or SQLite with parameterized post-process SQL.",
		DefaultInboundType: "json",
		Defaults: map[string]any{
			"driver":               "postgres",
			"encrypt":              true,
			"keep_connection_open": true,
			"poll_interval_ms":     5000,
			"poll_once_on_start":   false,
			"aggregate_results":    false,
			"fetch_size":           1000,
			"query_timeout_ms":     10000,
			"retries":              3,
			"retry_interval_ms":    10000,
			"post_process_mode":    "never",
			"encoding":             "UTF-8",
		},
		Fields: appendFields(
			[]ConnectorFieldSchema{
				{Name: "poll_interval_ms", Type: "integer", Label: "Poll Interval (ms)", Default: 5000, Group: "Polling Settings"},
				{Name: "poll_once_on_start", Type: "boolean", Label: "Poll Once on Start", Default: false, Group: "Polling Settings"},
			},
			dbConnectionFields(),
			[]ConnectorFieldSchema{
				{
					Name: "aggregate_results", Type: "radio", Label: "Aggregate Results", Default: false, Group: "Query Settings",
					Options: []ConnectorFieldOption{
						{Value: false, Label: "No (emit one message per row)"},
						{Value: true, Label: "Yes (emit one JSON array message)"},
					},
				},
				{Name: "fetch_size", Type: "integer", Label: "Fetch Size (max rows)", Default: 1000, Group: "Query Settings"},
				{Name: "encoding", Type: "enum", Label: "Encoding", Default: "UTF-8", Enum: []string{"UTF-8", "ISO-8859-1", "windows-1252"}, Group: "Query Settings"},
				{Name: "sql", Type: "text", Label: "SQL Query (SELECT / WITH)", Required: true, Group: "Query Settings"},
				{
					Name: "post_process_mode", Type: "radio", Label: "Run Post-Process SQL", Default: "never", Group: "Post-Process SQL",
					Options: []ConnectorFieldOption{
						{Value: "never", Label: "Never"},
						{Value: "after_each", Label: "After each message"},
						{Value: "after_all", Label: "Once after all messages"},
					},
				},
				{Name: "post_process_sql", Type: "text", Label: "Post-Process SQL (use :column params)", Group: "Post-Process SQL", VisibleWhen: []ConnectorFieldCondition{{Field: "post_process_mode", Values: []any{"after_each", "after_all"}}}},
			},
		),
	},
	{
		Type: "http-listener", Kind: "input", Label: "HTTP / REST Listener", Category: "Web Services",
		Description:        "Receive REST, Webhook, or JSON/XML HTTP requests with auth and TLS.",
		DefaultInboundType: "json",
		Defaults: map[string]any{
			"listen_address":        "127.0.0.1",
			"port":                  0,
			"base_path":             "/ingest",
			"allowed_methods":       "POST",
			"max_body_bytes":        16777216,
			"receive_timeout_ms":    30000,
			"auth_type":             "none",
			"response_content_type": "application/json",
			"response_status_code":  202,
			"tls":                   map[string]any{"enabled": true, "min_version": "1.2", "client_auth": "none"},
		},
		Fields: appendFields(
			[]ConnectorFieldSchema{
				{Name: "listen_address", Type: "string", Label: "Listen Address", Default: "127.0.0.1", Group: "Listener Settings"},
				{Name: "port", Type: "integer", Label: "Local Port (0 = virtual / SubmitMessage)", Default: 0, Group: "Listener Settings"},
				{Name: "base_path", Type: "string", Label: "Base Context Path", Default: "/ingest", Required: true, Group: "Listener Settings"},
				{Name: "allowed_methods", Type: "string", Label: "Allowed Methods (CSV)", Default: "POST", Group: "Listener Settings"},
				{Name: "receive_timeout_ms", Type: "integer", Label: "Receive Timeout (ms)", Default: 30000, Group: "Listener Settings"},
				{Name: "max_body_bytes", Type: "integer", Label: "Max Body Size (bytes)", Default: 16777216, Group: "Listener Settings"},
				{Name: "auth_type", Type: "enum", Label: "Authentication Type", Default: "none", Enum: []string{"none", "basic", "bearer", "hmac"}, Group: "HTTP Authentication"},
				{Name: "username", Type: "string", Label: "Username", Group: "HTTP Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"basic"}}}},
				{Name: "password_ref", Type: "secret-ref", Label: "Password (secret ref)", Group: "HTTP Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"basic"}}}},
				{Name: "token_ref", Type: "secret-ref", Label: "Bearer Token (secret ref)", Group: "HTTP Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"bearer"}}}},
				{Name: "hmac_header", Type: "string", Label: "HMAC Signature Header", Default: "X-Signature-256", Group: "HTTP Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"hmac"}}}},
				{Name: "hmac_secret_ref", Type: "secret-ref", Label: "HMAC Secret (secret ref)", Group: "HTTP Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"hmac"}}}},
				{Name: "require_hmac_timestamp", Type: "boolean", Label: "Require Timestamp Replay Check", Default: true, Group: "HTTP Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"hmac"}}}},
				{Name: "response_content_type", Type: "string", Label: "Response Content-Type", Default: "application/json", Group: "Response Settings"},
				{Name: "response_status_code", Type: "integer", Label: "Response Status Code", Default: 202, Group: "Response Settings"},
				{Name: "response_headers", Type: "text", Label: "Response Headers (Name: Value per line)", Group: "Response Settings"},
			},
			serverTLSFields("HTTPS", "Security warning: HTTPS is disabled. Inbound HTTP payloads and credentials will be transmitted in plaintext."),
		),
	},
	{
		Type: "soap-listener", Kind: "input", Label: "SOAP Web Service Listener", Category: "Web Services",
		Description:        "Receive SOAP 1.1/1.2 XML envelopes with optional WSDL and WS-Security.",
		DefaultInboundType: "xml",
		Defaults: map[string]any{
			"listen_address":      "127.0.0.1",
			"port":                0,
			"base_path":           "/soap",
			"max_body_bytes":      16777216,
			"ws_security_enabled": false,
			"ws_require_digest":   true,
			"tls":                 map[string]any{"enabled": true, "min_version": "1.2", "client_auth": "none"},
		},
		Fields: appendFields(
			[]ConnectorFieldSchema{
				{Name: "listen_address", Type: "string", Label: "Listen Address", Default: "127.0.0.1", Group: "Listener Settings"},
				{Name: "port", Type: "integer", Label: "Local Port (0 = virtual)", Default: 0, Group: "Listener Settings"},
				{Name: "base_path", Type: "string", Label: "Base Path", Default: "/soap", Required: true, Group: "Listener Settings"},
				{Name: "max_body_bytes", Type: "integer", Label: "Max Envelope Size (bytes)", Default: 16777216, Group: "Listener Settings"},
				{Name: "wsdl_document", Type: "text", Label: "WSDL Document (served on GET ?wsdl)", Group: "Listener Settings"},
				{Name: "ws_security_enabled", Type: "boolean", Label: "Enable WS-Security UsernameToken", Default: false, Group: "WS-Security"},
				{Name: "ws_username", Type: "string", Label: "WS-Security Username", Group: "WS-Security", VisibleWhen: []ConnectorFieldCondition{{Field: "ws_security_enabled", Values: []any{true}}}},
				{Name: "ws_password_ref", Type: "secret-ref", Label: "WS-Security Password (secret ref)", Group: "WS-Security", VisibleWhen: []ConnectorFieldCondition{{Field: "ws_security_enabled", Values: []any{true}}}},
				{Name: "ws_require_digest", Type: "boolean", Label: "Require PasswordDigest", Default: true, Group: "WS-Security", VisibleWhen: []ConnectorFieldCondition{{Field: "ws_security_enabled", Values: []any{true}}}},
			},
			serverTLSFields("SOAP HTTPS", "Security warning: HTTPS is disabled for the SOAP listener. XML envelopes and WS-Security tokens may be exposed in plaintext."),
		),
	},
	{
		Type: "fhir-listener", Kind: "input", Label: "FHIR Write Listener", Category: "FHIR",
		Description:        "Write-only FHIR R4/R4B/R5 ingestion endpoint with CapabilityStatement and optional XML.",
		DefaultInboundType: "fhir",
		Defaults:           map[string]any{"base_path": "/fhir", "version": "R4", "allow_xml": false, "auth_type": "none", "max_body_bytes": 16777216},
		Fields: []ConnectorFieldSchema{
			{Name: "base_path", Type: "string", Label: "Base Path", Default: "/fhir", Required: true, Group: "Listener Settings"},
			{Name: "version", Type: "enum", Label: "FHIR Version", Default: "R4", Enum: []string{"R4", "R4B", "R5"}, Group: "Listener Settings"},
			{Name: "allow_xml", Type: "boolean", Label: "Allow FHIR XML", Default: false, Group: "Listener Settings"},
			{Name: "max_body_bytes", Type: "integer", Label: "Max Payload Size (bytes)", Default: 16777216, Group: "Listener Settings"},
			{Name: "auth_type", Type: "enum", Label: "Authentication Type", Default: "none", Enum: []string{"none", "bearer", "basic"}, Group: "Authentication"},
			{Name: "token_ref", Type: "secret-ref", Label: "Bearer Token (secret ref)", Group: "Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"bearer"}}}},
			{Name: "username", Type: "string", Label: "Username", Group: "Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"basic"}}}},
			{Name: "password_ref", Type: "secret-ref", Label: "Password (secret ref)", Group: "Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"basic"}}}},
		},
	},
	{
		Type: "fhir-bulk", Kind: "input", Label: "FHIR Bulk Data ($export)", Category: "FHIR",
		Description:        "Asynchronous FHIR Bulk Data Access IG NDJSON poller with checkpoint resume.",
		DefaultInboundType: "fhir",
		Defaults:           map[string]any{"scope": "", "commit_batch": 100, "poll_interval_ms": 60000},
		Fields: []ConnectorFieldSchema{
			{Name: "base_url", Type: "string", Label: "FHIR Base URL", Required: true, Group: "Bulk Export Settings"},
			{Name: "scope", Type: "string", Label: "Export Scope (e.g. Group/1)", Group: "Bulk Export Settings"},
			{Name: "commit_batch", Type: "integer", Label: "Commit Batch Lines", Default: 100, Group: "Bulk Export Settings"},
			{Name: "poll_interval_ms", Type: "integer", Label: "Poll Interval (ms)", Default: 60000, Group: "Bulk Export Settings"},
		},
	},
	{
		Type: "dicom-scp", Kind: "input", Label: "DICOM Listener (SCP)", Category: "DICOM",
		Description:        "Receive DICOM C-STORE, C-ECHO, Modality Worklist C-FIND, Storage Commitment (N-ACTION), and MPPS (N-CREATE/N-SET).",
		DefaultInboundType: "dicom",
		Defaults: map[string]any{
			"listen_address":     "127.0.0.1",
			"called_ae":          "JOY_CONNECT_SCP",
			"port":               11112,
			"max_pdu":            16384,
			"worklist_provider":  false,
			"storage_commitment": false,
			"mpps_provider":      false,
			"tls":                map[string]any{"enabled": true, "min_version": "1.2", "client_auth": "none"},
		},
		Fields: appendFields(
			[]ConnectorFieldSchema{
				{Name: "listen_address", Type: "string", Label: "Listen Address", Default: "127.0.0.1", Group: "Listener Settings"},
				{Name: "port", Type: "integer", Label: "Local Port", Default: 11112, Required: true, Group: "Listener Settings"},
				{Name: "called_ae", Type: "string", Label: "Called AE Title", Default: "JOY_CONNECT_SCP", Required: true, Group: "Listener Settings"},
				{Name: "allowed_calling_aes", Type: "string", Label: "Allowed Calling AE Titles (CSV)", Group: "Listener Settings"},
				{Name: "max_pdu", Type: "integer", Label: "Max PDU Length (bytes)", Default: 16384, Group: "Listener Settings"},
				{Name: "worklist_provider", Type: "boolean", Label: "Enable MWL C-FIND Provider", Default: false, Group: "DIMSE Services"},
				{Name: "storage_commitment", Type: "boolean", Label: "Enable Storage Commitment Push Model SCP", Default: false, Group: "DIMSE Services"},
				{Name: "mpps_provider", Type: "boolean", Label: "Enable MPPS SCP (N-CREATE / N-SET)", Default: false, Group: "DIMSE Services"},
			},
			serverTLSFields("DICOM", "Security warning: DICOM TLS is disabled. Medical imaging metadata and pixel data will be transmitted in plaintext."),
		),
	},
	{
		Type: "flow-reader", Kind: "input", Label: "Flow Reader", Category: "Cross-Flow",
		Description:        "Receive durable, deduplicated hand-offs from upstream Flows.",
		DefaultInboundType: "raw",
		Defaults:           map[string]any{"accept_from": []string{}},
		Fields: []ConnectorFieldSchema{
			{Name: "accept_from", Type: "string", Label: "Accept From Flows (CSV)"},
		},
	},
	{
		Type: "script-source", Kind: "input", Label: "Script Poller", Category: "Scripting",
		Description:        "Custom Lua or JavaScript poll(ctx) source with durable SQLite checkpoints.",
		DefaultInboundType: "raw",
		Defaults:           map[string]any{"interval_ms": 60000, "wait_for_completion": true, "language": ""},
		Fields: []ConnectorFieldSchema{
			{Name: "interval_ms", Type: "integer", Label: "Interval (ms)", Default: 60000, Help: "Default poll delay; scripts can override dynamically via ctx.set_interval_ms(ms)."},
			{Name: "wait_for_completion", Type: "boolean", Label: "Wait for ACK / Completion Before Next Emit", Default: true, Help: "Stop-and-wait backpressure: only emit the next message after the previous one completes (or returns its ACK/NACK)."},
			{Name: "language", Type: "enum", Label: "Script Language", Default: "", Options: []ConnectorFieldOption{
				{Value: "", Label: "Inherit flow default"},
				{Value: "lua", Label: "Lua"},
				{Value: "js", Label: "JavaScript"},
			}},
			{Name: "code", Type: "code", Label: "poll(ctx) Script"},
		},
	},
	{
		Type: "script", Kind: "internal", Label: "Transform / Filter", Category: "Transform",
		Description: "Sandboxed Lua 5.1 or JavaScript filter and transformation stage with std.* libraries.",
		Defaults:    map[string]any{},
		Fields:      []ConnectorFieldSchema{},
	},
	{
		Type: "hl7-to-fhir", Kind: "internal", Label: "HL7 v2 -> FHIR Mapper", Category: "Transform",
		Description:         "Convert HL7 v2 ADT/ORU/ORM into FHIR R4 Bundles via std.v2tofhir.",
		DefaultOutboundType: "fhir",
		Defaults:            map[string]any{"fhir_version": "R4"},
		Fields: []ConnectorFieldSchema{
			{Name: "fhir_version", Type: "enum", Label: "FHIR Version", Default: "R4", Enum: []string{"R4", "R4B", "R5"}},
		},
	},
	{
		Type: "dicom-deidentify", Kind: "internal", Label: "DICOM De-identifier (PS3.15)", Category: "DICOM",
		Description:         "Apply PS3.15 Basic Application Level Confidentiality Profile with keyed UID/date mapping.",
		DefaultOutboundType: "dicom",
		Defaults:            map[string]any{"profile": "basic", "reject_burned_in": true, "date_shift_days": 30},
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
		Description:         "Deliver HL7 v2 messages over TCP/TLS MLLP with ACK verification.",
		DefaultOutboundType: "hl7v2",
		Defaults: map[string]any{
			"host":                "127.0.0.1",
			"port":                6661,
			"keep_connection":     true,
			"connect_timeout_ms":  5000,
			"write_timeout_ms":    10000,
			"response_timeout_ms": 30000,
			"max_message_size":    16777216,
			"expect_ack":          true,
			"ack_correlation":     "strict",
			"on_ae":               "error",
			"on_ar":               "error",
			"on_garbage_ack":      "retry",
			"tls": map[string]any{
				"enabled":      true,
				"min_version":  "1.2",
				"mtls_enabled": false,
			},
		},
		Fields: []ConnectorFieldSchema{
			{Name: "host", Type: "string", Label: "Remote Host", Required: true, Group: "Connection Settings"},
			{Name: "port", Type: "integer", Label: "Remote Port", Default: 6661, Required: true, Group: "Connection Settings"},
			{Name: "keep_connection", Type: "boolean", Label: "Keep Connection Open", Default: true, Group: "Connection Settings"},
			{Name: "idle_close_ms", Type: "integer", Label: "Idle Close Timeout (ms)", Default: 0, Group: "Connection Settings"},
			{Name: "connect_timeout_ms", Type: "integer", Label: "Connect Timeout (ms)", Default: 5000, Group: "Connection Settings"},
			{Name: "write_timeout_ms", Type: "integer", Label: "Write Timeout (ms)", Default: 10000, Group: "Connection Settings"},
			{Name: "response_timeout_ms", Type: "integer", Label: "Response Timeout (ms)", Default: 30000, Group: "Connection Settings"},
			{Name: "max_message_size", Type: "integer", Label: "Max Message Size (bytes)", Default: 16777216, Group: "Connection Settings"},
			{Name: "expect_ack", Type: "boolean", Label: "Expect ACK Response", Default: true, Group: "ACK Handling"},
			{Name: "ack_correlation", Type: "enum", Label: "ACK MSH-10 Correlation", Default: "strict", Enum: []string{"strict", "lenient"}, Group: "ACK Handling"},
			{Name: "on_ae", Type: "enum", Label: "On Application Error (AE)", Default: "error", Enum: []string{"error", "retry", "sent"}, Group: "ACK Handling"},
			{Name: "on_ar", Type: "enum", Label: "On Application Reject (AR)", Default: "error", Enum: []string{"error", "retry", "sent"}, Group: "ACK Handling"},
			{Name: "on_garbage_ack", Type: "enum", Label: "On Malformed ACK", Default: "retry", Enum: []string{"retry", "error", "sent"}, Group: "ACK Handling"},
			{
				Name: "tls.enabled", Type: "radio", Label: "MLLP over TLS", Default: true, Group: "TLS & Security",
				Options: []ConnectorFieldOption{
					{Value: true, Label: "Enabled (MLLP over TLS — recommended)"},
					{Value: false, Label: "Disabled (Plaintext TCP — insecure)"},
				},
				WarningWhen:    []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{false}}},
				WarningMessage: "Security warning: MLLP over TLS is disabled. Outbound HL7 v2 messages (including PHI) will be sent in plaintext without encryption or server certificate verification.",
			},
			{
				Name: "tls.ca_ref", Type: "secret-ref", Label: "Trusted CA Bundle (optional)", Group: "TLS & Security",
				Help:        "Secret ref (${secret:mllp_ca}) or path to PEM CA bundle. Leave empty to use system root CAs.",
				VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}},
			},
			{
				Name: "tls.server_name", Type: "string", Label: "TLS Server Name / SNI (optional)", Group: "TLS & Security",
				Help:        "Override hostname for SNI and certificate verification (defaults to Remote Host).",
				VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}},
			},
			{
				Name: "tls.min_version", Type: "enum", Label: "Minimum TLS Version", Default: "1.2", Enum: []string{"1.2", "1.3"}, Group: "TLS & Security",
				VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}},
			},
			{
				Name: "tls.pin_sha256", Type: "string", Label: "Server Certificate SHA-256 Pin(s) (optional)", Group: "TLS & Security",
				Help:        "Optional comma-separated 64-hex leaf or SPKI SHA-256 pins.",
				VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}},
			},
			{
				Name: "tls.mtls_enabled", Type: "boolean", Label: "Enable Mutual TLS (mTLS) Client Certificate", Default: false, Group: "TLS & Security",
				Help:        "Optional: present a client certificate and private key to the remote MLLP server.",
				VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}},
			},
			{
				Name: "tls.client_cert_ref", Type: "secret-ref", Label: "Client Certificate (secret ref or PEM path)", Required: true, Group: "TLS & Security",
				Help:        "Secret ref (${secret:mllp_client_cert}) or path to client certificate PEM.",
				VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}, {Field: "tls.mtls_enabled", Values: []any{true}}},
			},
			{
				Name: "tls.client_key_ref", Type: "secret-ref", Label: "Client Private Key (secret ref or PEM path)", Required: true, Group: "TLS & Security",
				Help:        "Secret ref (${secret:mllp_client_key}) or path to client private key PEM.",
				VisibleWhen: []ConnectorFieldCondition{{Field: "tls.enabled", Values: []any{true}}, {Field: "tls.mtls_enabled", Values: []any{true}}},
			},
		},
	},
	{
		Type: "file", Kind: "output", Label: "File / SFTP / SMB Writer", Category: "Files",
		Description: "Write files atomically to local, SFTP, or SMB destinations.",
		Defaults: map[string]any{
			"vfs":                map[string]any{"scheme": "local"},
			"directory":          "/var/lib/joy-connect/outbox",
			"filename_template":  "{message_id}_{ts}.{ext}",
			"write_mode":         "create",
			"atomic_temp_suffix": ".tmp",
			"create_dirs":        true,
			"default_ext":        "dat",
		},
		Fields: appendFields(
			vfsTransportFields("Connection & Transport"),
			[]ConnectorFieldSchema{
				{Name: "filename_template", Type: "string", Label: "File Name Template", Default: "{message_id}_{ts}.{ext}", Required: true, Group: "File Writer Settings"},
				{
					Name: "write_mode", Type: "radio", Label: "File Exists", Default: "create", Group: "File Writer Settings",
					Options: []ConnectorFieldOption{
						{Value: "create", Label: "Error (fail if exists)"},
						{Value: "overwrite", Label: "Overwrite"},
						{Value: "append", Label: "Append"},
					},
				},
				{Name: "atomic_temp_suffix", Type: "string", Label: "Temp File Suffix (atomic rename)", Default: ".tmp", Group: "File Writer Settings"},
				{Name: "create_dirs", Type: "boolean", Label: "Create Missing Directories", Default: true, Group: "File Writer Settings"},
				{Name: "default_ext", Type: "string", Label: "Default Extension", Default: "dat", Group: "File Writer Settings"},
			},
		),
	},
	{
		Type: "db-writer", Kind: "output", Label: "Database Writer", Category: "Database",
		Description:         "Execute parameterized INSERT/UPDATE/DELETE statements on PostgreSQL, MySQL, MSSQL, or SQLite.",
		DefaultOutboundType: "json",
		Defaults: map[string]any{
			"driver":               "postgres",
			"encrypt":              true,
			"keep_connection_open": true,
			"query_timeout_ms":     10000,
			"retries":              3,
			"retry_interval_ms":    10000,
		},
		Fields: appendFields(
			dbConnectionFields(),
			[]ConnectorFieldSchema{
				{Name: "sql", Type: "text", Label: "SQL Statement (use :field or ${payload} params)", Required: true, Group: "Statement"},
			},
		),
	},
	{
		Type: "document-writer", Kind: "output", Label: "Document Writer", Category: "Documents",
		Description:         "Render PDF, RTF, or HTML documents from templates to VFS and/or attachments.",
		DefaultOutboundType: "raw",
		Defaults: map[string]any{
			"output":            "file",
			"vfs":               map[string]any{"scheme": "local"},
			"directory":         "/var/lib/joy-connect/docs",
			"filename_template": "{message_id}_{ts}.{ext}",
			"document_type":     "pdf",
			"page_size":         "Letter",
			"html_template":     "${message.toString()}",
			"create_dirs":       true,
		},
		Fields: []ConnectorFieldSchema{
			{
				Name: "output", Type: "radio", Label: "Output", Default: "file", Group: "Document Writer Settings",
				Options: []ConnectorFieldOption{
					{Value: "file", Label: "File"},
					{Value: "attachment", Label: "Attachment"},
					{Value: "both", Label: "Both"},
				},
			},
			{Name: "vfs.scheme", Type: "enum", Label: "VFS Scheme", Default: "local", Enum: []string{"local", "sftp", "smb"}, Group: "Document Writer Settings", VisibleWhen: []ConnectorFieldCondition{{Field: "output", Values: []any{"file", "both"}}}},
			{Name: "directory", Type: "string", Label: "Directory", Group: "Document Writer Settings", VisibleWhen: []ConnectorFieldCondition{{Field: "output", Values: []any{"file", "both"}}}},
			{Name: "filename_template", Type: "string", Label: "File Name Template", Default: "{message_id}_{ts}.{ext}", Group: "Document Writer Settings", VisibleWhen: []ConnectorFieldCondition{{Field: "output", Values: []any{"file", "both"}}}},
			{
				Name: "document_type", Type: "radio", Label: "Document Type", Default: "pdf", Group: "Document Writer Settings",
				Options: []ConnectorFieldOption{
					{Value: "pdf", Label: "PDF"},
					{Value: "rtf", Label: "RTF"},
					{Value: "html", Label: "HTML"},
				},
			},
			{Name: "page_size", Type: "enum", Label: "Page Size", Default: "Letter", Enum: []string{"Letter", "A4", "Legal"}, Group: "Document Writer Settings"},
			{Name: "create_dirs", Type: "boolean", Label: "Create Missing Directories", Default: true, Group: "Document Writer Settings", VisibleWhen: []ConnectorFieldCondition{{Field: "output", Values: []any{"file", "both"}}}},
			{Name: "html_template", Type: "text", Label: "HTML Template (${message.toString()})", Default: "${message.toString()}", Group: "Document Writer Settings"},
		},
	},
	{
		Type: "http-sender", Kind: "output", Label: "HTTP / REST Sender", Category: "Web Services",
		Description: "Send outbound REST / HTTP requests with auth, proxy, query params, and headers.",
		Defaults: map[string]any{
			"method":          "POST",
			"content_type":    "application/json",
			"send_timeout_ms": 30000,
			"auth_type":       "none",
			"use_proxy":       false,
		},
		Fields: []ConnectorFieldSchema{
			{Name: "url", Type: "string", Label: "Target URL", Required: true, Group: "HTTP Sender Settings"},
			{
				Name: "method", Type: "radio", Label: "Method", Default: "POST", Group: "HTTP Sender Settings",
				Options: []ConnectorFieldOption{
					{Value: "POST", Label: "POST"},
					{Value: "GET", Label: "GET"},
					{Value: "PUT", Label: "PUT"},
					{Value: "DELETE", Label: "DELETE"},
					{Value: "PATCH", Label: "PATCH"},
				},
			},
			{Name: "content_type", Type: "string", Label: "Content-Type", Default: "application/json", Group: "HTTP Sender Settings"},
			{Name: "send_timeout_ms", Type: "integer", Label: "Send Timeout (ms)", Default: 30000, Group: "HTTP Sender Settings"},
			{Name: "idempotency_header", Type: "string", Label: "Idempotency Header (optional)", Group: "HTTP Sender Settings"},
			{Name: "success_codes", Type: "string", Label: "Success HTTP Codes (CSV, default 2xx)", Group: "HTTP Sender Settings"},
			{Name: "retry_on_codes", Type: "string", Label: "Retry HTTP Codes (CSV)", Group: "HTTP Sender Settings"},
			{Name: "query_params", Type: "text", Label: "Query Parameters (key=value per line)", Group: "HTTP Sender Settings"},
			{Name: "headers", Type: "text", Label: "Headers (Name: Value per line)", Group: "HTTP Sender Settings"},
			{Name: "use_proxy", Type: "boolean", Label: "Use Proxy Server", Default: false, Group: "Proxy"},
			{Name: "proxy_url", Type: "string", Label: "Proxy URL", Group: "Proxy", VisibleWhen: []ConnectorFieldCondition{{Field: "use_proxy", Values: []any{true}}}},
			{Name: "auth_type", Type: "enum", Label: "Authentication", Default: "none", Enum: []string{"none", "basic", "bearer", "api_key"}, Group: "Authentication"},
			{Name: "username", Type: "string", Label: "Username", Group: "Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"basic"}}}},
			{Name: "password_ref", Type: "secret-ref", Label: "Password (secret ref)", Group: "Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"basic"}}}},
			{Name: "token_ref", Type: "secret-ref", Label: "Token / API Key (secret ref)", Group: "Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"bearer", "api_key"}}}},
			{Name: "api_key_header", Type: "string", Label: "API Key Header Name", Default: "X-API-Key", Group: "Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"api_key"}}}},
		},
	},
	{
		Type: "soap-sender", Kind: "output", Label: "SOAP Web Service Sender", Category: "Web Services",
		Description:         "Invoke SOAP 1.1/1.2 Web Services with optional WS-Security, WS-Addressing, and custom envelopes.",
		DefaultOutboundType: "xml",
		Defaults: map[string]any{
			"soap_version":     "1.1",
			"invocation_type":  "two_way",
			"envelope_mode":    "body",
			"send_timeout_ms":  30000,
			"auth_type":        "none",
			"ws_password_type": "digest",
			"ws_addressing":    false,
		},
		Fields: []ConnectorFieldSchema{
			{Name: "wsdl_url", Type: "string", Label: "WSDL URL (optional)", Group: "Web Service Sender Settings"},
			{Name: "url", Type: "string", Label: "Location URI / Endpoint URL", Required: true, Group: "Web Service Sender Settings"},
			{
				Name: "soap_version", Type: "radio", Label: "SOAP Version", Default: "1.1", Group: "Web Service Sender Settings",
				Options: []ConnectorFieldOption{{Value: "1.1", Label: "SOAP 1.1"}, {Value: "1.2", Label: "SOAP 1.2"}},
			},
			{Name: "operation", Type: "string", Label: "Operation Name", Group: "Web Service Sender Settings"},
			{Name: "soap_action", Type: "string", Label: "SOAP Action", Group: "Web Service Sender Settings"},
			{
				Name: "invocation_type", Type: "radio", Label: "Invocation Type", Default: "two_way", Group: "Web Service Sender Settings",
				Options: []ConnectorFieldOption{{Value: "two_way", Label: "Two-Way"}, {Value: "one_way", Label: "One-Way"}},
			},
			{
				Name: "envelope_mode", Type: "radio", Label: "Envelope Mode", Default: "body", Group: "Web Service Sender Settings",
				Options: []ConnectorFieldOption{{Value: "body", Label: "Wrap payload in SOAP Body"}, {Value: "full", Label: "Full SOAP Envelope"}},
			},
			{Name: "send_timeout_ms", Type: "integer", Label: "Socket Timeout (ms)", Default: 30000, Group: "Web Service Sender Settings"},
			{Name: "envelope_template", Type: "text", Label: "SOAP Envelope / Body Template (${message.toString()})", Group: "Web Service Sender Settings"},
			{Name: "headers", Type: "text", Label: "Headers (Name: Value per line)", Group: "Web Service Sender Settings"},
			{Name: "auth_type", Type: "enum", Label: "Authentication", Default: "none", Enum: []string{"none", "basic", "ws_security"}, Group: "Authentication & WS-Security"},
			{Name: "username", Type: "string", Label: "Username", Group: "Authentication & WS-Security", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"basic", "ws_security"}}}},
			{Name: "password_ref", Type: "secret-ref", Label: "Password (secret ref)", Group: "Authentication & WS-Security", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"basic", "ws_security"}}}},
			{
				Name: "ws_password_type", Type: "radio", Label: "WS-Security Password Type", Default: "digest", Group: "Authentication & WS-Security",
				Options:     []ConnectorFieldOption{{Value: "digest", Label: "PasswordDigest (recommended)"}, {Value: "text", Label: "PasswordText"}},
				VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"ws_security"}}},
			},
			{Name: "ws_timestamp_ttl_s", Type: "integer", Label: "WS-Security Timestamp TTL (s)", Default: 300, Group: "Authentication & WS-Security", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"ws_security"}}}},
			{Name: "ws_addressing", Type: "boolean", Label: "Include WS-Addressing Headers", Default: false, Group: "Authentication & WS-Security"},
		},
	},
	{
		Type: "smtp-sender", Kind: "output", Label: "SMTP Sender", Category: "Email",
		Description:         "Send emails over SMTP with STARTTLS/TLS, authentication, HTML/text bodies, and custom headers.",
		DefaultOutboundType: "raw",
		Defaults: map[string]any{
			"port":            587,
			"send_timeout_ms": 10000,
			"encryption":      "starttls",
			"use_auth":        true,
			"charset":         "UTF-8",
			"html_body":       false,
			"body_template":   "${message.toString()}",
		},
		Fields: []ConnectorFieldSchema{
			{Name: "connection_profile", Type: "string", Label: "SMTP Profile (optional)", Group: "Server & Transport"},
			{Name: "host", Type: "string", Label: "SMTP Host", Group: "Server & Transport"},
			{Name: "port", Type: "integer", Label: "SMTP Port", Default: 587, Group: "Server & Transport"},
			{Name: "local_address", Type: "string", Label: "Local Binding Address (optional)", Group: "Server & Transport"},
			{Name: "local_port", Type: "integer", Label: "Local Binding Port (optional)", Group: "Server & Transport"},
			{Name: "send_timeout_ms", Type: "integer", Label: "Send Timeout (ms)", Default: 10000, Group: "Server & Transport"},
			{
				Name: "encryption", Type: "radio", Label: "Encryption", Default: "starttls", Group: "Server & Transport",
				Options: []ConnectorFieldOption{
					{Value: "starttls", Label: "STARTTLS (recommended)"},
					{Value: "tls", Label: "SSL / Implicit TLS"},
					{Value: "none", Label: "None (Plaintext — insecure)"},
				},
				WarningWhen:    []ConnectorFieldCondition{{Field: "encryption", Values: []any{"none"}}},
				WarningMessage: "Security warning: SMTP encryption is disabled. Credentials and message contents (including PHI) will be sent in plaintext.",
			},
			{Name: "use_auth", Type: "boolean", Label: "Use Authentication", Default: true, Group: "Authentication"},
			{Name: "username", Type: "string", Label: "Username", Group: "Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "use_auth", Values: []any{true}}}},
			{Name: "password_ref", Type: "secret-ref", Label: "Password (secret ref)", Group: "Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "use_auth", Values: []any{true}}}},
			{Name: "to", Type: "string", Label: "To (CSV addresses)", Required: true, Group: "Message Settings"},
			{Name: "cc", Type: "string", Label: "CC (CSV, optional)", Group: "Message Settings"},
			{Name: "bcc", Type: "string", Label: "BCC (CSV, optional)", Group: "Message Settings"},
			{Name: "from", Type: "string", Label: "From", Required: true, Group: "Message Settings"},
			{Name: "reply_to", Type: "string", Label: "Reply-To (optional)", Group: "Message Settings"},
			{Name: "subject", Type: "string", Label: "Subject", Group: "Message Settings"},
			{Name: "charset", Type: "enum", Label: "Charset Encoding", Default: "UTF-8", Enum: []string{"UTF-8", "ISO-8859-1", "windows-1252"}, Group: "Message Settings"},
			{
				Name: "html_body", Type: "radio", Label: "HTML Body", Default: false, Group: "Message Settings",
				Options: []ConnectorFieldOption{{Value: false, Label: "Plain Text"}, {Value: true, Label: "HTML"}},
			},
			{Name: "body_template", Type: "text", Label: "Body Template (${message.toString()})", Default: "${message.toString()}", Group: "Message Settings"},
			{Name: "headers", Type: "text", Label: "Headers (Name: Value per line)", Group: "Message Settings"},
		},
	},
	{
		Type: "fhir-sender", Kind: "output", Label: "FHIR REST Sender", Category: "FHIR",
		Description:         "Send FHIR R4/R4B/R5 resources or Bundles in JSON or XML format.",
		DefaultOutboundType: "fhir",
		Defaults:            map[string]any{"version": "R4", "format": "json", "prefer": "return=minimal", "auth_type": "none"},
		Fields: []ConnectorFieldSchema{
			{Name: "base_url", Type: "string", Label: "FHIR Base URL", Required: true, Group: "FHIR Sender Settings"},
			{Name: "version", Type: "enum", Label: "FHIR Version", Default: "R4", Enum: []string{"R4", "R4B", "R5"}, Group: "FHIR Sender Settings"},
			{Name: "format", Type: "enum", Label: "Wire Format", Default: "json", Enum: []string{"json", "xml"}, Group: "FHIR Sender Settings"},
			{Name: "prefer", Type: "enum", Label: "Prefer Header", Default: "return=minimal", Enum: []string{"return=minimal", "return=representation", "return=OperationOutcome"}, Group: "FHIR Sender Settings"},
			{Name: "if_none_exist", Type: "string", Label: "If-None-Exist Search", Group: "FHIR Sender Settings"},
			{Name: "auth_type", Type: "enum", Label: "Authentication", Default: "none", Enum: []string{"none", "bearer", "basic"}, Group: "Authentication"},
			{Name: "token_ref", Type: "secret-ref", Label: "Bearer Token (secret ref)", Group: "Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"bearer"}}}},
			{Name: "username", Type: "string", Label: "Username", Group: "Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"basic"}}}},
			{Name: "password_ref", Type: "secret-ref", Label: "Password (secret ref)", Group: "Authentication", VisibleWhen: []ConnectorFieldCondition{{Field: "auth_type", Values: []any{"basic"}}}},
		},
	},
	{
		Type: "dicom-sender", Kind: "output", Label: "DICOM Sender (C-STORE SCU)", Category: "DICOM",
		Description:         "Transmit DICOM instances to a remote AE via DIMSE C-STORE.",
		DefaultOutboundType: "dicom",
		Defaults: map[string]any{
			"calling_ae": "JOY_CONNECT",
			"priority":   "medium",
			"max_pdu":    16384,
			"tls":        map[string]any{"enabled": true, "min_version": "1.2", "mtls_enabled": false},
		},
		Fields: appendFields(
			[]ConnectorFieldSchema{
				{Name: "calling_ae", Type: "string", Label: "Calling AE Title", Default: "JOY_CONNECT", Required: true, Group: "DICOM Sender Settings"},
				{Name: "called_ae", Type: "string", Label: "Called AE Title", Required: true, Group: "DICOM Sender Settings"},
				{Name: "addr", Type: "string", Label: "Remote host:port", Required: true, Group: "DICOM Sender Settings"},
				{Name: "sop_class_uid", Type: "string", Label: "SOP Class UID (optional)", Group: "DICOM Sender Settings"},
				{
					Name: "priority", Type: "radio", Label: "DIMSE Priority", Default: "medium", Group: "DICOM Sender Settings",
					Options: []ConnectorFieldOption{{Value: "high", Label: "High"}, {Value: "medium", Label: "Medium"}, {Value: "low", Label: "Low"}},
				},
				{Name: "max_pdu", Type: "integer", Label: "Max PDU Length (bytes)", Default: 16384, Group: "DICOM Sender Settings"},
				{Name: "connect_timeout_ms", Type: "integer", Label: "Connect Timeout (ms)", Default: 10000, Group: "DICOM Sender Settings"},
			},
			clientTLSFields("DICOM", "Security warning: DICOM TLS is disabled. Outbound medical images and patient demographics will be sent in plaintext."),
		),
	},
	{
		Type: "dicom-worklist", Kind: "output", Label: "DICOM Worklist Upsert", Category: "DICOM",
		Description:         "Feed the local Modality Worklist SCP store (upsert / cancel / delete).",
		DefaultOutboundType: "dicom",
		Defaults:            map[string]any{"operation": "upsert"},
		Fields: []ConnectorFieldSchema{
			{Name: "operation", Type: "enum", Label: "Operation", Default: "upsert", Enum: []string{"upsert", "cancel", "delete"}},
		},
	},
	{
		Type: "dicom-commit", Kind: "output", Label: "DICOM Storage Commitment SCU", Category: "DICOM",
		Description:         "Request Storage Commitment (N-ACTION) from a remote AE and receive N-EVENT-REPORT status.",
		DefaultOutboundType: "dicom",
		Defaults:            map[string]any{"calling_ae": "JOY_CONNECT", "wait_same_assoc": true},
		Fields: []ConnectorFieldSchema{
			{Name: "calling_ae", Type: "string", Label: "Calling AE", Default: "JOY_CONNECT", Required: true},
			{Name: "called_ae", Type: "string", Label: "Called AE", Required: true},
			{Name: "addr", Type: "string", Label: "Remote host:port", Required: true},
			{Name: "wait_same_assoc", Type: "boolean", Label: "Wait Same Association N-EVENT-REPORT", Default: true},
		},
	},
	{
		Type: "dicom-mpps", Kind: "output", Label: "DICOM MPPS SCU", Category: "DICOM",
		Description:         "Send Modality Performed Procedure Step (N-CREATE / N-SET) exam & dose updates to a remote RIS/PACS AE.",
		DefaultOutboundType: "dicom",
		Defaults:            map[string]any{"calling_ae": "JOY_CONNECT", "action": "create"},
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
		Description:         "Stream DICOM Part 10 instances over multipart/related STOW-RS.",
		DefaultOutboundType: "dicom",
		Defaults:            map[string]any{"partial_ok": false},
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
		Description: "Custom Lua or JavaScript send(msg, ctx) destination connector.",
		Defaults:    map[string]any{"language": ""},
		Fields: []ConnectorFieldSchema{
			{Name: "language", Type: "enum", Label: "Script Language", Default: "", Options: []ConnectorFieldOption{
				{Value: "", Label: "Inherit flow default"},
				{Value: "lua", Label: "Lua"},
				{Value: "js", Label: "JavaScript"},
			}},
			{Name: "code", Type: "code", Label: "send(msg, ctx) Script", Required: true},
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
			Pattern:      "/api/v1/datatypes",
			ID:           "listDataTypes",
			Summary:      "List canonical data type descriptors and configurable inbound/outbound properties",
			Tags:         []string{"gui", "datatypes"},
			Permission:   authz.PermFlowRead,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditNone,
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(DataTypeListResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				WriteJSON(w, http.StatusOK, DataTypeListResponse{Items: builtInDataTypes})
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
				allWs := WorkspaceRecord{ID: "all", Name: "All flows", Owner: "system", Shared: true, Layout: json.RawMessage(`{"nodes":{},"groups":[],"notes":[]}`), Revision: 1, UpdatedAt: clk.Now().UTC()}
				var custom []WorkspaceRecord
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
						if ws.ID == "all" {
							ws.Name = "All flows"
							ws.Shared = true
							if ws.Owner == "" {
								ws.Owner = "system"
							}
							allWs = ws
							continue
						}
						custom = append(custom, ws)
					}
				}
				items := append([]WorkspaceRecord{allWs}, custom...)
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
				if id != "all" && req.Shared && !hasGlobalPerm(r, deps.Authz, authz.PermConfigWrite) {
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
						if id == "all" {
							var curRev int
							err := tx.QueryRowContext(ctx, `SELECT revision FROM workspaces WHERE id = 'all'`).Scan(&curRev)
							if err == sql.ErrNoRows {
								_, err = tx.ExecContext(ctx,
									`INSERT INTO workspaces(id, name, owner, shared, layout_json, revision, updated_at_ns) VALUES ('all', 'All flows', 'system', 1, ?, 2, ?)`,
									string(layout), now.UnixNano())
								if err != nil {
									return err
								}
								updated = WorkspaceRecord{ID: "all", Name: "All flows", Owner: "system", Shared: true, Layout: layout, Revision: 2, UpdatedAt: now}
								return nil
							}
							if err != nil {
								return err
							}
							nextRev := curRev + 1
							_, err = tx.ExecContext(ctx,
								`UPDATE workspaces SET name = 'All flows', shared = 1, layout_json = ?, revision = ?, updated_at_ns = ? WHERE id = 'all'`,
								string(layout), nextRev, now.UnixNano())
							if err != nil {
								return err
							}
							updated = WorkspaceRecord{ID: "all", Name: "All flows", Owner: "system", Shared: true, Layout: layout, Revision: nextRev, UpdatedAt: now}
							return nil
						}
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
				if id == "all" {
					WriteProblem(w, r, errs.New(errs.KindValidation, "workspace.builtin_immutable", "cannot delete the built-in all flows workspace"))
					return
				}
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
			Pattern:      "/api/v1/flows/demos",
			ID:           "installDemoFlows",
			Summary:      "Install or reset the built-in HL7 MLLP demo flows (sync and queued)",
			Tags:         []string{"gui", "flows"},
			Permission:   authz.PermFlowWrite,
			ResourceKind: authz.ResourceFlow,
			Audit:        AuditSyncFailClosed,
			AuditAction:  "flow.install_demos",
			RateClass:    RateDefault,
			Responses:    map[int]reflect.Type{http.StatusOK: reflect.TypeOf(InstallDemosResponse{})},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if deps.Flows == nil {
					WriteProblem(w, r, errs.New(errs.KindNotImplemented, "flows_not_configured", "flow store not configured"))
					return
				}
				ac, _ := AuthFromContext(r.Context())
				actor := actorIDFromReq(r)
				specs := demoflows.All()
				items := make([]flows.Flow, 0, len(specs))
				for _, spec := range specs {
					in, err := flows.ImportYAML(spec.YAML)
					if err != nil {
						WriteProblem(w, r, err)
						return
					}
					in.ActorID = actor
					existing, err := deps.Flows.GetByName(r.Context(), in.Name)
					if err == nil {
						if deps.Authz != nil {
							res := authz.Resource{Kind: authz.ResourceFlow, FlowID: existing.ID, FlowTags: existing.Tags, FlowGroup: existing.Group}
							if aErr := deps.Authz.Authorize(ac.Principal, authz.PermFlowWrite, res); aErr != nil {
								WriteProblem(w, r, aErr)
								return
							}
						}
						updated, uErr := deps.Flows.Update(r.Context(), existing.ID, existing.Revision, flows.UpdateInput{
							Name:        in.Name,
							Description: in.Description,
							Enabled:     in.Enabled,
							Group:       in.Group,
							Tags:        in.Tags,
							Definition:  in.Definition,
							UI:          in.UI,
							Comment:     "Installed/reset built-in demo flow",
							ActorID:     actor,
						})
						if uErr != nil {
							WriteProblem(w, r, uErr)
							return
						}
						publishFlowEvent(deps.SSE, "flow.updated", updated)
						items = append(items, updated)
						continue
					}
					if !errs.HasKind(err, errs.KindNotFound) {
						WriteProblem(w, r, err)
						return
					}
					in.Comment = "Installed built-in demo flow"
					created, cErr := deps.Flows.Create(r.Context(), in)
					if cErr != nil {
						WriteProblem(w, r, cErr)
						return
					}
					publishFlowEvent(deps.SSE, "flow.created", created)
					items = append(items, created)
				}
				WriteJSON(w, http.StatusOK, InstallDemosResponse{Items: items})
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

	// Ensure target has an enabled flow-reader input node (or update existing accept_from).
	readerIdx := -1
	for i, n := range dstFlow.Definition.Nodes {
		if n.Kind == flows.NodeInput && (n.Type == "flow-reader" || n.Type == "flow") && (n.Enabled == nil || *n.Enabled) {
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
		if props == nil {
			props = map[string]any{}
		}
		accept := toStringSlice(props["accept_from"])
		if !slices.Contains(accept, fromID) {
			accept = append(accept, fromID)
		}
		props["accept_from"] = accept
		dstFlow.Definition.Nodes[readerIdx].Properties, _ = json.Marshal(props)
	}

	reqWriterID := strings.TrimSpace(req.WriterNodeID)
	hasAnyWriter := false
	matchingIDIdx := -1
	unwiredIdx := -1
	alreadyTargetsTo := false
	for i, n := range srcFlow.Definition.Nodes {
		if n.Kind == flows.NodeOutput && (n.Type == "flow-writer" || n.Type == "flow") && (n.Enabled == nil || *n.Enabled) {
			hasAnyWriter = true
			if reqWriterID != "" && n.ID == reqWriterID {
				matchingIDIdx = i
			}
			var p struct {
				TargetFlowID string `json:"target_flow_id"`
			}
			_ = json.Unmarshal(n.Properties, &p)
			tgt := strings.TrimSpace(p.TargetFlowID)
			if tgt == toID {
				alreadyTargetsTo = true
			}
			if tgt == "" && unwiredIdx < 0 {
				unwiredIdx = i
			}
		}
	}
	if alreadyTargetsTo {
		return FlowLinkResponse{}, errs.New(errs.KindValidation, "flow_link.already_exists", "source flow is already linked to target flow")
	}
	if !hasAnyWriter && !req.EnsureTargetReader {
		return FlowLinkResponse{}, errs.New(errs.KindValidation, "flow_link.missing_writer", "source flow has no flow-writer output node")
	}

	ackMode := strings.TrimSpace(req.AckMode)
	if ackMode == "" {
		ackMode = "stored"
	}

	reuseIdx := -1
	if matchingIDIdx >= 0 {
		reuseIdx = matchingIDIdx
	} else if reqWriterID == "" {
		reuseIdx = unwiredIdx
	}

	var writerID string
	if reuseIdx >= 0 {
		props := map[string]any{}
		_ = json.Unmarshal(srcFlow.Definition.Nodes[reuseIdx].Properties, &props)
		if props == nil {
			props = map[string]any{}
		}
		props["target_flow_id"] = toID
		props["target_node_id"] = readerID
		if strings.TrimSpace(req.AckMode) != "" || props["ack_mode"] == nil {
			props["ack_mode"] = ackMode
		}
		srcFlow.Definition.Nodes[reuseIdx].Properties, _ = json.Marshal(props)
		writerID = srcFlow.Definition.Nodes[reuseIdx].ID
	} else {
		writerID = reqWriterID
		if writerID == "" {
			writerID = uniqueNodeID(srcFlow.Definition.Nodes, "to-"+sanitizeID(dstFlow.Name))
		}
		writerName := strings.TrimSpace(req.WriterName)
		if writerName == "" {
			writerName = "To " + dstFlow.Name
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
	writerIdx := -1
	for i, n := range srcFlow.Definition.Nodes {
		if n.ID == writerID && (n.Type == "flow-writer" || n.Type == "flow") {
			writerIdx = i
			break
		}
	}
	if writerIdx < 0 {
		return errs.New(errs.KindNotFound, "flow_link.not_found", fmt.Sprintf("flow link %q not found", linkID))
	}
	props := map[string]any{}
	_ = json.Unmarshal(srcFlow.Definition.Nodes[writerIdx].Properties, &props)
	if props == nil {
		props = map[string]any{}
	}
	if tf, ok := props["target_flow_id"].(string); ok {
		targetFlowID = strings.TrimSpace(tf)
	}
	if targetFlowID == "" {
		return errs.New(errs.KindNotFound, "flow_link.not_found", fmt.Sprintf("flow link %q not found", linkID))
	}
	var dstFlow *flows.Flow
	if df, dErr := store.Get(ctx, targetFlowID); dErr == nil {
		if eval != nil {
			res := authz.Resource{Kind: authz.ResourceFlow, FlowID: df.ID, FlowTags: df.Tags, FlowGroup: df.Group}
			if err := eval.Authorize(caller, authz.PermFlowWrite, res); err != nil {
				return err
			}
		}
		dstFlow = &df
	}
	props["target_flow_id"] = ""
	props["target_node_id"] = ""
	srcFlow.Definition.Nodes[writerIdx].Properties, _ = json.Marshal(props)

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
