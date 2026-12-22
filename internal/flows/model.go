// SPDX-License-Identifier: MPL-2.0

package flows

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// NodeKind classifies a Flow DAG connector node (SPEC §3.1).
type NodeKind string

const (
	NodeInput    NodeKind = "input"
	NodeInternal NodeKind = "internal"
	NodeOutput   NodeKind = "output"
)

// StoragePreset selects which content stages are persisted in the message log (SPEC §8.10).
type StoragePreset string

const (
	PresetDevelopment  StoragePreset = "development"
	PresetProduction   StoragePreset = "production"
	PresetMetadataOnly StoragePreset = "metadata-only"
	PresetDisabled     StoragePreset = "disabled"
)

// MetadataType declares the Parquet/search data type of a per-flow metadata column (SPEC §8.5).
type MetadataType string

const (
	MetaString    MetadataType = "string"
	MetaInt       MetadataType = "int"
	MetaDouble    MetadataType = "double"
	MetaBool      MetadataType = "bool"
	MetaTimestamp MetadataType = "timestamp"
)

// MetadataColumn defines a typed per-flow searchable metadata column.
type MetadataColumn struct {
	Name            string       `json:"name"`
	Type            MetadataType `json:"type"`
	Indexed         bool         `json:"indexed"`
	CaseInsensitive bool         `json:"case_insensitive,omitempty"`
	Sensitive       bool         `json:"sensitive,omitempty"`
}

// StorageConfig configures message log presets, retention, encryption, and metadata columns.
type StorageConfig struct {
	Preset               StoragePreset    `json:"preset,omitempty"`
	Stages               []string         `json:"stages,omitempty"`
	RetentionDays        int              `json:"retention_days,omitempty"`
	ContentRetentionDays int              `json:"content_retention_days,omitempty"`
	PayloadTrigramStages []string         `json:"payload_trigram_stages,omitempty"`
	EncryptContent       bool             `json:"encrypt_content,omitempty"`
	EncryptMetadata      bool             `json:"encrypt_metadata,omitempty"`
	MetadataColumns      []MetadataColumn `json:"metadata_columns,omitempty"`
}

// ScriptSpec stores an inline or resolved Lua script with optional source SHA-256 hash.
type ScriptSpec struct {
	Language   string `json:"language,omitempty"`
	Script     string `json:"script"`
	SourceHash string `json:"source_hash,omitempty"`
}

// Poison-message policies for ordered output queues (SPEC §16.1.7).
const (
	PoisonPauseKey           = "pause_key"
	PoisonDeadLetterContinue = "dead_letter_and_continue"
)

// QueueConfig configures output connector delivery queuing, ordering keys, and retry policies.
type QueueConfig struct {
	Mode              string         `json:"mode,omitempty"`
	Threads           int            `json:"threads,omitempty"`
	OrderingKeyColumn string         `json:"ordering_key_column,omitempty"`
	OrderingKeyExpr   string         `json:"ordering_key_expr,omitempty"`
	PoisonPolicy      string         `json:"poison_policy,omitempty"`
	Retry             map[string]any `json:"retry,omitempty"`
}

// Node defines a connector node in a Flow DAG.
type Node struct {
	ID                  string              `json:"id"`
	Name                string              `json:"name,omitempty"`
	Kind                NodeKind            `json:"kind"`
	Type                string              `json:"type"`
	Enabled             *bool               `json:"enabled,omitempty"`
	InboundType         string              `json:"inbound_type,omitempty"`
	OutboundType        string              `json:"outbound_type,omitempty"`
	Properties          json.RawMessage     `json:"properties,omitempty"`
	Filter              *ScriptSpec         `json:"filter,omitempty"`
	Transformer         *ScriptSpec         `json:"transformer,omitempty"`
	ResponseTransformer *ScriptSpec         `json:"response_transformer,omitempty"`
	Template            string              `json:"template,omitempty"`
	Queue               *QueueConfig        `json:"queue,omitempty"`
	MetadataExtract     map[string][]string `json:"metadata_extract,omitempty"`
}

// Edge defines a directed connector link inside a Flow DAG.
type Edge struct {
	From    string `json:"from"`
	To      string `json:"to"`
	Enabled *bool  `json:"enabled,omitempty"`
}

// FlowScripts defines flow-level lifecycle and message pre/post hooks.
type FlowScripts struct {
	Preprocess  *ScriptSpec `json:"preprocess,omitempty"`
	Postprocess *ScriptSpec `json:"postprocess,omitempty"`
	OnDeploy    *ScriptSpec `json:"on_deploy,omitempty"`
	OnUndeploy  *ScriptSpec `json:"on_undeploy,omitempty"`
}

// Definition is the versioned behavioural Flow DAG specification (excluding layout UI).
type Definition struct {
	ScriptLanguage string        `json:"script_language,omitempty"` // ""|"lua"|"js"
	Storage        StorageConfig `json:"storage"`
	Nodes          []Node        `json:"nodes"`
	Edges          []Edge        `json:"edges"`
	Scripts        FlowScripts   `json:"scripts,omitempty"`
}

// Flow represents a persisted Flow container in SQLite.
type Flow struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	Description    string          `json:"description,omitempty"`
	Enabled        bool            `json:"enabled"`
	Group          string          `json:"group,omitempty"`
	Tags           []string        `json:"tags,omitempty"`
	Revision       int             `json:"revision"`
	UIRevision     int             `json:"ui_revision"`
	Definition     Definition      `json:"spec"`
	DefinitionHash string          `json:"definition_hash"`
	UI             json.RawMessage `json:"ui,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

// Revision captures a historical Flow revision snapshot.
type Revision struct {
	FlowID         string     `json:"flow_id"`
	Revision       int        `json:"revision"`
	Definition     Definition `json:"spec"`
	DefinitionHash string     `json:"definition_hash"`
	Comment        string     `json:"comment,omitempty"`
	CreatedBy      string     `json:"created_by,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// CreateInput creates a new Flow and initial revision 1.
type CreateInput struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Enabled     bool            `json:"enabled"`
	Group       string          `json:"group,omitempty"`
	Tags        []string        `json:"tags,omitempty"`
	Definition  Definition      `json:"spec"`
	UI          json.RawMessage `json:"ui,omitempty"`
	Comment     string          `json:"comment,omitempty"`
	ActorID     string          `json:"-"`
}

// UpdateInput updates a Flow definition and appends a new revision.
type UpdateInput struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Enabled     bool            `json:"enabled"`
	Group       string          `json:"group,omitempty"`
	Tags        []string        `json:"tags,omitempty"`
	Definition  Definition      `json:"spec"`
	UI          json.RawMessage `json:"ui,omitempty"`
	Comment     string          `json:"comment,omitempty"`
	ActorID     string          `json:"-"`
}

// ListFilter narrows scoped Flow queries.
type ListFilter struct {
	Tag   string
	Group string
	Query string
}

// ConnectorValidator allows future M1+ connector registries to validate node properties cleanly.
type ConnectorValidator interface {
	Validate(kind NodeKind, connType string, props json.RawMessage) []errs.FieldError
}

// CanonicalHash computes a deterministic SHA-256 hex digest of def (independent of UI layout).
func CanonicalHash(def Definition) (string, error) {
	if def.Storage.Preset == "" {
		def.Storage.Preset = PresetProduction
	}
	raw, err := json.Marshal(def)
	if err != nil {
		return "", errs.Wrap(errs.KindInternal, "hash_flow_failed", "marshal flow definition for hashing", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
