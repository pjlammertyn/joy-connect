// SPDX-License-Identifier: MPL-2.0

package flows

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const maxImportedScriptBytes = 4 << 20 // 4 MiB

const (
	flowAPIVersion = "joy-connect/v1"
	flowKind       = "Flow"
)

type yamlFlowDoc struct {
	APIVersion string       `yaml:"apiVersion"`
	Kind       string       `yaml:"kind"`
	Metadata   yamlMetadata `yaml:"metadata"`
	Spec       yamlSpec     `yaml:"spec"`
}

type yamlMetadata struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description,omitempty"`
	Enabled     bool     `yaml:"enabled"`
	Group       string   `yaml:"group,omitempty"`
	Tags        []string `yaml:"tags,omitempty"`
}

type yamlSpec struct {
	ScriptLanguage string         `yaml:"script_language,omitempty"`
	InitialState   InitialState   `yaml:"initial_state,omitempty"`
	Storage        yamlStorage    `yaml:"storage"`
	Nodes          []yamlNode     `yaml:"nodes"`
	Edges          []yamlEdge     `yaml:"edges"`
	Scripts        yamlScripts    `yaml:"scripts,omitempty"`
	UI             map[string]any `yaml:"ui,omitempty"`
}

type yamlStorage struct {
	Preset               StoragePreset        `yaml:"preset,omitempty"`
	Stages               []string             `yaml:"stages,omitempty"`
	RetentionDays        int                  `yaml:"retention_days,omitempty"`
	ContentRetentionDays int                  `yaml:"content_retention_days,omitempty"`
	PayloadTrigramStages []string             `yaml:"payload_trigram_stages,omitempty"`
	EncryptContent       bool                 `yaml:"encrypt_content,omitempty"`
	EncryptMetadata      bool                 `yaml:"encrypt_metadata,omitempty"`
	MetadataColumns      []yamlMetadataColumn `yaml:"metadata_columns,omitempty"`
}

type yamlMetadataColumn struct {
	Name            string       `yaml:"name"`
	Type            MetadataType `yaml:"type"`
	Indexed         bool         `yaml:"indexed"`
	CaseInsensitive bool         `yaml:"case_insensitive,omitempty"`
	Sensitive       bool         `yaml:"sensitive,omitempty"`
}

type yamlScript struct {
	Language   string `yaml:"language,omitempty"`
	Script     string `yaml:"script"`
	SourceHash string `yaml:"source_hash,omitempty"`
}

type yamlQueue struct {
	Mode              string         `yaml:"mode,omitempty"`
	Threads           int            `yaml:"threads,omitempty"`
	OrderingKeyColumn string         `yaml:"ordering_key_column,omitempty"`
	OrderingKeyExpr   string         `yaml:"ordering_key_expr,omitempty"`
	PoisonPolicy      string         `yaml:"poison_policy,omitempty"`
	Retry             map[string]any `yaml:"retry,omitempty"`
}

type yamlNode struct {
	ID                  string              `yaml:"id"`
	Name                string              `yaml:"name,omitempty"`
	Kind                NodeKind            `yaml:"kind"`
	Type                string              `yaml:"type"`
	Enabled             *bool               `yaml:"enabled,omitempty"`
	InboundType         string              `yaml:"inbound_type,omitempty"`
	OutboundType        string              `yaml:"outbound_type,omitempty"`
	InboundProperties   map[string]any      `yaml:"inbound_properties,omitempty"`
	OutboundProperties  map[string]any      `yaml:"outbound_properties,omitempty"`
	Properties          map[string]any      `yaml:"properties,omitempty"`
	Filter              *yamlScript         `yaml:"filter,omitempty"`
	Transformer         *yamlScript         `yaml:"transformer,omitempty"`
	ResponseTransformer *yamlScript         `yaml:"response_transformer,omitempty"`
	Template            string              `yaml:"template,omitempty"`
	Queue               *yamlQueue          `yaml:"queue,omitempty"`
	MetadataExtract     map[string][]string `yaml:"metadata_extract,omitempty"`
}

type yamlEdgeScriptStep struct {
	ID         string `yaml:"id,omitempty"`
	Name       string `yaml:"name,omitempty"`
	Enabled    *bool  `yaml:"enabled,omitempty"`
	Operator   string `yaml:"operator,omitempty"`
	Language   string `yaml:"language,omitempty"`
	Script     string `yaml:"script,omitempty"`
	SourceHash string `yaml:"source_hash,omitempty"`
}

type yamlEdge struct {
	From            string               `yaml:"from"`
	To              string               `yaml:"to"`
	Name            string               `yaml:"name,omitempty"`
	Description     string               `yaml:"description,omitempty"`
	Priority        int                  `yaml:"priority,omitempty"`
	WaitForPrevious bool                 `yaml:"wait_for_previous,omitempty"`
	ErrorAction     string               `yaml:"error_action,omitempty"`
	Enabled         *bool                `yaml:"enabled,omitempty"`
	Filter          *yamlScript          `yaml:"filter,omitempty"`
	Transformer     *yamlScript          `yaml:"transformer,omitempty"`
	Filters         []yamlEdgeScriptStep `yaml:"filters,omitempty"`
	Transformers    []yamlEdgeScriptStep `yaml:"transformers,omitempty"`
}

type yamlScripts struct {
	Preprocess  *yamlScript `yaml:"preprocess,omitempty"`
	Postprocess *yamlScript `yaml:"postprocess,omitempty"`
	OnDeploy    *yamlScript `yaml:"on_deploy,omitempty"`
	OnUndeploy  *yamlScript `yaml:"on_undeploy,omitempty"`
}

// ExportYAML serializes f into GitOps joy-connect/v1 Flow YAML, preserving ${secret:name} placeholders (SPEC §12.2).
func ExportYAML(f Flow) ([]byte, error) {
	doc := yamlFlowDoc{
		APIVersion: flowAPIVersion,
		Kind:       flowKind,
		Metadata: yamlMetadata{
			Name:        f.Name,
			Description: f.Description,
			Enabled:     f.Enabled,
			Group:       f.Group,
			Tags:        f.Tags,
		},
		Spec: yamlSpec{
			ScriptLanguage: f.Definition.ScriptLanguage,
			InitialState:   f.Definition.InitialState,
			Storage:        toYAMLStorage(f.Definition.Storage),
			Nodes:          make([]yamlNode, len(f.Definition.Nodes)),
			Edges:          make([]yamlEdge, len(f.Definition.Edges)),
			Scripts:        toYAMLScripts(f.Definition.Scripts),
		},
	}

	if len(f.UI) > 0 && string(bytes.TrimSpace(f.UI)) != "{}" {
		var uiMap map[string]any
		if err := json.Unmarshal(f.UI, &uiMap); err == nil {
			doc.Spec.UI = uiMap
		}
	}

	for i, n := range f.Definition.Nodes {
		var props map[string]any
		if len(n.Properties) > 0 {
			if err := json.Unmarshal(n.Properties, &props); err != nil {
				return nil, errs.Wrap(errs.KindInternal, "export_yaml_props", "decode node properties for YAML export", err)
			}
		}
		var inProps map[string]any
		if len(n.InboundProperties) > 0 {
			if err := json.Unmarshal(n.InboundProperties, &inProps); err != nil {
				return nil, errs.Wrap(errs.KindInternal, "export_yaml_in_props", "decode node inbound_properties for YAML export", err)
			}
		}
		var outProps map[string]any
		if len(n.OutboundProperties) > 0 {
			if err := json.Unmarshal(n.OutboundProperties, &outProps); err != nil {
				return nil, errs.Wrap(errs.KindInternal, "export_yaml_out_props", "decode node outbound_properties for YAML export", err)
			}
		}
		var q *yamlQueue
		if n.Queue != nil {
			q = &yamlQueue{
				Mode:              n.Queue.Mode,
				Threads:           n.Queue.Threads,
				OrderingKeyColumn: n.Queue.OrderingKeyColumn,
				OrderingKeyExpr:   n.Queue.OrderingKeyExpr,
				PoisonPolicy:      n.Queue.PoisonPolicy,
				Retry:             n.Queue.Retry,
			}
		}
		doc.Spec.Nodes[i] = yamlNode{
			ID:                  n.ID,
			Name:                n.Name,
			Kind:                n.Kind,
			Type:                n.Type,
			Enabled:             n.Enabled,
			InboundType:         n.InboundType,
			OutboundType:        n.OutboundType,
			InboundProperties:   inProps,
			OutboundProperties:  outProps,
			Properties:          props,
			Filter:              toYAMLScript(n.Filter),
			Transformer:         toYAMLScript(n.Transformer),
			ResponseTransformer: toYAMLScript(n.ResponseTransformer),
			Template:            n.Template,
			Queue:               q,
			MetadataExtract:     n.MetadataExtract,
		}
	}
	for i, e := range f.Definition.Edges {
		doc.Spec.Edges[i] = yamlEdge{
			From:            e.From,
			To:              e.To,
			Name:            e.Name,
			Description:     e.Description,
			Priority:        e.Priority,
			WaitForPrevious: e.WaitForPrevious,
			ErrorAction:     e.ErrorAction,
			Enabled:         e.Enabled,
			Filter:          toYAMLScript(e.Filter),
			Transformer:     toYAMLScript(e.Transformer),
			Filters:         toYAMLEdgeSteps(e.Filters),
			Transformers:    toYAMLEdgeSteps(e.Transformers),
		}
	}

	out, err := yaml.Marshal(doc)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "export_yaml_failed", "encode flow YAML", err)
	}
	return out, nil
}

// ImportYAML strictly parses a joy-connect/v1 Flow YAML document into a validated CreateInput.
func ImportYAML(raw []byte) (CreateInput, error) {
	return ImportYAMLFromDir(raw, "")
}

// ImportYAMLFromDir parses a joy-connect/v1 Flow YAML document, resolving any `file://...`
// script references strictly within baseDir and recording their SHA-256 source hashes (SPEC §12.2).
func ImportYAMLFromDir(raw []byte, baseDir string) (CreateInput, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)

	var doc yamlFlowDoc
	if err := dec.Decode(&doc); err != nil {
		return CreateInput{}, errs.New(errs.KindBadRequest, "invalid_flow_yaml", fmt.Sprintf("invalid Flow YAML: %v", err))
	}
	if doc.APIVersion != flowAPIVersion {
		return CreateInput{}, errs.Validation("unsupported Flow YAML apiVersion", errs.FieldError{
			Pointer: "/apiVersion",
			Code:    "invalid_api_version",
			Message: fmt.Sprintf("expected apiVersion %q, got %q", flowAPIVersion, doc.APIVersion),
		})
	}
	if doc.Kind != flowKind {
		return CreateInput{}, errs.Validation("unsupported Flow YAML kind", errs.FieldError{
			Pointer: "/kind",
			Code:    "invalid_kind",
			Message: fmt.Sprintf("expected kind %q, got %q", flowKind, doc.Kind),
		})
	}

	def := Definition{
		ScriptLanguage: doc.Spec.ScriptLanguage,
		InitialState:   doc.Spec.InitialState,
		Storage:        fromYAMLStorage(doc.Spec.Storage),
		Nodes:          make([]Node, len(doc.Spec.Nodes)),
		Edges:          make([]Edge, len(doc.Spec.Edges)),
		Scripts:        fromYAMLScripts(doc.Spec.Scripts),
	}

	for i, yn := range doc.Spec.Nodes {
		var propsRaw json.RawMessage
		if len(yn.Properties) > 0 {
			b, err := json.Marshal(yn.Properties)
			if err != nil {
				return CreateInput{}, errs.New(errs.KindBadRequest, "invalid_node_properties", "node properties cannot be serialized to JSON")
			}
			propsRaw = b
		}
		var inPropsRaw json.RawMessage
		if len(yn.InboundProperties) > 0 {
			b, err := json.Marshal(yn.InboundProperties)
			if err != nil {
				return CreateInput{}, errs.New(errs.KindBadRequest, "invalid_node_inbound_properties", "node inbound_properties cannot be serialized to JSON")
			}
			inPropsRaw = b
		}
		var outPropsRaw json.RawMessage
		if len(yn.OutboundProperties) > 0 {
			b, err := json.Marshal(yn.OutboundProperties)
			if err != nil {
				return CreateInput{}, errs.New(errs.KindBadRequest, "invalid_node_outbound_properties", "node outbound_properties cannot be serialized to JSON")
			}
			outPropsRaw = b
		}
		var q *QueueConfig
		if yn.Queue != nil {
			q = &QueueConfig{
				Mode:              yn.Queue.Mode,
				Threads:           yn.Queue.Threads,
				OrderingKeyColumn: yn.Queue.OrderingKeyColumn,
				OrderingKeyExpr:   yn.Queue.OrderingKeyExpr,
				PoisonPolicy:      yn.Queue.PoisonPolicy,
				Retry:             yn.Queue.Retry,
			}
		}
		def.Nodes[i] = Node{
			ID:                  yn.ID,
			Name:                yn.Name,
			Kind:                yn.Kind,
			Type:                yn.Type,
			Enabled:             yn.Enabled,
			InboundType:         yn.InboundType,
			OutboundType:        yn.OutboundType,
			InboundProperties:   inPropsRaw,
			OutboundProperties:  outPropsRaw,
			Properties:          propsRaw,
			Filter:              fromYAMLScript(yn.Filter),
			Transformer:         fromYAMLScript(yn.Transformer),
			ResponseTransformer: fromYAMLScript(yn.ResponseTransformer),
			Template:            yn.Template,
			Queue:               q,
			MetadataExtract:     yn.MetadataExtract,
		}
	}
	for i, ye := range doc.Spec.Edges {
		def.Edges[i] = Edge{
			From:            ye.From,
			To:              ye.To,
			Name:            ye.Name,
			Description:     ye.Description,
			Priority:        ye.Priority,
			WaitForPrevious: ye.WaitForPrevious,
			ErrorAction:     ye.ErrorAction,
			Enabled:         ye.Enabled,
			Filter:          fromYAMLScript(ye.Filter),
			Transformer:     fromYAMLScript(ye.Transformer),
			Filters:         fromYAMLEdgeSteps(ye.Filters),
			Transformers:    fromYAMLEdgeSteps(ye.Transformers),
		}
	}

	if err := resolveDefinitionScripts(&def, baseDir); err != nil {
		return CreateInput{}, err
	}

	if fe := ValidateFlow(doc.Metadata.Name, def, nil); len(fe) > 0 {
		return CreateInput{}, errs.Validation("imported Flow YAML failed validation", fe...)
	}

	uiRaw := json.RawMessage(`{}`)
	if len(doc.Spec.UI) > 0 {
		if b, err := json.Marshal(doc.Spec.UI); err == nil {
			uiRaw = b
		}
	}

	return CreateInput{
		Name:        doc.Metadata.Name,
		Description: doc.Metadata.Description,
		Enabled:     doc.Metadata.Enabled,
		Group:       doc.Metadata.Group,
		Tags:        doc.Metadata.Tags,
		Definition:  def,
		UI:          uiRaw,
	}, nil
}

func toYAMLStorage(s StorageConfig) yamlStorage {
	cols := make([]yamlMetadataColumn, len(s.MetadataColumns))
	for i, c := range s.MetadataColumns {
		cols[i] = yamlMetadataColumn(c)
	}
	return yamlStorage{
		Preset:               s.Preset,
		Stages:               s.Stages,
		RetentionDays:        s.RetentionDays,
		ContentRetentionDays: s.ContentRetentionDays,
		PayloadTrigramStages: s.PayloadTrigramStages,
		EncryptContent:       s.EncryptContent,
		EncryptMetadata:      s.EncryptMetadata,
		MetadataColumns:      cols,
	}
}

func fromYAMLStorage(s yamlStorage) StorageConfig {
	cols := make([]MetadataColumn, len(s.MetadataColumns))
	for i, c := range s.MetadataColumns {
		cols[i] = MetadataColumn(c)
	}
	return StorageConfig{
		Preset:               s.Preset,
		Stages:               s.Stages,
		RetentionDays:        s.RetentionDays,
		ContentRetentionDays: s.ContentRetentionDays,
		PayloadTrigramStages: s.PayloadTrigramStages,
		EncryptContent:       s.EncryptContent,
		EncryptMetadata:      s.EncryptMetadata,
		MetadataColumns:      cols,
	}
}

func toYAMLEdgeSteps(steps []EdgeScriptStep) []yamlEdgeScriptStep {
	if len(steps) == 0 {
		return nil
	}
	out := make([]yamlEdgeScriptStep, len(steps))
	for i, s := range steps {
		out[i] = yamlEdgeScriptStep(s)
	}
	return out
}

func fromYAMLEdgeSteps(steps []yamlEdgeScriptStep) []EdgeScriptStep {
	if len(steps) == 0 {
		return nil
	}
	out := make([]EdgeScriptStep, len(steps))
	for i, s := range steps {
		out[i] = EdgeScriptStep(s)
	}
	return out
}

func toYAMLScript(s *ScriptSpec) *yamlScript {
	if s == nil {
		return nil
	}
	return &yamlScript{Language: s.Language, Script: s.Script, SourceHash: s.SourceHash}
}

func fromYAMLScript(s *yamlScript) *ScriptSpec {
	if s == nil {
		return nil
	}
	return &ScriptSpec{Language: s.Language, Script: s.Script, SourceHash: s.SourceHash}
}

func toYAMLScripts(s FlowScripts) yamlScripts {
	return yamlScripts{
		Preprocess:  toYAMLScript(s.Preprocess),
		Postprocess: toYAMLScript(s.Postprocess),
		OnDeploy:    toYAMLScript(s.OnDeploy),
		OnUndeploy:  toYAMLScript(s.OnUndeploy),
	}
}

func fromYAMLScripts(s yamlScripts) FlowScripts {
	return FlowScripts{
		Preprocess:  fromYAMLScript(s.Preprocess),
		Postprocess: fromYAMLScript(s.Postprocess),
		OnDeploy:    fromYAMLScript(s.OnDeploy),
		OnUndeploy:  fromYAMLScript(s.OnUndeploy),
	}
}

func resolveDefinitionScripts(def *Definition, baseDir string) error {
	for i := range def.Nodes {
		n := &def.Nodes[i]
		if err := resolveScriptSpec(n.Filter, baseDir, fmt.Sprintf("/spec/nodes/%d/filter/script", i)); err != nil {
			return err
		}
		if err := resolveScriptSpec(n.Transformer, baseDir, fmt.Sprintf("/spec/nodes/%d/transformer/script", i)); err != nil {
			return err
		}
		if err := resolveScriptSpec(n.ResponseTransformer, baseDir, fmt.Sprintf("/spec/nodes/%d/response_transformer/script", i)); err != nil {
			return err
		}
	}
	for i := range def.Edges {
		e := &def.Edges[i]
		if err := resolveScriptSpec(e.Filter, baseDir, fmt.Sprintf("/spec/edges/%d/filter/script", i)); err != nil {
			return err
		}
		if err := resolveScriptSpec(e.Transformer, baseDir, fmt.Sprintf("/spec/edges/%d/transformer/script", i)); err != nil {
			return err
		}
		for j := range e.Filters {
			sp := e.Filters[j].ToScriptSpec()
			if err := resolveScriptSpec(&sp, baseDir, fmt.Sprintf("/spec/edges/%d/filters/%d/script", i, j)); err != nil {
				return err
			}
			e.Filters[j].Script = sp.Script
			e.Filters[j].SourceHash = sp.SourceHash
		}
		for j := range e.Transformers {
			sp := e.Transformers[j].ToScriptSpec()
			if err := resolveScriptSpec(&sp, baseDir, fmt.Sprintf("/spec/edges/%d/transformers/%d/script", i, j)); err != nil {
				return err
			}
			e.Transformers[j].Script = sp.Script
			e.Transformers[j].SourceHash = sp.SourceHash
		}
	}
	if err := resolveScriptSpec(def.Scripts.Preprocess, baseDir, "/spec/scripts/preprocess/script"); err != nil {
		return err
	}
	if err := resolveScriptSpec(def.Scripts.Postprocess, baseDir, "/spec/scripts/postprocess/script"); err != nil {
		return err
	}
	if err := resolveScriptSpec(def.Scripts.OnDeploy, baseDir, "/spec/scripts/on_deploy/script"); err != nil {
		return err
	}
	if err := resolveScriptSpec(def.Scripts.OnUndeploy, baseDir, "/spec/scripts/on_undeploy/script"); err != nil {
		return err
	}
	return nil
}

func resolveScriptSpec(spec *ScriptSpec, baseDir, pointer string) error {
	if spec == nil {
		return nil
	}
	trimmed := strings.TrimSpace(spec.Script)
	if strings.HasPrefix(trimmed, "file://") {
		if strings.TrimSpace(baseDir) == "" {
			return errs.Validation("file:// script references require a base directory", errs.FieldError{
				Pointer: pointer,
				Code:    "script_file_base_dir_required",
				Message: "file:// script references are only supported when importing from a local directory",
			})
		}
		rel := strings.TrimPrefix(trimmed, "file://")
		if rel == "" || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) || filepath.IsAbs(rel) {
			return errs.Validation("invalid file:// script path", errs.FieldError{
				Pointer: pointer,
				Code:    "invalid_script_path",
				Message: "file:// script reference must be a relative path inside the flow directory",
			})
		}
		absBase, err := filepath.Abs(baseDir)
		if err != nil {
			return errs.Wrap(errs.KindInternal, "resolve_base_dir", "resolve base directory", err)
		}
		cleanRel := filepath.Clean(filepath.FromSlash(rel))
		if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) || filepath.IsAbs(cleanRel) {
			return errs.Validation("file:// script path escapes base directory", errs.FieldError{
				Pointer: pointer,
				Code:    "script_path_traversal",
				Message: fmt.Sprintf("script reference %q escapes import base directory", trimmed),
			})
		}
		root, err := os.OpenRoot(absBase)
		if err != nil {
			return errs.Validation("import base directory unreadable", errs.FieldError{
				Pointer: pointer,
				Code:    "script_base_dir_unreadable",
				Message: fmt.Sprintf("open base directory: %v", err),
			})
		}
		defer func() { _ = root.Close() }()
		f, err := root.Open(cleanRel)
		if err != nil {
			return errs.Validation("referenced script file unreadable", errs.FieldError{
				Pointer: pointer,
				Code:    "script_file_not_found",
				Message: fmt.Sprintf("read script %q: %v", rel, err),
			})
		}
		defer func() { _ = f.Close() }()
		data, err := io.ReadAll(io.LimitReader(f, maxImportedScriptBytes+1))
		if err != nil {
			return errs.Validation("referenced script file unreadable", errs.FieldError{
				Pointer: pointer,
				Code:    "script_file_not_found",
				Message: fmt.Sprintf("read script %q: %v", rel, err),
			})
		}
		if int64(len(data)) > maxImportedScriptBytes {
			return errs.Validation("referenced script file exceeds size limit", errs.FieldError{
				Pointer: pointer,
				Code:    "script_file_too_large",
				Message: fmt.Sprintf("script %q exceeds %d bytes limit", rel, maxImportedScriptBytes),
			})
		}
		spec.Script = string(data)
		sum := sha256.Sum256(data)
		spec.SourceHash = "sha256:" + hex.EncodeToString(sum[:])
		return nil
	}
	if spec.Script != "" && spec.SourceHash == "" {
		sum := sha256.Sum256([]byte(spec.Script))
		spec.SourceHash = "sha256:" + hex.EncodeToString(sum[:])
	}
	return nil
}
