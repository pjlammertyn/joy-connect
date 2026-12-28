// SPDX-License-Identifier: MPL-2.0

package flows

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const (
	maxFlowNameLen     = 128
	maxMetadataColumns = 64
	maxEdgeScriptSteps = 64
	colorUnvisited     = 0
	colorVisiting      = 1
	colorVisited       = 2
)

var (
	nodeIDPattern      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	metadataColPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
)

// Fixed message-log envelope column names reserved across all flows (SPEC §8.4).
var reservedEnvelopeColumns = map[string]struct{}{
	"message_id":           {},
	"connector_id":         {},
	"connector_name":       {},
	"ts_ns":                {},
	"completed_ts_ns":      {},
	"status":               {},
	"message_type":         {},
	"original_message_id":  {},
	"send_attempts":        {},
	"server_id":            {},
	"error_trace":          {},
	"maps_json":            {},
	"raw":                  {},
	"processed_raw":        {},
	"transformed":          {},
	"encoded":              {},
	"sent":                 {},
	"response":             {},
	"response_transformed": {},
}

// ValidateFlow checks Flow name, metadata schema rules, connector properties, edge directions,
// acyclicity, and the no-same-input-diamond invariant (SPEC §3.1, §8.5).
func ValidateFlow(name string, def Definition, connVal ConnectorValidator) []errs.FieldError {
	var fe []errs.FieldError

	trimmedName := strings.TrimSpace(name)
	if trimmedName == "" || len(trimmedName) > maxFlowNameLen {
		fe = append(fe, errs.FieldError{
			Pointer: "/name",
			Code:    "invalid_length",
			Message: fmt.Sprintf("flow name must be 1..%d characters", maxFlowNameLen),
		})
	}

	fe = append(fe, validateStorageConfig(def.Storage)...)
	if !isValidScriptLanguage(def.ScriptLanguage) {
		fe = append(fe, errs.FieldError{
			Pointer: "/spec/script_language",
			Code:    "invalid_script_language",
			Message: fmt.Sprintf("invalid script_language %q (want lua or js)", def.ScriptLanguage),
		})
	}
	if def.InitialState != "" && def.InitialState != InitialStateStarted && def.InitialState != InitialStateStopped {
		fe = append(fe, errs.FieldError{
			Pointer: "/spec/initial_state",
			Code:    "invalid_initial_state",
			Message: fmt.Sprintf("invalid initial_state %q (want started or stopped)", def.InitialState),
		})
	}
	fe = append(fe, validateScriptSpec(def.Scripts.Preprocess, "/spec/scripts/preprocess")...)
	fe = append(fe, validateScriptSpec(def.Scripts.Postprocess, "/spec/scripts/postprocess")...)
	fe = append(fe, validateScriptSpec(def.Scripts.OnDeploy, "/spec/scripts/on_deploy")...)
	fe = append(fe, validateScriptSpec(def.Scripts.OnUndeploy, "/spec/scripts/on_undeploy")...)

	declaredCols := make(map[string]struct{}, len(def.Storage.MetadataColumns))
	for _, col := range def.Storage.MetadataColumns {
		declaredCols[col.Name] = struct{}{}
	}

	nodeMap := make(map[string]Node, len(def.Nodes))
	for i, n := range def.Nodes {
		ptr := fmt.Sprintf("/spec/nodes/%d", i)
		if !nodeIDPattern.MatchString(n.ID) {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/id",
				Code:    "invalid_node_id",
				Message: "node id must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$",
			})
		} else if _, dup := nodeMap[n.ID]; dup {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/id",
				Code:    "duplicate_node_id",
				Message: fmt.Sprintf("duplicate node id %q", n.ID),
			})
		} else {
			nodeMap[n.ID] = n
		}

		if n.Kind != NodeInput && n.Kind != NodeInternal && n.Kind != NodeOutput {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/kind",
				Code:    "invalid_node_kind",
				Message: fmt.Sprintf("invalid node kind %q (want input, internal, or output)", n.Kind),
			})
		}
		if strings.TrimSpace(n.Type) == "" {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/type",
				Code:    "required",
				Message: "connector type must not be empty",
			})
		}
		if len(n.Properties) > 0 && !json.Valid(n.Properties) {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/properties",
				Code:    "invalid_json",
				Message: "node properties must be valid JSON",
			})
		} else if connVal != nil {
			fe = append(fe, connVal.Validate(n.Kind, n.Type, n.Properties)...)
		}
		if len(n.InboundProperties) > 0 && !json.Valid(n.InboundProperties) {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/inbound_properties",
				Code:    "invalid_json",
				Message: "node inbound_properties must be valid JSON",
			})
		}
		if len(n.OutboundProperties) > 0 && !json.Valid(n.OutboundProperties) {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/outbound_properties",
				Code:    "invalid_json",
				Message: "node outbound_properties must be valid JSON",
			})
		}
		fe = append(fe, validateScriptSpec(n.Filter, ptr+"/filter")...)
		fe = append(fe, validateScriptSpec(n.Transformer, ptr+"/transformer")...)
		fe = append(fe, validateScriptSpec(n.ResponseTransformer, ptr+"/response_transformer")...)
		fe = append(fe, validateNodeQueue(n, ptr, declaredCols)...)
	}

	adj := make(map[string][]string, len(def.Nodes))
	seenEdges := make(map[string]struct{}, len(def.Edges))
	edgesValid := true

	for i, e := range def.Edges {
		ptr := fmt.Sprintf("/spec/edges/%d", i)
		src, hasSrc := nodeMap[e.From]
		if !hasSrc {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/from",
				Code:    "unknown_node",
				Message: fmt.Sprintf("edge source node %q does not exist", e.From),
			})
			edgesValid = false
		}
		dst, hasDst := nodeMap[e.To]
		if !hasDst {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/to",
				Code:    "unknown_node",
				Message: fmt.Sprintf("edge target node %q does not exist", e.To),
			})
			edgesValid = false
		}
		if !hasSrc || !hasDst {
			continue
		}
		if e.From == e.To {
			fe = append(fe, errs.FieldError{
				Pointer: ptr,
				Code:    "self_loop",
				Message: fmt.Sprintf("self-loop edge on node %q is forbidden", e.From),
			})
			edgesValid = false
			continue
		}
		edgeKey := e.From + "\x00" + e.To
		if _, dup := seenEdges[edgeKey]; dup {
			fe = append(fe, errs.FieldError{
				Pointer: ptr,
				Code:    "duplicate_edge",
				Message: fmt.Sprintf("duplicate edge %s -> %s", e.From, e.To),
			})
			edgesValid = false
			continue
		}
		seenEdges[edgeKey] = struct{}{}

		if src.Kind == NodeOutput {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/from",
				Code:    "invalid_edge_direction",
				Message: fmt.Sprintf("output node %q cannot have outgoing edges", e.From),
			})
		}
		if dst.Kind == NodeInput {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/to",
				Code:    "invalid_edge_direction",
				Message: fmt.Sprintf("input node %q cannot have incoming edges", e.To),
			})
		}
		if len(e.Name) > 128 {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/name",
				Code:    "invalid_length",
				Message: "edge name must be at most 128 characters",
			})
		}
		if len(e.Description) > 1024 {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/description",
				Code:    "invalid_length",
				Message: "edge description must be at most 1024 characters",
			})
		}
		switch strings.ToLower(strings.TrimSpace(e.ErrorAction)) {
		case "", "continue", "fail_message":
		default:
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/error_action",
				Code:    "invalid_error_action",
				Message: fmt.Sprintf("invalid edge error_action %q (want continue or fail_message)", e.ErrorAction),
			})
		}
		fe = append(fe, validateScriptSpec(e.Filter, ptr+"/filter")...)
		fe = append(fe, validateScriptSpec(e.Transformer, ptr+"/transformer")...)
		fe = append(fe, validateEdgeScriptSteps(e.Filters, ptr+"/filters", true)...)
		fe = append(fe, validateEdgeScriptSteps(e.Transformers, ptr+"/transformers", false)...)
		adj[e.From] = append(adj[e.From], e.To)
	}

	if edgesValid && len(def.Edges) > 0 {
		if cycle := findCycle(def.Nodes, adj); len(cycle) > 0 {
			fe = append(fe, errs.FieldError{
				Pointer: "/spec/edges",
				Code:    "dag_cycle",
				Message: fmt.Sprintf("flow graph contains a cycle: %s", strings.Join(cycle, " -> ")),
			})
		} else if inputID, targetID, ok := findSameInputDiamond(def.Nodes, adj); ok {
			fe = append(fe, errs.FieldError{
				Pointer: "/spec/edges",
				Code:    "same_input_diamond",
				Message: fmt.Sprintf("input node %q has multiple directed paths to node %q (same-input diamond forbidden)", inputID, targetID),
			})
		}
	}

	return fe
}

// ValidateSchemaEvolution ensures existing metadata columns never change type in place (SPEC §8.5 #4).
func ValidateSchemaEvolution(prevCols, nextCols []MetadataColumn) []errs.FieldError {
	prevTypes := make(map[string]MetadataType, len(prevCols))
	for _, c := range prevCols {
		prevTypes[c.Name] = c.Type
	}
	var fe []errs.FieldError
	for i, c := range nextCols {
		if prevType, existed := prevTypes[c.Name]; existed && prevType != c.Type {
			fe = append(fe, errs.FieldError{
				Pointer: fmt.Sprintf("/spec/storage/metadata_columns/%d/type", i),
				Code:    "schema_type_change_forbidden",
				Message: fmt.Sprintf("metadata column %q cannot change type from %q to %q in place", c.Name, prevType, c.Type),
			})
		}
	}
	return fe
}

func validateStorageConfig(sc StorageConfig) []errs.FieldError {
	var fe []errs.FieldError
	switch sc.Preset {
	case "", PresetDevelopment, PresetProduction, PresetMetadataOnly, PresetDisabled:
	default:
		fe = append(fe, errs.FieldError{
			Pointer: "/spec/storage/preset",
			Code:    "invalid_storage_preset",
			Message: fmt.Sprintf("invalid storage preset %q", sc.Preset),
		})
	}
	if sc.RetentionDays < 0 {
		fe = append(fe, errs.FieldError{
			Pointer: "/spec/storage/retention_days",
			Code:    "out_of_range",
			Message: "retention_days must be >= 0",
		})
	}
	if sc.ContentRetentionDays < 0 {
		fe = append(fe, errs.FieldError{
			Pointer: "/spec/storage/content_retention_days",
			Code:    "out_of_range",
			Message: "content_retention_days must be >= 0",
		})
	} else if sc.ContentRetentionDays > 0 && sc.RetentionDays > 0 && sc.ContentRetentionDays >= sc.RetentionDays {
		fe = append(fe, errs.FieldError{
			Pointer: "/spec/storage/content_retention_days",
			Code:    "out_of_range",
			Message: "content_retention_days must be less than retention_days",
		})
	}
	if len(sc.MetadataColumns) > maxMetadataColumns {
		fe = append(fe, errs.FieldError{
			Pointer: "/spec/storage/metadata_columns",
			Code:    "too_many_columns",
			Message: fmt.Sprintf("at most %d metadata columns are permitted per flow", maxMetadataColumns),
		})
	}
	seenCols := make(map[string]struct{}, len(sc.MetadataColumns))
	for i, col := range sc.MetadataColumns {
		ptr := fmt.Sprintf("/spec/storage/metadata_columns/%d", i)
		if !metadataColPattern.MatchString(col.Name) {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/name",
				Code:    "invalid_column_name",
				Message: "metadata column name must match ^[a-z][a-z0-9_]{0,62}$",
			})
		} else if _, reserved := reservedEnvelopeColumns[col.Name]; reserved {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/name",
				Code:    "reserved_column_name",
				Message: fmt.Sprintf("column name %q collides with reserved envelope column", col.Name),
			})
		} else if _, dup := seenCols[col.Name]; dup {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/name",
				Code:    "duplicate_column_name",
				Message: fmt.Sprintf("duplicate metadata column %q", col.Name),
			})
		} else {
			seenCols[col.Name] = struct{}{}
		}

		switch col.Type {
		case MetaString, MetaInt, MetaDouble, MetaBool, MetaTimestamp:
		default:
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/type",
				Code:    "invalid_column_type",
				Message: fmt.Sprintf("invalid metadata column type %q", col.Type),
			})
		}
	}
	return fe
}

func findCycle(nodes []Node, adj map[string][]string) []string {
	colors := make(map[string]int, len(nodes))
	parent := make(map[string]string, len(nodes))

	var cycle []string
	var dfs func(u string) bool
	dfs = func(u string) bool {
		colors[u] = colorVisiting
		for _, v := range adj[u] {
			if colors[v] == colorVisiting {
				// Reconstruct cycle path v -> ... -> u -> v.
				rev := []string{v}
				for cur := u; cur != v && cur != ""; cur = parent[cur] {
					rev = append(rev, cur)
				}
				rev = append(rev, v)
				for i := len(rev) - 1; i >= 0; i-- {
					cycle = append(cycle, rev[i])
				}
				return true
			}
			if colors[v] == colorUnvisited {
				parent[v] = u
				if dfs(v) {
					return true
				}
			}
		}
		colors[u] = colorVisited
		return false
	}

	for _, n := range nodes {
		if colors[n.ID] == colorUnvisited {
			if dfs(n.ID) {
				return cycle
			}
		}
	}
	return nil
}

func findSameInputDiamond(nodes []Node, adj map[string][]string) (string, string, bool) {
	for _, n := range nodes {
		if n.Kind != NodeInput {
			continue
		}
		// Traverse each input node independently so multi-input convergence remains legal.
		reached := make(map[string]struct{})
		queue := []string{n.ID}
		reached[n.ID] = struct{}{}
		for len(queue) > 0 {
			u := queue[0]
			queue = queue[1:]
			for _, v := range adj[u] {
				if _, seen := reached[v]; seen {
					return n.ID, v, true
				}
				reached[v] = struct{}{}
				queue = append(queue, v)
			}
		}
	}
	return "", "", false
}

func isValidScriptLanguage(lang string) bool {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "", "lua", "js":
		return true
	default:
		return false
	}
}

func validateScriptSpec(spec *ScriptSpec, ptr string) []errs.FieldError {
	if spec == nil {
		return nil
	}
	if !isValidScriptLanguage(spec.Language) {
		return []errs.FieldError{{
			Pointer: ptr + "/language",
			Code:    "invalid_script_language",
			Message: fmt.Sprintf("invalid script language %q (want lua or js)", spec.Language),
		}}
	}
	return nil
}

func validateEdgeScriptSteps(steps []EdgeScriptStep, ptr string, allowOperator bool) []errs.FieldError {
	var fe []errs.FieldError
	if len(steps) > maxEdgeScriptSteps {
		fe = append(fe, errs.FieldError{
			Pointer: ptr,
			Code:    "too_many_steps",
			Message: fmt.Sprintf("at most %d steps are permitted per edge", maxEdgeScriptSteps),
		})
		return fe
	}
	for i, step := range steps {
		sptr := fmt.Sprintf("%s/%d", ptr, i)
		if len(step.Name) > 128 {
			fe = append(fe, errs.FieldError{
				Pointer: sptr + "/name",
				Code:    "invalid_length",
				Message: "edge script step name must be at most 128 characters",
			})
		}
		op := strings.ToUpper(strings.TrimSpace(step.Operator))
		if allowOperator {
			switch op {
			case "", "AND", "OR":
			default:
				fe = append(fe, errs.FieldError{
					Pointer: sptr + "/operator",
					Code:    "invalid_operator",
					Message: fmt.Sprintf("invalid filter step operator %q (want AND or OR)", step.Operator),
				})
			}
		} else if op != "" {
			fe = append(fe, errs.FieldError{
				Pointer: sptr + "/operator",
				Code:    "operator_not_allowed",
				Message: "operator is only valid on filter steps",
			})
		}
		sp := step.ToScriptSpec()
		fe = append(fe, validateScriptSpec(&sp, sptr)...)
	}
	return fe
}

func validateNodeQueue(n Node, ptr string, declaredCols map[string]struct{}) []errs.FieldError {
	if n.Queue == nil {
		return nil
	}
	var fe []errs.FieldError
	col := strings.TrimSpace(n.Queue.OrderingKeyColumn)
	expr := strings.TrimSpace(n.Queue.OrderingKeyExpr)
	policy := strings.ToLower(strings.TrimSpace(n.Queue.PoisonPolicy))
	hasOrdering := col != "" || expr != ""

	if hasOrdering && n.Kind != NodeOutput {
		fe = append(fe, errs.FieldError{
			Pointer: ptr + "/queue",
			Code:    "ordering_key_non_output",
			Message: "ordering_key_column and ordering_key_expr are only valid on output nodes",
		})
	}
	if col != "" && expr != "" {
		fe = append(fe, errs.FieldError{
			Pointer: ptr + "/queue/ordering_key_column",
			Code:    "ambiguous_ordering_key",
			Message: "set at most one of ordering_key_column or ordering_key_expr",
		})
	}
	if col != "" {
		if !metadataColPattern.MatchString(col) {
			fe = append(fe, errs.FieldError{
				Pointer: ptr + "/queue/ordering_key_column",
				Code:    "invalid_column_name",
				Message: "ordering_key_column must match ^[a-z][a-z0-9_]{0,62}$",
			})
		} else if len(declaredCols) > 0 {
			if _, ok := declaredCols[col]; !ok {
				fe = append(fe, errs.FieldError{
					Pointer: ptr + "/queue/ordering_key_column",
					Code:    "unknown_ordering_column",
					Message: fmt.Sprintf("ordering_key_column %q is not declared in storage.metadata_columns", col),
				})
			}
		}
	}
	switch policy {
	case "", PoisonPauseKey, PoisonDeadLetterContinue:
	default:
		fe = append(fe, errs.FieldError{
			Pointer: ptr + "/queue/poison_policy",
			Code:    "invalid_poison_policy",
			Message: fmt.Sprintf("invalid poison_policy %q (want pause_key or dead_letter_and_continue)", n.Queue.PoisonPolicy),
		})
	}
	return fe
}
