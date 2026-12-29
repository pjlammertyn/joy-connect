// SPDX-License-Identifier: MPL-2.0

package flows

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func openTestFlowStore(t *testing.T, cv ConnectorValidator) (*Store, *clock.Fake) {
	t.Helper()
	ctx := context.Background()
	fc := clock.NewFake(time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "flows.db"),
		Durability: sqlite.DurabilityNormal,
		ReaderPool: 4,
		Clock:      fc,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	st, err := NewStore(db, fc, nil, cv)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return st, fc
}

type spyConnValidator struct{}

func (spyConnValidator) Validate(_ NodeKind, connType string, _ json.RawMessage) []errs.FieldError {
	if connType == "bad-type" {
		return []errs.FieldError{{Pointer: "/spec/nodes/0/type", Code: "unsupported_connector", Message: "bad type"}}
	}
	return nil
}

func sampleADTDefinition() Definition {
	return Definition{
		Storage: StorageConfig{
			Preset:        PresetProduction,
			RetentionDays: 30,
			MetadataColumns: []MetadataColumn{
				{Name: "patient_mrn", Type: MetaString, Indexed: true, Sensitive: true},
				{Name: "ward", Type: MetaString, Indexed: true, CaseInsensitive: true},
			},
		},
		Nodes: []Node{
			{ID: "mllp-in", Kind: NodeInput, Type: "mllp", InboundType: "hl7v2", Properties: json.RawMessage(`{"port":6661,"cert_ref":"${secret:mllp_cert}"}`)},
			{ID: "hl7-xml", Kind: NodeInternal, Type: "hl7-to-xml", Transformer: &ScriptSpec{Language: "lua", Script: "return msg"}},
			{ID: "ehr-out", Kind: NodeOutput, Type: "mllp-sender", OutboundType: "hl7v2", Queue: &QueueConfig{Mode: "queue_always", Threads: 1}},
		},
		Edges: []Edge{
			{From: "mllp-in", To: "hl7-xml"},
			{From: "hl7-xml", To: "ehr-out"},
		},
		Scripts: FlowScripts{
			Preprocess: &ScriptSpec{Language: "lua", Script: "return msg"},
		},
	}
}

func TestFlowDAGValidationAndSchemaEvolution(t *testing.T) {
	if fe := ValidateFlow("adt-flow", sampleADTDefinition(), spyConnValidator{}); len(fe) != 0 {
		t.Fatalf("expected valid DAG, got %+v", fe)
	}

	// Disconnected subgraphs AND multi-input convergence into shared internal/output node MUST be valid (SPEC §3.1).
	multiInputDef := Definition{
		Nodes: []Node{
			{ID: "in-1", Kind: NodeInput, Type: "mllp"},
			{ID: "in-2", Kind: NodeInput, Type: "file"},
			{ID: "norm", Kind: NodeInternal, Type: "script"},
			{ID: "out-1", Kind: NodeOutput, Type: "mllp-sender"},
			{ID: "in-solo", Kind: NodeInput, Type: "file"},
			{ID: "out-solo", Kind: NodeOutput, Type: "file"},
		},
		Edges: []Edge{
			{From: "in-1", To: "norm"},
			{From: "in-2", To: "norm"},
			{From: "norm", To: "out-1"},
			{From: "in-solo", To: "out-solo"},
		},
	}
	if fe := ValidateFlow("multi-subgraph", multiInputDef, nil); len(fe) != 0 {
		t.Fatalf("expected disconnected + multi-input convergence valid, got %+v", fe)
	}

	// Reject cycle.
	cycleDef := Definition{
		Nodes: []Node{
			{ID: "in", Kind: NodeInput, Type: "mllp"},
			{ID: "a", Kind: NodeInternal, Type: "script"},
			{ID: "b", Kind: NodeInternal, Type: "script"},
			{ID: "out", Kind: NodeOutput, Type: "file"},
		},
		Edges: []Edge{
			{From: "in", To: "a"},
			{From: "a", To: "b"},
			{From: "b", To: "a"},
			{From: "b", To: "out"},
		},
	}
	if fe := ValidateFlow("cycle", cycleDef, nil); len(fe) == 0 || fe[0].Code != "dag_cycle" {
		t.Fatalf("expected dag_cycle error, got %+v", fe)
	}

	// Reject same-input diamond.
	diamondDef := Definition{
		Nodes: []Node{
			{ID: "in", Kind: NodeInput, Type: "mllp"},
			{ID: "b1", Kind: NodeInternal, Type: "script"},
			{ID: "b2", Kind: NodeInternal, Type: "script"},
			{ID: "out", Kind: NodeOutput, Type: "file"},
		},
		Edges: []Edge{
			{From: "in", To: "b1"},
			{From: "in", To: "b2"},
			{From: "b1", To: "out"},
			{From: "b2", To: "out"},
		},
	}
	if fe := ValidateFlow("diamond", diamondDef, nil); len(fe) == 0 || fe[0].Code != "same_input_diamond" {
		t.Fatalf("expected same_input_diamond error, got %+v", fe)
	}

	// Invalid name, node fields, connector validator, edge direction, metadata column & reserved envelope name.
	badMeta := Definition{
		Storage: StorageConfig{
			Preset:        "bogus",
			RetentionDays: -1,
			MetadataColumns: []MetadataColumn{
				{Name: "BadName", Type: "badtype"},
				{Name: "message_id", Type: MetaString},
				{Name: "dup_col", Type: MetaString},
				{Name: "dup_col", Type: MetaString},
			},
		},
		Nodes: []Node{
			{ID: "in", Kind: NodeInput, Type: "bad-type", Properties: json.RawMessage("{bad")},
			{ID: "out", Kind: NodeOutput, Type: "file"},
		},
		Edges: []Edge{
			{From: "out", To: "in"},
			{From: "out", To: "out"},
			{From: "missing", To: "unknown"},
		},
	}
	feBad := ValidateFlow("", badMeta, spyConnValidator{})
	if len(feBad) < 8 {
		t.Fatalf("expected multiple validation errors, got %+v", feBad)
	}

	// Schema evolution rejects changing column type in place.
	prevCols := []MetadataColumn{{Name: "patient_mrn", Type: MetaString}}
	nextCols := []MetadataColumn{{Name: "patient_mrn", Type: MetaInt}}
	if feEvo := ValidateSchemaEvolution(prevCols, nextCols); len(feEvo) != 1 || feEvo[0].Code != "schema_type_change_forbidden" {
		t.Fatalf("expected schema_type_change_forbidden, got %+v", feEvo)
	}

	// content_retention_days must be < retention_days when both are set.
	twoTier := sampleADTDefinition()
	twoTier.Storage.RetentionDays = 30
	twoTier.Storage.ContentRetentionDays = 30
	if feRet := ValidateFlow("adt", twoTier, nil); len(feRet) == 0 || feRet[0].Pointer != "/spec/storage/content_retention_days" {
		t.Fatalf("expected /spec/storage/content_retention_days error, got %+v", feRet)
	}
	twoTier.Storage.ContentRetentionDays = 7
	if feRet := ValidateFlow("adt", twoTier, nil); len(feRet) != 0 {
		t.Fatalf("expected valid two-tier retention, got %+v", feRet)
	}
}

func TestFlowStoreCRUDRevisionsUIUpdateScopeFilterAndYAML(t *testing.T) {
	st, fc := openTestFlowStore(t, nil)
	ctx := context.Background()

	if _, err := NewStore(nil, nil, nil, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected nil db validation error, got %v", err)
	}

	created, err := st.Create(ctx, CreateInput{
		Name:        "adt-flow",
		Description: "ADT ingress",
		Enabled:     true,
		Group:       "clinical",
		Tags:        []string{"adt", "adt", "prod"},
		Definition:  sampleADTDefinition(),
		Comment:     "initial revision",
		ActorID:     "user-1",
	})
	if err != nil || created.Revision != 1 || created.UIRevision != 1 || len(created.Tags) != 2 {
		t.Fatalf("Create = (%+v, %v)", created, err)
	}
	// Duplicate name -> Conflict
	if _, err := st.Create(ctx, CreateInput{Name: "adt-flow", Definition: sampleADTDefinition()}); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected duplicate name conflict, got %v", err)
	}

	// UpdateUI preserves revision & definition_hash while incrementing ui_revision!
	uiUpdated, err := st.UpdateUI(ctx, created.ID, 1, json.RawMessage(`{"viewport":{"zoom":1.25}}`))
	if err != nil || uiUpdated.UIRevision != 2 || uiUpdated.Revision != 1 || uiUpdated.DefinitionHash != created.DefinitionHash {
		t.Fatalf("UpdateUI = (%+v, %v)", uiUpdated, err)
	}
	if _, err := st.UpdateUI(ctx, created.ID, 1, json.RawMessage(`{}`)); !errs.HasKind(err, errs.KindPreconditionFailed) {
		t.Fatalf("expected stale ui_revision 412, got %v", err)
	}

	// Update definition bumps revision -> 2 (and appends flow_revisions).
	fc.Advance(time.Minute)
	v2Def := sampleADTDefinition()
	v2Def.Storage.MetadataColumns = append(v2Def.Storage.MetadataColumns, MetadataColumn{Name: "visit_id", Type: MetaString, Indexed: true})
	v2, err := st.Update(ctx, created.ID, 1, UpdateInput{
		Name:        "adt-flow",
		Description: "ADT v2",
		Enabled:     true,
		Group:       "clinical",
		Tags:        []string{"adt", "prod"},
		Definition:  v2Def,
		Comment:     "add visit_id",
		ActorID:     "user-1",
	})
	if err != nil || v2.Revision != 2 || v2.DefinitionHash == created.DefinitionHash {
		t.Fatalf("Update v2 = (%+v, %v)", v2, err)
	}
	// Stale revision rejected (412)
	if _, err := st.Update(ctx, created.ID, 1, UpdateInput{Name: "adt-flow", Definition: v2Def}); !errs.HasKind(err, errs.KindPreconditionFailed) {
		t.Fatalf("expected stale revision 412, got %v", err)
	}
	// Changing existing metadata column type rejected (422)
	badEvoDef := v2Def
	badEvoDef.Storage.MetadataColumns = []MetadataColumn{{Name: "patient_mrn", Type: MetaInt}}
	if _, err := st.Update(ctx, created.ID, 2, UpdateInput{Name: "adt-flow", Definition: badEvoDef}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected schema evolution error, got %v", err)
	}

	// Rollback to rev 1 creates rev 3 with rev 1's DefinitionHash.
	fc.Advance(time.Minute)
	rb, err := st.Rollback(ctx, created.ID, 1, 2, "", "user-2")
	if err != nil || rb.Revision != 3 || rb.DefinitionHash != created.DefinitionHash {
		t.Fatalf("Rollback = (%+v, %v)", rb, err)
	}
	revs, err := st.ListRevisions(ctx, created.ID)
	if err != nil || len(revs) != 3 || revs[0].Revision != 3 {
		t.Fatalf("ListRevisions = (%d, %v)", len(revs), err)
	}

	// No-op Update with identical content must not bump Revision, UIRevision, or add a revision.
	noop, err := st.Update(ctx, created.ID, rb.Revision, UpdateInput{
		Name:        rb.Name,
		Description: rb.Description,
		Enabled:     rb.Enabled,
		Group:       rb.Group,
		Tags:        rb.Tags,
		Definition:  rb.Definition,
		UI:          rb.UI,
		Comment:     "no-op save",
		ActorID:     "user-2",
	})
	if err != nil || noop.Revision != rb.Revision || noop.UIRevision != rb.UIRevision {
		t.Fatalf("no-op Update = (%+v, %v), want rev=%d uiRev=%d", noop, err, rb.Revision, rb.UIRevision)
	}
	if revsAfterNoop, err := st.ListRevisions(ctx, created.ID); err != nil || len(revsAfterNoop) != 3 {
		t.Fatalf("ListRevisions after no-op Update = (%d, %v), want 3", len(revsAfterNoop), err)
	}

	// UI-only Update bumps UIRevision without creating a new flow revision.
	uiOnly, err := st.Update(ctx, created.ID, rb.Revision, UpdateInput{
		Name:        rb.Name,
		Description: rb.Description,
		Enabled:     rb.Enabled,
		Group:       rb.Group,
		Tags:        rb.Tags,
		Definition:  rb.Definition,
		UI:          json.RawMessage(`{"nodes":{"in":{"x":99,"y":42}}}`),
		Comment:     "move node",
		ActorID:     "user-2",
	})
	if err != nil || uiOnly.Revision != rb.Revision || uiOnly.UIRevision != rb.UIRevision+1 {
		t.Fatalf("UI-only Update = (%+v, %v), want rev=%d uiRev=%d", uiOnly, err, rb.Revision, rb.UIRevision+1)
	}
	if revsAfterUI, err := st.ListRevisions(ctx, created.ID); err != nil || len(revsAfterUI) != 3 {
		t.Fatalf("ListRevisions after UI-only Update = (%d, %v), want 3", len(revsAfterUI), err)
	}

	// Rollback to rev 1 (identical DefinitionHash to rev 3) must not append a new revision.
	rbNoop, err := st.Rollback(ctx, created.ID, 1, rb.Revision, "", "user-2")
	if err != nil || rbNoop.Revision != rb.Revision {
		t.Fatalf("no-op Rollback = (%+v, %v), want rev=%d", rbNoop, err, rb.Revision)
	}
	if revsAfterRbNoop, err := st.ListRevisions(ctx, created.ID); err != nil || len(revsAfterRbNoop) != 3 {
		t.Fatalf("ListRevisions after no-op Rollback = (%d, %v), want 3", len(revsAfterRbNoop), err)
	}
	if gotR1, err := st.GetRevision(ctx, created.ID, 1); err != nil || gotR1.Comment != "initial revision" {
		t.Fatalf("GetRevision(1) = (%+v, %v)", gotR1, err)
	}
	if _, err := st.GetRevision(ctx, created.ID, 999); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected revision not_found, got %v", err)
	}
	if _, err := st.Rollback(ctx, created.ID, 999, 3, "", "u"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected rollback missing target rev not_found, got %v", err)
	}
	if _, err := st.Rollback(ctx, created.ID, 1, 99, "", "u"); !errs.HasKind(err, errs.KindPreconditionFailed) {
		t.Fatalf("expected rollback expectedRev precondition failed, got %v", err)
	}
	if _, err := st.GetByName(ctx, "adt-flow"); err != nil {
		t.Fatalf("GetByName: %v", err)
	}
	if _, err := st.GetByName(ctx, "no-such-flow"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected GetByName not_found, got %v", err)
	}
	if _, err := st.Update(ctx, "no-such-flow", 1, UpdateInput{Name: "x", Definition: sampleADTDefinition()}); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected Update not_found, got %v", err)
	}
	if _, err := st.UpdateUI(ctx, "no-such-flow", 1, json.RawMessage(`{}`)); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected UpdateUI not_found, got %v", err)
	}

	// Scope filtering never leaks out-of-scope flows!
	other, err := st.Create(ctx, CreateInput{Name: "labo-flow", Group: "lab", Tags: []string{"labo"}, Definition: sampleADTDefinition()})
	if err != nil {
		t.Fatal(err)
	}
	eval, err := authz.NewEvaluator(nil, authz.PolicyConfig{})
	if err != nil {
		t.Fatal(err)
	}
	scopedPrincipal := authz.Principal{
		ID:       "p-dev",
		Bindings: []authz.Binding{{RoleName: "flow-developer", ScopeKind: authz.ScopeFlows, FlowIDs: []string{created.ID}}},
	}
	scopeFilter := eval.ScopeFilter(scopedPrincipal, authz.PermFlowRead)
	listed, err := st.List(ctx, ListFilter{}, scopeFilter)
	if err != nil || len(listed) != 1 || listed[0].ID != created.ID {
		t.Fatalf("scoped List = (%+v, %v) (other=%s)", listed, err, other.ID)
	}
	// Tag / Group / Query filters on global filter
	globalFilter := eval.ScopeFilter(authz.Principal{
		ID:       "p-adm",
		Bindings: []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}},
	}, authz.PermFlowRead)
	if byTag, err := st.List(ctx, ListFilter{Tag: "labo", Group: "lab", Query: "labo"}, globalFilter); err != nil || len(byTag) != 1 || byTag[0].ID != other.ID {
		t.Fatalf("filtered List = (%+v, %v)", byTag, err)
	}

	// YAML Export -> Import round trip preserves ${secret:name} placeholders; unknown field rejected.
	yml, err := ExportYAML(rb)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(yml), "${secret:mllp_cert}") {
		t.Fatalf("expected secret placeholder preserved in YAML:\n%s", string(yml))
	}
	impIn, err := ImportYAML(yml)
	if err != nil || impIn.Name != rb.Name || len(impIn.Definition.Nodes) != 3 {
		t.Fatalf("ImportYAML = (%+v, %v)", impIn, err)
	}
	if _, err := ImportYAML([]byte("apiVersion: joy-connect/v1\nkind: Flow\nmetadata:\n  name: x\n  unknown_key: 1\nspec: {}\n")); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected unknown YAML field rejected, got %v", err)
	}
	if _, err := ImportYAML([]byte("apiVersion: v99\nkind: Wrong\nmetadata:\n  name: x\nspec: {}\n")); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected wrong apiVersion rejected, got %v", err)
	}

	// Delete optimistic revision & happy path
	if err := st.Delete(ctx, rb.ID, 1); !errs.HasKind(err, errs.KindPreconditionFailed) {
		t.Fatalf("expected delete 412, got %v", err)
	}
	if err := st.Delete(ctx, rb.ID, 3); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := st.Delete(ctx, rb.ID, 3); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected delete not_found, got %v", err)
	}
	if _, err := st.Get(ctx, rb.ID); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not_found after delete, got %v", err)
	}
}

func FuzzImportYAML(f *testing.F) {
	f.Add([]byte("apiVersion: joy-connect/v1\nkind: Flow\nmetadata:\n  name: adt\nspec:\n  nodes: []\n  edges: []\n"))
	f.Add([]byte(":::invalid"))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = ImportYAML(data)
	})
}

func TestImportYAMLFromDirScriptResolution(t *testing.T) {
	dir := t.TempDir()
	scriptsDir := filepath.Join(dir, "scripts")
	if err := os.MkdirAll(scriptsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	filterLua := "function filter(msg, ctx) return true end\n"
	xformLua := "function transform(msg, ctx) return msg end\n"
	preLua := "function preprocess(raw, ctx) return raw end\n"
	if err := os.WriteFile(filepath.Join(scriptsDir, "f.lua"), []byte(filterLua), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scriptsDir, "t.lua"), []byte(xformLua), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scriptsDir, "pre.lua"), []byte(preLua), 0o600); err != nil {
		t.Fatal(err)
	}

	yml := []byte(`apiVersion: joy-connect/v1
kind: Flow
metadata:
  name: gitops-flow
  enabled: true
spec:
  storage:
    preset: production
  scripts:
    preprocess: { script: file://scripts/pre.lua }
  nodes:
    - id: in1
      kind: input
      type: mllp
      filter: { script: file://scripts/f.lua }
      transformer: { script: file://scripts/t.lua }
    - id: out1
      kind: output
      type: mllp
  edges:
    - { from: in1, to: out1 }
`)

	inp, err := ImportYAMLFromDir(yml, dir)
	if err != nil {
		t.Fatalf("ImportYAMLFromDir: %v", err)
	}
	if inp.Definition.Nodes[0].Filter.Script != filterLua || !strings.HasPrefix(inp.Definition.Nodes[0].Filter.SourceHash, "sha256:") {
		t.Fatalf("unexpected resolved filter script: %+v", inp.Definition.Nodes[0].Filter)
	}
	if inp.Definition.Nodes[0].Transformer.Script != xformLua || !strings.HasPrefix(inp.Definition.Nodes[0].Transformer.SourceHash, "sha256:") {
		t.Fatalf("unexpected resolved transformer script: %+v", inp.Definition.Nodes[0].Transformer)
	}
	if inp.Definition.Scripts.Preprocess.Script != preLua || !strings.HasPrefix(inp.Definition.Scripts.Preprocess.SourceHash, "sha256:") {
		t.Fatalf("unexpected resolved preprocess script: %+v", inp.Definition.Scripts.Preprocess)
	}

	// Without baseDir, file:// fails validation cleanly.
	if _, err := ImportYAML(yml); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for file:// without baseDir, got %v", err)
	}

	// Traversal escape and missing script file must be rejected.
	travYAML := []byte(strings.ReplaceAll(string(yml), "file://scripts/f.lua", "file://../escape.lua"))
	if _, err := ImportYAMLFromDir(travYAML, dir); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected path traversal rejection, got %v", err)
	}
	absYAML := []byte(strings.ReplaceAll(string(yml), "file://scripts/f.lua", "file:///etc/passwd"))
	if _, err := ImportYAMLFromDir(absYAML, dir); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected absolute path rejection, got %v", err)
	}
	missYAML := []byte(strings.ReplaceAll(string(yml), "file://scripts/f.lua", "file://scripts/missing.lua"))
	if _, err := ImportYAMLFromDir(missYAML, dir); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected missing script rejection, got %v", err)
	}
}

func TestEdgeScriptsValidationAndYAMLResolution(t *testing.T) {
	dir := t.TempDir()
	scriptsDir := filepath.Join(dir, "scripts")
	if err := os.MkdirAll(scriptsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	edgeFlt := "function filter(msg, ctx) return true end\n"
	edgeTx := "function transform(msg, ctx) return msg end\n"
	if err := os.WriteFile(filepath.Join(scriptsDir, "ef.lua"), []byte(edgeFlt), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scriptsDir, "et.lua"), []byte(edgeTx), 0o600); err != nil {
		t.Fatal(err)
	}

	yml := []byte(`apiVersion: joy-connect/v1
kind: Flow
metadata:
  name: edge-scripts-flow
  enabled: true
spec:
  storage:
    preset: production
  nodes:
    - { id: in1, kind: input, type: mllp }
    - { id: out1, kind: output, type: file }
  edges:
    - from: in1
      to: out1
      filter: { language: lua, script: file://scripts/ef.lua }
      transformer: { language: lua, script: file://scripts/et.lua }
`)

	inp, err := ImportYAMLFromDir(yml, dir)
	if err != nil {
		t.Fatalf("ImportYAMLFromDir: %v", err)
	}
	edge := inp.Definition.Edges[0]
	if edge.Filter == nil || edge.Filter.Script != edgeFlt || !strings.HasPrefix(edge.Filter.SourceHash, "sha256:") {
		t.Fatalf("unexpected resolved edge filter: %+v", edge.Filter)
	}
	if edge.Transformer == nil || edge.Transformer.Script != edgeTx || !strings.HasPrefix(edge.Transformer.SourceHash, "sha256:") {
		t.Fatalf("unexpected resolved edge transformer: %+v", edge.Transformer)
	}

	exported, err := ExportYAML(Flow{Name: inp.Name, Enabled: inp.Enabled, Definition: inp.Definition})
	if err != nil {
		t.Fatalf("ExportYAML: %v", err)
	}
	roundTrip, err := ImportYAML(exported)
	if err != nil {
		t.Fatalf("ImportYAML round-trip: %v", err)
	}
	if roundTrip.Definition.Edges[0].Filter == nil || roundTrip.Definition.Edges[0].Filter.Script != edgeFlt {
		t.Fatalf("edge filter lost in YAML round-trip: %+v", roundTrip.Definition.Edges[0])
	}
	if roundTrip.Definition.Edges[0].Transformer == nil || roundTrip.Definition.Edges[0].Transformer.Script != edgeTx {
		t.Fatalf("edge transformer lost in YAML round-trip: %+v", roundTrip.Definition.Edges[0])
	}

	// Invalid script language on edge filter must report /spec/edges/0/filter/language
	badDef := inp.Definition
	badDef.Edges[0].Filter = &ScriptSpec{Language: "python", Script: "pass"}
	fe := ValidateFlow("edge-scripts-flow", badDef, nil)
	found := false
	for _, f := range fe {
		if f.Pointer == "/spec/edges/0/filter/language" && f.Code == "invalid_script_language" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected invalid_script_language at /spec/edges/0/filter/language, got %+v", fe)
	}
}

func TestNodeDataTypePropertiesValidationAndYAML(t *testing.T) {
	yml := []byte(`apiVersion: joy-connect/v1
kind: Flow
metadata:
  name: dt-props-flow
  enabled: true
spec:
  storage:
    preset: production
  nodes:
    - id: in1
      kind: input
      type: mllp
      inbound_type: hl7v2
      inbound_properties:
        convert_line_breaks: false
        segment_delimiter: '\n'
    - id: out1
      kind: output
      type: file
      outbound_type: xml
      outbound_properties:
        strip_namespaces: true
  edges:
    - from: in1
      to: out1
`)
	inp, err := ImportYAML(yml)
	if err != nil {
		t.Fatalf("ImportYAML: %v", err)
	}
	if !strings.Contains(string(inp.Definition.Nodes[0].InboundProperties), `"convert_line_breaks":false`) {
		t.Fatalf("unexpected inbound_properties: %s", inp.Definition.Nodes[0].InboundProperties)
	}
	if !strings.Contains(string(inp.Definition.Nodes[1].OutboundProperties), `"strip_namespaces":true`) {
		t.Fatalf("unexpected outbound_properties: %s", inp.Definition.Nodes[1].OutboundProperties)
	}
	exported, err := ExportYAML(Flow{Name: inp.Name, Enabled: inp.Enabled, Definition: inp.Definition})
	if err != nil {
		t.Fatalf("ExportYAML: %v", err)
	}
	rt, err := ImportYAML(exported)
	if err != nil {
		t.Fatalf("ImportYAML round-trip: %v", err)
	}
	if !strings.Contains(string(rt.Definition.Nodes[0].InboundProperties), `"convert_line_breaks":false`) ||
		!strings.Contains(string(rt.Definition.Nodes[1].OutboundProperties), `"strip_namespaces":true`) {
		t.Fatalf("data type properties lost on round-trip: %+v", rt.Definition.Nodes)
	}

	// Invalid JSON in inbound_properties / outbound_properties must fail validation.
	badDef := inp.Definition
	badDef.Nodes[0].InboundProperties = json.RawMessage(`{bad`)
	badDef.Nodes[1].OutboundProperties = json.RawMessage(`{bad`)
	fe := ValidateFlow("dt-props-flow", badDef, nil)
	var sawIn, sawOut bool
	for _, f := range fe {
		if f.Pointer == "/spec/nodes/0/inbound_properties" && f.Code == "invalid_json" {
			sawIn = true
		}
		if f.Pointer == "/spec/nodes/1/outbound_properties" && f.Code == "invalid_json" {
			sawOut = true
		}
	}
	if !sawIn || !sawOut {
		t.Fatalf("expected invalid_json for inbound/outbound properties, got %+v", fe)
	}
}

func TestEdgeRoutingPropertiesYAMLRoundTripAndValidation(t *testing.T) {
	yml := []byte(`apiVersion: joy-connect/v1
kind: Flow
metadata:
  name: edge-props-flow
  enabled: true
spec:
  nodes:
    - id: in1
      kind: input
      type: mllp
    - id: out1
      kind: output
      type: file
    - id: out2
      kind: output
      type: http-sender
  edges:
    - from: in1
      to: out1
      name: Primary Archive
      description: Archive first before notifying HTTP endpoint
      priority: 1
      error_action: fail_message
    - from: in1
      to: out2
      name: Downstream HTTP
      priority: 2
      wait_for_previous: true
      error_action: continue
`)
	inp, err := ImportYAML(yml)
	if err != nil {
		t.Fatalf("ImportYAML: %v", err)
	}
	exported, err := ExportYAML(Flow{Name: inp.Name, Enabled: inp.Enabled, Definition: inp.Definition})
	if err != nil {
		t.Fatalf("ExportYAML: %v", err)
	}
	rt, err := ImportYAML(exported)
	if err != nil {
		t.Fatalf("ImportYAML round-trip: %v", err)
	}
	e0, e1 := rt.Definition.Edges[0], rt.Definition.Edges[1]
	if e0.Name != "Primary Archive" || e0.Description != "Archive first before notifying HTTP endpoint" || e0.Priority != 1 || e0.ErrorAction != "fail_message" || e0.WaitForPrevious {
		t.Fatalf("edge 0 lost properties on round-trip: %+v", e0)
	}
	if e1.Name != "Downstream HTTP" || e1.Priority != 2 || !e1.WaitForPrevious || e1.ErrorAction != "continue" {
		t.Fatalf("edge 1 lost properties on round-trip: %+v", e1)
	}

	// Validation checks.
	bad := rt.Definition
	bad.Edges[0].Name = strings.Repeat("a", 129)
	bad.Edges[0].Description = strings.Repeat("b", 1025)
	bad.Edges[0].ErrorAction = "panic"
	fe := ValidateFlow("edge-props-flow", bad, nil)
	var sawName, sawDesc, sawErr bool
	for _, f := range fe {
		switch f.Pointer {
		case "/spec/edges/0/name":
			sawName = f.Code == "invalid_length"
		case "/spec/edges/0/description":
			sawDesc = f.Code == "invalid_length"
		case "/spec/edges/0/error_action":
			sawErr = f.Code == "invalid_error_action"
		}
	}
	if !sawName || !sawDesc || !sawErr {
		t.Fatalf("expected edge property validation errors, got %+v", fe)
	}
}

func TestEdgeMultiStepFiltersAndTransformersYAMLRoundTripAndValidation(t *testing.T) {
	yml := []byte(`apiVersion: joy-connect/v1
kind: Flow
metadata:
  name: edge-multistep-flow
  enabled: true
spec:
  nodes:
    - id: in1
      kind: input
      type: mllp
    - id: out1
      kind: output
      type: file
  edges:
    - from: in1
      to: out1
      filters:
        - id: f1
          name: Allow ADT
          language: lua
          script: "function filter(msg, ctx) return true end"
        - id: f2
          name: Disabled check
          enabled: false
          operator: AND
          language: lua
          script: "function filter(msg, ctx) return false end"
        - id: f3
          name: Fallback OR
          operator: OR
          language: lua
          script: "function filter(msg, ctx) return true end"
      transformers:
        - id: t1
          name: Normalize
          language: lua
          script: "function transform(msg, ctx) return msg end"
        - id: t2
          name: Tag
          enabled: false
          language: lua
          script: "function transform(msg, ctx) return msg end"
`)
	inp, err := ImportYAML(yml)
	if err != nil {
		t.Fatalf("ImportYAML: %v", err)
	}
	exported, err := ExportYAML(Flow{Name: inp.Name, Enabled: inp.Enabled, Definition: inp.Definition})
	if err != nil {
		t.Fatalf("ExportYAML: %v", err)
	}
	rt, err := ImportYAML(exported)
	if err != nil {
		t.Fatalf("ImportYAML round-trip: %v", err)
	}
	e := rt.Definition.Edges[0]
	if len(e.Filters) != 3 || len(e.Transformers) != 2 {
		t.Fatalf("expected 3 filters and 2 transformers after round-trip, got %d/%d", len(e.Filters), len(e.Transformers))
	}
	if e.Filters[0].Name != "Allow ADT" || e.Filters[1].IsEnabled() || e.Filters[2].Operator != "OR" {
		t.Fatalf("unexpected filters after round-trip: %+v", e.Filters)
	}
	if len(e.ActiveFilters()) != 2 || len(e.ActiveTransformers()) != 1 {
		t.Fatalf("unexpected active step counts: filters=%d xforms=%d", len(e.ActiveFilters()), len(e.ActiveTransformers()))
	}

	// All-disabled Filters slice must NOT fall back to legacy Filter.
	allOff := false
	onlyDisabled := Edge{
		From:    "in1",
		To:      "out1",
		Filter:  &ScriptSpec{Script: "function filter(msg, ctx) return true end"},
		Filters: []EdgeScriptStep{{Enabled: &allOff, Script: "function filter(msg, ctx) return false end"}},
	}
	if got := onlyDisabled.ActiveFilters(); len(got) != 0 {
		t.Fatalf("expected 0 active filters when Filters are all disabled, got %+v", got)
	}

	// Validation: invalid filter operator, operator on transformer, too many steps, bad language.
	bad := rt.Definition
	bad.Edges[0].Filters[1].Operator = "XOR"
	bad.Edges[0].Transformers[0].Operator = "AND"
	bad.Edges[0].Transformers[1].Language = "python"
	fe := ValidateFlow("edge-multistep-flow", bad, nil)
	var sawOp, sawXformOp, sawLang bool
	for _, f := range fe {
		switch f.Pointer {
		case "/spec/edges/0/filters/1/operator":
			sawOp = f.Code == "invalid_operator"
		case "/spec/edges/0/transformers/0/operator":
			sawXformOp = f.Code == "operator_not_allowed"
		case "/spec/edges/0/transformers/1/language":
			sawLang = f.Code == "invalid_script_language"
		}
	}
	if !sawOp || !sawXformOp || !sawLang {
		t.Fatalf("expected multi-step validation errors, got %+v", fe)
	}

	tooMany := rt.Definition
	tooMany.Edges[0].Filters = make([]EdgeScriptStep, maxEdgeScriptSteps+1)
	feMany := ValidateFlow("edge-multistep-flow", tooMany, nil)
	var sawTooMany bool
	for _, f := range feMany {
		if f.Pointer == "/spec/edges/0/filters" && f.Code == "too_many_steps" {
			sawTooMany = true
		}
	}
	if !sawTooMany {
		t.Fatalf("expected too_many_steps error, got %+v", feMany)
	}
}

func TestInitialStateValidationAndYAMLRoundTrip(t *testing.T) {
	base := Definition{
		Storage: StorageConfig{Preset: PresetProduction},
		Nodes: []Node{
			{ID: "in1", Kind: NodeInput, Type: "memory"},
			{ID: "out1", Kind: NodeOutput, Type: "memory"},
		},
		Edges: []Edge{{From: "in1", To: "out1"}},
	}

	for _, st := range []InitialState{"", InitialStateStarted, InitialStateStopped} {
		def := base
		def.InitialState = st
		if fe := ValidateFlow("init-state-flow", def, nil); len(fe) != 0 {
			t.Fatalf("expected initial_state %q valid, got %+v", st, fe)
		}
	}
	if base.EffectiveInitialState() != InitialStateStarted {
		t.Fatalf("expected empty initial_state to default to started")
	}

	bad := base
	bad.InitialState = "paused"
	fe := ValidateFlow("init-state-flow", bad, nil)
	if len(fe) != 1 || fe[0].Pointer != "/spec/initial_state" || fe[0].Code != "invalid_initial_state" {
		t.Fatalf("expected invalid_initial_state error for paused, got %+v", fe)
	}

	stopped := base
	stopped.InitialState = InitialStateStopped
	yml, err := ExportYAML(Flow{Name: "init-stopped", Enabled: true, Definition: stopped})
	if err != nil {
		t.Fatalf("ExportYAML: %v", err)
	}
	rt, err := ImportYAML(yml)
	if err != nil {
		t.Fatalf("ImportYAML: %v", err)
	}
	if rt.Definition.InitialState != InitialStateStopped {
		t.Fatalf("expected round-tripped initial_state=stopped, got %q", rt.Definition.InitialState)
	}
}

func TestFlowDeploymentsPersistenceAndDeleteCleanup(t *testing.T) {
	st, fc := openTestFlowStore(t, nil)
	ctx := context.Background()

	fl1, err := st.Create(ctx, CreateInput{Name: "dep-flow-1", Enabled: true, Definition: sampleADTDefinition()})
	if err != nil {
		t.Fatal(err)
	}
	fl2, err := st.Create(ctx, CreateInput{Name: "dep-flow-2", Enabled: false, Definition: sampleADTDefinition()})
	if err != nil {
		t.Fatal(err)
	}

	if _, ok, err := st.GetDeployment(ctx, fl1.ID); err != nil || ok {
		t.Fatalf("GetDeployment before deploy = (ok=%v, err=%v), want (false, nil)", ok, err)
	}

	t1 := fc.Now().UTC().UnixNano()
	if err := st.MarkDeployed(ctx, fl1.ID, 1, t1); err != nil {
		t.Fatalf("MarkDeployed fl1: %v", err)
	}
	fc.Advance(time.Minute)
	if err := st.MarkDeployed(ctx, fl2.ID, 1, 0); err != nil { // defaults timestamp to clock.Now
		t.Fatalf("MarkDeployed fl2: %v", err)
	}
	t2 := fc.Now().UTC().UnixNano()

	d1, ok, err := st.GetDeployment(ctx, fl1.ID)
	if err != nil || !ok || d1.Revision != 1 || d1.DeployedAtNs != t1 {
		t.Fatalf("GetDeployment fl1 = (%+v, ok=%v, err=%v)", d1, ok, err)
	}

	// Upsert updates revision and deployed_at_ns.
	fc.Advance(time.Minute)
	t3 := fc.Now().UTC().UnixNano()
	if err := st.MarkDeployed(ctx, fl1.ID, 3, t3); err != nil {
		t.Fatalf("MarkDeployed upsert fl1: %v", err)
	}
	d1Up, ok, err := st.GetDeployment(ctx, fl1.ID)
	if err != nil || !ok || d1Up.Revision != 3 || d1Up.DeployedAtNs != t3 {
		t.Fatalf("GetDeployment upserted fl1 = (%+v, ok=%v, err=%v)", d1Up, ok, err)
	}

	list, err := st.ListDeployments(ctx)
	if err != nil || len(list) != 2 || list[0].FlowID != fl2.ID || list[1].FlowID != fl1.ID || list[0].DeployedAtNs != t2 {
		t.Fatalf("ListDeployments order = (%+v, %v), want [fl2, fl1]", list, err)
	}

	existed, err := st.MarkUndeployed(ctx, fl2.ID)
	if err != nil || !existed {
		t.Fatalf("MarkUndeployed fl2 = (%v, %v), want (true, nil)", existed, err)
	}
	existed2, err := st.MarkUndeployed(ctx, fl2.ID)
	if err != nil || existed2 {
		t.Fatalf("second MarkUndeployed fl2 = (%v, %v), want (false, nil)", existed2, err)
	}

	// Deleting a flow removes its persisted deployment row in the same transaction.
	if err := st.Delete(ctx, fl1.ID, fl1.Revision); err != nil {
		t.Fatalf("Delete fl1: %v", err)
	}
	if _, ok, err := st.GetDeployment(ctx, fl1.ID); err != nil || ok {
		t.Fatalf("GetDeployment after Delete = (ok=%v, err=%v), want (false, nil)", ok, err)
	}
}
