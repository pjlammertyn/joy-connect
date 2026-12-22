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
