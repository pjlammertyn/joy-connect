// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/connector/mllp"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/telemetry"
)

func TestNewScriptEngineWithRegistryAndHelpers(t *testing.T) {
	reg := buildModuleRegistry(Options{})
	eng := NewScriptEngineWithRegistry(script.NewLookupStore(), reg)
	if eng == nil {
		t.Fatal("expected non-nil script engine")
	}

	if got := defaultStr("  ", "fallback"); got != "fallback" {
		t.Fatalf("defaultStr blank = %q, want fallback", got)
	}
	if got := defaultStr("custom", "fallback"); got != "custom" {
		t.Fatalf("defaultStr non-blank = %q, want custom", got)
	}

	if got := effectiveScriptLang(script.LangLua, "javascript"); got != "javascript" {
		t.Fatalf("effectiveScriptLang spec override = %q, want javascript", got)
	}
	if got := effectiveScriptLang("javascript", ""); got != "javascript" {
		t.Fatalf("effectiveScriptLang flow lang = %q, want javascript", got)
	}
	if got := effectiveScriptLang("", ""); got != script.LangLua {
		t.Fatalf("effectiveScriptLang default = %q, want %q", got, script.LangLua)
	}

	dst := map[string]string{"a": "1", "b": "2"}
	mergeMeta(dst, map[string]any{"a": nil, "c": 42})
	if _, ok := dst["a"]; ok {
		t.Fatalf("expected nil value to delete key a, got %+v", dst)
	}
	if dst["c"] != "42" {
		t.Fatalf("expected key c=42, got %+v", dst)
	}
}

func TestExtractOrderingKeyBranches(t *testing.T) {
	if got := extractOrderingKey(flows.Node{}, nil, nil, nil, nil); got != "" {
		t.Fatalf("nil queue = %q, want empty", got)
	}
	meta := map[string]string{"mrn": " M-1 "}
	flowMap := map[string]any{"k": " fv "}
	srcMap := map[string]any{"s": " sv "}
	doc, err := parsePayload("hl7v2", []byte("MSH|^~\\&|A|B|C|D|20260101||ADT^A01|1|P|2.5\rPID|1||999||Doe^Jane"))
	if err != nil {
		t.Fatalf("parse hl7: %v", err)
	}

	cases := []struct {
		name string
		q    *flows.QueueConfig
		doc  bool
		want string
	}{
		{"column", &flows.QueueConfig{OrderingKeyColumn: "mrn"}, true, "M-1"},
		{"meta_prefix", &flows.QueueConfig{OrderingKeyExpr: "meta:mrn"}, true, "M-1"},
		{"flow_map_hit", &flows.QueueConfig{OrderingKeyExpr: "flow_map:k"}, true, "fv"},
		{"flow_map_miss", &flows.QueueConfig{OrderingKeyExpr: "flow_map:missing"}, true, ""},
		{"source_map_hit", &flows.QueueConfig{OrderingKeyExpr: "source_map:s"}, true, "sv"},
		{"source_map_miss", &flows.QueueConfig{OrderingKeyExpr: "source_map:missing"}, true, ""},
		{"doc_hit", &flows.QueueConfig{OrderingKeyExpr: "PID.3.1"}, true, "999"},
		{"doc_miss", &flows.QueueConfig{OrderingKeyExpr: "PID.99.1"}, true, ""},
		{"nil_doc", &flows.QueueConfig{OrderingKeyExpr: "PID.3.1"}, false, ""},
		{"empty_expr", &flows.QueueConfig{}, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.doc {
				if got := extractOrderingKey(flows.Node{Queue: tc.q}, nil, meta, flowMap, srcMap); got != tc.want {
					t.Fatalf("got %q, want %q", got, tc.want)
				}
				return
			}
			if got := extractOrderingKey(flows.Node{Queue: tc.q}, doc, meta, flowMap, srcMap); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStartDebugSessionValidationAndErrorPaths(t *testing.T) {
	mgr, _, _, fl := setupDebugEngineFixture(t, 10*time.Second)
	ctx := context.Background()

	// Unknown flow ID.
	if _, err := mgr.StartDebugSession(ctx, StartDebugSessionRequest{FlowID: "does-not-exist"}); err == nil {
		t.Fatal("expected error for unknown flow ID")
	}

	// Invalid draft spec.
	badSpec := flows.Definition{}
	if _, err := mgr.StartDebugSession(ctx, StartDebugSessionRequest{FlowID: fl.ID, DraftSpec: &badSpec}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for empty draft spec, got %v", err)
	}

	// Requested input node not found.
	if _, err := mgr.StartDebugSession(ctx, StartDebugSessionRequest{FlowID: fl.ID, InputNodeID: "no-such-input"}); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected not found for missing input node, got %v", err)
	}

	// Disabled node and edge in DraftSpec, plus template and script-dest error path.
	fFalse := false
	draft := fl.Definition
	draft.Scripts.Preprocess = nil
	draft.Scripts.Postprocess = nil
	draft.Nodes = []flows.Node{
		{ID: "in1", Name: "In", Kind: flows.NodeInput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
		{ID: "off1", Name: "Disabled", Kind: flows.NodeInternal, Type: "noop", Enabled: &fFalse},
		{
			ID: "out1", Name: "Out", Kind: flows.NodeOutput, Type: "script-dest",
			InboundType: "hl7v2", OutboundType: "hl7v2",
			Template:   "WRAP:${message.toString()}",
			Properties: json.RawMessage(`{"code":"function send(msg, ctx) error('boom') end"}`),
		},
	}
	draft.Edges = []flows.Edge{
		{From: "in1", To: "out1"},
		{From: "in1", To: "off1", Enabled: &fFalse},
	}

	view, err := mgr.StartDebugSession(ctx, StartDebugSessionRequest{
		FlowID:      fl.ID,
		OwnerID:     "u-1",
		DraftSpec:   &draft,
		InputNodeID: "in1",
		Payload:     "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|1|P|2.5\rPID|1||777||Doe^Jane",
	})
	if err != nil {
		t.Fatalf("StartDebugSession draft: %v", err)
	}
	// Wait briefly for DAG run to finish with error from script-dest.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		v, gerr := mgr.GetDebugSession(view.ID)
		if gerr != nil {
			t.Fatalf("GetDebugSession: %v", gerr)
		}
		if v.State == "error" || v.State == "completed" {
			view = v
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if view.State != "error" || view.Error == "" {
		t.Fatalf("expected error state from failing script-dest, got state=%q err=%q", view.State, view.Error)
	}

	// SendDebugCommand with unknown command returns invalid_debug_command error.
	if _, err := mgr.SendDebugCommand(view.ID, script.DebugCommand("bogus")); err == nil {
		t.Fatal("expected error sending invalid debug command")
	}

	// Also run a draft with template + noop output that completes cleanly.
	draft.Nodes[2] = flows.Node{
		ID: "out1", Name: "Out", Kind: flows.NodeOutput, Type: "noop",
		InboundType: "hl7v2", OutboundType: "hl7v2",
		Template: "WRAP:${message.toString()}",
	}
	v2, err := mgr.StartDebugSession(ctx, StartDebugSessionRequest{
		FlowID:      fl.ID,
		OwnerID:     "u-1",
		DraftSpec:   &draft,
		InputNodeID: "in1",
		Payload:     "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|1|P|2.5\rPID|1||777||Doe^Jane",
	})
	if err != nil {
		t.Fatalf("StartDebugSession template draft: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		v, gerr := mgr.GetDebugSession(v2.ID)
		if gerr != nil {
			t.Fatalf("GetDebugSession v2: %v", gerr)
		}
		if v.State == "error" || v.State == "completed" {
			v2 = v
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if v2.State != "completed" || v2.FinalOutputs["out1"] == "" {
		t.Fatalf("expected completed template output, got state=%q outputs=%+v err=%q", v2.State, v2.FinalOutputs, v2.Error)
	}
}

func TestTelemetryPipelineAndDispatcherAndStartInputErrors(t *testing.T) {
	ctx, flStore, liveStore, clk := setupEngineEnv(t)

	otelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(otelSrv.Close)

	tp, err := telemetry.NewProvider(telemetry.ProviderOptions{
		Config: config.OTelConfig{
			Enabled:      true,
			Protocol:     "http",
			Endpoint:     otelSrv.URL,
			Insecure:     true,
			SampleRatio:  1.0,
			PropagateHL7: true,
		},
		Clock: clk,
	})
	if err != nil {
		t.Fatalf("telemetry.NewProvider: %v", err)
	}
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })

	var sentCount int
	mgr, err := NewManager(Options{
		Flows:     flStore,
		Live:      liveStore,
		Clock:     clk,
		Telemetry: tp,
		MemorySend: func(ctx context.Context, flowID, nodeID string, payload []byte) ([]byte, bool, error) {
			sentCount++
			return []byte("MSH|^~\\&|A|B|C|D|20260101||ACK^A01|1|P|2.5\rMSA|AA|1"), false, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(ctx) })

	// Deploy/Reload/Status error paths for unknown flow.
	if _, err := mgr.DeployFlow(ctx, "missing"); err == nil {
		t.Fatal("expected error deploying missing flow")
	}
	if _, err := mgr.Status(ctx, "missing"); err == nil {
		t.Fatal("expected error getting status for missing flow")
	}

	fl, err := flStore.Create(ctx, flows.CreateInput{
		Name:    "otel-flow",
		Enabled: true,
		ActorID: "u-1",
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in1", Name: "In", Kind: flows.NodeInput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
				{
					ID: "int1", Name: "Filter", Kind: flows.NodeInternal, Type: "noop",
					InboundType: "hl7v2", OutboundType: "hl7v2",
					Filter: &flows.ScriptSpec{Script: `function filter(msg, ctx) return true end`},
				},
				{ID: "out1", Name: "MemOut", Kind: flows.NodeOutput, Type: "memory", InboundType: "hl7v2", OutboundType: "hl7v2"},
			},
			Edges: []flows.Edge{
				{From: "in1", To: "int1"},
				{From: "int1", To: "out1"},
			},
		},
	})
	if err != nil {
		t.Fatalf("create flow: %v", err)
	}

	if _, err := mgr.DeployFlow(ctx, fl.ID); err != nil {
		t.Fatalf("DeployFlow: %v", err)
	}
	if _, err := mgr.StartFlow(ctx, fl.ID); err != nil {
		t.Fatalf("StartFlow: %v", err)
	}

	raw := []byte("MSH|^~\\&|APP|FAC|JC|LAB|20261213100000||ADT|MSG9|P|2.5.1\rPID|1||555||Doe^Jane")
	res, err := mgr.SubmitMessage(ctx, fl.ID, "in1", raw, map[string]string{"traceparent": "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"})
	if err != nil {
		t.Fatalf("SubmitMessage: %v", err)
	}
	if res.MessageID <= 0 {
		t.Fatalf("expected positive message ID, got %+v", res)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		det, err := liveStore.GetMessageDetail(ctx, fl.ID, res.MessageID, false)
		if err == nil && det.Envelope.Status != "RECEIVED" && det.Envelope.Status != "QUEUED" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Test flowDispatcher paused & ON_RECEIPT_STORED.
	mgr.mu.RLock()
	df := mgr.deployed[fl.ID]
	mgr.mu.RUnlock()
	disp := &flowDispatcher{mgr: mgr, df: df, inputNode: fl.Definition.Nodes[0], ackPolicy: "ON_RECEIPT_STORED"}
	if dRes, err := disp.Dispatch(ctx, mllp.InboundMessage{Raw: raw}); err != nil || !dRes.Accepted {
		t.Fatalf("Dispatch ON_RECEIPT_STORED: res=%+v err=%v", dRes, err)
	}
	df.paused.Store(true)
	if _, err := disp.Dispatch(ctx, mllp.InboundMessage{Raw: raw}); err != mllp.ErrBusy {
		t.Fatalf("Dispatch paused: got %v, want ErrBusy", err)
	}
	df.paused.Store(false)

	// Test startInputNode invalid JSON properties for file and mllp.
	if err := mgr.startInputNode(ctx, df, flows.Node{ID: "fbad", Type: "file", Properties: json.RawMessage(`{bad`)}); err == nil {
		t.Fatal("expected error for invalid file input properties")
	}
	if err := mgr.startInputNode(ctx, df, flows.Node{ID: "mbad", Type: "mllp", Properties: json.RawMessage(`{bad`)}); err == nil {
		t.Fatal("expected error for invalid mllp input properties")
	}
	if err := mgr.startInputNode(ctx, df, flows.Node{ID: "mvirt", Type: "mllp"}); err != nil {
		t.Fatalf("virtual mllp input should succeed, got %v", err)
	}
}

type syncLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestManagerLifecycleLogging(t *testing.T) {
	ctx, flStore, liveStore, clk := setupEngineEnv(t)
	var logBuf syncLogBuf
	logger, err := logging.New(logging.Options{Level: "debug", Format: "json", Output: &logBuf})
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(Options{
		Flows:  flStore,
		Live:   liveStore,
		Clock:  clk,
		Logger: logger,
		MemorySend: func(ctx context.Context, flowID, nodeID string, payload []byte) ([]byte, bool, error) {
			return []byte("OK"), false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	fl, err := flStore.Create(ctx, flows.CreateInput{
		Name:    "log-flow",
		Enabled: true,
		ActorID: "u-1",
		Definition: flows.Definition{
			InitialState: flows.InitialStateStopped,
			Storage:      flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in1", Name: "In", Kind: flows.NodeInput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
				{ID: "out1", Name: "Out", Kind: flows.NodeOutput, Type: "memory", InboundType: "hl7v2", OutboundType: "hl7v2"},
			},
			Edges: []flows.Edge{{From: "in1", To: "out1"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.DeployFlow(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.StartFlow(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.PauseFlow(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.StopFlow(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}
	if err := mgr.UndeployFlow(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}

	out := logBuf.String()
	for _, want := range []string{
		`"msg":"flow deployed"`,
		`"msg":"flow starting"`,
		`"msg":"connector started"`,
		`"msg":"flow started"`,
		`"msg":"flow paused"`,
		`"msg":"flow stopped"`,
		`"msg":"flow undeployed"`,
		`"msg":"engine manager shutting down"`,
		`"msg":"engine manager shutdown complete"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %s in manager logs, got:\n%s", want, out)
		}
	}
}
