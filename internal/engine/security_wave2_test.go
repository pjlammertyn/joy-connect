// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	flowconn "github.com/pjlammertyn/joy-connect/internal/connector/flow"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestL10DeployedFlowReusesHTTPClient(t *testing.T) {
	df := &deployedFlow{
		httpClients: make(map[string]*httpx.Client),
	}
	c1 := df.getOrCreateHTTPClient("out1", "https://example.org", nil, clock.Real())
	c2 := df.getOrCreateHTTPClient("out1", "https://example.org", nil, clock.Real())
	c3 := df.getOrCreateHTTPClient("out2", "https://example.org", nil, clock.Real())
	if c1 == nil || c1 != c2 {
		t.Fatal("expected HTTP client reused for same node ID")
	}
	if c3 == c1 {
		t.Fatal("expected distinct HTTP client for different node ID")
	}
	c1.HTTPClient().CloseIdleConnections()
	c3.HTTPClient().CloseIdleConnections()
}

func TestH12DryRunScriptBlocksExternalModules(t *testing.T) {
	ctx, fs, ls, clk := setupEngineEnv(t)
	mgr, err := NewManager(Options{Flows: fs, Live: ls, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Shutdown(ctx) }()

	res, err := mgr.DryRunScript(ctx, DryRunRequest{
		Kind:         script.KindTransformer,
		InboundType:  "raw",
		OutboundType: "raw",
		Payload:      "hello",
		Code: `
function transform(msg, ctx)
  local r, e = http.request("api", { method = "GET", path = "/" })
  assert(r == nil and e ~= nil and string.find(e, "dry%-run") ~= nil, "http blocked in dry-run")
  local d, de = db.open("mydb")
  assert(d == nil and de ~= nil and string.find(de, "dry%-run") ~= nil, "db blocked in dry-run")
  local f, fe = file.read("fs", "a.txt")
  assert(f == nil and fe ~= nil and string.find(fe, "dry%-run") ~= nil, "file blocked in dry-run")
  return "ok"
end`,
	})
	if err != nil {
		t.Fatalf("DryRunScript failed: %v (resp=%+v)", err, res)
	}
	if res.Output != "ok" {
		t.Fatalf("DryRunScript output = %q, want ok", res.Output)
	}
}

func TestH17ExecuteSendAttemptPropagatesHandoffChain(t *testing.T) {
	ctx, fs, ls, clk := setupEngineEnv(t)
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "router.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	var gotMeta map[string]string
	router, err := flowconn.NewRouter(db, nil, flowconn.TargetSubmitFunc(func(_ context.Context, _, _ string, _ []byte, meta map[string]string) (int64, error) {
		gotMeta = meta
		return 99, nil
	}), clk)
	if err != nil {
		t.Fatal(err)
	}
	router.RegisterTarget("flow_c", []string{"flow_b"})
	router.RegisterTarget("flow_a", []string{"flow_b"})

	mgr, err := NewManager(Options{Flows: fs, Live: ls, Clock: clk, FlowRouter: router})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Shutdown(ctx) }()

	// Seed a receipt in flow_b with handoff_chain = "flow_a,flow_b"
	if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
		FlowID:       "flow_b",
		MessageID:    1,
		SourceNodeID: "in1",
		ReceivedAtNs: clk.Now().UnixNano(),
		InboundType:  "raw",
		RawPayload:   []byte("payload"),
		SourceMap:    map[string]string{"handoff_chain": "flow_a,flow_b"},
		Preset:       flows.PresetProduction,
	}); err != nil {
		t.Fatal(err)
	}
	_ = ls.CommitFanoutT2(ctx, livestore.FanoutInput{
		FlowID:    "flow_b",
		MessageID: 1,
		Preset:    flows.PresetProduction,
		Source:    livestore.NodeOutcome{NodeID: "in1", NodeKind: "input", NodeSeq: 0, Status: livestore.StatusTransformed},
		Children: []livestore.NodeOutcome{
			{NodeID: "out_c", NodeKind: "output", NodeSeq: 1, Status: livestore.StatusQueued, QueueState: livestore.QueueSending, LeaseToken: "t1"},
			{NodeID: "out_a", NodeKind: "output", NodeSeq: 2, Status: livestore.StatusQueued, QueueState: livestore.QueueSending, LeaseToken: "t2"},
		},
	})

	df := &deployedFlow{
		flow:        &flows.Flow{ID: "flow_b", Name: "Flow B"},
		preset:      flows.PresetProduction,
		nodeScripts: make(map[string]*nodeCompiledScripts),
		httpClients: make(map[string]*httpx.Client),
	}

	// Forwarding to flow_c should succeed and extend chain to flow_a,flow_b,flow_c
	propsC, _ := json.Marshal(map[string]string{"target_flow_id": "flow_c", "target_node_id": "in1"})
	mgr.executeSendAttempt(ctx, df, flows.Node{ID: "out_c", Type: "flow-writer", Properties: propsC}, livestore.QueuedItem{
		FlowID: "flow_b", MessageID: 1, NodeID: "out_c", LeaseToken: "t1", SendAttempts: 1, DataType: "raw", Payload: []byte("payload"),
	})
	if gotMeta == nil || gotMeta["handoff_chain"] != "flow_a,flow_b,flow_c" {
		t.Fatalf("expected handoff_chain flow_a,flow_b,flow_c, got %+v", gotMeta)
	}

	// Forwarding back to flow_a must be rejected as a cycle
	propsA, _ := json.Marshal(map[string]string{"target_flow_id": "flow_a", "target_node_id": "in1"})
	mgr.executeSendAttempt(ctx, df, flows.Node{ID: "out_a", Type: "flow-writer", Properties: propsA}, livestore.QueuedItem{
		FlowID: "flow_b", MessageID: 1, NodeID: "out_a", LeaseToken: "t2", SendAttempts: 1, DataType: "raw", Payload: []byte("payload"),
	})
	det, err := ls.GetMessageDetail(ctx, "flow_b", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	foundCycleErr := false
	for _, nd := range det.Nodes {
		if nd.NodeID == "out_a" && nd.Status == livestore.StatusError {
			foundCycleErr = slices.Contains([]string{nd.Status}, livestore.StatusError)
		}
	}
	if !foundCycleErr {
		t.Fatalf("expected cycle error recorded on out_a, got nodes=%+v", det.Nodes)
	}
}
