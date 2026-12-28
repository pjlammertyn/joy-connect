// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/script"
)

func TestEdgeScriptsFanInPerArrowAndSharedResponseTransformer(t *testing.T) {
	ctx, flStore, liveStore, clk := setupEngineEnv(t)

	var mu sync.Mutex
	var sentPayloads []string

	mgr, err := NewManager(Options{
		Flows: flStore,
		Live:  liveStore,
		Clock: clk,
		MemorySend: func(_ context.Context, _, _ string, payload []byte) ([]byte, bool, error) {
			mu.Lock()
			sentPayloads = append(sentPayloads, string(payload))
			mu.Unlock()
			return []byte("MSH|^~\\&|R|F|A|F|20261213||ACK|1|P|2.5.1\rMSA|AA|1"), false, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(ctx) })

	fl, err := flStore.Create(ctx, flows.CreateInput{
		Name:    "fan-in-edges",
		Enabled: true,
		ActorID: "u-1",
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetDevelopment},
			Nodes: []flows.Node{
				{ID: "inA", Name: "Input A", Kind: flows.NodeInput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
				{ID: "inB", Name: "Input B", Kind: flows.NodeInput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
				{
					ID:           "outShared",
					Name:         "Shared Dest",
					Kind:         flows.NodeOutput,
					Type:         "noop",
					InboundType:  "hl7v2",
					OutboundType: "hl7v2",
					ResponseTransformer: &flows.ScriptSpec{Script: `function transform_response(resp, ctx)
  return "SENT"
end`},
				},
			},
			Edges: []flows.Edge{
				{
					From: "inA",
					To:   "outShared",
					Filter: &flows.ScriptSpec{Script: `function filter(msg, ctx)
  return msg:get("MSH.9.2") == "A01"
end`},
					Transformer: &flows.ScriptSpec{Script: `function transform(msg, ctx)
  msg:set("PID.5.1", "FROM_A")
  return msg
end`},
				},
				{
					From: "inB",
					To:   "outShared",
					Filter: &flows.ScriptSpec{Script: `function filter(msg, ctx)
  return msg:get("MSH.9.2") == "A08"
end`},
					Transformer: &flows.ScriptSpec{Script: `function transform(msg, ctx)
  msg:set("PID.5.1", "FROM_B")
  return msg
end`},
				},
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

	a01 := []byte("MSH|^~\\&|APP|FAC|JC|LAB|20261213100000||ADT^A01|1|P|2.5.1\rPID|1||1||Orig^Name")
	a08 := []byte("MSH|^~\\&|APP|FAC|JC|LAB|20261213100000||ADT^A08|2|P|2.5.1\rPID|1||2||Orig^Name")

	assertNodeStatus := func(msgID int64, want string) {
		t.Helper()
		det, err := liveStore.GetMessageDetail(ctx, fl.ID, msgID, false)
		if err != nil {
			t.Fatalf("GetMessageDetail(%d): %v", msgID, err)
		}
		for _, nd := range det.Nodes {
			if nd.NodeID == "outShared" {
				if nd.Status != want {
					t.Fatalf("msg %d outShared status = %q, want %q", msgID, nd.Status, want)
				}
				return
			}
		}
		t.Fatalf("msg %d missing outShared node row: %+v", msgID, det.Nodes)
	}

	// inA accepts A01 -> FROM_A, rejects A08
	resA1, err := mgr.SubmitMessage(ctx, fl.ID, "inA", a01, nil)
	if err != nil || resA1.Status != livestore.StatusSent {
		t.Fatalf("inA A01: res=%+v err=%v", resA1, err)
	}
	assertNodeStatus(resA1.MessageID, livestore.StatusSent)
	resA2, err := mgr.SubmitMessage(ctx, fl.ID, "inA", a08, nil)
	if err != nil {
		t.Fatalf("inA A08: err=%v", err)
	}
	assertNodeStatus(resA2.MessageID, livestore.StatusFiltered)

	// inB accepts A08 -> FROM_B, rejects A01
	resB1, err := mgr.SubmitMessage(ctx, fl.ID, "inB", a01, nil)
	if err != nil {
		t.Fatalf("inB A01: err=%v", err)
	}
	assertNodeStatus(resB1.MessageID, livestore.StatusFiltered)
	resB2, err := mgr.SubmitMessage(ctx, fl.ID, "inB", a08, nil)
	if err != nil || resB2.Status != livestore.StatusSent {
		t.Fatalf("inB A08: res=%+v err=%v", resB2, err)
	}
	assertNodeStatus(resB2.MessageID, livestore.StatusSent)

	mu.Lock()
	defer mu.Unlock()
	if len(sentPayloads) != 2 {
		t.Fatalf("expected 2 sent payloads, got %d: %v", len(sentPayloads), sentPayloads)
	}
	if !strings.Contains(sentPayloads[0], "FROM_A") || !strings.Contains(sentPayloads[1], "FROM_B") {
		t.Fatalf("expected per-arrow transforms FROM_A and FROM_B, got %v", sentPayloads)
	}
}

func TestDebugSessionEdgeBreakpoint(t *testing.T) {
	ctx, flStore, liveStore, clk := setupEngineEnv(t)

	fl, err := flStore.Create(ctx, flows.CreateInput{
		Name:    "debug-edge",
		Enabled: true,
		ActorID: "u-1",
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in1", Name: "In", Kind: flows.NodeInput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
				{ID: "out1", Name: "Out", Kind: flows.NodeOutput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
			},
			Edges: []flows.Edge{
				{
					From: "in1",
					To:   "out1",
					Transformer: &flows.ScriptSpec{Script: `function transform(msg, ctx)
  local tag = "EDGE_TX"
  msg:set("PID.5.1", tag)
  return msg
end`},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("create flow: %v", err)
	}

	mgr, err := NewManager(Options{
		Flows:            flStore,
		Live:             liveStore,
		Clock:            clk,
		DebugIdleTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(ctx) })

	view, err := mgr.StartDebugSession(ctx, StartDebugSessionRequest{
		FlowID:      fl.ID,
		OwnerID:     "u-1",
		InboundType: "hl7v2",
		Payload:     "MSH|^~\\&|APP|FAC|JC|LAB|20261213100000||ADT^A01|1|P|2.5.1\rPID|1||1||Doe^Jane",
		Breakpoints: []script.BreakpointTarget{
			{Scope: "edge", EdgeFrom: "in1", EdgeTo: "out1", Role: "transformer", Line: 3, Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("StartDebugSession: %v", err)
	}
	if view.State != "paused" || view.Paused == nil {
		t.Fatalf("expected paused state at edge breakpoint, got state=%q err=%q", view.State, view.Error)
	}
	tgt := view.Paused.Target
	if tgt.Scope != "edge" || tgt.EdgeFrom != "in1" || tgt.EdgeTo != "out1" || tgt.Role != "transformer" || tgt.Line != 3 {
		t.Fatalf("unexpected pause target: %+v", tgt)
	}

	view, err = mgr.SendDebugCommand(view.ID, script.CmdContinue)
	if err != nil {
		t.Fatalf("continue: %v", err)
	}
	if view.State != "completed" || !strings.Contains(view.FinalOutputs["out1"], "EDGE_TX") {
		t.Fatalf("expected completed with EDGE_TX output, got state=%q out=%q err=%q", view.State, view.FinalOutputs["out1"], view.Error)
	}
}

func TestEdgeMultipleFiltersAndOrShortCircuitAndDisabled(t *testing.T) {
	ctx, flStore, liveStore, clk := setupEngineEnv(t)
	disabled := false

	mgr, err := NewManager(Options{
		Flows: flStore,
		Live:  liveStore,
		Clock: clk,
		MemorySend: func(_ context.Context, _, _ string, _ []byte) ([]byte, bool, error) {
			return []byte("MSH|^~\\&|R|F|A|F|20261213||ACK|1|P|2.5.1\rMSA|AA|1"), false, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(ctx) })

	fl, err := flStore.Create(ctx, flows.CreateInput{
		Name:    "edge-multi-filter",
		Enabled: true,
		ActorID: "u-1",
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetDevelopment},
			Nodes: []flows.Node{
				{ID: "in1", Name: "In", Kind: flows.NodeInput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
				{ID: "outAnd", Name: "Out AND", Kind: flows.NodeOutput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
				{ID: "outOr", Name: "Out OR", Kind: flows.NodeOutput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
			},
			Edges: []flows.Edge{
				{
					From: "in1",
					To:   "outAnd",
					Filters: []flows.EdgeScriptStep{
						{Name: "IsA01", Script: `function filter(msg, ctx)
  return msg:get("MSH.9.2") == "A01"
end`},
						{Name: "DisabledFalse", Enabled: &disabled, Operator: "AND", Script: `function filter(msg, ctx)
  error("disabled step must not run")
end`},
						{Name: "MustNotRunOnA08", Operator: "AND", Script: `function filter(msg, ctx)
  if msg:get("MSH.9.2") == "A08" then
    error("AND short-circuit failed")
  end
  return msg:get("PV1.3") == "ER"
end`},
					},
				},
				{
					From: "in1",
					To:   "outOr",
					Filters: []flows.EdgeScriptStep{
						{Name: "IsA01", Script: `function filter(msg, ctx)
  return msg:get("MSH.9.2") == "A01"
end`},
						{Name: "OrICU", Operator: "OR", Script: `function filter(msg, ctx)
  if msg:get("MSH.9.2") == "A01" then
    error("OR short-circuit failed")
  end
  return msg:get("PV1.3") == "ICU"
end`},
					},
				},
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

	assertStatuses := func(msgID int64, want map[string]string) {
		t.Helper()
		det, err := liveStore.GetMessageDetail(ctx, fl.ID, msgID, false)
		if err != nil {
			t.Fatalf("GetMessageDetail(%d): %v", msgID, err)
		}
		got := make(map[string]string, len(det.Nodes))
		for _, nd := range det.Nodes {
			got[nd.NodeID] = nd.Status
		}
		for nodeID, wantStatus := range want {
			if got[nodeID] != wantStatus {
				t.Fatalf("msg %d node %s status = %q, want %q (all=%v)", msgID, nodeID, got[nodeID], wantStatus, got)
			}
		}
	}

	// A01 + ER -> outAnd passes (both true, disabled skipped); outOr passes via OR short-circuit (step 2 skipped)
	r1, err := mgr.SubmitMessage(ctx, fl.ID, "in1", []byte("MSH|^~\\&|A|F|J|L|20261213100000||ADT^A01|1|P|2.5.1\rPID|1||1||D^J\rPV1|1|I|ER"), nil)
	if err != nil {
		t.Fatalf("submit r1: %v", err)
	}
	assertStatuses(r1.MessageID, map[string]string{"outAnd": livestore.StatusSent, "outOr": livestore.StatusSent})

	// A08 + ICU -> outAnd filtered via AND short-circuit (step 3 skipped); outOr passes via step 2 OR
	r2, err := mgr.SubmitMessage(ctx, fl.ID, "in1", []byte("MSH|^~\\&|A|F|J|L|20261213100000||ADT^A08|2|P|2.5.1\rPID|1||2||D^J\rPV1|1|I|ICU"), nil)
	if err != nil {
		t.Fatalf("submit r2: %v", err)
	}
	assertStatuses(r2.MessageID, map[string]string{"outAnd": livestore.StatusFiltered, "outOr": livestore.StatusSent})

	// A01 + CARD -> outAnd filtered (step 3 false); outOr passes via step 1 (OR short-circuit)
	r3, err := mgr.SubmitMessage(ctx, fl.ID, "in1", []byte("MSH|^~\\&|A|F|J|L|20261213100000||ADT^A01|3|P|2.5.1\rPID|1||3||D^J\rPV1|1|I|CARD"), nil)
	if err != nil {
		t.Fatalf("submit r3: %v", err)
	}
	assertStatuses(r3.MessageID, map[string]string{"outAnd": livestore.StatusFiltered, "outOr": livestore.StatusSent})
}

func TestEdgeMultipleTransformersChainingAndDisabled(t *testing.T) {
	ctx, flStore, liveStore, clk := setupEngineEnv(t)
	disabled := false

	var mu sync.Mutex
	var sent []string
	mgr, err := NewManager(Options{
		Flows: flStore,
		Live:  liveStore,
		Clock: clk,
		MemorySend: func(_ context.Context, _, _ string, payload []byte) ([]byte, bool, error) {
			mu.Lock()
			sent = append(sent, string(payload))
			mu.Unlock()
			return []byte("MSH|^~\\&|R|F|A|F|20261213||ACK|1|P|2.5.1\rMSA|AA|1"), false, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(ctx) })

	fl, err := flStore.Create(ctx, flows.CreateInput{
		Name:    "edge-multi-xform",
		Enabled: true,
		ActorID: "u-1",
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetDevelopment},
			Nodes: []flows.Node{
				{ID: "in1", Name: "In", Kind: flows.NodeInput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
				{ID: "mid1", Name: "Mid", Kind: flows.NodeInternal, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
				{ID: "out1", Name: "Out", Kind: flows.NodeOutput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
			},
			Edges: []flows.Edge{
				{
					From: "in1",
					To:   "mid1",
					Transformers: []flows.EdgeScriptStep{
						{Name: "Step1", Script: `function transform(msg, ctx)
  msg:set("PID.5.1", "ONE")
  return msg
end`},
						{Name: "Disabled", Enabled: &disabled, Script: `function transform(msg, ctx)
  msg:set("PID.5.1", "SKIPPED")
  return msg
end`},
						{Name: "Step3", Script: `function transform(msg, ctx)
  local prev = msg:get("PID.5.1")
  msg:set("PID.5.2", prev .. "_TWO")
  return msg
end`},
					},
				},
				{
					From: "mid1",
					To:   "out1",
					Transformers: []flows.EdgeScriptStep{
						{Name: "Out1", Script: `function transform(msg, ctx)
  msg:set("PID.5.3", "THREE")
  return msg
end`},
						{Name: "Out2", Script: `function transform(msg, ctx)
  msg:set("PID.5.4", msg:get("PID.5.2") .. "_" .. msg:get("PID.5.3"))
  return msg
end`},
					},
				},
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

	res, err := mgr.SubmitMessage(ctx, fl.ID, "in1", []byte("MSH|^~\\&|A|F|J|L|20261213100000||ADT^A01|1|P|2.5.1\rPID|1||1||Orig^Name"), nil)
	if err != nil || res.Status != livestore.StatusSent {
		t.Fatalf("submit: res=%+v err=%v", res, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 1 || !strings.Contains(sent[0], "ONE^ONE_TWO^THREE^ONE_TWO_THREE") {
		t.Fatalf("expected chained multi-step output, got %v", sent)
	}
}

func TestDebugSessionEdgeMultiStep(t *testing.T) {
	ctx, flStore, liveStore, clk := setupEngineEnv(t)
	fl, err := flStore.Create(ctx, flows.CreateInput{
		Name:    "debug-edge-multi",
		Enabled: true,
		ActorID: "u-1",
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in1", Name: "In", Kind: flows.NodeInput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
				{ID: "out1", Name: "Out", Kind: flows.NodeOutput, Type: "noop", InboundType: "hl7v2", OutboundType: "hl7v2"},
			},
			Edges: []flows.Edge{
				{
					From: "in1",
					To:   "out1",
					Filters: []flows.EdgeScriptStep{
						{Name: "F1", Script: `function filter(msg, ctx) return false end`},
						{Name: "F2", Operator: "OR", Script: `function filter(msg, ctx) return true end`},
					},
					Transformers: []flows.EdgeScriptStep{
						{Name: "T1", Script: `function transform(msg, ctx)
  msg:set("PID.5.1", "STEP1")
  return msg
end`},
						{Name: "T2", Script: `function transform(msg, ctx)
  local prev = msg:get("PID.5.1")
  msg:set("PID.5.2", prev .. "_STEP2")
  return msg
end`},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("create flow: %v", err)
	}
	mgr, err := NewManager(Options{
		Flows:            flStore,
		Live:             liveStore,
		Clock:            clk,
		DebugIdleTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(ctx) })

	view, err := mgr.StartDebugSession(ctx, StartDebugSessionRequest{
		FlowID:      fl.ID,
		OwnerID:     "u-1",
		InboundType: "hl7v2",
		Payload:     "MSH|^~\\&|A|F|J|L|20261213100000||ADT^A01|1|P|2.5.1\rPID|1||1||Doe^Jane",
		Breakpoints: []script.BreakpointTarget{
			{Scope: "edge", EdgeFrom: "in1", EdgeTo: "out1", Role: "transformer:1", Line: 3, Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("StartDebugSession: %v", err)
	}
	if view.State != "paused" || view.Paused == nil || view.Paused.Target.Role != "transformer:1" {
		t.Fatalf("expected pause at transformer:1, got state=%q paused=%+v err=%q", view.State, view.Paused, view.Error)
	}
	view, err = mgr.SendDebugCommand(view.ID, script.CmdContinue)
	if err != nil {
		t.Fatalf("continue: %v", err)
	}
	if view.State != "completed" || !strings.Contains(view.FinalOutputs["out1"], "STEP1^STEP1_STEP2") {
		t.Fatalf("expected completed with STEP1^STEP1_STEP2, got state=%q out=%q err=%q", view.State, view.FinalOutputs["out1"], view.Error)
	}
}
