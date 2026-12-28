// SPDX-License-Identifier: MPL-2.0

package script

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
)

func TestDebugBreakpointWatchConditionalAndLibraries(t *testing.T) {
	eng := NewEngine(EngineOptions{Clock: clockwork.NewFakeClock()})

	libCode := `local M = {}
function M.norm(s)
  local up = string.upper(s or "")
  return up
end
return M`

	code := `local norm = require("lib.norm")
local function enrich(v)
  local res = norm.norm(v)
  return res
end
function transform(msg, ctx)
  local upval = "TAG"
  local function formatPatient()
    return upval .. ":" .. enrich(msg:get("PID.5.1"))
  end
  local mrn = msg:get("PID.3.1")
  for i = 1, 2 do
    local iter = i
    ctx.flow_map:set("step", iter)
  end
  local out = formatPatient()
  ctx.metadata:set("patient", mrn)
  msg:set("PID.5.1", out)
  return msg
end`

	raw := "MSH|^~\\&|APP|FAC|JC|LAB|20261213100000||ADT^A01|MSG1|P|2.5.1\rPID|1||MRN-77||doe^jane"
	hl7Msg, err := hl7v2.Parse([]byte(raw), hl7v2.ParseOptions{})
	if err != nil {
		t.Fatalf("parse HL7: %v", err)
	}

	pauseCh := make(chan DebugPauseSnapshot, 8)
	ctrl := NewDebugController([]BreakpointTarget{
		{Scope: "node", NodeID: "n1", Role: "transformer", Line: 14, Condition: "iter == 2", Enabled: true},
		{Scope: "library", Role: "lib.norm", Line: 3, Enabled: true},
	}, false, func(snap DebugPauseSnapshot) {
		pauseCh <- snap
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	doneCh := make(chan struct {
		out Output
		err error
	}, 1)

	go func() {
		out, rErr := eng.RunDebug(ctx, DebugRunRequest{
			Target: BreakpointTarget{Scope: "node", NodeID: "n1", Role: "transformer", Enabled: true},
			Source: Source{
				Name: "n1_xform",
				Kind: KindTransformer,
				Code: code,
				Libraries: map[string]LibrarySource{
					"lib.norm": {Name: "lib.norm", Version: "1", Code: libCode},
				},
			},
			Input: Input{
				MessageID:      101,
				FlowID:         "fl-dbg",
				ConnectorName:  "n1",
				InboundType:    "hl7v2",
				OutboundType:   "hl7v2",
				Document:       hl7Msg.AsDocument(),
				MetadataSchema: MetadataSchema{"patient": MetaString},
			},
			Controller: ctrl,
		})
		doneCh <- struct {
			out Output
			err error
		}{out, rErr}
	}()

	// Pause 1: conditional breakpoint at line 14 ONLY when iter == 2
	var snap1 DebugPauseSnapshot
	select {
	case snap1 = <-pauseCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first conditional breakpoint pause")
	}
	if snap1.Target.Line != 14 || snap1.Target.NodeID != "n1" {
		t.Fatalf("unexpected pause target: %+v", snap1.Target)
	}
	if snap1.MessageType != "hl7v2" || !strings.Contains(snap1.MessageRaw, "MRN-77") {
		t.Fatalf("expected HL7 snapshot, got type=%q raw=%q", snap1.MessageType, snap1.MessageRaw)
	}
	var iterVal any
	for _, lv := range snap1.Locals {
		if lv.Name == "iter" {
			iterVal = lv.Value
		}
	}
	if iterVal != float64(2) {
		t.Fatalf("expected iter == 2 on conditional breakpoint, got %#v (locals=%+v)", iterVal, snap1.Locals)
	}

	// Watch evaluation in paused frame
	wRes := ctrl.Eval(ctx, `mrn .. ":" .. tostring(iter)`)
	if wRes.Error != "" || wRes.Value != "MRN-77:2" {
		t.Fatalf("unexpected watch eval: %+v", wRes)
	}
	wMsg := ctrl.Eval(ctx, `msg:get("PID.5.1")`)
	if wMsg.Error != "" || wMsg.Value != "doe" {
		t.Fatalf("unexpected msg watch eval: %+v", wMsg)
	}

	// Reject state mutation / infinite loop timeout in watch eval
	wBad := ctrl.Eval(ctx, `(function() while true do end end)()`)
	if wBad.Error == "" {
		t.Fatalf("expected watch loop timeout error")
	}

	// Continue -> should hit line 3 inside require("lib.norm")
	if err := ctrl.SendCommand(CmdContinue); err != nil {
		t.Fatalf("continue: %v", err)
	}
	var snap2 DebugPauseSnapshot
	select {
	case snap2 = <-pauseCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for library breakpoint pause")
	}
	if snap2.Target.Scope != "library" || snap2.Target.Role != "lib.norm" || snap2.Target.Line != 3 {
		t.Fatalf("expected lib.norm pause at line 3, got %+v", snap2.Target)
	}
	if len(snap2.CallStack) < 3 {
		t.Fatalf("expected nested call stack across transform -> formatPatient -> enrich -> lib.norm, got %+v", snap2.CallStack)
	}

	// Step out back into caller, then continue to finish
	if err := ctrl.SendCommand(CmdStepOut); err != nil {
		t.Fatalf("step_out: %v", err)
	}
	var snap3 DebugPauseSnapshot
	select {
	case snap3 = <-pauseCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for step_out pause")
	}
	if snap3.Target.Scope != "node" || snap3.Target.NodeID != "n1" {
		t.Fatalf("expected step_out back in node script, got %+v", snap3.Target)
	}

	if err := ctrl.SendCommand(CmdContinue); err != nil {
		t.Fatalf("continue 2: %v", err)
	}

	res := <-doneCh
	if res.err != nil {
		t.Fatalf("RunDebug failed: %v", res.err)
	}
	if !strings.Contains(string(res.out.RawOutput), "TAG:DOE") {
		t.Fatalf("expected transformed output TAG:DOE, got %s", string(res.out.RawOutput))
	}
	if res.out.Metadata["patient"] != "MRN-77" {
		t.Fatalf("expected metadata patient=MRN-77, got %+v", res.out.Metadata)
	}
}

func TestDebugStepOverAndStop(t *testing.T) {
	eng := NewEngine(EngineOptions{Clock: clockwork.NewFakeClock()})
	code := `local function helper(x)
  local y = x + 1
  return y
end
function filter(msg, ctx)
  local a = helper(4)
  local b = a + 2
  return b > 5
end`

	pauseCh := make(chan DebugPauseSnapshot, 8)
	ctrl := NewDebugController(nil, true, func(snap DebugPauseSnapshot) {
		pauseCh <- snap
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	doneCh := make(chan error, 1)
	go func() {
		_, err := eng.RunDebug(ctx, DebugRunRequest{
			Target:     BreakpointTarget{Scope: "node", NodeID: "n_flt", Role: "filter", Enabled: true},
			Source:     Source{Name: "flt", Kind: KindFilter, Code: code},
			Input:      Input{MessageID: 1, FlowID: "fl", ConnectorName: "n_flt", Document: "raw"},
			Controller: ctrl,
		})
		doneCh <- err
	}()

	// Should stop at entry line 6 (local a = helper(4))
	s1 := <-pauseCh
	if s1.Target.Line != 6 {
		t.Fatalf("expected stop-on-entry line 6, got %d", s1.Target.Line)
	}

	// StepOver should skip inside helper() and stop at line 7 (local b = a + 2)
	_ = ctrl.SendCommand(CmdStepOver)
	s2 := <-pauseCh
	if s2.Target.Line != 7 {
		t.Fatalf("expected step_over to land on line 7, got %d", s2.Target.Line)
	}

	// Stop should abort execution immediately
	_ = ctrl.SendCommand(CmdStop)
	err := <-doneCh
	if err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("expected stopped error, got %v", err)
	}
}

func TestEdgeBreakpointChunkKeyRoundTrip(t *testing.T) {
	bp := BreakpointTarget{Scope: "edge", EdgeFrom: "in1", EdgeTo: "out1", Role: "filter", Line: 2, Enabled: true}
	key := bp.ChunkKey()
	if key != "edge:in1->out1:filter" {
		t.Fatalf("unexpected chunk key: %q", key)
	}
	parsed := parseChunkKey(key)
	if parsed.Scope != "edge" || parsed.EdgeFrom != "in1" || parsed.EdgeTo != "out1" || parsed.Role != "filter" {
		t.Fatalf("unexpected parsed chunk key: %+v", parsed)
	}
}
