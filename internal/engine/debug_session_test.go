// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/library"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func setupDebugEngineFixture(t *testing.T, idle time.Duration) (*Manager, *flows.Store, *livestore.Store, flows.Flow) {
	t.Helper()
	ctx, flStore, liveStore, clk := setupEngineEnv(t)

	lib, err := liveStore.CreateLibrary(ctx, "lib.dbg", "Debug library", `local M = {}
function M.tag(s)
  local tagged = "DBG-" .. (s or "")
  return tagged
end
return M`)
	if err != nil {
		t.Fatalf("create lib: %v", err)
	}
	if _, err := liveStore.PublishLibrary(ctx, lib.ID); err != nil {
		t.Fatalf("publish lib: %v", err)
	}

	fl, err := flStore.Create(ctx, flows.CreateInput{
		Name:    "debug-dag",
		Enabled: true,
		ActorID: "u-1",
		Definition: flows.Definition{
			Storage: flows.StorageConfig{
				Preset: flows.PresetProduction,
				MetadataColumns: []flows.MetadataColumn{
					{Name: "mrn", Type: flows.MetaString, Indexed: true},
				},
			},
			Scripts: flows.FlowScripts{
				Preprocess: &flows.ScriptSpec{Script: `function preprocess(raw, ctx)
  local cleaned = string.gsub(raw, "RAW:", "")
  return cleaned
end`},
				Postprocess: &flows.ScriptSpec{Script: `function postprocess(ctx)
  ctx.flow_map:set("done", true)
end`},
			},
			Nodes: []flows.Node{
				{
					ID:           "in1",
					Name:         "MLLP Source",
					Kind:         flows.NodeInput,
					Type:         "mllp-listener",
					InboundType:  "hl7v2",
					OutboundType: "hl7v2",
				},
				{
					ID:           "int1",
					Name:         "Enrich",
					Kind:         flows.NodeInternal,
					Type:         "noop",
					InboundType:  "hl7v2",
					OutboundType: "hl7v2",
					Transformer: &flows.ScriptSpec{Script: `local lib = require("lib.dbg")
function transform(msg, ctx)
  local mrn = msg:get("PID.3.1")
  local t = lib.tag(mrn)
  ctx.metadata:set("mrn", t)
  msg:set("PID.3.1", t)
  return msg
end`},
				},
				{
					ID:           "out1",
					Name:         "HTTP Out",
					Kind:         flows.NodeOutput,
					Type:         "http-sender",
					InboundType:  "hl7v2",
					OutboundType: "hl7v2",
					Transformer: &flows.ScriptSpec{Script: `function transform(msg, ctx)
  local val = msg:get("PID.3.1")
  msg:set("PID.5.1", val .. "-SENT")
  return msg
end`},
					ResponseTransformer: &flows.ScriptSpec{Script: `function transform_response(resp, ctx)
  local code = "SENT"
  return code
end`},
				},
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

	mgr, err := NewManager(Options{
		Flows:            flStore,
		Live:             liveStore,
		Clock:            clk,
		DebugIdleTimeout: idle,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(ctx) })
	return mgr, flStore, liveStore, fl
}

func TestDAGSimulationCrossDAGBreakpointsWatchAndZeroStoreWrites(t *testing.T) {
	mgr, _, liveStore, fl := setupDebugEngineFixture(t, 30*time.Second)
	ctx := context.Background()

	var events []string
	var evMu sync.Mutex
	mgr.SetDebugEventHandler(func(_, _, _, eventType string, _ DebugSessionView) {
		evMu.Lock()
		events = append(events, eventType)
		evMu.Unlock()
	})

	view, err := mgr.StartDebugSession(ctx, StartDebugSessionRequest{
		FlowID:      fl.ID,
		OwnerID:     "u-1",
		InboundType: "hl7v2",
		Payload:     "RAW:MSH|^~\\&|APP|FAC|JC|LAB|20261213100000||ADT^A01|MSG1|P|2.5.1\rPID|1||999||Doe^Jane",
		Breakpoints: []script.BreakpointTarget{
			{Scope: "flow", Role: "preprocess", Line: 2, Enabled: true},
			{Scope: "library", Role: "lib.dbg", Line: 3, Enabled: true},
			{Scope: "node", NodeID: "out1", Role: "transformer", Line: 3, Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("StartDebugSession: %v", err)
	}
	if view.State != "paused" || view.Paused == nil {
		t.Fatalf("expected initial pause at preprocess, got state=%q error=%q", view.State, view.Error)
	}
	if view.Paused.Target.Scope != "flow" || view.Paused.Target.Role != "preprocess" || view.Paused.Target.Line != 2 {
		t.Fatalf("unexpected first pause target: %+v", view.Paused.Target)
	}

	// Continue -> should hit library breakpoint inside int1's require("lib.dbg")
	view, err = mgr.SendDebugCommand(view.ID, script.CmdContinue)
	if err != nil {
		t.Fatalf("continue to lib.dbg: %v", err)
	}
	if view.State != "paused" || view.Paused == nil || view.Paused.Target.Role != "lib.dbg" || view.Paused.Target.Line != 3 {
		t.Fatalf("expected pause in lib.dbg line 3, got %+v", view)
	}

	// Eval watch in lib.dbg frame
	evalRes, err := mgr.EvalDebugExpression(ctx, view.ID, `s .. "!"`)
	if err != nil || evalRes.Error != "" || evalRes.Value != "999!" {
		t.Fatalf("unexpected eval result: %+v, err=%v", evalRes, err)
	}

	// Live-add breakpoint on flow:postprocess line 2 while paused
	view, err = mgr.UpdateDebugBreakpoints(view.ID, []script.BreakpointTarget{
		{Scope: "node", NodeID: "out1", Role: "transformer", Line: 3, Enabled: true},
		{Scope: "flow", Role: "postprocess", Line: 2, Enabled: true},
	})
	if err != nil {
		t.Fatalf("UpdateDebugBreakpoints: %v", err)
	}

	// Continue -> should hit out1 transformer line 3
	view, err = mgr.SendDebugCommand(view.ID, script.CmdContinue)
	if err != nil {
		t.Fatalf("continue to out1: %v", err)
	}
	if view.State != "paused" || view.Paused == nil || view.Paused.Target.NodeID != "out1" || view.Paused.Target.Line != 3 {
		t.Fatalf("expected pause at out1 line 3, got %+v", view)
	}

	// Continue -> should hit postprocess line 2
	view, err = mgr.SendDebugCommand(view.ID, script.CmdContinue)
	if err != nil {
		t.Fatalf("continue to postprocess: %v", err)
	}
	if view.State != "paused" || view.Paused == nil || view.Paused.Target.Role != "postprocess" {
		t.Fatalf("expected pause at postprocess, got %+v", view)
	}

	// Continue -> completes DAG simulation with FinalOutputs and zero livestore persistence
	view, err = mgr.SendDebugCommand(view.ID, script.CmdContinue)
	if err != nil {
		t.Fatalf("continue to completion: %v", err)
	}
	if view.State != "completed" {
		t.Fatalf("expected completed state, got %q (err=%q)", view.State, view.Error)
	}
	if !strings.Contains(view.FinalOutputs["out1"], "DBG-999-SENT") {
		t.Fatalf("expected dry-run final output containing DBG-999-SENT, got %q", view.FinalOutputs["out1"])
	}

	msgs, err := liveStore.ListMessages(ctx, livestore.ListFilter{FlowID: fl.ID, Limit: 10})
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
	if len(msgs) != 0 {
		t.Fatalf("DAG simulation must perform zero live-store writes, found %d messages", len(msgs))
	}

	evMu.Lock()
	evStr := strings.Join(events, ",")
	evMu.Unlock()
	if !strings.Contains(evStr, "debug.paused") || !strings.Contains(evStr, "debug.completed") {
		t.Fatalf("expected debug.paused & debug.completed callbacks, got %q", evStr)
	}
}

func TestDebugSessionConcurrencyCapAndIdleExpiry(t *testing.T) {
	mgr, _, _, fl := setupDebugEngineFixture(t, 120*time.Millisecond)
	ctx := context.Background()

	payload := "MSH|^~\\&|APP|FAC|JC|LAB|20261213100000||ADT^A01|MSG1|P|2.5.1\rPID|1||100||Doe^Jane"
	var sids []string
	for i := 0; i < 4; i++ {
		v, err := mgr.StartDebugSession(ctx, StartDebugSessionRequest{
			FlowID:      fl.ID,
			OwnerID:     "u-1",
			Payload:     payload,
			StopOnEntry: true,
		})
		if err != nil {
			t.Fatalf("start session %d: %v", i, err)
		}
		if v.State != "paused" {
			t.Fatalf("expected paused session %d, got %q", i, v.State)
		}
		sids = append(sids, v.ID)
	}

	// 5th concurrent active session must fail with KindBusy
	if _, err := mgr.StartDebugSession(ctx, StartDebugSessionRequest{
		FlowID:      fl.ID,
		OwnerID:     "u-1",
		Payload:     payload,
		StopOnEntry: true,
	}); err == nil || !errs.HasKind(err, errs.KindBusy) {
		t.Fatalf("expected KindBusy on 5th session, got %v", err)
	}

	// Wait past 120ms idle timeout -> sessions auto-stop, freeing slots cleanly
	time.Sleep(260 * time.Millisecond)
	for _, sid := range sids {
		v, err := mgr.GetDebugSession(sid)
		if err != nil {
			t.Fatalf("GetDebugSession %s: %v", sid, err)
		}
		if v.State != "stopped" {
			t.Fatalf("expected expired session %s to be stopped, got %q", sid, v.State)
		}
	}

	// Starting a new session succeeds again
	if _, err := mgr.StartDebugSession(ctx, StartDebugSessionRequest{
		FlowID:      fl.ID,
		OwnerID:     "u-1",
		Payload:     payload,
		StopOnEntry: true,
	}); err != nil {
		t.Fatalf("expected session after idle expiry, got %v", err)
	}
}

func TestPublishedLibraryVersionsAndLibraryDebugSession(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2025, 4, 1, 12, 0, 0, 0, time.UTC))
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "libdbg.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	idg := ids.NewGenerator(clk, nil)
	fs, err := flows.NewStore(db, clk, idg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ls, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	libStore, err := library.NewStore(library.StoreOptions{DB: db, Clock: clk, IDs: idg})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := libStore.SaveDraft(ctx, library.LibraryVersion{
		Name:    "acme.math",
		Version: "1.0.0",
		Code: `local M = {}
function M.add(a, b)
  local sum = a + b
  return sum
end
return M`,
	}); err != nil {
		t.Fatalf("SaveDraft: %v", err)
	}
	if _, err := libStore.Publish(ctx, "acme.math", "1.0.0", "alice"); err != nil {
		t.Fatalf("Publish: %v", err)
	}

	mgr, err := NewManager(Options{
		Flows:            fs,
		Live:             ls,
		Libraries:        libStore,
		Clock:            clk,
		DebugIdleTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(ctx) })

	// 1. publishedLibraries exposes published library_versions to flows/dry-run/debug
	libs, err := mgr.publishedLibraries(ctx)
	if err != nil {
		t.Fatalf("publishedLibraries: %v", err)
	}
	if libs["acme.math"].Version != "1.0.0" {
		t.Fatalf("expected acme.math@1.0.0 in publishedLibraries, got %+v", libs["acme.math"])
	}
	if _, ok := libs["std.hl7util"]; !ok {
		t.Fatal("expected std.hl7util in publishedLibraries")
	}

	// 2. Instant simulate without breakpoints captures return value
	sim, err := mgr.StartLibraryDebugSession(ctx, StartLibraryDebugSessionRequest{
		Name:        "acme.math",
		Version:     "1.0.0",
		OwnerID:     "u-1",
		HarnessCode: "local m = require('acme.math')\nreturn m.add(2, 5)",
	})
	if err != nil {
		t.Fatalf("StartLibraryDebugSession simulate: %v", err)
	}
	if sim.State != "completed" || strings.TrimSpace(sim.FinalOutputs["result"]) != "7" {
		t.Fatalf("expected completed result 7, got state=%q finals=%+v err=%q", sim.State, sim.FinalOutputs, sim.Error)
	}

	// 3. Interactive debug with live draft override + breakpoint inside library module
	dbg, err := mgr.StartLibraryDebugSession(ctx, StartLibraryDebugSessionRequest{
		Name:    "acme.math",
		Version: "1.0.1-draft",
		OwnerID: "u-1",
		Code: `local M = {}
function M.add(a, b)
  local sum = a + b + 10
  return sum
end
return M`,
		HarnessCode: "local m = require('acme.math')\nreturn m.add(2, 5)",
		Breakpoints: []script.BreakpointTarget{
			{Scope: "library", Role: "acme.math", Line: 4, Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("StartLibraryDebugSession debug: %v", err)
	}
	if dbg.State != "paused" || dbg.Paused == nil || dbg.Paused.Target.Scope != "library" || dbg.Paused.Target.Role != "acme.math" || dbg.Paused.Target.Line != 4 {
		t.Fatalf("expected pause at library acme.math line 4, got %+v", dbg)
	}
	ev, err := mgr.EvalDebugExpression(ctx, dbg.ID, "sum")
	if err != nil || ev.Error != "" || ev.Value != float64(17) {
		t.Fatalf("expected watch eval sum == 17, got (%+v, %v)", ev, err)
	}
	dbg, err = mgr.SendDebugCommand(dbg.ID, script.CmdContinue)
	if err != nil {
		t.Fatalf("continue: %v", err)
	}
	if dbg.State != "completed" || strings.TrimSpace(dbg.FinalOutputs["result"]) != "17" {
		t.Fatalf("expected completed draft result 17, got state=%q finals=%+v err=%q", dbg.State, dbg.FinalOutputs, dbg.Error)
	}

	// 4. JS library simulation + interactive debug with breakpoint inside JS library
	if _, err := libStore.SaveDraft(ctx, library.LibraryVersion{
		Name:     "acme.jsmath",
		Language: "js",
		Version:  "1.0.0",
		Code: `exports.add = function(a, b) {
  const sum = a + b;
  return sum;
};`,
	}); err != nil {
		t.Fatalf("SaveDraft jsmath: %v", err)
	}
	if _, err := libStore.Publish(ctx, "acme.jsmath", "1.0.0", "alice"); err != nil {
		t.Fatalf("Publish jsmath: %v", err)
	}

	jsSim, err := mgr.StartLibraryDebugSession(ctx, StartLibraryDebugSessionRequest{
		Name:        "acme.jsmath",
		Version:     "1.0.0",
		OwnerID:     "u-1",
		HarnessCode: "const m = require('acme.jsmath');\nreturn m.add(3, 8);",
	})
	if err != nil {
		t.Fatalf("StartLibraryDebugSession JS simulate: %v", err)
	}
	if jsSim.State != "completed" || strings.TrimSpace(jsSim.FinalOutputs["result"]) != "11" {
		t.Fatalf("expected JS completed result 11, got state=%q finals=%+v err=%q", jsSim.State, jsSim.FinalOutputs, jsSim.Error)
	}

	jsDbg, err := mgr.StartLibraryDebugSession(ctx, StartLibraryDebugSessionRequest{
		Name:        "acme.jsmath",
		Version:     "1.0.0",
		Language:    "js",
		OwnerID:     "u-1",
		HarnessCode: "const m = require('acme.jsmath');\nreturn m.add(3, 8);",
		Breakpoints: []script.BreakpointTarget{
			{Scope: "library", Role: "acme.jsmath", Line: 2, Enabled: true},
		},
	})
	if err != nil {
		t.Fatalf("StartLibraryDebugSession JS debug: %v", err)
	}
	if jsDbg.State != "paused" || jsDbg.Paused == nil || jsDbg.Paused.Target.Scope != "library" || jsDbg.Paused.Target.Role != "acme.jsmath" || jsDbg.Paused.Target.Line != 2 {
		t.Fatalf("expected pause at JS library acme.jsmath line 2, got %+v", jsDbg)
	}
	jsDbg, err = mgr.SendDebugCommand(jsDbg.ID, script.CmdContinue)
	if err != nil {
		t.Fatalf("JS continue: %v", err)
	}
	if jsDbg.State != "completed" || strings.TrimSpace(jsDbg.FinalOutputs["result"]) != "11" {
		t.Fatalf("expected JS debug completed result 11, got state=%q finals=%+v err=%q", jsDbg.State, jsDbg.FinalOutputs, jsDbg.Error)
	}
}
