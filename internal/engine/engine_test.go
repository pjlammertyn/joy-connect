// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connector/mllp"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type pipeLN struct {
	addr   net.Addr
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeLN(port int) *pipeLN {
	return &pipeLN{
		addr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: port},
		ch:     make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *pipeLN) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.ch:
		return c, nil
	}
}
func (l *pipeLN) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *pipeLN) Addr() net.Addr { return l.addr }
func (l *pipeLN) dial() (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, errors.New("closed")
	case l.ch <- c1:
		return c2, nil
	}
}

func setupEngineEnv(t *testing.T) (context.Context, *flows.Store, *livestore.Store, *clock.Fake) {
	t.Helper()
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2025, 4, 1, 12, 0, 0, 0, time.UTC))
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "engine.db"),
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
	return ctx, fs, ls, clk
}

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func TestEndToEndMLLPPipelineRetryDAGAndDryRun(t *testing.T) {
	ctx, fs, ls, _ := setupEngineEnv(t)

	if _, err := NewManager(Options{}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("NewManager(empty) should fail validation: %v", err)
	}

	// Lookup + published library
	if _, err := ls.PutLookupTable(ctx, "gender", "", map[string]string{"M": "Male"}); err != nil {
		t.Fatal(err)
	}
	lib, err := ls.CreateLibrary(ctx, "lib.helpers", "", `local M = {}; function M.tag(s) return "TAG:"..s end; return M`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ls.PublishLibrary(ctx, lib.ID); err != nil {
		t.Fatal(err)
	}

	// Downstream fake MLLP receiver failing once transiently then ACKing AA
	downLN := newPipeLN(12575)
	defer downLN.Close()
	inLN := newPipeLN(2575)
	defer inLN.Close()

	var downAttempt atomic.Int32
	var sentPayloads sync.Mutex
	var receivedAtDown []string
	downSrv, err := mllp.NewListener(mllp.ListenerConfig{FlowID: "down", ConnectorName: "down"})
	if err != nil {
		t.Fatal(err)
	}
	downCtx, downCancel := context.WithCancel(context.Background())
	defer downCancel()
	go func() {
		_ = downSrv.Serve(downCtx, downLN, dispFn(func(_ context.Context, msg mllp.InboundMessage) (mllp.DispatchResult, error) {
			n := downAttempt.Add(1)
			if n == 1 {
				return mllp.DispatchResult{}, mllp.ErrBusy // AE triggers retryable failure
			}
			sentPayloads.Lock()
			receivedAtDown = append(receivedAtDown, string(msg.Raw))
			sentPayloads.Unlock()
			return mllp.DispatchResult{Accepted: true}, nil
		}))
	}()

	var sseEvents []string
	var sseMu sync.Mutex
	mgr, err := NewManager(Options{
		Flows:        fs,
		Live:         ls,
		DrainTimeout: 100 * time.Millisecond,
		SSEPublish: func(ev string, _ any) {
			sseMu.Lock()
			sseEvents = append(sseEvents, ev)
			sseMu.Unlock()
		},
		Listen: func(_, addr string) (net.Listener, error) {
			if strings.Contains(addr, ":2575") {
				return inLN, nil
			}
			return nil, fmt.Errorf("unexpected listen %s", addr)
		},
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			if strings.Contains(addr, "12575") {
				return downLN.dial()
			}
			return nil, fmt.Errorf("unexpected dial %s", addr)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Shutdown(context.Background())

	// Flow DAG: mllp_in -> step_int -> (out_mllp, out_filtered, out_err)
	fl, err := fs.Create(ctx, flows.CreateInput{
		Name:    "adt_router",
		Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{
				Preset: flows.PresetDevelopment,
				MetadataColumns: []flows.MetadataColumn{
					{Name: "patient_id", Type: flows.MetaString, Indexed: true},
					{Name: "branch_tag", Type: flows.MetaString, Indexed: true},
				},
			},
			Scripts: flows.FlowScripts{
				Preprocess:  &flows.ScriptSpec{Script: `function preprocess(raw, ctx) return raw end`},
				Postprocess: &flows.ScriptSpec{Script: `function postprocess(ctx) ctx.log:info("done") end`},
				OnDeploy:    &flows.ScriptSpec{Script: `function on_deploy(ctx) ctx.log:info("deployed") end`},
				OnUndeploy:  &flows.ScriptSpec{Script: `function on_undeploy(ctx) ctx.log:info("undeployed") end`},
			},
			Nodes: []flows.Node{
				{
					ID:          "in_mllp",
					Kind:        flows.NodeInput,
					Type:        "mllp",
					InboundType: "hl7v2",
					Properties:  mustJSON(map[string]any{"listen_address": "127.0.0.1", "port": 2575, "ack_policy": "AFTER_SOURCE_PROCESSING"}),
					Filter:      &flows.ScriptSpec{Script: `function filter(msg, ctx) return msg:get("MSH.9.2") ~= "IGN" end`},
					Transformer: &flows.ScriptSpec{Script: `
local h = require("lib.helpers")
function transform(msg, ctx)
  local g = msg:get("PID.8") or ""
  msg:set("PID.8", lookup.get("gender", g, g))
  ctx.metadata:set("patient_id", h.tag(msg:get("PID.3.1") or ""))
  ctx.flow_map:set("tag", "src")
end`},
				},
				{
					ID:          "int1",
					Kind:        flows.NodeInternal,
					Type:        "script",
					Transformer: &flows.ScriptSpec{Script: `function transform(msg, ctx) ctx.metadata:set("branch_tag", "inherited") end`},
				},
				{
					ID:                  "out_mllp",
					Kind:                flows.NodeOutput,
					Type:                "mllp",
					Properties:          mustJSON(map[string]any{"host": "127.0.0.1", "port": 12575}),
					Queue:               &flows.QueueConfig{Mode: "queue_always", Retry: map[string]any{"max_attempts": 3, "initial_delay_ms": 10, "max_delay_ms": 50}},
					ResponseTransformer: &flows.ScriptSpec{Script: `function transform_response(resp, ctx) return "SENT" end`},
				},
				{
					ID:     "out_filt",
					Kind:   flows.NodeOutput,
					Type:   "memory",
					Filter: &flows.ScriptSpec{Script: `function filter(msg, ctx) return false end`},
				},
				{
					ID:          "out_err",
					Kind:        flows.NodeOutput,
					Type:        "memory",
					Transformer: &flows.ScriptSpec{Script: `function transform(msg, ctx) error("bad dest") end`},
				},
			},
			Edges: []flows.Edge{
				{From: "in_mllp", To: "int1"},
				{From: "int1", To: "out_mllp"},
				{From: "int1", To: "out_filt"},
				{From: "int1", To: "out_err"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	st, err := mgr.StartFlow(ctx, fl.ID)
	if err != nil || st.State != StateStarted {
		t.Fatalf("StartFlow failed: st=%+v err=%v", st, err)
	}

	// Send real MLLP message into flow input listener
	sender, err := mllp.NewSender(mllp.SenderConfig{
		Address:     "127.0.0.1:2575",
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) { return inLN.dial() },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	sample := []byte("MSH|^~\\&|APP|FAC|RAPP|RFAC|20250401120000||ADT^A01^ADT_A01|MSG99|P|2.5.1\rPID|1||MRN77||Doe^John||19800101|M\r")
	ackRes, err := sender.Send(ctx, mllp.OutboundMessage{Payload: sample})
	if err != nil || ackRes.AckCode != "AA" {
		t.Fatalf("MLLP end-to-end send failed: res=%+v err=%v", ackRes, err)
	}

	// Wait for retry worker to deliver second attempt cleanly
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		sentPayloads.Lock()
		n := len(receivedAtDown)
		sentPayloads.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	sentPayloads.Lock()
	if len(receivedAtDown) != 1 || !strings.Contains(receivedAtDown[0], "|Male") {
		sentPayloads.Unlock()
		t.Fatalf("expected transformed Male HL7 at downstream MLLP receiver, got %+v", receivedAtDown)
	}
	sentPayloads.Unlock()

	// Verify metadata inheritance, filtered branch, and isolated error branch in livestore
	msgs, err := ls.ListMessages(ctx, livestore.ListFilter{FlowID: fl.ID})
	if err != nil || len(msgs) != 1 {
		t.Fatalf("ListMessages = (%+v, %v)", msgs, err)
	}
	det, err := ls.GetMessageDetail(ctx, fl.ID, msgs[0].MessageID, true)
	if err != nil || len(det.Nodes) != 5 {
		t.Fatalf("expected 5 visited nodes in detail, got %d (%v)", len(det.Nodes), err)
	}
	for _, n := range det.Nodes {
		if n.NodeID == "out_mllp" && n.Metadata["branch_tag"] != "inherited" {
			t.Errorf("branch_tag metadata not inherited on out_mllp: %+v", n.Metadata)
		}
		if n.NodeID == "out_filt" && n.Status != livestore.StatusFiltered {
			t.Errorf("expected out_filt FILTERED, got %s", n.Status)
		}
		if n.NodeID == "out_err" && n.Status != livestore.StatusError {
			t.Errorf("expected out_err ERROR, got %s", n.Status)
		}
	}

	// Verify PauseFlow, Resume (StartFlow), ReprocessMessage, Status, StopFlow, UndeployFlow
	if ps, err := mgr.PauseFlow(ctx, fl.ID); err != nil || ps.State != StatePaused {
		t.Fatalf("PauseFlow failed: %+v %v", ps, err)
	}
	if rs, err := mgr.StartFlow(ctx, fl.ID); err != nil || rs.State != StateStarted {
		t.Fatalf("Resume StartFlow failed: %+v %v", rs, err)
	}
	reSub, err := mgr.ReprocessMessage(ctx, fl.ID, msgs[0].MessageID)
	if reSub.MessageID <= msgs[0].MessageID || reSub.Status != livestore.StatusError {
		t.Fatalf("ReprocessMessage unexpected: res=%+v err=%v", reSub, err)
	}

	// Filtered-at-source case (`MSH.9.2 == IGN`)
	if subFlt, err := mgr.SubmitMessage(ctx, fl.ID, "in_mllp", []byte("MSH|^~\\&|A|B|C|D|2025||ADT^IGN|M2|P|2.5.1\r"), nil); err != nil || subFlt.Status != livestore.StatusFiltered {
		t.Fatalf("source filter failed: %+v %v", subFlt, err)
	}

	// DryRunScript sandbox test
	dry, err := mgr.DryRunScript(ctx, DryRunRequest{
		Kind:         script.KindTransformer,
		Code:         `function transform(msg, ctx) msg:set("PID.5.1", "TEST") end`,
		InboundType:  "hl7v2",
		OutboundType: "hl7v2",
		Payload:      string(sample),
	})
	if err != nil || !strings.Contains(dry.Output, "TEST^John") {
		t.Fatalf("DryRunScript failed: %+v %v", dry, err)
	}

	_ = sender.Close()
	if _, err := mgr.StopFlow(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}
	if err := mgr.UndeployFlow(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Status(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}
	sseMu.Lock()
	var sawFlowStatus bool
	for _, ev := range sseEvents {
		if ev == "flow.status" {
			sawFlowStatus = true
			break
		}
	}
	sseMu.Unlock()
	if !sawFlowStatus {
		t.Fatalf("expected SSEPublish to receive flow.status event, got %v", sseEvents)
	}

	// Extra coverage: JSON/XML/Raw sync queue_mode=never, template rendering, error branches
	var memMu sync.Mutex
	var memPayloads []string
	mgr2, err := NewManager(Options{
		Flows: fs,
		Live:  ls,
		MemorySend: func(_ context.Context, _, _ string, payload []byte) ([]byte, bool, error) {
			memMu.Lock()
			memPayloads = append(memPayloads, string(payload))
			memMu.Unlock()
			return []byte("OK"), false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr2.Shutdown(context.Background())

	syncFlow, err := fs.Create(ctx, flows.CreateInput{
		Name: "json_sync", Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{
					ID: "jin", Kind: flows.NodeInput, Type: "memory", InboundType: "json",
					MetadataExtract: map[string][]string{"mrn": {"patient.id"}},
					Transformer:     &flows.ScriptSpec{Script: `function transform(msg, ctx) ctx.flow_map:set("k", "V1") end`},
				},
				{
					ID: "jout", Kind: flows.NodeOutput, Type: "memory", OutboundType: "json",
					Queue:    &flows.QueueConfig{Mode: "never"},
					Template: `${flow_map.k}:${message.toString()}`,
				},
			},
			Edges: []flows.Edge{{From: "jin", To: "jout"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr2.StartFlow(ctx, syncFlow.ID); err != nil {
		t.Fatal(err)
	}
	if sub, err := mgr2.SubmitMessage(ctx, syncFlow.ID, "jin", []byte(`{"patient":{"id":"P99"}}`), nil); err != nil || sub.MessageID == 0 {
		t.Fatalf("JSON sync submit failed: %+v %v", sub, err)
	}
	memMu.Lock()
	if len(memPayloads) != 1 || !strings.HasPrefix(memPayloads[0], "V1:") {
		memMu.Unlock()
		t.Fatalf("expected rendered template V1:..., got %+v", memPayloads)
	}
	memMu.Unlock()

	if _, err := mgr2.SubmitMessage(ctx, "missing", "", nil, nil); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("SubmitMessage missing flow should fail NotFound, got %v", err)
	}
	if _, err := mgr2.SubmitMessage(ctx, syncFlow.ID, "badnode", nil, nil); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("SubmitMessage missing input should fail NotFound, got %v", err)
	}
	if _, err := mgr2.DryRunScript(ctx, DryRunRequest{Kind: script.KindTransformer, Code: `bad(`}); err == nil {
		t.Error("DryRunScript bad syntax should error")
	}
}

func TestEngineCoverageEdges(t *testing.T) {
	ctx, fs, ls, _ := setupEngineEnv(t)
	mgr, err := NewManager(Options{Flows: fs, Live: ls, DrainTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Shutdown(context.Background())

	// Not-deployed / missing flow lifecycle branches
	if err := mgr.UndeployFlow(ctx, "missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("UndeployFlow missing = %v", err)
	}
	if _, err := mgr.PauseFlow(ctx, "missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("PauseFlow missing = %v", err)
	}
	if st, err := mgr.StopFlow(ctx, "missing"); err != nil || st.State != StateStopped {
		t.Errorf("StopFlow not-deployed = (%+v, %v)", st, err)
	}
	if _, err := mgr.Status(ctx, "missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Errorf("Status missing = %v", err)
	}

	// Failing on_deploy script exercises setState + DeployFlow error branch
	badDeploy, err := fs.Create(ctx, flows.CreateInput{
		Name: "bad_deploy", Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Scripts: flows.FlowScripts{OnDeploy: &flows.ScriptSpec{Script: `function on_deploy(ctx) error("init fail") end`}},
			Nodes: []flows.Node{
				{ID: "i1", Kind: flows.NodeInput, Type: "memory"},
				{ID: "o1", Kind: flows.NodeOutput, Type: "memory"},
			},
			Edges: []flows.Edge{{From: "i1", To: "o1"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.DeployFlow(ctx, badDeploy.ID); err == nil {
		t.Fatal("expected on_deploy failure")
	}

	// Source transformer failure exercises failSource + re-deploy + idempotent StartFlow
	srcFail, err := fs.Create(ctx, flows.CreateInput{
		Name: "src_fail", Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetDevelopment},
			Nodes: []flows.Node{
				{ID: "i1", Kind: flows.NodeInput, Type: "memory", InboundType: "xml", Transformer: &flows.ScriptSpec{Script: `function transform(msg, ctx) error("src boom") end`}},
				{ID: "int_flt", Kind: flows.NodeInternal, Type: "script", Filter: &flows.ScriptSpec{Script: `function filter(msg, ctx) return false end`}},
				{ID: "o1", Kind: flows.NodeOutput, Type: "memory"},
			},
			Edges: []flows.Edge{{From: "i1", To: "int_flt"}, {From: "int_flt", To: "o1"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.DeployFlow(ctx, srcFail.ID); err != nil {
		t.Fatal(err)
	}
	// Re-deploying replaces existing deployedFlow cleanly
	if _, err := mgr.DeployFlow(ctx, srcFail.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.StartFlow(ctx, srcFail.ID); err != nil {
		t.Fatal(err)
	}
	// Idempotent StartFlow while already started
	if st, err := mgr.StartFlow(ctx, srcFail.ID); err != nil || st.State != StateStarted {
		t.Fatalf("second StartFlow = (%+v, %v)", st, err)
	}
	if sub, err := mgr.SubmitMessage(ctx, srcFail.ID, "i1", []byte(`<root><id>1</id></root>`), nil); err == nil || sub.Status != livestore.StatusError {
		t.Fatalf("expected source fail StatusError with err, got (%+v, %v)", sub, err)
	}

	// DryRunScript across XML, raw, filter, preprocessor
	if dr, err := mgr.DryRunScript(ctx, DryRunRequest{
		Kind: script.KindFilter, Code: `function filter(msg, ctx) return true end`, InboundType: "xml", Payload: `<a/>`,
	}); err != nil || !dr.Accepted {
		t.Fatalf("DryRunScript xml filter = (%+v, %v)", dr, err)
	}
	if dr, err := mgr.DryRunScript(ctx, DryRunRequest{
		Kind: script.KindPreprocessor, Code: `function preprocess(raw, ctx) return raw .. "!" end`, InboundType: "raw", Payload: `hi`,
	}); err != nil || dr.Output != "hi!" {
		t.Fatalf("DryRunScript preprocessor = (%+v, %v)", dr, err)
	}
	v1, ok1 := asInt(5)
	v2, ok2 := asInt(int64(6))
	v3, ok3 := asInt(float64(7))
	_, ok4 := asInt("x")
	if !ok1 || v1 != 5 || !ok2 || v2 != 6 || !ok3 || v3 != 7 || ok4 {
		t.Errorf("asInt helper mismatch")
	}
}

type dispFn func(ctx context.Context, msg mllp.InboundMessage) (mllp.DispatchResult, error)

func (f dispFn) Dispatch(ctx context.Context, msg mllp.InboundMessage) (mllp.DispatchResult, error) {
	return f(ctx, msg)
}

func TestEndToEndFileConnectorPipeline(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC))
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "engine_file.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	idg := ids.NewGenerator(clk, nil)
	fs, _ := flows.NewStore(db, clk, idg, nil)
	ls, _ := livestore.New(db, clk, idg)
	mgr, err := NewManager(Options{Flows: fs, Live: ls, DB: db, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Shutdown(ctx) }()

	vfsRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vfsRoot, "in"), 0o750)
	_ = os.WriteFile(filepath.Join(vfsRoot, "in", "order.txt"), []byte("RAW_ORDER"), 0o640)

	fl, err := fs.Create(ctx, flows.CreateInput{
		Name:    "file_e2e",
		Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{
					ID:           "fin",
					Kind:         flows.NodeInput,
					Type:         "file",
					InboundType:  "raw",
					OutboundType: "raw",
					Properties: mustJSON(map[string]any{
						"vfs":           map[string]any{"scheme": "local", "base_path": vfsRoot},
						"directory":     "in",
						"poll_interval": int64(20 * time.Millisecond),
						"post_process":  "delete",
					}),
				},
				{
					ID:           "fout",
					Kind:         flows.NodeOutput,
					Type:         "file",
					OutboundType: "raw",
					Properties: mustJSON(map[string]any{
						"vfs":               map[string]any{"scheme": "local", "base_path": vfsRoot},
						"directory":         "out",
						"filename_template": "msg_{message_id}.out",
						"write_mode":        "overwrite",
					}),
				},
			},
			Edges: []flows.Edge{{From: "fin", To: "fout"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.StartFlow(ctx, fl.ID); err != nil {
		t.Fatalf("StartFlow file_e2e: %v", err)
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		matches, _ := filepath.Glob(filepath.Join(vfsRoot, "out", "msg_*.out"))
		if len(matches) == 1 {
			data, _ := os.ReadFile(matches[0])
			if string(data) != "RAW_ORDER" {
				t.Fatalf("output file content = %q", data)
			}
			if _, stErr := os.Stat(filepath.Join(vfsRoot, "in", "order.txt")); !errors.Is(stErr, os.ErrNotExist) {
				t.Fatalf("expected input file deleted after post_process, got %v", stErr)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for file output delivery")
}

func TestEngineGlobalMapIsolation(t *testing.T) {
	ctx, fs, ls, _ := setupEngineEnv(t)

	// Default Manager (AllowGlobalMap=false) must reject ctx.global_map per SPEC §11.4.
	mgrIsolated, err := NewManager(Options{Flows: fs, Live: ls})
	if err != nil {
		t.Fatal(err)
	}
	defer mgrIsolated.Shutdown(context.Background())

	flA, err := fs.Create(ctx, flows.CreateInput{
		Name: "gm_flow_a", Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{
					ID: "inA", Kind: flows.NodeInput, Type: "memory", InboundType: "json",
					Transformer: &flows.ScriptSpec{Script: `function transform(msg, ctx) ctx.global_map:set("shared", "A"); return msg end`},
				},
				{ID: "outA", Kind: flows.NodeOutput, Type: "memory", Queue: &flows.QueueConfig{Mode: "never"}},
			},
			Edges: []flows.Edge{{From: "inA", To: "outA"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgrIsolated.StartFlow(ctx, flA.ID); err != nil {
		t.Fatal(err)
	}
	if sub, err := mgrIsolated.SubmitMessage(ctx, flA.ID, "inA", []byte(`{"ok":true}`), nil); err == nil || sub.Status != livestore.StatusError {
		t.Fatalf("expected global_map access rejected when AllowGlobalMap=false, got (%+v, %v)", sub, err)
	}

	// Explicit AllowGlobalMap=true permits cross-flow sharing.
	var seen string
	mgrShared, err := NewManager(Options{
		Flows: fs, Live: ls, AllowGlobalMap: true,
		MemorySend: func(_ context.Context, _, _ string, payload []byte) ([]byte, bool, error) {
			seen = string(payload)
			return []byte("OK"), false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgrShared.Shutdown(context.Background())

	flB, err := fs.Create(ctx, flows.CreateInput{
		Name: "gm_flow_b", Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{
					ID: "inB", Kind: flows.NodeInput, Type: "memory", InboundType: "json",
					Transformer: &flows.ScriptSpec{Script: `function transform(msg, ctx) msg:set("from", ctx.global_map:get("shared", "none")); return msg end`},
				},
				{ID: "outB", Kind: flows.NodeOutput, Type: "memory", Queue: &flows.QueueConfig{Mode: "never"}},
			},
			Edges: []flows.Edge{{From: "inB", To: "outB"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgrShared.StartFlow(ctx, flA.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := mgrShared.StartFlow(ctx, flB.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := mgrShared.SubmitMessage(ctx, flA.ID, "inA", []byte(`{"ok":true}`), nil); err != nil {
		t.Fatalf("flowA with AllowGlobalMap=true failed: %v", err)
	}
	if _, err := mgrShared.SubmitMessage(ctx, flB.ID, "inB", []byte(`{"ok":true}`), nil); err != nil {
		t.Fatalf("flowB with AllowGlobalMap=true failed: %v", err)
	}
	if !strings.Contains(seen, `"from":"A"`) {
		t.Fatalf("expected cross-flow global_map value A, got %q", seen)
	}
}

func TestDebugSessionMultiNodeAndLifecycleCoverage(t *testing.T) {
	ctx, fs, ls, _ := setupEngineEnv(t)
	mgr, err := NewManager(Options{Flows: fs, Live: ls})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Shutdown(context.Background())

	var seenEv atomic.Int64
	mgr.SetDebugEventHandler(func(_, _, _, _ string, _ DebugSessionView) {
		seenEv.Add(1)
	})

	bigPayload := `{"msg":"` + strings.Repeat("x", 600) + `"}`
	fl, err := fs.Create(ctx, flows.CreateInput{
		Name: "debug_full_dag", Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Scripts: flows.FlowScripts{
				Preprocess:  &flows.ScriptSpec{Script: `function preprocess(raw, ctx) return raw end`},
				Postprocess: &flows.ScriptSpec{Script: `function postprocess(ctx) end`},
			},
			Nodes: []flows.Node{
				{
					ID: "in1", Kind: flows.NodeInput, Type: "memory", InboundType: "json", OutboundType: "json",
					Filter:      &flows.ScriptSpec{Script: `function filter(msg, ctx) return true end`},
					Transformer: &flows.ScriptSpec{Script: `function transform(msg, ctx) return msg end`},
				},
				{
					ID: "mid1", Kind: flows.NodeInternal, Type: "transform",
					Filter:      &flows.ScriptSpec{Script: `function filter(msg, ctx) return true end`},
					Transformer: &flows.ScriptSpec{Script: `function transform(msg, ctx) return msg end`},
				},
				{
					ID: "out1", Kind: flows.NodeOutput, Type: "script",
					Filter:              &flows.ScriptSpec{Script: `function filter(msg, ctx) return true end`},
					Transformer:         &flows.ScriptSpec{Script: `function transform(msg, ctx) return msg end`},
					Properties:          json.RawMessage(`{"code":"function send(msg, ctx) return {status='AA'} end"}`),
					ResponseTransformer: &flows.ScriptSpec{Script: `function transform_response(msg, ctx) return "SENT" end`},
				},
			},
			Edges: []flows.Edge{{From: "in1", To: "mid1"}, {From: "mid1", To: "out1"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	view, err := mgr.StartDebugSession(ctx, StartDebugSessionRequest{
		FlowID:      fl.ID,
		Payload:     bigPayload,
		InboundType: "json",
		SourceMap:   map[string]string{"src": "1"},
		FlowMap:     map[string]any{"fm": "v"},
	})
	if err != nil {
		t.Fatalf("StartDebugSession: %v", err)
	}
	// Wait briefly for completion
	deadline := time.Now().Add(3 * time.Second)
	for view.State == "running" && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
		view, _ = mgr.GetDebugSession(view.ID)
	}
	if view.State != "completed" || len(view.Trace) < 5 {
		t.Fatalf("unexpected debug session completion: state=%s err=%q traceLen=%d", view.State, view.Error, len(view.Trace))
	}

	// Update breakpoints, Eval (error expected when not paused), StopDebugSession
	if _, err := mgr.UpdateDebugBreakpoints(view.ID, []script.BreakpointTarget{{Scope: "node", NodeID: "in1", Role: "transformer", Line: 1, Enabled: true}}); err != nil {
		t.Fatalf("UpdateDebugBreakpoints non-nil: %v", err)
	}
	if _, err := mgr.UpdateDebugBreakpoints(view.ID, nil); err != nil {
		t.Fatalf("UpdateDebugBreakpoints nil: %v", err)
	}
	_, _ = mgr.EvalDebugExpression(ctx, view.ID, "1+1")
	stopped, err := mgr.StopDebugSession(view.ID)
	if err != nil || stopped.State != "stopped" {
		t.Fatalf("StopDebugSession = (%+v, %v)", stopped, err)
	}

	// Not-found guards
	if _, err := mgr.GetDebugSession("missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("GetDebugSession missing = %v", err)
	}
	if _, err := mgr.UpdateDebugBreakpoints("missing", nil); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("UpdateDebugBreakpoints missing = %v", err)
	}
	if _, err := mgr.SendDebugCommand("missing", script.CmdContinue); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("SendDebugCommand missing = %v", err)
	}
	if _, err := mgr.EvalDebugExpression(ctx, "missing", "1"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("EvalDebugExpression missing = %v", err)
	}
	if _, err := mgr.StopDebugSession("missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("StopDebugSession missing = %v", err)
	}

	// Pause on entry -> SendDebugCommand(CmdStop) branch
	pView, err := mgr.StartDebugSession(ctx, StartDebugSessionRequest{
		FlowID:      fl.ID,
		Payload:     `{"ok":1}`,
		StopOnEntry: true,
	})
	if err != nil {
		t.Fatalf("StartDebugSession StopOnEntry: %v", err)
	}
	res, err := mgr.SendDebugCommand(pView.ID, script.CmdStop)
	if err != nil || res.State != "stopped" {
		t.Fatalf("SendDebugCommand(CmdStop) = (%+v, %v)", res, err)
	}
}

func TestDeployFlowRespectsInitialState(t *testing.T) {
	ctx, fs, ls, _ := setupEngineEnv(t)
	mgr, err := NewManager(Options{Flows: fs, Live: ls})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Shutdown(context.Background())

	makeFlow := func(name string, initState flows.InitialState) flows.Flow {
		t.Helper()
		fl, cErr := fs.Create(ctx, flows.CreateInput{
			Name: name, Enabled: true,
			Definition: flows.Definition{
				InitialState: initState,
				Storage:      flows.StorageConfig{Preset: flows.PresetProduction},
				Nodes: []flows.Node{
					{ID: "i1", Kind: flows.NodeInput, Type: "memory"},
					{ID: "o1", Kind: flows.NodeOutput, Type: "memory"},
				},
				Edges: []flows.Edge{{From: "i1", To: "o1"}},
			},
		})
		if cErr != nil {
			t.Fatal(cErr)
		}
		return fl
	}

	flDefault := makeFlow("init_default", "")
	stDefault, err := mgr.DeployFlow(ctx, flDefault.ID)
	if err != nil || stDefault.State != StateStarted {
		t.Fatalf("DeployFlow default initial_state = (%+v, %v), want STARTED", stDefault, err)
	}

	flStarted := makeFlow("init_started", flows.InitialStateStarted)
	stStarted, err := mgr.DeployFlow(ctx, flStarted.ID)
	if err != nil || stStarted.State != StateStarted {
		t.Fatalf("DeployFlow initial_state=started = (%+v, %v), want STARTED", stStarted, err)
	}

	flStopped := makeFlow("init_stopped", flows.InitialStateStopped)
	stStopped, err := mgr.DeployFlow(ctx, flStopped.ID)
	if err != nil || stStopped.State != StateStopped || stStopped.DeployedAt <= 0 {
		t.Fatalf("DeployFlow initial_state=stopped = (%+v, %v), want STOPPED with DeployedAt > 0", stStopped, err)
	}

	// Explicit StartFlow still starts a stopped-initial-state flow.
	stManual, err := mgr.StartFlow(ctx, flStopped.ID)
	if err != nil || stManual.State != StateStarted {
		t.Fatalf("StartFlow on stopped-initial-state flow = (%+v, %v), want STARTED", stManual, err)
	}

	// Calling StartFlow on an undeployed stopped-initial-state flow deploys and starts it without recursion.
	flStoppedUndeployed := makeFlow("init_stopped_direct_start", flows.InitialStateStopped)
	stDirect, err := mgr.StartFlow(ctx, flStoppedUndeployed.ID)
	if err != nil || stDirect.State != StateStarted {
		t.Fatalf("direct StartFlow on undeployed stopped-initial-state flow = (%+v, %v), want STARTED", stDirect, err)
	}
}

func TestDeployedFlowsPersistAndAutostartAcrossEngineRestart(t *testing.T) {
	ctx, fs, ls, clk := setupEngineEnv(t)
	mgr1, err := NewManager(Options{Flows: fs, Live: ls, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}

	makeFlow := func(name string, enabled bool, initState flows.InitialState, onDeploy string) flows.Flow {
		t.Helper()
		def := flows.Definition{
			InitialState: initState,
			Storage:      flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "i1", Kind: flows.NodeInput, Type: "memory", InboundType: "raw"},
				{ID: "o1", Kind: flows.NodeOutput, Type: "memory", OutboundType: "raw"},
			},
			Edges: []flows.Edge{{From: "i1", To: "o1"}},
		}
		if onDeploy != "" {
			def.Scripts.OnDeploy = &flows.ScriptSpec{Script: onDeploy}
		}
		fl, cErr := fs.Create(ctx, flows.CreateInput{
			Name:       name,
			Enabled:    enabled,
			Definition: def,
		})
		if cErr != nil {
			t.Fatal(cErr)
		}
		return fl
	}

	fStarted := makeFlow("restart_started", false, flows.InitialStateStarted, "")
	fDefault := makeFlow("restart_default", true, "", "")
	fStopped := makeFlow("restart_stopped", true, flows.InitialStateStopped, "")
	fUndeployed := makeFlow("restart_never_deployed", true, flows.InitialStateStarted, "")
	fExplicitUndeployed := makeFlow("restart_explicit_undeployed", true, flows.InitialStateStarted, "")
	fBroken := makeFlow("restart_broken_deploy", true, flows.InitialStateStarted, "")

	stStarted1, err := mgr1.DeployFlow(ctx, fStarted.ID)
	if err != nil || stStarted1.State != StateStarted {
		t.Fatalf("DeployFlow fStarted = (%+v, %v)", stStarted1, err)
	}
	if _, err := mgr1.DeployFlow(ctx, fDefault.ID); err != nil {
		t.Fatalf("DeployFlow fDefault: %v", err)
	}
	if st, err := mgr1.DeployFlow(ctx, fStopped.ID); err != nil || st.State != StateStopped {
		t.Fatalf("DeployFlow fStopped = (%+v, %v)", st, err)
	}
	if _, err := mgr1.DeployFlow(ctx, fExplicitUndeployed.ID); err != nil {
		t.Fatalf("DeployFlow fExplicitUndeployed: %v", err)
	}
	if _, err := mgr1.DeployFlow(ctx, fBroken.ID); err != nil {
		t.Fatalf("DeployFlow fBroken: %v", err)
	}

	// Update fStarted to rev 2 WITHOUT redeploying; restart must keep rev 1 deployed.
	v2Def := fStarted.Definition
	v2Def.InitialState = flows.InitialStateStopped
	if _, err := fs.Update(ctx, fStarted.ID, fStarted.Revision, flows.UpdateInput{
		Name:       fStarted.Name,
		Enabled:    fStarted.Enabled,
		Definition: v2Def,
	}); err != nil {
		t.Fatalf("Update fStarted to rev 2: %v", err)
	}

	// Simulate persisted broken deployment whose on_deploy fails on restart.
	if err := fs.MarkDeployed(ctx, fBroken.ID, 1, clk.Now().UTC().UnixNano()); err != nil {
		t.Fatal(err)
	}
	brokenV2 := fBroken.Definition
	brokenV2.Scripts.OnDeploy = &flows.ScriptSpec{Script: `function on_deploy(ctx) error("boom") end`}
	updatedBroken, err := fs.Update(ctx, fBroken.ID, fBroken.Revision, flows.UpdateInput{
		Name:       fBroken.Name,
		Enabled:    fBroken.Enabled,
		Definition: brokenV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.MarkDeployed(ctx, fBroken.ID, updatedBroken.Revision, clk.Now().UTC().UnixNano()); err != nil {
		t.Fatal(err)
	}

	// Explicitly undeploy fExplicitUndeployed; it must stay undeployed after restart.
	if err := mgr1.UndeployFlow(ctx, fExplicitUndeployed.ID); err != nil {
		t.Fatalf("UndeployFlow fExplicitUndeployed: %v", err)
	}

	// Shutdown MUST preserve persisted deployments.
	if err := mgr1.Shutdown(ctx); err != nil {
		t.Fatalf("mgr1.Shutdown: %v", err)
	}

	clk.Advance(5 * time.Minute)
	mgr2, err := NewManager(Options{Flows: fs, Live: ls, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr2.Shutdown(ctx)

	rep, err := mgr2.RestoreDeployedFlows(ctx)
	if err != nil {
		t.Fatalf("RestoreDeployedFlows: %v", err)
	}
	if _, hasErr := rep.Errors[fBroken.ID]; !hasErr {
		t.Fatalf("expected error recorded for broken flow, got %+v", rep)
	}
	if len(rep.Errors) != 1 {
		t.Fatalf("expected only broken flow to fail restore, got %+v", rep.Errors)
	}

	// Started flows (including Enabled=false and default initial_state) are restored and started.
	stStarted2, err := mgr2.Status(ctx, fStarted.ID)
	if err != nil || !mgr2.IsDeployed(fStarted.ID) || stStarted2.State != StateStarted || stStarted2.Revision != 1 || stStarted2.DeployedAt != stStarted1.DeployedAt {
		t.Fatalf("fStarted after restart = (%+v, deployed=%v, err=%v), want rev=1 STARTED deployedAt=%d",
			stStarted2, mgr2.IsDeployed(fStarted.ID), err, stStarted1.DeployedAt)
	}
	stDefault2, err := mgr2.Status(ctx, fDefault.ID)
	if err != nil || !mgr2.IsDeployed(fDefault.ID) || stDefault2.State != StateStarted {
		t.Fatalf("fDefault after restart = (%+v, deployed=%v, err=%v), want STARTED", stDefault2, mgr2.IsDeployed(fDefault.ID), err)
	}

	// Stopped initial_state remains deployed in STOPPED state.
	stStopped2, err := mgr2.Status(ctx, fStopped.ID)
	if err != nil || !mgr2.IsDeployed(fStopped.ID) || stStopped2.State != StateStopped || stStopped2.DeployedAt <= 0 {
		t.Fatalf("fStopped after restart = (%+v, deployed=%v, err=%v), want deployed STOPPED", stStopped2, mgr2.IsDeployed(fStopped.ID), err)
	}

	// Undeployed flows stay undeployed.
	if mgr2.IsDeployed(fUndeployed.ID) || mgr2.IsDeployed(fExplicitUndeployed.ID) {
		t.Fatalf("undeployed flows must stay undeployed after restart")
	}

	// Restored started flow processes messages cleanly.
	if sub, err := mgr2.SubmitMessage(ctx, fStarted.ID, "i1", []byte("hello"), nil); err != nil || sub.MessageID == 0 {
		t.Fatalf("SubmitMessage after restart = (%+v, %v)", sub, err)
	}

	// UndeployFlow can clear a persisted deployment that failed during startup restore.
	if err := mgr2.UndeployFlow(ctx, fBroken.ID); err != nil {
		t.Fatalf("UndeployFlow broken flow: %v", err)
	}
	if _, ok, err := fs.GetDeployment(ctx, fBroken.ID); err != nil || ok {
		t.Fatalf("broken flow deployment should be removed after undeploy, got ok=%v err=%v", ok, err)
	}
}

func TestLiveStatsResetOnDeployWhileLifetimePersists(t *testing.T) {
	ctx, fs, ls, clk := setupEngineEnv(t)
	mgr, err := NewManager(Options{Flows: fs, Live: ls, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Shutdown(ctx)

	fl, err := fs.Create(ctx, flows.CreateInput{
		Name:    "live_vs_lifetime",
		Enabled: true,
		Definition: flows.Definition{
			InitialState: flows.InitialStateStarted,
			Storage:      flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "i1", Kind: flows.NodeInput, Type: "memory", InboundType: "raw"},
				{ID: "o1", Kind: flows.NodeOutput, Type: "memory", OutboundType: "raw"},
			},
			Edges: []flows.Edge{{From: "i1", To: "o1"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.DeployFlow(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SubmitMessage(ctx, fl.ID, "i1", []byte("m1"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SubmitMessage(ctx, fl.ID, "i1", []byte("m2"), nil); err != nil {
		t.Fatal(err)
	}
	st1, err := mgr.Status(ctx, fl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st1.Stats.Received != 2 || st1.LifetimeStats.Received != 2 || len(st1.History) == 0 {
		t.Fatalf("unexpected stats before redeploy: %+v", st1)
	}

	// Redeploy resets live stats & history while preserving lifetime stats.
	if _, err := mgr.DeployFlow(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}
	st2, err := mgr.Status(ctx, fl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st2.Stats.Received != 0 || len(st2.History) != 0 {
		t.Fatalf("expected live stats and history reset on redeploy, got live=%+v hist=%+v", st2.Stats, st2.History)
	}
	if st2.LifetimeStats.Received != 2 {
		t.Fatalf("expected lifetime received=2 preserved across redeploy, got %+v", st2.LifetimeStats)
	}

	if _, err := mgr.SubmitMessage(ctx, fl.ID, "i1", []byte("m3"), nil); err != nil {
		t.Fatal(err)
	}
	st3, err := mgr.Status(ctx, fl.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st3.Stats.Received != 1 || st3.LifetimeStats.Received != 3 {
		t.Fatalf("expected live=1 lifetime=3 after post-redeploy message, got live=%d lifetime=%d", st3.Stats.Received, st3.LifetimeStats.Received)
	}
}

type stubArchiveLoader struct {
	det *livestore.MessageDetail
	err error
}

func (s stubArchiveLoader) GetMessageDetail(_ context.Context, _ string, _ int64, _ bool) (*livestore.MessageDetail, error) {
	return s.det, s.err
}

func TestReprocessMessageFallsBackToArchive(t *testing.T) {
	ctx, fs, ls, clk := setupEngineEnv(t)
	mgr, err := NewManager(Options{Flows: fs, Live: ls, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Shutdown(ctx)

	fl, err := fs.Create(ctx, flows.CreateInput{
		Name:    "reprocess_arch",
		Enabled: true,
		Definition: flows.Definition{
			InitialState: flows.InitialStateStarted,
			Storage:      flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "i1", Kind: flows.NodeInput, Type: "memory", InboundType: "raw"},
				{ID: "o1", Kind: flows.NodeOutput, Type: "memory", OutboundType: "raw"},
			},
			Edges: []flows.Edge{{From: "i1", To: "o1"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.DeployFlow(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}

	mgr.SetArchiveLoader(stubArchiveLoader{
		det: &livestore.MessageDetail{
			Envelope: livestore.MessageSummary{FlowID: fl.ID, MessageID: 777, SourceNodeID: "i1"},
			Nodes: []livestore.NodeDetail{{
				NodeID:   "i1",
				NodeKind: "input",
				Maps:     map[string]map[string]any{"source": {"origin": "archive-test"}},
				Content:  map[string]livestore.ContentPayloadDTO{"RAW": {DataType: "raw", Payload: "ARCHIVED_PAYLOAD"}},
			}},
		},
	})
	res, err := mgr.ReprocessMessage(ctx, fl.ID, 777)
	if err != nil {
		t.Fatalf("ReprocessMessage(archived): %v", err)
	}
	if res.MessageID <= 0 {
		t.Fatalf("expected positive reprocessed message id, got %+v", res)
	}
}
