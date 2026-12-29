// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	demoflows "github.com/pjlammertyn/joy-connect/examples/flows"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func setupRealClockDemoEngine(t *testing.T) (context.Context, *flows.Store, *livestore.Store, *Manager) {
	t.Helper()
	ctx := context.Background()
	clk := clock.Real()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "demo.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	idg := ids.NewGenerator(clk, nil)
	flStore, err := flows.NewStore(db, clk, idg, nil)
	if err != nil {
		t.Fatal(err)
	}
	liveStore, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(Options{
		Flows: flStore,
		Live:  liveStore,
		DB:    db,
		Clock: clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(ctx) })
	return ctx, flStore, liveStore, mgr
}

func allocFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func rewriteDemoFlow(t *testing.T, in *flows.CreateInput, p1, p2 int, speedReplacement string, queuedRetryMs int) {
	t.Helper()
	for i := range in.Definition.Nodes {
		n := &in.Definition.Nodes[i]
		var props map[string]any
		if len(n.Properties) > 0 {
			if err := json.Unmarshal(n.Properties, &props); err != nil {
				t.Fatalf("unmarshal %s props: %v", n.ID, err)
			}
		} else {
			props = map[string]any{}
		}
		switch n.ID {
		case "lua_hl7_generator":
			props["interval_ms"] = 50
			code, _ := props["code"].(string)
			code = strings.Replace(code, "local MESSAGES_PER_SECOND = 1", "local MESSAGES_PER_SECOND = "+speedReplacement, 1)
			code = strings.Replace(code, "local MESSAGES_PER_SECOND = 2", "local MESSAGES_PER_SECOND = "+speedReplacement, 1)
			props["code"] = code
		case "sim_ehr_sender":
			props["port"] = p1
		case "mllp_receiver":
			props["port"] = p1
		case "mllp_sender":
			props["port"] = p2
			if queuedRetryMs > 0 && n.Queue != nil && n.Queue.Retry != nil {
				n.Queue.Retry["initial_delay_ms"] = queuedRetryMs
				n.Queue.Retry["max_delay_ms"] = queuedRetryMs * 2
			}
		case "downstream_mllp":
			props["port"] = p2
		}
		raw, err := json.Marshal(props)
		if err != nil {
			t.Fatalf("marshal %s props: %v", n.ID, err)
		}
		n.Properties = raw
	}
}

func loadDemoBySlug(t *testing.T, slug string) flows.CreateInput {
	t.Helper()
	for _, spec := range demoflows.All() {
		if spec.Slug == slug {
			in, err := flows.ImportYAML(spec.YAML)
			if err != nil {
				t.Fatalf("ImportYAML(%s): %v", slug, err)
			}
			return in
		}
	}
	t.Fatalf("demo flow %q not found", slug)
	return flows.CreateInput{}
}

func TestDemoFlowSyncEndToEnd(t *testing.T) {
	ctx, flStore, liveStore, mgr := setupRealClockDemoEngine(t)

	in := loadDemoBySlug(t, "demo-hl7-mllp-sync")
	p1 := allocFreeLoopbackPort(t)
	p2 := allocFreeLoopbackPort(t)
	rewriteDemoFlow(t, &in, p1, p2, "20", 0)

	fl, err := flStore.Create(ctx, in)
	if err != nil {
		t.Fatalf("create sync demo flow: %v", err)
	}
	if _, err := mgr.StartFlow(ctx, fl.ID); err != nil {
		t.Fatalf("StartFlow sync demo: %v", err)
	}

	// Wait until at least 8 messages have been generated & processed through sim_ehr_sender.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		msgs, err := liveStore.ListMessages(ctx, livestore.ListFilter{FlowID: fl.ID, Limit: 100})
		if err == nil {
			genCount := 0
			for _, m := range msgs {
				if m.SourceNodeID == "lua_hl7_generator" && m.Status != livestore.StatusReceived && m.Status != livestore.StatusQueued {
					genCount++
				}
			}
			if genCount >= 8 {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := mgr.StopFlow(ctx, fl.ID); err != nil {
		t.Fatalf("StopFlow sync demo: %v", err)
	}

	msgs, err := liveStore.ListMessages(ctx, livestore.ListFilter{FlowID: fl.ID, Limit: 200})
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}

	var (
		ehrAA, ehrAE        int
		filteredCount       int
		transformedCount    int
		maxSenderAttempts   int
	)
	for _, m := range msgs {
		det, err := liveStore.GetMessageDetail(ctx, fl.ID, m.MessageID, true)
		if err != nil {
			t.Fatalf("GetMessageDetail(%d): %v", m.MessageID, err)
		}
		for _, nd := range det.Nodes {
			switch nd.NodeID {
			case "sim_ehr_sender":
				resp := nd.Content[livestore.StageResponse].Payload
				if strings.Contains(resp, "MSA|AA|") {
					ehrAA++
				}
				if strings.Contains(resp, "MSA|AE|") && strings.Contains(resp, "Simulated downstream NACK") {
					ehrAE++
				}
			case "mllp_sender":
				if nd.Status == livestore.StatusFiltered {
					filteredCount++
				}
				if nd.SendAttempts > maxSenderAttempts {
					maxSenderAttempts = nd.SendAttempts
				}
				enc := nd.Content[livestore.StageEncoded].Payload
				if strings.Contains(enc, "JOY_CONNECT|DEMO_SYNC") && strings.Contains(enc, "ZJC|1|SYNC_PIPELINE|") {
					transformedCount++
				}
			}
		}
	}

	if ehrAA == 0 {
		t.Fatalf("expected sim_ehr_sender to receive real AA ACKs, got 0 (total msgs=%d)", len(msgs))
	}
	if ehrAE == 0 {
		t.Fatalf("expected sim_ehr_sender to receive real downstream AE NACK, got 0 (total msgs=%d, ehrAA=%d)", len(msgs), ehrAA)
	}
	if transformedCount == 0 {
		t.Fatalf("expected transformed messages on mllp_sender containing DEMO_SYNC and ZJC|1|SYNC_PIPELINE|, got 0")
	}
	if filteredCount == 0 {
		t.Fatalf("expected at least one PV1-3=TEST filtered message on mllp_sender, got 0")
	}
	if maxSenderAttempts > 1 {
		t.Fatalf("expected sync mllp_sender never to queue/retry (max attempts=1), got %d", maxSenderAttempts)
	}
}

func TestDemoFlowQueuedEndToEnd(t *testing.T) {
	ctx, flStore, liveStore, mgr := setupRealClockDemoEngine(t)

	in := loadDemoBySlug(t, "demo-hl7-mllp-queued")
	p1 := allocFreeLoopbackPort(t)
	p2 := allocFreeLoopbackPort(t)
	rewriteDemoFlow(t, &in, p1, p2, "20", 150)

	fl, err := flStore.Create(ctx, in)
	if err != nil {
		t.Fatalf("create queued demo flow: %v", err)
	}
	if _, err := mgr.StartFlow(ctx, fl.ID); err != nil {
		t.Fatalf("StartFlow queued demo: %v", err)
	}

	// Wait until at least 8 generated messages AND at least one mllp_sender retry succeeded.
	deadline := time.Now().Add(15 * time.Second)
	sawRetrySent := false
	for time.Now().Before(deadline) {
		msgs, err := liveStore.ListMessages(ctx, livestore.ListFilter{FlowID: fl.ID, Limit: 200})
		if err == nil {
			genCount := 0
			for _, m := range msgs {
				if m.SourceNodeID == "lua_hl7_generator" {
					genCount++
				}
				if m.SourceNodeID == "mllp_receiver" && m.Status == livestore.StatusSent {
					det, dErr := liveStore.GetMessageDetail(ctx, fl.ID, m.MessageID, false)
					if dErr == nil {
						for _, nd := range det.Nodes {
							if nd.NodeID == "mllp_sender" && nd.SendAttempts >= 2 && nd.Status == livestore.StatusSent {
								sawRetrySent = true
							}
						}
					}
				}
			}
			if genCount >= 8 && sawRetrySent {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Pause first so lua_hl7_generator stops emitting cleanly before tearing down MLLP listeners.
	if _, err := mgr.PauseFlow(ctx, fl.ID); err != nil {
		t.Fatalf("PauseFlow queued demo: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := mgr.StopFlow(ctx, fl.ID); err != nil {
		t.Fatalf("StopFlow queued demo: %v", err)
	}

	msgs, err := liveStore.ListMessages(ctx, livestore.ListFilter{FlowID: fl.ID, Limit: 200})
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}

	var ehrAA, ehrAE, retriedSent, transformedCount int
	for _, m := range msgs {
		det, err := liveStore.GetMessageDetail(ctx, fl.ID, m.MessageID, true)
		if err != nil {
			t.Fatalf("GetMessageDetail(%d): %v", m.MessageID, err)
		}
		for _, nd := range det.Nodes {
			switch nd.NodeID {
			case "sim_ehr_sender":
				resp := nd.Content[livestore.StageResponse].Payload
				if strings.Contains(resp, "MSA|AA|") {
					ehrAA++
				}
				if strings.Contains(resp, "MSA|AE|") || strings.Contains(resp, "MSA|AR|") {
					t.Logf("unexpected NACK on sim_ehr_sender msg=%d resp=%q", m.MessageID, resp)
					ehrAE++
				}
			case "mllp_sender":
				if nd.SendAttempts >= 2 && nd.Status == livestore.StatusSent {
					retriedSent++
				}
				enc := nd.Content[livestore.StageEncoded].Payload
				if strings.Contains(enc, "JOY_CONNECT|DEMO_QUEUED") && strings.Contains(enc, "ZJC|1|QUEUED_PIPELINE|") {
					transformedCount++
				}
			}
		}
	}

	if ehrAA < 6 {
		t.Fatalf("expected >= 6 dummy AA ACKs at sim_ehr_sender, got %d", ehrAA)
	}
	if ehrAE > 0 {
		t.Fatalf("expected 0 AE/AR NACKs at sim_ehr_sender in queued mode, got %d", ehrAE)
	}
	if transformedCount == 0 {
		t.Fatalf("expected transformed messages on queued mllp_sender containing DEMO_QUEUED and ZJC|1|QUEUED_PIPELINE|")
	}
	if retriedSent == 0 {
		t.Fatalf("expected at least one queued mllp_sender message retried after NACK and eventually SENT (sawRetrySent=%v)", sawRetrySent)
	}
}

func TestDemoFlowSyncWithSSEPublishNoDeadlock(t *testing.T) {
	ctx := context.Background()
	clk := clock.Real()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "demo_sse.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	idg := ids.NewGenerator(clk, nil)
	flStore, err := flows.NewStore(db, clk, idg, nil)
	if err != nil {
		t.Fatal(err)
	}
	liveStore, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}

	var (
		evMu       sync.Mutex
		flowStatus int
		msgEvents  []MessageProcessedEvent
	)
	mgr, err := NewManager(Options{
		Flows: flStore,
		Live:  liveStore,
		DB:    db,
		Clock: clk,
		SSEPublish: func(event string, payload any) {
			evMu.Lock()
			defer evMu.Unlock()
			switch event {
			case "flow.status":
				flowStatus++
			case "message.processed":
				if mp, ok := payload.(MessageProcessedEvent); ok {
					msgEvents = append(msgEvents, mp)
				}
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(ctx) })

	in := loadDemoBySlug(t, "demo-hl7-mllp-sync")
	p1 := allocFreeLoopbackPort(t)
	p2 := allocFreeLoopbackPort(t)
	rewriteDemoFlow(t, &in, p1, p2, "20", 0)

	fl, err := flStore.Create(ctx, in)
	if err != nil {
		t.Fatalf("create sync demo flow: %v", err)
	}
	if _, err := mgr.StartFlow(ctx, fl.ID); err != nil {
		t.Fatalf("StartFlow sync demo: %v", err)
	}

	// Multiple messages must complete end-to-end well under 5s without hitting 30s mllp: idle timeout.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		start := time.Now()
		statuses := mgr.AllDeployedStatuses(ctx)
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("AllDeployedStatuses blocked for %v while sync MLLP flow was running", elapsed)
		}
		if len(statuses) != 1 {
			t.Fatalf("expected 1 deployed status, got %d", len(statuses))
		}

		evMu.Lock()
		nMsg := len(msgEvents)
		nStat := flowStatus
		evMu.Unlock()
		if nMsg >= 10 && nStat >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if _, err := mgr.StopFlow(ctx, fl.ID); err != nil {
		t.Fatalf("StopFlow sync demo: %v", err)
	}

	msgs, err := liveStore.ListMessages(ctx, livestore.ListFilter{FlowID: fl.ID, Limit: 200})
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
	var ackCount int
	for _, m := range msgs {
		det, dErr := liveStore.GetMessageDetail(ctx, fl.ID, m.MessageID, true)
		if dErr != nil {
			t.Fatalf("GetMessageDetail(%d): %v", m.MessageID, dErr)
		}
		for _, nd := range det.Nodes {
			if strings.Contains(nd.ErrorText, "idle timeout") {
				t.Fatalf("unexpected mllp idle timeout on msg=%d node=%s err=%q", m.MessageID, nd.NodeID, nd.ErrorText)
			}
			if nd.NodeID == "sim_ehr_sender" {
				resp := nd.Content[livestore.StageResponse].Payload
				if strings.Contains(resp, "MSA|AA|") || strings.Contains(resp, "MSA|AE|") {
					ackCount++
				}
			}
		}
	}
	if ackCount == 0 {
		t.Fatalf("expected real AA/AE ACKs on sim_ehr_sender within 5s, got 0 (total msgs=%d)", len(msgs))
	}

	evMu.Lock()
	defer evMu.Unlock()
	if flowStatus == 0 {
		t.Fatalf("expected flow.status SSE events to be emitted")
	}
	if len(msgEvents) == 0 {
		t.Fatalf("expected enriched message.processed SSE events to be emitted")
	}
	for _, ev := range msgEvents {
		if ev.FlowID != fl.ID || ev.MessageID <= 0 || ev.Status == "" {
			t.Fatalf("invalid MessageProcessedEvent: %+v", ev)
		}
		if len(ev.Nodes) == 0 {
			t.Fatalf("expected nodes slice populated on MessageProcessedEvent: %+v", ev)
		}
	}
}
