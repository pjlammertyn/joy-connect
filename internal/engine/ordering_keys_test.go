// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func openOrderingTestEnv(t *testing.T, clk clock.Clock, memSend MemorySendHook) (*Manager, *flows.Store, *livestore.Store) {
	t.Helper()
	ctx := context.Background()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "ord.db"),
		Durability: sqlite.DurabilityNormal,
		ReaderPool: 4,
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
	live, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(Options{
		Flows:      flStore,
		Live:       live,
		DB:         db,
		Clock:      clk,
		MemorySend: memSend,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(context.Background()) })
	return mgr, flStore, live
}

func makeADT(mrn, seq string) []byte {
	return []byte("MSH|^~\\&|ADT|HOSP|DEST|HOSP|20261213||ADT^A01|" + seq + "|P|2.5.1\rPID|1||" + mrn + "||DOE^JANE\rNTE|1||" + seq + "\r")
}

func TestOrderingKeysValidationAndYAMLRoundTrip(t *testing.T) {
	def := flows.Definition{
		ScriptLanguage: "js",
		Storage: flows.StorageConfig{
			Preset: flows.PresetProduction,
			MetadataColumns: []flows.MetadataColumn{
				{Name: "patient_mrn", Type: flows.MetaString, Indexed: true},
			},
		},
		Nodes: []flows.Node{
			{ID: "in1", Kind: flows.NodeInput, Type: "memory", InboundType: "hl7v2"},
			{
				ID: "out1", Kind: flows.NodeOutput, Type: "memory", OutboundType: "hl7v2",
				Queue: &flows.QueueConfig{
					Mode:              "queue_always",
					Threads:           4,
					OrderingKeyColumn: "patient_mrn",
					PoisonPolicy:      flows.PoisonPauseKey,
				},
			},
		},
		Edges: []flows.Edge{{From: "in1", To: "out1"}},
	}
	fl := flows.Flow{Name: "ordered-adt", Enabled: true, Definition: def}
	yml, err := flows.ExportYAML(fl)
	if err != nil {
		t.Fatalf("ExportYAML: %v", err)
	}
	imp, err := flows.ImportYAML(yml)
	if err != nil {
		t.Fatalf("ImportYAML: %v", err)
	}
	if imp.Definition.ScriptLanguage != "js" || imp.Definition.Nodes[1].Queue.OrderingKeyColumn != "patient_mrn" || imp.Definition.Nodes[1].Queue.PoisonPolicy != flows.PoisonPauseKey {
		t.Fatalf("unexpected imported definition: %+v", imp.Definition)
	}

	// Reject both ordering_key_column and ordering_key_expr
	bad := def
	bad.Nodes = append([]flows.Node(nil), def.Nodes...)
	q := *bad.Nodes[1].Queue
	q.OrderingKeyExpr = "PID.3.1"
	bad.Nodes[1].Queue = &q
	if errs := flows.ValidateFlow("bad", bad, nil); len(errs) == 0 {
		t.Fatal("expected validation error when both ordering_key_column and ordering_key_expr set")
	}

	// Reject unknown poison policy
	q2 := flows.QueueConfig{OrderingKeyExpr: "PID.3.1", PoisonPolicy: "drop_all"}
	bad.Nodes[1].Queue = &q2
	if errs := flows.ValidateFlow("bad-policy", bad, nil); len(errs) == 0 {
		t.Fatal("expected validation error for unknown poison_policy")
	}

	// Reject ordering key on input node
	bad.Nodes[0].Queue = &flows.QueueConfig{OrderingKeyExpr: "PID.3.1"}
	bad.Nodes[1].Queue = &flows.QueueConfig{OrderingKeyExpr: "PID.3.1"}
	if errs := flows.ValidateFlow("bad-node", bad, nil); len(errs) == 0 {
		t.Fatal("expected validation error for ordering key on non-output node")
	}
}

func TestOrderingKeysStrictPerEntityFIFOWithParallelEntities(t *testing.T) {
	ctx := context.Background()
	clk := clock.Real()

	var (
		mu          sync.Mutex
		delivered   = make(map[string][]string)
		inFlight    = make(map[string]int)
		maxParallel int
		active      int
	)
	p1Hold := make(chan struct{})
	p1Entered := make(chan struct{}, 1)
	p2Done := make(chan struct{}, 1)

	mgr, flStore, live := openOrderingTestEnv(t, clk, func(_ context.Context, _ string, _ string, payload []byte) ([]byte, bool, error) {
		s := string(payload)
		var mrn, seq string
		for _, seg := range strings.Split(strings.ReplaceAll(s, "\n", "\r"), "\r") {
			if strings.HasPrefix(seg, "PID|") {
				parts := strings.Split(seg, "|")
				if len(parts) > 3 {
					mrn = parts[3]
				}
			}
			if strings.HasPrefix(seg, "NTE|") {
				parts := strings.Split(seg, "|")
				if len(parts) > 3 {
					seq = parts[3]
				}
			}
		}

		mu.Lock()
		inFlight[mrn]++
		if inFlight[mrn] > 1 {
			mu.Unlock()
			return nil, false, errors.New("concurrent delivery detected for same entity " + mrn)
		}
		active++
		if active > maxParallel {
			maxParallel = active
		}
		mu.Unlock()

		if mrn == "MRN-P1" && seq == "1" {
			select {
			case p1Entered <- struct{}{}:
			default:
			}
			<-p1Hold
		}

		mu.Lock()
		inFlight[mrn]--
		active--
		delivered[mrn] = append(delivered[mrn], seq)
		if mrn == "MRN-P2" && seq == "1" {
			select {
			case p2Done <- struct{}{}:
			default:
			}
		}
		mu.Unlock()
		return []byte("MSH|AA\r"), false, nil
	})

	fl, err := flStore.Create(ctx, flows.CreateInput{
		Name: "ord-fifo", Enabled: true, ActorID: "admin",
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetDevelopment},
			Nodes: []flows.Node{
				{ID: "in1", Kind: flows.NodeInput, Type: "memory", InboundType: "hl7v2"},
				{
					ID: "out1", Kind: flows.NodeOutput, Type: "memory", OutboundType: "hl7v2",
					Queue: &flows.QueueConfig{
						Mode:            "queue_always",
						Threads:         4,
						OrderingKeyExpr: "PID.3.1",
						PoisonPolicy:    flows.PoisonPauseKey,
					},
				},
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

	mgr.mu.RLock()
	df := mgr.deployed[fl.ID]
	mgr.mu.RUnlock()
	inNode := df.inputs[0]

	// Enqueue P1 seq=1,2,3 first and wait until P1 seq=1 is actively held in flight.
	for _, m := range [][2]string{{"MRN-P1", "1"}, {"MRN-P1", "2"}, {"MRN-P1", "3"}} {
		if _, _, err := mgr.enqueueInbound(ctx, df, inNode, makeADT(m[0], m[1]), nil, "ON_RECEIPT_STORED"); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-p1Entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for P1 seq=1 to start")
	}

	// Now enqueue P2 seq=1 while P1 seq=1 is blocked and P1 seq=2,3 are queued behind it.
	// P2 must deliver in parallel (maxParallel >= 2) without waiting for P1 to drain.
	if _, _, err := mgr.enqueueInbound(ctx, df, inNode, makeADT("MRN-P2", "1"), nil, "ON_RECEIPT_STORED"); err != nil {
		close(p1Hold)
		t.Fatal(err)
	}
	select {
	case <-p2Done:
	case <-time.After(5 * time.Second):
		close(p1Hold)
		t.Fatal("expected P2 to deliver in parallel while P1 seq=1 was in flight")
	}
	close(p1Hold)

	// Wait for all 4 deliveries
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st, err := live.GetFlowStats(ctx, fl.ID)
		if err == nil && st.Sent == 4 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if maxParallel < 2 {
		t.Fatalf("expected overlapping parallel delivery across distinct keys, maxParallel=%d", maxParallel)
	}
	p1Got := strings.Join(delivered["MRN-P1"], ",")
	if p1Got != "1,2,3" {
		t.Fatalf("expected strict FIFO 1,2,3 for MRN-P1, got %q", p1Got)
	}
	if strings.Join(delivered["MRN-P2"], ",") != "1" {
		t.Fatalf("expected P2 delivered, got %v", delivered["MRN-P2"])
	}
}

func TestOrderingKeysPoisonPoliciesAndRetryHeadOfLine(t *testing.T) {
	ctx := context.Background()
	clk := clock.Real()
	idg := ids.NewGenerator(clk, nil)
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "poison.db"), Durability: sqlite.DurabilityNormal, ReaderPool: 4, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	live, err := livestore.New(db, clk, idg)
	if err != nil {
		t.Fatal(err)
	}

	commitQueued := func(msgID int64, key string) {
		t.Helper()
		if err := live.RecordReceiptT1(ctx, livestore.ReceiptInput{
			FlowID: "f1", MessageID: msgID, SourceNodeID: "in1", InboundType: "hl7v2", Preset: flows.PresetDevelopment,
		}); err != nil {
			t.Fatal(err)
		}
		if err := live.CommitFanoutT2(ctx, livestore.FanoutInput{
			FlowID: "f1", MessageID: msgID, Preset: flows.PresetDevelopment,
			Source: livestore.NodeOutcome{NodeID: "in1", NodeKind: "input", Status: livestore.StatusTransformed},
			Children: []livestore.NodeOutcome{{
				NodeID: "out1", NodeKind: "output", NodeSeq: 1, Status: livestore.StatusQueued,
				QueueState: livestore.QueueReady, OrderingKey: key, NextAttemptNs: clk.Now().UnixNano(),
			}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Enqueue: msg 1 (P1), msg 2 (P1), msg 3 (P2)
	commitQueued(1, "P1")
	commitQueued(2, "P1")
	commitQueued(3, "P2")

	// Claim limit=4: must claim msg 1 (P1) and msg 3 (P2), holding back msg 2 (P1) behind msg 1!
	items, err := live.ClaimReady(ctx, "f1", "out1", clk.Now(), time.Minute, 4)
	if err != nil || len(items) != 2 {
		t.Fatalf("ClaimReady = (%d, %v), want 2", len(items), err)
	}
	if items[0].MessageID != 1 || items[1].MessageID != 3 {
		t.Fatalf("unexpected claimed IDs: %+v", items)
	}

	// Retryable failure on msg 1 delays msg 1 into the future: msg 2 (already due now) MUST NOT jump ahead!
	_, err = live.RecordOutcome(ctx, livestore.OutcomeInput{
		FlowID: "f1", MessageID: 1, NodeID: "out1", OrderingKey: "P1", PoisonPolicy: flows.PoisonPauseKey,
		LeaseToken: items[0].LeaseToken, Status: livestore.StatusQueued,
		NextAttemptNs: clk.Now().Add(time.Hour).UnixNano(), ErrorText: "temp error",
	})
	if err != nil {
		t.Fatal(err)
	}
	if jump, err := live.ClaimReady(ctx, "f1", "out1", clk.Now(), time.Minute, 4); err != nil || len(jump) != 0 {
		t.Fatalf("expected msg 2 (P1) blocked behind retry-delayed msg 1 (P1), got %+v (%v)", jump, err)
	}

	// Succeed P2 msg 3, and claim P1 msg 1 once its backoff elapses, then terminally fail msg 1 under pause_key.
	_, _ = live.RecordOutcome(ctx, livestore.OutcomeInput{
		FlowID: "f1", MessageID: 3, NodeID: "out1", OrderingKey: "P2", LeaseToken: items[1].LeaseToken, Status: livestore.StatusSent,
	})
	future := clk.Now().Add(2 * time.Hour)
	items2, err := live.ClaimReady(ctx, "f1", "out1", future, time.Minute, 4)
	if err != nil || len(items2) != 1 || items2[0].MessageID != 1 {
		t.Fatalf("expected reclaim of msg 1, got %+v (%v)", items2, err)
	}
	_, err = live.RecordOutcome(ctx, livestore.OutcomeInput{
		FlowID: "f1", MessageID: 1, NodeID: "out1", OrderingKey: "P1", PoisonPolicy: flows.PoisonPauseKey,
		LeaseToken: items2[0].LeaseToken, Status: livestore.StatusError, ErrorText: "poison bad hl7",
	})
	if err != nil {
		t.Fatal(err)
	}

	paused, err := live.ListPausedOrderingKeys(ctx, "f1", "out1")
	if err != nil || len(paused) != 1 || paused[0].OrderingKey != "P1" || paused[0].MessageID != 1 {
		t.Fatalf("ListPausedOrderingKeys = (%+v, %v)", paused, err)
	}
	// While P1 is paused, msg 2 (P1) cannot claim, but a new P2 msg 4 CAN claim!
	commitQueued(4, "P2")
	nextItems, err := live.ClaimReady(ctx, "f1", "out1", future, time.Minute, 4)
	if err != nil || len(nextItems) != 1 || nextItems[0].MessageID != 4 {
		t.Fatalf("expected only P2 msg 4 while P1 paused, got %+v (%v)", nextItems, err)
	}
	_, _ = live.RecordOutcome(ctx, livestore.OutcomeInput{
		FlowID: "f1", MessageID: 4, NodeID: "out1", OrderingKey: "P2", LeaseToken: nextItems[0].LeaseToken, Status: livestore.StatusSent,
	})

	// Operator resolves poison msg 1 -> P1 unlocks and msg 2 delivers!
	if err := live.ResolveNode(ctx, "f1", 1, "out1"); err != nil {
		t.Fatalf("ResolveNode: %v", err)
	}
	unblocked, err := live.ClaimReady(ctx, "f1", "out1", future, time.Minute, 4)
	if err != nil || len(unblocked) != 1 || unblocked[0].MessageID != 2 {
		t.Fatalf("expected unblocked msg 2 after ResolveNode, got %+v (%v)", unblocked, err)
	}
	_, _ = live.RecordOutcome(ctx, livestore.OutcomeInput{
		FlowID: "f1", MessageID: 2, NodeID: "out1", OrderingKey: "P1", LeaseToken: unblocked[0].LeaseToken, Status: livestore.StatusSent,
	})

	// Now test dead_letter_and_continue on P3: msg 5 fails terminally, msg 6 claims immediately without pause.
	commitQueued(5, "P3")
	commitQueued(6, "P3")
	p3First, err := live.ClaimReady(ctx, "f1", "out1", future, time.Minute, 4)
	if err != nil || len(p3First) != 1 || p3First[0].MessageID != 5 {
		t.Fatalf("expected P3 msg 5, got %+v (%v)", p3First, err)
	}
	_, err = live.RecordOutcome(ctx, livestore.OutcomeInput{
		FlowID: "f1", MessageID: 5, NodeID: "out1", OrderingKey: "P3", PoisonPolicy: flows.PoisonDeadLetterContinue,
		LeaseToken: p3First[0].LeaseToken, Status: livestore.StatusError, ErrorText: "dlq",
	})
	if err != nil {
		t.Fatal(err)
	}
	p3Next, err := live.ClaimReady(ctx, "f1", "out1", future, time.Minute, 4)
	if err != nil || len(p3Next) != 1 || p3Next[0].MessageID != 6 {
		t.Fatalf("expected P3 msg 6 immediately under dead_letter_and_continue, got %+v (%v)", p3Next, err)
	}
}
