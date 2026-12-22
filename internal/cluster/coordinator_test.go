// SPDX-License-Identifier: MPL-2.0

package cluster

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func openTestClusterStore(t *testing.T) *sqlite.Store {
	t.Helper()
	st, err := sqlite.Open(context.Background(), sqlite.Options{
		Path: filepath.Join(t.TempDir(), "cluster.db"),
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestAcquireRenewReleaseAndTakeoverFencingToken(t *testing.T) {
	ctx := context.Background()
	st := openTestClusterStore(t)
	clk := clock.NewFake(time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC))

	nodeA, err := New(Options{Store: st, NodeID: "node-a", LeaseTTL: 10 * time.Second, Clock: clk})
	if err != nil {
		t.Fatalf("New(nodeA): %v", err)
	}
	nodeB, err := New(Options{Store: st, NodeID: "node-b", LeaseTTL: 10 * time.Second, Clock: clk})
	if err != nil {
		t.Fatalf("New(nodeB): %v", err)
	}

	leaseA, ok, err := nodeA.AcquireLease(ctx, "poller:flow1:n1", 10*time.Second)
	if err != nil || !ok {
		t.Fatalf("nodeA AcquireLease = (%v, %v), want true", ok, err)
	}
	if leaseA.FencingToken != 1 {
		t.Fatalf("initial fencing token = %d, want 1", leaseA.FencingToken)
	}

	// Node B cannot acquire while Node A's lease is active.
	_, ok, err = nodeB.AcquireLease(ctx, "poller:flow1:n1", 10*time.Second)
	if err != nil || ok {
		t.Fatalf("nodeB AcquireLease while active = (%v, %v), want false", ok, err)
	}

	// Renewing keeps the same fencing token.
	renewed, ok, err := nodeA.RenewLease(ctx, "poller:flow1:n1", leaseA.FencingToken, 10*time.Second)
	if err != nil || !ok || renewed.FencingToken != 1 {
		t.Fatalf("nodeA RenewLease = (%+v, %v, %v), want token 1", renewed, ok, err)
	}

	// Advance past expiry -> Node B takes over with fencing_token = 2.
	clk.Advance(11 * time.Second)

	leaseB, ok, err := nodeB.AcquireLease(ctx, "poller:flow1:n1", 10*time.Second)
	if err != nil || !ok {
		t.Fatalf("nodeB takeover AcquireLease = (%v, %v), want true", ok, err)
	}
	if leaseB.FencingToken != 2 {
		t.Fatalf("takeover fencing token = %d, want 2", leaseB.FencingToken)
	}

	// Node A's old token fails both check and renewal.
	validA, err := nodeA.CheckFencingToken(ctx, "poller:flow1:n1", leaseA.FencingToken)
	if err != nil || validA {
		t.Fatalf("CheckFencingToken(stale) = (%v, %v), want false", validA, err)
	}
	if _, ok, _ := nodeA.RenewLease(ctx, "poller:flow1:n1", leaseA.FencingToken, 10*time.Second); ok {
		t.Fatal("stale nodeA RenewLease succeeded unexpectedly")
	}

	// Release by nodeB frees lease cleanly.
	if err := nodeB.ReleaseLease(ctx, "poller:flow1:n1", leaseB.FencingToken); err != nil {
		t.Fatalf("ReleaseLease: %v", err)
	}
	leaseA2, ok, err := nodeA.AcquireLease(ctx, "poller:flow1:n1", 10*time.Second)
	if err != nil || !ok || leaseA2.HolderID != "node-a" {
		t.Fatalf("AcquireLease after release = (%+v, %v, %v)", leaseA2, ok, err)
	}
}

func TestHeartbeatStatusAndEventBridge(t *testing.T) {
	ctx := context.Background()
	st := openTestClusterStore(t)
	clk := clock.NewFake(time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC))

	nodeA, _ := New(Options{Store: st, NodeID: "node-a", AdvertiseURL: "https://a:8443", Version: "1.0.0", LeaseTTL: 10 * time.Second, Clock: clk})
	nodeB, _ := New(Options{Store: st, NodeID: "node-b", AdvertiseURL: "https://b:8443", Version: "1.0.0", LeaseTTL: 10 * time.Second, Clock: clk})

	if err := nodeA.Heartbeat(ctx, "ready", `{"in_flight":2}`); err != nil {
		t.Fatalf("nodeA Heartbeat: %v", err)
	}
	clk.Advance(25 * time.Second)
	if err := nodeB.Heartbeat(ctx, "ready", `{"in_flight":5}`); err != nil {
		t.Fatalf("nodeB Heartbeat: %v", err)
	}

	status, err := nodeB.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if len(status.Nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(status.Nodes))
	}
	if !status.Nodes[0].Stale || status.Nodes[1].Stale {
		t.Fatalf("unexpected node staleness: %+v", status.Nodes)
	}

	// Cross-node event publishing skips self-events when polling.
	seq1, err := nodeA.PublishEvent(ctx, "flow", "flow_state", "f1", `{"status":"running"}`)
	if err != nil || seq1 <= 0 {
		t.Fatalf("PublishEvent(A): seq=%d err=%v", seq1, err)
	}
	seq2, err := nodeB.PublishEvent(ctx, "flow", "flow_state", "f2", `{"status":"stopped"}`)
	if err != nil || seq2 <= seq1 {
		t.Fatalf("PublishEvent(B): seq=%d err=%v", seq2, err)
	}

	evsForA, nextSeq, err := nodeA.PollEvents(ctx, 0, 10)
	if err != nil {
		t.Fatalf("PollEvents: %v", err)
	}
	if nextSeq != seq2 {
		t.Fatalf("nextSeq = %d, want %d", nextSeq, seq2)
	}
	if len(evsForA) != 1 || evsForA[0].OriginNodeID != "node-b" || evsForA[0].FlowID != "f2" {
		t.Fatalf("unexpected polled events for A: %+v", evsForA)
	}
}
