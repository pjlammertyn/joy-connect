// SPDX-License-Identifier: MPL-2.0

package cluster

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestSecurityClusterEventMetadataAndPrivateEventRefusal(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{
		Path:  filepath.Join(t.TempDir(), "cluster-sec.db"),
		Clock: clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	nodeA, err := New(Options{Store: st, NodeID: "node-a", LeaseTTL: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := New(Options{Store: st, NodeID: "node-b", LeaseTTL: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	// Owner-scoped private events must be refused.
	if _, err := nodeA.PublishEventWithMeta(ctx, ClusterEvent{
		Topic:            "debug:s1",
		EventType:        "paused",
		FlowID:           "f1",
		OwnerPrincipalID: "user-1",
		PayloadJSON:      `{"phi":"secret"}`,
	}); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected private event refused, got %v", err)
	}

	// Non-private events persist and restore full authz metadata.
	if _, err := nodeA.PublishEventWithMeta(ctx, ClusterEvent{
		Topic:        "flows",
		EventType:    "flow.updated",
		FlowID:       "f1",
		RequiredPerm: "flow:read",
		ResourceKind: "flow",
		FlowTagsJSON: `["hl7","adt"]`,
		FlowGroup:    "clinical",
		PayloadJSON:  `{"revision":2}`,
	}); err != nil {
		t.Fatal(err)
	}
	evs, _, err := nodeB.PollEvents(ctx, 0, 10)
	if err != nil || len(evs) != 1 {
		t.Fatalf("PollEvents = (%+v, %v)", evs, err)
	}
	ev := evs[0]
	if ev.RequiredPerm != "flow:read" || ev.ResourceKind != "flow" || ev.FlowTagsJSON != `["hl7","adt"]` || ev.FlowGroup != "clinical" {
		t.Fatalf("authz metadata not preserved: %+v", ev)
	}
}
