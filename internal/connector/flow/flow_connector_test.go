// SPDX-License-Identifier: MPL-2.0

package flowconn

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func openFlowConnDB(t *testing.T) (*sqlite.Store, *blob.Store) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "flow.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			for _, id := range []string{"flow-a", "flow-b", "flow-c"} {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO flows(id, name, definition_json, definition_hash, created_at_ns, updated_at_ns) VALUES (?, ?, '{}', 'h', 1, 1)`,
					id, "Flow "+id,
				); err != nil {
					return err
				}
			}
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	blobs, err := blob.NewStore(blob.StoreOptions{RootDir: tmp, DB: db})
	if err != nil {
		t.Fatal(err)
	}
	return db, blobs
}

func TestHandoffAcceptFromCycleDedupAndBlobs(t *testing.T) {
	ctx := context.Background()
	db, blobs := openFlowConnDB(t)

	if _, err := NewRouter(nil, nil, TargetSubmitFunc(nil), nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected nil db error")
	}
	if _, err := NewRouter(db, nil, nil, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected nil submitter error")
	}

	var seq atomic.Int64
	var lastChain string
	router, err := NewRouter(db, blobs, TargetSubmitFunc(func(_ context.Context, targetFlow, targetNode string, payload []byte, meta map[string]string) (int64, error) {
		lastChain = meta["handoff_chain"]
		return seq.Add(1), nil
	}), nil)
	if err != nil {
		t.Fatal(err)
	}

	router.RegisterTarget("flow-b", []string{"flow-a"})

	ref, lease, err := blobs.Put(ctx, strings.NewReader("dicom attachment bytes"), blob.PutOptions{Type: "application/dicom"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Release(ctx) }()

	// Fail-closed accept_from when unauthorized source or unregistered target
	if _, err := router.Handoff(ctx, HandoffRequest{SourceFlowID: "flow-c", TargetFlowID: "flow-b"}); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected accept_denied from flow-c, got %v", err)
	}

	// Valid handoff preserves chain & blob ref
	res1, err := router.Handoff(ctx, HandoffRequest{
		SourceFlowID:   "flow-a",
		TargetFlowID:   "flow-b",
		TargetNodeID:   "in-1",
		IdempotencyKey: "msg-100",
		Payload:        []byte(`{"ok":true}`),
		BlobRefs:       []blob.Ref{ref},
	})
	if err != nil || res1.Deduplicated || res1.TargetMessageID != 1 || lastChain != "flow-a,flow-b" {
		t.Fatalf("Handoff 1 = (%+v, chain=%q, %v)", res1, lastChain, err)
	}

	// Verify blob was linked to target flow-b/1/0
	info, err := blobs.Stat(ctx, ref)
	if err != nil || info.RefCount < 2 {
		t.Fatalf("expected permanent blob ref linked to target message, got %+v %v", info, err)
	}

	// Duplicate idempotency key returns original target message ID without re-invoking submitter
	res2, err := router.Handoff(ctx, HandoffRequest{
		SourceFlowID:   "flow-a",
		TargetFlowID:   "flow-b",
		IdempotencyKey: "msg-100",
		Payload:        []byte(`{"ok":true}`),
	})
	if err != nil || !res2.Deduplicated || res2.TargetMessageID != 1 || seq.Load() != 1 {
		t.Fatalf("Handoff dedup = (%+v, seq=%d, %v)", res2, seq.Load(), err)
	}

	// Cycle detection (flow-a -> flow-b -> flow-a)
	router.RegisterTarget("flow-a", []string{"*"})
	if _, err := router.Handoff(ctx, HandoffRequest{
		SourceFlowID: "flow-b",
		TargetFlowID: "flow-a",
		Chain:        []string{"flow-a", "flow-b"},
	}); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected cycle detection conflict, got %v", err)
	}
}
