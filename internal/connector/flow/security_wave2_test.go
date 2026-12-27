// SPDX-License-Identifier: MPL-2.0

package flowconn

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestH17PolicyRaceAndMaxHandoffHops(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "flow.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	r, err := NewRouter(db, nil, TargetSubmitFunc(func(_ context.Context, _, _ string, _ []byte, _ map[string]string) (int64, error) {
		return 1, nil
	}), clock.Real())
	if err != nil {
		t.Fatal(err)
	}
	r.RegisterTarget("dst", []string{"*"})

	// Max hops exceeded
	longChain := make([]string, MaxHandoffHops)
	for i := range longChain {
		longChain[i] = fmt.Sprintf("f%d", i)
	}
	if _, err := r.Handoff(ctx, HandoffRequest{
		SourceFlowID: longChain[len(longChain)-1],
		TargetFlowID: "dst",
		Chain:        longChain,
		Payload:      []byte("x"),
	}); err == nil {
		t.Fatal("expected max_hops_exceeded error")
	}

	// Concurrent RegisterTarget + Handoff under -race
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				r.RegisterTarget("dst", []string{"*", fmt.Sprintf("src%d", id)})
			}
		}(i)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_, _ = r.Handoff(ctx, HandoffRequest{
					SourceFlowID: fmt.Sprintf("src%d", id),
					TargetFlowID: "dst",
					Payload:      []byte("ok"),
				})
			}
		}(i)
	}
	wg.Wait()
}
