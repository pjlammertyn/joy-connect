// SPDX-License-Identifier: MPL-2.0

package search

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestSearcherLivePushdownAndPayloadBudget(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "search.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	ls, err := livestore.New(db, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := int64(1); i <= 5; i++ {
		mt := "ADT^A01"
		if i%2 == 0 {
			mt = "ORU^R01"
		}
		if err := ls.RecordReceiptT1(ctx, livestore.ReceiptInput{
			FlowID:       "f1",
			MessageID:    i,
			SourceNodeID: "in",
			ReceivedAtNs: i * 1000,
			MessageType:  mt,
			InboundType:  "hl7v2",
			RawPayload:   []byte(strings.Repeat("X", 200)),
			Preset:       flows.PresetDevelopment,
		}); err != nil {
			t.Fatal(err)
		}
	}

	s, err := NewSearcher(db, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Filter pushdown on live store
	res, err := s.Search(ctx, Query{
		FlowID:      "f1",
		From:        2000,
		To:          5000,
		Status:      []string{"received"},
		Connector:   []string{"in"},
		MessageType: []string{"ORU^R01"},
	})
	if err != nil {
		t.Fatalf("Search pushdown: %v", err)
	}
	if len(res.Rows) != 2 || res.Rows[0].MessageID != 4 || res.Rows[1].MessageID != 2 {
		t.Fatalf("unexpected pushdown rows: %+v", res.Rows)
	}

	// Budget.MaxPayloadBytes enforced inside queryLive loop
	resBud, err := s.Search(ctx, Query{
		FlowID:  "f1",
		Project: []string{"raw"},
		Budget:  Budget{MaxPayloadBytes: 250},
	})
	if err != nil {
		t.Fatalf("Search budget: %v", err)
	}
	if !resBud.Truncated {
		t.Fatalf("expected Truncated=true when MaxPayloadBytes exceeded in queryLive, stats=%+v", resBud.Stats)
	}
	if len(resBud.Rows) >= 5 {
		t.Fatalf("expected fewer than 5 rows returned under tight payload budget, got %d", len(resBud.Rows))
	}

	// Canceled ctx returns truncated without failing
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	resC, err := s.Search(cctx, Query{FlowID: "f1"})
	if err != nil || !resC.Truncated {
		t.Fatalf("expected truncated result on canceled ctx, got (%+v, %v)", resC, err)
	}
}
