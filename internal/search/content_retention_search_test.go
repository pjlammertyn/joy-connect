// SPDX-License-Identifier: MPL-2.0

package search

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/msglog"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestSearchContentPurgedFiles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(dir, "cp.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	t0 := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(t0)

	cat, err := msglog.NewCatalog(db, clk, filepath.Join(dir, "parquet"))
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	codec := msglog.NewParquetCodec()
	comp, err := msglog.NewCompactor(cat, codec, codec, clk, nil)
	if err != nil {
		t.Fatalf("NewCompactor: %v", err)
	}
	srch, err := NewSearcher(db, cat, codec, nil)
	if err != nil {
		t.Fatalf("NewSearcher: %v", err)
	}

	schema := msglog.Schema{
		FlowID:  "flow-search-tier",
		Version: 1,
		Fields:  []msglog.FieldDef{{Name: "mrn", Type: msglog.FieldString, Indexed: true, Active: true}},
	}
	if _, err := cat.UpsertSchemaFields(ctx, "flow-search-tier", schema.Fields); err != nil {
		t.Fatalf("UpsertSchemaFields: %v", err)
	}

	msgType := "ADT^A01"
	rows := []msglog.Row{
		{
			MessageID: 1, OriginalMessageID: 1, NodeSeq: 0, NodeID: "in", NodeKind: "input", NodeName: "MLLP In",
			TsNs: t0.UnixNano(), CompletedTsNs: t0.UnixNano() + int64(time.Millisecond),
			Status: "SENT", MessageType: &msgType, ServerID: "node-1",
			Payloads: [7][]byte{[]byte("MSH|^~\\&|ADT^A01|FINDME")},
			Meta:     map[string]msglog.Value{"mrn": {Type: msglog.FieldString, S: "MRN-777"}},
		},
	}

	pending, err := codec.WriteFile(ctx, schema, rows, msglog.WriteOptions{
		DataDir:       cat.DataDir(),
		TrigramStages: []string{"raw"},
		Clock:         clk,
	})
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := pending.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := cat.ReplaceFilesAndDeleteObsolete(ctx, "flow-search-tier", &pending.Info, nil); err != nil {
		t.Fatalf("catalog insert: %v", err)
	}

	clk.Advance(10 * 24 * time.Hour)
	if _, err := comp.EnforceContentRetention(ctx, "flow-search-tier", 7*24*time.Hour, nil); err != nil {
		t.Fatalf("EnforceContentRetention: %v", err)
	}

	// Metadata query still hits the preserved metadata row.
	metaRes, err := srch.Search(ctx, Query{
		FlowID: "flow-search-tier",
		Preds:  []Pred{{Field: "mrn", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: "MRN-777"}}}},
	})
	if err != nil {
		t.Fatalf("Search(meta): %v", err)
	}
	if len(metaRes.Rows) != 1 || metaRes.Stats.FilesOpened != 1 {
		t.Fatalf("Search(meta) = (rows=%d opened=%d), want (1, 1)", len(metaRes.Rows), metaRes.Stats.FilesOpened)
	}

	// Payload query prunes the content-purged file without opening it.
	payRes, err := srch.Search(ctx, Query{
		FlowID:  "flow-search-tier",
		Payload: &PayloadPred{Stage: "raw", Contains: "FINDME"},
	})
	if err != nil {
		t.Fatalf("Search(payload): %v", err)
	}
	if len(payRes.Rows) != 0 || payRes.Stats.FilesOpened != 0 || payRes.Stats.FilesPrunedTrigram != 1 {
		t.Fatalf("Search(payload) = (rows=%d stats=%+v), want 0 rows, 0 opened, 1 pruned", len(payRes.Rows), payRes.Stats)
	}
}
