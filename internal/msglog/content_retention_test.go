// SPDX-License-Identifier: MPL-2.0

package msglog

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestEnforceContentRetention_PurgesPayloadsPreservesMetadataAndGCsBlobs(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(dir, "cp.db")})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	t0 := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFake(t0)

	cat, err := NewCatalog(db, clk, filepath.Join(dir, "parquet"))
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	bl, err := blob.NewStore(blob.StoreOptions{RootDir: dir, DB: db, Clock: clk})
	if err != nil {
		t.Fatalf("blob.NewStore: %v", err)
	}

	codec := NewParquetCodec()
	comp, err := NewCompactor(cat, codec, codec, clk, nil)
	if err != nil {
		t.Fatalf("NewCompactor: %v", err)
	}
	comp.SetBlobStore(bl)

	schema := Schema{
		FlowID:  "flow-tier",
		Version: 1,
		Fields:  []FieldDef{{Name: "mrn", Type: FieldString, Indexed: true, Active: true}},
	}
	if _, err := cat.UpsertSchemaFields(ctx, "flow-tier", schema.Fields); err != nil {
		t.Fatalf("UpsertSchemaFields: %v", err)
	}

	// Link an external blob to (message, flow-tier/1/0) to verify unlink + GC reclamation.
	ref, _, err := bl.Put(ctx, bytes.NewReader([]byte("LARGE-HL7-PAYLOAD")), blob.PutOptions{})
	if err != nil {
		t.Fatalf("blob.Put: %v", err)
	}
	if err := bl.LinkOwner(ctx, "message", "flow-tier/1/0", []blob.Ref{ref}); err != nil {
		t.Fatalf("blob.LinkOwner: %v", err)
	}

	msgType := "ADT^A01"
	rows := []Row{
		{
			MessageID: 1, OriginalMessageID: 1, NodeSeq: 0, NodeID: "in", NodeKind: "input", NodeName: "MLLP In",
			TsNs: t0.UnixNano(), CompletedTsNs: t0.UnixNano() + int64(time.Millisecond),
			Status: "SENT", MessageType: &msgType, ServerID: "node-1",
			Payloads: [7][]byte{[]byte("MSH|^~\\&|ADT^A01|12345"), nil, []byte("transformed-body")},
			Meta:     map[string]Value{"mrn": {Type: FieldString, S: "MRN-999"}},
		},
	}

	pending, err := codec.WriteFile(ctx, schema, rows, WriteOptions{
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
	if err := cat.ReplaceFilesAndDeleteObsolete(ctx, "flow-tier", &pending.Info, nil); err != nil {
		t.Fatalf("catalog insert: %v", err)
	}

	// Advance 10 days -> past content retention (7d), before full retention (30d).
	clk.Advance(10 * 24 * time.Hour)

	res, err := comp.EnforceTwoTierRetention(ctx, "flow-tier", 7*24*time.Hour, 30*24*time.Hour, nil)
	if err != nil {
		t.Fatalf("EnforceTwoTierRetention: %v", err)
	}
	if res.ContentPurgedFiles != 1 || res.RowsScrubbed != 1 || res.DeletedFiles != 0 || res.BlobsReclaimed != 1 {
		t.Fatalf("unexpected retention result: %+v", res)
	}

	active, err := cat.ListActiveFiles(ctx, "flow-tier")
	if err != nil || len(active) != 1 {
		t.Fatalf("ListActiveFiles = (%d, %v), want 1", len(active), err)
	}
	fi := active[0]
	if !fi.ContentPurged || fi.ContentPurgedAt == 0 {
		t.Fatalf("expected content_purged=true and content_purged_at>0, got %+v", fi)
	}
	if len(fi.Trigrams) != 0 {
		t.Fatalf("expected trigram indexes cleared after content purge, got %+v", fi.Trigrams)
	}

	fh, err := codec.Open(fi.AbsPath)
	if err != nil {
		t.Fatalf("Open rewritten parquet: %v", err)
	}
	defer func() { _ = fh.Close() }()
	readRows, err := fh.ReadAllRows(ctx, fh.RowGroups()[0].Index, nil)
	if err != nil || len(readRows) != 1 {
		t.Fatalf("ReadAllRows = (%d, %v)", len(readRows), err)
	}
	if readRows[0].Meta["mrn"].S != "MRN-999" || readRows[0].Status != "SENT" {
		t.Fatalf("expected metadata & status preserved, got %+v", readRows[0])
	}
	for i, p := range readRows[0].Payloads {
		if len(p) != 0 {
			t.Fatalf("expected payload stage %d nulled, got %q", i, string(p))
		}
	}

	// Running content retention again is idempotent (0 files purged).
	res2, err := comp.EnforceContentRetention(ctx, "flow-tier", 7*24*time.Hour, nil)
	if err != nil || res2.PurgedFiles != 0 {
		t.Fatalf("second EnforceContentRetention = (%+v, %v), want 0", res2, err)
	}

	// Advance past 30 days -> full metadata deletion removes the file.
	clk.Advance(25 * 24 * time.Hour)
	res3, err := comp.EnforceTwoTierRetention(ctx, "flow-tier", 7*24*time.Hour, 30*24*time.Hour, nil)
	if err != nil || res3.DeletedFiles != 1 {
		t.Fatalf("tier-2 deletion = (%+v, %v), want DeletedFiles=1", res3, err)
	}
}
