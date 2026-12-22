// SPDX-License-Identifier: MPL-2.0

package search

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/msglog"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func setupSearchBench(b *testing.B, numFiles, rowsPerFile int) (*Searcher, int64, string, string, time.Time) {
	b.Helper()
	ctx := context.Background()
	baseTs := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(baseTs)
	tmp := b.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "search_bench.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = db.Close() })

	dataDir := filepath.Join(tmp, "parquet")
	cat, err := msglog.NewCatalog(db, clk, dataDir)
	if err != nil {
		b.Fatal(err)
	}
	schema, err := cat.UpsertSchemaFields(ctx, "bench", []msglog.FieldDef{
		{Name: "mrn", Type: msglog.FieldString, Indexed: true, Active: true},
	})
	if err != nil {
		b.Fatal(err)
	}

	codec := msglog.NewParquetCodec()
	needleFile := numFiles / 2
	needleMRN := fmt.Sprintf("MRN-NEEDLE-%04d", needleFile)
	needleToken := fmt.Sprintf("TOK_NEEDLE_%04d", needleFile)
	needleTime := baseTs.Add(time.Duration(needleFile) * 6 * time.Hour)

	msgID := int64(1)
	mt := "ADT^A01"
	for f := 0; f < numFiles; f++ {
		fts := baseTs.Add(time.Duration(f) * 6 * time.Hour)
		rows := make([]msglog.Row, rowsPerFile)
		for r := 0; r < rowsPerFile; r++ {
			mrn := fmt.Sprintf("MRN-%04d-%04d", f, r)
			tok := fmt.Sprintf("TOK_%04d_%04d", f, r)
			if f == needleFile && r == 0 {
				mrn = needleMRN
				tok = needleToken
			}
			var p [7][]byte
			p[msglog.StageIdxRaw] = []byte(fmt.Sprintf("MSH|^~\\&|H|F|J|P|2026||ADT^A01|%d|P|2.5.1\rPID|1||%s\rNTE|1||%s\r", msgID, mrn, tok))
			tsNs := fts.Add(time.Duration(r) * time.Millisecond).UnixNano()
			rows[r] = msglog.Row{
				MessageID:     msgID,
				NodeSeq:       1,
				NodeID:        "out-1",
				NodeKind:      "output",
				NodeName:      "Out",
				TsNs:          tsNs,
				CompletedTsNs: tsNs + 100,
				Status:        "SENT",
				MessageType:   &mt,
				ServerID:      "srv-1",
				Payloads:      p,
				Meta:          map[string]msglog.Value{"mrn": {Type: msglog.FieldString, S: mrn}},
			}
			msgID++
		}
		pf, err := codec.WriteFile(ctx, schema, rows, msglog.WriteOptions{
			DataDir:       dataDir,
			TrigramStages: []string{"raw"},
			Clock:         clk,
		})
		if err != nil {
			b.Fatal(err)
		}
		if err := pf.Commit(); err != nil {
			b.Fatal(err)
		}
		if err := cat.RegisterFileAndDeleteLive(ctx, pf.Info, nil); err != nil {
			b.Fatal(err)
		}
	}
	s, err := NewSearcher(db, cat, codec, nil)
	if err != nil {
		b.Fatal(err)
	}
	return s, int64(numFiles), needleMRN, needleToken, needleTime
}

func BenchmarkSearcherMetadataPruned(b *testing.B) {
	ctx := context.Background()
	s, _, needleMRN, _, _ := setupSearchBench(b, 50, 20)
	q := Query{
		FlowID: "bench",
		Preds:  []Pred{{Field: "mrn", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: needleMRN}}}},
		Limit:  10,
	}

	var prunePct float64
	b.ReportAllocs()
	for b.Loop() {
		res, err := s.Search(ctx, q)
		if err != nil || len(res.Rows) != 1 {
			b.Fatalf("Search = (%v, %v)", res, err)
		}
		if res.Stats.FilesConsidered > 0 {
			prunePct = 100.0 * float64(res.Stats.FilesConsidered-res.Stats.FilesOpened) / float64(res.Stats.FilesConsidered)
		}
	}
	b.ReportMetric(prunePct, "prune%")
}

func BenchmarkSearcherTrigram24h(b *testing.B) {
	ctx := context.Background()
	s, _, _, needleTok, needleTs := setupSearchBench(b, 50, 20)
	q := Query{
		FlowID:  "bench",
		From:    needleTs.Add(-1 * time.Hour).UnixNano(),
		To:      needleTs.Add(23 * time.Hour).UnixNano(),
		Payload: &PayloadPred{Stage: "raw", Contains: needleTok},
		Limit:   10,
	}

	var prunePct float64
	b.ReportAllocs()
	for b.Loop() {
		res, err := s.Search(ctx, q)
		if err != nil || len(res.Rows) != 1 {
			b.Fatalf("Search = (%v, %v)", res, err)
		}
		if res.Stats.FilesConsidered > 0 {
			prunePct = 100.0 * float64(res.Stats.FilesConsidered-res.Stats.FilesOpened) / float64(res.Stats.FilesConsidered)
		}
	}
	b.ReportMetric(prunePct, "prune%")
}
