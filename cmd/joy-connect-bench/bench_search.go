// SPDX-License-Identifier: MPL-2.0

package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/msglog"
	"github.com/pjlammertyn/joy-connect/internal/search"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type searchBenchOptions struct {
	Files                 int
	RowsPerFile           int
	SyntheticCatalogFiles int
	Queries               int
	Quick                 bool
}

func defaultSearchOptions(quick bool) searchBenchOptions {
	if quick {
		return searchBenchOptions{
			Files:                 110,
			RowsPerFile:           150,
			SyntheticCatalogFiles: 0,
			Queries:               20,
			Quick:                 true,
		}
	}
	return searchBenchOptions{
		Files:                 200,
		RowsPerFile:           500,
		SyntheticCatalogFiles: 50000, // 50,000 * 2,000 = 100M logical rows in SQLite catalog
		Queries:               50,
		Quick:                 false,
	}
}

func runSearchCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	fs.SetOutput(stderr)
	quick := fs.Bool("quick", false, "Use compact CI-friendly corpus size")
	asJSON := fs.Bool("json", false, "Emit JSON report")
	checkTargets := fs.Bool("check-targets", false, "Exit non-zero if §14 search/compression targets fail")
	files := fs.Int("files", 0, "Number of real Parquet zstd files to write")
	rowsPerFile := fs.Int("rows-per-file", 0, "Rows per real Parquet file")
	synthFiles := fs.Int("synthetic-catalog-files", -1, "Additional synthetic catalog entries (e.g. 50000 = 100M logical msgs)")
	queries := fs.Int("queries", 0, "Queries per benchmark category")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	opts := defaultSearchOptions(*quick)
	if *files > 0 {
		opts.Files = *files
	}
	if *rowsPerFile > 0 {
		opts.RowsPerFile = *rowsPerFile
	}
	if *synthFiles >= 0 {
		opts.SyntheticCatalogFiles = *synthFiles
	}
	if *queries > 0 {
		opts.Queries = *queries
	}

	rep, targets, err := runSearchBench(ctx, opts)
	if err != nil {
		fmt.Fprintf(stderr, "search benchmark failed: %v\n", err)
		return 1
	}
	allPass := true
	for _, t := range targets {
		if !t.Pass {
			allPass = false
		}
	}
	return emitReport(stdout, stderr, BenchReport{
		Suite:     "search",
		Quick:     opts.Quick,
		Search:    &rep,
		Targets:   targets,
		AllPassed: allPass,
	}, *asJSON, *checkTargets)
}

func runSearchBench(ctx context.Context, opts searchBenchOptions) (SearchReport, []TargetResult, error) {
	if opts.Files < 2 {
		opts.Files = 110
	}
	if opts.RowsPerFile <= 0 {
		opts.RowsPerFile = 50
	}
	if opts.Queries <= 0 {
		opts.Queries = 20
	}

	tmpDir, err := os.MkdirTemp("", "joy-bench-search-*")
	if err != nil {
		return SearchReport{}, nil, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	baseTime := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	clk := clock.NewFake(baseTime)
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmpDir, "search_bench.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		return SearchReport{}, nil, err
	}
	defer func() { _ = db.Close() }()

	dataDir := filepath.Join(tmpDir, "parquet")
	cat, err := msglog.NewCatalog(db, clk, dataDir)
	if err != nil {
		return SearchReport{}, nil, err
	}
	schema, err := cat.UpsertSchemaFields(ctx, "bench-flow", []msglog.FieldDef{
		{Name: "mrn", Type: msglog.FieldString, Indexed: true, Active: true},
		{Name: "facility", Type: msglog.FieldString, Indexed: true, Active: true},
		{Name: "seq_num", Type: msglog.FieldInt, Indexed: true, Active: true},
	})
	if err != nil {
		return SearchReport{}, nil, err
	}

	codec := msglog.NewParquetCodec()
	var totalRawBytes, totalParquetBytes int64
	padOBX := buildOBXPad(1450)
	msgSeq := int64(1)
	needleFileIdx := opts.Files / 2
	needleMRN := fmt.Sprintf("MRN-NEEDLE-%05d", needleFileIdx)
	needleToken := fmt.Sprintf("NEEDLE_TRIGRAM_%05d", needleFileIdx)
	needleStart := baseTime.Add(time.Duration(needleFileIdx) * 6 * time.Hour)

	for fIdx := 0; fIdx < opts.Files; fIdx++ {
		fileTs := baseTime.Add(time.Duration(fIdx) * 6 * time.Hour)
		rows := make([]msglog.Row, opts.RowsPerFile)
		for rIdx := 0; rIdx < opts.RowsPerFile; rIdx++ {
			ctrl := fmt.Sprintf("F%04dR%04d", fIdx, rIdx)
			mrn := fmt.Sprintf("MRN-%05d-%05d", fIdx, rIdx)
			tok := fmt.Sprintf("TOKEN_%05d_%05d", fIdx, rIdx)
			if fIdx == needleFileIdx && rIdx == 0 {
				mrn = needleMRN
				tok = needleToken
			}
			raw := buildSearchHL7(ctrl, mrn, tok, padOBX)
			totalRawBytes += int64(len(raw))
			msgType := "ADT^A01"
			tsNs := fileTs.Add(time.Duration(rIdx) * time.Millisecond).UnixNano()
			var payloads [7][]byte
			payloads[msglog.StageIdxRaw] = raw
			rows[rIdx] = msglog.Row{
				MessageID:     msgSeq,
				NodeSeq:       1,
				NodeID:        "dest-1",
				NodeKind:      "output",
				NodeName:      "HL7 Out",
				TsNs:          tsNs,
				CompletedTsNs: tsNs + 1000,
				Status:        "SENT",
				MessageType:   &msgType,
				ServerID:      "srv-1",
				Payloads:      payloads,
				Meta: map[string]msglog.Value{
					"mrn":      {Type: msglog.FieldString, S: mrn},
					"facility": {Type: msglog.FieldString, S: fmt.Sprintf("FAC-%02d", fIdx%10)},
					"seq_num":  {Type: msglog.FieldInt, I: msgSeq},
				},
			}
			msgSeq++
		}

		pf, wErr := codec.WriteFile(ctx, schema, rows, msglog.WriteOptions{
			DataDir:       dataDir,
			TrigramStages: []string{"raw"},
			Clock:         clk,
		})
		if wErr != nil {
			return SearchReport{}, nil, wErr
		}
		if cErr := pf.Commit(); cErr != nil {
			return SearchReport{}, nil, cErr
		}
		totalParquetBytes += pf.Info.SizeBytes
		if rErr := cat.RegisterFileAndDeleteLive(ctx, pf.Info, nil); rErr != nil {
			return SearchReport{}, nil, rErr
		}
	}

	if opts.SyntheticCatalogFiles > 0 {
		if sErr := seedSyntheticCatalog(ctx, db, "bench-flow", baseTime, opts.Files, opts.SyntheticCatalogFiles); sErr != nil {
			return SearchReport{}, nil, sErr
		}
	}

	searcher, err := search.NewSearcher(db, cat, codec, nil)
	if err != nil {
		return SearchReport{}, nil, err
	}

	// 1. Metadata exact search + Bloom pruning across catalog files.
	metaDurations := make([]time.Duration, opts.Queries)
	var metaConsidered, metaOpened int64
	for i := 0; i < opts.Queries; i++ {
		t0 := time.Now()
		res, sErr := searcher.Search(ctx, search.Query{
			FlowID: "bench-flow",
			Preds: []search.Pred{
				{Field: "mrn", Op: search.OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: needleMRN}}},
			},
			Limit: 10,
		})
		metaDurations[i] = time.Since(t0)
		if sErr != nil {
			return SearchReport{}, nil, sErr
		}
		if len(res.Rows) == 0 {
			return SearchReport{}, nil, fmt.Errorf("metadata needle query %d returned 0 hits", i)
		}
		metaConsidered += int64(res.Stats.FilesConsidered)
		metaOpened += int64(res.Stats.FilesOpened)
	}

	// 2. 24-hour window payload trigram substring search + late materialization.
	trigDurations := make([]time.Duration, opts.Queries)
	var trigConsidered, trigOpened int64
	winFrom := needleStart.Add(-1 * time.Hour).UnixNano()
	winTo := needleStart.Add(23 * time.Hour).UnixNano()
	for i := 0; i < opts.Queries; i++ {
		t0 := time.Now()
		res, sErr := searcher.Search(ctx, search.Query{
			FlowID: "bench-flow",
			From:   winFrom,
			To:     winTo,
			Payload: &search.PayloadPred{
				Stage:    "raw",
				Contains: needleToken,
			},
			Limit: 10,
		})
		trigDurations[i] = time.Since(t0)
		if sErr != nil {
			return SearchReport{}, nil, sErr
		}
		if len(res.Rows) == 0 {
			return SearchReport{}, nil, fmt.Errorf("trigram needle query %d returned 0 hits", i)
		}
		trigConsidered += int64(res.Stats.FilesConsidered)
		trigOpened += int64(res.Stats.FilesOpened)
	}

	metaStats := computeLatencyStats(metaDurations)
	trigStats := computeLatencyStats(trigDurations)
	compRatio := float64(totalRawBytes) / float64(totalParquetBytes)
	metaPrune := 0.0
	if metaConsidered > 0 {
		metaPrune = 100.0 * float64(metaConsidered-metaOpened) / float64(metaConsidered)
	}
	trigPrune := 0.0
	if trigConsidered > 0 {
		trigPrune = 100.0 * float64(trigConsidered-trigOpened) / float64(trigConsidered)
	}

	realRows := opts.Files * opts.RowsPerFile
	logicalMsgs := int64(realRows) + int64(opts.SyntheticCatalogFiles)*2000

	rep := SearchReport{
		RealFiles:             opts.Files,
		RealRows:              realRows,
		SyntheticCatalogFiles: opts.SyntheticCatalogFiles,
		LogicalMessages:       logicalMsgs,
		RawBytes:              totalRawBytes,
		ParquetBytes:          totalParquetBytes,
		CompressionRatio:      round3(compRatio),
		MetaQueries:           opts.Queries,
		MetaPrunePct:          round3(metaPrune),
		MetaLatency:           metaStats,
		TrigramQueries:        opts.Queries,
		TrigramPrunePct:       round3(trigPrune),
		TrigramLatency:        trigStats,
	}
	targets := []TargetResult{
		{
			Name:   "parquet_zstd_ratio",
			Actual: fmt.Sprintf("%.2fx", rep.CompressionRatio),
			Target: ">= 5.00x",
			Pass:   rep.CompressionRatio >= 5.0,
		},
		{
			Name:   "search_bloom_prune",
			Actual: fmt.Sprintf("%.2f%%", rep.MetaPrunePct),
			Target: ">= 99.00%",
			Pass:   rep.MetaPrunePct >= 99.0,
		},
		{
			Name:   "search_meta_p95",
			Actual: fmt.Sprintf("%.3f ms", metaStats.P95Ms),
			Target: "< 500.000 ms",
			Pass:   metaStats.P95Ms < 500.0,
		},
		{
			Name:   "search_trigram_p95",
			Actual: fmt.Sprintf("%.3f ms", trigStats.P95Ms),
			Target: "< 2000.000 ms",
			Pass:   trigStats.P95Ms < 2000.0,
		},
	}
	return rep, targets, nil
}

// seedSyntheticCatalog adds synthetic historical partitions outside the query time window & MRN Bloom
// so search pruning can be measured cleanly up to 100M logical messages (50,000 files * 2,000 msgs).
func seedSyntheticCatalog(ctx context.Context, db *sqlite.Store, flowID string, realStart time.Time, startFileIdx, count int) error {
	histBase := realStart.Add(-365 * 24 * time.Hour)
	bl := msglog.NewBloom(256, 4)
	bl.Add([]byte("MRN-HIST-SYNTH"))
	blBytes := bl.MarshalBinary()

	const batchSize = 2000
	for off := 0; off < count; off += batchSize {
		end := off + batchSize
		if end > count {
			end = count
		}
		err := db.Submit(ctx, sqlite.Unit{
			Flow: flowID,
			Prio: sqlite.PrioLow,
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				stmtFile, err := tx.PrepareContext(ctx, `
					INSERT INTO parquet_files(
						file_id, flow_id, file_path, schema_version,
						min_ts, max_ts, max_completed_ts, row_count, message_count,
						min_message_id, max_message_id, file_size_bytes, status_mask, has_errors, enc_key_id,
						state, created_at, format_version
					) VALUES(?, ?, ?, 3, ?, ?, ?, 2000, 2000, ?, ?, 65536, 8, 0, 0, 'active', ?, 1)`)
				if err != nil {
					return err
				}
				defer stmtFile.Close()

				stmtField, err := tx.PrepareContext(ctx, `
					INSERT INTO parquet_file_fields(
						file_id, field_name, null_count, distinct_est,
						min_s, max_s, bloom, bloom_k, bloom_bits
					) VALUES(?, 'mrn', 0, 2000, ?, ?, ?, 4, 256)`)
				if err != nil {
					return err
				}
				defer stmtField.Close()

				for i := off; i < end; i++ {
					fid := fmt.Sprintf("synth-%06d", startFileIdx+i)
					fPath := fmt.Sprintf("flow_id=%s/date=2025-12-01/part-%s.parquet", flowID, fid)
					minTs := histBase.Add(time.Duration(i) * time.Minute).UnixNano()
					maxTs := minTs + int64(30*time.Second)
					minID := int64(1_000_000) + int64(i)*2000
					maxID := minID + 1999
					if _, err := stmtFile.ExecContext(ctx, fid, flowID, fPath, minTs, maxTs, maxTs, minID, maxID, maxTs); err != nil {
						return err
					}
					if _, err := stmtField.ExecContext(ctx, fid, []byte("HIST-0000"), []byte("HIST-9999"), blBytes); err != nil {
						return err
					}
				}
				return nil
			},
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func buildSearchHL7(ctrl, mrn, token, padOBX string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "MSH|^~\\&|HIS_APP|METRO_HOSP|JOY_CONNECT|PROD|20261213100000||ADT^A01|%s|P|2.5.1\r", ctrl)
	fmt.Fprintf(&b, "EVN|A01|20261213100000\r")
	fmt.Fprintf(&b, "PID|1||%s^^^HOSP^MR||Doe^Jane||19850412|F|||100 Main St^^Boston^MA^02115\r", mrn)
	fmt.Fprintf(&b, "PV1|1|I|WARD3B^301^A||||123456^Smith^Robert^Dr|||MED\r")
	fmt.Fprintf(&b, "NTE|1||%s\r", token)
	if padOBX != "" {
		b.WriteString(padOBX)
	}
	return []byte(b.String())
}
