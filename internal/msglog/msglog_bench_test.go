// SPDX-License-Identifier: MPL-2.0

package msglog

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
)

func BenchmarkParquetWriteZstd(b *testing.B) {
	ctx := context.Background()
	baseTs := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	clk := clock.NewFake(baseTs)
	codec := NewParquetCodec()
	schema := Schema{
		FlowID:  "bench-flow",
		Version: 1,
		Fields: []FieldDef{
			{Name: "mrn", Type: FieldString, Indexed: true, Active: true},
			{Name: "ward", Type: FieldString, Indexed: true, Active: true},
		},
	}

	const batchRows = 200
	rows := make([]Row, batchRows)
	rawSample := []byte("MSH|^~\\&|HIS_APP|METRO_HOSP|JOY_CONNECT|PROD|20261213100000||ADT^A01|CTRL10001|P|2.5.1\rPID|1||MRN998877||Doe^Jane||19850412|F|||123 Main St^^Springfield^IL^62701\rPV1|1|I|WARD3B^301^A||||123456^Smith^Robert\rOBX|1|ST|NOTE||Routine vitals stable and unremarkable clinical note payload text for compression benchmarking||||||F\r")
	var rawTotal int64
	msgType := "ADT^A01"
	for i := 0; i < batchRows; i++ {
		ts := baseTs.Add(time.Duration(i) * time.Millisecond).UnixNano()
		var p [7][]byte
		p[StageIdxRaw] = rawSample
		rawTotal += int64(len(rawSample))
		rows[i] = Row{
			MessageID:     int64(i + 1),
			NodeSeq:       1,
			NodeID:        "dest-1",
			NodeKind:      "output",
			NodeName:      "HL7 Out",
			TsNs:          ts,
			CompletedTsNs: ts + 500,
			Status:        "SENT",
			MessageType:   &msgType,
			ServerID:      "srv-1",
			Payloads:      p,
			Meta: map[string]Value{
				"mrn":  {Type: FieldString, S: fmt.Sprintf("MRN-%06d", i)},
				"ward": {Type: FieldString, S: fmt.Sprintf("WARD-%02d", i%8)},
			},
		}
	}

	dataDir := b.TempDir()
	var lastRatio float64
	b.ReportAllocs()
	for b.Loop() {
		pf, err := codec.WriteFile(ctx, schema, rows, WriteOptions{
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
		lastRatio = float64(rawTotal) / float64(pf.Info.SizeBytes)
	}
	b.ReportMetric(lastRatio, "ratio")
}

func BenchmarkBloomMightContain(b *testing.B) {
	m, k, ok := SizeBloom(2000, 0.01, DefaultMaxBloomBytes)
	if !ok {
		b.Fatal("SizeBloom failed")
	}
	bl := NewBloom(m, k)
	for i := 0; i < 2000; i++ {
		bl.Add([]byte(fmt.Sprintf("MRN-%06d", i)))
	}
	probe := []byte("MRN-001024")
	b.ReportAllocs()
	for b.Loop() {
		if !bl.MightContain(probe) {
			b.Fatal("expected hit")
		}
	}
}
