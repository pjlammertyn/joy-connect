// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"context"
	"io"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func BenchmarkParsePart10Streaming4MiB(b *testing.B) {
	ctx := context.Background()
	const streamBytes int64 = 4 << 20
	dir := b.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       dir + "/bench.db",
		Durability: sqlite.DurabilityNormal,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	blobs, err := blob.NewStore(blob.StoreOptions{
		RootDir: dir + "/blobs",
		DB:      db,
	})
	if err != nil {
		b.Fatal(err)
	}

	b.SetBytes(streamBytes)
	b.ReportAllocs()
	for b.Loop() {
		src := newPatternDICOMStream("MRN-BENCH", streamBytes, false)
		doc, refs, err := ParsePart10Streaming(ctx, src, blobs, Part10Options{InlineLimit: 64 * 1024})
		if err != nil || len(refs) != 1 {
			b.Fatalf("ParsePart10Streaming = (%v, %v)", refs, err)
		}
		if err := WritePart10Streaming(ctx, io.Discard, doc, blobs); err != nil {
			b.Fatalf("WritePart10Streaming = %v", err)
		}
	}
}
