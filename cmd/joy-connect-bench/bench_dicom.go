// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type dicomBenchOptions struct {
	SizeMB    int
	MaxHeapMB int
	Encrypt   bool
	RoundTrip bool
	Quick     bool
}

func defaultDICOMOptions(quick bool) dicomBenchOptions {
	if quick {
		return dicomBenchOptions{SizeMB: 32, MaxHeapMB: 64, Encrypt: false, RoundTrip: true, Quick: true}
	}
	return dicomBenchOptions{SizeMB: 256, MaxHeapMB: 64, Encrypt: false, RoundTrip: true, Quick: false}
}

func runDICOMCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dicom-stream", flag.ContinueOnError)
	fs.SetOutput(stderr)
	quick := fs.Bool("quick", false, "Use compact 32 MiB stream")
	asJSON := fs.Bool("json", false, "Emit JSON report")
	checkTargets := fs.Bool("check-targets", false, "Exit non-zero if heap delta exceeds max-heap-mb")
	sizeMB := fs.Int("size-mb", 0, "DICOM PixelData stream size in MiB (e.g. 4096 for 4 GiB)")
	maxHeapMB := fs.Int("max-heap-mb", 64, "Maximum allowed HeapInuse delta in MiB")
	encrypt := fs.Bool("encrypt", false, "Enable AES-256-GCM chunked blob encryption")
	roundTrip := fs.Bool("roundtrip", true, "Verify full WritePart10Streaming round-trip")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	opts := defaultDICOMOptions(*quick)
	if *sizeMB > 0 {
		opts.SizeMB = *sizeMB
	}
	if *maxHeapMB > 0 {
		opts.MaxHeapMB = *maxHeapMB
	}
	opts.Encrypt = *encrypt
	opts.RoundTrip = *roundTrip

	rep, targets, err := runDICOMBench(ctx, opts)
	if err != nil {
		fmt.Fprintf(stderr, "dicom-stream benchmark failed: %v\n", err)
		return 1
	}
	allPass := true
	for _, t := range targets {
		if !t.Pass {
			allPass = false
		}
	}
	return emitReport(stdout, stderr, BenchReport{
		Suite:       "dicom-stream",
		Quick:       opts.Quick,
		DICOMStream: &rep,
		Targets:     targets,
		AllPassed:   allPass,
	}, *asJSON, *checkTargets)
}

func runDICOMBench(ctx context.Context, opts dicomBenchOptions) (DICOMStreamReport, []TargetResult, error) {
	if opts.SizeMB <= 0 {
		opts.SizeMB = 32
	}
	if opts.MaxHeapMB <= 0 {
		opts.MaxHeapMB = 64
	}
	pixelBytes := int64(opts.SizeMB) << 20

	tmpDir, err := os.MkdirTemp("", "joy-bench-dicom-*")
	if err != nil {
		return DICOMStreamReport{}, nil, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmpDir, "dicom_bench.db"),
		Durability: sqlite.DurabilityNormal,
	})
	if err != nil {
		return DICOMStreamReport{}, nil, err
	}
	defer func() { _ = db.Close() }()

	var kr *secrets.KeyRing
	if opts.Encrypt {
		var mk secrets.MasterKey
		mk.ID = 1
		copy(mk.Key[:], "01234567890123456789012345678901")
		kr, err = secrets.NewKeyRing(mk)
		if err != nil {
			return DICOMStreamReport{}, nil, err
		}
	}

	bs, err := blob.NewStore(blob.StoreOptions{
		RootDir:        filepath.Join(tmpDir, "blobs"),
		DB:             db,
		Ring:           kr,
		EncryptContent: opts.Encrypt,
	})
	if err != nil {
		return DICOMStreamReport{}, nil, err
	}

	// Measure baseline HeapInuse after GC.
	runtime.GC()
	var baseMS runtime.MemStats
	runtime.ReadMemStats(&baseMS)

	peakHeap := baseMS.HeapInuse
	stopSample := make(chan struct{})
	sampleDone := make(chan struct{})
	go func() {
		defer close(sampleDone)
		t := time.NewTicker(25 * time.Millisecond)
		defer t.Stop()
		var ms runtime.MemStats
		for {
			select {
			case <-stopSample:
				return
			case <-t.C:
				runtime.ReadMemStats(&ms)
				if ms.HeapInuse > peakHeap {
					peakHeap = ms.HeapInuse
				}
			}
		}
	}()

	src := newSyntheticDICOMStream(pixelBytes)
	start := time.Now()
	doc, refs, parseErr := dicomdt.ParsePart10Streaming(ctx, src, bs, dicomdt.Part10Options{
		InlineLimit: 64 * 1024,
	})
	if parseErr == nil && (len(refs) != 1 || refs[0].Size != pixelBytes) {
		parseErr = fmt.Errorf("unexpected offloaded blob refs %+v (want 1 ref of %d bytes)", refs, pixelBytes)
	}

	if parseErr == nil && opts.RoundTrip {
		h := sha256.New()
		if wErr := dicomdt.WritePart10Streaming(ctx, io.MultiWriter(io.Discard, h), doc, bs); wErr != nil {
			parseErr = fmt.Errorf("WritePart10Streaming: %w", wErr)
		}
	}
	elapsed := time.Since(start)

	close(stopSample)
	<-sampleDone

	var endMS runtime.MemStats
	runtime.ReadMemStats(&endMS)
	if endMS.HeapInuse > peakHeap {
		peakHeap = endMS.HeapInuse
	}
	if parseErr != nil {
		return DICOMStreamReport{}, nil, parseErr
	}

	var deltaB uint64
	if peakHeap > baseMS.HeapInuse {
		deltaB = peakHeap - baseMS.HeapInuse
	}
	deltaMB := round3(float64(deltaB) / (1024 * 1024))
	bytesTotal := float64(pixelBytes)
	if opts.RoundTrip {
		bytesTotal *= 2
	}
	mibPerSec := round3((bytesTotal / (1024 * 1024)) / elapsed.Seconds())

	rep := DICOMStreamReport{
		SizeMB:        opts.SizeMB,
		Encrypted:     opts.Encrypt,
		RoundTrip:     opts.RoundTrip,
		ElapsedMs:     durMs(elapsed),
		ThroughputMiB: mibPerSec,
		BaselineHeapB: baseMS.HeapInuse,
		PeakHeapB:     peakHeap,
		HeapDeltaMB:   deltaMB,
		BlobSHA256:    refs[0].Hex(),
	}
	targets := []TargetResult{
		{
			Name:   "dicom_heap_delta",
			Actual: fmt.Sprintf("%.2f MiB", deltaMB),
			Target: fmt.Sprintf("<= %d.00 MiB", opts.MaxHeapMB),
			Pass:   deltaMB <= float64(opts.MaxHeapMB),
		},
	}
	return rep, targets, nil
}

// syntheticDICOMStream generates a valid DICOM Part 10 stream with bounded zero heap allocations.
// For >= maxDefiniteVL bytes (e.g. exact 4 GiB = 4096 MiB), it automatically switches to PS3.5
// encapsulated undefined-length fragments so 32-bit VL limits are respected.
type syntheticDICOMStream struct {
	hdr           []byte
	hdrOff        int
	encap         bool
	fragRemain    int64
	pixelRemain   int64
	seqTerminated bool
	tail          [8]byte
	tailOff       int
	fillByte      byte
}

func newSyntheticDICOMStream(pixelBytes int64) *syntheticDICOMStream {
	var hdr bytes.Buffer
	var pre [132]byte
	copy(pre[128:132], "DICM")
	hdr.Write(pre[:])

	var meta bytes.Buffer
	writeBenchTag(&meta, 0x0002, 0x0001, "OB", []byte{0x00, 0x01})
	writeBenchTag(&meta, 0x0002, 0x0002, "UI", padBenchEven([]byte("1.2.840.10008.5.1.4.1.1.2"), 0x00))
	writeBenchTag(&meta, 0x0002, 0x0003, "UI", padBenchEven([]byte("1.2.840.999.1000.1"), 0x00))
	writeBenchTag(&meta, 0x0002, 0x0010, "UI", padBenchEven([]byte("1.2.840.10008.1.2.1"), 0x00))
	var gl [4]byte
	binary.LittleEndian.PutUint32(gl[:], uint32(meta.Len())) // #nosec G115 -- benchmark DICOM fixture lengths fit in wire types
	writeBenchTag(&hdr, 0x0002, 0x0000, "UL", gl[:])
	hdr.Write(meta.Bytes())

	writeBenchTag(&hdr, 0x0008, 0x0016, "UI", padBenchEven([]byte("1.2.840.10008.5.1.4.1.1.2"), 0x00))
	writeBenchTag(&hdr, 0x0008, 0x0018, "UI", padBenchEven([]byte("1.2.840.999.1000.2"), 0x00))
	writeBenchTag(&hdr, 0x0010, 0x0010, "PN", padBenchEven([]byte("BENCH^DICOM"), ' '))
	writeBenchTag(&hdr, 0x0010, 0x0020, "LO", padBenchEven([]byte("MRN-DICOM-BENCH"), ' '))

	encap := pixelBytes > math.MaxUint32-2
	if encap {
		writeBenchLongHdr(&hdr, 0x7FE0, 0x0010, "OB", 0xFFFFFFFF)
		writeBenchDelim(&hdr, 0xE000, 0) // empty Basic Offset Table
	} else {
		writeBenchLongHdr(&hdr, 0x7FE0, 0x0010, "OB", uint32(pixelBytes)) // #nosec G115 -- benchmark DICOM fixture lengths fit in wire types
	}

	return &syntheticDICOMStream{
		hdr:         hdr.Bytes(),
		encap:       encap,
		pixelRemain: pixelBytes,
		fillByte:    0x3C,
	}
}

func (s *syntheticDICOMStream) Read(p []byte) (int, error) {
	if s.hdrOff < len(s.hdr) {
		n := copy(p, s.hdr[s.hdrOff:])
		s.hdrOff += n
		return n, nil
	}

	if !s.encap {
		if s.pixelRemain == 0 {
			return 0, io.EOF
		}
		n := len(p)
		if int64(n) > s.pixelRemain {
			n = int(s.pixelRemain)
		}
		fillPattern(p[:n], s.fillByte)
		s.pixelRemain -= int64(n)
		return n, nil
	}

	if s.fragRemain == 0 && s.pixelRemain > 0 {
		frag := s.pixelRemain
		const maxFrag = 64 << 20
		if frag > maxFrag {
			frag = maxFrag
		}
		var itemHdr bytes.Buffer
		writeBenchDelim(&itemHdr, 0xE000, uint32(frag))
		s.hdr = itemHdr.Bytes()
		s.hdrOff = 0
		s.fragRemain = frag
		s.pixelRemain -= frag
		n := copy(p, s.hdr)
		s.hdrOff = n
		return n, nil
	}

	if s.fragRemain > 0 {
		n := len(p)
		if int64(n) > s.fragRemain {
			n = int(s.fragRemain)
		}
		fillPattern(p[:n], s.fillByte)
		s.fragRemain -= int64(n)
		return n, nil
	}

	if !s.seqTerminated {
		var tb bytes.Buffer
		writeBenchDelim(&tb, 0xE0DD, 0)
		copy(s.tail[:], tb.Bytes())
		s.seqTerminated = true
	}
	if s.tailOff < 8 {
		n := copy(p, s.tail[s.tailOff:])
		s.tailOff += n
		return n, nil
	}
	return 0, io.EOF
}

func fillPattern(dst []byte, v byte) {
	for i := range dst {
		dst[i] = v
	}
}

func padBenchEven(b []byte, pad byte) []byte {
	if len(b)%2 == 1 {
		return append(append([]byte(nil), b...), pad)
	}
	return b
}

func writeBenchLongHdr(w *bytes.Buffer, g, e uint16, vr string, l uint32) {
	var h [12]byte
	binary.LittleEndian.PutUint16(h[0:2], g)
	binary.LittleEndian.PutUint16(h[2:4], e)
	h[4], h[5] = vr[0], vr[1]
	binary.LittleEndian.PutUint32(h[8:12], l)
	w.Write(h[:])
}

func writeBenchDelim(w *bytes.Buffer, elem uint16, l uint32) {
	var h [8]byte
	binary.LittleEndian.PutUint16(h[0:2], 0xFFFE)
	binary.LittleEndian.PutUint16(h[2:4], elem)
	binary.LittleEndian.PutUint32(h[4:8], l)
	w.Write(h[:])
}

func writeBenchTag(w *bytes.Buffer, g, e uint16, vr string, val []byte) {
	if vr == "OB" || vr == "OW" || vr == "UN" {
		writeBenchLongHdr(w, g, e, vr, uint32(len(val))) // #nosec G115 -- benchmark DICOM fixture lengths fit in wire types
	} else {
		var h [8]byte
		binary.LittleEndian.PutUint16(h[0:2], g)
		binary.LittleEndian.PutUint16(h[2:4], e)
		h[4], h[5] = vr[0], vr[1]
		binary.LittleEndian.PutUint16(h[6:8], uint16(len(val))) // #nosec G115 -- benchmark DICOM fixture lengths fit in wire types
		w.Write(h[:])
	}
	w.Write(val)
}

var _ = strings.TrimSpace
