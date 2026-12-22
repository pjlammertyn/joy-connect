//go:build interop

// SPDX-License-Identifier: MPL-2.0

package interop_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net/http"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	dicomconn "github.com/pjlammertyn/joy-connect/internal/connector/dicom"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	"github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestInteropOrthancDIMSELive(t *testing.T) {
	addr := requireTCP(t, "INTEROP_ORTHANC_DIMSE", "127.0.0.1:14242")
	calledAE := envOrDefault("INTEROP_ORTHANC_AET", "ORTHANC")
	callingAE := envOrDefault("INTEROP_CALLING_AET", "JOYCONNECT")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	assoc, err := dicom.Associate(ctx, nil, addr, callingAE, calledAE, []dicom.PresentationContextSpec{
		{ID: 1, AbstractSyntax: dicom.SOPVerification, TransferSyntaxes: []string{dicom.TSExplicitVRLE, dicom.TSImplicitVRLE}},
		{ID: 3, AbstractSyntax: dicom.SOPCTImageStorage, TransferSyntaxes: []string{dicom.TSExplicitVRLE, dicom.TSImplicitVRLE}},
		{ID: 5, AbstractSyntax: dicom.SOPStudyRootFind, TransferSyntaxes: []string{dicom.TSExplicitVRLE, dicom.TSImplicitVRLE}},
	}, dicom.DefaultMaxPDU)
	if err != nil {
		t.Fatalf("dicom.Associate(%s): %v", addr, err)
	}
	defer func() { _ = assoc.Release() }()

	if err := dicom.CEcho(ctx, assoc); err != nil {
		t.Fatalf("CEcho: %v", err)
	}

	// Build minimal Explicit VR LE CT SOP Instance dataset (without 132-byte Part 10 preamble).
	studyUID := dicomdt.NewUUIDDerivedUID()
	seriesUID := dicomdt.NewUUIDDerivedUID()
	sopUID := dicomdt.NewUUIDDerivedUID()
	ds := buildMinimalDIMSEDataset(studyUID, seriesUID, sopUID, "INTEROP-PT-01")
	if err := dicom.CStore(ctx, assoc, dicom.SOPCTImageStorage, sopUID, ds); err != nil {
		t.Fatalf("CStore: %v", err)
	}

	qds := buildMinimalStudyFindDataset(studyUID)
	matches, err := dicom.CFind(ctx, assoc, dicom.SOPStudyRootFind, qds)
	if err != nil || len(matches) == 0 {
		t.Fatalf("CFind(study=%s) = (%d matches, %v)", studyUID, len(matches), err)
	}
}

func TestInteropOrthancDICOMwebLive(t *testing.T) {
	baseURL := requireHTTP(t, "INTEROP_ORTHANC_WEB", "http://127.0.0.1:18042", "/system")
	webURL := envOrDefault("INTEROP_ORTHANC_DICOMWEB", baseURL+"/dicom-web")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "dicomweb.db"),
		Durability: sqlite.DurabilityNormal,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	blobs, err := blob.NewStore(blob.StoreOptions{
		RootDir: filepath.Join(t.TempDir(), "blobs"),
		DB:      db,
	})
	if err != nil {
		t.Fatal(err)
	}

	hc := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{
			BaseURL:      baseURL,
			AllowPrivate: true,
		},
		Timeout: 15 * time.Second,
	})
	client := dicomconn.NewDICOMwebClient(webURL, hc, blobs)

	studyUID := dicomdt.NewUUIDDerivedUID()
	seriesUID := dicomdt.NewUUIDDerivedUID()
	sopUID := dicomdt.NewUUIDDerivedUID()

	doc := dicomdt.NewDocument(dicom.TSExplicitVRLE)
	doc.Strict = false
	_ = doc.Set("SOPClassUID", dicom.SOPCTImageStorage)
	_ = doc.Set("SOPInstanceUID", sopUID)
	_ = doc.Set("StudyInstanceUID", studyUID)
	_ = doc.Set("SeriesInstanceUID", seriesUID)
	_ = doc.Set("PatientID", "DICOMWEB-01")
	_ = doc.Set("PatientName", "Interop^DicomWeb")
	_ = doc.Set("Modality", "CT")

	var part10 bytes.Buffer
	if err := dicomdt.WritePart10Streaming(ctx, &part10, doc, blobs); err != nil {
		t.Fatalf("WritePart10Streaming: %v", err)
	}

	stowRes, err := client.STOW(ctx, studyUID, [][]byte{part10.Bytes()}, false)
	if err != nil || stowRes.StatusCode != http.StatusOK {
		t.Fatalf("STOW = (%+v, %v)", stowRes, err)
	}

	qidoDocs, err := client.QIDO(ctx, "studies", map[string]string{"StudyInstanceUID": studyUID})
	if err != nil || len(qidoDocs) == 0 {
		t.Fatalf("QIDO = (%d docs, %v)", len(qidoDocs), err)
	}

	metaDocs, err := client.WADOMetadata(ctx, studyUID, "", "")
	if err != nil || len(metaDocs) == 0 {
		t.Fatalf("WADOMetadata = (%d docs, %v)", len(metaDocs), err)
	}

	ref, err := client.WADOInstance(ctx, studyUID, seriesUID, sopUID, "")
	if err != nil || ref.Size == 0 {
		t.Fatalf("WADOInstance = (%+v, %v)", ref, err)
	}
}

// TestInteropDICOMStreamingBoundedMemory verifies streaming DICOM Part 10 ingestion & serialization
// maintains O(1) bounded heap usage (set INTEROP_DICOM_STREAM_MB=4096 for full 4 GiB validation).
func TestInteropDICOMStreamingBoundedMemory(t *testing.T) {
	sizeMB := 128
	if env := envOrDefault("INTEROP_DICOM_STREAM_MB", ""); env != "" {
		if n, err := strconv.Atoi(env); err == nil && n > 0 {
			sizeMB = n
		}
	}
	pixelBytes := int64(sizeMB) << 20

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	dir := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(dir, "dicom_stream.db"),
		Durability: sqlite.DurabilityNormal,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	blobs, err := blob.NewStore(blob.StoreOptions{
		RootDir: filepath.Join(dir, "blobs"),
		DB:      db,
	})
	if err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	var baseMS, peakMS runtime.MemStats
	runtime.ReadMemStats(&baseMS)
	peak := baseMS.HeapInuse

	stopSample := make(chan struct{})
	doneSample := make(chan struct{})
	go func() {
		defer close(doneSample)
		tk := time.NewTicker(25 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopSample:
				return
			case <-tk.C:
				runtime.ReadMemStats(&peakMS)
				if peakMS.HeapInuse > peak {
					peak = peakMS.HeapInuse
				}
			}
		}
	}()

	src := &interopDICOMGen{
		hdr:         buildInteropPart10Header(pixelBytes),
		pixelRemain: pixelBytes,
		encap:       pixelBytes > 0xFFFFFFFD,
	}
	doc, refs, err := dicomdt.ParsePart10Streaming(ctx, src, blobs, dicomdt.Part10Options{InlineLimit: 64 * 1024})
	if err != nil {
		close(stopSample)
		<-doneSample
		t.Fatalf("ParsePart10Streaming(%d MiB): %v", sizeMB, err)
	}
	if len(refs) != 1 || refs[0].Size != pixelBytes {
		close(stopSample)
		<-doneSample
		t.Fatalf("unexpected refs: %+v", refs)
	}

	h := sha256.New()
	if err := dicomdt.WritePart10Streaming(ctx, io.MultiWriter(io.Discard, h), doc, blobs); err != nil {
		close(stopSample)
		<-doneSample
		t.Fatalf("WritePart10Streaming: %v", err)
	}
	close(stopSample)
	<-doneSample

	var delta uint64
	if peak > baseMS.HeapInuse {
		delta = peak - baseMS.HeapInuse
	}
	t.Logf("streamed %d MiB DICOM round-trip with heap_delta=%.2f MiB (sha256=%s)", sizeMB, float64(delta)/(1024*1024), refs[0].Hex())
	if delta > 64<<20 {
		t.Fatalf("heap delta %d MiB exceeded 64 MiB bound while streaming %d MiB DICOM", delta>>20, sizeMB)
	}
}

func buildMinimalDIMSEDataset(studyUID, seriesUID, sopUID, patID string) []byte {
	var b bytes.Buffer
	writeExpTag(&b, 0x0008, 0x0016, "UI", dicom.SOPCTImageStorage, 0x00)
	writeExpTag(&b, 0x0008, 0x0018, "UI", sopUID, 0x00)
	writeExpTag(&b, 0x0008, 0x0060, "CS", "CT", ' ')
	writeExpTag(&b, 0x0010, 0x0010, "PN", "Interop^Patient", ' ')
	writeExpTag(&b, 0x0010, 0x0020, "LO", patID, ' ')
	writeExpTag(&b, 0x0020, 0x000D, "UI", studyUID, 0x00)
	writeExpTag(&b, 0x0020, 0x000E, "UI", seriesUID, 0x00)
	return b.Bytes()
}

func buildMinimalStudyFindDataset(studyUID string) []byte {
	var b bytes.Buffer
	writeExpTag(&b, 0x0008, 0x0052, "CS", "STUDY", ' ')
	writeExpTag(&b, 0x0020, 0x000D, "UI", studyUID, 0x00)
	return b.Bytes()
}

func writeExpTag(w *bytes.Buffer, g, e uint16, vr, val string, pad byte) {
	raw := []byte(val)
	if len(raw)%2 == 1 {
		raw = append(raw, pad)
	}
	var hdr [8]byte
	binary.LittleEndian.PutUint16(hdr[0:2], g)
	binary.LittleEndian.PutUint16(hdr[2:4], e)
	hdr[4], hdr[5] = vr[0], vr[1]
	binary.LittleEndian.PutUint16(hdr[6:8], uint16(len(raw)))
	w.Write(hdr[:])
	w.Write(raw)
}

func buildInteropPart10Header(pixelBytes int64) []byte {
	var hdr bytes.Buffer
	var pre [132]byte
	copy(pre[128:132], "DICM")
	hdr.Write(pre[:])

	var meta bytes.Buffer
	writeExpTag(&meta, 0x0002, 0x0002, "UI", dicom.SOPCTImageStorage, 0x00)
	writeExpTag(&meta, 0x0002, 0x0003, "UI", "1.2.840.999.10", 0x00)
	writeExpTag(&meta, 0x0002, 0x0010, "UI", dicom.TSExplicitVRLE, 0x00)
	var gl [4]byte
	binary.LittleEndian.PutUint32(gl[:], uint32(meta.Len()))
	var glHdr [8]byte
	binary.LittleEndian.PutUint16(glHdr[0:2], 0x0002)
	binary.LittleEndian.PutUint16(glHdr[2:4], 0x0000)
	glHdr[4], glHdr[5] = 'U', 'L'
	binary.LittleEndian.PutUint16(glHdr[6:8], 4)
	hdr.Write(glHdr[:])
	hdr.Write(gl[:])
	hdr.Write(meta.Bytes())

	writeExpTag(&hdr, 0x0008, 0x0016, "UI", dicom.SOPCTImageStorage, 0x00)
	writeExpTag(&hdr, 0x0008, 0x0018, "UI", "1.2.840.999.11", 0x00)
	writeExpTag(&hdr, 0x0010, 0x0020, "LO", "MRN-INTEROP-STREAM", ' ')

	var pixHdr [12]byte
	binary.LittleEndian.PutUint16(pixHdr[0:2], 0x7FE0)
	binary.LittleEndian.PutUint16(pixHdr[2:4], 0x0010)
	pixHdr[4], pixHdr[5] = 'O', 'B'
	if pixelBytes > 0xFFFFFFFD {
		binary.LittleEndian.PutUint32(pixHdr[8:12], 0xFFFFFFFF)
		hdr.Write(pixHdr[:])
		var bot [8]byte
		binary.LittleEndian.PutUint16(bot[0:2], 0xFFFE)
		binary.LittleEndian.PutUint16(bot[2:4], 0xE000)
		hdr.Write(bot[:])
	} else {
		binary.LittleEndian.PutUint32(pixHdr[8:12], uint32(pixelBytes))
		hdr.Write(pixHdr[:])
	}
	return hdr.Bytes()
}

type interopDICOMGen struct {
	hdr         []byte
	hdrOff      int
	encap       bool
	fragRemain  int64
	pixelRemain int64
	seqEnded    bool
	tail        [8]byte
	tailOff     int
}

func (g *interopDICOMGen) Read(p []byte) (int, error) {
	if g.hdrOff < len(g.hdr) {
		n := copy(p, g.hdr[g.hdrOff:])
		g.hdrOff += n
		return n, nil
	}
	if !g.encap {
		if g.pixelRemain == 0 {
			return 0, io.EOF
		}
		n := len(p)
		if int64(n) > g.pixelRemain {
			n = int(g.pixelRemain)
		}
		for i := 0; i < n; i++ {
			p[i] = 0x2A
		}
		g.pixelRemain -= int64(n)
		return n, nil
	}
	if g.fragRemain == 0 && g.pixelRemain > 0 {
		frag := g.pixelRemain
		if frag > 64<<20 {
			frag = 64 << 20
		}
		var ih [8]byte
		binary.LittleEndian.PutUint16(ih[0:2], 0xFFFE)
		binary.LittleEndian.PutUint16(ih[2:4], 0xE000)
		binary.LittleEndian.PutUint32(ih[4:8], uint32(frag))
		g.hdr = ih[:]
		g.hdrOff = 0
		g.fragRemain = frag
		g.pixelRemain -= frag
		n := copy(p, g.hdr)
		g.hdrOff = n
		return n, nil
	}
	if g.fragRemain > 0 {
		n := len(p)
		if int64(n) > g.fragRemain {
			n = int(g.fragRemain)
		}
		for i := 0; i < n; i++ {
			p[i] = 0x2A
		}
		g.fragRemain -= int64(n)
		return n, nil
	}
	if !g.seqEnded {
		binary.LittleEndian.PutUint16(g.tail[0:2], 0xFFFE)
		binary.LittleEndian.PutUint16(g.tail[2:4], 0xE0DD)
		g.seqEnded = true
	}
	if g.tailOff < 8 {
		n := copy(p, g.tail[g.tailOff:])
		g.tailOff += n
		return n, nil
	}
	return 0, io.EOF
}
