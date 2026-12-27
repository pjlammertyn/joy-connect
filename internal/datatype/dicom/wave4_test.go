// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func TestWave4Part10StreamingLimits(t *testing.T) {
	ctx := context.Background()

	// 1. Oversized non-bulk explicit VR element rejected BEFORE allocation.
	var buf bytes.Buffer
	var pre [132]byte
	copy(pre[128:132], "DICM")
	buf.Write(pre[:])
	// Explicit VR UT (0008,1030) claiming 100 MiB length.
	buf.Write([]byte{0x08, 0x00, 0x30, 0x10, 'U', 'T', 0x00, 0x00})
	_ = binary.Write(&buf, binary.LittleEndian, uint32(100<<20))

	if _, _, err := ParsePart10Streaming(ctx, &buf, nil, Part10Options{MaxInlineValueBytes: 1024}); !errs.HasKind(err, errs.KindPayloadTooLarge) {
		t.Fatalf("expected KindPayloadTooLarge for oversized inline UT element, got %v", err)
	}

	// 2. Deeply nested undefined-length SQ fails cleanly with depth limit instead of recursing.
	var nest bytes.Buffer
	for i := 0; i < 40; i++ {
		_ = binary.Write(&nest, binary.LittleEndian, uint16(0xFFFE))
		_ = binary.Write(&nest, binary.LittleEndian, uint16(0xE000))
		_ = binary.Write(&nest, binary.LittleEndian, uint32(0xFFFFFFFF))
	}
	if err := skipUndefinedElement(ctx, &nest); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected max nesting depth validation error, got %v", err)
	}

	// 3. encapPixelReader enforces max total bytes & max fragments.
	var fragBuf bytes.Buffer
	for i := 0; i < 3; i++ {
		_ = binary.Write(&fragBuf, binary.LittleEndian, uint16(0xFFFE))
		_ = binary.Write(&fragBuf, binary.LittleEndian, uint16(0xE000))
		_ = binary.Write(&fragBuf, binary.LittleEndian, uint32(16))
		fragBuf.Write(make([]byte, 16))
	}
	_ = binary.Write(&fragBuf, binary.LittleEndian, uint16(0xFFFE))
	_ = binary.Write(&fragBuf, binary.LittleEndian, uint16(0xE0DD))
	_ = binary.Write(&fragBuf, binary.LittleEndian, uint32(0))

	er := newEncapPixelReader(ctx, bytes.NewReader(fragBuf.Bytes()), 1024, 2)
	tmp := make([]byte, 64)
	var readErr error
	for readErr == nil {
		_, readErr = er.Read(tmp)
	}
	if !errs.HasKind(readErr, errs.KindPayloadTooLarge) {
		t.Fatalf("expected KindPayloadTooLarge for fragment cap, got %v", readErr)
	}

	erBytes := newEncapPixelReader(ctx, bytes.NewReader(fragBuf.Bytes()), 20, 10)
	readErr = nil
	for readErr == nil {
		_, readErr = erBytes.Read(tmp)
	}
	if !errs.HasKind(readErr, errs.KindPayloadTooLarge) {
		t.Fatalf("expected KindPayloadTooLarge for byte cap, got %v", readErr)
	}
}
