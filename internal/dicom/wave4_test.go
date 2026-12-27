// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func TestWave4ReceiveMessageLimitsAndConsistency(t *testing.T) {
	// 1. Unknown PDU type rejected.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	a := &Association{conn: c1, MaxPDU: 65536, MaxCommandBytes: 64, MaxDatasetBytes: 128}
	go func() {
		_, _ = c2.Write([]byte{0x09, 0x00, 0x00, 0x00, 0x00, 0x00})
	}()
	if _, _, _, err := a.ReceiveMessageContext(context.Background()); err == nil {
		t.Fatal("expected error for unknown PDU type")
	}

	// 2. Command byte cap enforced.
	c3, c4 := net.Pipe()
	defer c3.Close()
	defer c4.Close()
	a2 := &Association{conn: c3, MaxPDU: 65536, MaxCommandBytes: 8, MaxDatasetBytes: 128}
	go func() {
		_ = WritePDU(c4, PDU{
			Type: PDUTypePDataTF,
			PDVs: []PDV{{ContextID: 1, IsCommand: true, IsLast: true, Data: make([]byte, 16)}},
		})
	}()
	if _, _, _, err := a2.ReceiveMessageContext(context.Background()); !errs.HasKind(err, errs.KindPayloadTooLarge) {
		t.Fatalf("expected KindPayloadTooLarge for oversized command, got %v", err)
	}

	// 3. Mismatched ContextID mid-message rejected.
	c5, c6 := net.Pipe()
	defer c5.Close()
	defer c6.Close()
	a3 := &Association{conn: c5, MaxPDU: 65536}
	go func() {
		_ = WritePDU(c6, PDU{
			Type: PDUTypePDataTF,
			PDVs: []PDV{
				{ContextID: 1, IsCommand: false, IsLast: false, Data: []byte("ab")},
				{ContextID: 3, IsCommand: false, IsLast: true, Data: []byte("cd")},
			},
		})
	}()
	if _, _, _, err := a3.ReceiveMessageContext(context.Background()); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected PDV mismatch validation error, got %v", err)
	}

	// 4. Context deadline propagated in ReceiveMessageContext.
	c7, c8 := net.Pipe()
	defer c7.Close()
	defer c8.Close()
	a4 := &Association{conn: c7, MaxPDU: 65536}
	dlCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, _, _, err := a4.ReceiveMessageContext(dlCtx); err == nil {
		t.Fatal("expected deadline error on ReceiveMessageContext")
	}
}

func TestWave4ServeDIMSEContextVerificationAndDecodeBounds(t *testing.T) {
	// DecodeCommand rejects huge uint32 length safely (no int overflow).
	var raw [8]byte
	binary.LittleEndian.PutUint16(raw[0:2], 0x0000)
	binary.LittleEndian.PutUint16(raw[2:4], 0x0002)
	binary.LittleEndian.PutUint32(raw[4:8], 0xFFFFFFFF)
	if _, err := DecodeCommand(raw[:]); err == nil {
		t.Fatal("expected DecodeCommand error on truncated/overflow length")
	}

	// ServeDIMSE blocks C-STORE targeting a SOP Class not negotiated on pcID.
	cSrv, cCli := net.Pipe()
	defer cSrv.Close()
	defer cCli.Close()
	assocSrv := &Association{
		conn:      cSrv,
		CallingAE: "SCU",
		CalledAE:  "SCP",
		MaxPDU:    65536,
		Contexts: map[uint8]NegotiatedContext{
			1: {ID: 1, AbstractSyntax: SOPVerification, TransferSyntax: TSExplicitVRLE},
		},
	}
	storeCalled := false
	done := make(chan error, 1)
	go func() {
		done <- ServeDIMSE(context.Background(), assocSrv, Handlers{
			OnStore: func(context.Context, string, string, string, []byte, *blob.Ref) error {
				storeCalled = true
				return nil
			},
		})
	}()

	_ = WritePDU(cCli, PDU{
		Type: PDUTypePDataTF,
		PDVs: []PDV{{
			ContextID: 1,
			IsCommand: true,
			IsLast:    true,
			Data: EncodeCommand(Command{
				AffectedSOPClassUID:    SOPCTImageStorage,
				CommandField:           CmdCStoreRQ,
				MessageID:              1,
				DataSetType:            DataSetAbsent,
				AffectedSOPInstanceUID: "1.2.3",
			}),
		}},
	})
	rspPDU, err := ReadPDU(cCli, MaxAllowedPDULen)
	if err != nil {
		t.Fatalf("ReadPDU rsp: %v", err)
	}
	rsp, err := DecodeCommand(rspPDU.PDVs[0].Data)
	if err != nil {
		t.Fatalf("DecodeCommand rsp: %v", err)
	}
	if rsp.Status != StatusSOPClassNotSupported {
		t.Fatalf("expected StatusSOPClassNotSupported (0x0122), got 0x%04X", rsp.Status)
	}
	if storeCalled {
		t.Fatal("OnStore must not be called for mismatched SOP class")
	}
	_ = WritePDU(cCli, PDU{Type: PDUTypeReleaseRQ})
	_, _ = ReadPDU(cCli, MaxAllowedPDULen)
	<-done
}
