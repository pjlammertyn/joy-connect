// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"context"
	"net"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func newTestAssoc(t *testing.T, sopClass string) (*Association, net.Conn) {
	t.Helper()
	c, s := net.Pipe()
	t.Cleanup(func() {
		_ = c.Close()
		_ = s.Close()
	})
	ctxs := map[uint8]NegotiatedContext{}
	if sopClass != "" {
		ctxs[1] = NegotiatedContext{ID: 1, AbstractSyntax: sopClass, TransferSyntax: TSExplicitVRLE}
	}
	return &Association{
		conn:      c,
		CallingAE: "SCU",
		CalledAE:  "SCP",
		MaxPDU:    DefaultMaxPDU,
		Contexts:  ctxs,
	}, s
}

func sendPDataFrom(conn net.Conn, pcID uint8, isCmd bool, data []byte) error {
	return WritePDU(conn, PDU{
		Type: PDUTypePDataTF,
		PDVs: []PDV{{ContextID: pcID, IsCommand: isCmd, IsLast: true, Data: data}},
	})
}

func TestWave5ResponseCommandField(t *testing.T) {
	cases := []struct {
		rq, want uint16
	}{
		{CmdCEchoRQ, CmdCEchoRSP},
		{CmdCStoreRQ, CmdCStoreRSP},
		{CmdCFindRQ, CmdCFindRSP},
		{CmdCMoveRQ, CmdCMoveRSP},
		{CmdCGetRQ, CmdCGetRSP},
		{CmdNActionRQ, CmdNActionRSP},
		{CmdNEventReportRQ, CmdNEventReportRSP},
		{CmdNCreateRQ, CmdNCreateRSP},
		{CmdNSetRQ, CmdNSetRSP},
		{0x9999, 0},
	}
	for _, tc := range cases {
		if got := responseCommandField(tc.rq); got != tc.want {
			t.Errorf("responseCommandField(0x%04X) = 0x%04X, want 0x%04X", tc.rq, got, tc.want)
		}
	}
}

func TestWave5HandleServeNEventReportAndErrorPaths(t *testing.T) {
	ctx := context.Background()

	// 1. handleServeNEventReport with nil handler -> StatusSuccess
	assoc, peer := newTestAssoc(t, SOPStorageCommitmentPushModel)
	errCh := make(chan error, 1)
	go func() {
		errCh <- handleServeNEventReport(ctx, assoc, 1, Command{
			AffectedSOPClassUID:    SOPStorageCommitmentPushModel,
			AffectedSOPInstanceUID: SOPStorageCommitmentPushModelInstance,
			CommandField:           CmdNEventReportRQ,
			MessageID:              7,
			EventTypeID:            1,
		}, nil, Handlers{})
	}()
	_, _, raw, err := (&Association{conn: peer, MaxPDU: DefaultMaxPDU}).ReceiveMessage()
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := DecodeCommand(raw)
	if err != nil || cmd.CommandField != CmdNEventReportRSP || cmd.Status != StatusSuccess {
		t.Fatalf("unexpected N-EVENT-REPORT-RSP: %+v err=%v", cmd, err)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}

	// 2. handleServeNEventReport with handler returning error & status 0 -> StatusProcessingFailure, empty fields fall back.
	assoc2, peer2 := newTestAssoc(t, SOPStorageCommitmentPushModel)
	errCh2 := make(chan error, 1)
	go func() {
		errCh2 <- handleServeNEventReport(ctx, assoc2, 1, Command{
			AffectedSOPClassUID:    SOPStorageCommitmentPushModel,
			AffectedSOPInstanceUID: "1.2.3",
			CommandField:           CmdNEventReportRQ,
			MessageID:              8,
			EventTypeID:            2,
		}, []byte{1, 2}, Handlers{
			OnNEventReport: func(context.Context, *Association, NEventReportRequest) (NResponse, error) {
				return NResponse{}, errs.New(errs.KindInternal, "boom", "fail")
			},
		})
	}()
	_, _, raw, err = (&Association{conn: peer2, MaxPDU: DefaultMaxPDU}).ReceiveMessage()
	if err != nil {
		t.Fatal(err)
	}
	cmd, _ = DecodeCommand(raw)
	if cmd.Status != StatusProcessingFailure || cmd.AffectedSOPClassUID != SOPStorageCommitmentPushModel || cmd.EventTypeID != 2 {
		t.Fatalf("unexpected failure N-EVENT-REPORT-RSP: %+v", cmd)
	}
	if err := <-errCh2; err != nil {
		t.Fatal(err)
	}

	// 3. handleServeNEventReport with explicit response status + dataset via ServeDIMSE.
	assoc3, peer3 := newTestAssoc(t, SOPStorageCommitmentPushModel)
	errCh3 := make(chan error, 1)
	go func() {
		errCh3 <- ServeDIMSE(ctx, assoc3, Handlers{
			OnNEventReport: func(context.Context, *Association, NEventReportRequest) (NResponse, error) {
				return NResponse{Status: StatusSuccess, Dataset: []byte{0x01, 0x02}}, nil
			},
		})
	}()
	if err := sendPDataFrom(peer3, 1, true, EncodeCommand(Command{
		AffectedSOPClassUID:    SOPStorageCommitmentPushModel,
		AffectedSOPInstanceUID: SOPStorageCommitmentPushModelInstance,
		CommandField:           CmdNEventReportRQ,
		MessageID:              9,
		DataSetType:            DataSetAbsent,
		EventTypeID:            1,
	})); err != nil {
		t.Fatal(err)
	}
	pAssoc := &Association{conn: peer3, MaxPDU: DefaultMaxPDU}
	if _, _, raw, err = pAssoc.ReceiveMessage(); err != nil {
		t.Fatal(err)
	}
	if cmd, _ = DecodeCommand(raw); cmd.DataSetType != DataSetPresent {
		t.Fatalf("expected DataSetPresent on N-EVENT-REPORT-RSP, got %+v", cmd)
	}
	if _, isCmd, ds, err := pAssoc.ReceiveMessage(); err != nil || isCmd || len(ds) != 2 {
		t.Fatalf("expected 2-byte dataset, got isCmd=%v len=%d err=%v", isCmd, len(ds), err)
	}
	_ = peer3.Close()
	<-errCh3

	// 4. handleServeNAction / NCreate / NSet error paths with empty UIDs & StatusProcessingFailure.
	for _, tc := range []struct {
		name string
		fn   func(*Association) error
	}{
		{"naction", func(a *Association) error {
			return handleServeNAction(ctx, a, 1, Command{RequestedSOPClassUID: "1.2", RequestedSOPInstanceUID: "1.3", ActionTypeID: 1}, nil, Handlers{
				OnNAction: func(context.Context, *Association, NActionRequest) (NResponse, func(), error) {
					return NResponse{}, nil, errs.New(errs.KindInternal, "e", "e")
				},
			})
		}},
		{"ncreate", func(a *Association) error {
			return handleServeNCreate(ctx, a, 1, Command{AffectedSOPClassUID: "1.2", AffectedSOPInstanceUID: "1.3"}, nil, Handlers{
				OnNCreate: func(context.Context, *Association, NCreateRequest) (NResponse, error) {
					return NResponse{}, errs.New(errs.KindInternal, "e", "e")
				},
			})
		}},
		{"nset", func(a *Association) error {
			return handleServeNSet(ctx, a, 1, Command{RequestedSOPClassUID: "1.2", RequestedSOPInstanceUID: "1.3"}, nil, Handlers{
				OnNSet: func(context.Context, *Association, NSetRequest) (NResponse, error) {
					return NResponse{}, errs.New(errs.KindInternal, "e", "e")
				},
			})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, p := newTestAssoc(t, "1.2")
			done := make(chan error, 1)
			go func() { done <- tc.fn(a) }()
			_, _, raw, err := (&Association{conn: p, MaxPDU: DefaultMaxPDU}).ReceiveMessage()
			if err != nil {
				t.Fatal(err)
			}
			if c, _ := DecodeCommand(raw); c.Status != StatusProcessingFailure {
				t.Fatalf("expected StatusProcessingFailure, got 0x%04X", c.Status)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}

	// 5. sendNRSP write error on closed pipe.
	closedAssoc, closedPeer := newTestAssoc(t, SOPMPPS)
	_ = closedPeer.Close()
	if err := sendNRSP(closedAssoc, 1, CmdNSetRSP, 1, NResponse{Status: StatusSuccess, Dataset: []byte{1}}); err == nil {
		t.Fatal("expected sendNRSP error on closed pipe")
	}
}

func TestWave5ReceiveNRspAndClientErrorPaths(t *testing.T) {
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()

	emptyAssoc, _ := newTestAssoc(t, "")
	// Missing context + canceled context for all C-* and N-* calls.
	if err := CEcho(cCtx, emptyAssoc); err == nil {
		t.Fatal("expected CEcho canceled error")
	}
	if err := CEcho(context.Background(), emptyAssoc); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected CEcho no_context, got %v", err)
	}
	if err := CStore(cCtx, emptyAssoc, SOPCTImageStorage, "1", []byte{1}); err == nil {
		t.Fatal("expected CStore canceled error")
	}
	if err := CStore(context.Background(), emptyAssoc, SOPCTImageStorage, "1", []byte{1}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected CStore no_context, got %v", err)
	}
	if _, err := CFind(cCtx, emptyAssoc, SOPStudyRootFind, []byte{1}); err == nil {
		t.Fatal("expected CFind canceled error")
	}
	if _, err := CFind(context.Background(), emptyAssoc, SOPStudyRootFind, []byte{1}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected CFind no_context, got %v", err)
	}
	if _, err := CMove(cCtx, emptyAssoc, SOPStudyRootMove, "DST", "1", []byte{1}, nil, ""); err == nil {
		t.Fatal("expected CMove canceled error")
	}
	if _, err := CMove(context.Background(), emptyAssoc, SOPStudyRootMove, "DST", "1", []byte{1}, nil, ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected CMove no_context, got %v", err)
	}
	if _, err := CGet(cCtx, emptyAssoc, SOPStudyRootGet, []byte{1}, nil); err == nil {
		t.Fatal("expected CGet canceled error")
	}
	if _, err := CGet(context.Background(), emptyAssoc, SOPStudyRootGet, []byte{1}, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected CGet no_context, got %v", err)
	}
	if _, err := NAction(cCtx, emptyAssoc, SOPStorageCommitmentPushModel, "1", 1, nil); err == nil {
		t.Fatal("expected NAction canceled error")
	}
	if _, err := NAction(context.Background(), emptyAssoc, SOPStorageCommitmentPushModel, "1", 1, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected NAction no_context, got %v", err)
	}
	if _, err := NEventReport(cCtx, emptyAssoc, SOPStorageCommitmentPushModel, "1", 1, nil); err == nil {
		t.Fatal("expected NEventReport canceled error")
	}
	if _, err := NEventReport(context.Background(), emptyAssoc, SOPStorageCommitmentPushModel, "1", 1, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected NEventReport no_context, got %v", err)
	}
	if _, err := NCreate(cCtx, emptyAssoc, SOPMPPS, "1", nil); err == nil {
		t.Fatal("expected NCreate canceled error")
	}
	if _, err := NCreate(context.Background(), emptyAssoc, SOPMPPS, "1", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected NCreate no_context, got %v", err)
	}
	if _, err := NSet(cCtx, emptyAssoc, SOPMPPS, "1", nil); err == nil {
		t.Fatal("expected NSet canceled error")
	}
	if _, err := NSet(context.Background(), emptyAssoc, SOPMPPS, "1", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected NSet no_context, got %v", err)
	}
	if _, err := ReceiveNEventReport(cCtx, emptyAssoc); err == nil {
		t.Fatal("expected ReceiveNEventReport canceled error")
	}

	// receiveNRsp cases: truncated cmd, wrong command field, non-success status, dataset read error.
	badCmd := []byte{0x00, 0x00, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00} // length 16, 0 bytes
	for _, tc := range []struct {
		name string
		send func(net.Conn)
		want string
	}{
		{"eof", func(p net.Conn) { _ = p.Close() }, "EOF"},
		{"bad_cmd", func(p net.Conn) { _ = sendPDataFrom(p, 1, true, badCmd) }, "truncated"},
		{"ds_eof", func(p net.Conn) {
			_ = sendPDataFrom(p, 1, true, EncodeCommand(Command{CommandField: CmdNActionRSP, DataSetType: DataSetPresent, Status: StatusSuccess}))
			_ = p.Close()
		}, "EOF"},
		{"wrong_cmd", func(p net.Conn) {
			_ = sendPDataFrom(p, 1, true, EncodeCommand(Command{CommandField: CmdCEchoRSP, DataSetType: DataSetAbsent, Status: StatusSuccess}))
		}, "expected"},
		{"bad_status", func(p net.Conn) {
			_ = sendPDataFrom(p, 1, true, EncodeCommand(Command{CommandField: CmdNActionRSP, DataSetType: DataSetAbsent, Status: StatusProcessingFailure}))
		}, "status"},
	} {
		t.Run("receiveNRsp_"+tc.name, func(t *testing.T) {
			a, p := newTestAssoc(t, SOPStorageCommitmentPushModel)
			go tc.send(p)
			if _, err := receiveNRsp(a, CmdNActionRSP, "dicom.naction_failed", "N-ACTION"); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// ReceiveNEventReport unexpected command & dataset EOF & decode error.
	for _, tc := range []struct {
		name string
		send func(net.Conn)
	}{
		{"eof", func(p net.Conn) { _ = p.Close() }},
		{"bad_cmd", func(p net.Conn) { _ = sendPDataFrom(p, 1, true, badCmd) }},
		{"ds_eof", func(p net.Conn) {
			_ = sendPDataFrom(p, 1, true, EncodeCommand(Command{CommandField: CmdNEventReportRQ, DataSetType: DataSetPresent}))
			_ = p.Close()
		}},
		{"wrong_cmd", func(p net.Conn) {
			_ = sendPDataFrom(p, 1, true, EncodeCommand(Command{CommandField: CmdCEchoRQ, DataSetType: DataSetAbsent}))
		}},
	} {
		t.Run("ReceiveNEventReport_"+tc.name, func(t *testing.T) {
			a, p := newTestAssoc(t, SOPStorageCommitmentPushModel)
			go tc.send(p)
			if _, err := ReceiveNEventReport(context.Background(), a); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// CEcho / CStore / CFind / CGet non-success status & send errors on closed pipe.
	closedA, closedP := newTestAssoc(t, SOPVerification)
	_ = closedP.Close()
	if err := CEcho(context.Background(), closedA); err == nil {
		t.Fatal("expected CEcho send error")
	}
	aEcho, pEcho := newTestAssoc(t, SOPVerification)
	go func() {
		_, _, _, _ = (&Association{conn: pEcho, MaxPDU: DefaultMaxPDU}).ReceiveMessage()
		_ = sendPDataFrom(pEcho, 1, true, EncodeCommand(Command{CommandField: CmdCEchoRSP, DataSetType: DataSetAbsent, Status: StatusProcessingFailure}))
	}()
	if err := CEcho(context.Background(), aEcho); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected CEcho bad request status error, got %v", err)
	}

	aStore, pStore := newTestAssoc(t, SOPCTImageStorage)
	go func() {
		pa := &Association{conn: pStore, MaxPDU: DefaultMaxPDU}
		_, _, _, _ = pa.ReceiveMessage()
		_, _, _, _ = pa.ReceiveMessage()
		_ = sendPDataFrom(pStore, 1, true, EncodeCommand(Command{CommandField: CmdCStoreRSP, DataSetType: DataSetAbsent, Status: StatusFailed}))
	}()
	if err := CStore(context.Background(), aStore, SOPCTImageStorage, "1.2", []byte{1}); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected CStore failed status error, got %v", err)
	}

	aFind, pFind := newTestAssoc(t, SOPStudyRootFind)
	go func() {
		pa := &Association{conn: pFind, MaxPDU: DefaultMaxPDU}
		_, _, _, _ = pa.ReceiveMessage()
		_, _, _, _ = pa.ReceiveMessage()
		_ = sendPDataFrom(pFind, 1, true, EncodeCommand(Command{CommandField: CmdCFindRSP, DataSetType: DataSetAbsent, Status: StatusFailed}))
	}()
	if _, err := CFind(context.Background(), aFind, SOPStudyRootFind, []byte{1}); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected CFind failed status error, got %v", err)
	}

	aMove, pMove := newTestAssoc(t, SOPStudyRootMove)
	go func() {
		pa := &Association{conn: pMove, MaxPDU: DefaultMaxPDU}
		_, _, _, _ = pa.ReceiveMessage()
		_, _, _, _ = pa.ReceiveMessage()
		_ = sendPDataFrom(pMove, 1, true, EncodeCommand(Command{CommandField: CmdCMoveRSP, DataSetType: DataSetAbsent, Status: StatusFailed}))
	}()
	if _, err := CMove(context.Background(), aMove, SOPStudyRootMove, "DST", "1", []byte{1}, nil, ""); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected CMove failed status error, got %v", err)
	}

	aGet, pGet := newTestAssoc(t, SOPStudyRootGet)
	go func() {
		pa := &Association{conn: pGet, MaxPDU: DefaultMaxPDU}
		_, _, _, _ = pa.ReceiveMessage()
		_, _, _, _ = pa.ReceiveMessage()
		_ = sendPDataFrom(pGet, 1, true, EncodeCommand(Command{
			AffectedSOPClassUID:    SOPCTImageStorage,
			AffectedSOPInstanceUID: "1.2.3",
			CommandField:           CmdCStoreRQ,
			MessageID:              2,
			DataSetType:            DataSetPresent,
		}))
		_ = sendPDataFrom(pGet, 1, false, []byte{0xAA})
		_, _, _, _ = pa.ReceiveMessage() // C-STORE-RSP
		_ = sendPDataFrom(pGet, 1, true, EncodeCommand(Command{CommandField: CmdCGetRSP, DataSetType: DataSetAbsent, Status: StatusFailed}))
	}()
	if _, err := CGet(context.Background(), aGet, SOPStudyRootGet, []byte{1}, func(string, string, []byte) error {
		return errs.New(errs.KindInternal, "store_fail", "boom")
	}); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected CGet failed status error, got %v", err)
	}
}

func TestWave5AssociateWithRolesErrorPaths(t *testing.T) {
	ctx := context.Background()
	ctxs := []PresentationContextSpec{{ID: 1, AbstractSyntax: SOPVerification, TransferSyntaxes: []string{TSExplicitVRLE}}}

	if _, err := AssociateWithRoles(ctx, nil, "127.0.0.1:1", "", "SCP", ctxs, nil, 0); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for empty callingAE, got %v", err)
	}
	if _, err := AssociateWithRoles(ctx, nil, "127.0.0.1:1", "SCU", "BAD\\AE", ctxs, nil, 0); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for invalid calledAE, got %v", err)
	}
	if _, err := AssociateWithRoles(ctx, func(context.Context, string) (net.Conn, error) {
		return nil, errs.New(errs.KindBusy, "dial", "refused")
	}, "ignored", "SCU", "SCP", ctxs, nil, 0); !errs.HasKind(err, errs.KindBusy) {
		t.Fatalf("expected dial error, got %v", err)
	}

	// Write failure (peer closed before read).
	if _, err := AssociateWithRoles(ctx, func(context.Context, string) (net.Conn, error) {
		c, s := net.Pipe()
		_ = s.Close()
		return c, nil
	}, "ignored", "SCU", "SCP", ctxs, nil, 0); err == nil {
		t.Fatal("expected write failure")
	}

	// Read failure (peer reads RQ then closes).
	if _, err := AssociateWithRoles(ctx, func(context.Context, string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			_, _ = ReadPDU(s, MaxAllowedPDULen)
			_ = s.Close()
		}()
		return c, nil
	}, "ignored", "SCU", "SCP", ctxs, nil, 0); err == nil {
		t.Fatal("expected read failure")
	}

	// A-ASSOCIATE-RJ permanent -> KindForbidden, transient (Result=2) -> KindBusy.
	for _, tc := range []struct {
		result byte
		want   errs.Kind
	}{
		{1, errs.KindForbidden},
		{2, errs.KindBusy},
	} {
		_, err := AssociateWithRoles(ctx, func(context.Context, string) (net.Conn, error) {
			c, s := net.Pipe()
			go func() {
				_, _ = ReadPDU(s, MaxAllowedPDULen)
				_ = WritePDU(s, PDU{Type: PDUTypeAssociateRJ, Reject: &RejectPDU{Result: tc.result, Source: 1, Reason: 1}})
				_ = s.Close()
			}()
			return c, nil
		}, "ignored", "SCU", "SCP", ctxs, nil, 0)
		if !errs.HasKind(err, tc.want) {
			t.Fatalf("reject result=%d: got %v, want kind %v", tc.result, err, tc.want)
		}
	}

	// Unexpected PDU -> KindInternal.
	_, err := AssociateWithRoles(ctx, func(context.Context, string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			_, _ = ReadPDU(s, MaxAllowedPDULen)
			_ = WritePDU(s, PDU{Type: PDUTypeAbort, Abort: &AbortPDU{Source: 2, Reason: 0}})
			_ = s.Close()
		}()
		return c, nil
	}, "ignored", "SCU", "SCP", ctxs, nil, 0)
	if !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected KindInternal for unexpected PDU, got %v", err)
	}
}
