// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"net"
	"slices"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func TestRoleSelectionPDURoundTripAndCommandEncoding(t *testing.T) {
	var buf bytes.Buffer
	orig := PDU{
		Type: PDUTypeAssociateRQ,
		Associate: &AssociatePDU{
			CalledAE:  "PACS_SCP",
			CallingAE: "MOD_SCU",
			Contexts: []PresentationContextSpec{
				{ID: 1, AbstractSyntax: SOPStorageCommitmentPushModel, TransferSyntaxes: []string{TSExplicitVRLE}},
			},
			RoleSelections: []RoleSelectionSpec{
				{SOPClassUID: SOPStorageCommitmentPushModel, SCURole: true, SCPRole: true},
			},
			MaxPDULength: DefaultMaxPDU,
		},
	}
	if err := WritePDU(&buf, orig); err != nil {
		t.Fatalf("WritePDU: %v", err)
	}
	got, err := ReadPDU(&buf, DefaultMaxPDU)
	if err != nil {
		t.Fatalf("ReadPDU: %v", err)
	}
	if len(got.Associate.RoleSelections) != 1 {
		t.Fatalf("expected 1 role selection, got %+v", got.Associate.RoleSelections)
	}
	rs := got.Associate.RoleSelections[0]
	if rs.SOPClassUID != SOPStorageCommitmentPushModel || !rs.SCURole || !rs.SCPRole {
		t.Fatalf("unexpected decoded role selection: %+v", rs)
	}

	rawCmd := EncodeCommand(Command{
		RequestedSOPClassUID:    SOPMPPS,
		CommandField:            CmdNSetRQ,
		MessageID:               7,
		DataSetType:             DataSetPresent,
		RequestedSOPInstanceUID: "1.2.840.999.77",
		EventTypeID:             2,
		ActionTypeID:            1,
	})
	dec, err := DecodeCommand(rawCmd)
	if err != nil {
		t.Fatalf("DecodeCommand: %v", err)
	}
	if dec.RequestedSOPClassUID != SOPMPPS || dec.CommandField != CmdNSetRQ ||
		dec.RequestedSOPInstanceUID != "1.2.840.999.77" || dec.EventTypeID != 2 || dec.ActionTypeID != 1 {
		t.Fatalf("unexpected decoded DIMSE-N command: %+v", dec)
	}

	cs := DefaultConformanceStatement()
	for _, sop := range []string{SOPStorageCommitmentPushModel, SOPMPPS} {
		if !slices.Contains(cs.SupportedSOPClasses, sop) {
			t.Fatalf("DefaultConformanceStatement missing SOP %s", sop)
		}
	}
	for _, op := range []string{"N-ACTION", "N-EVENT-REPORT", "N-CREATE", "N-SET"} {
		if !slices.Contains(cs.SupportedDIMSEOperations, op) {
			t.Fatalf("DefaultConformanceStatement missing op %s", op)
		}
	}
}

func TestDIMSE_NActionNEventReportNCreateAndNSet(t *testing.T) {
	ctx := context.Background()
	cliConn, srvConn := net.Pipe()
	srvErr := make(chan error, 1)

	supported := map[string][]string{
		SOPStorageCommitmentPushModel: {TSExplicitVRLE, TSImplicitVRLE},
		SOPMPPS:                       {TSExplicitVRLE, TSImplicitVRLE},
	}

	go func() {
		sa, err := Accept(ctx, srvConn, []string{"PACS"}, supported, DefaultMaxPDU)
		if err != nil {
			srvErr <- err
			return
		}
		created := false
		srvErr <- ServeDIMSE(ctx, sa, Handlers{
			OnNAction: func(_ context.Context, assoc *Association, req NActionRequest) (NResponse, func(), error) {
				after := func() {
					_ = func() error {
						_, eerr := NEventReport(ctx, assoc, SOPStorageCommitmentPushModel, req.RequestedSOPInstanceUID, 1, []byte(`{"ok":true}`))
						return eerr
					}()
				}
				return NResponse{
					Status:                 StatusSuccess,
					AffectedSOPClassUID:    req.RequestedSOPClassUID,
					AffectedSOPInstanceUID: req.RequestedSOPInstanceUID,
					ActionTypeID:           req.ActionTypeID,
				}, after, nil
			},
			OnNCreate: func(_ context.Context, _ *Association, req NCreateRequest) (NResponse, error) {
				if created {
					return NResponse{Status: StatusDuplicateSOPInstance}, nil
				}
				created = true
				uid := req.AffectedSOPInstanceUID
				if uid == "" {
					uid = "1.2.840.999.100"
				}
				return NResponse{
					Status:                 StatusSuccess,
					AffectedSOPClassUID:    req.AffectedSOPClassUID,
					AffectedSOPInstanceUID: uid,
				}, nil
			},
			OnNSet: func(_ context.Context, _ *Association, req NSetRequest) (NResponse, error) {
				return NResponse{
					Status:                 StatusSuccess,
					AffectedSOPClassUID:    req.RequestedSOPClassUID,
					AffectedSOPInstanceUID: req.RequestedSOPInstanceUID,
				}, nil
			},
		})
	}()

	contexts := []PresentationContextSpec{
		{ID: 1, AbstractSyntax: SOPStorageCommitmentPushModel, TransferSyntaxes: []string{TSExplicitVRLE}},
		{ID: 3, AbstractSyntax: SOPMPPS, TransferSyntaxes: []string{TSExplicitVRLE}},
	}
	roles := []RoleSelectionSpec{
		{SOPClassUID: SOPStorageCommitmentPushModel, SCURole: true, SCPRole: true},
	}
	assoc, err := AssociateWithRoles(ctx, func(context.Context, string) (net.Conn, error) { return cliConn, nil },
		"pipe", "MOD_A", "PACS", contexts, roles, DefaultMaxPDU)
	if err != nil {
		t.Fatalf("AssociateWithRoles: %v", err)
	}
	if !assoc.Roles[SOPStorageCommitmentPushModel].SCPRole {
		t.Fatalf("expected negotiated SCP role for reverse/same-assoc N-EVENT-REPORT: %+v", assoc.Roles)
	}

	// N-ACTION + same-association N-EVENT-REPORT
	actResp, err := NAction(ctx, assoc, SOPStorageCommitmentPushModel, SOPStorageCommitmentPushModelInstance, 1, []byte(`{"tx":"1.2"}`))
	if err != nil || actResp.Status != StatusSuccess {
		t.Fatalf("NAction = (%+v, %v)", actResp, err)
	}
	evReq, err := ReceiveNEventReport(ctx, assoc)
	if err != nil || evReq.EventTypeID != 1 || string(evReq.Dataset) != `{"ok":true}` {
		t.Fatalf("ReceiveNEventReport = (%+v, %v)", evReq, err)
	}

	// N-CREATE + duplicate check + N-SET
	crResp, err := NCreate(ctx, assoc, SOPMPPS, "", []byte(`{"status":"IN PROGRESS"}`))
	if err != nil || crResp.AffectedSOPInstanceUID != "1.2.840.999.100" {
		t.Fatalf("NCreate = (%+v, %v)", crResp, err)
	}
	if _, dupErr := NCreate(ctx, assoc, SOPMPPS, "1.2.840.999.100", nil); !errs.HasKind(dupErr, errs.KindBadRequest) {
		t.Fatalf("expected duplicate MPPS failure, got %v", dupErr)
	}
	setResp, err := NSet(ctx, assoc, SOPMPPS, crResp.AffectedSOPInstanceUID, []byte(`{"status":"COMPLETED"}`))
	if err != nil || setResp.Status != StatusSuccess {
		t.Fatalf("NSet = (%+v, %v)", setResp, err)
	}

	if err := assoc.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if serr := <-srvErr; serr != nil {
		t.Fatalf("ServeDIMSE: %v", serr)
	}
}

