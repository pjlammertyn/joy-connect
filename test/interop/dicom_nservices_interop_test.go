//go:build interop

// SPDX-License-Identifier: MPL-2.0

package interop_test

import (
	"context"
	"testing"
	"time"

	dicomconn "github.com/pjlammertyn/joy-connect/internal/connector/dicom"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	"github.com/pjlammertyn/joy-connect/internal/dicom"
)

func TestInteropDICOMStorageCommitmentLive(t *testing.T) {
	addr := requireTCP(t, "INTEROP_DCMTK_COMMIT_ADDR", "127.0.0.1:11114")
	calledAE := envOrDefault("INTEROP_COMMIT_AET", "DCM4CHEE")
	callingAE := envOrDefault("INTEROP_CALLING_AET", "JOYCONNECT")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Store an instance via C-STORE then issue Storage Commitment N-ACTION over same association.
	assoc, err := dicom.Associate(ctx, nil, addr, callingAE, calledAE, []dicom.PresentationContextSpec{
		{ID: 1, AbstractSyntax: dicom.SOPCTImageStorage, TransferSyntaxes: []string{dicom.TSExplicitVRLE, dicom.TSImplicitVRLE}},
	}, dicom.DefaultMaxPDU)
	if err != nil {
		t.Fatalf("Associate(store): %v", err)
	}
	sopUID := dicomdt.NewUUIDDerivedUID()
	ds := buildMinimalDIMSEDataset(dicomdt.NewUUIDDerivedUID(), dicomdt.NewUUIDDerivedUID(), sopUID, "COMMIT-PT-01")
	if err := dicom.CStore(ctx, assoc, dicom.SOPCTImageStorage, sopUID, ds); err != nil {
		_ = assoc.Release()
		t.Fatalf("CStore: %v", err)
	}
	_ = assoc.Release()

	cli := &dicomconn.Client{CallingAE: callingAE, CalledAE: calledAE, Addr: addr}
	res, err := cli.CommitRequest(ctx, dicomdt.NewUUIDDerivedUID(), []dicomconn.SOPRef{
		{SOPClassUID: dicom.SOPCTImageStorage, SOPInstanceUID: sopUID},
	}, true)
	if err != nil || res.EventTypeID != dicomconn.StorageCommitEventSuccess || len(res.CommittedSOPs) != 1 {
		t.Fatalf("CommitRequest = (%+v, %v)", res, err)
	}
}

func TestInteropDICOMMPPSLive(t *testing.T) {
	addr := requireTCP(t, "INTEROP_DCMTK_MPPS_ADDR", "127.0.0.1:11115")
	calledAE := envOrDefault("INTEROP_MPPS_AET", "DCM4CHEE")
	callingAE := envOrDefault("INTEROP_CALLING_AET", "JOYCONNECT")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cli := &dicomconn.Client{CallingAE: callingAE, CalledAE: calledAE, Addr: addr}
	mppsUID := dicomdt.NewUUIDDerivedUID()

	initDoc := dicomdt.NewDocument(dicom.TSExplicitVRLE)
	initDoc.Strict = false
	_ = initDoc.Set("PatientID", "MPPS-PT-01")
	_ = initDoc.Set("Modality", "CT")
	_ = initDoc.Set("PerformedProcedureStepStatus", dicomconn.MPPSStatusInProgress)
	initRaw, _ := initDoc.Serialize()

	createdUID, err := cli.MPPSCreate(ctx, mppsUID, initRaw)
	if err != nil || createdUID == "" {
		t.Fatalf("MPPSCreate = (%q, %v)", createdUID, err)
	}

	endDoc := dicomdt.NewDocument(dicom.TSExplicitVRLE)
	endDoc.Strict = false
	_ = endDoc.Set("PerformedProcedureStepStatus", dicomconn.MPPSStatusCompleted)
	_ = endDoc.Set("EntranceDose", "100")
	endRaw, _ := endDoc.Serialize()
	if err := cli.MPPSSet(ctx, createdUID, endRaw); err != nil {
		t.Fatalf("MPPSSet = %v", err)
	}
}

