// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	jclk "github.com/pjlammertyn/joy-connect/internal/clock"
	dicomconn "github.com/pjlammertyn/joy-connect/internal/connector/dicom"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestDICOMNServicesEngineDestinations(t *testing.T) {
	ctx := context.Background()
	clk := jclk.NewFake(time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC))
	dir := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(dir, "cp.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	blobs, err := blob.NewStore(blob.StoreOptions{RootDir: filepath.Join(dir, "blobs"), DB: db, Clock: clk})
	if err != nil {
		t.Fatalf("blob.NewStore: %v", err)
	}
	flowStore, err := flows.NewStore(db, clk, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	liveStore, err := livestore.New(db, clk, nil)
	if err != nil {
		t.Fatal(err)
	}

	commitStore := dicomconn.NewStorageCommitmentStore(db, clk)
	mppsStore := dicomconn.NewMPPSStore(db, clk)
	sopInst := dicomdt.NewUUIDDerivedUID()
	if err := commitStore.RecordStoredInstance(ctx, "scp-flow", dicomnet.SOPCTImageStorage, sopInst, "", "", "REMOTE_SCP"); err != nil {
		t.Fatal(err)
	}

	scp := dicomconn.NewSCP(dicomconn.SCPConfig{
		CalledAEs:         []string{"REMOTE_SCP"},
		StorageCommitment: true,
		CommitStore:       commitStore,
		CommitFlowID:      "scp-flow",
		MPPSProvider:      true,
		MPPSStore:         mppsStore,
		MPPSFlowID:        "scp-flow",
	}, blobs)

	mgr, err := NewManager(Options{
		Flows: flowStore,
		Live:  liveStore,
		DB:    db,
		Blobs: blobs,
		Clock: clk,
		DICOMDial: func(context.Context, string) (net.Conn, error) {
			c, s := net.Pipe()
			go func() { _ = scp.ServeConn(ctx, s, nil, nil) }()
			return c, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Shutdown(ctx) }()

	// 1. dicom-commit destination
	flCommit, err := flowStore.Create(ctx, flows.CreateInput{
		Name:    "commit-out",
		Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in", Kind: flows.NodeInput, Type: "memory", InboundType: "dicom", OutboundType: "dicom"},
				{
					ID: "cm", Kind: flows.NodeOutput, Type: "dicom-commit", OutboundType: "dicom",
					Queue:      &flows.QueueConfig{Mode: "never"},
					Properties: json.RawMessage(`{"calling_ae":"ENG_SCU","called_ae":"REMOTE_SCP","addr":"pipe:11112","wait_same_assoc":true}`),
				},
			},
			Edges: []flows.Edge{{From: "in", To: "cm"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.StartFlow(ctx, flCommit.ID); err != nil {
		t.Fatal(err)
	}
	reqBytes, err := dicomconn.EncodeCommitRequestJSON(dicomconn.CommitRequest{
		TransactionUID: "1.2.840.999.300",
		ReferencedSOPs: []dicomconn.SOPRef{{SOPClassUID: dicomnet.SOPCTImageStorage, SOPInstanceUID: sopInst}},
	})
	if err != nil {
		t.Fatal(err)
	}
	resC, err := mgr.SubmitMessage(ctx, flCommit.ID, "in", reqBytes, nil)
	if err != nil || !resC.Accepted {
		t.Fatalf("SubmitMessage dicom-commit = (%+v, %v)", resC, err)
	}
	txRec, err := commitStore.GetTransaction(ctx, "1.2.840.999.300")
	if err != nil || txRec.Status != "completed" || len(txRec.Result.CommittedSOPs) != 1 {
		t.Fatalf("expected committed tx record, got (%+v, %v)", txRec, err)
	}

	// 2. dicom-mpps destination (auto infers create vs set from PerformedProcedureStepStatus)
	flMPPS, err := flowStore.Create(ctx, flows.CreateInput{
		Name:    "mpps-out",
		Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in", Kind: flows.NodeInput, Type: "memory", InboundType: "dicom", OutboundType: "dicom"},
				{
					ID: "mp", Kind: flows.NodeOutput, Type: "dicom-mpps", OutboundType: "dicom",
					Queue:      &flows.QueueConfig{Mode: "never"},
					Properties: json.RawMessage(`{"calling_ae":"ENG_SCU","called_ae":"REMOTE_SCP","addr":"pipe:11112"}`),
				},
			},
			Edges: []flows.Edge{{From: "in", To: "mp"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.StartFlow(ctx, flMPPS.ID); err != nil {
		t.Fatal(err)
	}

	mppsUID := dicomdt.NewUUIDDerivedUID()
	doc1 := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	doc1.Strict = false
	_ = doc1.Set("SOPInstanceUID", mppsUID)
	_ = doc1.Set("PatientID", "P-ENG-MPPS")
	_ = doc1.Set("PerformedProcedureStepStatus", dicomconn.MPPSStatusInProgress)
	b1, _ := doc1.Serialize()
	if resM1, err := mgr.SubmitMessage(ctx, flMPPS.ID, "in", b1, nil); err != nil || !resM1.Accepted {
		t.Fatalf("SubmitMessage mpps create = (%+v, %v)", resM1, err)
	}

	doc2 := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	doc2.Strict = false
	_ = doc2.Set("SOPInstanceUID", mppsUID)
	_ = doc2.Set("PerformedProcedureStepStatus", dicomconn.MPPSStatusCompleted)
	_ = doc2.Set("EntranceDose", "85")
	b2, _ := doc2.Serialize()
	if resM2, err := mgr.SubmitMessage(ctx, flMPPS.ID, "in", b2, nil); err != nil || !resM2.Accepted {
		t.Fatalf("SubmitMessage mpps set = (%+v, %v)", resM2, err)
	}

	mRec, err := mppsStore.Get(ctx, "scp-flow", mppsUID)
	if err != nil || mRec.Status != dicomconn.MPPSStatusCompleted || mRec.Dose.EntranceDose != "85" {
		t.Fatalf("expected COMPLETED MPPS via engine, got (%+v, %v)", mRec, err)
	}
}
