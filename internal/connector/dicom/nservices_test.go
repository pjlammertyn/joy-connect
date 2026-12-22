// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"database/sql"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func openTestNServicesDB(t *testing.T) (*sqlite.Store, *blob.Store, clock.Clock) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC))
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(dir, "nservices.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	blobs, err := blob.NewStore(blob.StoreOptions{RootDir: filepath.Join(dir, "blobs"), DB: db, Clock: clk})
	if err != nil {
		t.Fatalf("blob.NewStore: %v", err)
	}
	return db, blobs, clk
}

func seedTestFlowRow(t *testing.T, db *sqlite.Store, flowID string) {
	t.Helper()
	if err := db.Submit(context.Background(), sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO flows(id, name, definition_json, definition_hash, created_at_ns, updated_at_ns) VALUES (?, ?, '{}', 'h', 1, 1)`,
				flowID, flowID,
			)
			return err
		},
	}); err != nil {
		t.Fatalf("seed flow %s: %v", flowID, err)
	}
}

func TestStorageCommitmentPushModel_SameAndReverseAssociation(t *testing.T) {
	ctx := context.Background()
	db, blobs, clk := openTestNServicesDB(t)
	cs := NewStorageCommitmentStore(db, clk)

	// Record one instance backed by an actual stored blob.
	ref, _, err := blobs.Put(ctx, bytes.NewReader([]byte("DICOM-IMAGE-BYTES")), blob.PutOptions{Type: "application/dicom", Owner: "test"})
	if err != nil {
		t.Fatalf("blob.Put: %v", err)
	}
	storedUID := dicomdt.NewUUIDDerivedUID()
	missingUID := dicomdt.NewUUIDDerivedUID()
	wrongClassUID := dicomdt.NewUUIDDerivedUID()

	if err := cs.RecordStoredInstance(ctx, "flow-commit", dicomnet.SOPCTImageStorage, storedUID, ref.Hex(), "", "JOY_PACS"); err != nil {
		t.Fatalf("RecordStoredInstance(1): %v", err)
	}
	if err := cs.RecordStoredInstance(ctx, "flow-commit", dicomnet.SOPCTImageStorage, wrongClassUID, "", "", "JOY_PACS"); err != nil {
		t.Fatalf("RecordStoredInstance(2): %v", err)
	}

	// Binary encode/decode sanity check
	binReq := EncodeCommitRequestBinary(CommitRequest{
		TransactionUID: "1.2.840.999.10",
		RetrieveAET:    "JOY_PACS",
		ReferencedSOPs: []SOPRef{{SOPClassUID: dicomnet.SOPCTImageStorage, SOPInstanceUID: storedUID}},
	})
	decReq, err := DecodeCommitRequest(binReq)
	if err != nil || decReq.TransactionUID != "1.2.840.999.10" || len(decReq.ReferencedSOPs) != 1 || decReq.ReferencedSOPs[0].SOPInstanceUID != storedUID {
		t.Fatalf("DecodeCommitRequest binary = (%+v, %v)", decReq, err)
	}

	// 1. Same-association N-ACTION + N-EVENT-REPORT over net.Pipe()
	scpSame := NewSCP(SCPConfig{
		CalledAEs:         []string{"JOY_PACS"},
		StorageCommitment: true,
		CommitStore:       cs,
		CommitFlowID:      "flow-commit",
	}, blobs)

	client := &Client{
		CallingAE: "MODALITY_1",
		CalledAE:  "JOY_PACS",
		Addr:      "pipe-same",
		Dial: func(context.Context, string) (net.Conn, error) {
			c, s := net.Pipe()
			go func() { _ = scpSame.ServeConn(ctx, s, nil, nil) }()
			return c, nil
		},
	}

	resSame, err := client.CommitRequest(ctx, "1.2.840.999.100", []SOPRef{
		{SOPClassUID: dicomnet.SOPCTImageStorage, SOPInstanceUID: storedUID},
		{SOPClassUID: dicomnet.SOPCTImageStorage, SOPInstanceUID: missingUID},
		{SOPClassUID: "1.2.840.10008.5.1.4.1.1.4", SOPInstanceUID: wrongClassUID},
	}, true)
	if err != nil {
		t.Fatalf("CommitRequest(same_assoc): %v", err)
	}
	if resSame.EventTypeID != StorageCommitEventFailure || len(resSame.CommittedSOPs) != 1 || len(resSame.FailedSOPs) != 2 {
		t.Fatalf("unexpected same-association commit result: %+v", resSame)
	}
	if resSame.CommittedSOPs[0].SOPInstanceUID != storedUID {
		t.Fatalf("committed UID = %s, want %s", resSame.CommittedSOPs[0].SOPInstanceUID, storedUID)
	}
	if resSame.FailedSOPs[0].FailureReason != FailureNoSuchObjectInstance || resSame.FailedSOPs[1].FailureReason != FailureClassInstanceConflict {
		t.Fatalf("unexpected failure reasons: %+v", resSame.FailedSOPs)
	}

	// Verify persisted DB record and duplicate TransactionUID rejection.
	dbRec, err := cs.GetTransaction(ctx, "1.2.840.999.100")
	if err != nil || dbRec.ReportMode != "same_association" || dbRec.Status != "partial_or_failed" {
		t.Fatalf("GetTransaction = (%+v, %v)", dbRec, err)
	}
	if _, dupErr := cs.EvaluateAndPersist(ctx, "flow-commit", "M", "P", "same_association", CommitRequest{TransactionUID: "1.2.840.999.100"}, nil); !errs.HasKind(dupErr, errs.KindConflict) {
		t.Fatalf("expected conflict on duplicate TransactionUID, got %v", dupErr)
	}

	// 2. Reverse-association N-EVENT-REPORT (all committed -> EventTypeID == 1)
	revReportCh := make(chan dicomnet.NEventReportRequest, 1)
	revDial := func(_ context.Context, addr string) (net.Conn, error) {
		if addr != "modality-rev:11113" {
			return nil, errs.New(errs.KindNotFound, "bad_rev_addr", addr)
		}
		c, s := net.Pipe()
		go func() {
			sa, aErr := dicomnet.Accept(ctx, s, []string{"MODALITY_1"}, map[string][]string{
				dicomnet.SOPStorageCommitmentPushModel: {dicomnet.TSExplicitVRLE, dicomnet.TSImplicitVRLE},
			}, dicomnet.DefaultMaxPDU)
			if aErr != nil {
				return
			}
			_ = dicomnet.ServeDIMSE(ctx, sa, dicomnet.Handlers{
				OnNEventReport: func(_ context.Context, _ *dicomnet.Association, req dicomnet.NEventReportRequest) (dicomnet.NResponse, error) {
					revReportCh <- req
					return dicomnet.NResponse{Status: dicomnet.StatusSuccess}, nil
				},
			})
		}()
		return c, nil
	}

	scpRev := NewSCP(SCPConfig{
		CalledAEs:         []string{"JOY_PACS"},
		StorageCommitment: true,
		CommitStore:       cs,
		CommitFlowID:      "flow-commit",
		Dial:              revDial,
		ReverseAEResolver: func(_ context.Context, callingAE string) (ReverseEndpoint, bool) {
			if callingAE == "MODALITY_1" {
				return ReverseEndpoint{Addr: "modality-rev:11113", CallingAE: "JOY_PACS", CalledAE: "MODALITY_1"}, true
			}
			return ReverseEndpoint{}, false
		},
	}, blobs)

	clientRev := &Client{
		CallingAE: "MODALITY_1",
		CalledAE:  "JOY_PACS",
		Addr:      "pipe-scp",
		Dial: func(context.Context, string) (net.Conn, error) {
			c, s := net.Pipe()
			go func() { _ = scpRev.ServeConn(ctx, s, nil, nil) }()
			return c, nil
		},
	}

	if _, err := clientRev.CommitRequest(ctx, "1.2.840.999.200", []SOPRef{{SOPClassUID: dicomnet.SOPCTImageStorage, SOPInstanceUID: storedUID}}, false); err != nil {
		t.Fatalf("CommitRequest(reverse): %v", err)
	}
	select {
	case ev := <-revReportCh:
		dec, derr := DecodeCommitResult(ev.Dataset, ev.EventTypeID)
		if derr != nil || dec.EventTypeID != StorageCommitEventSuccess || dec.TransactionUID != "1.2.840.999.200" || len(dec.CommittedSOPs) != 1 {
			t.Fatalf("reverse N-EVENT-REPORT decoded = (%+v, %v)", dec, derr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for reverse-association N-EVENT-REPORT")
	}
}

func TestMPPS_LifecycleAndLuaModule(t *testing.T) {
	ctx := context.Background()
	db, blobs, clk := openTestNServicesDB(t)
	seedTestFlowRow(t, db, "flow-mpps")

	mpps := NewMPPSStore(db, clk)
	cs := NewStorageCommitmentStore(db, clk)
	sopUID := dicomdt.NewUUIDDerivedUID()
	if err := cs.RecordStoredInstance(ctx, "flow-mpps", dicomnet.SOPCTImageStorage, sopUID, "", "", "RIS_SCP"); err != nil {
		t.Fatal(err)
	}

	var events []MPPSEvent
	scp := NewSCP(SCPConfig{
		CalledAEs:         []string{"RIS_SCP"},
		MPPSProvider:      true,
		MPPSStore:         mpps,
		MPPSFlowID:        "flow-mpps",
		StorageCommitment: true,
		CommitStore:       cs,
		CommitFlowID:      "flow-mpps",
		OnMPPSEvent: func(_ context.Context, ev MPPSEvent) {
			events = append(events, ev)
		},
	}, blobs)

	dialFn := func(context.Context, string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() { _ = scp.ServeConn(ctx, s, nil, nil) }()
		return c, nil
	}

	cli := &Client{CallingAE: "CT_SCANNER", CalledAE: "RIS_SCP", Addr: "pipe", Dial: dialFn}

	// Reject initial status != IN PROGRESS
	badInit := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	badInit.Strict = false
	_ = badInit.Set("PerformedProcedureStepStatus", MPPSStatusCompleted)
	badBytes, _ := badInit.Serialize()
	if _, err := cli.MPPSCreate(ctx, dicomdt.NewUUIDDerivedUID(), badBytes); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected invalid initial status rejection, got %v", err)
	}

	// N-CREATE IN PROGRESS
	mppsDoc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	mppsDoc.Strict = false
	_ = mppsDoc.Set("PatientID", "PT-MPPS-1")
	_ = mppsDoc.Set("AccessionNumber", "ACC-44")
	_ = mppsDoc.Set("Modality", "CT")
	_ = mppsDoc.Set("PerformedStationAETitle", "CT_SCANNER")
	_ = mppsDoc.Set("PerformedProcedureStepStatus", MPPSStatusInProgress)
	initBytes, _ := mppsDoc.Serialize()

	mppsUID := dicomdt.NewUUIDDerivedUID()
	createdUID, err := cli.MPPSCreate(ctx, mppsUID, initBytes)
	if err != nil || createdUID != mppsUID {
		t.Fatalf("MPPSCreate = (%q, %v)", createdUID, err)
	}
	// Duplicate N-CREATE fails
	if _, dupErr := cli.MPPSCreate(ctx, mppsUID, initBytes); !errs.HasKind(dupErr, errs.KindBadRequest) {
		t.Fatalf("expected duplicate N-CREATE failure, got %v", dupErr)
	}

	// N-SET -> COMPLETED with radiation dose attributes
	compDoc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	compDoc.Strict = false
	_ = compDoc.Set("PerformedProcedureStepStatus", MPPSStatusCompleted)
	_ = compDoc.Set("TotalNumberOfExposures", "4")
	_ = compDoc.Set("EntranceDose", "120")
	_ = compDoc.Set("ImageAndFluoroscopyAreaDoseProduct", "0.45")
	_ = compDoc.Set("CommentsOnRadiationDose", "CTDIvol=12.4 mGy")
	compBytes, _ := compDoc.Serialize()

	if err := cli.MPPSSet(ctx, mppsUID, compBytes); err != nil {
		t.Fatalf("MPPSSet(COMPLETED): %v", err)
	}
	// Terminal state is immutable
	if err := cli.MPPSSet(ctx, mppsUID, compBytes); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected terminal immutability rejection, got %v", err)
	}

	rec, err := mpps.Get(ctx, "flow-mpps", mppsUID)
	if err != nil || rec.Status != MPPSStatusCompleted || rec.PatientID != "PT-MPPS-1" ||
		rec.Dose.AreaDoseProduct != "0.45" || rec.Dose.EntranceDose != "120" {
		t.Fatalf("unexpected persisted MPPS record: (%+v, %v)", rec, err)
	}
	if len(events) != 2 || events[0].Action != "N-CREATE" || events[1].Action != "N-SET" || events[1].Dose.TotalNumberOfExposures != "4" {
		t.Fatalf("unexpected forwarded MPPS events: %+v", events)
	}

	// Also verify DISCONTINUED transition and Lua helpers dicom.commit_request & dicom.mpps_event
	cStore, err := connections.NewStore(db, clk, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cStore.UpsertProfile(ctx, connections.Profile{
		Name: "ris_pacs", Kind: connections.KindDICOMAE, Enabled: true,
		Config: map[string]any{"ae_title": "RIS_SCP", "host": "ris.local", "port": float64(11112)},
	}); err != nil {
		t.Fatal(err)
	}
	g, err := cStore.UpsertGrant(ctx, "flow-mpps", "ris_pacs", []string{"storage_commit", "mpps"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cStore.ApproveGrant(ctx, g.ID, "admin"); err != nil {
		t.Fatal(err)
	}

	reg := modules.NewRegistry(modules.Dependencies{
		Connections: cStore, DB: db, Clock: clk,
		Extra: map[string]modules.ExtraInstaller{
			"dicom": NewLuaInstaller(LuaDeps{Connections: cStore, Blobs: blobs, DB: db, Dial: dialFn, Clock: clk}),
		},
	})
	eng := script.NewEngine(script.EngineOptions{
		ExtraBaseInstaller:       reg.InstallBase,
		ExtraInvocationInstaller: reg.InstallInvocation,
	})

	luaMPPSUID := dicomdt.NewUUIDDerivedUID()
	compScript, err := eng.Compile(ctx, script.Source{
		Name: "dicom_n_lua",
		Kind: script.KindPreprocessor,
		Code: `
function preprocess(raw, ctx)
  local cres, cerr = dicom.commit_request("ris_pacs", {
    { sop_class_uid = "` + dicomnet.SOPCTImageStorage + `", sop_instance_uid = "` + sopUID + `" }
  }, { transaction_uid = "1.2.840.999.888", wait = true })
  assert(cres ~= nil and cerr == nil, "commit_request ok: " .. tostring(cerr))
  local parsed = json.decode(cres)
  assert(parsed.event_type_id == 1 and #parsed.committed_sops == 1, "committed 1")

  local uid, merr = dicom.mpps_event("ris_pacs", "create", "` + luaMPPSUID + `", [[{"00100020":{"vr":"LO","Value":["PT-LUA"]}}]])
  assert(uid == "` + luaMPPSUID + `" and merr == nil, "mpps create ok")
  local ok, serr = dicom.mpps_event("ris_pacs", "set", uid, [[{"00400252":{"vr":"CS","Value":["DISCONTINUED"]}}]])
  assert(ok and serr == nil, "mpps discontinue ok")
  return raw
end
`,
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer compScript.Close()

	if _, err := eng.Run(ctx, compScript, script.Input{
		FlowID:     "flow-mpps",
		RawString:  "{}",
		ExtContext: &modules.CallContext{FlowID: "flow-mpps", Connector: true, Context: ctx},
	}); err != nil {
		t.Fatalf("Lua dicom N-services failed: %v", err)
	}

	discRec, err := mpps.Get(ctx, "flow-mpps", luaMPPSUID)
	if err != nil || discRec.Status != MPPSStatusDiscontinued {
		t.Fatalf("expected DISCONTINUED MPPS via Lua, got (%+v, %v)", discRec, err)
	}
}
