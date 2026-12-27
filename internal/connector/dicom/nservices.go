// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// Storage Commitment Push Model (1.2.840.10008.1.20.1) N-ACTION / N-EVENT-REPORT constants (PS3.4 Annex J).
const (
	StorageCommitActionRequest uint16 = 1

	StorageCommitEventSuccess uint16 = 1 // All referenced instances committed
	StorageCommitEventFailure uint16 = 2 // One or more referenced instances failed

	FailureProcessing                uint16 = 0x0110
	FailureNoSuchObjectInstance      uint16 = 0x0112
	FailureReferencedSOPClassNotSupp uint16 = 0x0122
	FailureClassInstanceConflict     uint16 = 0x0119
	FailureDuplicateTransactionUID   uint16 = 0x0131
	FailureResourceLimitation        uint16 = 0x0213
)

const (
	// MPPS (1.2.840.10008.3.1.2.3.3) status constants (PS3.4 Annex F).
	MPPSStatusInProgress   = "IN PROGRESS"
	MPPSStatusCompleted    = "COMPLETED"
	MPPSStatusDiscontinued = "DISCONTINUED"

	maxDICOMRecursionDepth = 32
)

// SOPRef identifies a referenced SOP Class + SOP Instance pair.
type SOPRef struct {
	SOPClassUID    string `json:"sop_class_uid"`
	SOPInstanceUID string `json:"sop_instance_uid"`
}

// FailedSOPRef records an uncommitted instance with its PS3.4 FailureReason code.
type FailedSOPRef struct {
	SOPClassUID    string `json:"sop_class_uid"`
	SOPInstanceUID string `json:"sop_instance_uid"`
	FailureReason  uint16 `json:"failure_reason"`
}

// CommitRequest represents a Storage Commitment N-ACTION Action Information dataset.
type CommitRequest struct {
	TransactionUID string   `json:"transaction_uid"`
	RetrieveAET    string   `json:"retrieve_ae,omitempty"`
	ReferencedSOPs []SOPRef `json:"referenced_sops"`
}

// CommitResult represents the outcome carried by Storage Commitment N-EVENT-REPORT-RQ.
type CommitResult struct {
	TransactionUID string         `json:"transaction_uid"`
	RetrieveAET    string         `json:"retrieve_ae,omitempty"`
	EventTypeID    uint16         `json:"event_type_id"`
	CommittedSOPs  []SOPRef       `json:"committed_sops"`
	FailedSOPs     []FailedSOPRef `json:"failed_sops,omitempty"`
}

// CommitRecord mirrors a persisted row in dicom_storage_commitments.
type CommitRecord struct {
	TransactionUID string
	FlowID         string
	CallingAE      string
	CalledAE       string
	Status         string
	ReportMode     string
	Result         CommitResult
	CreatedAtNs    int64
	CompletedAtNs  int64
}

// ReverseEndpoint describes a peer Storage Commitment SCP/SCU reverse N-EVENT-REPORT target.
type ReverseEndpoint struct {
	Addr      string
	CallingAE string
	CalledAE  string
}

// ReverseAEResolver resolves peer AE titles to reverse dial targets when N-EVENT-REPORT uses a separate association.
type ReverseAEResolver func(ctx context.Context, callingAE string) (ReverseEndpoint, bool)

// CommitVerifier optionally checks external storage (e.g., PACS C-FIND/archive) for a SOP instance.
type CommitVerifier func(ctx context.Context, ref SOPRef) (committed bool, failureReason uint16)

// StorageCommitmentStore tracks durably archived instances and Storage Commitment transactions in SQLite/PostgreSQL.
type StorageCommitmentStore struct {
	db    *sqlite.Store
	clock clock.Clock
}

// NewStorageCommitmentStore constructs a StorageCommitmentStore over db.
func NewStorageCommitmentStore(db *sqlite.Store, clk clock.Clock) *StorageCommitmentStore {
	if clk == nil {
		clk = clock.Real()
	}
	return &StorageCommitmentStore{db: db, clock: clk}
}

// RecordStoredInstance records a durably persisted DICOM SOP Instance eligible for Storage Commitment verification.
func (s *StorageCommitmentStore) RecordStoredInstance(ctx context.Context, flowID, sopClassUID, sopInstanceUID, blobSHA256, parquetFileID, pacsAE string) error {
	if s == nil || s.db == nil {
		return errs.New(errs.KindValidation, "dicom.commit_nil_store", "storage commitment store not configured")
	}
	if strings.TrimSpace(sopClassUID) == "" || strings.TrimSpace(sopInstanceUID) == "" {
		return errs.New(errs.KindValidation, "dicom.commit_missing_uid", "sop_class_uid and sop_instance_uid are required")
	}
	nowNs := s.clock.Now().UTC().UnixNano()
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO dicom_committed_instances(
					flow_id, sop_class_uid, sop_instance_uid, blob_sha256, parquet_file_id, pacs_ae, stored_at_ns
				) VALUES (?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(flow_id, sop_instance_uid) DO UPDATE SET
					sop_class_uid = excluded.sop_class_uid,
					blob_sha256 = CASE WHEN excluded.blob_sha256 != '' THEN excluded.blob_sha256 ELSE dicom_committed_instances.blob_sha256 END,
					parquet_file_id = CASE WHEN excluded.parquet_file_id != '' THEN excluded.parquet_file_id ELSE dicom_committed_instances.parquet_file_id END,
					pacs_ae = CASE WHEN excluded.pacs_ae != '' THEN excluded.pacs_ae ELSE dicom_committed_instances.pacs_ae END,
					stored_at_ns = excluded.stored_at_ns`,
				flowID, sopClassUID, sopInstanceUID, blobSHA256, parquetFileID, pacsAE, nowNs)
			return err
		},
	})
}

// EvaluateAndPersist verifies each requested SOP instance against durable storage (committed instances table,
// referenced blob/Parquet archive records, and optional external verifier) and persists the transaction.
func (s *StorageCommitmentStore) EvaluateAndPersist(
	ctx context.Context,
	flowID, callingAE, calledAE, reportMode string,
	req CommitRequest,
	extra CommitVerifier,
) (CommitResult, error) {
	if s == nil || s.db == nil {
		return CommitResult{}, errs.New(errs.KindValidation, "dicom.commit_nil_store", "storage commitment store not configured")
	}
	if strings.TrimSpace(req.TransactionUID) == "" {
		return CommitResult{}, errs.New(errs.KindValidation, "dicom.commit_missing_tx", "TransactionUID (0008,1195) is required")
	}
	if reportMode == "" {
		reportMode = "same_association"
	}

	var committed []SOPRef
	var failed []FailedSOPRef

	for _, ref := range req.ReferencedSOPs {
		ok, reason, err := s.verifyInstance(ctx, flowID, ref, extra)
		if err != nil {
			failed = append(failed, FailedSOPRef{
				SOPClassUID:    ref.SOPClassUID,
				SOPInstanceUID: ref.SOPInstanceUID,
				FailureReason:  FailureProcessing,
			})
			continue
		}
		if ok {
			committed = append(committed, ref)
		} else {
			if reason == 0 {
				reason = FailureNoSuchObjectInstance
			}
			failed = append(failed, FailedSOPRef{
				SOPClassUID:    ref.SOPClassUID,
				SOPInstanceUID: ref.SOPInstanceUID,
				FailureReason:  reason,
			})
		}
	}

	eventType := StorageCommitEventSuccess
	status := "completed"
	if len(failed) > 0 {
		eventType = StorageCommitEventFailure
		status = "partial_or_failed"
	}
	res := CommitResult{
		TransactionUID: req.TransactionUID,
		RetrieveAET:    calledAE,
		EventTypeID:    eventType,
		CommittedSOPs:  committed,
		FailedSOPs:     failed,
	}

	refJSON, _ := json.Marshal(committed)
	failJSON, _ := json.Marshal(failed)
	nowNs := s.clock.Now().UTC().UnixNano()

	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var existing string
			if err := tx.QueryRowContext(ctx, `SELECT transaction_uid FROM dicom_storage_commitments WHERE transaction_uid = ?`, req.TransactionUID).Scan(&existing); err == nil {
				return errs.New(errs.KindConflict, "dicom.duplicate_transaction_uid", fmt.Sprintf("duplicate TransactionUID %s", req.TransactionUID))
			}
			_, err := tx.ExecContext(ctx, `
				INSERT INTO dicom_storage_commitments(
					transaction_uid, flow_id, calling_ae, called_ae, status,
					referenced_json, failed_json, report_mode, created_at_ns, completed_at_ns
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				req.TransactionUID, flowID, callingAE, calledAE, status,
				string(refJSON), string(failJSON), reportMode, nowNs, nowNs)
			return err
		},
	})
	if err != nil {
		return CommitResult{}, err
	}
	return res, nil
}

func (s *StorageCommitmentStore) verifyInstance(ctx context.Context, flowID string, ref SOPRef, extra CommitVerifier) (bool, uint16, error) {
	if strings.TrimSpace(ref.SOPInstanceUID) == "" || strings.TrimSpace(ref.SOPClassUID) == "" {
		return false, FailureNoSuchObjectInstance, nil
	}

	var storedClass, blobSHA, pqID string
	var err error
	if flowID != "" {
		err = s.db.Reader().QueryRowContext(ctx, `
			SELECT sop_class_uid, blob_sha256, parquet_file_id
			FROM dicom_committed_instances
			WHERE flow_id = ? AND sop_instance_uid = ?`, flowID, ref.SOPInstanceUID).Scan(&storedClass, &blobSHA, &pqID)
	} else {
		err = s.db.Reader().QueryRowContext(ctx, `
			SELECT sop_class_uid, blob_sha256, parquet_file_id
			FROM dicom_committed_instances
			WHERE sop_instance_uid = ? LIMIT 1`, ref.SOPInstanceUID).Scan(&storedClass, &blobSHA, &pqID)
	}

	if err == nil {
		if storedClass != "" && storedClass != ref.SOPClassUID {
			return false, FailureClassInstanceConflict, nil
		}
		if blobSHA != "" {
			var bCount int
			_ = s.db.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM blobs WHERE sha256 = ?`, blobSHA).Scan(&bCount)
			if bCount == 0 {
				return false, FailureNoSuchObjectInstance, nil
			}
		}
		if pqID != "" {
			var pCount int
			_ = s.db.Reader().QueryRowContext(ctx, `SELECT COUNT(*) FROM parquet_files WHERE file_id = ? AND state = 'active'`, pqID).Scan(&pCount)
			if pCount == 0 {
				return false, FailureNoSuchObjectInstance, nil
			}
		}
		return true, 0, nil
	}

	if err != sql.ErrNoRows {
		return false, FailureProcessing, err
	}
	if extra != nil {
		ok, reason := extra(ctx, ref)
		return ok, reason, nil
	}
	return false, FailureNoSuchObjectInstance, nil
}

// GetTransaction loads a Storage Commitment record by TransactionUID.
func (s *StorageCommitmentStore) GetTransaction(ctx context.Context, txUID string) (CommitRecord, error) {
	if s == nil || s.db == nil {
		return CommitRecord{}, errs.New(errs.KindValidation, "dicom.commit_nil_store", "storage commitment store not configured")
	}
	var rec CommitRecord
	var refJSON, failJSON string
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT transaction_uid, flow_id, calling_ae, called_ae, status,
		       referenced_json, failed_json, report_mode, created_at_ns, completed_at_ns
		FROM dicom_storage_commitments
		WHERE transaction_uid = ?`, txUID).Scan(
		&rec.TransactionUID, &rec.FlowID, &rec.CallingAE, &rec.CalledAE, &rec.Status,
		&refJSON, &failJSON, &rec.ReportMode, &rec.CreatedAtNs, &rec.CompletedAtNs,
	)
	if err == sql.ErrNoRows {
		return CommitRecord{}, errs.New(errs.KindNotFound, "dicom.commit_not_found", fmt.Sprintf("transaction %q not found", txUID))
	}
	if err != nil {
		return CommitRecord{}, err
	}
	_ = json.Unmarshal([]byte(refJSON), &rec.Result.CommittedSOPs)
	_ = json.Unmarshal([]byte(failJSON), &rec.Result.FailedSOPs)
	rec.Result.TransactionUID = rec.TransactionUID
	rec.Result.RetrieveAET = rec.CalledAE
	rec.Result.EventTypeID = StorageCommitEventSuccess
	if len(rec.Result.FailedSOPs) > 0 {
		rec.Result.EventTypeID = StorageCommitEventFailure
	}
	return rec, nil
}

// DoseSummary extracts radiation dose attributes reported on an MPPS procedure step.
type DoseSummary struct {
	TotalTimeOfFluoroscopy  string `json:"total_time_of_fluoroscopy,omitempty"`
	TotalNumberOfExposures  string `json:"total_number_of_exposures,omitempty"`
	EntranceDose            string `json:"entrance_dose,omitempty"`
	AreaDoseProduct         string `json:"area_dose_product,omitempty"`
	CommentsOnRadiationDose string `json:"comments_on_radiation_dose,omitempty"`
}

// MPPSRecord mirrors a persisted row in dicom_mpps.
type MPPSRecord struct {
	FlowID             string      `json:"flow_id"`
	SOPInstanceUID     string      `json:"sop_instance_uid"`
	CallingAE          string      `json:"calling_ae"`
	PatientID          string      `json:"patient_id,omitempty"`
	AccessionNumber    string      `json:"accession_number,omitempty"`
	Modality           string      `json:"modality,omitempty"`
	PerformedStationAE string      `json:"performed_station_ae,omitempty"`
	Status             string      `json:"status"`
	DatasetJSON        string      `json:"dataset_json"`
	Dose               DoseSummary `json:"dose"`
	CreatedAtNs        int64       `json:"created_at_ns"`
	UpdatedAtNs        int64       `json:"updated_at_ns"`
}

// MPPSEvent is emitted to flow pipelines when a modality creates or updates an MPPS instance.
type MPPSEvent struct {
	Action             string            `json:"action"` // "N-CREATE" | "N-SET"
	FlowID             string            `json:"flow_id"`
	CallingAE          string            `json:"calling_ae"`
	SOPInstanceUID     string            `json:"sop_instance_uid"`
	Status             string            `json:"status"`
	PatientID          string            `json:"patient_id,omitempty"`
	AccessionNumber    string            `json:"accession_number,omitempty"`
	Modality           string            `json:"modality,omitempty"`
	PerformedStationAE string            `json:"performed_station_ae,omitempty"`
	Dose               DoseSummary       `json:"dose"`
	Document           *dicomdt.Document `json:"-"`
}

// MPPSStore manages Modality Performed Procedure Step (1.2.840.10008.3.1.2.3.3) state transitions in SQLite/PostgreSQL.
type MPPSStore struct {
	db    *sqlite.Store
	clock clock.Clock
}

// NewMPPSStore constructs an MPPSStore backed by db.
func NewMPPSStore(db *sqlite.Store, clk clock.Clock) *MPPSStore {
	if clk == nil {
		clk = clock.Real()
	}
	return &MPPSStore{db: db, clock: clk}
}

// HandleCreate validates and stores a new MPPS instance (status must be IN PROGRESS) and returns the DIMSE status code.
func (s *MPPSStore) HandleCreate(ctx context.Context, flowID, callingAE, sopInstanceUID string, rawDataset []byte) (MPPSEvent, uint16, error) {
	if s == nil || s.db == nil {
		return MPPSEvent{}, dicomnet.StatusProcessingFailure, errs.New(errs.KindValidation, "dicom.mpps_nil_store", "MPPS store not configured")
	}
	doc, err := DecodeDatasetDocument(rawDataset, dicomnet.TSExplicitVRLE)
	if err != nil {
		return MPPSEvent{}, dicomnet.StatusInvalidAttributeValue, err
	}
	doc.Strict = false

	uid := strings.TrimSpace(sopInstanceUID)
	if uid == "" {
		uid, _ = doc.Get("SOPInstanceUID")
		uid = strings.TrimSpace(uid)
	}
	if uid == "" {
		uid = dicomdt.NewUUIDDerivedUID()
	}
	_ = doc.Set("SOPClassUID", dicomnet.SOPMPPS)
	_ = doc.Set("SOPInstanceUID", uid)

	status, _ := doc.Get("PerformedProcedureStepStatus")
	status = strings.ToUpper(strings.TrimSpace(status))
	if status == "" {
		status = MPPSStatusInProgress
		_ = doc.Set("PerformedProcedureStepStatus", status)
	}
	if status != MPPSStatusInProgress {
		return MPPSEvent{}, dicomnet.StatusInvalidAttributeValue, errs.New(errs.KindValidation, "dicom.mpps_invalid_initial_status",
			fmt.Sprintf("MPPS N-CREATE initial status must be %q, got %q", MPPSStatusInProgress, status))
	}

	patID, _ := doc.Get("PatientID")
	accNum, _ := doc.Get("AccessionNumber")
	mod, _ := doc.Get("Modality")
	stationAE, _ := doc.Get("PerformedStationAETitle")
	dose := extractDoseSummary(doc)
	dsBytes, _ := doc.Serialize()
	doseBytes, _ := json.Marshal(dose)
	nowNs := s.clock.Now().UTC().UnixNano()

	var dimseStatus uint16 = dicomnet.StatusSuccess
	txErr := s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var existing string
			if err := tx.QueryRowContext(ctx, `SELECT sop_instance_uid FROM dicom_mpps WHERE flow_id = ? AND sop_instance_uid = ?`, flowID, uid).Scan(&existing); err == nil {
				dimseStatus = dicomnet.StatusDuplicateSOPInstance
				return nil
			}
			_, err := tx.ExecContext(ctx, `
				INSERT INTO dicom_mpps(
					flow_id, sop_instance_uid, calling_ae, patient_id, accession_number,
					modality, performed_station_ae, status, dataset_json, dose_json,
					created_at_ns, updated_at_ns
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				flowID, uid, callingAE, patID, accNum,
				mod, stationAE, status, string(dsBytes), string(doseBytes),
				nowNs, nowNs)
			return err
		},
	})
	if txErr != nil {
		return MPPSEvent{}, dicomnet.StatusProcessingFailure, txErr
	}
	if dimseStatus != dicomnet.StatusSuccess {
		return MPPSEvent{}, dimseStatus, errs.New(errs.KindConflict, "dicom.mpps_duplicate", fmt.Sprintf("MPPS instance %s already exists", uid))
	}

	return MPPSEvent{
		Action:             "N-CREATE",
		FlowID:             flowID,
		CallingAE:          callingAE,
		SOPInstanceUID:     uid,
		Status:             status,
		PatientID:          patID,
		AccessionNumber:    accNum,
		Modality:           mod,
		PerformedStationAE: stationAE,
		Dose:               dose,
		Document:           doc,
	}, dicomnet.StatusSuccess, nil
}

// HandleSet applies N-SET updates to an existing MPPS instance, enforcing valid state transitions
// and terminal immutability once COMPLETED or DISCONTINUED.
func (s *MPPSStore) HandleSet(ctx context.Context, flowID, callingAE, sopInstanceUID string, rawDataset []byte) (MPPSEvent, uint16, error) {
	if s == nil || s.db == nil {
		return MPPSEvent{}, dicomnet.StatusProcessingFailure, errs.New(errs.KindValidation, "dicom.mpps_nil_store", "MPPS store not configured")
	}
	uid := strings.TrimSpace(sopInstanceUID)
	if uid == "" {
		return MPPSEvent{}, dicomnet.StatusMissingAttribute, errs.New(errs.KindValidation, "dicom.mpps_missing_uid", "RequestedSOPInstanceUID is required for N-SET")
	}
	modDoc, err := DecodeDatasetDocument(rawDataset, dicomnet.TSExplicitVRLE)
	if err != nil {
		return MPPSEvent{}, dicomnet.StatusInvalidAttributeValue, err
	}
	modDoc.Strict = false

	nowNs := s.clock.Now().UTC().UnixNano()
	var merged *dicomdt.Document
	var nextStatus, patID, accNum, mod, stationAE string
	var dose DoseSummary
	var dimseStatus uint16 = dicomnet.StatusSuccess
	var stateErr error

	txErr := s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var curStatus, curJSON, curCalling string
			err := tx.QueryRowContext(ctx, `
				SELECT status, dataset_json, calling_ae
				FROM dicom_mpps
				WHERE flow_id = ? AND sop_instance_uid = ?`, flowID, uid).Scan(&curStatus, &curJSON, &curCalling)
			if err == sql.ErrNoRows {
				dimseStatus = dicomnet.StatusNoSuchSOPInstance
				stateErr = errs.New(errs.KindNotFound, "dicom.mpps_not_found", fmt.Sprintf("MPPS instance %s not found", uid))
				return nil
			}
			if err != nil {
				return err
			}
			if curStatus == MPPSStatusCompleted || curStatus == MPPSStatusDiscontinued {
				dimseStatus = dicomnet.StatusProcessingFailure
				stateErr = errs.New(errs.KindConflict, "dicom.mpps_terminal", fmt.Sprintf("MPPS instance %s is already %s and immutable", uid, curStatus))
				return nil
			}
			if curCalling != "" && callingAE != curCalling {
				dimseStatus = dicomnet.StatusProcessingFailure
				stateErr = errs.New(errs.KindForbidden, "dicom.mpps_calling_ae_mismatch", fmt.Sprintf("calling AE %q does not match MPPS owner %q", callingAE, curCalling))
				return nil
			}

			baseDoc, perr := dicomdt.ParseJSON([]byte(curJSON))
			if perr != nil {
				baseDoc = dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
			}
			baseDoc.Strict = false

			curPatID, _ := baseDoc.Get("PatientID")
			if newPatID, hasPID := modDoc.Get("PatientID"); hasPID && strings.TrimSpace(newPatID) != strings.TrimSpace(curPatID) {
				dimseStatus = dicomnet.StatusInvalidAttributeValue
				stateErr = errs.New(errs.KindValidation, "dicom.mpps_immutable_patient_id", "cannot mutate PatientID via MPPS N-SET")
				return nil
			}
			curAccNum, _ := baseDoc.Get("AccessionNumber")
			if newAccNum, hasAcc := modDoc.Get("AccessionNumber"); hasAcc && strings.TrimSpace(newAccNum) != strings.TrimSpace(curAccNum) {
				dimseStatus = dicomnet.StatusInvalidAttributeValue
				stateErr = errs.New(errs.KindValidation, "dicom.mpps_immutable_accession_number", "cannot mutate AccessionNumber via MPPS N-SET")
				return nil
			}

			for tag, el := range modDoc.Elements {
				baseDoc.Elements[tag] = el
			}

			nextStatus = curStatus
			if ns, ok := modDoc.Get("PerformedProcedureStepStatus"); ok && strings.TrimSpace(ns) != "" {
				cand := strings.ToUpper(strings.TrimSpace(ns))
				switch cand {
				case MPPSStatusInProgress, MPPSStatusCompleted, MPPSStatusDiscontinued:
					nextStatus = cand
					_ = baseDoc.Set("PerformedProcedureStepStatus", nextStatus)
				default:
					dimseStatus = dicomnet.StatusInvalidAttributeValue
					stateErr = errs.New(errs.KindValidation, "dicom.mpps_bad_status", fmt.Sprintf("invalid MPPS status %q", cand))
					return nil
				}
			}

			merged = baseDoc
			patID, _ = baseDoc.Get("PatientID")
			accNum, _ = baseDoc.Get("AccessionNumber")
			mod, _ = baseDoc.Get("Modality")
			stationAE, _ = baseDoc.Get("PerformedStationAETitle")
			dose = extractDoseSummary(baseDoc)
			if callingAE == "" {
				callingAE = curCalling
			}
			dsBytes, _ := baseDoc.Serialize()
			doseBytes, _ := json.Marshal(dose)

			_, err = tx.ExecContext(ctx, `
				UPDATE dicom_mpps
				SET status = ?, patient_id = ?, accession_number = ?, modality = ?,
				    performed_station_ae = ?, dataset_json = ?, dose_json = ?, updated_at_ns = ?
				WHERE flow_id = ? AND sop_instance_uid = ?`,
				nextStatus, patID, accNum, mod, stationAE, string(dsBytes), string(doseBytes), nowNs, flowID, uid)
			return err
		},
	})
	if txErr != nil {
		return MPPSEvent{}, dicomnet.StatusProcessingFailure, txErr
	}
	if stateErr != nil {
		return MPPSEvent{}, dimseStatus, stateErr
	}

	return MPPSEvent{
		Action:             "N-SET",
		FlowID:             flowID,
		CallingAE:          callingAE,
		SOPInstanceUID:     uid,
		Status:             nextStatus,
		PatientID:          patID,
		AccessionNumber:    accNum,
		Modality:           mod,
		PerformedStationAE: stationAE,
		Dose:               dose,
		Document:           merged,
	}, dicomnet.StatusSuccess, nil
}

// Get retrieves an MPPS record from dicom_mpps.
func (s *MPPSStore) Get(ctx context.Context, flowID, sopInstanceUID string) (MPPSRecord, error) {
	if s == nil || s.db == nil {
		return MPPSRecord{}, errs.New(errs.KindValidation, "dicom.mpps_nil_store", "MPPS store not configured")
	}
	var rec MPPSRecord
	var doseJSON string
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT flow_id, sop_instance_uid, calling_ae, patient_id, accession_number,
		       modality, performed_station_ae, status, dataset_json, dose_json, created_at_ns, updated_at_ns
		FROM dicom_mpps
		WHERE flow_id = ? AND sop_instance_uid = ?`, flowID, sopInstanceUID).Scan(
		&rec.FlowID, &rec.SOPInstanceUID, &rec.CallingAE, &rec.PatientID, &rec.AccessionNumber,
		&rec.Modality, &rec.PerformedStationAE, &rec.Status, &rec.DatasetJSON, &doseJSON,
		&rec.CreatedAtNs, &rec.UpdatedAtNs,
	)
	if err == sql.ErrNoRows {
		return MPPSRecord{}, errs.New(errs.KindNotFound, "dicom.mpps_not_found", fmt.Sprintf("MPPS %q not found", sopInstanceUID))
	}
	if err != nil {
		return MPPSRecord{}, err
	}
	_ = json.Unmarshal([]byte(doseJSON), &rec.Dose)
	return rec, nil
}

func extractDoseSummary(doc *dicomdt.Document) DoseSummary {
	if doc == nil {
		return DoseSummary{}
	}
	get := func(k string) string {
		v, _ := doc.Get(k)
		return strings.TrimSpace(v)
	}
	return DoseSummary{
		TotalTimeOfFluoroscopy:  get("TotalTimeOfFluoroscopy"),
		TotalNumberOfExposures:  get("TotalNumberOfExposures"),
		EntranceDose:            get("EntranceDose"),
		AreaDoseProduct:         get("ImageAndFluoroscopyAreaDoseProduct"),
		CommentsOnRadiationDose: get("CommentsOnRadiationDose"),
	}
}

// --- Dual JSON + Explicit VR LE wire serialization helpers ---

// EncodeCommitRequestJSON encodes a Storage Commitment N-ACTION dataset as PS3.18 Canonical DICOM JSON.
func EncodeCommitRequestJSON(req CommitRequest) ([]byte, error) {
	doc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	doc.Strict = false
	_ = doc.Set("TransactionUID", req.TransactionUID)
	if req.RetrieveAET != "" {
		_ = doc.Set("RetrieveAETitle", req.RetrieveAET)
	}
	if len(req.ReferencedSOPs) > 0 {
		items := make([]any, 0, len(req.ReferencedSOPs))
		for _, r := range req.ReferencedSOPs {
			items = append(items, map[string]any{
				"00081150": map[string]any{"vr": "UI", "Value": []any{r.SOPClassUID}},
				"00081155": map[string]any{"vr": "UI", "Value": []any{r.SOPInstanceUID}},
			})
		}
		doc.Elements["00081199"] = &dicomdt.ElementJSON{VR: "SQ", Value: items}
	}
	return doc.Serialize()
}

// EncodeCommitRequestBinary encodes a Storage Commitment N-ACTION dataset in Explicit VR Little Endian wire format.
func EncodeCommitRequestBinary(req CommitRequest) []byte {
	var b bytes.Buffer
	writeExpTag(&b, 0x0008, 0x1195, "UI", req.TransactionUID, 0x00)
	if req.RetrieveAET != "" {
		writeExpTag(&b, 0x0008, 0x0054, "AE", req.RetrieveAET, ' ')
	}
	if len(req.ReferencedSOPs) > 0 {
		var seq bytes.Buffer
		for _, ref := range req.ReferencedSOPs {
			var item bytes.Buffer
			writeExpTag(&item, 0x0008, 0x1150, "UI", ref.SOPClassUID, 0x00)
			writeExpTag(&item, 0x0008, 0x1155, "UI", ref.SOPInstanceUID, 0x00)
			writeSeqItem(&seq, item.Bytes())
		}
		writeExpSQ(&b, 0x0008, 0x1199, seq.Bytes())
	}
	return b.Bytes()
}

// DecodeCommitRequest decodes Storage Commitment N-ACTION payloads from either DICOM JSON or binary wire format.
func DecodeCommitRequest(raw []byte) (CommitRequest, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return CommitRequest{}, errs.New(errs.KindValidation, "dicom.empty_commit_req", "empty commit request dataset")
	}
	doc, err := DecodeDatasetDocument(trimmed, dicomnet.TSExplicitVRLE)
	if err != nil {
		return CommitRequest{}, err
	}
	txUID, _ := doc.Get("TransactionUID")
	retAE, _ := doc.Get("RetrieveAETitle")
	return CommitRequest{
		TransactionUID: strings.TrimSpace(txUID),
		RetrieveAET:    strings.TrimSpace(retAE),
		ReferencedSOPs: extractSOPSequence(doc, "00081199"),
	}, nil
}

// EncodeCommitResultJSON encodes a Storage Commitment N-EVENT-REPORT dataset as PS3.18 DICOM JSON.
func EncodeCommitResultJSON(res CommitResult) ([]byte, error) {
	doc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	doc.Strict = false
	_ = doc.Set("TransactionUID", res.TransactionUID)
	if res.RetrieveAET != "" {
		_ = doc.Set("RetrieveAETitle", res.RetrieveAET)
	}
	if len(res.CommittedSOPs) > 0 {
		items := make([]any, 0, len(res.CommittedSOPs))
		for _, r := range res.CommittedSOPs {
			items = append(items, map[string]any{
				"00081150": map[string]any{"vr": "UI", "Value": []any{r.SOPClassUID}},
				"00081155": map[string]any{"vr": "UI", "Value": []any{r.SOPInstanceUID}},
			})
		}
		doc.Elements["00081199"] = &dicomdt.ElementJSON{VR: "SQ", Value: items}
	}
	if len(res.FailedSOPs) > 0 {
		items := make([]any, 0, len(res.FailedSOPs))
		for _, f := range res.FailedSOPs {
			items = append(items, map[string]any{
				"00081150": map[string]any{"vr": "UI", "Value": []any{f.SOPClassUID}},
				"00081155": map[string]any{"vr": "UI", "Value": []any{f.SOPInstanceUID}},
				"00081197": map[string]any{"vr": "US", "Value": []any{float64(f.FailureReason)}},
			})
		}
		doc.Elements["00081198"] = &dicomdt.ElementJSON{VR: "SQ", Value: items}
	}
	return doc.Serialize()
}

// EncodeCommitResultBinary encodes a Storage Commitment N-EVENT-REPORT dataset in Explicit VR LE binary format.
func EncodeCommitResultBinary(res CommitResult) []byte {
	var b bytes.Buffer
	if res.RetrieveAET != "" {
		writeExpTag(&b, 0x0008, 0x0054, "AE", res.RetrieveAET, ' ')
	}
	writeExpTag(&b, 0x0008, 0x1195, "UI", res.TransactionUID, 0x00)
	if len(res.FailedSOPs) > 0 {
		var seq bytes.Buffer
		for _, f := range res.FailedSOPs {
			var item bytes.Buffer
			writeExpTag(&item, 0x0008, 0x1150, "UI", f.SOPClassUID, 0x00)
			writeExpTag(&item, 0x0008, 0x1155, "UI", f.SOPInstanceUID, 0x00)
			writeExpUS(&item, 0x0008, 0x1197, f.FailureReason)
			writeSeqItem(&seq, item.Bytes())
		}
		writeExpSQ(&b, 0x0008, 0x1198, seq.Bytes())
	}
	if len(res.CommittedSOPs) > 0 {
		var seq bytes.Buffer
		for _, r := range res.CommittedSOPs {
			var item bytes.Buffer
			writeExpTag(&item, 0x0008, 0x1150, "UI", r.SOPClassUID, 0x00)
			writeExpTag(&item, 0x0008, 0x1155, "UI", r.SOPInstanceUID, 0x00)
			writeSeqItem(&seq, item.Bytes())
		}
		writeExpSQ(&b, 0x0008, 0x1199, seq.Bytes())
	}
	return b.Bytes()
}

// DecodeCommitResult decodes a Storage Commitment N-EVENT-REPORT dataset from either JSON or binary wire format.
func DecodeCommitResult(raw []byte, eventTypeID uint16) (CommitResult, error) {
	doc, err := DecodeDatasetDocument(bytes.TrimSpace(raw), dicomnet.TSExplicitVRLE)
	if err != nil {
		return CommitResult{}, err
	}
	txUID, _ := doc.Get("TransactionUID")
	retAE, _ := doc.Get("RetrieveAETitle")
	committed := extractSOPSequence(doc, "00081199")
	failed := extractFailedSOPSequence(doc, "00081198")
	if eventTypeID == 0 {
		eventTypeID = StorageCommitEventSuccess
		if len(failed) > 0 {
			eventTypeID = StorageCommitEventFailure
		}
	}
	return CommitResult{
		TransactionUID: strings.TrimSpace(txUID),
		RetrieveAET:    strings.TrimSpace(retAE),
		EventTypeID:    eventTypeID,
		CommittedSOPs:  committed,
		FailedSOPs:     failed,
	}, nil
}

// EncodeDocumentExplicitLE serializes a flat/nested Document in Explicit VR Little Endian DIMSE format.
func EncodeDocumentExplicitLE(doc *dicomdt.Document) []byte {
	return encodeDocumentExplicitLEDepth(doc, 0)
}

func encodeDocumentExplicitLEDepth(doc *dicomdt.Document, depth int) []byte {
	if doc == nil || depth > maxDICOMRecursionDepth {
		return nil
	}
	tags := make([]string, 0, len(doc.Elements))
	for t := range doc.Elements {
		tags = append(tags, t)
	}
	sort.Strings(tags)

	var b bytes.Buffer
	for _, tHex := range tags {
		g, e, err := dicomdt.ParseTagUint16(tHex)
		if err != nil || g == 0x0002 {
			continue
		}
		el := doc.Elements[tHex]
		if el == nil {
			continue
		}
		if el.VR == "SQ" {
			var seq bytes.Buffer
			for _, rawItem := range el.Value {
				if m, ok := rawItem.(map[string]any); ok {
					subDoc := mapToDoc(m)
					writeSeqItem(&seq, encodeDocumentExplicitLEDepth(subDoc, depth+1))
				}
			}
			writeExpSQ(&b, g, e, seq.Bytes())
			continue
		}
		if el.VR == "US" && len(el.Value) > 0 {
			if fv, ok := asFloat64(el.Value[0]); ok {
				writeExpUS(&b, g, e, uint16(fv))
				continue
			}
		}
		vals, _ := doc.Get(tHex)
		pad := byte(' ')
		if el.VR == "UI" || el.VR == "OB" {
			pad = 0x00
		}
		writeExpTag(&b, g, e, normalizeVR(el.VR), vals, pad)
	}
	return b.Bytes()
}

// DecodeDatasetDocument parses either PS3.18 Canonical DICOM JSON or binary Explicit/Implicit VR LE DIMSE bytes.
func DecodeDatasetDocument(raw []byte, tsUID string) (*dicomdt.Document, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return dicomdt.NewDocument(tsUID), nil
	}
	if trimmed[0] == '{' {
		return dicomdt.ParseJSON(trimmed)
	}
	doc := dicomdt.NewDocument(tsUID)
	doc.Strict = false
	if err := parseBinaryElements(raw, tsUID == dicomnet.TSImplicitVRLE, doc.Elements); err != nil {
		return nil, err
	}
	return doc, nil
}

func parseBinaryElements(b []byte, implicit bool, dst map[string]*dicomdt.ElementJSON) error {
	_, err := parseBinaryElementsDepth(b, implicit, dst, 0)
	return err
}

func parseBinaryElementsDepth(b []byte, implicit bool, dst map[string]*dicomdt.ElementJSON, depth int) (int, error) {
	if depth > maxDICOMRecursionDepth {
		return 0, fmt.Errorf("DICOM dataset recursion depth exceeds %d", maxDICOMRecursionDepth)
	}
	pos := uint64(0)
	total := uint64(len(b))
	for total-pos >= 8 {
		g := binary.LittleEndian.Uint16(b[pos : pos+2])
		e := binary.LittleEndian.Uint16(b[pos+2 : pos+4])
		if g == 0xFFFE && (e == 0xE00D || e == 0xE0DD) {
			pos += 8
			return int(pos), nil
		}
		var vr string
		var vlen uint32
		if implicit {
			_, defVR, err := dicomdt.ResolveTag(dicomdt.FormatTag(g, e))
			if err != nil {
				defVR = "UN"
			}
			vr = defVR
			vlen = binary.LittleEndian.Uint32(b[pos+4 : pos+8])
			pos += 8
		} else {
			vr = string(b[pos+4 : pos+6])
			if isLongExplicitVR(vr) {
				if total-pos < 12 {
					return int(pos), fmt.Errorf("truncated long explicit VR element (%04X,%04X)", g, e)
				}
				vlen = binary.LittleEndian.Uint32(b[pos+8 : pos+12])
				pos += 12
			} else {
				vlen = uint32(binary.LittleEndian.Uint16(b[pos+6 : pos+8]))
				pos += 8
			}
		}

		tHex := dicomdt.FormatTag(g, e)
		if vr == "SQ" {
			items, nextPos, err := parseBinarySQDepth(b, int(pos), vlen, implicit, depth+1)
			if err != nil {
				return int(pos), err
			}
			dst[tHex] = &dicomdt.ElementJSON{VR: "SQ", Value: items}
			pos = uint64(nextPos) // #nosec G115 -- slice offset bounded within len(b)
			continue
		}
		if vlen == 0xFFFFFFFF || uint64(vlen) > total-pos {
			return int(pos), fmt.Errorf("invalid binary value length %d for (%04X,%04X)", vlen, g, e)
		}
		valBytes := b[pos : pos+uint64(vlen)]
		pos += uint64(vlen)

		switch vr {
		case "US":
			var vals []any
			for i := 0; i+2 <= len(valBytes); i += 2 {
				vals = append(vals, float64(binary.LittleEndian.Uint16(valBytes[i:i+2])))
			}
			dst[tHex] = &dicomdt.ElementJSON{VR: vr, Value: vals}
		case "UL":
			var vals []any
			for i := 0; i+4 <= len(valBytes); i += 4 {
				vals = append(vals, float64(binary.LittleEndian.Uint32(valBytes[i:i+4])))
			}
			dst[tHex] = &dicomdt.ElementJSON{VR: vr, Value: vals}
		case "PN":
			s := strings.TrimRight(string(valBytes), " \x00")
			dst[tHex] = &dicomdt.ElementJSON{VR: vr, Value: []any{map[string]any{"Alphabetic": s}}}
		default:
			s := strings.TrimRight(string(valBytes), " \x00")
			dst[tHex] = &dicomdt.ElementJSON{VR: vr, Value: []any{s}}
		}
	}
	return int(pos), nil
}

func parseBinarySQDepth(b []byte, start int, sqLen uint32, implicit bool, depth int) ([]any, int, error) {
	if depth > maxDICOMRecursionDepth {
		return nil, start, fmt.Errorf("DICOM sequence recursion depth exceeds %d", maxDICOMRecursionDepth)
	}
	pos := uint64(start) // #nosec G115 -- slice offset bounded within len(b)
	end := uint64(len(b))
	if sqLen != 0xFFFFFFFF {
		if uint64(sqLen) > end-pos {
			return nil, int(pos), fmt.Errorf("truncated SQ length %d", sqLen) // #nosec G115 -- slice offset bounded within len(b)
		}
		end = pos + uint64(sqLen)
	}
	var items []any
	for end-pos >= 8 {
		g := binary.LittleEndian.Uint16(b[pos : pos+2])
		e := binary.LittleEndian.Uint16(b[pos+2 : pos+4])
		ilen := binary.LittleEndian.Uint32(b[pos+4 : pos+8])
		pos += 8
		if g == 0xFFFE && e == 0xE0DD {
			return items, int(pos), nil // #nosec G115 -- slice offset bounded within len(b)
		}
		if g != 0xFFFE || e != 0xE000 {
			break
		}
		itemEnd := end
		if ilen != 0xFFFFFFFF {
			if uint64(ilen) > end-pos {
				return nil, int(pos), fmt.Errorf("truncated SQ item length %d", ilen) // #nosec G115 -- slice offset bounded within len(b)
			}
			itemEnd = pos + uint64(ilen)
		}
		subElems := make(map[string]*dicomdt.ElementJSON)
		consumed, err := parseBinaryElementsDepth(b[pos:itemEnd], implicit, subElems, depth+1)
		if err != nil {
			return nil, int(pos), err // #nosec G115 -- slice offset bounded within len(b)
		}
		m := make(map[string]any, len(subElems))
		for k, v := range subElems {
			m[k] = v
		}
		items = append(items, m)
		if ilen != 0xFFFFFFFF {
			pos = itemEnd
		} else {
			if consumed <= 0 {
				return nil, int(pos), fmt.Errorf("unterminated undefined-length SQ item") // #nosec G115 -- slice offset bounded within len(b)
			}
			pos += uint64(consumed)
		}
	}
	return items, int(end), nil // #nosec G115 -- slice offset bounded within len(b)
}

func extractSOPSequence(doc *dicomdt.Document, seqTag string) []SOPRef {
	el := doc.Elements[seqTag]
	if el == nil || len(el.Value) == 0 {
		return nil
	}
	out := make([]SOPRef, 0, len(el.Value))
	for _, rawItem := range el.Value {
		m, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		sub := mapToDoc(m)
		sc, _ := sub.Get("00081150")
		si, _ := sub.Get("00081155")
		if strings.TrimSpace(sc) != "" || strings.TrimSpace(si) != "" {
			out = append(out, SOPRef{
				SOPClassUID:    strings.TrimSpace(sc),
				SOPInstanceUID: strings.TrimSpace(si),
			})
		}
	}
	return out
}

func extractFailedSOPSequence(doc *dicomdt.Document, seqTag string) []FailedSOPRef {
	el := doc.Elements[seqTag]
	if el == nil || len(el.Value) == 0 {
		return nil
	}
	out := make([]FailedSOPRef, 0, len(el.Value))
	for _, rawItem := range el.Value {
		m, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		sub := mapToDoc(m)
		sc, _ := sub.Get("00081150")
		si, _ := sub.Get("00081155")
		frStr, _ := sub.Get("00081197")
		reason := FailureNoSuchObjectInstance
		if n, err := strconv.ParseUint(strings.TrimSpace(frStr), 10, 16); err == nil && n > 0 {
			reason = uint16(n)
		}
		out = append(out, FailedSOPRef{
			SOPClassUID:    strings.TrimSpace(sc),
			SOPInstanceUID: strings.TrimSpace(si),
			FailureReason:  reason,
		})
	}
	return out
}

func mapToDoc(m map[string]any) *dicomdt.Document {
	d := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	d.Strict = false
	for k, v := range m {
		if ej, ok := v.(*dicomdt.ElementJSON); ok {
			d.Elements[k] = ej
			continue
		}
		raw, err := json.Marshal(v)
		if err != nil {
			continue
		}
		var ej dicomdt.ElementJSON
		if json.Unmarshal(raw, &ej) == nil {
			tag, _, err := dicomdt.ResolveTag(k)
			if err == nil {
				d.Elements[tag] = &ej
			}
		}
	}
	return d
}

func asFloat64(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func isLongExplicitVR(vr string) bool {
	switch vr {
	case "OB", "OD", "OF", "OL", "OW", "SQ", "UC", "UR", "UT", "UN":
		return true
	default:
		return false
	}
}

func normalizeVR(vr string) string {
	if len(vr) == 2 {
		return vr
	}
	return "UN"
}

func writeExpTag(w *bytes.Buffer, g, e uint16, vr, val string, pad byte) {
	raw := []byte(val)
	if len(raw)%2 == 1 {
		raw = append(raw, pad)
	}
	if isLongExplicitVR(vr) {
		var hdr [12]byte
		binary.LittleEndian.PutUint16(hdr[0:2], g)
		binary.LittleEndian.PutUint16(hdr[2:4], e)
		hdr[4], hdr[5] = vr[0], vr[1]
		binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(raw))) // #nosec G115 -- DICOM wire-format element length encoding
		w.Write(hdr[:])
		w.Write(raw)
		return
	}
	var hdr [8]byte
	binary.LittleEndian.PutUint16(hdr[0:2], g)
	binary.LittleEndian.PutUint16(hdr[2:4], e)
	hdr[4], hdr[5] = vr[0], vr[1]
	binary.LittleEndian.PutUint16(hdr[6:8], uint16(len(raw))) // #nosec G115 -- DICOM wire-format short-VR element length encoding
	w.Write(hdr[:])
	w.Write(raw)
}

func writeExpUS(w *bytes.Buffer, g, e uint16, v uint16) {
	var hdr [10]byte
	binary.LittleEndian.PutUint16(hdr[0:2], g)
	binary.LittleEndian.PutUint16(hdr[2:4], e)
	hdr[4], hdr[5] = 'U', 'S'
	binary.LittleEndian.PutUint16(hdr[6:8], 2)
	binary.LittleEndian.PutUint16(hdr[8:10], v)
	w.Write(hdr[:])
}

func writeExpSQ(w *bytes.Buffer, g, e uint16, items []byte) {
	var hdr [12]byte
	binary.LittleEndian.PutUint16(hdr[0:2], g)
	binary.LittleEndian.PutUint16(hdr[2:4], e)
	hdr[4], hdr[5] = 'S', 'Q'
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(items))) // #nosec G115 -- DICOM wire-format sequence length encoding
	w.Write(hdr[:])
	w.Write(items)
}

func writeSeqItem(w *bytes.Buffer, payload []byte) {
	var hdr [8]byte
	binary.LittleEndian.PutUint16(hdr[0:2], 0xFFFE)
	binary.LittleEndian.PutUint16(hdr[2:4], 0xE000)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(payload))) // #nosec G115 -- DICOM wire-format item length encoding
	w.Write(hdr[:])
	w.Write(payload)
}
