// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

const (
	CmdCStoreRQ        uint16 = 0x0001
	CmdCStoreRSP       uint16 = 0x8001
	CmdCGetRQ          uint16 = 0x0010
	CmdCGetRSP         uint16 = 0x8010
	CmdCFindRQ         uint16 = 0x0020
	CmdCFindRSP        uint16 = 0x8020
	CmdCMoveRQ         uint16 = 0x0021
	CmdCMoveRSP        uint16 = 0x8021
	CmdCEchoRQ         uint16 = 0x0030
	CmdCEchoRSP        uint16 = 0x8030
	CmdCCancelRQ       uint16 = 0x0FFF
	CmdNEventReportRQ  uint16 = 0x0100
	CmdNEventReportRSP uint16 = 0x8100
	CmdNGetRQ          uint16 = 0x0110
	CmdNGetRSP         uint16 = 0x8110
	CmdNSetRQ          uint16 = 0x0120
	CmdNSetRSP         uint16 = 0x8120
	CmdNActionRQ       uint16 = 0x0130
	CmdNActionRSP      uint16 = 0x8130
	CmdNCreateRQ       uint16 = 0x0140
	CmdNCreateRSP      uint16 = 0x8140
	CmdNDeleteRQ       uint16 = 0x0150
	CmdNDeleteRSP      uint16 = 0x8150

	DataSetPresent uint16 = 0x0000
	DataSetAbsent  uint16 = 0x0101

	StatusSuccess               uint16 = 0x0000
	StatusPending               uint16 = 0xFF00
	StatusPendingWarning        uint16 = 0xFF01
	StatusCancel                uint16 = 0xFE00
	StatusFailed                uint16 = 0xC000
	StatusInvalidAttributeValue uint16 = 0x0106
	StatusProcessingFailure     uint16 = 0x0110
	StatusDuplicateSOPInstance  uint16 = 0x0111
	StatusNoSuchSOPInstance     uint16 = 0x0112
	StatusNoSuchEventType       uint16 = 0x0113
	StatusMissingAttribute      uint16 = 0x0120
	StatusSOPClassNotSupported  uint16 = 0x0122
	StatusNoSuchActionType      uint16 = 0x0123
)

// Command represents a PS3.7 Group 0000 DIMSE command element set.
type Command struct {
	AffectedSOPClassUID       string
	RequestedSOPClassUID      string
	CommandField              uint16
	MessageID                 uint16
	MessageIDBeingRespondedTo uint16
	MoveDestination           string
	Priority                  uint16
	DataSetType               uint16
	Status                    uint16
	AffectedSOPInstanceUID    string
	RequestedSOPInstanceUID   string
	EventTypeID               uint16
	ActionTypeID              uint16
	CompletedSubOps           uint16
	RemainingSubOps           uint16
	FailedSubOps              uint16
}

// EncodeCommand serializes cmd in Implicit VR Little Endian Group 0000 format.
func EncodeCommand(cmd Command) []byte {
	var body bytes.Buffer
	if cmd.AffectedSOPClassUID != "" {
		writeCmdString(&body, 0x0002, cmd.AffectedSOPClassUID)
	}
	if cmd.RequestedSOPClassUID != "" {
		writeCmdString(&body, 0x0003, cmd.RequestedSOPClassUID)
	}
	writeCmdU16(&body, 0x0100, cmd.CommandField)
	if cmd.MessageID != 0 {
		writeCmdU16(&body, 0x0110, cmd.MessageID)
	}
	if cmd.MessageIDBeingRespondedTo != 0 {
		writeCmdU16(&body, 0x0120, cmd.MessageIDBeingRespondedTo)
	}
	if cmd.MoveDestination != "" {
		writeCmdString(&body, 0x0600, cmd.MoveDestination)
	}
	if cmd.CommandField == CmdCStoreRQ || cmd.CommandField == CmdCFindRQ || cmd.CommandField == CmdCMoveRQ || cmd.CommandField == CmdCGetRQ {
		writeCmdU16(&body, 0x0700, cmd.Priority)
	}
	writeCmdU16(&body, 0x0800, cmd.DataSetType)
	if cmd.CommandField&0x8000 != 0 {
		writeCmdU16(&body, 0x0900, cmd.Status)
	}
	if cmd.AffectedSOPInstanceUID != "" {
		writeCmdString(&body, 0x1000, cmd.AffectedSOPInstanceUID)
	}
	if cmd.RequestedSOPInstanceUID != "" {
		writeCmdString(&body, 0x1001, cmd.RequestedSOPInstanceUID)
	}
	if cmd.EventTypeID != 0 {
		writeCmdU16(&body, 0x1002, cmd.EventTypeID)
	}
	if cmd.ActionTypeID != 0 {
		writeCmdU16(&body, 0x1008, cmd.ActionTypeID)
	}
	if cmd.RemainingSubOps > 0 {
		writeCmdU16(&body, 0x1020, cmd.RemainingSubOps)
	}
	if cmd.CompletedSubOps > 0 {
		writeCmdU16(&body, 0x1021, cmd.CompletedSubOps)
	}
	if cmd.FailedSubOps > 0 {
		writeCmdU16(&body, 0x1022, cmd.FailedSubOps)
	}

	var out bytes.Buffer
	writeCmdU32(&out, 0x0000, uint32(body.Len())) // #nosec G115 -- DICOM DIMSE command group length fits in uint32
	out.Write(body.Bytes())
	return out.Bytes()
}

// DecodeCommand parses Group 0000 Implicit VR LE bytes into Command.
func DecodeCommand(raw []byte) (Command, error) {
	var c Command
	pos := uint64(0)
	total := uint64(len(raw))
	for total-pos >= 8 {
		grp := binary.LittleEndian.Uint16(raw[pos : pos+2])
		elem := binary.LittleEndian.Uint16(raw[pos+2 : pos+4])
		vlen := uint64(binary.LittleEndian.Uint32(raw[pos+4 : pos+8]))
		pos += 8
		if vlen > total-pos {
			return c, fmt.Errorf("truncated DIMSE command tag (%04X,%04X)", grp, elem)
		}
		val := raw[pos : pos+vlen]
		pos += vlen
		if grp != 0x0000 {
			continue
		}
		switch elem {
		case 0x0002:
			c.AffectedSOPClassUID = trimDICOMString(val)
		case 0x0003:
			c.RequestedSOPClassUID = trimDICOMString(val)
		case 0x0100:
			if len(val) >= 2 {
				c.CommandField = binary.LittleEndian.Uint16(val)
			}
		case 0x0110:
			if len(val) >= 2 {
				c.MessageID = binary.LittleEndian.Uint16(val)
			}
		case 0x0120:
			if len(val) >= 2 {
				c.MessageIDBeingRespondedTo = binary.LittleEndian.Uint16(val)
			}
		case 0x0600:
			c.MoveDestination = trimDICOMString(val)
		case 0x0700:
			if len(val) >= 2 {
				c.Priority = binary.LittleEndian.Uint16(val)
			}
		case 0x0800:
			if len(val) >= 2 {
				c.DataSetType = binary.LittleEndian.Uint16(val)
			}
		case 0x0900:
			if len(val) >= 2 {
				c.Status = binary.LittleEndian.Uint16(val)
			}
		case 0x1000:
			c.AffectedSOPInstanceUID = trimDICOMString(val)
		case 0x1001:
			c.RequestedSOPInstanceUID = trimDICOMString(val)
		case 0x1002:
			if len(val) >= 2 {
				c.EventTypeID = binary.LittleEndian.Uint16(val)
			}
		case 0x1008:
			if len(val) >= 2 {
				c.ActionTypeID = binary.LittleEndian.Uint16(val)
			}
		case 0x1020:
			if len(val) >= 2 {
				c.RemainingSubOps = binary.LittleEndian.Uint16(val)
			}
		case 0x1021:
			if len(val) >= 2 {
				c.CompletedSubOps = binary.LittleEndian.Uint16(val)
			}
		case 0x1022:
			if len(val) >= 2 {
				c.FailedSubOps = binary.LittleEndian.Uint16(val)
			}
		}
	}
	return c, nil
}

// CEcho executes a DIMSE C-ECHO verification request on assoc.
func CEcho(ctx context.Context, assoc *Association) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	pcID, ok := assoc.FindContext(SOPVerification)
	if !ok {
		return errs.New(errs.KindValidation, "dicom.no_verification_context", "Verification SOP Class not negotiated")
	}
	cmd := EncodeCommand(Command{
		AffectedSOPClassUID: SOPVerification,
		CommandField:        CmdCEchoRQ,
		MessageID:           1,
		DataSetType:         DataSetAbsent,
	})
	if err := assoc.SendPData(pcID, true, cmd); err != nil {
		return err
	}
	_, _, rspBytes, err := assoc.ReceiveMessage()
	if err != nil {
		return err
	}
	rsp, err := DecodeCommand(rspBytes)
	if err != nil {
		return err
	}
	if rsp.Status != StatusSuccess {
		return errs.New(errs.KindBadRequest, "dicom.cecho_failed", fmt.Sprintf("C-ECHO status 0x%04X", rsp.Status))
	}
	return nil
}

// CStore transmits dataset bytes over assoc using C-STORE-RQ and verifies C-STORE-RSP success.
func CStore(ctx context.Context, assoc *Association, sopClassUID, sopInstanceUID string, dataset []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	pcID, ok := assoc.FindContext(sopClassUID)
	if !ok {
		return errs.New(errs.KindValidation, "dicom.no_context", fmt.Sprintf("SOP Class %s not negotiated", sopClassUID))
	}
	cmd := EncodeCommand(Command{
		AffectedSOPClassUID:    sopClassUID,
		CommandField:           CmdCStoreRQ,
		MessageID:              1,
		Priority:               0,
		DataSetType:            DataSetPresent,
		AffectedSOPInstanceUID: sopInstanceUID,
	})
	if err := assoc.SendPData(pcID, true, cmd); err != nil {
		return err
	}
	if err := assoc.SendPData(pcID, false, dataset); err != nil {
		return err
	}
	_, _, rspBytes, err := assoc.ReceiveMessage()
	if err != nil {
		return err
	}
	rsp, err := DecodeCommand(rspBytes)
	if err != nil {
		return err
	}
	if rsp.Status != StatusSuccess {
		return errs.New(errs.KindBadRequest, "dicom.cstore_failed", fmt.Sprintf("C-STORE status 0x%04X", rsp.Status))
	}
	return nil
}

// CFind executes C-FIND-RQ and collects pending query match datasets until final C-FIND-RSP.
func CFind(ctx context.Context, assoc *Association, sopClassUID string, queryDataset []byte) ([][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pcID, ok := assoc.FindContext(sopClassUID)
	if !ok {
		return nil, errs.New(errs.KindValidation, "dicom.no_context", fmt.Sprintf("SOP Class %s not negotiated", sopClassUID))
	}
	cmd := EncodeCommand(Command{
		AffectedSOPClassUID: sopClassUID,
		CommandField:        CmdCFindRQ,
		MessageID:           1,
		Priority:            0,
		DataSetType:         DataSetPresent,
	})
	if err := assoc.SendPData(pcID, true, cmd); err != nil {
		return nil, err
	}
	if err := assoc.SendPData(pcID, false, queryDataset); err != nil {
		return nil, err
	}
	var matches [][]byte
	for {
		_, _, rspBytes, err := assoc.ReceiveMessage()
		if err != nil {
			return matches, err
		}
		rsp, err := DecodeCommand(rspBytes)
		if err != nil {
			return matches, err
		}
		if rsp.DataSetType != DataSetAbsent {
			_, _, ds, derr := assoc.ReceiveMessage()
			if derr != nil {
				return matches, derr
			}
			matches = append(matches, ds)
		}
		if rsp.Status == StatusSuccess {
			return matches, nil
		}
		if rsp.Status != StatusPending && rsp.Status != StatusPendingWarning {
			return matches, errs.New(errs.KindBadRequest, "dicom.cfind_failed", fmt.Sprintf("C-FIND status 0x%04X", rsp.Status))
		}
	}
}

// MoveJob summarizes a C-MOVE execution recorded in dicom_move_jobs.
type MoveJob struct {
	ID        string
	Status    string
	Completed uint16
	Failed    uint16
}

// CMove issues C-MOVE-RQ targeting destAE and optionally persists job progress to SQLite dicom_move_jobs.
func CMove(ctx context.Context, assoc *Association, sopClassUID, destAE, studyUID string, queryDataset []byte, db *sqlite.Store, flowID string) (MoveJob, error) {
	if err := ctx.Err(); err != nil {
		return MoveJob{}, err
	}
	pcID, ok := assoc.FindContext(sopClassUID)
	if !ok {
		return MoveJob{}, errs.New(errs.KindValidation, "dicom.no_context", fmt.Sprintf("SOP Class %s not negotiated", sopClassUID))
	}
	var jobID string
	nowNs := clock.Real().Now().UTC().UnixNano()
	if db != nil {
		uid, _ := ids.NewGenerator(nil, nil).New()
		jobID = uid.String()
		_ = db.Submit(ctx, sqlite.Unit{
			Flow: "_dicom_move",
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx,
					`INSERT INTO dicom_move_jobs(id, flow_id, study_uid, destination_ae, status, created_at_ns, updated_at_ns)
					 VALUES (?, ?, ?, ?, 'running', ?, ?)`,
					jobID, flowID, studyUID, destAE, nowNs, nowNs,
				)
				return err
			},
		})
	}

	cmd := EncodeCommand(Command{
		AffectedSOPClassUID: sopClassUID,
		CommandField:        CmdCMoveRQ,
		MessageID:           1,
		MoveDestination:     destAE,
		Priority:            0,
		DataSetType:         DataSetPresent,
	})
	if err := assoc.SendPData(pcID, true, cmd); err != nil {
		return MoveJob{}, err
	}
	if err := assoc.SendPData(pcID, false, queryDataset); err != nil {
		return MoveJob{}, err
	}

	var job MoveJob
	job.ID = jobID
	for {
		_, _, rspBytes, err := assoc.ReceiveMessage()
		if err != nil {
			return job, err
		}
		rsp, err := DecodeCommand(rspBytes)
		if err != nil {
			return job, err
		}
		job.Completed = rsp.CompletedSubOps
		job.Failed = rsp.FailedSubOps
		if rsp.Status == StatusSuccess {
			job.Status = "completed"
			break
		}
		if rsp.Status != StatusPending {
			job.Status = "failed"
			return job, errs.New(errs.KindBadRequest, "dicom.cmove_failed", fmt.Sprintf("C-MOVE status 0x%04X", rsp.Status))
		}
	}

	if db != nil && jobID != "" {
		updNs := clock.Real().Now().UTC().UnixNano()
		_ = db.Submit(ctx, sqlite.Unit{
			Flow: "_dicom_move",
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx,
					`UPDATE dicom_move_jobs SET status = ?, expected_count = ?, received_count = ?, updated_at_ns = ? WHERE id = ?`,
					job.Status, int(job.Completed+job.Failed), int(job.Completed), updNs, jobID,
				)
				return err
			},
		})
	}
	return job, nil
}

// CGet executes C-GET-RQ and handles interleaved C-STORE-RQ sub-operations over the same association.
func CGet(ctx context.Context, assoc *Association, sopClassUID string, queryDataset []byte, onStore func(sopClass, sopInst string, ds []byte) error) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	pcID, ok := assoc.FindContext(sopClassUID)
	if !ok {
		return 0, errs.New(errs.KindValidation, "dicom.no_context", fmt.Sprintf("SOP Class %s not negotiated", sopClassUID))
	}
	cmd := EncodeCommand(Command{
		AffectedSOPClassUID: sopClassUID,
		CommandField:        CmdCGetRQ,
		MessageID:           1,
		Priority:            0,
		DataSetType:         DataSetPresent,
	})
	if err := assoc.SendPData(pcID, true, cmd); err != nil {
		return 0, err
	}
	if err := assoc.SendPData(pcID, false, queryDataset); err != nil {
		return 0, err
	}

	stored := 0
	for {
		rxPC, _, msgBytes, err := assoc.ReceiveMessage()
		if err != nil {
			return stored, err
		}
		rxCmd, err := DecodeCommand(msgBytes)
		if err != nil {
			return stored, err
		}
		if rxCmd.CommandField == CmdCStoreRQ {
			var ds []byte
			if rxCmd.DataSetType != DataSetAbsent {
				_, _, ds, err = assoc.ReceiveMessage()
				if err != nil {
					return stored, err
				}
			}
			st := StatusSuccess
			if onStore != nil {
				if err := onStore(rxCmd.AffectedSOPClassUID, rxCmd.AffectedSOPInstanceUID, ds); err != nil {
					st = StatusFailed
				} else {
					stored++
				}
			} else {
				stored++
			}
			_ = assoc.SendPData(rxPC, true, EncodeCommand(Command{
				AffectedSOPClassUID:       rxCmd.AffectedSOPClassUID,
				CommandField:              CmdCStoreRSP,
				MessageIDBeingRespondedTo: rxCmd.MessageID,
				DataSetType:               DataSetAbsent,
				Status:                    st,
				AffectedSOPInstanceUID:    rxCmd.AffectedSOPInstanceUID,
			}))
			continue
		}
		if rxCmd.CommandField == CmdCGetRSP {
			if rxCmd.Status == StatusSuccess {
				return stored, nil
			}
			if rxCmd.Status != StatusPending {
				return stored, errs.New(errs.KindBadRequest, "dicom.cget_failed", fmt.Sprintf("C-GET status 0x%04X", rxCmd.Status))
			}
		}
	}
}

// Handlers implements server-side SCP DIMSE-C and DIMSE-N callbacks.
type Handlers struct {
	Blobs          *blob.Store
	OnStore        func(ctx context.Context, callingAE, sopClass, sopInstance string, dataset []byte, ref *blob.Ref) error
	OnFind         func(ctx context.Context, query []byte) ([][]byte, error)
	OnWorklistFind func(ctx context.Context, query []byte) (matches [][]byte, unsupportedKeys bool, err error)
	OnMove         func(ctx context.Context, destAE string, query []byte) (completed, failed uint16, err error)
	OnGet          func(ctx context.Context, query []byte) ([]struct {
		SOPClass    string
		SOPInstance string
		Dataset     []byte
	}, error)
	OnNAction      func(ctx context.Context, assoc *Association, req NActionRequest) (resp NResponse, afterResp func(), err error)
	OnNEventReport func(ctx context.Context, assoc *Association, req NEventReportRequest) (NResponse, error)
	OnNCreate      func(ctx context.Context, assoc *Association, req NCreateRequest) (NResponse, error)
	OnNSet         func(ctx context.Context, assoc *Association, req NSetRequest) (NResponse, error)
}

// ServeDIMSE serves DIMSE-C requests on assoc until A-RELEASE or EOF.
func ServeDIMSE(ctx context.Context, assoc *Association, h Handlers) error {
	for {
		pcID, _, cmdBytes, err := assoc.ReceiveMessageContext(ctx)
		if err != nil {
			if errors.Is(err, io.EOF) || errs.HasKind(err, errs.KindNotFound) {
				return nil
			}
			return err
		}
		cmd, err := DecodeCommand(cmdBytes)
		if err != nil {
			return err
		}
		var ds []byte
		if cmd.DataSetType != DataSetAbsent {
			_, _, ds, err = assoc.ReceiveMessageContext(ctx)
			if err != nil {
				return err
			}
		}

		nc, ctxOK := assoc.Contexts[pcID]
		if !ctxOK {
			return errs.New(errs.KindForbidden, "dicom.unnegotiated_context", fmt.Sprintf("presentation context %d was not negotiated", pcID))
		}
		if sopClass := commandSOPClass(cmd); cmd.CommandField != CmdCCancelRQ && sopClass != "" && nc.AbstractSyntax != "" && sopClass != nc.AbstractSyntax {
			if rspField := responseCommandField(cmd.CommandField); rspField != 0 {
				_ = assoc.SendPData(pcID, true, EncodeCommand(Command{
					AffectedSOPClassUID:       sopClass,
					CommandField:              rspField,
					MessageIDBeingRespondedTo: cmd.MessageID,
					DataSetType:               DataSetAbsent,
					Status:                    StatusSOPClassNotSupported,
					AffectedSOPInstanceUID:    cmd.AffectedSOPInstanceUID,
				}))
			}
			continue
		}

		switch cmd.CommandField {
		case CmdCEchoRQ:
			_ = assoc.SendPData(pcID, true, EncodeCommand(Command{
				AffectedSOPClassUID:       cmd.AffectedSOPClassUID,
				CommandField:              CmdCEchoRSP,
				MessageIDBeingRespondedTo: cmd.MessageID,
				DataSetType:               DataSetAbsent,
				Status:                    StatusSuccess,
			}))
		case CmdCStoreRQ:
			var refPtr *blob.Ref
			st := StatusSuccess
			if h.Blobs != nil {
				ref, lease, perr := h.Blobs.Put(ctx, bytes.NewReader(ds), blob.PutOptions{Type: "application/dicom", Owner: "scp"})
				if perr != nil {
					st = StatusProcessingFailure
				} else {
					_ = lease
					refPtr = &ref
				}
			}
			if st == StatusSuccess && h.OnStore != nil {
				if serr := h.OnStore(ctx, assoc.CallingAE, cmd.AffectedSOPClassUID, cmd.AffectedSOPInstanceUID, ds, refPtr); serr != nil {
					st = StatusFailed
				}
			}
			_ = assoc.SendPData(pcID, true, EncodeCommand(Command{
				AffectedSOPClassUID:       cmd.AffectedSOPClassUID,
				CommandField:              CmdCStoreRSP,
				MessageIDBeingRespondedTo: cmd.MessageID,
				DataSetType:               DataSetAbsent,
				Status:                    st,
				AffectedSOPInstanceUID:    cmd.AffectedSOPInstanceUID,
			}))
		case CmdCFindRQ:
			var matches [][]byte
			pendingStatus := StatusPending
			if cmd.AffectedSOPClassUID == SOPModalityWorklistFind && h.OnWorklistFind != nil {
				var unsupported bool
				matches, unsupported, _ = h.OnWorklistFind(ctx, ds)
				if unsupported {
					pendingStatus = StatusPendingWarning
				}
			} else if h.OnFind != nil {
				matches, _ = h.OnFind(ctx, ds)
			}
			for _, m := range matches {
				_ = assoc.SendPData(pcID, true, EncodeCommand(Command{
					AffectedSOPClassUID:       cmd.AffectedSOPClassUID,
					CommandField:              CmdCFindRSP,
					MessageIDBeingRespondedTo: cmd.MessageID,
					DataSetType:               DataSetPresent,
					Status:                    pendingStatus,
				}))
				_ = assoc.SendPData(pcID, false, m)
			}
			_ = assoc.SendPData(pcID, true, EncodeCommand(Command{
				AffectedSOPClassUID:       cmd.AffectedSOPClassUID,
				CommandField:              CmdCFindRSP,
				MessageIDBeingRespondedTo: cmd.MessageID,
				DataSetType:               DataSetAbsent,
				Status:                    StatusSuccess,
			}))
		case CmdCCancelRQ:
			// C-FIND-RSP already streamed synchronously above; ignore trailing cancel gracefully.
		case CmdCMoveRQ:
			var comp, fail uint16
			if h.OnMove != nil {
				comp, fail, _ = h.OnMove(ctx, cmd.MoveDestination, ds)
			}
			_ = assoc.SendPData(pcID, true, EncodeCommand(Command{
				AffectedSOPClassUID:       cmd.AffectedSOPClassUID,
				CommandField:              CmdCMoveRSP,
				MessageIDBeingRespondedTo: cmd.MessageID,
				DataSetType:               DataSetAbsent,
				Status:                    StatusSuccess,
				CompletedSubOps:           comp,
				FailedSubOps:              fail,
			}))
		case CmdCGetRQ:
			if h.OnGet != nil {
				items, _ := h.OnGet(ctx, ds)
				for idx, it := range items {
					subPC, ok := assoc.FindContext(it.SOPClass)
					if !ok {
						subPC = pcID
					}
					_ = assoc.SendPData(subPC, true, EncodeCommand(Command{
						AffectedSOPClassUID:    it.SOPClass,
						CommandField:           CmdCStoreRQ,
						MessageID:              uint16(100 + idx),
						DataSetType:            DataSetPresent,
						AffectedSOPInstanceUID: it.SOPInstance,
					}))
					_ = assoc.SendPData(subPC, false, it.Dataset)
					_, _, _, _ = assoc.ReceiveMessage() // C-STORE-RSP
				}
			}
			_ = assoc.SendPData(pcID, true, EncodeCommand(Command{
				AffectedSOPClassUID:       cmd.AffectedSOPClassUID,
				CommandField:              CmdCGetRSP,
				MessageIDBeingRespondedTo: cmd.MessageID,
				DataSetType:               DataSetAbsent,
				Status:                    StatusSuccess,
			}))
		case CmdNActionRQ:
			if err := handleServeNAction(ctx, assoc, pcID, cmd, ds, h); err != nil {
				return err
			}
		case CmdNEventReportRQ:
			if err := handleServeNEventReport(ctx, assoc, pcID, cmd, ds, h); err != nil {
				return err
			}
		case CmdNCreateRQ:
			if err := handleServeNCreate(ctx, assoc, pcID, cmd, ds, h); err != nil {
				return err
			}
		case CmdNSetRQ:
			if err := handleServeNSet(ctx, assoc, pcID, cmd, ds, h); err != nil {
				return err
			}
		}
	}
}

func commandSOPClass(cmd Command) string {
	switch cmd.CommandField {
	case CmdNActionRQ, CmdNSetRQ, CmdNGetRQ, CmdNDeleteRQ:
		return cmd.RequestedSOPClassUID
	default:
		return cmd.AffectedSOPClassUID
	}
}

func responseCommandField(rq uint16) uint16 {
	switch rq {
	case CmdCEchoRQ:
		return CmdCEchoRSP
	case CmdCStoreRQ:
		return CmdCStoreRSP
	case CmdCFindRQ:
		return CmdCFindRSP
	case CmdCMoveRQ:
		return CmdCMoveRSP
	case CmdCGetRQ:
		return CmdCGetRSP
	case CmdNActionRQ:
		return CmdNActionRSP
	case CmdNEventReportRQ:
		return CmdNEventReportRSP
	case CmdNCreateRQ:
		return CmdNCreateRSP
	case CmdNSetRQ:
		return CmdNSetRSP
	default:
		return 0
	}
}

func writeCmdString(buf *bytes.Buffer, elem uint16, s string) {
	b := []byte(s)
	if len(b)%2 == 1 {
		b = append(b, ' ')
	}
	_ = binary.Write(buf, binary.LittleEndian, uint16(0x0000))
	_ = binary.Write(buf, binary.LittleEndian, elem)
	_ = binary.Write(buf, binary.LittleEndian, uint32(len(b))) // #nosec G115 -- DICOM DIMSE element length fits in uint32
	buf.Write(b)
}

func writeCmdU16(buf *bytes.Buffer, elem, v uint16) {
	_ = binary.Write(buf, binary.LittleEndian, uint16(0x0000))
	_ = binary.Write(buf, binary.LittleEndian, elem)
	_ = binary.Write(buf, binary.LittleEndian, uint32(2))
	_ = binary.Write(buf, binary.LittleEndian, v)
}

func writeCmdU32(buf *bytes.Buffer, elem uint16, v uint32) {
	_ = binary.Write(buf, binary.LittleEndian, uint16(0x0000))
	_ = binary.Write(buf, binary.LittleEndian, elem)
	_ = binary.Write(buf, binary.LittleEndian, uint32(4))
	_ = binary.Write(buf, binary.LittleEndian, v)
}

func trimDICOMString(b []byte) string {
	return string(bytes.TrimRight(b, " \x00"))
}
