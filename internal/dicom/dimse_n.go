// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"context"
	"fmt"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// NActionRequest holds the parsed DIMSE N-ACTION-RQ command fields and action information dataset.
type NActionRequest struct {
	CallingAE               string
	CalledAE                string
	RequestedSOPClassUID    string
	RequestedSOPInstanceUID string
	ActionTypeID            uint16
	Dataset                 []byte
}

// NEventReportRequest holds the parsed DIMSE N-EVENT-REPORT-RQ command fields and event dataset.
type NEventReportRequest struct {
	CallingAE              string
	CalledAE               string
	AffectedSOPClassUID    string
	AffectedSOPInstanceUID string
	EventTypeID            uint16
	Dataset                []byte
}

// NCreateRequest holds the parsed DIMSE N-CREATE-RQ command fields and attribute list dataset.
type NCreateRequest struct {
	CallingAE              string
	CalledAE               string
	AffectedSOPClassUID    string
	AffectedSOPInstanceUID string
	Dataset                []byte
}

// NSetRequest holds the parsed DIMSE N-SET-RQ command fields and modification attribute list dataset.
type NSetRequest struct {
	CallingAE               string
	CalledAE                string
	RequestedSOPClassUID    string
	RequestedSOPInstanceUID string
	Dataset                 []byte
}

// NResponse carries the DIMSE-N response status, affected SOP Instance UID, and optional dataset.
type NResponse struct {
	Status                 uint16
	AffectedSOPClassUID    string
	AffectedSOPInstanceUID string
	ActionTypeID           uint16
	EventTypeID            uint16
	Dataset                []byte
}

// NAction executes DIMSE N-ACTION-RQ over assoc and validates a successful N-ACTION-RSP.
func NAction(ctx context.Context, assoc *Association, sopClassUID, sopInstanceUID string, actionTypeID uint16, actionInfo []byte) (NResponse, error) {
	if err := ctx.Err(); err != nil {
		return NResponse{}, err
	}
	pcID, ok := assoc.FindContext(sopClassUID)
	if !ok {
		return NResponse{}, errs.New(errs.KindValidation, "dicom.no_context", fmt.Sprintf("SOP Class %s not negotiated", sopClassUID))
	}
	dsType := DataSetAbsent
	if len(actionInfo) > 0 {
		dsType = DataSetPresent
	}
	cmd := EncodeCommand(Command{
		RequestedSOPClassUID:    sopClassUID,
		CommandField:            CmdNActionRQ,
		MessageID:               1,
		DataSetType:             dsType,
		RequestedSOPInstanceUID: sopInstanceUID,
		ActionTypeID:            actionTypeID,
	})
	if err := assoc.SendPData(pcID, true, cmd); err != nil {
		return NResponse{}, err
	}
	if len(actionInfo) > 0 {
		if err := assoc.SendPData(pcID, false, actionInfo); err != nil {
			return NResponse{}, err
		}
	}
	return receiveNRsp(assoc, CmdNActionRSP, "dicom.naction_failed", "N-ACTION")
}

// NEventReport executes DIMSE N-EVENT-REPORT-RQ over assoc and awaits N-EVENT-REPORT-RSP.
func NEventReport(ctx context.Context, assoc *Association, sopClassUID, sopInstanceUID string, eventTypeID uint16, eventInfo []byte) (NResponse, error) {
	if err := ctx.Err(); err != nil {
		return NResponse{}, err
	}
	pcID, ok := assoc.FindContext(sopClassUID)
	if !ok {
		return NResponse{}, errs.New(errs.KindValidation, "dicom.no_context", fmt.Sprintf("SOP Class %s not negotiated", sopClassUID))
	}
	dsType := DataSetAbsent
	if len(eventInfo) > 0 {
		dsType = DataSetPresent
	}
	cmd := EncodeCommand(Command{
		AffectedSOPClassUID:    sopClassUID,
		CommandField:           CmdNEventReportRQ,
		MessageID:              1,
		DataSetType:            dsType,
		AffectedSOPInstanceUID: sopInstanceUID,
		EventTypeID:            eventTypeID,
	})
	if err := assoc.SendPData(pcID, true, cmd); err != nil {
		return NResponse{}, err
	}
	if len(eventInfo) > 0 {
		if err := assoc.SendPData(pcID, false, eventInfo); err != nil {
			return NResponse{}, err
		}
	}
	return receiveNRsp(assoc, CmdNEventReportRSP, "dicom.nevent_failed", "N-EVENT-REPORT")
}

// ReceiveNEventReport waits for an incoming N-EVENT-REPORT-RQ on an open association and replies N-EVENT-REPORT-RSP.
func ReceiveNEventReport(ctx context.Context, assoc *Association) (NEventReportRequest, error) {
	if err := ctx.Err(); err != nil {
		return NEventReportRequest{}, err
	}
	pcID, _, cmdBytes, err := assoc.ReceiveMessage()
	if err != nil {
		return NEventReportRequest{}, err
	}
	cmd, err := DecodeCommand(cmdBytes)
	if err != nil {
		return NEventReportRequest{}, err
	}
	var ds []byte
	if cmd.DataSetType != DataSetAbsent {
		_, _, ds, err = assoc.ReceiveMessage()
		if err != nil {
			return NEventReportRequest{}, err
		}
	}
	if cmd.CommandField != CmdNEventReportRQ {
		return NEventReportRequest{}, errs.New(errs.KindInternal, "dicom.unexpected_command", fmt.Sprintf("expected N-EVENT-REPORT-RQ, got 0x%04X", cmd.CommandField))
	}
	_ = assoc.SendPData(pcID, true, EncodeCommand(Command{
		AffectedSOPClassUID:       cmd.AffectedSOPClassUID,
		CommandField:              CmdNEventReportRSP,
		MessageIDBeingRespondedTo: cmd.MessageID,
		DataSetType:               DataSetAbsent,
		Status:                    StatusSuccess,
		AffectedSOPInstanceUID:    cmd.AffectedSOPInstanceUID,
		EventTypeID:               cmd.EventTypeID,
	}))
	return NEventReportRequest{
		CallingAE:              assoc.CallingAE,
		CalledAE:               assoc.CalledAE,
		AffectedSOPClassUID:    cmd.AffectedSOPClassUID,
		AffectedSOPInstanceUID: cmd.AffectedSOPInstanceUID,
		EventTypeID:            cmd.EventTypeID,
		Dataset:                ds,
	}, nil
}

// NCreate executes DIMSE N-CREATE-RQ over assoc (e.g. MPPS creation) and awaits N-CREATE-RSP.
func NCreate(ctx context.Context, assoc *Association, sopClassUID, sopInstanceUID string, dataset []byte) (NResponse, error) {
	if err := ctx.Err(); err != nil {
		return NResponse{}, err
	}
	pcID, ok := assoc.FindContext(sopClassUID)
	if !ok {
		return NResponse{}, errs.New(errs.KindValidation, "dicom.no_context", fmt.Sprintf("SOP Class %s not negotiated", sopClassUID))
	}
	dsType := DataSetAbsent
	if len(dataset) > 0 {
		dsType = DataSetPresent
	}
	cmd := EncodeCommand(Command{
		AffectedSOPClassUID:    sopClassUID,
		CommandField:           CmdNCreateRQ,
		MessageID:              1,
		DataSetType:            dsType,
		AffectedSOPInstanceUID: sopInstanceUID,
	})
	if err := assoc.SendPData(pcID, true, cmd); err != nil {
		return NResponse{}, err
	}
	if len(dataset) > 0 {
		if err := assoc.SendPData(pcID, false, dataset); err != nil {
			return NResponse{}, err
		}
	}
	return receiveNRsp(assoc, CmdNCreateRSP, "dicom.ncreate_failed", "N-CREATE")
}

// NSet executes DIMSE N-SET-RQ over assoc (e.g. MPPS COMPLETED/DISCONTINUED update) and awaits N-SET-RSP.
func NSet(ctx context.Context, assoc *Association, sopClassUID, sopInstanceUID string, modificationList []byte) (NResponse, error) {
	if err := ctx.Err(); err != nil {
		return NResponse{}, err
	}
	pcID, ok := assoc.FindContext(sopClassUID)
	if !ok {
		return NResponse{}, errs.New(errs.KindValidation, "dicom.no_context", fmt.Sprintf("SOP Class %s not negotiated", sopClassUID))
	}
	dsType := DataSetAbsent
	if len(modificationList) > 0 {
		dsType = DataSetPresent
	}
	cmd := EncodeCommand(Command{
		RequestedSOPClassUID:    sopClassUID,
		CommandField:            CmdNSetRQ,
		MessageID:               1,
		DataSetType:             dsType,
		RequestedSOPInstanceUID: sopInstanceUID,
	})
	if err := assoc.SendPData(pcID, true, cmd); err != nil {
		return NResponse{}, err
	}
	if len(modificationList) > 0 {
		if err := assoc.SendPData(pcID, false, modificationList); err != nil {
			return NResponse{}, err
		}
	}
	return receiveNRsp(assoc, CmdNSetRSP, "dicom.nset_failed", "N-SET")
}

func receiveNRsp(assoc *Association, wantField uint16, errCode, opName string) (NResponse, error) {
	_, _, rspBytes, err := assoc.ReceiveMessage()
	if err != nil {
		return NResponse{}, err
	}
	rsp, err := DecodeCommand(rspBytes)
	if err != nil {
		return NResponse{}, err
	}
	var ds []byte
	if rsp.DataSetType != DataSetAbsent {
		_, _, ds, err = assoc.ReceiveMessage()
		if err != nil {
			return NResponse{}, err
		}
	}
	out := NResponse{
		Status:                 rsp.Status,
		AffectedSOPClassUID:    rsp.AffectedSOPClassUID,
		AffectedSOPInstanceUID: rsp.AffectedSOPInstanceUID,
		ActionTypeID:           rsp.ActionTypeID,
		EventTypeID:            rsp.EventTypeID,
		Dataset:                ds,
	}
	if rsp.CommandField != wantField {
		return out, errs.New(errs.KindInternal, errCode, fmt.Sprintf("expected 0x%04X response, got 0x%04X", wantField, rsp.CommandField))
	}
	if rsp.Status != StatusSuccess {
		return out, errs.New(errs.KindBadRequest, errCode, fmt.Sprintf("%s status 0x%04X", opName, rsp.Status))
	}
	return out, nil
}

func handleServeNAction(ctx context.Context, assoc *Association, pcID uint8, cmd Command, ds []byte, h Handlers) error {
	resp := NResponse{
		Status:                 StatusNoSuchActionType,
		AffectedSOPClassUID:    cmd.RequestedSOPClassUID,
		AffectedSOPInstanceUID: cmd.RequestedSOPInstanceUID,
		ActionTypeID:           cmd.ActionTypeID,
	}
	var afterResp func()
	if h.OnNAction != nil {
		r, fn, err := h.OnNAction(ctx, assoc, NActionRequest{
			CallingAE:               assoc.CallingAE,
			CalledAE:                assoc.CalledAE,
			RequestedSOPClassUID:    cmd.RequestedSOPClassUID,
			RequestedSOPInstanceUID: cmd.RequestedSOPInstanceUID,
			ActionTypeID:            cmd.ActionTypeID,
			Dataset:                 ds,
		})
		if r.Status != 0 || err == nil {
			resp = r
		} else {
			resp.Status = StatusProcessingFailure
		}
		if resp.AffectedSOPClassUID == "" {
			resp.AffectedSOPClassUID = cmd.RequestedSOPClassUID
		}
		if resp.AffectedSOPInstanceUID == "" {
			resp.AffectedSOPInstanceUID = cmd.RequestedSOPInstanceUID
		}
		if resp.ActionTypeID == 0 {
			resp.ActionTypeID = cmd.ActionTypeID
		}
		afterResp = fn
	}
	if err := sendNRSP(assoc, pcID, CmdNActionRSP, cmd.MessageID, resp); err != nil {
		return err
	}
	if afterResp != nil {
		afterResp()
	}
	return nil
}

func handleServeNEventReport(ctx context.Context, assoc *Association, pcID uint8, cmd Command, ds []byte, h Handlers) error {
	resp := NResponse{
		Status:                 StatusSuccess,
		AffectedSOPClassUID:    cmd.AffectedSOPClassUID,
		AffectedSOPInstanceUID: cmd.AffectedSOPInstanceUID,
		EventTypeID:            cmd.EventTypeID,
	}
	if h.OnNEventReport != nil {
		r, err := h.OnNEventReport(ctx, assoc, NEventReportRequest{
			CallingAE:              assoc.CallingAE,
			CalledAE:               assoc.CalledAE,
			AffectedSOPClassUID:    cmd.AffectedSOPClassUID,
			AffectedSOPInstanceUID: cmd.AffectedSOPInstanceUID,
			EventTypeID:            cmd.EventTypeID,
			Dataset:                ds,
		})
		if r.Status != 0 || err == nil {
			resp = r
		} else {
			resp.Status = StatusProcessingFailure
		}
		if resp.AffectedSOPClassUID == "" {
			resp.AffectedSOPClassUID = cmd.AffectedSOPClassUID
		}
		if resp.AffectedSOPInstanceUID == "" {
			resp.AffectedSOPInstanceUID = cmd.AffectedSOPInstanceUID
		}
		if resp.EventTypeID == 0 {
			resp.EventTypeID = cmd.EventTypeID
		}
	}
	return sendNRSP(assoc, pcID, CmdNEventReportRSP, cmd.MessageID, resp)
}

func handleServeNCreate(ctx context.Context, assoc *Association, pcID uint8, cmd Command, ds []byte, h Handlers) error {
	resp := NResponse{
		Status:                 StatusNoSuchSOPInstance,
		AffectedSOPClassUID:    cmd.AffectedSOPClassUID,
		AffectedSOPInstanceUID: cmd.AffectedSOPInstanceUID,
	}
	if h.OnNCreate != nil {
		r, err := h.OnNCreate(ctx, assoc, NCreateRequest{
			CallingAE:              assoc.CallingAE,
			CalledAE:               assoc.CalledAE,
			AffectedSOPClassUID:    cmd.AffectedSOPClassUID,
			AffectedSOPInstanceUID: cmd.AffectedSOPInstanceUID,
			Dataset:                ds,
		})
		if r.Status != 0 || err == nil {
			resp = r
		} else {
			resp.Status = StatusProcessingFailure
		}
		if resp.AffectedSOPClassUID == "" {
			resp.AffectedSOPClassUID = cmd.AffectedSOPClassUID
		}
		if resp.AffectedSOPInstanceUID == "" {
			resp.AffectedSOPInstanceUID = cmd.AffectedSOPInstanceUID
		}
	}
	return sendNRSP(assoc, pcID, CmdNCreateRSP, cmd.MessageID, resp)
}

func handleServeNSet(ctx context.Context, assoc *Association, pcID uint8, cmd Command, ds []byte, h Handlers) error {
	resp := NResponse{
		Status:                 StatusNoSuchSOPInstance,
		AffectedSOPClassUID:    cmd.RequestedSOPClassUID,
		AffectedSOPInstanceUID: cmd.RequestedSOPInstanceUID,
	}
	if h.OnNSet != nil {
		r, err := h.OnNSet(ctx, assoc, NSetRequest{
			CallingAE:               assoc.CallingAE,
			CalledAE:                assoc.CalledAE,
			RequestedSOPClassUID:    cmd.RequestedSOPClassUID,
			RequestedSOPInstanceUID: cmd.RequestedSOPInstanceUID,
			Dataset:                 ds,
		})
		if r.Status != 0 || err == nil {
			resp = r
		} else {
			resp.Status = StatusProcessingFailure
		}
		if resp.AffectedSOPClassUID == "" {
			resp.AffectedSOPClassUID = cmd.RequestedSOPClassUID
		}
		if resp.AffectedSOPInstanceUID == "" {
			resp.AffectedSOPInstanceUID = cmd.RequestedSOPInstanceUID
		}
	}
	return sendNRSP(assoc, pcID, CmdNSetRSP, cmd.MessageID, resp)
}

func sendNRSP(assoc *Association, pcID uint8, cmdField, replyTo uint16, resp NResponse) error {
	dsType := DataSetAbsent
	if len(resp.Dataset) > 0 {
		dsType = DataSetPresent
	}
	cmd := EncodeCommand(Command{
		AffectedSOPClassUID:       resp.AffectedSOPClassUID,
		CommandField:              cmdField,
		MessageIDBeingRespondedTo: replyTo,
		DataSetType:               dsType,
		Status:                    resp.Status,
		AffectedSOPInstanceUID:    resp.AffectedSOPInstanceUID,
		EventTypeID:               resp.EventTypeID,
		ActionTypeID:              resp.ActionTypeID,
	})
	if err := assoc.SendPData(pcID, true, cmd); err != nil {
		return err
	}
	if len(resp.Dataset) > 0 {
		return assoc.SendPData(pcID, false, resp.Dataset)
	}
	return nil
}

