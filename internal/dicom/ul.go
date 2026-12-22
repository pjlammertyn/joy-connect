// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const (
	SOPVerification                      = "1.2.840.10008.1.1"
	SOPCTImageStorage                    = "1.2.840.10008.5.1.4.1.1.2"
	SOPStudyRootFind                     = "1.2.840.10008.5.1.4.1.2.2.1"
	SOPStudyRootMove                     = "1.2.840.10008.5.1.4.1.2.2.2"
	SOPStudyRootGet                      = "1.2.840.10008.5.1.4.1.2.2.3"
	SOPModalityWorklistFind              = "1.2.840.10008.5.1.4.31"
	SOPStorageCommitmentPushModel        = "1.2.840.10008.1.20.1"
	SOPStorageCommitmentPushModelInstance = "1.2.840.10008.1.20.1.1"
	SOPMPPS                              = "1.2.840.10008.3.1.2.3.3"

	TSImplicitVRLE = "1.2.840.10008.1.2"
	TSExplicitVRLE = "1.2.840.10008.1.2.1"
)

// ValidateAETitle validates a DICOM AE title per PS3.5 (1-16 printable ASCII chars except `\`, not blank).
func ValidateAETitle(ae string) error {
	if len(ae) == 0 || len(ae) > 16 || strings.TrimSpace(ae) == "" {
		return errs.New(errs.KindValidation, "dicom.invalid_ae", fmt.Sprintf("invalid AE title %q", ae))
	}
	for i := 0; i < len(ae); i++ {
		if ae[i] < 0x20 || ae[i] > 0x7e || ae[i] == '\\' {
			return errs.New(errs.KindValidation, "dicom.invalid_ae", fmt.Sprintf("invalid byte in AE title %q", ae))
		}
	}
	return nil
}

// NegotiatedContext records the accepted transfer syntax for a presentation context ID.
type NegotiatedContext struct {
	ID             uint8
	AbstractSyntax string
	TransferSyntax string
}

// Association manages an active DICOM PS3.8 Upper Layer session.
type Association struct {
	conn      net.Conn
	CallingAE string
	CalledAE  string
	MaxPDU    uint32
	Contexts  map[uint8]NegotiatedContext
	Roles     map[string]RoleSelectionSpec
	writeMu   sync.Mutex
}

// DialFunc dials a transport connection for an outbound DICOM association.
type DialFunc func(ctx context.Context, addr string) (net.Conn, error)

// Associate initiates an Upper Layer association over dialFn and completes A-ASSOCIATE-RQ/AC.
func Associate(ctx context.Context, dialFn DialFunc, addr, callingAE, calledAE string, contexts []PresentationContextSpec, maxPDU uint32) (*Association, error) {
	return AssociateWithRoles(ctx, dialFn, addr, callingAE, calledAE, contexts, nil, maxPDU)
}

// AssociateWithRoles initiates an Upper Layer association with optional PS3.7 SCU/SCP Role Selection sub-items (0x54).
func AssociateWithRoles(ctx context.Context, dialFn DialFunc, addr, callingAE, calledAE string, contexts []PresentationContextSpec, roles []RoleSelectionSpec, maxPDU uint32) (*Association, error) {
	if err := ValidateAETitle(callingAE); err != nil {
		return nil, err
	}
	if err := ValidateAETitle(calledAE); err != nil {
		return nil, err
	}
	if maxPDU == 0 {
		maxPDU = DefaultMaxPDU
	}
	var conn net.Conn
	var err error
	if dialFn != nil {
		conn, err = dialFn(ctx, addr)
	} else {
		var d net.Dialer
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, errs.Wrap(errs.KindBusy, "dicom.dial_failed", "dial DICOM peer", err)
	}

	req := PDU{
		Type: PDUTypeAssociateRQ,
		Associate: &AssociatePDU{
			CalledAE:       calledAE,
			CallingAE:      callingAE,
			AppContext:     ApplicationCtxUID,
			Contexts:       contexts,
			RoleSelections: roles,
			MaxPDULength:   maxPDU,
		},
	}
	if err := WritePDU(conn, req); err != nil {
		_ = conn.Close()
		return nil, errs.Wrap(errs.KindBusy, "dicom.assoc_write_failed", "send A-ASSOCIATE-RQ", err)
	}

	resp, err := ReadPDU(conn, MaxAllowedPDULen)
	if err != nil {
		_ = conn.Close()
		return nil, errs.Wrap(errs.KindBusy, "dicom.assoc_read_failed", "read A-ASSOCIATE response", err)
	}
	switch resp.Type {
	case PDUTypeAssociateAC:
		reqMap := make(map[uint8]string, len(contexts))
		for _, pc := range contexts {
			reqMap[pc.ID] = pc.AbstractSyntax
		}
		neg := make(map[uint8]NegotiatedContext)
		for _, pc := range resp.Associate.Contexts {
			if pc.Result == 0 && len(pc.TransferSyntaxes) > 0 {
				neg[pc.ID] = NegotiatedContext{
					ID:             pc.ID,
					AbstractSyntax: reqMap[pc.ID],
					TransferSyntax: pc.TransferSyntaxes[0],
				}
			}
		}
		peerMax := resp.Associate.MaxPDULength
		if peerMax == 0 || peerMax > maxPDU {
			peerMax = maxPDU
		}
		negRoles := make(map[string]RoleSelectionSpec, len(resp.Associate.RoleSelections))
		for _, rs := range resp.Associate.RoleSelections {
			negRoles[rs.SOPClassUID] = rs
		}
		return &Association{
			conn:      conn,
			CallingAE: callingAE,
			CalledAE:  calledAE,
			MaxPDU:    peerMax,
			Contexts:  neg,
			Roles:     negRoles,
		}, nil
	case PDUTypeAssociateRJ:
		_ = conn.Close()
		kind := errs.KindForbidden
		if resp.Reject != nil && resp.Reject.Result == 2 {
			kind = errs.KindBusy // rejected-transient
		}
		return nil, errs.New(kind, "dicom.associate_rejected", fmt.Sprintf("A-ASSOCIATE-RJ %+v", resp.Reject))
	default:
		_ = conn.Close()
		return nil, errs.New(errs.KindInternal, "dicom.unexpected_pdu", fmt.Sprintf("unexpected PDU 0x%02X", resp.Type))
	}
}

// Accept reads A-ASSOCIATE-RQ from conn, negotiates presentation contexts, and sends A-ASSOCIATE-AC or A-ASSOCIATE-RJ.
func Accept(_ context.Context, conn net.Conn, allowedCalledAEs []string, supported map[string][]string, maxPDU uint32) (*Association, error) {
	if maxPDU == 0 {
		maxPDU = DefaultMaxPDU
	}
	pdu, err := ReadPDU(conn, MaxAllowedPDULen)
	if err != nil {
		return nil, err
	}
	if pdu.Type != PDUTypeAssociateRQ || pdu.Associate == nil {
		_ = WritePDU(conn, PDU{Type: PDUTypeAbort, Abort: &AbortPDU{Source: 2, Reason: 2}})
		return nil, errs.New(errs.KindValidation, "dicom.expected_associate_rq", "expected A-ASSOCIATE-RQ")
	}
	rq := pdu.Associate
	if len(allowedCalledAEs) > 0 && !slices.Contains(allowedCalledAEs, rq.CalledAE) {
		_ = WritePDU(conn, PDU{Type: PDUTypeAssociateRJ, Reject: &RejectPDU{Result: 1, Source: 1, Reason: 7}})
		return nil, errs.New(errs.KindForbidden, "dicom.unknown_called_ae", fmt.Sprintf("called AE %q rejected", rq.CalledAE))
	}

	acContexts := make([]PresentationContextSpec, 0, len(rq.Contexts))
	neg := make(map[uint8]NegotiatedContext)
	for _, pc := range rq.Contexts {
		supportedTS, ok := supported[pc.AbstractSyntax]
		if !ok && len(supported) == 0 {
			supportedTS = []string{TSExplicitVRLE, TSImplicitVRLE}
			ok = true
		}
		chosenTS := ""
		if ok {
			for _, candidate := range pc.TransferSyntaxes {
				if len(supportedTS) == 0 || slices.Contains(supportedTS, candidate) {
					chosenTS = candidate
					break
				}
			}
		}
		if chosenTS != "" {
			acContexts = append(acContexts, PresentationContextSpec{
				ID:               pc.ID,
				Result:           0,
				TransferSyntaxes: []string{chosenTS},
			})
			neg[pc.ID] = NegotiatedContext{
				ID:             pc.ID,
				AbstractSyntax: pc.AbstractSyntax,
				TransferSyntax: chosenTS,
			}
		} else {
			acContexts = append(acContexts, PresentationContextSpec{
				ID:               pc.ID,
				Result:           3, // abstract-syntax-not-supported
				TransferSyntaxes: []string{TSImplicitVRLE},
			})
		}
	}

	acceptedSOPs := make(map[string]struct{}, len(neg))
	for _, nc := range neg {
		acceptedSOPs[nc.AbstractSyntax] = struct{}{}
	}
	var acRoles []RoleSelectionSpec
	negRoles := make(map[string]RoleSelectionSpec, len(rq.RoleSelections))
	for _, rs := range rq.RoleSelections {
		if _, ok := acceptedSOPs[rs.SOPClassUID]; !ok {
			continue
		}
		acRoles = append(acRoles, rs)
		negRoles[rs.SOPClassUID] = rs
	}

	if err := WritePDU(conn, PDU{
		Type: PDUTypeAssociateAC,
		Associate: &AssociatePDU{
			CalledAE:       rq.CalledAE,
			CallingAE:      rq.CallingAE,
			AppContext:     ApplicationCtxUID,
			Contexts:       acContexts,
			RoleSelections: acRoles,
			MaxPDULength:   maxPDU,
		},
	}); err != nil {
		return nil, err
	}

	peerMax := rq.MaxPDULength
	if peerMax == 0 || peerMax > maxPDU {
		peerMax = maxPDU
	}
	return &Association{
		conn:      conn,
		CallingAE: rq.CallingAE,
		CalledAE:  rq.CalledAE,
		MaxPDU:    peerMax,
		Contexts:  neg,
		Roles:     negRoles,
	}, nil
}

// FindContext returns the negotiated ContextID for sopClassUID, if accepted.
func (a *Association) FindContext(sopClassUID string) (uint8, bool) {
	for id, nc := range a.Contexts {
		if nc.AbstractSyntax == sopClassUID {
			return id, true
		}
	}
	return 0, false
}

// SendPData fragments data into P-DATA-TF PDVs bounded by MaxPDU.
func (a *Association) SendPData(pcID uint8, isCommand bool, data []byte) error {
	maxPayload := int(a.MaxPDU) - 12
	if maxPayload < 1024 {
		maxPayload = 1024
	}
	a.writeMu.Lock()
	defer a.writeMu.Unlock()

	if len(data) == 0 {
		return WritePDU(a.conn, PDU{
			Type: PDUTypePDataTF,
			PDVs: []PDV{{ContextID: pcID, IsCommand: isCommand, IsLast: true}},
		})
	}
	for off := 0; off < len(data); off += maxPayload {
		end := off + maxPayload
		last := false
		if end >= len(data) {
			end = len(data)
			last = true
		}
		if err := WritePDU(a.conn, PDU{
			Type: PDUTypePDataTF,
			PDVs: []PDV{{
				ContextID: pcID,
				IsCommand: isCommand,
				IsLast:    last,
				Data:      data[off:end],
			}},
		}); err != nil {
			return err
		}
	}
	return nil
}

// ReceiveMessage reassembles fragments until a PDV with IsLast=true arrives, returning (pcID, isCommand, bytes).
func (a *Association) ReceiveMessage() (uint8, bool, []byte, error) {
	var buf bytes.Buffer
	var pcID uint8
	var isCommand bool
	started := false

	for {
		pdu, err := ReadPDU(a.conn, MaxAllowedPDULen)
		if err != nil {
			return 0, false, nil, err
		}
		switch pdu.Type {
		case PDUTypeReleaseRQ:
			a.writeMu.Lock()
			_ = WritePDU(a.conn, PDU{Type: PDUTypeReleaseRP})
			a.writeMu.Unlock()
			return 0, false, nil, errs.New(errs.KindNotFound, "dicom.association_released", "peer requested association release")
		case PDUTypeAbort:
			return 0, false, nil, errs.New(errs.KindBusy, "dicom.association_aborted", "peer sent A-ABORT")
		case PDUTypePDataTF:
			for _, pdv := range pdu.PDVs {
				if !started {
					pcID = pdv.ContextID
					isCommand = pdv.IsCommand
					started = true
				}
				buf.Write(pdv.Data)
				if pdv.IsLast {
					return pcID, isCommand, buf.Bytes(), nil
				}
			}
		}
	}
}

// Release gracefully performs A-RELEASE-RQ / A-RELEASE-RP and closes the connection.
func (a *Association) Release() error {
	if a == nil || a.conn == nil {
		return nil
	}
	a.writeMu.Lock()
	err := WritePDU(a.conn, PDU{Type: PDUTypeReleaseRQ})
	a.writeMu.Unlock()
	if err == nil {
		_, _ = ReadPDU(a.conn, MaxAllowedPDULen)
	}
	return a.conn.Close()
}

// Abort immediately sends A-ABORT and closes the connection.
func (a *Association) Abort(reason byte) error {
	if a == nil || a.conn == nil {
		return nil
	}
	a.writeMu.Lock()
	_ = WritePDU(a.conn, PDU{Type: PDUTypeAbort, Abort: &AbortPDU{Source: 0, Reason: reason}})
	a.writeMu.Unlock()
	return a.conn.Close()
}
