// SPDX-License-Identifier: MPL-2.0

// Package dicom implements the DICOM PS3.8 Upper Layer state machine (PDU),
// PS3.7 DIMSE-C services (C-ECHO, C-STORE, C-FIND, C-MOVE, C-GET), and conformance reporting.
package dicom

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const (
	PDUTypeAssociateRQ byte = 0x01
	PDUTypeAssociateAC byte = 0x02
	PDUTypeAssociateRJ byte = 0x03
	PDUTypePDataTF     byte = 0x04
	PDUTypeReleaseRQ   byte = 0x05
	PDUTypeReleaseRP   byte = 0x06
	PDUTypeAbort       byte = 0x07

	DefaultMaxPDU      uint32 = 65536
	MaxAllowedPDULen   uint32 = 4 << 20
	ApplicationCtxUID         = "1.2.840.10008.3.1.1.1"
	DefaultImplUID            = "2.25.1098765432101234567890"
	DefaultImplVersion        = "JOY_CONNECT_1"
)

// PresentationContextSpec describes one negotiated or requested presentation context.
type PresentationContextSpec struct {
	ID               uint8
	Result           uint8 // 0=acceptance (in A-ASSOCIATE-AC)
	AbstractSyntax   string
	TransferSyntaxes []string
}

// RoleSelectionSpec negotiates SCP/SCU roles for a SOP Class inside A-ASSOCIATE User Information (0x54).
type RoleSelectionSpec struct {
	SOPClassUID string
	SCURole     bool
	SCPRole     bool
}

// AssociatePDU models A-ASSOCIATE-RQ and A-ASSOCIATE-AC payloads.
type AssociatePDU struct {
	CalledAE       string
	CallingAE      string
	AppContext     string
	Contexts       []PresentationContextSpec
	RoleSelections []RoleSelectionSpec
	MaxPDULength   uint32
	ImplUID        string
	ImplVersion    string
}

// RejectPDU models A-ASSOCIATE-RJ.
type RejectPDU struct {
	Result byte
	Source byte
	Reason byte
}

// AbortPDU models A-ABORT.
type AbortPDU struct {
	Source byte
	Reason byte
}

// PDV models one Presentation Data Value item inside P-DATA-TF.
type PDV struct {
	ContextID uint8
	IsCommand bool
	IsLast    bool
	Data      []byte
}

// PDU holds a decoded PS3.8 protocol data unit.
type PDU struct {
	Type      byte
	Associate *AssociatePDU
	Reject    *RejectPDU
	Abort     *AbortPDU
	PDVs      []PDV
}

// WritePDU serializes p into w with 6-byte PS3.8 header.
func WritePDU(w io.Writer, p PDU) error {
	var body []byte
	switch p.Type {
	case PDUTypeAssociateRQ, PDUTypeAssociateAC:
		if p.Associate == nil {
			return errs.New(errs.KindValidation, "dicom.nil_assoc_pdu", "nil AssociatePDU")
		}
		isAC := p.Type == PDUTypeAssociateAC
		body = encodeAssociateBody(*p.Associate, isAC)
	case PDUTypeAssociateRJ:
		rj := RejectPDU{Result: 1, Source: 1, Reason: 1}
		if p.Reject != nil {
			rj = *p.Reject
		}
		body = []byte{0, rj.Result, rj.Source, rj.Reason}
	case PDUTypePDataTF:
		var buf bytes.Buffer
		for _, pdv := range p.PDVs {
			var ctrl byte
			if pdv.IsCommand {
				ctrl |= 0x01
			}
			if pdv.IsLast {
				ctrl |= 0x02
			}
			itemLen := uint32(2 + len(pdv.Data)) // #nosec G115 -- DICOM PDU item length bounded well within uint32
			_ = binary.Write(&buf, binary.BigEndian, itemLen)
			buf.WriteByte(pdv.ContextID)
			buf.WriteByte(ctrl)
			buf.Write(pdv.Data)
		}
		body = buf.Bytes()
	case PDUTypeReleaseRQ, PDUTypeReleaseRP:
		body = []byte{0, 0, 0, 0}
	case PDUTypeAbort:
		ab := AbortPDU{}
		if p.Abort != nil {
			ab = *p.Abort
		}
		body = []byte{0, 0, ab.Source, ab.Reason}
	default:
		return errs.New(errs.KindValidation, "dicom.unknown_pdu", fmt.Sprintf("unknown PDU type 0x%02X", p.Type))
	}

	var hdr [6]byte
	hdr[0] = p.Type
	hdr[1] = 0
	binary.BigEndian.PutUint32(hdr[2:6], uint32(len(body))) // #nosec G115 -- DICOM PDU length bounded well within uint32
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(body) > 0 {
		_, err := w.Write(body)
		return err
	}
	return nil
}

// ReadPDU reads and decodes the next PS3.8 PDU from r bounded by maxLen.
func ReadPDU(r io.Reader, maxLen uint32) (PDU, error) {
	if maxLen == 0 || maxLen > MaxAllowedPDULen {
		maxLen = MaxAllowedPDULen
	}
	var hdr [6]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return PDU{}, err
	}
	pduType := hdr[0]
	pduLen := binary.BigEndian.Uint32(hdr[2:6])
	if pduLen > maxLen {
		return PDU{}, errs.New(errs.KindPayloadTooLarge, "dicom.pdu_too_large", fmt.Sprintf("PDU length %d exceeds limit %d", pduLen, maxLen))
	}
	body := make([]byte, pduLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return PDU{}, err
	}

	out := PDU{Type: pduType}
	switch pduType {
	case PDUTypeAssociateRQ, PDUTypeAssociateAC:
		assoc, err := decodeAssociateBody(body, pduType == PDUTypeAssociateAC)
		if err != nil {
			return PDU{}, err
		}
		out.Associate = &assoc
	case PDUTypeAssociateRJ:
		if len(body) < 4 {
			return PDU{}, fmt.Errorf("short A-ASSOCIATE-RJ")
		}
		out.Reject = &RejectPDU{Result: body[1], Source: body[2], Reason: body[3]}
	case PDUTypePDataTF:
		pdvs, err := decodePDataBody(body)
		if err != nil {
			return PDU{}, err
		}
		out.PDVs = pdvs
	case PDUTypeReleaseRQ, PDUTypeReleaseRP:
	case PDUTypeAbort:
		if len(body) < 4 {
			return PDU{}, fmt.Errorf("short A-ABORT")
		}
		out.Abort = &AbortPDU{Source: body[2], Reason: body[3]}
	default:
		return PDU{}, fmt.Errorf("unsupported PDU type 0x%02X", pduType)
	}
	return out, nil
}

func encodeAssociateBody(a AssociatePDU, isAC bool) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint16(1)) // protocol version
	_ = binary.Write(&buf, binary.BigEndian, uint16(0)) // reserved
	buf.Write(padAE16(a.CalledAE))
	buf.Write(padAE16(a.CallingAE))
	var reserved32 [32]byte
	buf.Write(reserved32[:])

	appCtx := a.AppContext
	if appCtx == "" {
		appCtx = ApplicationCtxUID
	}
	writeVarItem(&buf, 0x10, []byte(appCtx))

	for _, pc := range a.Contexts {
		var pcBuf bytes.Buffer
		pcBuf.WriteByte(pc.ID)
		pcBuf.WriteByte(0)
		if isAC {
			pcBuf.WriteByte(pc.Result)
		} else {
			pcBuf.WriteByte(0)
		}
		pcBuf.WriteByte(0)
		if !isAC && pc.AbstractSyntax != "" {
			writeVarItem(&pcBuf, 0x30, []byte(pc.AbstractSyntax))
		}
		for _, ts := range pc.TransferSyntaxes {
			writeVarItem(&pcBuf, 0x40, []byte(ts))
		}
		itemType := byte(0x20)
		if isAC {
			itemType = 0x21
		}
		writeVarItem(&buf, itemType, pcBuf.Bytes())
	}

	var uiBuf bytes.Buffer
	maxPDU := a.MaxPDULength
	if maxPDU == 0 {
		maxPDU = DefaultMaxPDU
	}
	var maxB [4]byte
	binary.BigEndian.PutUint32(maxB[:], maxPDU)
	writeVarItem(&uiBuf, 0x51, maxB[:])
	implUID := a.ImplUID
	if implUID == "" {
		implUID = DefaultImplUID
	}
	writeVarItem(&uiBuf, 0x52, []byte(implUID))
	implVer := a.ImplVersion
	if implVer == "" {
		implVer = DefaultImplVersion
	}
	writeVarItem(&uiBuf, 0x55, []byte(implVer))
	for _, rs := range a.RoleSelections {
		if rs.SOPClassUID == "" {
			continue
		}
		var rb bytes.Buffer
		_ = binary.Write(&rb, binary.BigEndian, uint16(len(rs.SOPClassUID))) // #nosec G115 -- DICOM SOP class UID length bounded well within uint16
		rb.WriteString(rs.SOPClassUID)
		var scu, scp byte
		if rs.SCURole {
			scu = 1
		}
		if rs.SCPRole {
			scp = 1
		}
		rb.WriteByte(scu)
		rb.WriteByte(scp)
		writeVarItem(&uiBuf, 0x54, rb.Bytes())
	}
	writeVarItem(&buf, 0x50, uiBuf.Bytes())

	return buf.Bytes()
}

func decodeAssociateBody(b []byte, isAC bool) (AssociatePDU, error) {
	if len(b) < 68 {
		return AssociatePDU{}, fmt.Errorf("short A-ASSOCIATE body (%d bytes)", len(b))
	}
	a := AssociatePDU{
		CalledAE:  string(bytes.TrimRight(b[4:20], " ")),
		CallingAE: string(bytes.TrimRight(b[20:36], " ")),
	}
	pos := 68
	for pos+4 <= len(b) {
		itemType := b[pos]
		itemLen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+itemLen > len(b) {
			return AssociatePDU{}, fmt.Errorf("truncated associate variable item 0x%02X", itemType)
		}
		sub := b[pos : pos+itemLen]
		pos += itemLen

		switch itemType {
		case 0x10:
			a.AppContext = string(sub)
		case 0x20, 0x21:
			if len(sub) < 4 {
				return AssociatePDU{}, fmt.Errorf("short presentation context item")
			}
			pc := PresentationContextSpec{ID: sub[0]}
			if isAC {
				pc.Result = sub[2]
			}
			spos := 4
			for spos+4 <= len(sub) {
				st := sub[spos]
				sl := int(binary.BigEndian.Uint16(sub[spos+2 : spos+4]))
				spos += 4
				if spos+sl > len(sub) {
					return AssociatePDU{}, fmt.Errorf("truncated PC subitem")
				}
				val := string(bytes.TrimRight(sub[spos:spos+sl], "\x00 "))
				spos += sl
				if st == 0x30 {
					pc.AbstractSyntax = val
				} else if st == 0x40 {
					pc.TransferSyntaxes = append(pc.TransferSyntaxes, val)
				}
			}
			a.Contexts = append(a.Contexts, pc)
		case 0x50:
			spos := 0
			for spos+4 <= len(sub) {
				st := sub[spos]
				sl := int(binary.BigEndian.Uint16(sub[spos+2 : spos+4]))
				spos += 4
				if spos+sl > len(sub) {
					break
				}
				val := sub[spos : spos+sl]
				spos += sl
				switch st {
				case 0x51:
					if len(val) >= 4 {
						a.MaxPDULength = binary.BigEndian.Uint32(val[:4])
					}
				case 0x52:
					a.ImplUID = string(val)
				case 0x54:
					if len(val) >= 4 {
						uidLen := int(binary.BigEndian.Uint16(val[0:2]))
						if 2+uidLen+2 <= len(val) {
							a.RoleSelections = append(a.RoleSelections, RoleSelectionSpec{
								SOPClassUID: string(val[2 : 2+uidLen]),
								SCURole:     val[2+uidLen] != 0,
								SCPRole:     val[2+uidLen+1] != 0,
							})
						}
					}
				case 0x55:
					a.ImplVersion = string(val)
				}
			}
		}
	}
	return a, nil
}

func decodePDataBody(b []byte) ([]PDV, error) {
	var out []PDV
	pos := 0
	for pos+4 <= len(b) {
		itemLen := int(binary.BigEndian.Uint32(b[pos : pos+4]))
		pos += 4
		if itemLen < 2 || pos+itemLen > len(b) {
			return nil, fmt.Errorf("invalid PDV length %d", itemLen)
		}
		ctxID := b[pos]
		ctrl := b[pos+1]
		data := append([]byte(nil), b[pos+2:pos+itemLen]...)
		pos += itemLen
		out = append(out, PDV{
			ContextID: ctxID,
			IsCommand: (ctrl & 0x01) != 0,
			IsLast:    (ctrl & 0x02) != 0,
			Data:      data,
		})
	}
	return out, nil
}

func writeVarItem(buf *bytes.Buffer, itemType byte, payload []byte) {
	buf.WriteByte(itemType)
	buf.WriteByte(0)
	_ = binary.Write(buf, binary.BigEndian, uint16(len(payload))) // #nosec G115 -- DICOM sub-item length bounded well within uint16
	buf.Write(payload)
}

func padAE16(ae string) []byte {
	var b [16]byte
	for i := range b {
		b[i] = ' '
	}
	copy(b[:], ae)
	return b[:]
}
