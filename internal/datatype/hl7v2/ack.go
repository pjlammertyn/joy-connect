// SPDX-License-Identifier: MPL-2.0

package hl7v2

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// AckMode distinguishes HL7 original (`AA/AE/AR`) and enhanced (`CA/CE/CR`) ACK modes.
type AckMode int

const (
	AckOriginal AckMode = iota
	AckEnhanced
)

// AckCode represents standard HL7 acknowledgment codes in MSA-1.
type AckCode string

const (
	AckAA AckCode = "AA"
	AckAE AckCode = "AE"
	AckAR AckCode = "AR"
	AckCA AckCode = "CA"
	AckCE AckCode = "CE"
	AckCR AckCode = "CR"
)

// AckError populates an optional HL7 ERR segment.
type AckError struct {
	Code       string
	CodeText   string
	Severity   string
	Segment    string
	SegmentSeq int
	FieldPos   int
	Detail     string
}

// AckOptions configures BuildACK and BuildFallbackNAK.
type AckOptions struct {
	Mode            AckMode
	Code            AckCode
	Text            string
	Error           *AckError
	SendingApp      string
	SendingFacility string
	ControlID       func() string
	Now             func() time.Time
	Zone            *time.Location
}

// DefaultAckControlID returns `"ACK"` followed by 16 random hex characters.
func DefaultAckControlID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("ACK%016x", time.Now().UnixNano())
	}
	return "ACK" + hex.EncodeToString(b[:])
}

func validateAckCode(mode AckMode, code AckCode) error {
	switch mode {
	case AckOriginal:
		if code == AckAA || code == AckAE || code == AckAR {
			return nil
		}
	case AckEnhanced:
		if code == AckCA || code == AckCE || code == AckCR {
			return nil
		}
	}
	return fmt.Errorf("%w: code %q invalid for mode %d", ErrInvalidAckCode, code, mode)
}

func nextControlID(origID string, fn func() string) string {
	gen := fn
	if gen == nil {
		gen = DefaultAckControlID
	}
	for i := 0; i < 8; i++ {
		id := gen()
		if id != "" && id != origID {
			return id
		}
	}
	return DefaultAckControlID()
}

func formatAckTime(opt AckOptions) string {
	nowFn := opt.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	hasZone := false
	if opt.Zone != nil {
		now = now.In(opt.Zone)
		hasZone = true
	} else {
		now = now.UTC()
	}
	return FormatTS(now, PrecisionSecond, hasZone)
}

func versionAtLeast(ver string, majorReq, minorReq int) bool {
	if ver == "" {
		return true
	}
	parts := strings.Split(strings.TrimSpace(ver), ".")
	if len(parts) < 2 {
		return false
	}
	maj, err1 := strconv.Atoi(parts[0])
	minStr := parts[1]
	if i := strings.IndexAny(minStr, "- "); i > 0 {
		minStr = minStr[:i]
	}
	min, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil {
		return false
	}
	if maj != majorReq {
		return maj > majorReq
	}
	return min >= minorReq
}

// BuildACK constructs an HL7 acknowledgment message referencing orig.
func BuildACK(orig *Message, opt AckOptions) (*Message, error) {
	if orig == nil {
		return nil, ErrNoMSH
	}
	if err := validateAckCode(opt.Mode, opt.Code); err != nil {
		return nil, err
	}

	ack, err := New(orig.delims)
	if err != nil {
		return nil, err
	}
	info := orig.Info()

	sendApp := opt.SendingApp
	if sendApp == "" {
		sendApp, _ = orig.GetRaw("MSH.5")
	} else {
		sendApp = Escape(sendApp, orig.delims)
	}
	sendFac := opt.SendingFacility
	if sendFac == "" {
		sendFac, _ = orig.GetRaw("MSH.6")
	} else {
		sendFac = Escape(sendFac, orig.delims)
	}
	recvApp, _ := orig.GetRaw("MSH.3")
	recvFac, _ := orig.GetRaw("MSH.4")
	origCtrlRaw, _ := orig.GetRaw("MSH.10")
	procID, _ := orig.GetRaw("MSH.11")
	if procID == "" {
		procID = "P"
	}
	version, _ := orig.GetRaw("MSH.12")
	if version == "" {
		version = "2.5.1"
	}
	charset, _ := orig.GetRaw("MSH.18")

	if sendApp != "" {
		_ = ack.SetRaw("MSH.3", sendApp)
	} else {
		_ = ack.SetRaw("MSH.3", "")
	}
	_ = ack.SetRaw("MSH.4", sendFac)
	_ = ack.SetRaw("MSH.5", recvApp)
	_ = ack.SetRaw("MSH.6", recvFac)
	_ = ack.SetRaw("MSH.7", formatAckTime(opt))
	_ = ack.SetRaw("MSH.8", "")

	var msgType string
	if info.TriggerEvent != "" {
		if versionAtLeast(info.Version, 2, 4) {
			msgType = "ACK" + string(orig.delims.Component) + Escape(info.TriggerEvent, orig.delims) + string(orig.delims.Component) + "ACK"
		} else {
			msgType = "ACK" + string(orig.delims.Component) + Escape(info.TriggerEvent, orig.delims)
		}
	} else {
		msgType = "ACK"
	}
	_ = ack.SetRaw("MSH.9", msgType)
	_ = ack.Set("MSH.10", nextControlID(info.ControlID, opt.ControlID))
	_ = ack.SetRaw("MSH.11", procID)
	_ = ack.SetRaw("MSH.12", version)
	if charset != "" {
		_ = ack.SetRaw("MSH.18", charset)
	}

	msa := "MSA" + string(orig.delims.Field) + string(opt.Code) + string(orig.delims.Field) + origCtrlRaw
	includeText := opt.Text != ""
	if includeText {
		msa += string(orig.delims.Field) + Escape(opt.Text, orig.delims)
	}
	if err := ack.AddSegment(msa, "MSH"); err != nil {
		return nil, err
	}

	isErrCode := opt.Code == AckAE || opt.Code == AckAR || opt.Code == AckCE || opt.Code == AckCR
	if opt.Error != nil || (isErrCode && opt.Text != "") {
		errSeg := buildERRSegment(orig.delims, info.Version, opt.Text, opt.Error)
		if err := ack.AddSegment(errSeg, "MSA"); err != nil {
			return nil, err
		}
	}

	return ack, nil
}

func buildERRSegment(d Delimiters, ver string, text string, ae *AckError) string {
	f := string(d.Field)
	c := string(d.Component)
	if ae == nil {
		ae = &AckError{Detail: text}
	}
	detail := ae.Detail
	if detail == "" {
		detail = text
	}
	if !versionAtLeast(ver, 2, 5) {
		return "ERR" + f + Escape(detail, d)
	}

	var loc string
	if ae.Segment != "" {
		seqStr := ""
		if ae.SegmentSeq > 0 {
			seqStr = strconv.Itoa(ae.SegmentSeq)
		}
		fldStr := ""
		if ae.FieldPos > 0 {
			fldStr = strconv.Itoa(ae.FieldPos)
		}
		loc = Escape(ae.Segment, d) + c + seqStr + c + fldStr
	}
	var errCode string
	if ae.Code != "" || ae.CodeText != "" {
		errCode = Escape(ae.Code, d) + c + Escape(ae.CodeText, d) + c + "HL70357"
	}
	sev := ae.Severity
	if sev == "" {
		sev = "E"
	}
	return "ERR" + f + f + loc + f + errCode + f + Escape(sev, d) + f + f + f + Escape(detail, d)
}

// BuildFallbackNAK creates a minimal AR NAK when raw cannot be parsed as HL7.
func BuildFallbackNAK(raw []byte, cause error, opt AckOptions) *Message {
	d := DefaultDelimiters()
	ack, _ := New(d)

	ctrlID := extractRawMSH10(raw)
	if opt.Code == "" {
		opt.Code = AckAR
	}
	errText := opt.Text
	if errText == "" && cause != nil {
		errText = cause.Error()
	}

	_ = ack.SetRaw("MSH.3", Escape(opt.SendingApp, d))
	_ = ack.SetRaw("MSH.4", Escape(opt.SendingFacility, d))
	_ = ack.SetRaw("MSH.5", "")
	_ = ack.SetRaw("MSH.6", "")
	_ = ack.SetRaw("MSH.7", formatAckTime(opt))
	_ = ack.SetRaw("MSH.8", "")
	_ = ack.SetRaw("MSH.9", "ACK")
	_ = ack.Set("MSH.10", nextControlID(ctrlID, opt.ControlID))
	_ = ack.SetRaw("MSH.11", "P")
	_ = ack.SetRaw("MSH.12", "2.5.1")

	msa := "MSA" + string(d.Field) + Escape(string(opt.Code), d) + string(d.Field) + Escape(ctrlID, d)
	if errText != "" {
		msa += string(d.Field) + Escape(errText, d)
	}
	_ = ack.AddSegment(msa, "MSH")
	return ack
}

func extractRawMSH10(raw []byte) string {
	trimmed := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	idx := bytes.Index(trimmed, []byte("MSH"))
	if idx < 0 || idx+4 >= len(trimmed) {
		return ""
	}
	line := trimmed[idx:]
	if end := bytes.IndexAny(line, "\r\n"); end >= 0 {
		line = line[:end]
	}
	if len(line) < 4 {
		return ""
	}
	sep := line[3]
	if sep <= 0x20 || sep >= 0x7f {
		return ""
	}
	parts := bytes.Split(line[4:], []byte{sep})
	// parts[0] = MSH.2, parts[1] = MSH.3, ..., parts[8] = MSH.10
	if len(parts) > 8 {
		return string(parts[8])
	}
	return ""
}
