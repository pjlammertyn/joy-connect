// SPDX-License-Identifier: MPL-2.0

// Package hl7v2 implements a zero-dependency, lossless HL7 v2.x parser, path
// engine, ACK builder, and timestamp helper conforming to docs/spec/hl7v2.md.
package hl7v2

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Default parser limits (docs/spec/hl7v2.md §11).
const (
	DefaultMaxSize          = 16 << 20 // 16 MiB
	DefaultMaxSegments      = 100_000
	DefaultMaxSegmentLength = 4 << 20 // 4 MiB
	DefaultMaxFields        = 10_000
	MaxPathLength           = 256
	MaxWarnings             = 100
)

// Warning codes emitted during lenient HL7 v2 parsing.
const (
	WarnBOM                = "W_BOM"
	WarnLeadingGarbage     = "W_LEADING_GARBAGE"
	WarnTrailingGarbage    = "W_TRAILING_GARBAGE"
	WarnNoFinalTerminator  = "W_NO_FINAL_TERMINATOR"
	WarnEmptySegment       = "W_EMPTY_SEGMENT"
	WarnBadSegmentName     = "W_BAD_SEGMENT_NAME"
	WarnShortEncodingChars = "W_SHORT_ENCODING_CHARS"
	WarnBadEscape          = "W_BAD_ESCAPE"
	WarnMixedTerminators   = "W_MIXED_TERMINATORS"
)

// Typed sentinel errors returned across the hl7v2 package.
var (
	ErrNoMSH            = errors.New("hl7v2: missing MSH segment")
	ErrBadEncodingChars = errors.New("hl7v2: invalid encoding characters")
	ErrBadSegment       = errors.New("hl7v2: invalid segment")
	ErrBadPath          = errors.New("hl7v2: invalid path")
	ErrSegmentNotFound  = errors.New("hl7v2: segment not found")
	ErrReadOnlyPath     = errors.New("hl7v2: path is read-only")
	ErrInvalidValue     = errors.New("hl7v2: invalid value")
	ErrInvalidAckCode   = errors.New("hl7v2: invalid ACK code for mode")
	ErrTooLarge         = errors.New("hl7v2: message exceeds max size")
	ErrTooManySegments  = errors.New("hl7v2: too many segments")
	ErrSegmentTooLong   = errors.New("hl7v2: segment exceeds max length")
	ErrTooManyFields    = errors.New("hl7v2: too many fields in segment")
	ErrEmptyTS          = errors.New("hl7v2: empty timestamp")
	ErrInvalidTS        = errors.New("hl7v2: invalid timestamp")
)

// ParseError annotates a sentinel error with 1-based line number and byte offset.
type ParseError struct {
	Err    error
	Line   int
	Offset int
	Detail string
}

func (e *ParseError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("%s (line %d, offset %d): %s", e.Err.Error(), e.Line, e.Offset, e.Detail)
	}
	return fmt.Sprintf("%s (line %d, offset %d)", e.Err.Error(), e.Line, e.Offset)
}

func (e *ParseError) Unwrap() error { return e.Err }

// Warning records a non-fatal parse or escape diagnostic.
type Warning struct {
	Code    string
	Line    int
	Offset  int
	Message string
}

// Delimiters holds the five HL7 encoding characters derived from MSH-1 and MSH-2.
type Delimiters struct {
	Field        byte // MSH-1 (default '|')
	Component    byte // MSH-2[0] (default '^')
	Repetition   byte // MSH-2[1] (default '~')
	Escape       byte // MSH-2[2] (default '\')
	Subcomponent byte // MSH-2[3] (default '&')
	Truncation   byte // optional MSH-2[4], e.g. '#'
}

// DefaultDelimiters returns standard HL7 v2 delimiters (`|^~\&`).
func DefaultDelimiters() Delimiters {
	return Delimiters{
		Field:        '|',
		Component:    '^',
		Repetition:   '~',
		Escape:       '\\',
		Subcomponent: '&',
	}
}

// EncodingChars returns MSH-2 (including Truncation when non-zero).
func (d Delimiters) EncodingChars() string {
	if d.Truncation != 0 {
		return string([]byte{d.Component, d.Repetition, d.Escape, d.Subcomponent, d.Truncation})
	}
	return string([]byte{d.Component, d.Repetition, d.Escape, d.Subcomponent})
}

func (d Delimiters) validate() error {
	base := []byte{d.Field, d.Component, d.Repetition, d.Escape, d.Subcomponent}
	for _, b := range base {
		if b <= 0x20 || b >= 0x7f || isAlphaNum(b) {
			return fmt.Errorf("%w: invalid delimiter byte %#x", ErrBadEncodingChars, b)
		}
	}
	for i := range base {
		for j := i + 1; j < len(base); j++ {
			if base[i] == base[j] {
				return fmt.Errorf("%w: duplicate delimiter byte %q", ErrBadEncodingChars, base[i])
			}
		}
	}
	if d.Truncation != 0 {
		if d.Truncation <= 0x20 || d.Truncation >= 0x7f || isAlphaNum(d.Truncation) {
			return fmt.Errorf("%w: invalid truncation byte %#x", ErrBadEncodingChars, d.Truncation)
		}
		for _, b := range base {
			if d.Truncation == b {
				return fmt.Errorf("%w: duplicate truncation delimiter %q", ErrBadEncodingChars, d.Truncation)
			}
		}
	}
	return nil
}

// ParseOptions configures HL7 v2 parsing limits and leniency.
type ParseOptions struct {
	MaxSize          int
	MaxSegments      int
	MaxSegmentLength int
	MaxFields        int
	Strict           bool
}

func (o ParseOptions) withDefaults() ParseOptions {
	if o.MaxSize <= 0 {
		o.MaxSize = DefaultMaxSize
	}
	if o.MaxSegments <= 0 {
		o.MaxSegments = DefaultMaxSegments
	}
	if o.MaxSegmentLength <= 0 {
		o.MaxSegmentLength = DefaultMaxSegmentLength
	}
	if o.MaxFields <= 0 {
		o.MaxFields = DefaultMaxFields
	}
	return o
}

// SerializeOptions configures how Message segments and terminators are emitted.
type SerializeOptions struct {
	Terminator           string
	NoTrailingTerminator bool
	PreserveTerminators  bool
}

// Info summarizes MSH envelope fields of an HL7 message.
type Info struct {
	MessageType       string
	TriggerEvent      string
	Structure         string
	ControlID         string
	Version           string
	ProcessingID      string
	SendingApp        string
	SendingFacility   string
	ReceivingApp      string
	ReceivingFacility string
	Charset           string
	Timestamp         string
}

type parsedPath struct {
	segName  string
	segIdx   int // 1-based, -1 for wildcard '*'
	hasField bool
	field    int  // 1-based
	hasRep   bool // true if explicit [idx] or [*] on field
	repIdx   int  // 1-based, -1 for wildcard '*'
	hasComp  bool
	comp     int // 1-based
	hasSub   bool
	sub      int // 1-based
}

func parsePath(raw string) (parsedPath, error) {
	if raw == "" || len(raw) > MaxPathLength {
		return parsedPath{}, fmt.Errorf("%w: length out of bounds", ErrBadPath)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] == 0x7f {
			return parsedPath{}, fmt.Errorf("%w: whitespace or control char in %q", ErrBadPath, raw)
		}
	}

	parts := strings.Split(raw, ".")
	if len(parts) > 4 {
		return parsedPath{}, fmt.Errorf("%w: too many components in %q", ErrBadPath, raw)
	}

	segStr := parts[0]
	segName, segIdx, _, err := parseSegmentPart(segStr)
	if err != nil {
		return parsedPath{}, err
	}
	p := parsedPath{
		segName: segName,
		segIdx:  segIdx,
	}

	if len(parts) >= 2 {
		fNum, fIdx, fHasBracket, err := parseIndexedInt(parts[1], true)
		if err != nil {
			return parsedPath{}, fmt.Errorf("%w: field %q", ErrBadPath, parts[1])
		}
		p.hasField = true
		p.field = fNum
		p.hasRep = fHasBracket
		p.repIdx = fIdx
	}
	if len(parts) >= 3 {
		cNum, _, cHasBracket, err := parseIndexedInt(parts[2], false)
		if err != nil || cHasBracket {
			return parsedPath{}, fmt.Errorf("%w: component %q", ErrBadPath, parts[2])
		}
		p.hasComp = true
		p.comp = cNum
	}
	if len(parts) == 4 {
		sNum, _, sHasBracket, err := parseIndexedInt(parts[3], false)
		if err != nil || sHasBracket {
			return parsedPath{}, fmt.Errorf("%w: subcomponent %q", ErrBadPath, parts[3])
		}
		p.hasSub = true
		p.sub = sNum
	}
	return p, nil
}

func parseSegmentPart(s string) (name string, idx int, hasBracket bool, err error) {
	br := strings.IndexByte(s, '[')
	if br == -1 {
		if strings.IndexByte(s, ']') != -1 || !isValidSegNameStr(s) {
			return "", 0, false, fmt.Errorf("%w: segment %q", ErrBadPath, s)
		}
		return s, 1, false, nil
	}
	if !strings.HasSuffix(s, "]") || br == 0 {
		return "", 0, false, fmt.Errorf("%w: segment %q", ErrBadPath, s)
	}
	name = s[:br]
	if !isValidSegNameStr(name) {
		return "", 0, false, fmt.Errorf("%w: segment name %q", ErrBadPath, name)
	}
	inner := s[br+1 : len(s)-1]
	idx, err = parseBracketIdx(inner)
	if err != nil {
		return "", 0, false, fmt.Errorf("%w: segment index %q", ErrBadPath, inner)
	}
	return name, idx, true, nil
}

func parseIndexedInt(s string, allowBracket bool) (num int, idx int, hasBracket bool, err error) {
	br := strings.IndexByte(s, '[')
	if br == -1 {
		if strings.IndexByte(s, ']') != -1 {
			return 0, 0, false, ErrBadPath
		}
		num, err = parsePosInt5(s)
		return num, 1, false, err
	}
	if !allowBracket || !strings.HasSuffix(s, "]") || br == 0 {
		return 0, 0, false, ErrBadPath
	}
	num, err = parsePosInt5(s[:br])
	if err != nil {
		return 0, 0, false, err
	}
	idx, err = parseBracketIdx(s[br+1 : len(s)-1])
	if err != nil {
		return 0, 0, false, err
	}
	return num, idx, true, nil
}

func parseBracketIdx(inner string) (int, error) {
	if inner == "*" {
		return -1, nil
	}
	return parsePosInt5(inner)
}

func parsePosInt5(s string) (int, error) {
	if len(s) == 0 || len(s) > 5 {
		return 0, ErrBadPath
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, ErrBadPath
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 {
		return 0, ErrBadPath
	}
	return v, nil
}

func isValidSegNameStr(s string) bool {
	if len(s) != 3 {
		return false
	}
	return isValidSegNameBytes([]byte(s))
}

func isValidSegNameBytes(b []byte) bool {
	if len(b) != 3 {
		return false
	}
	if b[0] < 'A' || b[0] > 'Z' {
		return false
	}
	for i := 1; i < 3; i++ {
		c := b[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func isAlphaNum(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// Escape encodes plain text for insertion into an HL7 leaf using delims.
func Escape(plain string, delims Delimiters) string {
	e := delims.Escape
	needsEscape := false
	for i := 0; i < len(plain); i++ {
		b := plain[i]
		if b == delims.Field || b == delims.Component || b == delims.Repetition ||
			b == delims.Subcomponent || b == e || b < 0x20 {
			needsEscape = true
			break
		}
	}
	if !needsEscape {
		return plain
	}

	var buf strings.Builder
	buf.Grow(len(plain) + 16)
	for i := 0; i < len(plain); i++ {
		b := plain[i]
		switch {
		case b == delims.Field:
			buf.WriteByte(e)
			buf.WriteByte('F')
			buf.WriteByte(e)
		case b == delims.Component:
			buf.WriteByte(e)
			buf.WriteByte('S')
			buf.WriteByte(e)
		case b == delims.Repetition:
			buf.WriteByte(e)
			buf.WriteByte('R')
			buf.WriteByte(e)
		case b == delims.Subcomponent:
			buf.WriteByte(e)
			buf.WriteByte('T')
			buf.WriteByte(e)
		case b == e:
			buf.WriteByte(e)
			buf.WriteByte('E')
			buf.WriteByte(e)
		case b == '\n':
			buf.WriteByte(e)
			buf.WriteString(".br")
			buf.WriteByte(e)
		case b < 0x20:
			const hexDigits = "0123456789ABCDEF"
			buf.WriteByte(e)
			buf.WriteByte('X')
			buf.WriteByte(hexDigits[b>>4])
			buf.WriteByte(hexDigits[b&0x0F])
			buf.WriteByte(e)
		default:
			buf.WriteByte(b)
		}
	}
	return buf.String()
}

// Unescape decodes HL7 leaf escape sequences left-to-right non-overlapping.
// It returns the decoded string and whether any malformed or unknown escape sequence was encountered.
func Unescape(raw string, delims Delimiters) (string, bool) {
	e := delims.Escape
	idx := strings.IndexByte(raw, e)
	if idx == -1 {
		return raw, false
	}

	var buf strings.Builder
	buf.Grow(len(raw))
	bad := false
	i := 0
	for i < len(raw) {
		pos := strings.IndexByte(raw[i:], e)
		if pos == -1 {
			buf.WriteString(raw[i:])
			break
		}
		buf.WriteString(raw[i : i+pos])
		start := i + pos
		endRel := strings.IndexByte(raw[start+1:], e)
		if endRel == -1 {
			bad = true
			buf.WriteString(raw[start:])
			break
		}
		end := start + 1 + endRel
		seq := raw[start+1 : end]
		switch {
		case seq == "F":
			buf.WriteByte(delims.Field)
		case seq == "S":
			buf.WriteByte(delims.Component)
		case seq == "R":
			buf.WriteByte(delims.Repetition)
		case seq == "T":
			buf.WriteByte(delims.Subcomponent)
		case seq == "E":
			buf.WriteByte(e)
		case seq == ".br":
			buf.WriteByte('\n')
		case strings.HasPrefix(seq, "X") && len(seq) >= 3 && (len(seq)-1)%2 == 0:
			decoded, ok := decodeHexSeq(seq[1:])
			if ok {
				buf.Write(decoded)
			} else {
				bad = true
				buf.WriteString(raw[start : end+1])
			}
		case isPreserveFormatSeq(seq):
			buf.WriteString(raw[start : end+1])
		default:
			bad = true
			buf.WriteString(raw[start : end+1])
		}
		i = end + 1
	}
	return buf.String(), bad
}

func decodeHexSeq(s string) ([]byte, bool) {
	out := make([]byte, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		hi, ok1 := fromHex(s[i])
		lo, ok2 := fromHex(s[i+1])
		if !ok1 || !ok2 {
			return nil, false
		}
		out[i/2] = (hi << 4) | lo
	}
	return out, true
}

func fromHex(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	default:
		return 0, false
	}
}

func isPreserveFormatSeq(seq string) bool {
	if seq == "" {
		return false
	}
	switch seq {
	case "H", "N", ".sp", ".fi", ".nf", ".ce":
		return true
	}
	if strings.HasPrefix(seq, "M") || strings.HasPrefix(seq, "Z") ||
		strings.HasPrefix(seq, "C") || strings.HasPrefix(seq, ".in") ||
		strings.HasPrefix(seq, ".ti") || strings.HasPrefix(seq, ".sk") {
		return true
	}
	return false
}

func containsNewlineBytes(s string) bool {
	return bytes.IndexByte([]byte(s), '\r') >= 0 || bytes.IndexByte([]byte(s), '\n') >= 0
}
