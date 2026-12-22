// SPDX-License-Identifier: MPL-2.0

package hl7v2

import (
	"bytes"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"sync"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
)

type segment struct {
	name      string
	raw       string
	origRaw   string // original raw bytes before lenient normalization (e.g. raw LF inside field)
	origTerm  string
	parseOnce sync.Once
	fields    []string // For MSH: fields[0]="MSH", fields[1]=MSH.2, fields[2]=MSH.3...; for others: fields[0]=SEG, fields[1]=SEG.1...
	dirty     bool
}

func cloneSegment(s *segment, d Delimiters, maxFields int) *segment {
	s.ensureParsed(d, maxFields)
	cpFields := make([]string, len(s.fields))
	copy(cpFields, s.fields)
	cp := &segment{
		name:     s.name,
		raw:      s.raw,
		origRaw:  s.origRaw,
		origTerm: s.origTerm,
		fields:   cpFields,
		dirty:    s.dirty,
	}
	cp.parseOnce.Do(func() {})
	return cp
}

func (s *segment) ensureParsed(d Delimiters, maxFields int) error {
	var parseErr error
	s.parseOnce.Do(func() {
		raw := s.raw
		if maxFields <= 0 {
			maxFields = DefaultMaxFields
		}
		sep := string(d.Field)
		if s.name == "MSH" {
			// raw starts with "MSH" + d.Field + MSH.2 [+ d.Field + MSH.3...]
			if len(raw) < 4 || raw[3] != d.Field {
				parseErr = ErrBadEncodingChars
				return
			}
			rest := raw[4:]
			parts := strings.Split(rest, sep)
			fields := make([]string, 1+len(parts))
			fields[0] = "MSH"
			copy(fields[1:], parts)
			if len(fields)-1 > maxFields {
				parseErr = ErrTooManyFields
				return
			}
			s.fields = fields
			return
		}
		parts := strings.Split(raw, sep)
		if len(parts)-1 > maxFields {
			parseErr = ErrTooManyFields
			return
		}
		s.fields = parts
	})
	return parseErr
}

func (s *segment) serialize(d Delimiters, maxFields int) string {
	if !s.dirty && s.raw != "" {
		return s.raw
	}
	_ = s.ensureParsed(d, maxFields)
	if len(s.fields) == 0 {
		return s.name
	}
	if s.name == "MSH" {
		if len(s.fields) == 1 {
			return "MSH" + string(d.Field) + d.EncodingChars()
		}
		var b strings.Builder
		b.WriteString("MSH")
		b.WriteByte(d.Field)
		b.WriteString(s.fields[1])
		for i := 2; i < len(s.fields); i++ {
			b.WriteByte(d.Field)
			b.WriteString(s.fields[i])
		}
		return b.String()
	}
	return strings.Join(s.fields, string(d.Field))
}

// Message represents a parsed or newly constructed HL7 v2.x message.
// Concurrent read-only access is safe; concurrent mutation requires external synchronization or Clone().
type Message struct {
	delims       Delimiters
	segments     []*segment
	warnings     []Warning
	hasBadEscape bool
	maxFields    int
	rawPrefix    string // BOM / leading garbage for lossless PreserveTerminators
	rawSuffix    string // trailing garbage for lossless PreserveTerminators
}

// Node represents a matched segment/field/component during Message.Each iteration.
type Node struct {
	msg  *Message
	seg  *segment
	path string
	base parsedPath
}

// Get returns a field/component value relative to the iterated node (e.g. "5.1" on a segment node).
func (n *Node) Get(rel string) (string, bool) {
	if n == nil || n.msg == nil {
		return "", false
	}
	if rel == "" || rel == "." {
		return n.msg.getAtParsed(n.seg, n.base, true)
	}
	full := n.path + "." + strings.TrimPrefix(rel, ".")
	p, err := parsePath(full)
	if err != nil {
		return "", false
	}
	return n.msg.getAtParsed(n.seg, p, true)
}

// Path returns the canonical HL7 path of this matched node.
func (n *Node) Path() string {
	if n == nil {
		return ""
	}
	return n.path
}

// New creates an empty HL7 v2.x message containing only an MSH header segment.
func New(delims Delimiters) (*Message, error) {
	if delims == (Delimiters{}) {
		delims = DefaultDelimiters()
	}
	if err := delims.validate(); err != nil {
		return nil, err
	}
	enc := delims.EncodingChars()
	mshRaw := "MSH" + string(delims.Field) + enc
	msh := &segment{
		name:     "MSH",
		raw:      mshRaw,
		origTerm: "\r",
		fields:   []string{"MSH", enc},
	}
	msh.parseOnce.Do(func() {})
	return &Message{
		delims:    delims,
		segments:  []*segment{msh},
		maxFields: DefaultMaxFields,
	}, nil
}

// Parse parses a single raw HL7 v2.x wire message according to opts.
func Parse(raw []byte, opts ParseOptions) (*Message, error) {
	opts = opts.withDefaults()
	if len(raw) > opts.MaxSize {
		return nil, &ParseError{Err: ErrTooLarge, Line: 1, Offset: 0, Detail: fmt.Sprintf("%d > %d", len(raw), opts.MaxSize)}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, &ParseError{Err: ErrNoMSH, Line: 1, Offset: 0, Detail: "empty input"}
	}

	m := &Message{
		maxFields: opts.MaxFields,
	}

	pos := 0
	lineNum := 1

	// 1. Optional UTF-8 BOM
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		if opts.Strict {
			return nil, &ParseError{Err: ErrNoMSH, Line: 1, Offset: 0, Detail: "unexpected UTF-8 BOM"}
		}
		m.addWarning(WarnBOM, 1, 0, "UTF-8 BOM stripped")
		m.rawPrefix = string(raw[:3])
		pos = 3
	}

	// 2. Leading garbage scan until a line starting with "MSH"
	mshStart := -1
	scanPos := pos
	for scanPos < len(raw) {
		if len(raw)-scanPos >= 4 && raw[scanPos] == 'M' && raw[scanPos+1] == 'S' && raw[scanPos+2] == 'H' {
			mshStart = scanPos
			break
		}
		// Advance to next line break
		nl := bytes.IndexAny(raw[scanPos:], "\r\n")
		if nl == -1 {
			break
		}
		adv := scanPos + nl + 1
		if raw[scanPos+nl] == '\r' && adv < len(raw) && raw[adv] == '\n' {
			adv++
		}
		scanPos = adv
		lineNum++
	}
	if mshStart == -1 {
		return nil, &ParseError{Err: ErrNoMSH, Line: 1, Offset: 0}
	}
	if mshStart > pos {
		if opts.Strict {
			return nil, &ParseError{Err: ErrNoMSH, Line: 1, Offset: pos, Detail: "leading garbage before MSH"}
		}
		m.addWarning(WarnLeadingGarbage, 1, pos, "leading garbage before MSH")
		m.rawPrefix += string(raw[pos:mshStart])
		pos = mshStart
	}

	// 3. Split raw into lines preserving original terminators
	type rawLine struct {
		text   string
		term   string
		line   int
		offset int
	}
	var lines []rawLine
	curLine := lineNum
	for pos < len(raw) {
		start := pos
		idx := bytes.IndexAny(raw[pos:], "\r\n")
		if idx == -1 {
			lines = append(lines, rawLine{
				text:   string(raw[start:]),
				term:   "",
				line:   curLine,
				offset: start,
			})
			pos = len(raw)
			break
		}
		end := pos + idx
		termEnd := end + 1
		if raw[end] == '\r' && termEnd < len(raw) && raw[termEnd] == '\n' {
			termEnd++
		}
		lines = append(lines, rawLine{
			text:   string(raw[start:end]),
			term:   string(raw[end:termEnd]),
			line:   curLine,
			offset: start,
		})
		pos = termEnd
		curLine++
	}

	if len(lines) == 0 {
		return nil, &ParseError{Err: ErrNoMSH, Line: 1, Offset: 0}
	}

	// 4. Parse MSH header to learn delimiters
	mshLine := lines[0]
	delims, mshRepairedRaw, err := parseMSHHeader(mshLine.text, mshLine.line, mshLine.offset, opts.Strict, m)
	if err != nil {
		return nil, err
	}
	m.delims = delims

	if opts.Strict && mshLine.term != "\r" {
		if mshLine.term == "" {
			return nil, &ParseError{Err: ErrBadSegment, Line: mshLine.line, Offset: mshLine.offset, Detail: "missing segment terminator"}
		}
		return nil, &ParseError{Err: ErrBadSegment, Line: mshLine.line, Offset: mshLine.offset, Detail: "non-CR terminator"}
	}

	firstTerm := mshLine.term
	if len(mshLine.text) > opts.MaxSegmentLength {
		return nil, &ParseError{Err: ErrSegmentTooLong, Line: mshLine.line, Offset: mshLine.offset}
	}

	mshSeg := &segment{
		name:     "MSH",
		raw:      mshRepairedRaw,
		origRaw:  mshLine.text,
		origTerm: mshLine.term,
	}
	if err := mshSeg.ensureParsed(delims, opts.MaxFields); err != nil {
		return nil, &ParseError{Err: err, Line: mshLine.line, Offset: mshLine.offset}
	}
	m.segments = append(m.segments, mshSeg)

	mixedWarned := false
	checkTerm := func(term string, line, offset int) error {
		if term == "" {
			return nil
		}
		if opts.Strict && term != "\r" {
			return &ParseError{Err: ErrBadSegment, Line: line, Offset: offset, Detail: "non-CR terminator"}
		}
		if firstTerm != "" && term != firstTerm && !mixedWarned {
			mixedWarned = true
			m.addWarning(WarnMixedTerminators, line, offset, "mixed segment terminators")
		}
		return nil
	}
	if err := checkTerm(mshLine.term, mshLine.line, mshLine.offset); err != nil {
		return nil, err
	}

	// 5. Process remaining lines
	for i := 1; i < len(lines); i++ {
		rl := lines[i]
		if len(rl.text) > opts.MaxSegmentLength {
			return nil, &ParseError{Err: ErrSegmentTooLong, Line: rl.line, Offset: rl.offset}
		}
		if rl.text == "" {
			if opts.Strict {
				return nil, &ParseError{Err: ErrBadSegment, Line: rl.line, Offset: rl.offset, Detail: "empty segment"}
			}
			m.addWarning(WarnEmptySegment, rl.line, rl.offset, "empty segment skipped")
			// Attach empty line as part of preceding terminator or ignore safely; keep lossless via prev origTerm
			if len(m.segments) > 0 {
				last := m.segments[len(m.segments)-1]
				last.origTerm += rl.term
			}
			continue
		}
		if err := checkTerm(rl.term, rl.line, rl.offset); err != nil {
			return nil, err
		}

		if isSegmentStart(rl.text, delims.Field) {
			if len(m.segments) >= opts.MaxSegments {
				return nil, &ParseError{Err: ErrTooManySegments, Line: rl.line, Offset: rl.offset}
			}
			segName := rl.text[:3]
			if segName == "MSH" {
				if opts.Strict {
					return nil, &ParseError{Err: ErrBadSegment, Line: rl.line, Offset: rl.offset, Detail: "unexpected second MSH"}
				}
			}
			seg := &segment{
				name:     segName,
				raw:      rl.text,
				origRaw:  rl.text,
				origTerm: rl.term,
			}
			m.segments = append(m.segments, seg)
			continue
		}

		// Does NOT start with a valid 3-char segment header.
		if opts.Strict {
			return nil, &ParseError{Err: ErrBadSegment, Line: rl.line, Offset: rl.offset, Detail: fmt.Sprintf("invalid segment header %q", safePrefix(rl.text, 8))}
		}

		// Leniency: embedded raw line break inside an open non-MSH segment vs trailing garbage
		// If preceded by a non-MSH segment (and previous segment had a terminator `\r`/`\n`/`\r\n`), join if previous line did not end cleanly, OR look at vector:
		// NTE|1||line1\nline2 -> one NTE, text stored with \.br\-equivalent, W_BAD_SEGMENT_NAME
		if len(m.segments) > 1 {
			prev := m.segments[len(m.segments)-1]
			m.addWarning(WarnBadSegmentName, rl.line, rl.offset, "embedded newline or invalid segment name folded into preceding segment")
			brEsc := string(delims.Escape) + ".br" + string(delims.Escape)
			prev.raw = prev.raw + brEsc + rl.text
			prev.origRaw = prev.origRaw + prev.origTerm + rl.text
			prev.origTerm = rl.term
			// Reset parseOnce so subsequent field access sees updated raw text
			prev.parseOnce = sync.Once{}
			prev.fields = nil
			continue
		}

		m.addWarning(WarnTrailingGarbage, rl.line, rl.offset, "trailing non-segment text ignored")
		m.rawSuffix += rl.text + rl.term
	}

	if len(m.segments) > 0 {
		last := m.segments[len(m.segments)-1]
		if last.origTerm == "" && m.rawSuffix == "" {
			if opts.Strict {
				return nil, &ParseError{Err: ErrBadSegment, Line: len(lines), Offset: len(raw), Detail: "missing final terminator"}
			}
			m.addWarning(WarnNoFinalTerminator, len(lines), len(raw), "missing final terminator")
		}
	}

	return m, nil
}

// ParseBatch splits and parses a batch or multi-MSH stream into individual Messages.
func ParseBatch(raw []byte, opts ParseOptions) ([]*Message, error) {
	opts = opts.withDefaults()
	if len(raw) > opts.MaxSize {
		return nil, &ParseError{Err: ErrTooLarge, Line: 1, Offset: 0}
	}
	trimmed := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var chunks [][]byte
	pos := 0
	curStart := -1
	for pos < len(trimmed) {
		end := bytes.IndexAny(trimmed[pos:], "\r\n")
		lineEnd := len(trimmed)
		nextPos := len(trimmed)
		if end != -1 {
			lineEnd = pos + end
			nextPos = lineEnd + 1
			if trimmed[lineEnd] == '\r' && nextPos < len(trimmed) && trimmed[nextPos] == '\n' {
				nextPos++
			}
		}
		line := trimmed[pos:lineEnd]
		if len(line) >= 4 && (bytes.HasPrefix(line, []byte("FHS")) || bytes.HasPrefix(line, []byte("BHS")) ||
			bytes.HasPrefix(line, []byte("BTS")) || bytes.HasPrefix(line, []byte("FTS"))) {
			if curStart != -1 && pos > curStart {
				chunks = append(chunks, trimmed[curStart:pos])
				curStart = -1
			}
			pos = nextPos
			continue
		}
		if len(line) >= 4 && bytes.HasPrefix(line, []byte("MSH")) {
			if curStart != -1 && pos > curStart {
				chunks = append(chunks, trimmed[curStart:pos])
			}
			curStart = pos
		}
		pos = nextPos
	}
	if curStart != -1 && curStart < len(trimmed) {
		chunks = append(chunks, trimmed[curStart:])
	}
	if len(chunks) == 0 {
		msg, err := Parse(raw, opts)
		if err != nil {
			return nil, err
		}
		return []*Message{msg}, nil
	}
	msgs := make([]*Message, 0, len(chunks))
	for _, ch := range chunks {
		msg, err := Parse(ch, opts)
		if err != nil {
			return nil, err
		}
		msgs = append(msgs, msg)
	}
	return msgs, nil
}

func parseMSHHeader(line string, lineNum, offset int, strict bool, m *Message) (Delimiters, string, error) {
	if len(line) < 7 || !strings.HasPrefix(line, "MSH") {
		return Delimiters{}, "", &ParseError{Err: ErrBadEncodingChars, Line: lineNum, Offset: offset, Detail: "MSH header too short"}
	}
	fieldSep := line[3]
	if fieldSep <= 0x20 || fieldSep >= 0x7f || isAlphaNum(fieldSep) {
		return Delimiters{}, "", &ParseError{Err: ErrBadEncodingChars, Line: lineNum, Offset: offset, Detail: "invalid field separator"}
	}

	// Find next fieldSep ending MSH-2
	nextSep := strings.IndexByte(line[4:], fieldSep)
	var msh2 string
	var tail string
	if nextSep == -1 {
		msh2 = line[4:]
	} else {
		msh2 = line[4 : 4+nextSep]
		tail = line[4+nextSep:]
	}

	repairedRaw := line
	switch len(msh2) {
	case 4:
		d := Delimiters{
			Field:        fieldSep,
			Component:    msh2[0],
			Repetition:   msh2[1],
			Escape:       msh2[2],
			Subcomponent: msh2[3],
		}
		if err := d.validate(); err != nil {
			return Delimiters{}, "", &ParseError{Err: err, Line: lineNum, Offset: offset}
		}
		return d, repairedRaw, nil
	case 5:
		d := Delimiters{
			Field:        fieldSep,
			Component:    msh2[0],
			Repetition:   msh2[1],
			Escape:       msh2[2],
			Subcomponent: msh2[3],
			Truncation:   msh2[4],
		}
		if err := d.validate(); err != nil {
			return Delimiters{}, "", &ParseError{Err: err, Line: lineNum, Offset: offset}
		}
		return d, repairedRaw, nil
	case 3:
		if strict {
			return Delimiters{}, "", &ParseError{Err: ErrBadEncodingChars, Line: lineNum, Offset: offset, Detail: "MSH-2 must be 4 or 5 chars"}
		}
		sub := byte('&')
		for _, cand := range []byte{'&', '!', '%', '$'} {
			if cand != fieldSep && cand != msh2[0] && cand != msh2[1] && cand != msh2[2] {
				sub = cand
				break
			}
		}
		d := Delimiters{
			Field:        fieldSep,
			Component:    msh2[0],
			Repetition:   msh2[1],
			Escape:       msh2[2],
			Subcomponent: sub,
		}
		if err := d.validate(); err != nil {
			return Delimiters{}, "", &ParseError{Err: err, Line: lineNum, Offset: offset}
		}
		m.addWarning(WarnShortEncodingChars, lineNum, offset, "short 3-character MSH-2 repaired")
		repairedRaw = "MSH" + string(fieldSep) + msh2 + string(sub) + tail
		return d, repairedRaw, nil
	default:
		return Delimiters{}, "", &ParseError{Err: ErrBadEncodingChars, Line: lineNum, Offset: offset, Detail: fmt.Sprintf("MSH-2 length %d invalid", len(msh2))}
	}
}

func isSegmentStart(line string, fieldSep byte) bool {
	if len(line) < 3 || !isValidSegNameStr(line[:3]) {
		return false
	}
	if len(line) == 3 {
		return true
	}
	return line[3] == fieldSep
}

func safePrefix(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func (m *Message) addWarning(code string, line, offset int, msg string) {
	if len(m.warnings) >= MaxWarnings {
		return
	}
	m.warnings = append(m.warnings, Warning{
		Code:    code,
		Line:    line,
		Offset:  offset,
		Message: msg,
	})
}

// Delimiters returns the encoding characters used by this message.
func (m *Message) Delimiters() Delimiters { return m.delims }

// Warnings returns a copy of non-fatal parse/escape warnings collected on this message.
func (m *Message) Warnings() []Warning {
	out := make([]Warning, len(m.warnings))
	copy(out, m.warnings)
	return out
}

// Clone creates a deep independent copy of m.
func (m *Message) Clone() *Message {
	if m == nil {
		return nil
	}
	segs := make([]*segment, len(m.segments))
	for i, s := range m.segments {
		segs[i] = cloneSegment(s, m.delims, m.maxFields)
	}
	warns := make([]Warning, len(m.warnings))
	copy(warns, m.warnings)
	return &Message{
		delims:       m.delims,
		segments:     segs,
		warnings:     warns,
		hasBadEscape: m.hasBadEscape,
		maxFields:    m.maxFields,
		rawPrefix:    m.rawPrefix,
		rawSuffix:    m.rawSuffix,
	}
}

// Get returns the first matching value for path, decoded per HL7 leaf/composite rules.
func (m *Message) Get(path string) (string, bool) {
	p, err := parsePath(path)
	if err != nil {
		return "", false
	}
	seg := m.firstMatchingSegment(p)
	if seg == nil {
		return "", false
	}
	return m.getAtParsed(seg, p, true)
}

// GetRaw returns the first matching value for path without decoding escape sequences.
func (m *Message) GetRaw(path string) (string, bool) {
	p, err := parsePath(path)
	if err != nil {
		return "", false
	}
	seg := m.firstMatchingSegment(p)
	if seg == nil {
		return "", false
	}
	return m.getAtParsed(seg, p, false)
}

// Exists reports whether the addressed path resolves to an existing node.
func (m *Message) Exists(path string) bool {
	_, ok := m.GetRaw(path)
	return ok
}

// IsNull reports whether the addressed path resolves to HL7 explicit null `""`.
func (m *Message) IsNull(path string) bool {
	raw, ok := m.GetRaw(path)
	return ok && raw == `""`
}

// Count returns the number of matching segments (`SEG`) or field repetitions (`SEG.F`).
func (m *Message) Count(path string) int {
	p, err := parsePath(path)
	if err != nil {
		return 0
	}
	if !p.hasField {
		cnt := 0
		for _, s := range m.segments {
			if s.name == p.segName {
				cnt++
			}
		}
		return cnt
	}
	seg := m.firstMatchingSegment(p)
	if seg == nil {
		return 0
	}
	if p.segName == "MSH" && (p.field == 1 || p.field == 2) {
		return 1
	}
	_ = seg.ensureParsed(m.delims, m.maxFields)
	fRaw, ok := m.segmentFieldRaw(seg, p.field)
	if !ok || fRaw == "" {
		return 0
	}
	return strings.Count(fRaw, string(m.delims.Repetition)) + 1
}

// GetAll returns all values matching path (supporting `[*]` wildcards) in document order.
func (m *Message) GetAll(path string) []string {
	var out []string
	for n := range m.Each(path) {
		if v, ok := n.Get("."); ok {
			out = append(out, v)
		}
	}
	return out
}

// Each yields matched nodes in document order for paths with optional `[*]` wildcards.
func (m *Message) Each(path string) iter.Seq[*Node] {
	return func(yield func(*Node) bool) {
		p, err := parsePath(path)
		if err != nil {
			return
		}
		occ := 0
		for _, s := range m.segments {
			if s.name != p.segName {
				continue
			}
			occ++
			if p.segIdx > 0 && occ != p.segIdx {
				continue
			}
			if !p.hasField {
				nodePath := fmt.Sprintf("%s[%d]", p.segName, occ)
				nodeP := p
				nodeP.segIdx = occ
				if !yield(&Node{msg: m, seg: s, path: nodePath, base: nodeP}) {
					return
				}
				if p.segIdx > 0 {
					return
				}
				continue
			}

			_ = s.ensureParsed(m.delims, m.maxFields)
			if p.segName == "MSH" && (p.field == 1 || p.field == 2) {
				if p.repIdx <= 1 && !p.hasComp {
					nodePath := fmt.Sprintf("MSH.%d", p.field)
					nodeP := p
					nodeP.segIdx = 1
					nodeP.repIdx = 1
					if !yield(&Node{msg: m, seg: s, path: nodePath, base: nodeP}) {
						return
					}
				}
				if p.segIdx > 0 {
					return
				}
				continue
			}

			fRaw, ok := m.segmentFieldRaw(s, p.field)
			if !ok {
				if p.segIdx > 0 {
					return
				}
				continue
			}

			reps := strings.Split(fRaw, string(m.delims.Repetition))
			for rIdx := 1; rIdx <= len(reps); rIdx++ {
				if p.repIdx > 0 && rIdx != p.repIdx {
					continue
				}
				nodeP := p
				nodeP.segIdx = occ
				nodeP.repIdx = rIdx
				nodeP.hasRep = true
				var nodePath string
				if p.hasComp {
					if p.hasSub {
						nodePath = fmt.Sprintf("%s[%d].%d[%d].%d.%d", p.segName, occ, p.field, rIdx, p.comp, p.sub)
					} else {
						nodePath = fmt.Sprintf("%s[%d].%d[%d].%d", p.segName, occ, p.field, rIdx, p.comp)
					}
					if _, has := m.getAtParsed(s, nodeP, false); !has {
						continue
					}
				} else {
					nodePath = fmt.Sprintf("%s[%d].%d[%d]", p.segName, occ, p.field, rIdx)
				}
				if !yield(&Node{msg: m, seg: s, path: nodePath, base: nodeP}) {
					return
				}
				if p.repIdx > 0 {
					break
				}
			}
			if p.segIdx > 0 {
				return
			}
		}
	}
}

func (m *Message) firstMatchingSegment(p parsedPath) *segment {
	occ := 0
	for _, s := range m.segments {
		if s.name != p.segName {
			continue
		}
		occ++
		if p.segIdx == -1 || occ == p.segIdx {
			return s
		}
	}
	return nil
}

func (m *Message) segmentFieldRaw(s *segment, field int) (string, bool) {
	if s.name == "MSH" {
		if field == 1 {
			return string(m.delims.Field), true
		}
		if field == 2 {
			if len(s.fields) < 2 {
				return m.delims.EncodingChars(), true
			}
			return s.fields[1], true
		}
		idx := field - 1
		if idx < 2 || idx >= len(s.fields) {
			return "", false
		}
		return s.fields[idx], true
	}
	if field < 1 || field >= len(s.fields) {
		return "", false
	}
	return s.fields[field], true
}

func (m *Message) getAtParsed(seg *segment, p parsedPath, decode bool) (string, bool) {
	_ = seg.ensureParsed(m.delims, m.maxFields)
	if !p.hasField {
		return seg.serialize(m.delims, m.maxFields), true
	}
	if seg.name == "MSH" && (p.field == 1 || p.field == 2) {
		if p.hasComp || (p.hasRep && p.repIdx > 1) {
			if p.hasComp && p.comp == 1 && (!p.hasSub || p.sub == 1) && (!p.hasRep || p.repIdx == 1) {
				v, _ := m.segmentFieldRaw(seg, p.field)
				return v, true
			}
			return "", false
		}
		return m.segmentFieldRaw(seg, p.field)
	}

	fRaw, ok := m.segmentFieldRaw(seg, p.field)
	if !ok {
		return "", false
	}

	// Repetition selection (1-based; -1 resolves to first repetition per §6.2)
	repNum := p.repIdx
	if repNum <= 0 {
		repNum = 1
	}
	repVal, ok := nthPart(fRaw, m.delims.Repetition, repNum)
	if !ok {
		return "", false
	}

	if !p.hasComp {
		return m.finalizeValue(repVal, decode, true, true), true
	}

	compVal, ok := nthPart(repVal, m.delims.Component, p.comp)
	if !ok {
		return "", false
	}

	if !p.hasSub {
		return m.finalizeValue(compVal, decode, false, true), true
	}

	subVal, ok := nthPart(compVal, m.delims.Subcomponent, p.sub)
	if !ok {
		return "", false
	}
	return m.finalizeValue(subVal, decode, false, false), true
}

func (m *Message) finalizeValue(raw string, decode bool, checkComp, checkSub bool) string {
	if !decode {
		return raw
	}
	if checkComp && strings.IndexByte(raw, m.delims.Component) >= 0 {
		return raw
	}
	if checkSub && strings.IndexByte(raw, m.delims.Subcomponent) >= 0 {
		return raw
	}
	if raw == `""` {
		return ""
	}
	dec, bad := Unescape(raw, m.delims)
	if bad && !m.hasBadEscape {
		m.hasBadEscape = true
		m.addWarning(WarnBadEscape, 0, 0, "malformed or unknown escape sequence")
	}
	return dec
}

func nthPart(s string, sep byte, n int) (string, bool) {
	if n < 1 {
		return "", false
	}
	if n == 1 {
		if idx := strings.IndexByte(s, sep); idx >= 0 {
			return s[:idx], true
		}
		return s, true
	}
	cur := s
	for i := 1; i < n; i++ {
		idx := strings.IndexByte(cur, sep)
		if idx < 0 {
			return "", false
		}
		cur = cur[idx+1:]
	}
	if idx := strings.IndexByte(cur, sep); idx >= 0 {
		return cur[:idx], true
	}
	return cur, true
}

// Set writes plain text value at path, escaping HL7 delimiter bytes automatically.
func (m *Message) Set(path, value string) error {
	return m.setInternal(path, Escape(value, m.delims), false)
}

// SetRaw writes raw HL7 structure text verbatim at path (rejects CR/LF bytes).
func (m *Message) SetRaw(path, value string) error {
	if containsNewlineBytes(value) {
		return fmt.Errorf("%w: raw value cannot contain CR/LF", ErrInvalidValue)
	}
	return m.setInternal(path, value, false)
}

// SetNull writes the HL7 explicit null marker `""` at path.
func (m *Message) SetNull(path string) error {
	return m.setInternal(path, `""`, true)
}

func (m *Message) setInternal(path, rawVal string, _ bool) error {
	p, err := parsePath(path)
	if err != nil {
		return err
	}
	if !p.hasField {
		return fmt.Errorf("%w: cannot Set whole segment %q; use SetRaw on field or AddSegment", ErrBadPath, path)
	}
	if p.segName == "MSH" && (p.field == 1 || p.field == 2) {
		return fmt.Errorf("%w: %s", ErrReadOnlyPath, path)
	}

	var matched []*segment
	occ := 0
	for _, s := range m.segments {
		if s.name != p.segName {
			continue
		}
		occ++
		if p.segIdx == -1 || occ == p.segIdx {
			matched = append(matched, s)
			if p.segIdx > 0 {
				break
			}
		}
	}
	if len(matched) == 0 {
		return fmt.Errorf("%w: %s", ErrSegmentNotFound, path)
	}

	for _, seg := range matched {
		if err := m.setInSegment(seg, p, rawVal); err != nil {
			return err
		}
	}
	return nil
}

func (m *Message) setInSegment(seg *segment, p parsedPath, rawVal string) error {
	if err := seg.ensureParsed(m.delims, m.maxFields); err != nil {
		return err
	}
	sliceIdx := p.field
	if seg.name == "MSH" {
		sliceIdx = p.field - 1
	}
	if sliceIdx > m.maxFields {
		return ErrTooManyFields
	}
	for len(seg.fields) <= sliceIdx {
		seg.fields = append(seg.fields, "")
	}

	// Whole-field replacement when `SEG.F[*]` with no component/subcomponent
	if p.repIdx == -1 && !p.hasComp {
		seg.fields[sliceIdx] = rawVal
		seg.dirty = true
		return nil
	}

	reps := strings.Split(seg.fields[sliceIdx], string(m.delims.Repetition))
	var repIndices []int
	if p.repIdx == -1 {
		for i := range reps {
			repIndices = append(repIndices, i)
		}
	} else {
		for len(reps) < p.repIdx {
			reps = append(reps, "")
		}
		repIndices = []int{p.repIdx - 1}
	}

	for _, ri := range repIndices {
		if !p.hasComp {
			reps[ri] = rawVal
			continue
		}
		comps := strings.Split(reps[ri], string(m.delims.Component))
		for len(comps) < p.comp {
			comps = append(comps, "")
		}
		if !p.hasSub {
			comps[p.comp-1] = rawVal
		} else {
			subs := strings.Split(comps[p.comp-1], string(m.delims.Subcomponent))
			for len(subs) < p.sub {
				subs = append(subs, "")
			}
			subs[p.sub-1] = rawVal
			comps[p.comp-1] = strings.Join(subs, string(m.delims.Subcomponent))
		}
		reps[ri] = strings.Join(comps, string(m.delims.Component))
	}

	seg.fields[sliceIdx] = strings.Join(reps, string(m.delims.Repetition))
	seg.dirty = true
	return nil
}

// Delete removes or empties nodes matching path per docs/spec/hl7v2.md §6.5.
func (m *Message) Delete(path string) error {
	p, err := parsePath(path)
	if err != nil {
		return err
	}
	if p.segName == "MSH" && (!p.hasField || p.field == 1 || p.field == 2) {
		return fmt.Errorf("%w: %s", ErrReadOnlyPath, path)
	}

	if !p.hasField {
		idx := 0
		if p.segIdx == -1 {
			idx = 0
		} else {
			idx = p.segIdx
		}
		return m.RemoveSegment(p.segName, idx)
	}

	occ := 0
	for _, seg := range m.segments {
		if seg.name != p.segName {
			continue
		}
		occ++
		if p.segIdx > 0 && occ != p.segIdx {
			continue
		}
		_ = seg.ensureParsed(m.delims, m.maxFields)
		sliceIdx := p.field
		if seg.name == "MSH" {
			sliceIdx = p.field - 1
		}
		if sliceIdx >= len(seg.fields) {
			if p.segIdx > 0 {
				return nil
			}
			continue
		}

		// Field-level deletion `SEG.F[*]` or unindexed `SEG.F` empties field keeping separator
		if !p.hasComp && !p.hasRep {
			seg.fields[sliceIdx] = ""
			seg.dirty = true
		} else if !p.hasComp && p.repIdx == -1 {
			seg.fields[sliceIdx] = ""
			seg.dirty = true
		} else if !p.hasComp && p.repIdx > 0 {
			reps := strings.Split(seg.fields[sliceIdx], string(m.delims.Repetition))
			if p.repIdx <= len(reps) {
				reps = slices.Delete(reps, p.repIdx-1, p.repIdx)
				seg.fields[sliceIdx] = strings.Join(reps, string(m.delims.Repetition))
				seg.dirty = true
			}
		} else {
			// Component or subcomponent emptied keeping delimiters
			reps := strings.Split(seg.fields[sliceIdx], string(m.delims.Repetition))
			changed := false
			for ri := range reps {
				if p.repIdx > 0 && ri != p.repIdx-1 {
					continue
				}
				comps := strings.Split(reps[ri], string(m.delims.Component))
				if p.comp > len(comps) {
					continue
				}
				if !p.hasSub {
					comps[p.comp-1] = ""
					changed = true
				} else {
					subs := strings.Split(comps[p.comp-1], string(m.delims.Subcomponent))
					if p.sub <= len(subs) {
						subs[p.sub-1] = ""
						comps[p.comp-1] = strings.Join(subs, string(m.delims.Subcomponent))
						changed = true
					}
				}
				reps[ri] = strings.Join(comps, string(m.delims.Component))
			}
			if changed {
				seg.fields[sliceIdx] = strings.Join(reps, string(m.delims.Repetition))
				seg.dirty = true
			}
		}

		if p.segIdx > 0 {
			break
		}
	}
	return nil
}

// AddSegment appends or inserts a raw segment string after `after` (e.g. "", "PID", "OBX[2]").
func (m *Message) AddSegment(raw string, after string) error {
	if containsNewlineBytes(raw) {
		return fmt.Errorf("%w: segment cannot contain CR/LF", ErrBadSegment)
	}
	if !isSegmentStart(raw, m.delims.Field) {
		return fmt.Errorf("%w: invalid segment header", ErrBadSegment)
	}
	name := raw[:3]
	if name == "MSH" {
		return fmt.Errorf("%w: cannot add second MSH segment", ErrBadSegment)
	}
	seg := &segment{
		name:     name,
		raw:      raw,
		origTerm: "\r",
		dirty:    false,
	}
	if err := seg.ensureParsed(m.delims, m.maxFields); err != nil {
		return err
	}

	if after == "" {
		m.segments = append(m.segments, seg)
		return nil
	}

	p, err := parsePath(after)
	if err != nil || p.hasField || p.segIdx == -1 {
		return fmt.Errorf("%w: invalid insertion target %q", ErrBadPath, after)
	}
	occ := 0
	insertAt := -1
	for i, s := range m.segments {
		if s.name == p.segName {
			occ++
			if occ == p.segIdx {
				insertAt = i + 1
				break
			}
		}
	}
	if insertAt == -1 {
		return fmt.Errorf("%w: target %q", ErrSegmentNotFound, after)
	}
	m.segments = slices.Insert(m.segments, insertAt, seg)
	return nil
}

// RemoveSegment removes the 1-based `index` occurrence of `name`, or all when `index == 0`.
func (m *Message) RemoveSegment(name string, index int) error {
	if !isValidSegNameStr(name) || index < 0 {
		return fmt.Errorf("%w: %s[%d]", ErrBadPath, name, index)
	}
	if name == "MSH" {
		return fmt.Errorf("%w: MSH cannot be removed", ErrReadOnlyPath)
	}
	occ := 0
	kept := make([]*segment, 0, len(m.segments))
	for _, s := range m.segments {
		if s.name == name {
			occ++
			if index == 0 || occ == index {
				continue
			}
		}
		kept = append(kept, s)
	}
	m.segments = kept
	return nil
}

// Serialize encodes the message using standard HL7 `\r` terminators.
func (m *Message) Serialize() []byte {
	return m.SerializeWithOptions(SerializeOptions{Terminator: "\r"})
}

// SerializeWithOptions encodes the message with custom terminator/lossless options.
func (m *Message) SerializeWithOptions(opts SerializeOptions) []byte {
	if m == nil || len(m.segments) == 0 {
		return nil
	}
	if opts.PreserveTerminators && !m.anyDirty() && len(m.segments) > 0 {
		// Exact byte-for-byte lossless reconstruction
		var total int
		total += len(m.rawPrefix) + len(m.rawSuffix)
		for _, s := range m.segments {
			rawText := s.origRaw
			if rawText == "" {
				rawText = s.raw
			}
			total += len(rawText) + len(s.origTerm)
		}
		out := make([]byte, 0, total)
		out = append(out, m.rawPrefix...)
		for _, s := range m.segments {
			if s.origRaw != "" {
				out = append(out, s.origRaw...)
			} else {
				out = append(out, s.raw...)
			}
			out = append(out, s.origTerm...)
		}
		out = append(out, m.rawSuffix...)
		return out
	}

	term := opts.Terminator
	if term == "" {
		term = "\r"
	}

	// Fast single-allocation path when clean and default terminator matches orig
	if !opts.NoTrailingTerminator && !opts.PreserveTerminators {
		total := 0
		for _, s := range m.segments {
			total += len(s.serialize(m.delims, m.maxFields)) + len(term)
		}
		out := make([]byte, 0, total)
		for _, s := range m.segments {
			out = append(out, s.serialize(m.delims, m.maxFields)...)
			out = append(out, term...)
		}
		return out
	}

	var b bytes.Buffer
	for i, s := range m.segments {
		b.WriteString(s.serialize(m.delims, m.maxFields))
		if opts.PreserveTerminators {
			b.WriteString(s.origTerm)
			continue
		}
		if opts.NoTrailingTerminator && i == len(m.segments)-1 {
			continue
		}
		b.WriteString(term)
	}
	return b.Bytes()
}

func (m *Message) anyDirty() bool {
	for _, s := range m.segments {
		if s.dirty {
			return true
		}
	}
	return false
}

// String returns Serialize() as a string.
func (m *Message) String() string {
	return string(m.Serialize())
}

// Info extracts envelope summary fields from MSH.
func (m *Message) Info() Info {
	if m == nil {
		return Info{}
	}
	var inf Info
	inf.MessageType, _ = m.Get("MSH.9.1")
	inf.TriggerEvent, _ = m.Get("MSH.9.2")
	inf.Structure, _ = m.Get("MSH.9.3")
	inf.ControlID, _ = m.Get("MSH.10")
	inf.Version, _ = m.Get("MSH.12.1")
	inf.ProcessingID, _ = m.Get("MSH.11.1")
	inf.SendingApp, _ = m.Get("MSH.3.1")
	inf.SendingFacility, _ = m.Get("MSH.4.1")
	inf.ReceivingApp, _ = m.Get("MSH.5.1")
	inf.ReceivingFacility, _ = m.Get("MSH.6.1")
	inf.Charset, _ = m.Get("MSH.18.1")
	inf.Timestamp, _ = m.Get("MSH.7.1")
	return inf
}

// Segments returns the ordered list of segment names in the message.
func (m *Message) SegmentNames() []string {
	if m == nil {
		return nil
	}
	out := make([]string, len(m.segments))
	for i, s := range m.segments {
		out[i] = s.name
	}
	return out
}

// DefaultMetadataPaths returns the 10 built-in HL7 metadata extraction fallback paths (SPEC §3.6 / hl7v2.md §3).
func DefaultMetadataPaths() map[string][]string {
	return map[string][]string{
		"patient_id":            {"PID.3.1", "PID.2.1"},
		"visit_id":              {"PV1.19.1", "PID.18.1"},
		"placer_order_number":   {"ORC.2.1", "OBR.2.1"},
		"filler_order_number":   {"ORC.3.1", "OBR.3.1"},
		"accession_number":      {"OBR.18", "OBR.3.1", "IPC.1.1"},
		"message_control_id":    {"MSH.10"},
		"sending_application":   {"MSH.3.1"},
		"sending_facility":      {"MSH.4.1"},
		"receiving_application": {"MSH.5.1"},
		"receiving_facility":    {"MSH.6.1"},
	}
}

// ExtractDefaultMetadata populates the 10 default searchable metadata fields using first non-empty path matches.
func ExtractDefaultMetadata(m *Message) map[string]string {
	out := make(map[string]string, 10)
	if m == nil {
		return out
	}
	for col, paths := range DefaultMetadataPaths() {
		for _, p := range paths {
			if v, ok := m.Get(p); ok && v != "" {
				out[col] = v
				break
			}
		}
	}
	return out
}

// AsDocument wraps m as a datatype.Document.
func (m *Message) AsDocument() datatype.Document {
	return &docAdapter{msg: m}
}

// Type implements datatype.DataType for HL7 v2.x messages.
type Type struct{}

// Name returns datatype.TypeHL7v2.
func (Type) Name() string { return datatype.TypeHL7v2 }

// Parse parses raw bytes into a datatype.Document backed by *hl7v2.Message.
func (Type) Parse(raw []byte, opts datatype.ParseOptions) (datatype.Document, error) {
	hOpts := ParseOptions{
		MaxSize: opts.MaxSize,
		Strict:  opts.Strict,
	}
	msg, err := Parse(raw, hOpts)
	if err != nil {
		if errors.Is(err, ErrTooLarge) {
			return nil, fmt.Errorf("%w: %v", datatype.ErrTooLarge, err)
		}
		return nil, err
	}
	return msg.AsDocument(), nil
}

// New constructs a blank HL7 v2.x datatype.Document.
func (Type) New(_ datatype.ParseOptions) datatype.Document {
	msg, _ := New(DefaultDelimiters())
	return msg.AsDocument()
}

type docAdapter struct {
	msg *Message
}

func (d *docAdapter) Type() string                   { return datatype.TypeHL7v2 }
func (d *docAdapter) Get(path string) (string, bool) { return d.msg.Get(path) }
func (d *docAdapter) GetAll(path string) []string    { return d.msg.GetAll(path) }
func (d *docAdapter) Exists(path string) bool        { return d.msg.Exists(path) }
func (d *docAdapter) Count(path string) int          { return d.msg.Count(path) }
func (d *docAdapter) Set(path, value string) error   { return d.msg.Set(path, value) }
func (d *docAdapter) Delete(path string) error       { return d.msg.Delete(path) }
func (d *docAdapter) Serialize() ([]byte, error)     { return d.msg.Serialize(), nil }
func (d *docAdapter) Clone() datatype.Document       { return d.msg.Clone().AsDocument() }
func (d *docAdapter) Unwrap() *Message               { return d.msg }

func (d *docAdapter) Each(path string) iter.Seq[datatype.Node] {
	return func(yield func(datatype.Node) bool) {
		for n := range d.msg.Each(path) {
			if !yield(n) {
				return
			}
		}
	}
}
