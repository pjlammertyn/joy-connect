// SPDX-License-Identifier: MPL-2.0

// Package json implements a lossless, key-order and number-literal preserving
// JSON Document backed only by Go's standard library.
package json

import (
	"bytes"
	stdjson "encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
)

const (
	DefaultMaxDepth = 64
	DefaultMaxSize  = 32 << 20
	maxSetIndex     = 10_000
	maxPathSteps    = 64
	maxPathMatches  = 10_000
)

var (
	ErrInvalidJSON = errors.New("json: invalid JSON syntax")
	ErrBadPath     = errors.New("json: invalid path")
	ErrTooDeep     = datatype.ErrTooDeep
	ErrTooLarge    = datatype.ErrTooLarge
)

type kind uint8

const (
	kindNull kind = iota
	kindBool
	kindNumber
	kindString
	kindArray
	kindObject
)

type member struct {
	key string
	val *value
}

type value struct {
	kind   kind
	b      bool
	rawNum string
	str    string
	elems  []*value
	fields []member
}

func (v *value) clone() *value {
	if v == nil {
		return nil
	}
	cp := &value{
		kind:   v.kind,
		b:      v.b,
		rawNum: v.rawNum,
		str:    v.str,
	}
	if len(v.elems) > 0 {
		cp.elems = make([]*value, len(v.elems))
		for i, e := range v.elems {
			cp.elems[i] = e.clone()
		}
	}
	if len(v.fields) > 0 {
		cp.fields = make([]member, len(v.fields))
		for i, f := range v.fields {
			cp.fields[i] = member{key: f.key, val: f.val.clone()}
		}
	}
	return cp
}

func (v *value) fieldIndex(k string) int {
	for i := range v.fields {
		if v.fields[i].key == k {
			return i
		}
	}
	return -1
}

func (v *value) asScalarString() string {
	switch v.kind {
	case kindNull:
		return "null"
	case kindBool:
		if v.b {
			return "true"
		}
		return "false"
	case kindNumber:
		return v.rawNum
	case kindString:
		return v.str
	case kindArray, kindObject:
		b, _ := v.encode("")
		return string(b)
	default:
		return ""
	}
}

func (v *value) toAny() any {
	if v == nil {
		return nil
	}
	switch v.kind {
	case kindNull:
		return nil
	case kindBool:
		return v.b
	case kindNumber:
		return stdjson.Number(v.rawNum)
	case kindString:
		return v.str
	case kindArray:
		out := make([]any, len(v.elems))
		for i, e := range v.elems {
			out[i] = e.toAny()
		}
		return out
	case kindObject:
		out := make(map[string]any, len(v.fields))
		for _, f := range v.fields {
			out[f.key] = f.val.toAny()
		}
		return out
	default:
		return nil
	}
}

func valueFromAny(v any, depth int) (*value, error) {
	if depth > DefaultMaxDepth {
		return nil, ErrTooDeep
	}
	switch x := v.(type) {
	case nil:
		return &value{kind: kindNull}, nil
	case bool:
		return &value{kind: kindBool, b: x}, nil
	case string:
		return &value{kind: kindString, str: x}, nil
	case stdjson.Number:
		return &value{kind: kindNumber, rawNum: x.String()}, nil
	case int:
		return &value{kind: kindNumber, rawNum: strconv.Itoa(x)}, nil
	case int64:
		return &value{kind: kindNumber, rawNum: strconv.FormatInt(x, 10)}, nil
	case float64:
		return &value{kind: kindNumber, rawNum: strconv.FormatFloat(x, 'g', -1, 64)}, nil
	case []any:
		elems := make([]*value, len(x))
		for i, e := range x {
			cv, err := valueFromAny(e, depth+1)
			if err != nil {
				return nil, err
			}
			elems[i] = cv
		}
		return &value{kind: kindArray, elems: elems}, nil
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		fields := make([]member, len(keys))
		for i, k := range keys {
			cv, err := valueFromAny(x[k], depth+1)
			if err != nil {
				return nil, err
			}
			fields[i] = member{key: k, val: cv}
		}
		return &value{kind: kindObject, fields: fields}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported value type %T", datatype.ErrInvalidValue, v)
	}
}

func (v *value) encode(indent string) ([]byte, error) {
	var buf bytes.Buffer
	if err := v.writeJSON(&buf, indent, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (v *value) writeJSON(buf *bytes.Buffer, indent string, level int) error {
	if v == nil {
		buf.WriteString("null")
		return nil
	}
	switch v.kind {
	case kindNull:
		buf.WriteString("null")
	case kindBool:
		if v.b {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case kindNumber:
		buf.WriteString(v.rawNum)
	case kindString:
		b, err := stdjson.Marshal(v.str)
		if err != nil {
			return err
		}
		buf.Write(b)
	case kindArray:
		buf.WriteByte('[')
		for i, el := range v.elems {
			if i > 0 {
				buf.WriteByte(',')
			}
			if indent != "" {
				buf.WriteByte('\n')
				for j := 0; j < level+1; j++ {
					buf.WriteString(indent)
				}
			}
			if err := el.writeJSON(buf, indent, level+1); err != nil {
				return err
			}
		}
		if len(v.elems) > 0 && indent != "" {
			buf.WriteByte('\n')
			for j := 0; j < level; j++ {
				buf.WriteString(indent)
			}
		}
		buf.WriteByte(']')
	case kindObject:
		buf.WriteByte('{')
		for i, f := range v.fields {
			if i > 0 {
				buf.WriteByte(',')
			}
			if indent != "" {
				buf.WriteByte('\n')
				for j := 0; j < level+1; j++ {
					buf.WriteString(indent)
				}
			}
			kb, err := stdjson.Marshal(f.key)
			if err != nil {
				return err
			}
			buf.Write(kb)
			if indent != "" {
				buf.WriteString(": ")
			} else {
				buf.WriteByte(':')
			}
			if err := f.val.writeJSON(buf, indent, level+1); err != nil {
				return err
			}
		}
		if len(v.fields) > 0 && indent != "" {
			buf.WriteByte('\n')
			for j := 0; j < level; j++ {
				buf.WriteString(indent)
			}
		}
		buf.WriteByte('}')
	}
	return nil
}

// Document represents a lossless JSON document implementing datatype.Document.
type Document struct {
	root *value
}

// New returns a JSON Document initialized with an empty JSON object `{}`.
func New() *Document {
	return &Document{root: &value{kind: kindObject}}
}

// Parse parses raw JSON bytes into a lossless Document enforcing depth/size limits.
func Parse(raw []byte, opts datatype.ParseOptions) (*Document, error) {
	maxSize := opts.MaxSize
	if maxSize <= 0 {
		maxSize = DefaultMaxSize
	}
	if len(raw) > maxSize {
		return nil, fmt.Errorf("%w: %d > %d", ErrTooLarge, len(raw), maxSize)
	}
	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	dec := stdjson.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	v, err := decodeValue(dec, 0, maxDepth)
	if err != nil {
		return nil, err
	}
	if extra, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing token %v", ErrInvalidJSON, extra)
	}
	return &Document{root: v}, nil
}

func decodeValue(dec *stdjson.Decoder, depth, maxDepth int) (*value, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	return decodeFromToken(dec, tok, depth, maxDepth)
}

func decodeFromToken(dec *stdjson.Decoder, tok stdjson.Token, depth, maxDepth int) (*value, error) {
	switch t := tok.(type) {
	case nil:
		return &value{kind: kindNull}, nil
	case bool:
		return &value{kind: kindBool, b: t}, nil
	case stdjson.Number:
		return &value{kind: kindNumber, rawNum: t.String()}, nil
	case string:
		return &value{kind: kindString, str: t}, nil
	case stdjson.Delim:
		if depth >= maxDepth {
			return nil, ErrTooDeep
		}
		switch t {
		case '{':
			var fields []member
			for dec.More() {
				kTok, err := dec.Token()
				if err != nil {
					return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
				}
				kStr, ok := kTok.(string)
				if !ok {
					return nil, fmt.Errorf("%w: expected string key", ErrInvalidJSON)
				}
				val, err := decodeValue(dec, depth+1, maxDepth)
				if err != nil {
					return nil, err
				}
				// Last duplicate key wins at original position or appended
				if idx := findMember(fields, kStr); idx >= 0 {
					fields[idx].val = val
				} else {
					fields = append(fields, member{key: kStr, val: val})
				}
			}
			endTok, err := dec.Token()
			if err != nil || endTok != stdjson.Delim('}') {
				return nil, fmt.Errorf("%w: expected '}'", ErrInvalidJSON)
			}
			return &value{kind: kindObject, fields: fields}, nil
		case '[':
			var elems []*value
			for dec.More() {
				val, err := decodeValue(dec, depth+1, maxDepth)
				if err != nil {
					return nil, err
				}
				elems = append(elems, val)
			}
			endTok, err := dec.Token()
			if err != nil || endTok != stdjson.Delim(']') {
				return nil, fmt.Errorf("%w: expected ']'", ErrInvalidJSON)
			}
			return &value{kind: kindArray, elems: elems}, nil
		default:
			return nil, fmt.Errorf("%w: unexpected delimiter %q", ErrInvalidJSON, t)
		}
	default:
		return nil, fmt.Errorf("%w: unexpected token %T", ErrInvalidJSON, tok)
	}
}

func findMember(fields []member, key string) int {
	for i := range fields {
		if fields[i].key == key {
			return i
		}
	}
	return -1
}

// Type implements datatype.Document.
func (d *Document) Type() string { return datatype.TypeJSON }

// Clone returns a deep copy of the Document.
func (d *Document) Clone() datatype.Document {
	if d == nil || d.root == nil {
		return New()
	}
	return &Document{root: d.root.clone()}
}

// Serialize encodes the document canonically preserving key order and numeric literals.
func (d *Document) Serialize() ([]byte, error) {
	if d == nil || d.root == nil {
		return []byte("{}"), nil
	}
	return d.root.encode("")
}

// SerializeIndent encodes the document pretty-printed with indent.
func (d *Document) SerializeIndent(indent string) ([]byte, error) {
	if d == nil || d.root == nil {
		return []byte("{}"), nil
	}
	return d.root.encode(indent)
}

// ToAny returns Go maps/slices/scalars representing the document (`json.Number` for numbers).
func (d *Document) ToAny() any {
	if d == nil || d.root == nil {
		return map[string]any{}
	}
	return d.root.toAny()
}

// FromAny replaces the document root from Go values (`nil`, `bool`, strings, numbers, `[]any`, `map[string]any`).
func (d *Document) FromAny(v any) error {
	val, err := valueFromAny(v, 0)
	if err != nil {
		return err
	}
	d.root = val
	return nil
}

type pathStepKind uint8

const (
	stepKey pathStepKind = iota
	stepIndex
	stepWildcard
	stepDescendant
	stepFilterEq
)

type pathStep struct {
	kind  pathStepKind
	key   string
	index int
	fKey  string
	fVal  string
}

func parsePath(raw string) ([]pathStep, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "$" || s == "." {
		return nil, nil
	}
	if strings.HasPrefix(s, "$") {
		s = s[1:]
		if strings.HasPrefix(s, ".") && !strings.HasPrefix(s, "..") {
			s = s[1:]
		}
	}
	if s == "" {
		return nil, nil
	}

	var steps []pathStep
	i := 0
	for i < len(s) {
		if strings.HasPrefix(s[i:], "..") {
			i += 2
			key, next, err := readIdent(s, i)
			if err != nil || key == "" {
				return nil, fmt.Errorf("%w: %q", ErrBadPath, raw)
			}
			steps = append(steps, pathStep{kind: stepDescendant, key: key})
			if len(steps) > maxPathSteps {
				return nil, fmt.Errorf("%w: path exceeds max %d steps", ErrBadPath, maxPathSteps)
			}
			i = next
			if i < len(s) && s[i] == '.' {
				i++
			}
			continue
		}
		if s[i] == '.' {
			i++
			continue
		}
		if s[i] == '[' {
			end := findClosingBracket(s, i)
			if end == -1 {
				return nil, fmt.Errorf("%w: unclosed '[' in %q", ErrBadPath, raw)
			}
			inner := strings.TrimSpace(s[i+1 : end])
			st, err := parseBracketStep(inner)
			if err != nil {
				return nil, fmt.Errorf("%w: %q: %v", ErrBadPath, raw, err)
			}
			steps = append(steps, st)
			i = end + 1
			if len(steps) > maxPathSteps {
				return nil, fmt.Errorf("%w: path exceeds max %d steps", ErrBadPath, maxPathSteps)
			}
			continue
		}
		key, next, err := readIdent(s, i)
		if err != nil || key == "" {
			return nil, fmt.Errorf("%w: %q", ErrBadPath, raw)
		}
		if key == "*" {
			steps = append(steps, pathStep{kind: stepWildcard})
		} else {
			steps = append(steps, pathStep{kind: stepKey, key: key})
		}
		if len(steps) > maxPathSteps {
			return nil, fmt.Errorf("%w: path exceeds max %d steps", ErrBadPath, maxPathSteps)
		}
		i = next
	}
	return steps, nil
}

func readIdent(s string, start int) (string, int, error) {
	i := start
	for i < len(s) && s[i] != '.' && s[i] != '[' {
		if unicode.IsSpace(rune(s[i])) {
			return "", 0, ErrBadPath
		}
		i++
	}
	return s[start:i], i, nil
}

func findClosingBracket(s string, open int) int {
	inQuote := byte(0)
	for i := open + 1; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			inQuote = c
			continue
		}
		if c == ']' {
			return i
		}
	}
	return -1
}

func parseBracketStep(inner string) (pathStep, error) {
	if inner == "*" {
		return pathStep{kind: stepWildcard}, nil
	}
	if len(inner) >= 2 && ((inner[0] == '\'' && inner[len(inner)-1] == '\'') ||
		(inner[0] == '"' && inner[len(inner)-1] == '"')) {
		return pathStep{kind: stepKey, key: inner[1 : len(inner)-1]}, nil
	}
	if strings.HasPrefix(inner, "?(") && strings.HasSuffix(inner, ")") {
		expr := strings.TrimSpace(inner[2 : len(inner)-1])
		if strings.HasPrefix(expr, "@.") {
			rest := expr[2:]
			eq := strings.Index(rest, "==")
			if eq > 0 {
				fk := strings.TrimSpace(rest[:eq])
				fv := strings.TrimSpace(rest[eq+2:])
				if len(fv) >= 2 && ((fv[0] == '\'' && fv[len(fv)-1] == '\'') ||
					(fv[0] == '"' && fv[len(fv)-1] == '"')) {
					fv = fv[1 : len(fv)-1]
				}
				return pathStep{kind: stepFilterEq, fKey: fk, fVal: fv}, nil
			}
		}
		return pathStep{}, ErrBadPath
	}
	idx, err := strconv.Atoi(inner)
	if err != nil || idx < 0 {
		return pathStep{}, ErrBadPath
	}
	return pathStep{kind: stepIndex, index: idx}, nil
}

type matchedRef struct {
	val  *value
	path string
}

func (d *Document) resolveAll(steps []pathStep) []matchedRef {
	if d == nil || d.root == nil {
		return nil
	}
	cur := []matchedRef{{val: d.root, path: "$"}}
	for _, st := range steps {
		var next []matchedRef
		seen := make(map[*value]struct{})
		addMatch := func(mr matchedRef) {
			if len(next) >= maxPathMatches {
				return
			}
			if _, dup := seen[mr.val]; dup {
				return
			}
			seen[mr.val] = struct{}{}
			next = append(next, mr)
		}
		for _, m := range cur {
			if len(next) >= maxPathMatches {
				break
			}
			switch st.kind {
			case stepKey:
				if m.val.kind == kindObject {
					if idx := m.val.fieldIndex(st.key); idx >= 0 {
						addMatch(matchedRef{val: m.val.fields[idx].val, path: m.path + "." + st.key})
					}
				}
			case stepIndex:
				if m.val.kind == kindArray && st.index >= 0 && st.index < len(m.val.elems) {
					addMatch(matchedRef{val: m.val.elems[st.index], path: fmt.Sprintf("%s[%d]", m.path, st.index)})
				}
			case stepWildcard:
				if m.val.kind == kindArray {
					for i, el := range m.val.elems {
						addMatch(matchedRef{val: el, path: fmt.Sprintf("%s[%d]", m.path, i)})
						if len(next) >= maxPathMatches {
							break
						}
					}
				} else if m.val.kind == kindObject {
					for _, f := range m.val.fields {
						addMatch(matchedRef{val: f.val, path: m.path + "." + f.key})
						if len(next) >= maxPathMatches {
							break
						}
					}
				}
			case stepDescendant:
				collectDescendant(m.val, m.path, st.key, seen, &next, maxPathMatches)
			case stepFilterEq:
				if m.val.kind == kindArray {
					for i, el := range m.val.elems {
						if el.kind == kindObject {
							if idx := el.fieldIndex(st.fKey); idx >= 0 && el.fields[idx].val.asScalarString() == st.fVal {
								addMatch(matchedRef{val: el, path: fmt.Sprintf("%s[%d]", m.path, i)})
								if len(next) >= maxPathMatches {
									break
								}
							}
						}
					}
				}
			}
		}
		cur = next
		if len(cur) == 0 {
			break
		}
	}
	return cur
}

func collectDescendant(v *value, p, key string, seen map[*value]struct{}, out *[]matchedRef, limit int) {
	if v == nil || len(*out) >= limit {
		return
	}
	switch v.kind {
	case kindObject:
		for _, f := range v.fields {
			if len(*out) >= limit {
				return
			}
			np := p + "." + f.key
			if f.key == key {
				if _, dup := seen[f.val]; !dup {
					seen[f.val] = struct{}{}
					*out = append(*out, matchedRef{val: f.val, path: np})
				}
			}
			collectDescendant(f.val, np, key, seen, out, limit)
		}
	case kindArray:
		for i, el := range v.elems {
			if len(*out) >= limit {
				return
			}
			collectDescendant(el, fmt.Sprintf("%s[%d]", p, i), key, seen, out, limit)
		}
	}
}

// Get returns the first matching scalar/JSON text at path.
func (d *Document) Get(path string) (string, bool) {
	steps, err := parsePath(path)
	if err != nil {
		return "", false
	}
	matches := d.resolveAll(steps)
	if len(matches) == 0 {
		return "", false
	}
	return matches[0].val.asScalarString(), true
}

// GetAll returns all matching values at path in document order.
func (d *Document) GetAll(path string) []string {
	steps, err := parsePath(path)
	if err != nil {
		return nil
	}
	matches := d.resolveAll(steps)
	if len(matches) == 0 {
		return nil
	}
	out := make([]string, len(matches))
	for i, m := range matches {
		out[i] = m.val.asScalarString()
	}
	return out
}

// Exists reports whether at least one node matches path.
func (d *Document) Exists(path string) bool {
	steps, err := parsePath(path)
	if err != nil {
		return false
	}
	return len(d.resolveAll(steps)) > 0
}

// Count returns the number of array elements or object keys if path addresses an array/object, or match count.
func (d *Document) Count(path string) int {
	steps, err := parsePath(path)
	if err != nil {
		return 0
	}
	matches := d.resolveAll(steps)
	if len(matches) == 0 {
		return 0
	}
	if len(matches) == 1 && len(steps) > 0 && steps[len(steps)-1].kind != stepWildcard {
		if matches[0].val.kind == kindArray {
			return len(matches[0].val.elems)
		}
		if matches[0].val.kind == kindObject {
			return len(matches[0].val.fields)
		}
	}
	return len(matches)
}

type jsonNode struct {
	doc *Document
	ref matchedRef
}

func (n jsonNode) Get(rel string) (string, bool) {
	steps, err := parsePath(rel)
	if err != nil {
		return "", false
	}
	sub := (&Document{root: n.ref.val}).resolveAll(steps)
	if len(sub) == 0 {
		return "", false
	}
	return sub[0].val.asScalarString(), true
}

func (n jsonNode) Path() string { return n.ref.path }

// Each iterates over all matched nodes in document order.
func (d *Document) Each(path string) iter.Seq[datatype.Node] {
	return func(yield func(datatype.Node) bool) {
		steps, err := parsePath(path)
		if err != nil {
			return
		}
		for _, m := range d.resolveAll(steps) {
			if !yield(jsonNode{doc: d, ref: m}) {
				return
			}
		}
	}
}

// Set writes a string scalar at path, creating missing intermediate objects/arrays.
func (d *Document) Set(path, val string) error {
	return d.SetAny(path, val)
}

// SetAny writes a typed Go value at path, creating missing intermediate objects/arrays.
func (d *Document) SetAny(path string, val any) error {
	steps, err := parsePath(path)
	if err != nil {
		return err
	}
	vNode, err := valueFromAny(val, 0)
	if err != nil {
		return err
	}
	if len(steps) == 0 {
		d.root = vNode
		return nil
	}
	for _, st := range steps {
		if st.kind != stepKey && st.kind != stepIndex {
			return fmt.Errorf("%w: Set does not allow wildcard/descendant steps in %q", ErrBadPath, path)
		}
	}

	if d.root == nil {
		if steps[0].kind == stepIndex {
			d.root = &value{kind: kindArray}
		} else {
			d.root = &value{kind: kindObject}
		}
	}

	cur := d.root
	for i := 0; i < len(steps); i++ {
		st := steps[i]
		isLast := i == len(steps)-1
		switch st.kind {
		case stepKey:
			if cur.kind != kindObject {
				*cur = value{kind: kindObject}
			}
			idx := cur.fieldIndex(st.key)
			if isLast {
				if idx >= 0 {
					cur.fields[idx].val = vNode
				} else {
					cur.fields = append(cur.fields, member{key: st.key, val: vNode})
				}
				return nil
			}
			if idx >= 0 {
				cur = cur.fields[idx].val
			} else {
				nextKind := kindObject
				if steps[i+1].kind == stepIndex {
					nextKind = kindArray
				}
				child := &value{kind: nextKind}
				cur.fields = append(cur.fields, member{key: st.key, val: child})
				cur = child
			}
		case stepIndex:
			if st.index > maxSetIndex {
				return fmt.Errorf("%w: array index %d exceeds max %d", ErrBadPath, st.index, maxSetIndex)
			}
			if cur.kind != kindArray {
				*cur = value{kind: kindArray}
			}
			for len(cur.elems) <= st.index {
				cur.elems = append(cur.elems, &value{kind: kindNull})
			}
			if isLast {
				cur.elems[st.index] = vNode
				return nil
			}
			child := cur.elems[st.index]
			if child == nil || child.kind == kindNull {
				nextKind := kindObject
				if steps[i+1].kind == stepIndex {
					nextKind = kindArray
				}
				child = &value{kind: nextKind}
				cur.elems[st.index] = child
			}
			cur = child
		}
	}
	return nil
}

// Delete removes the key or array element addressed by path.
func (d *Document) Delete(path string) error {
	steps, err := parsePath(path)
	if err != nil {
		return err
	}
	if len(steps) == 0 || d.root == nil {
		return nil
	}
	parent := d.resolveAll(steps[:len(steps)-1])
	last := steps[len(steps)-1]
	for _, p := range parent {
		switch last.kind {
		case stepKey:
			if p.val.kind == kindObject {
				if idx := p.val.fieldIndex(last.key); idx >= 0 {
					p.val.fields = slices.Delete(p.val.fields, idx, idx+1)
				}
			}
		case stepIndex:
			if p.val.kind == kindArray && last.index >= 0 && last.index < len(p.val.elems) {
				p.val.elems = slices.Delete(p.val.elems, last.index, last.index+1)
			}
		}
	}
	return nil
}

// Type implements datatype.DataType for JSON documents.
type Type struct{}

// Name returns datatype.TypeJSON.
func (Type) Name() string { return datatype.TypeJSON }

// Parse decodes raw JSON bytes into a Document.
func (Type) Parse(raw []byte, opts datatype.ParseOptions) (datatype.Document, error) {
	return Parse(raw, opts)
}

// New constructs an empty JSON object Document.
func (Type) New(_ datatype.ParseOptions) datatype.Document {
	return New()
}
