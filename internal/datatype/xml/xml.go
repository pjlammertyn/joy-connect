// SPDX-License-Identifier: MPL-2.0

// Package xml implements an XXE-safe ordered XML DOM, XPath 1.0 subset
// evaluator, and serializer backed exclusively by Go's standard library.
package xml

import (
	"bytes"
	stdxml "encoding/xml"
	"errors"
	"fmt"
	"io"
	"iter"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
)

const (
	DefaultMaxDepth = 64
	DefaultMaxSize  = 32 << 20
	maxSetIndex     = 10_000
	maxPathSteps    = 64
	maxPathMatches  = 10_000
)

// IsValidNCName reports whether name is a safe XML NCName (^[A-Za-z_][A-Za-z0-9._-]*$).
func IsValidNCName(name string) bool {
	if len(name) == 0 {
		return false
	}
	c0 := name[0]
	if !((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_') {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

var (
	ErrInvalidXML = errors.New("xml: invalid XML syntax")
	ErrXXE        = errors.New("xml: DOCTYPE and ENTITY declarations are forbidden (XXE protection)")
	ErrBadPath    = errors.New("xml: invalid XPath expression")
	ErrTooDeep    = datatype.ErrTooDeep
	ErrTooLarge   = datatype.ErrTooLarge
)

// Attr preserves an XML attribute name, namespace URI, and value.
type Attr struct {
	Local string
	Space string
	Value string
}

// Element represents an ordered XML element node.
type Element struct {
	Local    string
	Space    string
	Prefix   string
	Attrs    []Attr
	Children []Node
}

// NodeKind identifies children inside an Element.
type NodeKind uint8

const (
	NodeElement NodeKind = iota
	NodeText
	NodeComment
	NodeProcInst
)

// Node stores an ordered child node inside an Element.
type Node struct {
	Kind     NodeKind
	Elem     *Element
	Text     string
	ProcName string
}

func (e *Element) clone() *Element {
	if e == nil {
		return nil
	}
	cp := &Element{
		Local:  e.Local,
		Space:  e.Space,
		Prefix: e.Prefix,
		Attrs:  append([]Attr(nil), e.Attrs...),
	}
	if len(e.Children) > 0 {
		cp.Children = make([]Node, len(e.Children))
		for i, c := range e.Children {
			cp.Children[i] = Node{
				Kind:     c.Kind,
				Elem:     c.Elem.clone(),
				Text:     c.Text,
				ProcName: c.ProcName,
			}
		}
	}
	return cp
}

// TextContent returns the concatenated text of child text nodes.
func (e *Element) TextContent() string {
	if e == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range e.Children {
		switch c.Kind {
		case NodeText:
			b.WriteString(c.Text)
		case NodeElement:
			b.WriteString(c.Elem.TextContent())
		}
	}
	return b.String()
}

// DirectText returns only immediate child NodeText concatenation.
func (e *Element) DirectText() string {
	if e == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range e.Children {
		if c.Kind == NodeText {
			b.WriteString(c.Text)
		}
	}
	return b.String()
}

// SetAttr sets or appends attribute local/space on e.
func (e *Element) SetAttr(local, val string) {
	for i := range e.Attrs {
		if e.Attrs[i].Local == local {
			e.Attrs[i].Value = val
			return
		}
	}
	e.Attrs = append(e.Attrs, Attr{Local: local, Value: val})
}

// GetAttr returns attribute value by local name or `prefix:local`.
func (e *Element) GetAttr(name string) (string, bool) {
	if e == nil {
		return "", false
	}
	for _, a := range e.Attrs {
		if a.Local == name {
			return a.Value, true
		}
	}
	return "", false
}

// Document represents an XXE-safe XML document implementing datatype.Document.
type Document struct {
	Root   *Element
	Header string // optional XML declaration / leading PIs
}

// New creates an empty XML Document with `<root/>`.
func New(rootName string) *Document {
	if rootName == "" {
		rootName = "root"
	}
	return &Document{Root: &Element{Local: rootName}}
}

// Parse parses raw XML enforcing XXE prohibition, max size, and max element depth.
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

	dec := stdxml.NewDecoder(bytes.NewReader(raw))
	dec.Strict = true
	dec.Entity = map[string]string{}

	var stack []*Element
	var doc Document

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidXML, err)
		}
		switch t := tok.(type) {
		case stdxml.Directive:
			upper := strings.ToUpper(string(t))
			if strings.Contains(upper, "DOCTYPE") || strings.Contains(upper, "ENTITY") {
				return nil, ErrXXE
			}
		case stdxml.ProcInst:
			if t.Target == "xml" && len(stack) == 0 && doc.Root == nil {
				doc.Header = "<?xml " + string(t.Inst) + "?>"
				continue
			}
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, Node{Kind: NodeProcInst, ProcName: t.Target, Text: string(t.Inst)})
			}
		case stdxml.StartElement:
			if len(stack)+1 > maxDepth {
				return nil, ErrTooDeep
			}
			el := &Element{
				Local: t.Name.Local,
				Space: t.Name.Space,
				Attrs: make([]Attr, 0, len(t.Attr)),
			}
			if opts.StripNamespaces {
				el.Space = ""
			}
			for _, a := range t.Attr {
				if opts.StripNamespaces && (a.Name.Space == "xmlns" || a.Name.Local == "xmlns") {
					continue
				}
				space := a.Name.Space
				if opts.StripNamespaces {
					space = ""
				}
				el.Attrs = append(el.Attrs, Attr{Local: a.Name.Local, Space: space, Value: a.Value})
			}
			if len(stack) == 0 {
				if doc.Root != nil {
					return nil, fmt.Errorf("%w: multiple root elements", ErrInvalidXML)
				}
				doc.Root = el
			} else {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, Node{Kind: NodeElement, Elem: el})
			}
			stack = append(stack, el)
		case stdxml.EndElement:
			if len(stack) == 0 {
				return nil, fmt.Errorf("%w: unexpected closing tag </%s>", ErrInvalidXML, t.Name.Local)
			}
			stack = stack[:len(stack)-1]
		case stdxml.CharData:
			if len(stack) > 0 {
				txt := string(t)
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, Node{Kind: NodeText, Text: txt})
			}
		case stdxml.Comment:
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, Node{Kind: NodeComment, Text: string(t)})
			}
		}
	}
	if doc.Root == nil {
		return nil, fmt.Errorf("%w: missing root element", ErrInvalidXML)
	}
	return &doc, nil
}

// Type implements datatype.Document.
func (d *Document) Type() string { return datatype.TypeXML }

// StripNamespaces removes element/attribute namespace URIs and xmlns declarations recursively.
func (d *Document) StripNamespaces() {
	if d == nil || d.Root == nil {
		return
	}
	stripElementNamespaces(d.Root)
}

func stripElementNamespaces(el *Element) {
	if el == nil {
		return
	}
	el.Space = ""
	kept := el.Attrs[:0]
	for _, a := range el.Attrs {
		if a.Space == "xmlns" || a.Local == "xmlns" {
			continue
		}
		a.Space = ""
		kept = append(kept, a)
	}
	el.Attrs = kept
	for _, child := range el.Children {
		if child.Kind == NodeElement {
			stripElementNamespaces(child.Elem)
		}
	}
}

// Clone returns a deep copy of d.
func (d *Document) Clone() datatype.Document {
	if d == nil {
		return New("root")
	}
	return &Document{
		Root:   d.Root.clone(),
		Header: d.Header,
	}
}

// Serialize encodes the XML document canonically without adding whitespace.
func (d *Document) Serialize() ([]byte, error) {
	return d.SerializePretty("")
}

// SerializePretty encodes the XML document, indenting element structure when indent != "".
func (d *Document) SerializePretty(indent string) ([]byte, error) {
	if d == nil || d.Root == nil {
		return nil, fmt.Errorf("%w: empty document", ErrInvalidXML)
	}
	var buf bytes.Buffer
	if d.Header != "" {
		buf.WriteString(d.Header)
		if indent != "" {
			buf.WriteByte('\n')
		}
	}
	if err := writeElem(&buf, d.Root, indent, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeElem(buf *bytes.Buffer, el *Element, indent string, depth int) error {
	if !IsValidNCName(el.Local) {
		return fmt.Errorf("%w: invalid XML element name %q", ErrInvalidXML, el.Local)
	}
	if el.Prefix != "" && !IsValidNCName(el.Prefix) {
		return fmt.Errorf("%w: invalid XML namespace prefix %q", ErrInvalidXML, el.Prefix)
	}
	if indent != "" && depth > 0 {
		buf.WriteByte('\n')
		for i := 0; i < depth; i++ {
			buf.WriteString(indent)
		}
	}
	buf.WriteByte('<')
	if el.Prefix != "" {
		buf.WriteString(el.Prefix)
		buf.WriteByte(':')
	}
	buf.WriteString(el.Local)
	if el.Space != "" && !hasXmlns(el.Attrs, el.Space) {
		buf.WriteString(` xmlns="`)
		writeEscapedAttr(buf, el.Space)
		buf.WriteByte('"')
	}
	for _, a := range el.Attrs {
		if !IsValidNCName(a.Local) {
			return fmt.Errorf("%w: invalid XML attribute name %q", ErrInvalidXML, a.Local)
		}
		buf.WriteByte(' ')
		if a.Space != "" && a.Space == "xmlns" {
			buf.WriteString("xmlns:")
			buf.WriteString(a.Local)
		} else {
			buf.WriteString(a.Local)
		}
		buf.WriteString(`="`)
		writeEscapedAttr(buf, a.Value)
		buf.WriteByte('"')
	}
	if len(el.Children) == 0 {
		buf.WriteString("/>")
		return nil
	}
	buf.WriteByte('>')
	hasChildElem := false
	for _, c := range el.Children {
		switch c.Kind {
		case NodeElement:
			hasChildElem = true
			if err := writeElem(buf, c.Elem, indent, depth+1); err != nil {
				return err
			}
		case NodeText:
			if indent == "" || strings.TrimSpace(c.Text) != "" {
				_ = stdxml.EscapeText(buf, []byte(c.Text))
			}
		case NodeComment:
			if strings.Contains(c.Text, "--") || strings.HasSuffix(c.Text, "-") {
				return fmt.Errorf("%w: invalid XML comment containing '--'", ErrInvalidXML)
			}
			buf.WriteString("<!--")
			buf.WriteString(c.Text)
			buf.WriteString("-->")
		case NodeProcInst:
			if !IsValidNCName(c.ProcName) {
				return fmt.Errorf("%w: invalid XML processing instruction target %q", ErrInvalidXML, c.ProcName)
			}
			if strings.Contains(c.Text, "?>") {
				return fmt.Errorf("%w: invalid XML processing instruction containing '?>'", ErrInvalidXML)
			}
			buf.WriteString("<?")
			buf.WriteString(c.ProcName)
			if c.Text != "" {
				buf.WriteByte(' ')
				buf.WriteString(c.Text)
			}
			buf.WriteString("?>")
		}
	}
	if indent != "" && hasChildElem {
		buf.WriteByte('\n')
		for i := 0; i < depth; i++ {
			buf.WriteString(indent)
		}
	}
	buf.WriteString("</")
	if el.Prefix != "" {
		buf.WriteString(el.Prefix)
		buf.WriteByte(':')
	}
	buf.WriteString(el.Local)
	buf.WriteByte('>')
	return nil
}

func hasXmlns(attrs []Attr, space string) bool {
	for _, a := range attrs {
		if a.Local == "xmlns" && a.Value == space {
			return true
		}
	}
	return false
}

func writeEscapedAttr(buf *bytes.Buffer, s string) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			buf.WriteString("&amp;")
		case '<':
			buf.WriteString("&lt;")
		case '>':
			buf.WriteString("&gt;")
		case '"':
			buf.WriteString("&quot;")
		case '\'':
			buf.WriteString("&#39;")
		default:
			buf.WriteByte(s[i])
		}
	}
}

// Escape escapes XML special characters (`& < > " '`).
func Escape(s string) string {
	var buf bytes.Buffer
	writeEscapedAttr(&buf, s)
	return buf.String()
}

// Unescape unescapes standard XML entities.
func Unescape(s string) string {
	r := strings.NewReplacer(
		"&lt;", "<",
		"&gt;", ">",
		"&quot;", `"`,
		"&#39;", `'`,
		"&apos;", `'`,
		"&amp;", "&",
	)
	return r.Replace(s)
}

type xpAxis uint8

const (
	axisChild xpAxis = iota
	axisDescendant
)

type xpStep struct {
	axis      xpAxis
	nsPrefix  string
	name      string // element name, "*", "@attr", or "text()"
	isAttr    bool
	isText    bool
	predPos   int    // > 0 for 1-based [n]
	predAttr  string // non-empty for [@attr='val'] or [@attr]
	predChild string
	predVal   string
	hasPredEq bool
}

func parseXPath(raw string) ([]xpStep, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "." {
		return nil, nil
	}
	var steps []xpStep
	i := 0
	for i < len(s) {
		axis := axisChild
		if strings.HasPrefix(s[i:], "//") {
			axis = axisDescendant
			i += 2
		} else if s[i] == '/' {
			axis = axisChild
			i++
		}
		if i >= len(s) {
			return nil, fmt.Errorf("%w: trailing slash in %q", ErrBadPath, raw)
		}
		// Read step up to next '/' outside brackets
		end := findStepEnd(s, i)
		tok := strings.TrimSpace(s[i:end])
		if tok == "" {
			return nil, fmt.Errorf("%w: empty step in %q", ErrBadPath, raw)
		}
		st, err := parseXPathStep(tok, axis)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBadPath, err)
		}
		steps = append(steps, st)
		if len(steps) > maxPathSteps {
			return nil, fmt.Errorf("%w: path exceeds max %d steps", ErrBadPath, maxPathSteps)
		}
		i = end
	}
	return steps, nil
}

func findStepEnd(s string, start int) int {
	inBr := 0
	inQ := byte(0)
	for i := start; i < len(s); i++ {
		c := s[i]
		if inQ != 0 {
			if c == inQ {
				inQ = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			inQ = c
			continue
		}
		if c == '[' {
			inBr++
		} else if c == ']' && inBr > 0 {
			inBr--
		} else if c == '/' && inBr == 0 {
			return i
		}
	}
	return len(s)
}

func parseXPathStep(tok string, axis xpAxis) (xpStep, error) {
	st := xpStep{axis: axis}
	br := strings.IndexByte(tok, '[')
	head := tok
	if br >= 0 {
		head = tok[:br]
		rest := tok[br:]
		for len(rest) > 0 {
			if rest[0] != '[' {
				return xpStep{}, fmt.Errorf("malformed predicate in %q", tok)
			}
			end := strings.IndexByte(rest, ']')
			if end == -1 {
				return xpStep{}, fmt.Errorf("malformed predicate in %q", tok)
			}
			pred := strings.TrimSpace(rest[1:end])
			rest = rest[end+1:]
			if n, err := strconv.Atoi(pred); err == nil {
				if n < 1 {
					return xpStep{}, fmt.Errorf("XPath index must be >= 1")
				}
				st.predPos = n
			} else if eq := strings.IndexByte(pred, '='); eq > 0 {
				lhs := strings.TrimSpace(pred[:eq])
				rhs := strings.TrimSpace(pred[eq+1:])
				if len(rhs) >= 2 && ((rhs[0] == '\'' && rhs[len(rhs)-1] == '\'') ||
					(rhs[0] == '"' && rhs[len(rhs)-1] == '"')) {
					rhs = rhs[1 : len(rhs)-1]
				}
				st.hasPredEq = true
				st.predVal = rhs
				if strings.HasPrefix(lhs, "@") {
					st.predAttr = lhs[1:]
				} else {
					st.predChild = lhs
				}
			} else if strings.HasPrefix(pred, "@") {
				st.predAttr = pred[1:]
			} else {
				return xpStep{}, fmt.Errorf("unsupported predicate [%s]", pred)
			}
		}
	}

	if head == "text()" {
		st.isText = true
		st.name = head
		return st, nil
	}
	if strings.HasPrefix(head, "@") {
		st.isAttr = true
		st.name = head[1:]
		return st, nil
	}
	if colon := strings.IndexByte(head, ':'); colon > 0 {
		st.nsPrefix = head[:colon]
		st.name = head[colon+1:]
	} else {
		st.name = head
	}
	if st.name == "" {
		return xpStep{}, fmt.Errorf("empty name in %q", tok)
	}
	return st, nil
}

type xpMatch struct {
	elem    *Element
	isValue bool
	strVal  string
	path    string
}

// Query evaluates an XPath 1.0 subset expression against doc using optional nsMap (`prefix -> URI`).
func (d *Document) Query(expr string, nsMap map[string]string) ([]string, error) {
	steps, err := parseXPath(expr)
	if err != nil {
		return nil, err
	}
	matches := d.evalSteps(steps, strings.HasPrefix(strings.TrimSpace(expr), "/"), nsMap)
	if len(matches) == 0 {
		return nil, nil
	}
	out := make([]string, len(matches))
	for i, m := range matches {
		if m.isValue {
			out[i] = m.strVal
		} else {
			out[i] = m.elem.TextContent()
		}
	}
	return out, nil
}

func (d *Document) evalSteps(steps []xpStep, rooted bool, nsMap map[string]string) []xpMatch {
	if d == nil || d.Root == nil {
		return nil
	}
	if len(steps) == 0 {
		return []xpMatch{{elem: d.Root, path: "/" + d.Root.Local}}
	}

	var cur []xpMatch
	startIdx := 0

	first := steps[0]
	if first.axis == axisChild && rooted && !first.isAttr && !first.isText {
		if matchName(d.Root, first, nsMap) && matchPredicate(d.Root, first, nsMap) {
			if first.predPos <= 1 {
				cur = []xpMatch{{elem: d.Root, path: "/" + d.Root.Local}}
			}
		}
		startIdx = 1
	} else {
		cur = []xpMatch{{elem: d.Root, path: "/" + d.Root.Local}}
		startIdx = 0
	}

	for i := startIdx; i < len(steps); i++ {
		st := steps[i]
		var next []xpMatch
		seen := make(map[*Element]struct{})
		for _, m := range cur {
			if len(next) >= maxPathMatches {
				break
			}
			if m.isValue || m.elem == nil {
				continue
			}
			if st.isAttr {
				if val, ok := m.elem.GetAttr(st.name); ok {
					next = append(next, xpMatch{elem: m.elem, isValue: true, strVal: val, path: m.path + "/@" + st.name})
				}
				continue
			}
			if st.isText {
				txt := m.elem.DirectText()
				next = append(next, xpMatch{elem: m.elem, isValue: true, strVal: txt, path: m.path + "/text()"})
				continue
			}

			var candidates []*Element
			if st.axis == axisDescendant {
				collectDescendantElems(m.elem, st, nsMap, &candidates, maxPathMatches)
			} else {
				for _, ch := range m.elem.Children {
					if ch.Kind == NodeElement && matchName(ch.Elem, st, nsMap) {
						candidates = append(candidates, ch.Elem)
					}
				}
			}

			var filtered []*Element
			for _, cand := range candidates {
				if matchPredicate(cand, st, nsMap) {
					filtered = append(filtered, cand)
				}
			}
			if st.predPos > 0 {
				if st.predPos <= len(filtered) {
					el := filtered[st.predPos-1]
					if _, dup := seen[el]; !dup {
						seen[el] = struct{}{}
						next = append(next, xpMatch{elem: el, path: fmt.Sprintf("%s/%s[%d]", m.path, el.Local, st.predPos)})
					}
				}
			} else {
				for idx, el := range filtered {
					if _, dup := seen[el]; dup {
						continue
					}
					seen[el] = struct{}{}
					next = append(next, xpMatch{elem: el, path: fmt.Sprintf("%s/%s[%d]", m.path, el.Local, idx+1)})
					if len(next) >= maxPathMatches {
						break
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

func collectDescendantElems(el *Element, st xpStep, nsMap map[string]string, out *[]*Element, limit int) {
	if len(*out) >= limit {
		return
	}
	if matchName(el, st, nsMap) {
		*out = append(*out, el)
	}
	for _, ch := range el.Children {
		if len(*out) >= limit {
			return
		}
		if ch.Kind == NodeElement {
			collectDescendantElems(ch.Elem, st, nsMap, out, limit)
		}
	}
}

func matchName(el *Element, st xpStep, nsMap map[string]string) bool {
	if st.name != "*" && el.Local != st.name {
		return false
	}
	if st.nsPrefix != "" && nsMap != nil {
		if wantURI, ok := nsMap[st.nsPrefix]; ok && el.Space != wantURI {
			return false
		}
	}
	return true
}

func matchPredicate(el *Element, st xpStep, _ map[string]string) bool {
	if st.predAttr != "" {
		v, ok := el.GetAttr(st.predAttr)
		if !ok {
			return false
		}
		if st.hasPredEq && v != st.predVal {
			return false
		}
	}
	if st.predChild != "" {
		found := false
		for _, ch := range el.Children {
			if ch.Kind == NodeElement && ch.Elem.Local == st.predChild {
				if !st.hasPredEq || ch.Elem.TextContent() == st.predVal {
					found = true
					break
				}
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Get returns the first match text for XPath expr.
func (d *Document) Get(path string) (string, bool) {
	vals, err := d.Query(path, nil)
	if err != nil || len(vals) == 0 {
		return "", false
	}
	return vals[0], true
}

// GetAll returns all match texts for XPath expr.
func (d *Document) GetAll(path string) []string {
	vals, err := d.Query(path, nil)
	if err != nil {
		return nil
	}
	return vals
}

// Exists reports whether XPath expr matches at least one node.
func (d *Document) Exists(path string) bool {
	steps, err := parseXPath(path)
	if err != nil {
		return false
	}
	return len(d.evalSteps(steps, strings.HasPrefix(strings.TrimSpace(path), "/"), nil)) > 0
}

// Count returns the number of matches for XPath expr.
func (d *Document) Count(path string) int {
	steps, err := parseXPath(path)
	if err != nil {
		return 0
	}
	return len(d.evalSteps(steps, strings.HasPrefix(strings.TrimSpace(path), "/"), nil))
}

type xmlNode struct {
	match xpMatch
}

func (n xmlNode) Get(rel string) (string, bool) {
	if n.match.isValue {
		if rel == "" || rel == "." {
			return n.match.strVal, true
		}
		return "", false
	}
	sub := &Document{Root: n.match.elem}
	return sub.Get(rel)
}

func (n xmlNode) Path() string { return n.match.path }

// Each iterates over matched nodes in document order.
func (d *Document) Each(path string) iter.Seq[datatype.Node] {
	return func(yield func(datatype.Node) bool) {
		steps, err := parseXPath(path)
		if err != nil {
			return
		}
		for _, m := range d.evalSteps(steps, strings.HasPrefix(strings.TrimSpace(path), "/"), nil) {
			if !yield(xmlNode{match: m}) {
				return
			}
		}
	}
}

// Set updates or creates the element text or attribute addressed by simple XPath path.
func (d *Document) Set(path, value string) error {
	steps, err := parseXPath(path)
	if err != nil {
		return err
	}
	if len(steps) == 0 {
		return fmt.Errorf("%w: cannot Set root with empty path", ErrBadPath)
	}
	if d.Root == nil {
		d.Root = &Element{Local: steps[0].name}
	}

	for _, st := range steps {
		if st.axis == axisDescendant || st.name == "*" {
			return fmt.Errorf("%w: Set requires concrete path (got %q)", ErrBadPath, path)
		}
	}

	cur := d.Root
	startIdx := 0
	trimmedPath := strings.TrimSpace(path)
	if strings.HasPrefix(trimmedPath, "/") && !strings.HasPrefix(trimmedPath, "//") && !steps[0].isAttr {
		if steps[0].name != d.Root.Local {
			d.Root.Local = steps[0].name
		}
		startIdx = 1
	}

	for i := startIdx; i < len(steps); i++ {
		st := steps[i]
		if st.isAttr {
			if i != len(steps)-1 {
				return fmt.Errorf("%w: attribute must be terminal step", ErrBadPath)
			}
			if !IsValidNCName(st.name) {
				return fmt.Errorf("%w: invalid attribute name %q", ErrBadPath, st.name)
			}
			cur.SetAttr(st.name, value)
			return nil
		}
		if st.isText {
			setElementDirectText(cur, value)
			return nil
		}
		if !IsValidNCName(st.name) {
			return fmt.Errorf("%w: invalid element name %q", ErrBadPath, st.name)
		}
		// Find matching child (with optional 1-based pos) or create
		pos := st.predPos
		if pos <= 0 {
			pos = 1
		}
		if pos > maxSetIndex {
			return fmt.Errorf("%w: element position %d exceeds max %d", ErrBadPath, pos, maxSetIndex)
		}
		var matched []*Element
		for _, ch := range cur.Children {
			if ch.Kind == NodeElement && ch.Elem.Local == st.name {
				matched = append(matched, ch.Elem)
			}
		}
		for len(matched) < pos {
			newEl := &Element{Local: st.name}
			cur.Children = append(cur.Children, Node{Kind: NodeElement, Elem: newEl})
			matched = append(matched, newEl)
		}
		cur = matched[pos-1]
		if st.predAttr != "" && st.hasPredEq {
			cur.SetAttr(st.predAttr, st.predVal)
		}
	}

	setElementDirectText(cur, value)
	return nil
}

func setElementDirectText(el *Element, val string) {
	kept := el.Children[:0]
	for _, ch := range el.Children {
		if ch.Kind != NodeText {
			kept = append(kept, ch)
		}
	}
	el.Children = append(kept, Node{Kind: NodeText, Text: val})
}

// SetAttr sets attribute `name` on all elements matched by `path`.
func (d *Document) SetAttr(path, name, value string) error {
	if !IsValidNCName(name) {
		return fmt.Errorf("%w: invalid attribute name %q", ErrBadPath, name)
	}
	steps, err := parseXPath(path)
	if err != nil {
		return err
	}
	matches := d.evalSteps(steps, strings.HasPrefix(strings.TrimSpace(path), "/"), nil)
	if len(matches) == 0 {
		return fmt.Errorf("%w: path %q matched nothing", ErrBadPath, path)
	}
	for _, m := range matches {
		if !m.isValue && m.elem != nil {
			m.elem.SetAttr(name, value)
		}
	}
	return nil
}

// AppendXML parses snippet and appends its root element as a child of the first element matching path.
func (d *Document) AppendXML(path string, snippet []byte) error {
	sub, err := Parse(snippet, datatype.ParseOptions{})
	if err != nil {
		return err
	}
	steps, err := parseXPath(path)
	if err != nil {
		return err
	}
	matches := d.evalSteps(steps, strings.HasPrefix(strings.TrimSpace(path), "/"), nil)
	if len(matches) == 0 || matches[0].elem == nil {
		return fmt.Errorf("%w: parent %q not found", ErrBadPath, path)
	}
	matches[0].elem.Children = append(matches[0].elem.Children, Node{
		Kind: NodeElement,
		Elem: sub.Root.clone(),
	})
	return nil
}

// Delete removes matched attributes or child elements from the document.
func (d *Document) Delete(path string) error {
	steps, err := parseXPath(path)
	if err != nil {
		return err
	}
	if len(steps) == 0 || d.Root == nil {
		return nil
	}
	last := steps[len(steps)-1]
	if last.isAttr {
		parents := d.evalSteps(steps[:len(steps)-1], strings.HasPrefix(strings.TrimSpace(path), "/"), nil)
		for _, p := range parents {
			if p.elem != nil {
				filtered := p.elem.Attrs[:0]
				for _, a := range p.elem.Attrs {
					if a.Local != last.name {
						filtered = append(filtered, a)
					}
				}
				p.elem.Attrs = filtered
			}
		}
		return nil
	}

	targets := d.evalSteps(steps, strings.HasPrefix(strings.TrimSpace(path), "/"), nil)
	removeSet := make(map[*Element]bool, len(targets))
	for _, t := range targets {
		if t.elem != nil && t.elem != d.Root {
			removeSet[t.elem] = true
		}
	}
	if len(removeSet) > 0 {
		pruneElements(d.Root, removeSet)
	}
	return nil
}

func pruneElements(el *Element, rm map[*Element]bool) {
	kept := el.Children[:0]
	for _, ch := range el.Children {
		if ch.Kind == NodeElement {
			if rm[ch.Elem] {
				continue
			}
			pruneElements(ch.Elem, rm)
		}
		kept = append(kept, ch)
	}
	el.Children = kept
}

// Type implements datatype.DataType for XML documents.
type Type struct{}

// Name returns datatype.TypeXML.
func (Type) Name() string { return datatype.TypeXML }

// Parse parses raw XML into a Document.
func (Type) Parse(raw []byte, opts datatype.ParseOptions) (datatype.Document, error) {
	return Parse(raw, opts)
}

// New constructs an XML Document with `<root/>`.
func (Type) New(_ datatype.ParseOptions) datatype.Document {
	return New("root")
}
