// SPDX-License-Identifier: MPL-2.0

// Package datatype defines the common Document abstraction and parser registry
// shared by all structured message payloads (hl7v2, json, xml, raw) across
// connectors, transformers, filters, and script bindings.
package datatype

import (
	"bytes"
	"errors"
	"fmt"
	"iter"
	"strings"
)

// Canonical data type identifiers stored in flows and messages.
const (
	TypeHL7v2 = "hl7v2"
	TypeJSON  = "json"
	TypeXML   = "xml"
	TypeRaw   = "raw"
	TypeFHIR  = "fhir"
	TypeDICOM = "dicom"
)

// Common errors returned across datatype implementations.
var (
	ErrUnknownType  = errors.New("datatype: unknown data type")
	ErrBadPath      = errors.New("datatype: invalid path")
	ErrTooLarge     = errors.New("datatype: payload exceeds max size")
	ErrTooDeep      = errors.New("datatype: nesting exceeds max depth")
	ErrUnsupported  = errors.New("datatype: operation unsupported")
	ErrInvalidValue = errors.New("datatype: invalid value")
)

// Node represents a handle yielded during Document.Each iteration.
type Node interface {
	Get(rel string) (string, bool)
	Path() string
}

// Document is the uniform payload abstraction shared across hl7v2, json, xml, and raw.
type Document interface {
	Type() string
	Get(path string) (string, bool)
	GetAll(path string) []string
	Exists(path string) bool
	Count(path string) int
	Each(path string) iter.Seq[Node]
	Set(path, value string) error
	Delete(path string) error
	Serialize() ([]byte, error)
	Clone() Document
}

// ParseOptions controls parser resource limits and format handling.
type ParseOptions struct {
	MaxSize         int
	MaxDepth        int
	Strict          bool
	StripNamespaces bool
	AllowCRLF       bool
	AllowLF         bool
	AllowLeading    bool
	AllowTrailing   bool
}

// DataType constructs or parses Documents of a specific format.
type DataType interface {
	Name() string
	Parse(raw []byte, opts ParseOptions) (Document, error)
	New(opts ParseOptions) Document
}

// RawDocument wraps an unparsed byte payload implementing Document.
type RawDocument struct {
	data []byte
}

// NewRaw constructs a RawDocument copying raw bytes defensively.
func NewRaw(raw []byte) *RawDocument {
	cp := make([]byte, len(raw))
	copy(cp, raw)
	return &RawDocument{data: cp}
}

// Type returns TypeRaw.
func (r *RawDocument) Type() string { return TypeRaw }

// Get returns the full raw text for "" or ".", or ("", false) otherwise.
func (r *RawDocument) Get(path string) (string, bool) {
	if path == "" || path == "." {
		return string(r.data), true
	}
	return "", false
}

// GetAll returns a single-element slice for "" or "." and nil otherwise.
func (r *RawDocument) GetAll(path string) []string {
	if v, ok := r.Get(path); ok {
		return []string{v}
	}
	return nil
}

// Exists reports whether path addresses the raw payload ("" or ".").
func (r *RawDocument) Exists(path string) bool {
	_, ok := r.Get(path)
	return ok
}

// Count returns 1 for "" or "." and 0 otherwise.
func (r *RawDocument) Count(path string) int {
	if r.Exists(path) {
		return 1
	}
	return 0
}

// Each iterates over the single root node when path is "" or ".".
func (r *RawDocument) Each(path string) iter.Seq[Node] {
	return func(yield func(Node) bool) {
		if path == "" || path == "." {
			yield(rawNode{doc: r})
		}
	}
}

// Set replaces the raw payload when path is "" or ".".
func (r *RawDocument) Set(path, value string) error {
	if path != "" && path != "." {
		return fmt.Errorf("%w: raw only supports \"\" or \".\" (got %q)", ErrBadPath, path)
	}
	r.data = append(r.data[:0], value...)
	return nil
}

// Delete clears the raw payload when path is "" or ".".
func (r *RawDocument) Delete(path string) error {
	if path != "" && path != "." {
		return nil
	}
	r.data = r.data[:0]
	return nil
}

// Serialize returns a copy of the underlying raw bytes.
func (r *RawDocument) Serialize() ([]byte, error) {
	return bytes.Clone(r.data), nil
}

// Bytes returns a copy of the raw bytes.
func (r *RawDocument) Bytes() []byte {
	return bytes.Clone(r.data)
}

// String returns the raw payload as a string.
func (r *RawDocument) String() string {
	return string(r.data)
}

// Clone creates an independent copy of the RawDocument.
func (r *RawDocument) Clone() Document {
	return NewRaw(r.data)
}

type rawNode struct{ doc *RawDocument }

func (n rawNode) Get(rel string) (string, bool) { return n.doc.Get(rel) }
func (n rawNode) Path() string                  { return "." }

// RawType implements DataType for raw pass-through payloads.
type RawType struct{}

// Name returns TypeRaw.
func (RawType) Name() string { return TypeRaw }

// Parse wraps raw as a RawDocument enforcing opts.MaxSize when > 0.
func (RawType) Parse(raw []byte, opts ParseOptions) (Document, error) {
	if opts.MaxSize > 0 && len(raw) > opts.MaxSize {
		return nil, fmt.Errorf("%w: %d > %d", ErrTooLarge, len(raw), opts.MaxSize)
	}
	return NewRaw(raw), nil
}

// New creates an empty RawDocument.
func (RawType) New(_ ParseOptions) Document {
	return NewRaw(nil)
}

// NormalizeType normalizes a data type name to lowercase canonical form.
func NormalizeType(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}
