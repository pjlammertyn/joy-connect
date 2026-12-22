// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"fmt"
	"iter"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
	jdoc "github.com/pjlammertyn/joy-connect/internal/datatype/json"
	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// BlobRefExtensionURL marks offloaded Binary.data / Attachment.data fields stored as blob URIs.
const BlobRefExtensionURL = "https://joy-connect.invalid/StructureDefinition/blob-ref"

// ParseOptions configures FHIR JSON parsing.
type ParseOptions struct {
	Version  Version
	MaxSize  int
	MaxDepth int
}

// Document wraps a lossless, key-order and decimal-literal preserving JSON Document for FHIR resources.
type Document struct {
	doc     *jdoc.Document
	version Version
}

// Parse decodes raw FHIR JSON bytes losslessly and validates that root is an object with resourceType.
func Parse(raw []byte, opts ParseOptions) (*Document, error) {
	if !IsSupportedVersion(opts.Version) {
		return nil, errs.New(errs.KindValidation, "fhir.unsupported_version", fmt.Sprintf("unsupported FHIR version %q", opts.Version))
	}
	ver := opts.Version
	if ver == "" {
		ver = VersionR4
	}
	jd, err := jdoc.Parse(raw, datatype.ParseOptions{
		MaxSize:  opts.MaxSize,
		MaxDepth: opts.MaxDepth,
	})
	if err != nil {
		return nil, errs.Wrap(errs.KindValidation, "fhir.invalid_json", "parse FHIR JSON", err)
	}
	rt, ok := jd.Get("resourceType")
	if !ok || strings.TrimSpace(rt) == "" {
		return nil, errs.New(errs.KindValidation, "fhir.missing_resource_type", "FHIR resource requires non-empty string resourceType")
	}
	return &Document{doc: jd, version: ver}, nil
}

// Type returns datatype.TypeFHIR.
func (d *Document) Type() string { return datatype.TypeFHIR }

// Version returns the configured FHIR version (R4, R4B, or R5).
func (d *Document) Version() Version { return d.version }

// ResourceType returns the resourceType string at root.
func (d *Document) ResourceType() string {
	rt, _ := d.doc.Get("resourceType")
	return rt
}

// ID returns the resource id, if present.
func (d *Document) ID() string {
	id, _ := d.doc.Get("id")
	return id
}

// JSON returns the underlying lossless JSON document.
func (d *Document) JSON() *jdoc.Document { return d.doc }

func (d *Document) Get(path string) (string, bool)           { return d.doc.Get(path) }
func (d *Document) GetAll(path string) []string              { return d.doc.GetAll(path) }
func (d *Document) Exists(path string) bool                  { return d.doc.Exists(path) }
func (d *Document) Count(path string) int                    { return d.doc.Count(path) }
func (d *Document) Each(path string) iter.Seq[datatype.Node] { return d.doc.Each(path) }
func (d *Document) Set(path, value string) error             { return d.doc.Set(path, value) }
func (d *Document) Delete(path string) error                 { return d.doc.Delete(path) }
func (d *Document) Serialize() ([]byte, error)               { return d.doc.Serialize() }

func (d *Document) Clone() datatype.Document {
	return &Document{
		doc:     d.doc.Clone().(*jdoc.Document),
		version: d.version,
	}
}

// Evaluate executes a read-only FHIRPath subset expression against d.
func (d *Document) Evaluate(expr string) ([]any, error) {
	return EvaluatePath(d, expr)
}

// Validate checks structural FHIR rules and returns an OperationOutcome.
func (d *Document) Validate() OperationOutcome {
	return ValidateDocument(d)
}

// OffloadBlobRef attaches the Joy Connect blob-ref extension to a Binary/Attachment node and removes inline data.
func OffloadBlobRef(doc *Document, blobURI string) error {
	if doc == nil {
		return errs.New(errs.KindValidation, "fhir.nil_doc", "document must not be nil")
	}
	_ = doc.doc.Delete("data")
	return doc.doc.SetAny("extension", []any{
		map[string]any{
			"url":         BlobRefExtensionURL,
			"valueString": blobURI,
		},
	})
}
