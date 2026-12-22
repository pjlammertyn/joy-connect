// SPDX-License-Identifier: MPL-2.0

// Package fhir implements a lossless FHIR R4/R4B/R5 JSON document model,
// read-only FHIRPath subset evaluator, and structural OperationOutcome validator.
package fhir

import "slices"

// Version identifies a FHIR specification release.
type Version string

const (
	VersionR4  Version = "R4"
	VersionR4B Version = "R4B"
	VersionR5  Version = "R5"
)

// ResourceSpec describes minimal structural requirements for a FHIR resource type.
type ResourceSpec struct {
	RequiredFields []string
	AllowedStatus  []string
	Versions       []Version // empty = all supported versions
}

var resourceCatalog = map[string]ResourceSpec{
	"Patient": {
		RequiredFields: nil,
	},
	"Encounter": {
		RequiredFields: []string{"status"},
		AllowedStatus:  []string{"planned", "arrived", "triaged", "in-progress", "onleave", "finished", "cancelled", "entered-in-error", "unknown", "completed", "discharged"},
	},
	"Observation": {
		RequiredFields: []string{"status", "code"},
		AllowedStatus:  []string{"registered", "preliminary", "final", "amended", "corrected", "cancelled", "entered-in-error", "unknown"},
	},
	"DiagnosticReport": {
		RequiredFields: []string{"status", "code"},
		AllowedStatus:  []string{"registered", "partial", "preliminary", "final", "amended", "corrected", "appended", "cancelled", "entered-in-error", "unknown"},
	},
	"Bundle": {
		RequiredFields: []string{"type"},
	},
	"MedicationRequest": {
		RequiredFields: []string{"status", "intent"},
	},
	"Condition": {
		RequiredFields: []string{"subject"},
	},
	"AllergyIntolerance": {
		RequiredFields: []string{"patient"},
	},
	"ServiceRequest": {
		RequiredFields: []string{"status", "intent", "subject"},
	},
	"ImagingStudy": {
		RequiredFields: []string{"status", "subject"},
	},
	"Binary": {
		RequiredFields: []string{"contentType"},
	},
	"OperationOutcome": {
		RequiredFields: []string{"issue"},
	},
	"CapabilityStatement": {
		RequiredFields: []string{"status", "kind", "fhirVersion"},
	},
	"Subscription": {
		RequiredFields: []string{"status"},
	},
	"SubscriptionTopic": {
		RequiredFields: []string{"status", "url"},
		Versions:       []Version{VersionR4B, VersionR5},
	},
}

// IsSupportedVersion returns true if v is empty (defaults to R4) or R4/R4B/R5.
func IsSupportedVersion(v Version) bool {
	return v == "" || v == VersionR4 || v == VersionR4B || v == VersionR5
}

// LookupResource returns the structural spec for resourceType under ver.
func LookupResource(ver Version, resourceType string) (ResourceSpec, bool) {
	if ver == "" {
		ver = VersionR4
	}
	spec, ok := resourceCatalog[resourceType]
	if !ok {
		return ResourceSpec{}, false
	}
	if len(spec.Versions) > 0 && !slices.Contains(spec.Versions, ver) {
		return ResourceSpec{}, false
	}
	return spec, true
}
