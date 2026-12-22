// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"fmt"
	"slices"
	"strings"
)

// OutcomeIssue describes a single FHIR OperationOutcome finding.
type OutcomeIssue struct {
	Severity    string   `json:"severity"` // fatal | error | warning | information
	Code        string   `json:"code"`
	Diagnostics string   `json:"diagnostics"`
	Expression  []string `json:"expression,omitempty"`
}

// OperationOutcome conforms to FHIR OperationOutcome resource structure.
type OperationOutcome struct {
	ResourceType string         `json:"resourceType"`
	Issue        []OutcomeIssue `json:"issue"`
	Valid        bool           `json:"-"`
}

// ValidateDocument validates structural FHIR rules for d and builds an OperationOutcome.
func ValidateDocument(d *Document) OperationOutcome {
	out := OperationOutcome{
		ResourceType: "OperationOutcome",
		Valid:        true,
	}
	if d == nil || d.doc == nil {
		out.Valid = false
		out.Issue = []OutcomeIssue{{
			Severity:    "fatal",
			Code:        "structure",
			Diagnostics: "FHIR document is nil",
		}}
		return out
	}

	rt := strings.TrimSpace(d.ResourceType())
	if rt == "" {
		out.Valid = false
		out.Issue = append(out.Issue, OutcomeIssue{
			Severity:    "error",
			Code:        "required",
			Diagnostics: "missing required resourceType",
			Expression:  []string{"resourceType"},
		})
		return out
	}

	spec, ok := LookupResource(d.version, rt)
	if !ok {
		out.Valid = false
		out.Issue = append(out.Issue, OutcomeIssue{
			Severity:    "error",
			Code:        "not-supported",
			Diagnostics: fmt.Sprintf("unknown or unsupported resourceType %q for FHIR %s", rt, d.version),
			Expression:  []string{"resourceType"},
		})
		return out
	}

	for _, req := range spec.RequiredFields {
		if !d.Exists(req) {
			out.Valid = false
			out.Issue = append(out.Issue, OutcomeIssue{
				Severity:    "error",
				Code:        "required",
				Diagnostics: fmt.Sprintf("%s requires element %q", rt, req),
				Expression:  []string{rt + "." + req},
			})
		}
	}

	if len(spec.AllowedStatus) > 0 {
		if st, has := d.Get("status"); has && !slices.Contains(spec.AllowedStatus, st) {
			out.Valid = false
			out.Issue = append(out.Issue, OutcomeIssue{
				Severity:    "error",
				Code:        "code-invalid",
				Diagnostics: fmt.Sprintf("invalid %s.status %q", rt, st),
				Expression:  []string{rt + ".status"},
			})
		}
	}

	if rt == "Bundle" {
		bType, _ := d.Get("type")
		validBundleTypes := []string{"document", "message", "transaction", "transaction-response", "batch", "batch-response", "history", "searchset", "collection"}
		if bType != "" && !slices.Contains(validBundleTypes, bType) {
			out.Valid = false
			out.Issue = append(out.Issue, OutcomeIssue{
				Severity:    "error",
				Code:        "code-invalid",
				Diagnostics: fmt.Sprintf("invalid Bundle.type %q", bType),
				Expression:  []string{"Bundle.type"},
			})
		}
	}

	if len(out.Issue) == 0 {
		out.Issue = []OutcomeIssue{{
			Severity:    "information",
			Code:        "informational",
			Diagnostics: "validation passed",
		}}
	}
	return out
}
