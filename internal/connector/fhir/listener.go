// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	fhirmodel "github.com/pjlammertyn/joy-connect/internal/datatype/fhir"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
	"github.com/pjlammertyn/joy-connect/internal/ids"
)

var (
	validFHIRIDRe           = regexp.MustCompile(`^[A-Za-z0-9\-\.]{1,64}$`)
	validFHIRResourceTypeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,63}$`)
)

// IngestFunc handles a validated FHIR resource ingested via the write-only FHIR listener.
type IngestFunc func(ctx context.Context, resourceType string, payload []byte) error

// ListenerConfig configures the write-only FHIR ingestion endpoint.
type ListenerConfig struct {
	BasePath     string // e.g. "/fhir"
	Version      fhirmodel.Version
	MaxBodyBytes int64
	AllowXML     bool           // Phase 2 (M10): accept application/fhir+xml and application/xml
	AuthType     httpx.AuthType // optional: "" | none | bearer | basic
	Token        string
	Username     string
	Password     string
	AuthFunc     func(r *http.Request) bool // optional custom auth verifier
}

// Listener serves a write-only FHIR REST endpoint (POST /{Type}, POST / Bundle, GET /metadata).
// Read/search GET /{Type}/{id} requests are rejected by design (403 Forbidden).
type Listener struct {
	cfg     ListenerConfig
	ids     *ids.Generator
	handler IngestFunc
}

// NewListener builds a write-only FHIR Listener.
func NewListener(cfg ListenerConfig, idGen *ids.Generator, handler IngestFunc) *Listener {
	if cfg.Version == "" {
		cfg.Version = fhirmodel.VersionR4
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 16 << 20
	}
	if idGen == nil {
		idGen = ids.NewGenerator(nil, nil)
	}
	return &Listener{cfg: cfg, ids: idGen, handler: handler}
}

func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, strings.TrimRight(l.cfg.BasePath, "/"))
	path = strings.Trim(path, "/")

	if r.Method == http.MethodGet && path == "metadata" {
		l.writeCapabilityStatement(w)
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodDelete || r.Method == http.MethodHead {
		writeOutcome(w, http.StatusForbidden, "forbidden", "FHIR listener is write-only; reads are disabled")
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeOutcome(w, http.StatusMethodNotAllowed, "not-supported", "method not allowed")
		return
	}
	if !l.authenticate(r) {
		writeOutcome(w, http.StatusUnauthorized, "login", "unauthorized")
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, l.cfg.MaxBodyBytes+1))
	if err != nil {
		writeOutcome(w, http.StatusBadRequest, "invalid", "failed to read request body")
		return
	}
	if int64(len(raw)) > l.cfg.MaxBodyBytes {
		writeOutcome(w, http.StatusRequestEntityTooLarge, "too-long", "payload exceeds limit")
		return
	}

	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	isXML := strings.Contains(ct, "application/fhir+xml") || strings.Contains(ct, "application/xml") || strings.Contains(ct, "text/xml")
	if isXML && !l.cfg.AllowXML {
		writeOutcome(w, http.StatusUnsupportedMediaType, "not-supported", "FHIR XML not enabled on this listener")
		return
	}

	var doc *fhirmodel.Document
	if isXML {
		doc, err = fhirmodel.FromXML(raw, l.cfg.Version)
	} else {
		doc, err = fhirmodel.Parse(raw, fhirmodel.ParseOptions{Version: l.cfg.Version})
	}
	if err != nil {
		writeOutcome(w, http.StatusBadRequest, "structure", "invalid FHIR resource payload")
		return
	}
	if isXML {
		if normJSON, serr := doc.Serialize(); serr == nil {
			raw = normJSON
		}
	}
	if oo := doc.Validate(); !oo.Valid {
		w.Header().Set("Content-Type", "application/fhir+json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_ = json.NewEncoder(w).Encode(oo)
		return
	}

	if l.handler != nil {
		if err := l.handler(r.Context(), doc.ResourceType(), raw); err != nil {
			writeOutcome(w, http.StatusBadGateway, "exception", "resource ingestion failed")
			return
		}
	}

	assignedID := doc.ID()
	if assignedID != "" && !validFHIRIDRe.MatchString(assignedID) {
		writeOutcome(w, http.StatusBadRequest, "invalid", "invalid resource id format")
		return
	}
	if assignedID == "" {
		if uid, err := l.ids.New(); err == nil {
			assignedID = uid.String()
		}
	}
	w.Header().Set("Content-Type", "application/fhir+json")
	if assignedID != "" && validFHIRIDRe.MatchString(assignedID) && validFHIRResourceTypeRe.MatchString(doc.ResourceType()) {
		w.Header().Set("Location", fmt.Sprintf("%s/%s/%s/_history/1", strings.TrimRight(l.cfg.BasePath, "/"), doc.ResourceType(), assignedID))
	}
	w.WriteHeader(http.StatusCreated)
	writeOutcomeBody(w, "information", "informational", "accepted")
}

func (l *Listener) authenticate(r *http.Request) bool {
	if l.cfg.AuthFunc != nil && !l.cfg.AuthFunc(r) {
		return false
	}
	switch l.cfg.AuthType {
	case "", httpx.AuthNone:
		return true
	case httpx.AuthBearer:
		if l.cfg.Token == "" {
			return false
		}
		authz := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(authz, prefix) {
			return false
		}
		tok := strings.TrimPrefix(authz, prefix)
		return subtle.ConstantTimeCompare([]byte(tok), []byte(l.cfg.Token)) == 1
	case httpx.AuthBasic:
		if l.cfg.Username == "" || l.cfg.Password == "" {
			return false
		}
		authz := r.Header.Get("Authorization")
		const prefix = "Basic "
		if !strings.HasPrefix(authz, prefix) {
			return false
		}
		dec, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(authz, prefix))
		if err != nil {
			return false
		}
		expected := l.cfg.Username + ":" + l.cfg.Password
		return subtle.ConstantTimeCompare(dec, []byte(expected)) == 1
	default:
		return false
	}
}

func (l *Listener) writeCapabilityStatement(w http.ResponseWriter) {
	fv := "4.0.1"
	if l.cfg.Version == fhirmodel.VersionR4B {
		fv = "4.3.0"
	} else if l.cfg.Version == fhirmodel.VersionR5 {
		fv = "5.0.0"
	}
	formats := []string{"application/fhir+json"}
	if l.cfg.AllowXML {
		formats = append(formats, "application/fhir+xml")
	}
	capStmt := map[string]any{
		"resourceType": "CapabilityStatement",
		"status":       "active",
		"kind":         "instance",
		"fhirVersion":  fv,
		"format":       formats,
		"rest": []map[string]any{{
			"mode": "server",
			"interaction": []map[string]string{
				{"code": "transaction"},
			},
			"resource": []map[string]any{
				{"type": "Patient", "interaction": []map[string]string{{"code": "create"}}},
				{"type": "Observation", "interaction": []map[string]string{{"code": "create"}}},
			},
		}},
	}
	w.Header().Set("Content-Type", "application/fhir+json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(capStmt)
}

func writeOutcome(w http.ResponseWriter, status int, code, diag string) {
	w.Header().Set("Content-Type", "application/fhir+json")
	w.WriteHeader(status)
	writeOutcomeBody(w, "error", code, diag)
}

func writeOutcomeBody(w http.ResponseWriter, severity, code, diag string) {
	_ = json.NewEncoder(w).Encode(fhirmodel.OperationOutcome{
		ResourceType: "OperationOutcome",
		Issue: []fhirmodel.OutcomeIssue{{
			Severity:    severity,
			Code:        code,
			Diagnostics: diag,
		}},
	})
}
