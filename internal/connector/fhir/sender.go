// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	fhirmodel "github.com/pjlammertyn/joy-connect/internal/datatype/fhir"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

// SenderConfig configures a FHIR R4/R4B/R5 REST sender.
type SenderConfig struct {
	BaseURL string
	Version fhirmodel.Version
	Prefer  string // e.g. "return=minimal" | "return=representation"
	Format  string // "json" (default) or "xml" (M10 FHIR XML option)
}

// SendResult holds FHIR REST dispatch output metadata.
type SendResult struct {
	StatusCode int
	Location   string
	ETag       string
	Body       []byte
	Retryable  bool
}

// Sender executes FHIR CRUD, conditional create (If-None-Exist), and transaction Bundle requests.
type Sender struct {
	client *httpx.Client
	cfg    SenderConfig
}

// NewSender creates a FHIR Sender.
func NewSender(client *httpx.Client, cfg SenderConfig) *Sender {
	if cfg.Version == "" {
		cfg.Version = fhirmodel.VersionR4
	}
	return &Sender{client: client, cfg: cfg}
}

// Send dispatches a FHIR resource or Bundle using appropriate HTTP method and FHIR media headers.
// Pass ifNoneExist (e.g. "identifier=urn:mrn|123") to issue conditional create headers.
func (s *Sender) Send(ctx context.Context, payload []byte, ifNoneExist string) (SendResult, error) {
	if s.client == nil {
		return SendResult{}, errs.New(errs.KindValidation, "fhirconn.nil_client", "httpx client required")
	}
	doc, err := fhirmodel.Parse(payload, fhirmodel.ParseOptions{Version: s.cfg.Version})
	if err != nil {
		return SendResult{}, err
	}

	rt := doc.ResourceType()
	id := doc.ID()
	method := http.MethodPost
	target := strings.TrimRight(s.cfg.BaseURL, "/")

	if rt == "Bundle" {
		bType, _ := doc.Get("type")
		if bType == "" {
			bType = "transaction"
		}
		if bType != "transaction" && bType != "batch" {
			target = target + "/Bundle"
		}
	} else if id != "" && ifNoneExist == "" {
		method = http.MethodPut
		target = fmt.Sprintf("%s/%s/%s", target, url.PathEscape(rt), url.PathEscape(id))
	} else {
		target = fmt.Sprintf("%s/%s", target, url.PathEscape(rt))
	}

	wireBody := payload
	ct := fhirContentType(s.cfg.Version)
	accept := "application/fhir+json"
	if strings.EqualFold(strings.TrimSpace(s.cfg.Format), "xml") {
		xmlBytes, xerr := fhirmodel.ToXML(doc)
		if xerr != nil {
			return SendResult{}, xerr
		}
		wireBody = xmlBytes
		ct = strings.Replace(ct, "application/fhir+json", "application/fhir+xml", 1)
		accept = "application/fhir+xml"
	}
	hdrs := map[string]string{
		"Content-Type": ct,
		"Accept":       accept,
	}
	if s.cfg.Prefer != "" {
		hdrs["Prefer"] = s.cfg.Prefer
	}
	if ifNoneExist != "" && method == http.MethodPost {
		hdrs["If-None-Exist"] = ifNoneExist
	}

	resp, err := s.client.Do(ctx, method, target, hdrs, wireBody)
	if err != nil {
		return SendResult{Retryable: errs.HasKind(err, errs.KindBusy)}, err
	}
	res := SendResult{
		StatusCode: resp.StatusCode,
		Location:   resp.Headers.Get("Location"),
		ETag:       resp.Headers.Get("ETag"),
		Body:       resp.Body,
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return res, nil
	}

	retryable := resp.StatusCode == 408 || resp.StatusCode == 429 || resp.StatusCode >= 500
	res.Retryable = retryable
	diag := parseOperationOutcomeDiag(resp.Body)
	if diag == "" {
		diag = fmt.Sprintf("FHIR server returned HTTP %d", resp.StatusCode)
	}
	kind := errs.KindBadRequest
	if retryable {
		kind = errs.KindBusy
	}
	return res, errs.New(kind, "fhirconn.server_error", diag)
}

func fhirContentType(v fhirmodel.Version) string {
	switch v {
	case fhirmodel.VersionR4B:
		return "application/fhir+json; fhirVersion=4.3"
	case fhirmodel.VersionR5:
		return "application/fhir+json; fhirVersion=5.0"
	default:
		return "application/fhir+json; fhirVersion=4.0"
	}
}

func parseOperationOutcomeDiag(body []byte) string {
	var oo fhirmodel.OperationOutcome
	if err := json.Unmarshal(body, &oo); err != nil || oo.ResourceType != "OperationOutcome" || len(oo.Issue) == 0 {
		return ""
	}
	return oo.Issue[0].Diagnostics
}
