// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	fhirmodel "github.com/pjlammertyn/joy-connect/internal/datatype/fhir"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

type funcRT func(*http.Request) (*http.Response, error)

func (f funcRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBulkDataExportPollingResumeAndTokenHostPolicy(t *testing.T) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC))

	statusCalls := 0
	deleteCalled := false
	ndjsonBody := "{\"resourceType\":\"Patient\",\"id\":\"p1\"}\n{\"resourceType\":\"Patient\",\"id\":\"p2\"}\n{\"resourceType\":\"Patient\",\"id\":\"p3\"}\n"
	deletedBody := "{\"resourceType\":\"Patient\",\"id\":\"p0\"}\n"
	errBody := "{\"resourceType\":\"OperationOutcome\",\"issue\":[{\"severity\":\"warning\",\"code\":\"informational\"}]}\n"

	rt := funcRT(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		switch {
		case req.Method == http.MethodGet && strings.Contains(req.URL.Path, "/$export"):
			rec.Header().Set("Content-Location", "https://fhir.example/r4/bulk-status/job1")
			rec.WriteHeader(http.StatusAccepted)
		case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/bulk-status/job1"):
			statusCalls++
			if statusCalls == 1 {
				rec.Header().Set("Retry-After", "5")
				rec.Header().Set("X-Progress", "50%")
				rec.WriteHeader(http.StatusAccepted)
			} else {
				rec.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(rec).Encode(BulkManifest{
					TransactionTime:     "2026-05-01T10:05:00Z",
					RequiresAccessToken: true,
					Output:              []BulkOutputFile{{Type: "Patient", URL: "https://storage.example/out/patients.ndjson"}},
					Deleted:             []BulkOutputFile{{Type: "Patient", URL: "https://storage.example/out/deleted.ndjson"}},
					Error:               []BulkOutputFile{{Type: "OperationOutcome", URL: "https://storage.example/out/errors.ndjson"}},
				})
			}
		case req.Method == http.MethodDelete && strings.HasSuffix(req.URL.Path, "/bulk-status/job1"):
			deleteCalled = true
			rec.WriteHeader(http.StatusAccepted)
		case req.URL.String() == "https://storage.example/out/patients.ndjson":
			rec.WriteHeader(http.StatusOK)
			_, _ = rec.WriteString(ndjsonBody)
		case req.URL.String() == "https://storage.example/out/deleted.ndjson":
			rec.WriteHeader(http.StatusOK)
			_, _ = rec.WriteString(deletedBody)
		case req.URL.String() == "https://storage.example/out/errors.ndjson":
			rec.WriteHeader(http.StatusOK)
			_, _ = rec.WriteString(errBody)
		default:
			rec.WriteHeader(http.StatusNotFound)
		}
		return rec.Result(), nil
	})

	hClient := httpx.NewClient(httpx.ClientOptions{
		Egress:    httpx.EgressPolicy{BaseURL: "https://fhir.example/r4", AllowedHosts: []string{"fhir.example", "storage.example"}, AllowPrivate: true},
		Transport: rt,
	})

	// 1. Untrusted storage host rejected when requiresAccessToken=true and not in TokenHosts.
	if _, err := NewBulkClient(nil, BulkConfig{BaseURL: "https://fhir.example/r4"}).Run(ctx, BulkCheckpoint{}, nil, nil); err == nil {
		t.Fatal("expected nil client error")
	}
	if _, err := NewBulkClient(hClient, BulkConfig{}).Run(ctx, BulkCheckpoint{}, nil, nil); err == nil {
		t.Fatal("expected empty base URL error")
	}
	bcDeny := NewBulkClient(hClient, BulkConfig{
		BaseURL: "https://fhir.example/r4",
		Clock:   clk,
	})
	if _, err := bcDeny.Run(ctx, BulkCheckpoint{}, nil, nil); err == nil {
		t.Fatal("expected token_hosts denial for untrusted storage host")
	}
	// Kickoff 400 and missing Content-Location errors.
	badKickClient := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{BaseURL: "https://fhir.example/r4", AllowedHosts: []string{"fhir.example"}, AllowPrivate: true},
		Transport: funcRT(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			if strings.Contains(req.URL.RawQuery, "badstatus") {
				rec.WriteHeader(http.StatusBadRequest)
			} else {
				rec.WriteHeader(http.StatusAccepted) // missing Content-Location
			}
			return rec.Result(), nil
		}),
	})
	if _, err := NewBulkClient(badKickClient, BulkConfig{BaseURL: "https://fhir.example/r4", TypeFilter: "badstatus", Clock: clk}).Run(ctx, BulkCheckpoint{}, nil, nil); err == nil {
		t.Fatal("expected kickoff non-202 error")
	}
	if _, err := NewBulkClient(badKickClient, BulkConfig{BaseURL: "https://fhir.example/r4", Clock: clk}).Run(ctx, BulkCheckpoint{}, nil, nil); err == nil {
		t.Fatal("expected missing Content-Location error")
	}

	// 2. Allowed TokenHosts + mid-file resume from line 1 of patients.ndjson.
	statusCalls = 0
	deleteCalled = false
	bc := NewBulkClient(hClient, BulkConfig{
		BaseURL:     "https://fhir.example/r4",
		Scope:       "Group/grp-1",
		Types:       []string{"Patient"},
		CommitBatch: 2,
		TokenHosts:  []string{"storage.example"},
		Clock:       clk,
	})
	var emitted []BulkRecord
	var errCount int
	res, err := bc.Run(ctx, BulkCheckpoint{
		TransactionTime: "2026-04-30T00:00:00Z",
		FileURL:         "https://storage.example/out/patients.ndjson",
		Line:            1,
	}, func(_ context.Context, records []BulkRecord, _ BulkCheckpoint) error {
		emitted = append(emitted, records...)
		return nil
	}, func(_ context.Context, _ string, _ json.RawMessage) {
		errCount++
	})
	if err != nil {
		t.Fatalf("BulkClient.Run: %v", err)
	}
	if !deleteCalled {
		t.Fatal("expected DELETE cleanup call on status URL")
	}
	// Skipped line 1 of patients.ndjson -> 2 patient lines + 1 deleted line = 3 emitted.
	if res.LinesEmitted != 3 || len(emitted) != 3 || errCount != 1 {
		t.Fatalf("bulk counts = (emitted=%d, len=%d, errs=%d), want (3, 3, 1)", res.LinesEmitted, len(emitted), errCount)
	}
	if res.Checkpoint.TransactionTime != "2026-05-01T10:05:00Z" || res.Checkpoint.FileURL != "" {
		t.Fatalf("unexpected final checkpoint: %+v", res.Checkpoint)
	}
}

func TestFHIRXMLListenerAndSenderOptions(t *testing.T) {
	ctx := context.Background()
	var gotType string
	var gotBody []byte

	// Listener with AllowXML=false rejects XML with 415.
	lJSON := NewListener(ListenerConfig{BasePath: "/fhir"}, nil, nil)
	rec415 := httptest.NewRecorder()
	req415 := httptest.NewRequest(http.MethodPost, "/fhir/Patient", strings.NewReader(`<Patient xmlns="http://hl7.org/fhir"><id value="p1"/></Patient>`))
	req415.Header.Set("Content-Type", "application/fhir+xml")
	lJSON.ServeHTTP(rec415, req415)
	if rec415.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("AllowXML=false status = %d, want 415", rec415.Code)
	}

	// Listener with AllowXML=true accepts XML, normalizes to JSON, and advertises XML in CapabilityStatement.
	lXML := NewListener(ListenerConfig{BasePath: "/fhir", AllowXML: true}, nil, func(_ context.Context, rt string, raw []byte) error {
		gotType = rt
		gotBody = raw
		return nil
	})
	recMeta := httptest.NewRecorder()
	lXML.ServeHTTP(recMeta, httptest.NewRequest(http.MethodGet, "/fhir/metadata", nil))
	if !strings.Contains(recMeta.Body.String(), "application/fhir+xml") {
		t.Fatalf("CapabilityStatement missing fhir+xml: %s", recMeta.Body.String())
	}

	// Sender with Format="xml" sends XML to lXML listener.
	hClient := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{BaseURL: "https://fhir.example/fhir", AllowedHosts: []string{"fhir.example"}, AllowPrivate: true},
		Transport: funcRT(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			lXML.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	})
	sender := NewSender(hClient, SenderConfig{
		BaseURL: "https://fhir.example/fhir",
		Version: fhirmodel.VersionR4,
		Format:  "xml",
	})
	res, err := sender.Send(ctx, []byte(`{"resourceType":"Patient","id":"p-xml","active":true}`), "")
	if err != nil || res.StatusCode != http.StatusCreated {
		t.Fatalf("XML Sender.Send = (%+v, %v)", res, err)
	}
	if gotType != "Patient" || !bytes.Contains(gotBody, []byte(`"p-xml"`)) {
		t.Fatalf("ingested mismatch: type=%q body=%s", gotType, string(gotBody))
	}
}
