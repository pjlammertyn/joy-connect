// SPDX-License-Identifier: MPL-2.0

package errs

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestErrorsIsAsAndWrapping(t *testing.T) {
	base := errors.New("sql: no rows")
	err := Wrap(KindNotFound, "flow_missing", "flow not found", base)
	wrapped := fmt.Errorf("load flow: %w", err)

	if !errors.Is(wrapped, base) {
		t.Fatal("expected errors.Is to match underlying cause")
	}
	if !errors.Is(wrapped, &Error{Kind: KindNotFound}) {
		t.Fatal("expected errors.Is to match sentinel Kind")
	}
	if !errors.Is(wrapped, &Error{Kind: KindNotFound, Code: "flow_missing"}) {
		t.Fatal("expected errors.Is to match Kind+Code")
	}
	if errors.Is(wrapped, &Error{Kind: KindNotFound, Code: "other"}) {
		t.Fatal("unexpected match for different Code")
	}
	if !HasKind(wrapped, KindNotFound) {
		t.Fatal("HasKind returned false")
	}
	if got := KindOf(wrapped); got != KindNotFound {
		t.Fatalf("KindOf = %v, want %v", got, KindNotFound)
	}
	if got := KindOf(errors.New("plain")); got != KindInternal {
		t.Fatalf("KindOf(plain) = %v, want %v", got, KindInternal)
	}

	var e *Error
	if !errors.As(wrapped, &e) {
		t.Fatal("expected errors.As(*Error) to succeed")
	}
	if e.Message != "flow not found" {
		t.Fatalf("Message = %q", e.Message)
	}
}

func TestToProblemAllKindsAndRedaction(t *testing.T) {
	cases := []struct {
		kind       Kind
		wantStatus int
		wantSuffix string
	}{
		{KindBadRequest, http.StatusBadRequest, "bad_request"},
		{KindUnauthenticated, http.StatusUnauthorized, "unauthenticated"},
		{KindForbidden, http.StatusForbidden, "forbidden"},
		{KindNotFound, http.StatusNotFound, "not_found"},
		{KindConflict, http.StatusConflict, "conflict"},
		{KindGrantPending, http.StatusConflict, "grant_pending"},
		{KindPreconditionFailed, http.StatusPreconditionFailed, "precondition_failed"},
		{KindPayloadTooLarge, http.StatusRequestEntityTooLarge, "payload_too_large"},
		{KindUnsupportedMediaType, http.StatusUnsupportedMediaType, "unsupported_media_type"},
		{KindValidation, http.StatusUnprocessableEntity, "validation"},
		{KindPreconditionRequired, http.StatusPreconditionRequired, "precondition_required"},
		{KindRateLimited, http.StatusTooManyRequests, "rate_limited"},
		{KindInternal, http.StatusInternalServerError, "internal"},
		{KindNotImplemented, http.StatusNotImplemented, "not_implemented"},
		{KindBusy, http.StatusServiceUnavailable, "busy"},
	}

	for _, tc := range cases {
		t.Run(string(tc.kind), func(t *testing.T) {
			err := New(tc.kind, "code", "safe detail")
			p := ToProblem(err, "/api/v1/flows/1", "01JREQ")
			if p.Status != tc.wantStatus {
				t.Fatalf("Status = %d, want %d", p.Status, tc.wantStatus)
			}
			wantType := ProblemTypeBase + tc.wantSuffix
			if p.Type != wantType {
				t.Fatalf("Type = %q, want %q", p.Type, wantType)
			}
			if p.Instance != "/api/v1/flows/1" || p.RequestID != "01JREQ" {
				t.Fatalf("unexpected metadata: %+v", p)
			}
			if tc.kind == KindInternal && strings.Contains(p.Detail, "safe detail") {
				t.Fatalf("KindInternal leaked detail: %q", p.Detail)
			}
		})
	}

	// Plain error with secret/SQL detail must never leak.
	plain := errors.New("pq: password=supersecret syntax error near /var/lib/joy-connect/joy-connect.db")
	p := ToProblem(plain, "/api/v1/test", "01JREQ2")
	if p.Status != http.StatusInternalServerError {
		t.Fatalf("Status = %d, want 500", p.Status)
	}
	if strings.Contains(p.Detail, "supersecret") || strings.Contains(p.Detail, "/var/lib") {
		t.Fatalf("internal error leaked sensitive detail: %q", p.Detail)
	}
}

func TestValidationProblemJSON(t *testing.T) {
	err := Validation("validation failed", FieldError{
		Pointer: "/storage/sqlite/durability",
		Code:    "invalid_enum",
		Message: "must be full or normal",
	})
	p := ToProblem(err, "/api/v1/system/settings", "01JREQ3")
	raw, marshalErr := json.Marshal(p)
	if marshalErr != nil {
		t.Fatalf("Marshal: %v", marshalErr)
	}
	if !strings.Contains(string(raw), `"/storage/sqlite/durability"`) {
		t.Fatalf("missing field error pointer in JSON: %s", raw)
	}
}
