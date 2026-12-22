// SPDX-License-Identifier: MPL-2.0

package errs

import (
	"errors"
	"net/http"
)

// ProblemTypeBase is the canonical base URI for Joy Connect RFC 9457 problem types (api.md §2.3).
const ProblemTypeBase = "https://joy-connect.invalid/problems/"

// Problem represents an RFC 9457 application/problem+json response payload.
type Problem struct {
	Type      string       `json:"type"`
	Title     string       `json:"title"`
	Status    int          `json:"status"`
	Detail    string       `json:"detail,omitempty"`
	Instance  string       `json:"instance,omitempty"`
	RequestID string       `json:"request_id,omitempty"`
	Errors    []FieldError `json:"errors,omitempty"`
}

type kindMeta struct {
	status int
	title  string
}

var kindTable = map[Kind]kindMeta{
	KindBadRequest:           {http.StatusBadRequest, "Bad request"},
	KindUnauthenticated:      {http.StatusUnauthorized, "Authentication required"},
	KindForbidden:            {http.StatusForbidden, "Forbidden"},
	KindNotFound:             {http.StatusNotFound, "Not found"},
	KindMethodNotAllowed:     {http.StatusMethodNotAllowed, "Method not allowed"},
	KindConflict:             {http.StatusConflict, "Conflict"},
	KindGrantPending:         {http.StatusConflict, "Grant approval pending"},
	KindPreconditionFailed:   {http.StatusPreconditionFailed, "Precondition failed"},
	KindPayloadTooLarge:      {http.StatusRequestEntityTooLarge, "Payload too large"},
	KindUnsupportedMediaType: {http.StatusUnsupportedMediaType, "Unsupported media type"},
	KindValidation:           {http.StatusUnprocessableEntity, "Validation failed"},
	KindPreconditionRequired: {http.StatusPreconditionRequired, "Precondition required"},
	KindRateLimited:          {http.StatusTooManyRequests, "Rate limit exceeded"},
	KindInternal:             {http.StatusInternalServerError, "Internal server error"},
	KindNotImplemented:       {http.StatusNotImplemented, "Not implemented"},
	KindBusy:                 {http.StatusServiceUnavailable, "Service unavailable"},
}

// ToProblem converts any error into an RFC 9457 Problem without leaking internal details.
func ToProblem(err error, instance, requestID string) Problem {
	kind := KindOf(err)
	meta, ok := kindTable[kind]
	if !ok {
		kind = KindInternal
		meta = kindTable[KindInternal]
	}

	p := Problem{
		Type:      ProblemTypeBase + string(kind),
		Title:     meta.title,
		Status:    meta.status,
		Instance:  instance,
		RequestID: requestID,
	}

	if kind == KindInternal {
		p.Detail = "an internal error occurred"
		return p
	}

	var e *Error
	if errors.As(err, &e) {
		p.Detail = e.Message
		if len(e.Fields) > 0 {
			p.Errors = make([]FieldError, len(e.Fields))
			copy(p.Errors, e.Fields)
		}
	}
	return p
}
