// SPDX-License-Identifier: MPL-2.0

package errs

import (
	"errors"
	"fmt"
)

// Kind classifies domain errors for consistent handling and HTTP problem mapping.
type Kind string

const (
	KindBadRequest           Kind = "bad_request"
	KindUnauthenticated      Kind = "unauthenticated"
	KindForbidden            Kind = "forbidden"
	KindNotFound             Kind = "not_found"
	KindMethodNotAllowed     Kind = "method_not_allowed"
	KindConflict             Kind = "conflict"
	KindGrantPending         Kind = "grant_pending"
	KindPreconditionFailed   Kind = "precondition_failed"
	KindPayloadTooLarge      Kind = "payload_too_large"
	KindUnsupportedMediaType Kind = "unsupported_media_type"
	KindValidation           Kind = "validation"
	KindPreconditionRequired Kind = "precondition_required"
	KindRateLimited          Kind = "rate_limited"
	KindInternal             Kind = "internal"
	KindNotImplemented       Kind = "not_implemented"
	KindBusy                 Kind = "busy"
)

// FieldError describes a single validation failure at a JSON Pointer or dotted field path.
type FieldError struct {
	Pointer string `json:"pointer"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Error is the structured domain error type used across Joy Connect packages.
type Error struct {
	Kind    Kind
	Code    string
	Message string
	Fields  []FieldError
	Cause   error
}

// New creates a new Error without an underlying cause.
func New(kind Kind, code, message string) *Error {
	return &Error{Kind: kind, Code: code, Message: message}
}

// Wrap creates a new Error wrapping cause.
func Wrap(kind Kind, code, message string, cause error) *Error {
	return &Error{Kind: kind, Code: code, Message: message, Cause: cause}
}

// Validation constructs a KindValidation error with one or more field-level errors.
func Validation(message string, fields ...FieldError) *Error {
	cp := make([]FieldError, len(fields))
	copy(cp, fields)
	return &Error{
		Kind:    KindValidation,
		Code:    "validation_failed",
		Message: message,
		Fields:  cp,
	}
}

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	base := e.Message
	if base == "" {
		base = string(e.Kind)
	}
	if e.Code != "" {
		base = e.Code + ": " + base
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %v", base, e.Cause)
	}
	return base
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Is allows matching sentinel *Error values by Kind (when Code is empty) or Kind+Code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	if !ok || t == nil {
		return false
	}
	if t.Kind != "" && e.Kind != t.Kind {
		return false
	}
	if t.Code != "" && e.Code != t.Code {
		return false
	}
	return true
}

// KindOf returns the Kind of the first *Error in err's chain, or KindInternal.
func KindOf(err error) Kind {
	var e *Error
	if errors.As(err, &e) && e.Kind != "" {
		return e.Kind
	}
	return KindInternal
}

// HasKind reports whether err's chain contains an *Error of the given Kind.
func HasKind(err error, kind Kind) bool {
	return KindOf(err) == kind && err != nil
}
