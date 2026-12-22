// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/logging"
)

const (
	// DefaultMaxBodyBytes bounds normal JSON request bodies (api.md §2.1).
	DefaultMaxBodyBytes int64 = 10 << 20
	// MaxJSONDepth bounds object/array nesting to protect parsers from stack/CPU abuse.
	MaxJSONDepth = 64
)

type jsonFrame struct {
	isObj     bool
	expectKey bool
	keys      map[string]struct{}
}

// DecodeJSON reads and validates a strict JSON request body (Content-Type, size, depth, no duplicate keys, no unknown fields).
func DecodeJSON(r *http.Request, dst any, maxBytes int64) error {
	if err := checkJSONContentType(r.Header.Get("Content-Type")); err != nil {
		return err
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}
	body, err := readBoundedBody(r.Body, maxBytes)
	if err != nil {
		return err
	}
	return DecodeJSONBytes(body, dst)
}

// DecodeJSONBytes validates strict JSON rules on raw bytes and unmarshals with DisallowUnknownFields.
func DecodeJSONBytes(body []byte, dst any) error {
	if err := ValidateJSONBytes(body, MaxJSONDepth); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errs.New(errs.KindBadRequest, "invalid_json", fmt.Sprintf("invalid JSON body: %v", err))
	}
	return nil
}

// ValidateJSONBytes checks valid single-value JSON syntax, max nesting depth, and rejects duplicate object keys.
func ValidateJSONBytes(data []byte, maxDepth int) error {
	if maxDepth <= 0 {
		maxDepth = MaxJSONDepth
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	var stack []jsonFrame
	rootDone := false

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errs.New(errs.KindBadRequest, "malformed_json", "malformed JSON syntax")
		}
		if rootDone {
			return errs.New(errs.KindBadRequest, "trailing_json_data", "trailing data after JSON value")
		}

		if d, isDelim := tok.(json.Delim); isDelim {
			switch d {
			case '{':
				if len(stack) > 0 && stack[len(stack)-1].isObj {
					stack[len(stack)-1].expectKey = true
				}
				stack = append(stack, jsonFrame{
					isObj:     true,
					expectKey: true,
					keys:      make(map[string]struct{}),
				})
				if len(stack) > maxDepth {
					return errs.New(errs.KindBadRequest, "json_depth_exceeded", fmt.Sprintf("JSON nesting exceeds max depth %d", maxDepth))
				}
			case '[':
				if len(stack) > 0 && stack[len(stack)-1].isObj {
					stack[len(stack)-1].expectKey = true
				}
				stack = append(stack, jsonFrame{isObj: false})
				if len(stack) > maxDepth {
					return errs.New(errs.KindBadRequest, "json_depth_exceeded", fmt.Sprintf("JSON nesting exceeds max depth %d", maxDepth))
				}
			case '}', ']':
				if len(stack) == 0 {
					return errs.New(errs.KindBadRequest, "malformed_json", "unexpected closing JSON delimiter")
				}
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					rootDone = true
				}
			}
			continue
		}

		if len(stack) == 0 {
			rootDone = true
			continue
		}
		top := &stack[len(stack)-1]
		if top.isObj {
			if top.expectKey {
				key, ok := tok.(string)
				if !ok {
					return errs.New(errs.KindBadRequest, "malformed_json", "expected string object key")
				}
				if _, dup := top.keys[key]; dup {
					return errs.New(errs.KindBadRequest, "duplicate_json_key", fmt.Sprintf("duplicate JSON key %q", key))
				}
				top.keys[key] = struct{}{}
				top.expectKey = false
			} else {
				// Scalar value for current key completed; next token inside this object will be a key.
				top.expectKey = true
			}
		}
	}

	if !rootDone || len(stack) != 0 {
		return errs.New(errs.KindBadRequest, "empty_or_truncated_json", "empty or incomplete JSON body")
	}
	return nil
}

// WriteJSON marshals and writes a JSON response with application/json; charset=utf-8.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	payload, err := json.Marshal(v)
	if err != nil {
		http.Error(w, `{"type":"https://joy-connect.invalid/problems/internal","title":"Internal server error","status":500}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

// WriteProblem writes an RFC 9457 application/problem+json response using errs.ToProblem.
func WriteProblem(w http.ResponseWriter, r *http.Request, err error) {
	var rle *auth.RateLimitError
	if errors.As(err, &rle) && rle.RetryAfter > 0 {
		secs := int(rle.RetryAfter.Seconds())
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
	}

	var instance, reqID string
	if r != nil {
		instance = r.URL.Path
		reqID = logging.RequestID(r.Context())
	}
	prob := errs.ToProblem(err, instance, reqID)
	if prob.Status == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	}

	payload, mErr := json.Marshal(prob)
	if mErr != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(prob.Status)
	_, _ = w.Write(payload)
}

func checkJSONContentType(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errs.New(errs.KindUnsupportedMediaType, "unsupported_media_type", "Content-Type header application/json is required")
	}
	mediaType, params, err := mime.ParseMediaType(trimmed)
	if err != nil || mediaType != "application/json" {
		return errs.New(errs.KindUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
	}
	if cs, ok := params["charset"]; ok && !strings.EqualFold(strings.TrimSpace(cs), "utf-8") {
		return errs.New(errs.KindUnsupportedMediaType, "unsupported_charset", "charset must be utf-8")
	}
	return nil
}

func readBoundedBody(body io.ReadCloser, maxBytes int64) ([]byte, error) {
	if body == nil {
		return nil, errs.New(errs.KindBadRequest, "empty_body", "request body is required")
	}
	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, errs.Wrap(errs.KindBadRequest, "read_body_failed", "read request body", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, errs.New(errs.KindPayloadTooLarge, "payload_too_large", fmt.Sprintf("request body exceeds maximum size of %d bytes", maxBytes))
	}
	return data, nil
}
