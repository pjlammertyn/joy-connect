// SPDX-License-Identifier: MPL-2.0

package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// CursorSigner signs and verifies opaque pagination cursors bound to endpoint + filter hash (api.md §2.4).
type CursorSigner struct {
	key []byte
}

type cursorEnvelope struct {
	Endpoint   string          `json:"e"`
	FilterHash string          `json:"f"`
	Payload    json.RawMessage `json:"p"`
}

// NewCursorSigner constructs a CursorSigner with at least a 16-byte HMAC key.
func NewCursorSigner(key []byte) (*CursorSigner, error) {
	if len(key) < 16 {
		return nil, errs.New(errs.KindValidation, "invalid_cursor_key", "cursor signing key must be at least 16 bytes")
	}
	cp := make([]byte, len(key))
	copy(cp, key)
	return &CursorSigner{key: cp}, nil
}

// FilterHash computes a canonical SHA-256 hex digest over sorted query filter key-value pairs.
func FilterHash(params map[string]string) string {
	if len(params) == 0 {
		return ""
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte{'='})
		h.Write([]byte(params[k]))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Encode serializes payload with endpoint and filterHash binding and signs it with HMAC-SHA256.
func (s *CursorSigner) Encode(endpoint, filterHash string, payload any) (string, error) {
	if s == nil {
		return "", errs.New(errs.KindInternal, "nil_cursor_signer", "cursor signer is nil")
	}
	pBytes, err := json.Marshal(payload)
	if err != nil {
		return "", errs.Wrap(errs.KindInternal, "cursor_encode_failed", "marshal cursor payload", err)
	}
	envBytes, err := json.Marshal(cursorEnvelope{
		Endpoint:   endpoint,
		FilterHash: filterHash,
		Payload:    pBytes,
	})
	if err != nil {
		return "", errs.Wrap(errs.KindInternal, "cursor_encode_failed", "marshal cursor envelope", err)
	}

	mac := hmac.New(sha256.New, s.key)
	mac.Write(envBytes)
	sig := mac.Sum(nil)

	return base64.RawURLEncoding.EncodeToString(envBytes) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Decode verifies the HMAC signature and endpoint/filterHash binding, unmarshaling the payload into dst.
func (s *CursorSigner) Decode(cursor, endpoint, filterHash string, dst any) error {
	if s == nil {
		return errs.New(errs.KindInternal, "nil_cursor_signer", "cursor signer is nil")
	}
	bodyEnc, sigEnc, ok := strings.Cut(cursor, ".")
	if !ok || bodyEnc == "" || sigEnc == "" || strings.Contains(sigEnc, ".") {
		return errs.New(errs.KindBadRequest, "invalid_cursor", "invalid pagination cursor")
	}
	envBytes, err := base64.RawURLEncoding.DecodeString(bodyEnc)
	if err != nil {
		return errs.New(errs.KindBadRequest, "invalid_cursor", "invalid pagination cursor encoding")
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(sigEnc)
	if err != nil {
		return errs.New(errs.KindBadRequest, "invalid_cursor", "invalid pagination cursor signature")
	}

	mac := hmac.New(sha256.New, s.key)
	mac.Write(envBytes)
	wantSig := mac.Sum(nil)
	if !hmac.Equal(gotSig, wantSig) {
		return errs.New(errs.KindBadRequest, "invalid_cursor", "pagination cursor signature mismatch")
	}

	var env cursorEnvelope
	if err := json.Unmarshal(envBytes, &env); err != nil {
		return errs.New(errs.KindBadRequest, "invalid_cursor", "corrupt pagination cursor")
	}
	if env.Endpoint != endpoint || env.FilterHash != filterHash {
		return errs.New(errs.KindBadRequest, "invalid_cursor", "pagination cursor does not match endpoint or filters")
	}
	if err := json.Unmarshal(env.Payload, dst); err != nil {
		return errs.New(errs.KindBadRequest, "invalid_cursor", "invalid pagination cursor payload")
	}
	return nil
}
