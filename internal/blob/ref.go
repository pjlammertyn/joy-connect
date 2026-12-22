// SPDX-License-Identifier: MPL-2.0

package blob

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

const refSchemePrefix = "joy-connect-blob:sha256/"

// Ref identifies a content-addressed blob stored in the attachment store.
type Ref struct {
	SHA256 [32]byte
	Size   int64
	Type   string
}

// Hex returns the lowercase 64-character SHA-256 digest.
func (r Ref) Hex() string {
	return hex.EncodeToString(r.SHA256[:])
}

// String formats r as joy-connect-blob:sha256/<hex>?size=<n>&type=<mime>.
func (r Ref) String() string {
	var b strings.Builder
	b.Grow(len(refSchemePrefix) + 64 + 48)
	b.WriteString(refSchemePrefix)
	b.WriteString(r.Hex())

	q := url.Values{}
	if r.Size > 0 {
		q.Set("size", strconv.FormatInt(r.Size, 10))
	}
	if r.Type != "" {
		q.Set("type", r.Type)
	}
	if enc := q.Encode(); enc != "" {
		b.WriteByte('?')
		b.WriteString(enc)
	}
	return b.String()
}

// Equal returns true if both refs have the same SHA-256 digest.
func (r Ref) Equal(other Ref) bool {
	return r.SHA256 == other.SHA256
}

// ParseRef parses a joy-connect-blob URI string into a Ref.
func ParseRef(s string) (Ref, error) {
	if !strings.HasPrefix(s, refSchemePrefix) {
		return Ref{}, errs.New(errs.KindValidation, "blob.invalid_ref", "blob ref must start with "+refSchemePrefix)
	}
	rest := strings.TrimPrefix(s, refSchemePrefix)
	hexPart := rest
	rawQuery := ""
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		hexPart = rest[:idx]
		rawQuery = rest[idx+1:]
	}
	if len(hexPart) != 64 {
		return Ref{}, errs.New(errs.KindValidation, "blob.invalid_hash", fmt.Sprintf("expected 64 hex chars, got %d", len(hexPart)))
	}
	rawHash, err := hex.DecodeString(strings.ToLower(hexPart))
	if err != nil || len(rawHash) != 32 {
		return Ref{}, errs.Wrap(errs.KindValidation, "blob.invalid_hash", "invalid sha256 hex digest", err)
	}
	var ref Ref
	copy(ref.SHA256[:], rawHash)

	if rawQuery != "" {
		q, err := url.ParseQuery(rawQuery)
		if err != nil {
			return Ref{}, errs.Wrap(errs.KindValidation, "blob.invalid_ref", "invalid query parameters on blob ref", err)
		}
		if sv := q.Get("size"); sv != "" {
			sz, err := strconv.ParseInt(sv, 10, 64)
			if err != nil || sz < 0 {
				return Ref{}, errs.New(errs.KindValidation, "blob.invalid_ref", "invalid size parameter on blob ref")
			}
			ref.Size = sz
		}
		ref.Type = q.Get("type")
	}
	return ref, nil
}
