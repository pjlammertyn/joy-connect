// SPDX-License-Identifier: MPL-2.0

package api

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// FormatETag formats a monotonic resource revision as a strong HTTP ETag header value (api.md §2.5).
func FormatETag(revision int) string {
	return fmt.Sprintf(`"%d"`, revision)
}

// CheckIfMatch validates that If-Match is present (else 428) and matches currentETag (else 412).
// Weak ETags (W/...) are rejected on writes per RFC 9110 strong comparison rules.
func CheckIfMatch(r *http.Request, currentETag string) error {
	if r == nil {
		return errs.New(errs.KindPreconditionRequired, "if_match_required", "If-Match header is required")
	}
	raw := strings.TrimSpace(r.Header.Get("If-Match"))
	if raw == "" {
		return errs.New(errs.KindPreconditionRequired, "if_match_required", "If-Match header is required")
	}
	if raw == "*" {
		return nil
	}
	for _, part := range strings.Split(raw, ",") {
		tok := strings.TrimSpace(part)
		if strings.HasPrefix(tok, "W/") || strings.HasPrefix(tok, "w/") {
			continue
		}
		if tok == currentETag {
			return nil
		}
	}
	return errs.New(errs.KindPreconditionFailed, "etag_mismatch", "resource was modified; ETag mismatch")
}
