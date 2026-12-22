// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
)

const (
	// TokenPrefix starts every Joy Connect API token (api.md §3.4).
	TokenPrefix = "lmn_"
	// TokenIDLen is the lowercase base32 token identifier length.
	TokenIDLen = 12
	// TokenSecretBytes is the raw random secret byte length (256-bit -> 43 base64url chars).
	TokenSecretBytes = 32
	// TokenSecretEncodedLen is the unpadded base64url length of a 32-byte secret.
	TokenSecretEncodedLen = 43
)

var tokenIDEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// APIToken describes persisted API token metadata (secret hash never exposed).
type APIToken struct {
	ID         string       `json:"id"`
	UserID     string       `json:"user_id"`
	Name       string       `json:"name"`
	Scopes     []authz.Perm `json:"scopes"`
	IPAllow    []string     `json:"ip_allow,omitempty"`
	ExpiresAt  *time.Time   `json:"expires_at,omitempty"`
	LastUsedAt *time.Time   `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time   `json:"revoked_at,omitempty"`
	CreatedAt  time.Time    `json:"created_at"`
	CreatedBy  string       `json:"created_by,omitempty"`
}

// CreateTokenInput requests creation of a new scoped API token.
type CreateTokenInput struct {
	UserID    string
	Name      string
	Scopes    []authz.Perm
	IPAllow   []string
	TTLDays   int // 0 => default_days; -1 => never (requires NeverOK: true)
	NeverOK   bool
	CreatedBy string
}

// CreateTokenResult returns metadata alongside the one-time plaintext token.
type CreateTokenResult struct {
	Token     APIToken `json:"token"`
	Plaintext string   `json:"token_value"`
}

func generateAPITokenMaterial(src rnd.Source) (id string, secret []byte, plaintext string, secretHash []byte, err error) {
	if src == nil {
		src = rnd.Crypto()
	}
	idBytes, err := src.Bytes(8)
	if err != nil {
		return "", nil, "", nil, errs.Wrap(errs.KindInternal, "token_id_rng_failed", "generate token id", err)
	}
	id = tokenIDEncoding.EncodeToString(idBytes)[:TokenIDLen]

	secret, err = src.Bytes(TokenSecretBytes)
	if err != nil {
		return "", nil, "", nil, errs.Wrap(errs.KindInternal, "token_secret_rng_failed", "generate token secret", err)
	}
	encodedSecret := base64.RawURLEncoding.EncodeToString(secret)
	plaintext = TokenPrefix + id + "_" + encodedSecret
	sum := sha256.Sum256(secret)
	return id, secret, plaintext, sum[:], nil
}

// ParseAPIToken validates and extracts (id, rawSecretBytes) from lmn_<12 base32>_<43 base64url>.
func ParseAPIToken(raw string) (string, []byte, error) {
	if !strings.HasPrefix(raw, TokenPrefix) {
		return "", nil, errs.New(errs.KindUnauthenticated, "invalid_token", "invalid bearer token format")
	}
	rest := strings.TrimPrefix(raw, TokenPrefix)
	id, secEnc, ok := strings.Cut(rest, "_")
	if !ok {
		return "", nil, errs.New(errs.KindUnauthenticated, "invalid_token", "invalid bearer token structure")
	}
	if len(id) != TokenIDLen || !isLowerBase32(id) {
		return "", nil, errs.New(errs.KindUnauthenticated, "invalid_token", "invalid bearer token id")
	}
	if len(secEnc) != TokenSecretEncodedLen {
		return "", nil, errs.New(errs.KindUnauthenticated, "invalid_token", "invalid bearer token secret length")
	}
	secret, err := base64.RawURLEncoding.DecodeString(secEnc)
	if err != nil || len(secret) != TokenSecretBytes {
		return "", nil, errs.New(errs.KindUnauthenticated, "invalid_token", "invalid bearer token secret encoding")
	}
	return id, secret, nil
}

// ParseBearerHeader parses an Authorization: Bearer lmn_... header.
func ParseBearerHeader(header string) (string, []byte, error) {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return "", nil, errs.New(errs.KindUnauthenticated, "missing_token", "missing bearer authorization header")
	}
	scheme, creds, ok := strings.Cut(trimmed, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", nil, errs.New(errs.KindUnauthenticated, "invalid_token", "authorization header must use Bearer scheme")
	}
	creds = strings.TrimSpace(creds)
	if strings.ContainsAny(creds, " \t\r\n") {
		return "", nil, errs.New(errs.KindUnauthenticated, "invalid_token", "bearer token contains invalid whitespace")
	}
	return ParseAPIToken(creds)
}

// ValidateTokenScopes ensures token scopes are non-empty, valid permissions, and exclude GUI scopes (api.md §3.4).
func ValidateTokenScopes(scopes []authz.Perm) error {
	if len(scopes) == 0 {
		return errs.Validation("api token requires at least one scope", errs.FieldError{
			Pointer: "/scopes",
			Code:    "required",
			Message: "at least one scope must be provided",
		})
	}
	seen := make(map[authz.Perm]struct{}, len(scopes))
	for _, s := range scopes {
		if !authz.IsValidPerm(s) {
			return errs.Validation("invalid token scope", errs.FieldError{
				Pointer: "/scopes",
				Code:    "invalid_scope",
				Message: fmt.Sprintf("unknown permission %q", s),
			})
		}
		if authz.IsForbiddenTokenScope(s) {
			return errs.Validation("forbidden token scope", errs.FieldError{
				Pointer: "/scopes",
				Code:    "forbidden_scope",
				Message: fmt.Sprintf("permission %q is forbidden on API tokens", s),
			})
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
	}
	return nil
}

// ValidateCIDRs validates optional CIDR / IP allow-list entries.
func ValidateCIDRs(entries []string) error {
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			return errs.Validation("empty ip_allow entry", errs.FieldError{
				Pointer: "/ip_allow",
				Code:    "invalid_cidr",
				Message: "ip_allow entries must not be empty",
			})
		}
		if strings.Contains(s, "/") {
			if _, err := netip.ParsePrefix(s); err != nil {
				return errs.Validation("invalid ip_allow CIDR", errs.FieldError{
					Pointer: "/ip_allow",
					Code:    "invalid_cidr",
					Message: fmt.Sprintf("invalid CIDR %q", s),
				})
			}
			continue
		}
		if _, err := netip.ParseAddr(s); err != nil {
			return errs.Validation("invalid ip_allow address", errs.FieldError{
				Pointer: "/ip_allow",
				Code:    "invalid_cidr",
				Message: fmt.Sprintf("invalid IP address %q", s),
			})
		}
	}
	return nil
}

// CheckIPAllowList reports whether remoteIP matches cidrs (empty cidrs allows all).
func CheckIPAllowList(remoteIP string, cidrs []string) bool {
	if len(cidrs) == 0 {
		return true
	}
	addr, ok := parseRemoteAddr(remoteIP)
	if !ok {
		return false
	}
	for _, entry := range cidrs {
		s := strings.TrimSpace(entry)
		if strings.Contains(s, "/") {
			if pfx, err := netip.ParsePrefix(s); err == nil && pfx.Contains(addr) {
				return true
			}
		} else if allowed, err := netip.ParseAddr(s); err == nil && allowed.Compare(addr) == 0 {
			return true
		}
	}
	return false
}

func parseRemoteAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isLowerBase32(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLetter := c >= 'a' && c <= 'z'
		isDigit := c >= '2' && c <= '7'
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}
