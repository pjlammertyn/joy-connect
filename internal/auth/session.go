// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
)

const (
	// SessionCookieName is the host-locked session cookie (api.md §3.3).
	SessionCookieName = "__Host-joy-connect_session"

	// AppDesigner and AppViewer identify which BFF application owns the session.
	AppDesigner = "designer"
	AppViewer   = "viewer"

	sessionRandomBytes = 32
)

// Session represents a server-side authenticated GUI session.
type Session struct {
	ID                 string     `json:"id"`
	HandleID           string     `json:"handle_id,omitempty"`
	UserID             string     `json:"user_id"`
	App                string     `json:"app"`
	CSRFToken          string     `json:"-"`
	AuthMethod         string     `json:"auth_method"`
	MFASatisfied       bool       `json:"mfa_satisfied"`
	Restricted         bool       `json:"restricted"`
	MustChangePassword bool       `json:"-"`
	IP                 string     `json:"ip,omitempty"`
	UserAgent          string     `json:"user_agent,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	LastSeenAt         time.Time  `json:"last_seen_at"`
	ExpiresAt          time.Time  `json:"expires_at"`
	StepUpAt           *time.Time `json:"step_up_at,omitempty"`
}

// BuildSessionCookie builds the normative __Host-joy-connect_session Set-Cookie value.
func BuildSessionCookie(sessionID string, maxAge time.Duration) *http.Cookie {
	secs := int(maxAge.Seconds())
	if secs < 0 {
		secs = 0
	}
	return &http.Cookie{
		Name:     SessionCookieName,
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   secs,
	}
}

// ClearSessionCookie builds an immediately expiring cookie to clear the session in browsers.
func ClearSessionCookie() *http.Cookie {
	return &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	}
}

// ValidateCSRF checks X-CSRF-Token and same-origin Origin / Sec-Fetch-Site headers for cookie-auth unsafe requests.
func ValidateCSRF(r *http.Request, sess Session, allowedOrigins []string) error {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return nil
	}

	gotToken := r.Header.Get("X-CSRF-Token")
	if gotToken == "" || !secrets.Equal([]byte(gotToken), []byte(sess.CSRFToken)) {
		return errs.New(errs.KindForbidden, "csrf_failed", "missing or invalid X-CSRF-Token")
	}

	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			return errs.New(errs.KindForbidden, "csrf_cross_site", "cross-site request rejected")
		}
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if !originAllowed(origin, r, allowedOrigins) {
			return errs.New(errs.KindForbidden, "csrf_origin_mismatch", "request origin does not match target host")
		}
	}
	return nil
}

func originAllowed(origin string, r *http.Request, allowedOrigins []string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	for _, allowed := range allowedOrigins {
		if strings.EqualFold(strings.TrimSpace(allowed), origin) {
			return true
		}
	}
	return r.Host != "" && strings.EqualFold(u.Host, r.Host)
}

func generateRandomToken(src rnd.Source) (string, error) {
	if src == nil {
		src = rnd.Crypto()
	}
	b, err := src.Bytes(sessionRandomBytes)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func validApp(app string) bool {
	return app == AppDesigner || app == AppViewer
}
