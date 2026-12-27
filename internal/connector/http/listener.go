// SPDX-License-Identifier: MPL-2.0

// Package httpconn implements HTTP webhook listeners, HTTP/REST senders, pollers, SOAP, GraphQL, and unary gRPC connectors.
package http

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

const (
	defaultHMACMaxSkew = 5 * time.Minute
	maxSeenHMACSigs    = 10_000
)

// InboundFunc processes a validated webhook/HTTP listener request.
type InboundFunc func(ctx context.Context, body []byte, meta map[string]string) (status int, respBody []byte, respContentType string, err error)

// ListenerConfig configures HTTP webhook ingestion validation.
type ListenerConfig struct {
	AllowedMethods       []string
	AuthType             httpx.AuthType // none | bearer | basic | hmac
	Token                string
	Username             string
	Password             string
	HMACHeader           string
	HMACSecret           string
	HMACTimestampHeader  string        // optional timestamp header (e.g. X-Timestamp) for replay protection
	HMACMaxSkew          time.Duration // max allowed timestamp skew (default 5m)
	RequireHMACTimestamp bool          // fail closed if timestamp header is absent/invalid
	MaxBodyBytes         int64
	Clock                clock.Clock
}

// Listener handles inbound HTTP requests with auth, size caps, and redacted metadata.
type Listener struct {
	cfg      ListenerConfig
	handler  InboundFunc
	clk      clock.Clock
	mu       sync.Mutex
	seenSigs map[string]time.Time
}

// NewListener creates an HTTP webhook Listener.
func NewListener(cfg ListenerConfig, handler InboundFunc) *Listener {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 16 << 20
	}
	if len(cfg.AllowedMethods) == 0 {
		cfg.AllowedMethods = []string{http.MethodPost}
	}
	if cfg.HMACHeader == "" {
		cfg.HMACHeader = "X-Signature-256"
	}
	if cfg.HMACMaxSkew <= 0 {
		cfg.HMACMaxSkew = defaultHMACMaxSkew
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.Real()
	}
	return &Listener{
		cfg:      cfg,
		handler:  handler,
		clk:      clk,
		seenSigs: make(map[string]time.Time),
	}
}

// ServeHTTP validates method, auth, body size, then invokes handler.
func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !slices.Contains(l.cfg.AllowedMethods, r.Method) {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Authenticate header-based schemes before buffering r.Body.
	if l.cfg.AuthType != httpx.AuthHMAC {
		if !l.authenticate(r, nil) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, l.cfg.MaxBodyBytes+1))
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	if int64(len(rawBody)) > l.cfg.MaxBodyBytes {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}

	if l.cfg.AuthType == httpx.AuthHMAC && !l.authenticate(r, rawBody) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	meta := map[string]string{
		"http_method":       r.Method,
		"http_path":         r.URL.Path,
		"http_query":        r.URL.RawQuery,
		"http_content_type": r.Header.Get("Content-Type"),
		"http_remote_addr":  r.RemoteAddr,
	}
	for k, v := range httpx.RedactHeaders(r.Header, nil) {
		meta["http_header_"+strings.ToLower(k)] = v
	}

	if l.handler == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	code, respBody, ct, herr := l.handler(r.Context(), rawBody, meta)
	if herr != nil {
		http.Error(w, "upstream processing error", http.StatusBadGateway)
		return
	}
	if code == 0 {
		code = http.StatusOK
	}
	if ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(code)
	if len(respBody) > 0 {
		_, _ = w.Write(respBody)
	}
}

func (l *Listener) authenticate(r *http.Request, body []byte) bool {
	switch l.cfg.AuthType {
	case "", httpx.AuthNone:
		return true
	case httpx.AuthBearer:
		if l.cfg.Token == "" {
			return false
		}
		authz := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(authz, prefix) {
			return false
		}
		tok := strings.TrimPrefix(authz, prefix)
		return subtle.ConstantTimeCompare([]byte(tok), []byte(l.cfg.Token)) == 1
	case httpx.AuthBasic:
		if l.cfg.Username == "" || l.cfg.Password == "" {
			return false
		}
		authz := r.Header.Get("Authorization")
		const prefix = "Basic "
		if !strings.HasPrefix(authz, prefix) {
			return false
		}
		dec, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(authz, prefix))
		if err != nil {
			return false
		}
		expected := l.cfg.Username + ":" + l.cfg.Password
		return subtle.ConstantTimeCompare(dec, []byte(expected)) == 1
	case httpx.AuthHMAC:
		sig := r.Header.Get(l.cfg.HMACHeader)
		if l.cfg.HMACTimestampHeader != "" || l.cfg.RequireHMACTimestamp {
			tsHdr := l.cfg.HMACTimestampHeader
			if tsHdr == "" {
				tsHdr = "X-Timestamp"
			}
			tsVal := r.Header.Get(tsHdr)
			now := l.clk.Now().UTC()
			maxSkew := l.cfg.HMACMaxSkew
			if maxSkew <= 0 {
				maxSkew = defaultHMACMaxSkew
			}
			if !httpx.VerifyHMACWebhookWithTimestamp([]byte(l.cfg.HMACSecret), sig, tsVal, body, now, maxSkew) {
				return false
			}
			return l.recordReplayKey(strings.TrimSpace(tsVal)+"\x00"+strings.ToLower(strings.TrimSpace(sig)), now, maxSkew*2)
		}
		return httpx.VerifyHMACWebhook([]byte(l.cfg.HMACSecret), sig, body)
	default:
		return false
	}
}

func (l *Listener) recordReplayKey(key string, now time.Time, ttl time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seenSigs == nil {
		l.seenSigs = make(map[string]time.Time)
	}
	for k, exp := range l.seenSigs {
		if !now.Before(exp) {
			delete(l.seenSigs, k)
		}
	}
	if exp, exists := l.seenSigs[key]; exists && now.Before(exp) {
		return false
	}
	if len(l.seenSigs) >= maxSeenHMACSigs {
		return false
	}
	l.seenSigs[key] = now.Add(ttl)
	return true
}
