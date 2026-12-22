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

	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

// InboundFunc processes a validated webhook/HTTP listener request.
type InboundFunc func(ctx context.Context, body []byte, meta map[string]string) (status int, respBody []byte, respContentType string, err error)

// ListenerConfig configures HTTP webhook ingestion validation.
type ListenerConfig struct {
	AllowedMethods []string
	AuthType       httpx.AuthType // none | bearer | basic | hmac
	Token          string
	Username       string
	Password       string
	HMACHeader     string
	HMACSecret     string
	MaxBodyBytes   int64
}

// Listener handles inbound HTTP requests with auth, size caps, and redacted metadata.
type Listener struct {
	cfg     ListenerConfig
	handler InboundFunc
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
	return &Listener{cfg: cfg, handler: handler}
}

// ServeHTTP validates method, auth, body size, then invokes handler.
func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !slices.Contains(l.cfg.AllowedMethods, r.Method) {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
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

	if !l.authenticate(r, rawBody) {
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
		http.Error(w, herr.Error(), http.StatusBadGateway)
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
		authz := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if !strings.HasPrefix(authz, prefix) {
			return false
		}
		tok := strings.TrimPrefix(authz, prefix)
		return subtle.ConstantTimeCompare([]byte(tok), []byte(l.cfg.Token)) == 1
	case httpx.AuthBasic:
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
		return httpx.VerifyHMACWebhook([]byte(l.cfg.HMACSecret), r.Header.Get(l.cfg.HMACHeader), body)
	default:
		return false
	}
}
