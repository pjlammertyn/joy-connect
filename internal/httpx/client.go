// SPDX-License-Identifier: MPL-2.0

package httpx

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/telemetry"
)

const (
	defaultTimeout            = 30 * time.Second
	defaultMaxRedirects       = 5
	defaultMaxResponseBytes   = 16 << 20 // 16 MiB
	defaultMaxDecompressRatio = 100
)

var sensitiveHeaders = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
	"x-api-key":           {},
}

// ClientOptions configures a hardened pooled HTTP client.
type ClientOptions struct {
	Egress             EgressPolicy
	Auth               AuthConfig
	TLS                *tls.Config
	Timeout            time.Duration
	MaxRedirects       int
	MaxResponseBytes   int64
	MaxDecompressRatio int64
	Transport          http.RoundTripper
	Clock              clock.Clock
	UseEnvProxy        bool // explicitly opt in to http.ProxyFromEnvironment
}

// Response captures an HTTP status, redacted headers, and bounded decoded body.
type Response struct {
	StatusCode      int
	Headers         http.Header
	RedactedHeaders map[string]string
	Body            []byte
	Duration        time.Duration
}

// Client executes outbound HTTP requests with egress SSRF checks, auth refresh, redirect validation, and gzip limits.
type Client struct {
	opts      ClientOptions
	http      *http.Client
	auth      *Authenticator
	clk       clock.Clock
	maxResp   int64
	maxRatio  int64
	maxRedirs int
}

// NewClient creates a hardened HTTP Client.
func NewClient(opts ClientOptions) *Client {
	clk := opts.Clock
	if clk == nil {
		clk = clock.Real()
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	maxRedirs := opts.MaxRedirects
	if maxRedirs == 0 {
		maxRedirs = defaultMaxRedirects
	}
	maxResp := opts.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = defaultMaxResponseBytes
	}
	maxRatio := opts.MaxDecompressRatio
	if maxRatio <= 0 {
		maxRatio = defaultMaxDecompressRatio
	}

	tr := opts.Transport
	if tr == nil {
		var tlsCfg *tls.Config
		if opts.TLS != nil {
			tlsCfg = opts.TLS.Clone()
		} else {
			tlsCfg = &tls.Config{}
		}
		if tlsCfg.MinVersion == 0 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
		var proxyFn func(*http.Request) (*url.URL, error)
		if opts.UseEnvProxy {
			proxyFn = http.ProxyFromEnvironment
		}
		tr = &http.Transport{
			Proxy:                 proxyFn,
			DialContext:           opts.Egress.DialContext,
			TLSClientConfig:       tlsCfg,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			DisableCompression:    true, // read & cap compressed vs decompressed explicitly
		}
	}

	hc := &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
	authHeaderName := strings.TrimSpace(opts.Auth.Name)
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if maxRedirs < 0 || len(via) >= maxRedirs {
			return errs.New(errs.KindValidation, "httpx.too_many_redirects", fmt.Sprintf("exceeded max redirects (%d)", maxRedirs))
		}
		if _, err := opts.Egress.ValidateURL(req.URL.String()); err != nil {
			return err
		}
		stripRedirectCredentials(req, via, authHeaderName)
		return nil
	}

	authCfg := opts.Auth
	if authCfg.Clock == nil {
		authCfg.Clock = clk
	}
	if authCfg.HTTPClient == nil {
		authCfg.HTTPClient = hc
	}

	return &Client{
		opts:      opts,
		http:      hc,
		auth:      NewAuthenticator(authCfg),
		clk:       clk,
		maxResp:   maxResp,
		maxRatio:  maxRatio,
		maxRedirs: maxRedirs,
	}
}

// HTTPClient exposes the underlying configured *http.Client.
func (c *Client) HTTPClient() *http.Client { return c.http }

// CloneUnauthenticated returns a Client clone preserving EgressPolicy, TLS, transport,
// timeouts, and size limits, but configured with AuthNone so credentials are never sent.
func (c *Client) CloneUnauthenticated() *Client {
	if c == nil {
		return nil
	}
	opts := c.opts
	opts.Auth = AuthConfig{Type: AuthNone, Clock: c.clk}
	return &Client{
		opts:      opts,
		http:      c.http,
		auth:      NewAuthenticator(opts.Auth),
		clk:       c.clk,
		maxResp:   c.maxResp,
		maxRatio:  c.maxRatio,
		maxRedirs: c.maxRedirs,
	}
}

func stripRedirectCredentials(req *http.Request, via []*http.Request, extraHeaderName string) {
	if req == nil || req.URL == nil || len(via) == 0 {
		return
	}
	strip := false
	reqScheme := strings.ToLower(req.URL.Scheme)
	reqHost := strings.ToLower(strings.TrimSuffix(req.URL.Hostname(), "."))
	reqPort, reqPortErr := effectivePort(req.URL, reqScheme)
	for _, prev := range via {
		if prev == nil || prev.URL == nil {
			continue
		}
		prevScheme := strings.ToLower(prev.URL.Scheme)
		prevHost := strings.ToLower(strings.TrimSuffix(prev.URL.Hostname(), "."))
		prevPort, prevPortErr := effectivePort(prev.URL, prevScheme)
		if !strings.EqualFold(prevHost, reqHost) || prevPortErr != nil || reqPortErr != nil || prevPort != reqPort {
			strip = true
			break
		}
		if prevScheme == "https" && reqScheme != "https" {
			strip = true
			break
		}
	}
	if !strip {
		return
	}
	req.Header.Del("Authorization")
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Cookie")
	req.Header.Del("X-Api-Key")
	if extraHeaderName != "" {
		req.Header.Del(extraHeaderName)
	}
}

// Do executes method against rawURL with optional headers and body, applying egress/auth/decompression guards.
func (c *Client) Do(ctx context.Context, method, rawURL string, headers map[string]string, body []byte) (*Response, error) {
	if _, err := c.opts.Egress.ValidateURL(rawURL); err != nil {
		return nil, err
	}
	for k, v := range headers {
		if strings.ContainsAny(k, "\r\n") || strings.ContainsAny(v, "\r\n") {
			return nil, errs.New(errs.KindValidation, "httpx.header_injection", fmt.Sprintf("header %q contains CR/LF", k))
		}
	}

	start := c.clk.Now()
	resp, err := c.doOnce(ctx, method, rawURL, headers, body, false)
	if err == nil && resp.StatusCode == http.StatusUnauthorized && c.auth.SupportsRefresh() {
		resp, err = c.doOnce(ctx, method, rawURL, headers, body, true)
	}
	if err != nil {
		return nil, err
	}
	resp.Duration = c.clk.Since(start)
	return resp, nil
}

func (c *Client) doOnce(ctx context.Context, method, rawURL string, headers map[string]string, body []byte, forceRefresh bool) (*Response, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return nil, errs.Wrap(errs.KindValidation, "httpx.bad_request", "construct HTTP request", err)
	}
	for k, v := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "host" || lk == "content-length" || lk == "transfer-encoding" || lk == "connection" {
			continue
		}
		req.Header.Set(k, v)
	}
	if req.Header.Get("Accept-Encoding") == "" {
		req.Header.Set("Accept-Encoding", "gzip")
	}
	telemetry.InjectHTTP(ctx, req.Header)
	if err := c.auth.Apply(ctx, req, body, forceRefresh); err != nil {
		return nil, err
	}

	res, err := c.http.Do(req)
	if err != nil {
		if errs.HasKind(err, errs.KindForbidden) || errs.HasKind(err, errs.KindValidation) || errs.HasKind(err, errs.KindUnauthenticated) {
			return nil, err
		}
		return nil, errs.Wrap(errs.KindBusy, "httpx.request_failed", "HTTP request failed", err)
	}
	defer func() { _ = res.Body.Close() }()

	rawBody, err := readBoundedBody(res.Body, res.Header.Get("Content-Encoding"), c.maxResp, c.maxRatio)
	if err != nil {
		return nil, err
	}
	return &Response{
		StatusCode:      res.StatusCode,
		Headers:         res.Header.Clone(),
		RedactedHeaders: RedactHeaders(res.Header, nil),
		Body:            rawBody,
	}, nil
}

func readBoundedBody(r io.Reader, contentEncoding string, maxResp, maxRatio int64) ([]byte, error) {
	rawCompressed, err := io.ReadAll(io.LimitReader(r, maxResp+1))
	if err != nil {
		return nil, errs.Wrap(errs.KindBusy, "httpx.read_body_failed", "read HTTP response body", err)
	}
	if int64(len(rawCompressed)) > maxResp {
		return nil, errs.New(errs.KindPayloadTooLarge, "httpx.response_too_large", fmt.Sprintf("response exceeds max_response_bytes (%d)", maxResp))
	}
	if !strings.Contains(strings.ToLower(contentEncoding), "gzip") {
		return rawCompressed, nil
	}

	gz, err := gzip.NewReader(bytes.NewReader(rawCompressed))
	if err != nil {
		return nil, errs.Wrap(errs.KindValidation, "httpx.bad_gzip", "open gzip response stream", err)
	}
	defer func() { _ = gz.Close() }()

	capLimit := maxResp
	if maxRatio > 0 && len(rawCompressed) > 0 {
		ratioCap := int64(len(rawCompressed))*maxRatio + 4096
		if ratioCap < capLimit {
			capLimit = ratioCap
		}
	}
	plain, err := io.ReadAll(io.LimitReader(gz, capLimit+1))
	if err != nil {
		return nil, errs.Wrap(errs.KindValidation, "httpx.bad_gzip", "decompress gzip body", err)
	}
	if int64(len(plain)) > capLimit {
		return nil, errs.New(errs.KindPayloadTooLarge, "httpx.gzip_bomb", fmt.Sprintf("gzip response exceeds expansion/size cap (%d bytes)", capLimit))
	}
	return plain, nil
}

// RedactHeaders returns a single-value map masking sensitive header values.
func RedactHeaders(h http.Header, extra []string) map[string]string {
	out := make(map[string]string, len(h))
	extraMap := make(map[string]struct{}, len(extra))
	for _, k := range extra {
		extraMap[strings.ToLower(strings.TrimSpace(k))] = struct{}{}
	}
	for k, vals := range h {
		lk := strings.ToLower(k)
		if _, ok := sensitiveHeaders[lk]; ok {
			out[k] = "[REDACTED]"
			continue
		}
		if _, ok := extraMap[lk]; ok {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = strings.Join(vals, ", ")
	}
	return out
}
