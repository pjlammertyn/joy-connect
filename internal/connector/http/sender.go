// SPDX-License-Identifier: MPL-2.0

package http

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

// SenderConfig configures outbound HTTP/REST dispatch behavior.
type SenderConfig struct {
	Method            string
	URL               string
	Headers           map[string]string
	ContentType       string
	IdempotencyHeader string
	SuccessCodes      []int
	RetryOnCodes      []int
}

// SendResult captures the outcome and metadata of an outbound HTTP send.
type SendResult struct {
	StatusCode int
	Retryable  bool
	RetryAfter time.Duration
	Body       []byte
	Meta       map[string]string
}

// Sender executes outbound HTTP calls with blob-ref body resolution and retry classification.
type Sender struct {
	client *httpx.Client
	blobs  *blob.Store
	cfg    SenderConfig
}

// NewSender creates an HTTP Sender.
func NewSender(client *httpx.Client, blobs *blob.Store, cfg SenderConfig) *Sender {
	if cfg.Method == "" {
		cfg.Method = http.MethodPost
	}
	return &Sender{client: client, blobs: blobs, cfg: cfg}
}

// Send dispatches body (resolving `${blob:<uri>}` if present) and returns SendResult.
func (s *Sender) Send(ctx context.Context, body []byte, idempotencyKey string) (SendResult, error) {
	if s.client == nil {
		return SendResult{}, errs.New(errs.KindValidation, "httpconn.nil_client", "httpx client is required")
	}
	resolved, err := s.resolveBlobBody(ctx, body)
	if err != nil {
		return SendResult{Retryable: false}, err
	}

	hdrs := make(map[string]string, len(s.cfg.Headers)+2)
	for k, v := range s.cfg.Headers {
		hdrs[k] = v
	}
	if s.cfg.ContentType != "" {
		hdrs["Content-Type"] = s.cfg.ContentType
	}
	if s.cfg.IdempotencyHeader != "" && idempotencyKey != "" {
		hdrs[s.cfg.IdempotencyHeader] = idempotencyKey
	}

	resp, err := s.client.Do(ctx, strings.ToUpper(s.cfg.Method), s.cfg.URL, hdrs, resolved)
	if err != nil {
		retryable := errs.HasKind(err, errs.KindBusy)
		return SendResult{Retryable: retryable}, err
	}

	meta := map[string]string{
		"http_status":      strconv.Itoa(resp.StatusCode),
		"http_duration_ms": strconv.FormatInt(resp.Duration.Milliseconds(), 10),
	}
	if loc := resp.Headers.Get("Location"); loc != "" {
		meta["http_location"] = loc
	}
	if etag := resp.Headers.Get("ETag"); etag != "" {
		meta["http_etag"] = etag
	}

	retryAfter := parseRetryAfter(resp.Headers.Get("Retry-After"))
	if isSuccessStatus(resp.StatusCode, s.cfg.SuccessCodes) {
		return SendResult{
			StatusCode: resp.StatusCode,
			Body:       resp.Body,
			Meta:       meta,
		}, nil
	}
	retryable := isRetryableStatus(resp.StatusCode, s.cfg.RetryOnCodes)
	return SendResult{
		StatusCode: resp.StatusCode,
		Retryable:  retryable,
		RetryAfter: retryAfter,
		Body:       resp.Body,
		Meta:       meta,
	}, errs.New(statusToErrKind(retryable), "httpconn.unexpected_status", fmt.Sprintf("HTTP status %d", resp.StatusCode))
}

func (s *Sender) resolveBlobBody(ctx context.Context, body []byte) ([]byte, error) {
	str := strings.TrimSpace(string(body))
	if !strings.HasPrefix(str, "${blob:") || !strings.HasSuffix(str, "}") {
		return body, nil
	}
	if s.blobs == nil {
		return nil, errs.New(errs.KindInternal, "httpconn.nil_blob_store", "blob reference encountered without blob store")
	}
	rawRef := str[len("${blob:") : len(str)-1]
	ref, err := blob.ParseRef(rawRef)
	if err != nil {
		return nil, err
	}
	rc, err := s.blobs.Open(ctx, ref)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
}

func isSuccessStatus(code int, custom []int) bool {
	if len(custom) > 0 {
		for _, c := range custom {
			if c == code {
				return true
			}
		}
		return false
	}
	return code >= 200 && code < 300
}

func isRetryableStatus(code int, custom []int) bool {
	if len(custom) > 0 {
		for _, c := range custom {
			if c == code {
				return true
			}
		}
		return false
	}
	switch code {
	case 408, 425, 429, 500, 502, 503, 504:
		return true
	default:
		return code >= 500
	}
}

func statusToErrKind(retryable bool) errs.Kind {
	if retryable {
		return errs.KindBusy
	}
	return errs.KindBadRequest
}

func parseRetryAfter(val string) time.Duration {
	v := strings.TrimSpace(val)
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		d := time.Duration(secs) * time.Second
		if d > 5*time.Minute {
			return 5 * time.Minute
		}
		return d
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			if d > 5*time.Minute {
				return 5 * time.Minute
			}
			return d
		}
	}
	return 0
}
