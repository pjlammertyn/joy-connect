// SPDX-License-Identifier: MPL-2.0

package http

import (
	"context"
	"net/http"
	"net/url"
	"sync"

	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

// PollerConfig configures HTTP polling with ETag, Last-Modified, and cursor persistence.
type PollerConfig struct {
	URL         string
	CursorParam string
	NextCursor  func(body []byte, headers http.Header) string
}

// Poller performs conditional GET requests tracking ETag / Last-Modified / cursor state.
type Poller struct {
	client *httpx.Client
	cfg    PollerConfig

	mu           sync.Mutex
	etag         string
	lastModified string
	cursor       string
}

// NewPoller constructs an HTTP Poller.
func NewPoller(client *httpx.Client, cfg PollerConfig) *Poller {
	return &Poller{client: client, cfg: cfg}
}

// Cursor returns the last recorded pagination cursor.
func (p *Poller) Cursor() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cursor
}

// PollOnce runs one poll cycle and returns (changed, body, headers, err).
func (p *Poller) PollOnce(ctx context.Context) (bool, []byte, http.Header, error) {
	p.mu.Lock()
	targetURL := p.cfg.URL
	if p.cfg.CursorParam != "" && p.cursor != "" {
		if u, err := url.Parse(targetURL); err == nil {
			q := u.Query()
			q.Set(p.cfg.CursorParam, p.cursor)
			u.RawQuery = q.Encode()
			targetURL = u.String()
		}
	}
	hdrs := map[string]string{}
	if p.etag != "" {
		hdrs["If-None-Match"] = p.etag
	}
	if p.lastModified != "" {
		hdrs["If-Modified-Since"] = p.lastModified
	}
	p.mu.Unlock()

	resp, err := p.client.Do(ctx, http.MethodGet, targetURL, hdrs, nil)
	if err != nil {
		return false, nil, nil, err
	}
	if resp.StatusCode == http.StatusNotModified {
		return false, nil, resp.Headers, nil
	}

	p.mu.Lock()
	if et := resp.Headers.Get("ETag"); et != "" {
		p.etag = et
	}
	if lm := resp.Headers.Get("Last-Modified"); lm != "" {
		p.lastModified = lm
	}
	if p.cfg.NextCursor != nil {
		if nc := p.cfg.NextCursor(resp.Body, resp.Headers); nc != "" {
			p.cursor = nc
		}
	}
	p.mu.Unlock()

	return true, resp.Body, resp.Headers, nil
}
