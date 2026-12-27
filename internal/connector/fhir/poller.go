// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

// PollerConfig configures FHIR _lastUpdated incremental polling + Bundle link[next] pagination.
type PollerConfig struct {
	BaseURL      string
	ResourceType string // e.g. "Patient" or "Observation"
	Count        int
	MaxPages     int
}

// Poller fetches updated FHIR resources incrementally using _lastUpdated and rel="next" links.
type Poller struct {
	client      *httpx.Client
	cfg         PollerConfig
	mu          sync.Mutex
	lastUpdated string
}

// NewPoller constructs a FHIR Poller.
func NewPoller(client *httpx.Client, cfg PollerConfig) *Poller {
	if cfg.MaxPages <= 0 {
		cfg.MaxPages = 10
	}
	return &Poller{client: client, cfg: cfg}
}

// LastUpdated returns the persisted high-water _lastUpdated cursor.
func (p *Poller) LastUpdated() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastUpdated
}

// PollOnce retrieves up to MaxPages searchset Bundles starting from the stored _lastUpdated watermark.
func (p *Poller) PollOnce(ctx context.Context) ([]json.RawMessage, error) {
	if p.client == nil {
		return nil, errs.New(errs.KindValidation, "fhirconn.nil_client", "httpx client required")
	}

	u, err := url.Parse(strings.TrimRight(p.cfg.BaseURL, "/") + "/" + strings.TrimLeft(p.cfg.ResourceType, "/"))
	if err != nil {
		return nil, err
	}
	q := u.Query()
	p.mu.Lock()
	since := p.lastUpdated
	p.mu.Unlock()
	if since != "" {
		q.Set("_lastUpdated", "gt"+since)
	}
	if p.cfg.Count > 0 {
		q.Set("_count", strconv.Itoa(p.cfg.Count))
	}
	u.RawQuery = q.Encode()

	nextURL := u.String()
	var resources []json.RawMessage
	var newest string

	for page := 0; page < p.cfg.MaxPages && nextURL != ""; page++ {
		resp, err := p.client.Do(ctx, http.MethodGet, nextURL, map[string]string{"Accept": "application/fhir+json"}, nil)
		if err != nil {
			return resources, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return resources, errs.New(errs.KindBusy, "fhirconn.poll_status", "FHIR search failed")
		}
		var bundle struct {
			Link []struct {
				Relation string `json:"relation"`
				URL      string `json:"url"`
			} `json:"link"`
			Entry []struct {
				Resource json.RawMessage `json:"resource"`
			} `json:"entry"`
		}
		if err := json.Unmarshal(resp.Body, &bundle); err != nil {
			return resources, errs.Wrap(errs.KindInternal, "fhirconn.poll_decode", "decode searchset Bundle", err)
		}
		for _, ent := range bundle.Entry {
			resources = append(resources, ent.Resource)
			var meta struct {
				Meta struct {
					LastUpdated string `json:"lastUpdated"`
				} `json:"meta"`
			}
			if json.Unmarshal(ent.Resource, &meta) == nil && meta.Meta.LastUpdated > newest {
				newest = meta.Meta.LastUpdated
			}
		}

		nextURL = ""
		for _, lk := range bundle.Link {
			if lk.Relation == "next" && lk.URL != "" {
				if !sameOrigin(p.cfg.BaseURL, lk.URL) {
					return resources, errs.New(errs.KindForbidden, "fhirconn.poll_next_denied", "pagination next link origin does not match base_url")
				}
				nextURL = lk.URL
				break
			}
		}
	}

	if newest != "" {
		p.mu.Lock()
		if newest > p.lastUpdated {
			p.lastUpdated = newest
		}
		p.mu.Unlock()
	}
	return resources, nil
}

func sameOrigin(baseRaw, nextRaw string) bool {
	bu, err := url.Parse(baseRaw)
	if err != nil {
		return false
	}
	nu, err := url.Parse(nextRaw)
	if err != nil || nu.User != nil {
		return false
	}
	bScheme := strings.ToLower(bu.Scheme)
	nScheme := strings.ToLower(nu.Scheme)
	if (nScheme != "http" && nScheme != "https") || bScheme != nScheme {
		return false
	}
	bHost := strings.ToLower(strings.TrimSuffix(bu.Hostname(), "."))
	nHost := strings.ToLower(strings.TrimSuffix(nu.Hostname(), "."))
	bPort := effectiveURLPort(bu, bScheme)
	nPort := effectiveURLPort(nu, nScheme)
	return bHost != "" && bPort > 0 && bHost == nHost && bPort == nPort
}
