// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

const (
	DefaultBulkCommitBatch  = 100
	DefaultBulkPollInterval = 5 * time.Second
	DefaultBulkMaxDuration  = 6 * time.Hour
	DefaultBulkMaxLineBytes = 16 << 20
)

// BulkConfig configures a FHIR Bulk Data Access IG ($export) client.
type BulkConfig struct {
	BaseURL         string
	Scope           string   // "", "Patient", or "Group/{id}"
	Types           []string // optional _type filter
	TypeFilter      string   // optional _typeFilter
	PollInterval    time.Duration
	MaxPollDuration time.Duration
	CommitBatch     int
	TokenHosts      []string // extra hosts allowed to receive Bearer token when requiresAccessToken=true
	MaxLineBytes    int
	Clock           clock.Clock
}

// BulkCheckpoint tracks durable resume state across restarts (transactionTime + mid-file line cursor).
type BulkCheckpoint struct {
	TransactionTime string `json:"transaction_time,omitempty"`
	FileURL         string `json:"file_url,omitempty"`
	Line            int    `json:"line,omitempty"`
}

// BulkRecord represents one streamed NDJSON resource line from output[] or deleted[].
type BulkRecord struct {
	ResourceType string          `json:"resource_type"`
	FileURL      string          `json:"file_url"`
	Line         int             `json:"line"`
	Deleted      bool            `json:"deleted,omitempty"`
	Raw          json.RawMessage `json:"raw"`
}

// BulkManifest models the FHIR Bulk Data completion manifest.
type BulkManifest struct {
	TransactionTime     string           `json:"transactionTime"`
	Request             string           `json:"request"`
	RequiresAccessToken bool             `json:"requiresAccessToken"`
	Output              []BulkOutputFile `json:"output"`
	Deleted             []BulkOutputFile `json:"deleted,omitempty"`
	Error               []BulkOutputFile `json:"error,omitempty"`
}

// BulkOutputFile describes one NDJSON file referenced by a BulkManifest.
type BulkOutputFile struct {
	Type  string `json:"type"`
	URL   string `json:"url"`
	Count int    `json:"count,omitempty"`
}

// BulkResult summarizes a completed Bulk Data export run.
type BulkResult struct {
	TransactionTime string
	FilesProcessed  int
	LinesEmitted    int
	ErrorsReported  int
	Checkpoint      BulkCheckpoint
}

// BulkClient executes FHIR Bulk Data asynchronous $export kickoff, status polling, and streaming NDJSON ingest.
type BulkClient struct {
	client *httpx.Client
	cfg    BulkConfig
	clock  clock.Clock
}

// NewBulkClient constructs a BulkClient backed by httpx.Client.
func NewBulkClient(client *httpx.Client, cfg BulkConfig) *BulkClient {
	if cfg.CommitBatch <= 0 {
		cfg.CommitBatch = DefaultBulkCommitBatch
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultBulkPollInterval
	}
	if cfg.MaxPollDuration <= 0 {
		cfg.MaxPollDuration = DefaultBulkMaxDuration
	}
	if cfg.MaxLineBytes <= 0 {
		cfg.MaxLineBytes = DefaultBulkMaxLineBytes
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.Real()
	}
	return &BulkClient{client: client, cfg: cfg, clock: clk}
}

// Run executes a full asynchronous Bulk Data export cycle with mid-file checkpoint resume.
func (b *BulkClient) Run(
	ctx context.Context,
	cp BulkCheckpoint,
	onBatch func(ctx context.Context, records []BulkRecord, nextCP BulkCheckpoint) error,
	onError func(ctx context.Context, fileURL string, outcome json.RawMessage),
) (BulkResult, error) {
	if b == nil || b.client == nil {
		return BulkResult{}, errs.New(errs.KindValidation, "fhir.bulk_nil_client", "httpx client required")
	}
	base := strings.TrimRight(b.cfg.BaseURL, "/")
	if base == "" {
		return BulkResult{}, errs.New(errs.KindValidation, "fhir.bulk_empty_base", "base_url required")
	}

	// 1. Kickoff $export.
	kickoffPath := base
	if sc := strings.Trim(b.cfg.Scope, "/"); sc != "" {
		kickoffPath += "/" + sc
	}
	kickoffPath += "/$export"
	u, err := url.Parse(kickoffPath)
	if err != nil {
		return BulkResult{}, err
	}
	q := u.Query()
	q.Set("_outputFormat", "application/fhir+ndjson")
	if len(b.cfg.Types) > 0 {
		q.Set("_type", strings.Join(b.cfg.Types, ","))
	}
	if cp.TransactionTime != "" {
		q.Set("_since", cp.TransactionTime)
	}
	if strings.TrimSpace(b.cfg.TypeFilter) != "" {
		q.Set("_typeFilter", b.cfg.TypeFilter)
	}
	u.RawQuery = q.Encode()

	kickResp, err := b.client.Do(ctx, http.MethodGet, u.String(), map[string]string{
		"Accept": "application/fhir+json",
		"Prefer": "respond-async",
	}, nil)
	if err != nil {
		return BulkResult{}, err
	}
	if kickResp.StatusCode != http.StatusAccepted {
		return BulkResult{}, errs.New(errs.KindBadRequest, "fhir.bulk_kickoff_failed", fmt.Sprintf("expected 202 Accepted on $export kickoff, got %d", kickResp.StatusCode))
	}
	statusURL := strings.TrimSpace(kickResp.Headers.Get("Content-Location"))
	if statusURL == "" {
		return BulkResult{}, errs.New(errs.KindBadRequest, "fhir.bulk_missing_status_url", "missing Content-Location header on $export kickoff")
	}
	if !b.tokenAllowedForURL(statusURL) {
		return BulkResult{}, errs.New(errs.KindForbidden, "fhir.bulk_status_host_denied", fmt.Sprintf("Content-Location %q origin not allowed", statusURL))
	}
	defer func() {
		delCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = b.client.Do(delCtx, http.MethodDelete, statusURL, nil, nil)
	}()

	// 2. Poll status URL until 200 manifest or deadline.
	deadline := b.clock.Now().Add(b.cfg.MaxPollDuration)
	var manifest BulkManifest
	for {
		if err := ctx.Err(); err != nil {
			return BulkResult{}, err
		}
		stResp, err := b.client.Do(ctx, http.MethodGet, statusURL, map[string]string{
			"Accept": "application/fhir+json",
		}, nil)
		if err != nil {
			return BulkResult{}, err
		}
		if stResp.StatusCode == http.StatusAccepted {
			if b.clock.Now().After(deadline) {
				return BulkResult{}, errs.New(errs.KindBusy, "fhir.bulk_timeout", "bulk export exceeded max_duration")
			}
			wait := parseRetryAfter(stResp.Headers.Get("Retry-After"), b.cfg.PollInterval)
			if err := sleepClock(ctx, b.clock, wait); err != nil {
				return BulkResult{}, err
			}
			continue
		}
		if stResp.StatusCode != http.StatusOK {
			kind := errs.KindBadRequest
			if stResp.StatusCode >= 500 || stResp.StatusCode == http.StatusTooManyRequests {
				kind = errs.KindBusy
			}
			return BulkResult{}, errs.New(kind, "fhir.bulk_status_failed", fmt.Sprintf("bulk status returned HTTP %d", stResp.StatusCode))
		}
		if err := json.Unmarshal(stResp.Body, &manifest); err != nil {
			return BulkResult{}, errs.Wrap(errs.KindInternal, "fhir.bulk_bad_manifest", "decode bulk manifest", err)
		}
		break
	}

	// 3. Stream output[] and deleted[] NDJSON files line-by-line with atomic batch commits.
	res := BulkResult{TransactionTime: manifest.TransactionTime}
	curCP := cp
	skipUntilFile := cp.FileURL != ""

	processFiles := func(files []BulkOutputFile, deleted bool) error {
		for _, f := range files {
			if skipUntilFile {
				if f.URL != cp.FileURL {
					continue
				}
				skipUntilFile = false
			}
			startLine := 0
			if f.URL == cp.FileURL {
				startLine = cp.Line
			}
			if err := b.streamNDJSONFile(ctx, f, deleted, manifest.RequiresAccessToken, startLine, &curCP, &res, onBatch); err != nil {
				return err
			}
			res.FilesProcessed++
		}
		return nil
	}

	if err := processFiles(manifest.Output, false); err != nil {
		return res, err
	}
	if err := processFiles(manifest.Deleted, true); err != nil {
		return res, err
	}

	// 4. Surface error[] NDJSON files as OperationOutcome alerts rather than normal messages.
	for _, ef := range manifest.Error {
		if err := b.streamErrorFile(ctx, ef, manifest.RequiresAccessToken, &res, onError); err != nil {
			return res, err
		}
	}

	// 5. Advance transactionTime checkpoint and clear file cursor.
	if manifest.TransactionTime != "" {
		curCP.TransactionTime = manifest.TransactionTime
	}
	curCP.FileURL = ""
	curCP.Line = 0
	res.Checkpoint = curCP
	return res, nil
}

func (b *BulkClient) streamNDJSONFile(
	ctx context.Context,
	file BulkOutputFile,
	deleted bool,
	requiresAuth bool,
	resumeAfterLine int,
	curCP *BulkCheckpoint,
	res *BulkResult,
	onBatch func(ctx context.Context, records []BulkRecord, nextCP BulkCheckpoint) error,
) error {
	hdrs := map[string]string{"Accept": "application/fhir+ndjson"}
	dlClient := b.client
	if requiresAuth {
		if !b.tokenAllowedForURL(file.URL) {
			// Prevent leaking auth tokens to untrusted external storage hosts.
			return errs.New(errs.KindForbidden, "fhir.bulk_token_host_denied", fmt.Sprintf("host for %s not in token_hosts", file.URL))
		}
	} else {
		dlClient = b.client.CloneUnauthenticated()
	}
	resp, err := dlClient.Do(ctx, http.MethodGet, file.URL, hdrs, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errs.New(errs.KindBusy, "fhir.bulk_file_failed", fmt.Sprintf("download bulk file %s returned HTTP %d", file.URL, resp.StatusCode))
	}

	scanner := bufio.NewScanner(bytes.NewReader(resp.Body))
	scanner.Buffer(make([]byte, 64*1024), b.cfg.MaxLineBytes)

	var batch []BulkRecord
	lineNo := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		curCP.FileURL = file.URL
		curCP.Line = lineNo
		if onBatch != nil {
			if err := onBatch(ctx, batch, *curCP); err != nil {
				return err
			}
		}
		res.LinesEmitted += len(batch)
		batch = batch[:0]
		return nil
	}

	for scanner.Scan() {
		lineNo++
		if lineNo <= resumeAfterLine {
			continue
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		rawCopy := append(json.RawMessage(nil), line...)
		batch = append(batch, BulkRecord{
			ResourceType: file.Type,
			FileURL:      file.URL,
			Line:         lineNo,
			Deleted:      deleted,
			Raw:          rawCopy,
		})
		if len(batch) >= b.cfg.CommitBatch {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := scanner.Err(); err != nil && err != io.EOF {
		return errs.Wrap(errs.KindInternal, "fhir.bulk_scan_error", "scan bulk NDJSON", err)
	}
	return flush()
}

func (b *BulkClient) streamErrorFile(
	ctx context.Context,
	file BulkOutputFile,
	requiresAuth bool,
	res *BulkResult,
	onError func(ctx context.Context, fileURL string, outcome json.RawMessage),
) error {
	dlClient := b.client
	if requiresAuth {
		if !b.tokenAllowedForURL(file.URL) {
			return errs.New(errs.KindForbidden, "fhir.bulk_token_host_denied", fmt.Sprintf("host for %s not in token_hosts", file.URL))
		}
	} else {
		dlClient = b.client.CloneUnauthenticated()
	}
	resp, err := dlClient.Do(ctx, http.MethodGet, file.URL, map[string]string{"Accept": "application/fhir+ndjson"}, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil
	}
	scanner := bufio.NewScanner(bytes.NewReader(resp.Body))
	scanner.Buffer(make([]byte, 32*1024), b.cfg.MaxLineBytes)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		res.ErrorsReported++
		if onError != nil {
			onError(ctx, file.URL, append(json.RawMessage(nil), line...))
		}
	}
	return nil
}

func (b *BulkClient) tokenAllowedForURL(targetURL string) bool {
	tu, err := url.Parse(targetURL)
	if err != nil || tu.User != nil {
		return false
	}
	tScheme := strings.ToLower(tu.Scheme)
	if tScheme != "http" && tScheme != "https" {
		return false
	}
	tHost := strings.ToLower(strings.TrimSuffix(tu.Hostname(), "."))
	if tHost == "" {
		return false
	}
	tPort := effectiveURLPort(tu, tScheme)
	if tPort <= 0 {
		return false
	}

	bu, buErr := url.Parse(b.cfg.BaseURL)
	baseAllowsHTTP := buErr == nil && strings.EqualFold(bu.Scheme, "http")
	if tScheme == "http" && !baseAllowsHTTP {
		return false
	}

	if buErr == nil {
		bScheme := strings.ToLower(bu.Scheme)
		bHost := strings.ToLower(strings.TrimSuffix(bu.Hostname(), "."))
		bPort := effectiveURLPort(bu, bScheme)
		if bHost != "" && bPort > 0 && tScheme == bScheme && tHost == bHost && tPort == bPort {
			return true
		}
	}
	for _, raw := range b.cfg.TokenHosts {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "://") {
			eu, eErr := url.Parse(entry)
			if eErr != nil || eu.User != nil {
				continue
			}
			eScheme := strings.ToLower(eu.Scheme)
			eHost := strings.ToLower(strings.TrimSuffix(eu.Hostname(), "."))
			ePort := effectiveURLPort(eu, eScheme)
			if eScheme == "http" && !baseAllowsHTTP {
				continue
			}
			if eHost != "" && ePort > 0 && tScheme == eScheme && tHost == eHost && tPort == ePort {
				return true
			}
			continue
		}
		if h, p, sErr := net.SplitHostPort(entry); sErr == nil {
			ep, pErr := strconv.Atoi(p)
			if pErr != nil || ep <= 0 || ep > 65535 {
				continue
			}
			if tHost == strings.ToLower(strings.TrimSuffix(h, ".")) && tPort == ep {
				return true
			}
			continue
		}
		norm := strings.ToLower(strings.TrimSuffix(entry, "."))
		if tHost == norm && tPort == defaultSchemePort(tScheme) {
			return true
		}
	}
	return false
}

func defaultSchemePort(scheme string) int {
	if scheme == "https" {
		return 443
	}
	if scheme == "http" {
		return 80
	}
	return 0
}

func effectiveURLPort(u *url.URL, scheme string) int {
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p <= 0 || p > 65535 {
			return 0
		}
		return p
	}
	return defaultSchemePort(scheme)
}

func parseRetryAfter(val string, fallback time.Duration) time.Duration {
	s := strings.TrimSpace(val)
	if s == "" {
		return fallback
	}
	if secs, err := strconv.Atoi(s); err == nil && secs > 0 {
		d := time.Duration(secs) * time.Second
		if d < 5*time.Second {
			return 5 * time.Second
		}
		if d > 10*time.Minute {
			return 10 * time.Minute
		}
		return d
	}
	return fallback
}

func sleepClock(ctx context.Context, clk clock.Clock, d time.Duration) error {
	if _, isFake := clk.(*clock.Fake); isFake {
		// Advance fake clock deterministically without blocking unit tests.
		clk.(*clock.Fake).Advance(d)
		return ctx.Err()
	}
	t := clk.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C():
		return nil
	}
}
