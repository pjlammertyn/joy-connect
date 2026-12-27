// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	fhirmodel "github.com/pjlammertyn/joy-connect/internal/datatype/fhir"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

type errBodyReader struct{}

func (errBodyReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestWave5ListenerAuthenticateAndReadError(t *testing.T) {
	validBody := `{"resourceType":"Patient","id":"p-1"}`
	basicHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	badBasicHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:wrong"))

	cases := []struct {
		name     string
		cfg      ListenerConfig
		authz    string
		wantCode int
	}{
		{
			name:     "auth func rejects",
			cfg:      ListenerConfig{AuthFunc: func(*http.Request) bool { return false }},
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "auth func allows with none",
			cfg: ListenerConfig{
				AuthType: httpx.AuthNone,
				AuthFunc: func(*http.Request) bool { return true },
			},
			wantCode: http.StatusCreated,
		},
		{
			name:     "bearer missing prefix",
			cfg:      ListenerConfig{AuthType: httpx.AuthBearer, Token: "tok-1"},
			authz:    "Token tok-1",
			wantCode: http.StatusUnauthorized,
		},
		{
			name:     "bearer wrong token",
			cfg:      ListenerConfig{AuthType: httpx.AuthBearer, Token: "tok-1"},
			authz:    "Bearer wrong",
			wantCode: http.StatusUnauthorized,
		},
		{
			name:     "bearer valid",
			cfg:      ListenerConfig{AuthType: httpx.AuthBearer, Token: "tok-1"},
			authz:    "Bearer tok-1",
			wantCode: http.StatusCreated,
		},
		{
			name:     "basic empty user",
			cfg:      ListenerConfig{AuthType: httpx.AuthBasic, Password: "secret"},
			authz:    basicHdr,
			wantCode: http.StatusUnauthorized,
		},
		{
			name:     "basic empty pass",
			cfg:      ListenerConfig{AuthType: httpx.AuthBasic, Username: "alice"},
			authz:    basicHdr,
			wantCode: http.StatusUnauthorized,
		},
		{
			name:     "basic missing prefix",
			cfg:      ListenerConfig{AuthType: httpx.AuthBasic, Username: "alice", Password: "secret"},
			authz:    "Bearer " + base64.StdEncoding.EncodeToString([]byte("alice:secret")),
			wantCode: http.StatusUnauthorized,
		},
		{
			name:     "basic invalid base64",
			cfg:      ListenerConfig{AuthType: httpx.AuthBasic, Username: "alice", Password: "secret"},
			authz:    "Basic !!!not-base64!!!",
			wantCode: http.StatusUnauthorized,
		},
		{
			name:     "basic wrong creds",
			cfg:      ListenerConfig{AuthType: httpx.AuthBasic, Username: "alice", Password: "secret"},
			authz:    badBasicHdr,
			wantCode: http.StatusUnauthorized,
		},
		{
			name:     "basic valid",
			cfg:      ListenerConfig{AuthType: httpx.AuthBasic, Username: "alice", Password: "secret"},
			authz:    basicHdr,
			wantCode: http.StatusCreated,
		},
		{
			name:     "unknown auth type fails closed",
			cfg:      ListenerConfig{AuthType: httpx.AuthType("mtls_unknown")},
			wantCode: http.StatusUnauthorized,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := NewListener(tc.cfg, nil, nil)
			req := httptest.NewRequest(http.MethodPost, "/Patient", strings.NewReader(validBody))
			if tc.authz != "" {
				req.Header.Set("Authorization", tc.authz)
			}
			rec := httptest.NewRecorder()
			l.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("got HTTP %d, want %d (body=%s)", rec.Code, tc.wantCode, rec.Body.String())
			}
		})
	}

	// Request body read error returns 400.
	l := NewListener(ListenerConfig{}, nil, nil)
	req := httptest.NewRequest(http.MethodPost, "/Patient", errBodyReader{})
	rec := httptest.NewRecorder()
	l.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on body read error, got %d", rec.Code)
	}
}

func TestWave5BulkTokenAllowedForURL(t *testing.T) {
	cli := httpx.NewClient(httpx.ClientOptions{})
	bc := NewBulkClient(cli, BulkConfig{
		BaseURL: "https://fhir.example.org/r4",
		TokenHosts: []string{
			"   ",
			"://bad-url",
			"https://user:pass@secret.example.org",
			"http://downgrade.example.org",
			"https://exact.example.org:8443",
			"split.example.org:9443",
			"badport.example.org:notanumber",
			"outofrange.example.org:70000",
			"cdn.example.org",
		},
	})

	cases := []struct {
		target string
		want   bool
	}{
		{"://bad", false},
		{"https://user:pass@fhir.example.org/r4/status", false},
		{"ftp://fhir.example.org/file", false},
		{"https:///nohost", false},
		{"https://fhir.example.org:99999/r4/status", false},
		{"https://fhir.example.org/r4/status", true},
		{"https://exact.example.org:8443/export.ndjson", true},
		{"https://exact.example.org/export.ndjson", false},
		{"http://downgrade.example.org/export.ndjson", false},
		{"https://split.example.org:9443/export.ndjson", true},
		{"https://split.example.org/export.ndjson", false},
		{"https://cdn.example.org/export.ndjson", true},
		{"https://cdn.example.org:8443/export.ndjson", false},
		{"https://unlisted.example.org/export.ndjson", false},
		{"https://secret.example.org/export.ndjson", false},
	}

	for _, tc := range cases {
		if got := bc.tokenAllowedForURL(tc.target); got != tc.want {
			t.Errorf("tokenAllowedForURL(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}

	if got := defaultSchemePort("ftp"); got != 0 {
		t.Fatalf("expected 0 for unknown scheme, got %d", got)
	}
	if effectiveURLPort(&url.URL{Scheme: "https", Host: "example.org:99999"}, "https") != 0 {
		t.Fatal("expected 0 for out-of-range port")
	}
	if effectiveURLPort(&url.URL{Scheme: "https", Host: "example.org:0"}, "https") != 0 {
		t.Fatal("expected 0 for zero port")
	}
}

func TestWave5BulkParseRetryAfterAndSleepClock(t *testing.T) {
	fb := 15 * time.Second
	cases := []struct {
		val  string
		want time.Duration
	}{
		{"", fb},
		{"  ", fb},
		{"not-a-number", fb},
		{"0", fb},
		{"-3", fb},
		{"1", 5 * time.Second},
		{"30", 30 * time.Second},
		{"9999", 10 * time.Minute},
	}
	for _, tc := range cases {
		if got := parseRetryAfter(tc.val, fb); got != tc.want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", tc.val, got, tc.want)
		}
	}

	// Real clock: completes after short wait.
	if err := sleepClock(context.Background(), clock.Real(), time.Millisecond); err != nil {
		t.Fatalf("sleepClock real failed: %v", err)
	}
	// Real clock: canceled context returns promptly.
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepClock(cCtx, clock.Real(), time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on real clock, got %v", err)
	}
	// Fake clock: advances deterministically.
	fk := clock.NewFake(time.Unix(0, 0))
	if err := sleepClock(context.Background(), fk, 2*time.Second); err != nil {
		t.Fatalf("sleepClock fake failed: %v", err)
	}
	if err := sleepClock(cCtx, fk, 2*time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on fake clock, got %v", err)
	}
}

func TestWave5BulkStreamErrorFileAndSenderContentType(t *testing.T) {
	var seenAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/err-ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("\n" + `{"resourceType":"OperationOutcome","issue":[{"severity":"error"}]}` + "\n\n"))
		case "/err-404":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	cli := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{AllowAnyPublic: true, AllowPrivate: true, AllowedPorts: []int{portOf(srv.URL)}},
		Auth:   httpx.AuthConfig{Type: httpx.AuthBearer, Token: "tok"},
	})
	bc := NewBulkClient(cli, BulkConfig{BaseURL: "https://other.example.org"})

	// 1. requiresAuth=true with disallowed host fails with KindForbidden.
	var res BulkResult
	err := bc.streamErrorFile(context.Background(), BulkOutputFile{URL: srv.URL + "/err-ok"}, true, &res, nil)
	if !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected Forbidden for disallowed error file host, got %v", err)
	}

	// 2. requiresAuth=false strips auth, skips blank lines, invokes onError.
	var gotOutcomes []json.RawMessage
	err = bc.streamErrorFile(context.Background(), BulkOutputFile{URL: srv.URL + "/err-ok"}, false, &res, func(_ context.Context, _ string, out json.RawMessage) {
		gotOutcomes = append(gotOutcomes, out)
	})
	if err != nil {
		t.Fatalf("streamErrorFile failed: %v", err)
	}
	if seenAuth != "" {
		t.Fatalf("expected no auth header on unauthenticated error file fetch, got %q", seenAuth)
	}
	if res.ErrorsReported != 1 || len(gotOutcomes) != 1 {
		t.Fatalf("expected 1 error reported, got count=%d len=%d", res.ErrorsReported, len(gotOutcomes))
	}

	// 3. Non-2xx status is ignored gracefully.
	if err := bc.streamErrorFile(context.Background(), BulkOutputFile{URL: srv.URL + "/err-404"}, false, &res, nil); err != nil {
		t.Fatalf("expected nil on 404 error file, got %v", err)
	}

	// 4. Transport error propagates.
	closedURL := srv.URL + "/closed"
	srv.Close()
	if err := bc.streamErrorFile(context.Background(), BulkOutputFile{URL: closedURL}, false, &res, nil); err == nil {
		t.Fatal("expected error from closed server")
	}

	// 5. fhirContentType variants.
	if got := fhirContentType(fhirmodel.VersionR4B); got != "application/fhir+json; fhirVersion=4.3" {
		t.Fatalf("unexpected R4B content type: %q", got)
	}
	if got := fhirContentType(fhirmodel.VersionR5); got != "application/fhir+json; fhirVersion=5.0" {
		t.Fatalf("unexpected R5 content type: %q", got)
	}
	if got := fhirContentType(fhirmodel.VersionR4); got != "application/fhir+json; fhirVersion=4.0" {
		t.Fatalf("unexpected R4 content type: %q", got)
	}
}
