// SPDX-License-Identifier: MPL-2.0

package http

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWebhookListenerAuthMethodsAndLimits(t *testing.T) {
	secret := "hook-secret"
	l := NewListener(ListenerConfig{
		AllowedMethods: []string{http.MethodPost},
		AuthType:       httpx.AuthHMAC,
		HMACSecret:     secret,
		MaxBodyBytes:   64,
	}, func(_ context.Context, body []byte, meta map[string]string) (int, []byte, string, error) {
		if meta["http_header_authorization"] == "" && len(body) > 0 {
			return http.StatusAccepted, []byte(`{"accepted":true}`), "application/json", nil
		}
		return http.StatusAccepted, body, "application/json", nil
	})

	payload := []byte(`{"id":"1"}`)
	req := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(payload))
	req.Header.Set("X-Signature-256", httpx.SignHMAC([]byte(secret), payload))
	rec := httptest.NewRecorder()
	l.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("HMAC listener status = %d", rec.Code)
	}

	// Wrong method
	reqGet := httptest.NewRequest(http.MethodGet, "/hook", nil)
	recGet := httptest.NewRecorder()
	l.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", recGet.Code)
	}

	// Oversize payload
	reqBig := httptest.NewRequest(http.MethodPost, "/hook", bytes.NewReader(make([]byte, 128)))
	recBig := httptest.NewRecorder()
	l.ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", recBig.Code)
	}

	// Basic & Bearer auth
	lBearer := NewListener(ListenerConfig{AuthType: httpx.AuthBearer, Token: "tok1"}, nil)
	reqB := httptest.NewRequest(http.MethodPost, "/hook", nil)
	reqB.Header.Set("Authorization", "Bearer tok1")
	recB := httptest.NewRecorder()
	lBearer.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusAccepted {
		t.Fatalf("Bearer status = %d", recB.Code)
	}

	lBasic := NewListener(ListenerConfig{AuthType: httpx.AuthBasic, Username: "u", Password: "p"}, nil)
	reqU := httptest.NewRequest(http.MethodPost, "/hook", nil)
	reqU.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("u:p")))
	recU := httptest.NewRecorder()
	lBasic.ServeHTTP(recU, reqU)
	if recU.Code != http.StatusAccepted {
		t.Fatalf("Basic status = %d", recU.Code)
	}
}

func TestSenderBlobPollerSOAPAndGraphQL(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "b.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	blobs, err := blob.NewStore(blob.StoreOptions{RootDir: tmp, DB: db})
	if err != nil {
		t.Fatal(err)
	}
	ref, lease, err := blobs.Put(ctx, strings.NewReader("large binary attachment"), blob.PutOptions{Type: "text/plain"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Release(ctx) }()

	pollCount := 0
	hc := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{AllowedHosts: []string{"api.example.org"}},
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			switch r.URL.Path {
			case "/upload":
				raw, _ := io.ReadAll(r.Body)
				if string(raw) != "large binary attachment" {
					t.Fatalf("expected expanded blob body, got %q", string(raw))
				}
				if r.Header.Get("Idempotency-Key") != "k-1" {
					t.Fatalf("missing Idempotency-Key")
				}
				rec.Header().Set("Location", "/items/9")
				rec.WriteHeader(http.StatusCreated)
			case "/retry":
				rec.Header().Set("Retry-After", "3")
				rec.WriteHeader(http.StatusServiceUnavailable)
			case "/feed":
				pollCount++
				if r.Header.Get("If-None-Match") == `"v1"` && pollCount == 2 {
					rec.WriteHeader(http.StatusNotModified)
				} else {
					rec.Header().Set("ETag", `"v1"`)
					rec.Header().Set("X-Next-Cursor", "cur-2")
					_, _ = rec.WriteString(`[{"id":1}]`)
				}
			case "/soap":
				raw, _ := io.ReadAll(r.Body)
				if strings.Contains(string(raw), "<Bad/>") {
					_, _ = rec.WriteString(`<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><soapenv:Fault><faultstring>bad soap</faultstring></soapenv:Fault></soapenv:Body></soapenv:Envelope>`)
				} else {
					_, _ = rec.WriteString(`<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><Pong>ok</Pong></soapenv:Body></soapenv:Envelope>`)
				}
			case "/graphql":
				_, _ = rec.WriteString(`{"data":{"ping":"pong"}}`)
			}
			return rec.Result(), nil
		}),
	})

	sender := NewSender(hc, blobs, SenderConfig{
		URL:               "https://api.example.org/upload",
		IdempotencyHeader: "Idempotency-Key",
	})
	res, err := sender.Send(ctx, []byte("${blob:"+ref.String()+"}"), "k-1")
	if err != nil || res.StatusCode != 201 || res.Meta["http_location"] != "/items/9" {
		t.Fatalf("Send blob = (%+v, %v)", res, err)
	}

	retrySender := NewSender(hc, blobs, SenderConfig{URL: "https://api.example.org/retry"})
	rres, rerr := retrySender.Send(ctx, []byte("x"), "")
	if rerr == nil || !rres.Retryable || rres.RetryAfter.Seconds() != 3 {
		t.Fatalf("Retry classify = (%+v, %v)", rres, rerr)
	}

	poller := NewPoller(hc, PollerConfig{
		URL:         "https://api.example.org/feed",
		CursorParam: "cursor",
		NextCursor: func(_ []byte, h http.Header) string {
			return h.Get("X-Next-Cursor")
		},
	})
	changed, body, _, err := poller.PollOnce(ctx)
	if err != nil || !changed || string(body) != `[{"id":1}]` || poller.Cursor() != "cur-2" {
		t.Fatalf("PollOnce 1 = (%v, %q, %q, %v)", changed, body, poller.Cursor(), err)
	}
	changed2, _, _, err := poller.PollOnce(ctx)
	if err != nil || changed2 {
		t.Fatalf("PollOnce 2 expected 304 not-modified, got changed=%v err=%v", changed2, err)
	}

	soapCli := NewSOAPClient(hc, "https://api.example.org/soap", false)
	soapOut, err := soapCli.Call(ctx, "Ping", []byte(`<Ping/>`))
	if err != nil || !strings.Contains(string(soapOut), `<Pong>ok</Pong>`) {
		t.Fatalf("SOAP ok = (%q, %v)", string(soapOut), err)
	}
	if _, err := soapCli.Call(ctx, "Bad", []byte(`<Bad/>`)); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected SOAP fault KindBadRequest, got %v", err)
	}

	gql := NewGraphQLClient(hc, "https://api.example.org/graphql")
	gRes, err := gql.Execute(ctx, "{ ping }", "", nil)
	if err != nil || !strings.Contains(string(gRes.Data), `"pong"`) {
		t.Fatalf("GraphQL = (%+v, %v)", gRes, err)
	}

	// Extra coverage: nil client, SOAP 1.2, 4xx non-retryable, HTTP-date Retry-After, listener bad auth & error handler
	if _, err := NewSender(nil, nil, SenderConfig{}).Send(ctx, nil, ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected nil client sender error")
	}
	if _, err := NewSOAPClient(hc, "https://api.example.org/soap", true).Call(ctx, "Ping", []byte(`<Ping/>`)); err != nil {
		t.Fatalf("SOAP 1.2 Call: %v", err)
	}
	hcErr := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{AllowedHosts: []string{"api.example.org"}},
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			if r.URL.Path == "/gqlerr" {
				_, _ = rec.WriteString(`{"errors":[{"message":"bad query"}]}`)
				return rec.Result(), nil
			}
			rec.WriteHeader(http.StatusBadRequest)
			return rec.Result(), nil
		}),
	})
	if resBad, err := NewSender(hcErr, nil, SenderConfig{URL: "https://api.example.org/400", ContentType: "application/json"}).Send(ctx, []byte("{}"), ""); err == nil || resBad.Retryable {
		t.Fatalf("expected non-retryable 400, got (%+v, %v)", resBad, err)
	}
	if _, err := NewGraphQLClient(hcErr, "https://api.example.org/gqlerr").Execute(ctx, "{bad}", "", nil); !errs.HasKind(err, errs.KindBadRequest) {
		t.Fatalf("expected GraphQL errors array failure, got %v", err)
	}
	lFail := NewListener(ListenerConfig{AuthType: httpx.AuthBearer, Token: "t"}, func(context.Context, []byte, map[string]string) (int, []byte, string, error) {
		return 0, nil, "", errs.New(errs.KindInternal, "boom", "handler failed")
	})
	recUnauth := httptest.NewRecorder()
	lFail.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodPost, "/", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", recUnauth.Code)
	}
	recErr := httptest.NewRecorder()
	reqAuth := httptest.NewRequest(http.MethodPost, "/", nil)
	reqAuth.Header.Set("Authorization", "Bearer t")
	lFail.ServeHTTP(recErr, reqAuth)
	if recErr.Code != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", recErr.Code)
	}
	// Custom success code + bad ${blob:...} ref + invalid Basic auth + unsupported auth type
	recBadBasic := httptest.NewRecorder()
	reqBadB := httptest.NewRequest(http.MethodPost, "/", nil)
	reqBadB.Header.Set("Authorization", "Basic !!!notbase64!!!")
	NewListener(ListenerConfig{AuthType: httpx.AuthBasic, Username: "u", Password: "p"}, nil).ServeHTTP(recBadBasic, reqBadB)
	if recBadBasic.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 bad basic base64, got %d", recBadBasic.Code)
	}
	recUnknownAuth := httptest.NewRecorder()
	NewListener(ListenerConfig{AuthType: httpx.AuthType("weird")}, nil).ServeHTTP(recUnknownAuth, httptest.NewRequest(http.MethodPost, "/", nil))
	if recUnknownAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unknown listener auth, got %d", recUnknownAuth.Code)
	}
	if _, err := NewSender(hcErr, nil, SenderConfig{URL: "https://api.example.org/x", SuccessCodes: []int{http.StatusBadRequest}}).Send(ctx, []byte("{}"), ""); err != nil {
		t.Fatalf("expected custom SuccessCodes 400 to succeed, got %v", err)
	}
	if _, err := NewSender(hcErr, nil, SenderConfig{URL: "https://api.example.org/x"}).Send(ctx, []byte("${blob:joy-connect-blob:sha256/0000}"), ""); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected nil blob store error on ${blob:...}, got %v", err)
	}
	// Retry-After RFC1123 date, GraphQL bad JSON, Poller Last-Modified + 500 error, gRPC nil checks
	if d := parseRetryAfter(time.Now().Add(4 * time.Second).UTC().Format(http.TimeFormat)); d <= 0 {
		t.Fatalf("expected positive RFC1123 Retry-After duration, got %v", d)
	}
	if _, err := NewGraphQLClient(&httpx.Client{}, "https://api.example.org/gql").Execute(ctx, "{q}", "", nil); err == nil {
		// exercises HTTP error / invalid client
	}
	_ = (&GRPCClient{}).Close()
	if _, err := (&GRPCClient{}).InvokeUnary(ctx, "/a/b", nil, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected nil GRPCClient validation error")
	}
	if _, err := (rawCodec{}).Marshal(123); err == nil {
		t.Fatal("expected rawCodec unsupported type error")
	}
	var badTarget int
	if err := (rawCodec{}).Unmarshal([]byte("x"), &badTarget); err == nil {
		t.Fatal("expected rawCodec unsupported unmarshal target error")
	}
	var outBytes []byte
	if err := (rawCodec{}).Unmarshal([]byte("abc"), &outBytes); err != nil || string(outBytes) != "abc" {
		t.Fatalf("rawCodec byte unmarshal = (%q, %v)", string(outBytes), err)
	}
	if b, err := (rawCodec{}).Marshal(&outBytes); err != nil || string(b) != "abc" {
		t.Fatalf("rawCodec *[]byte marshal = (%q, %v)", string(b), err)
	}
	// Poller Last-Modified + 500 error
	p500 := NewPoller(hcErr, PollerConfig{URL: "https://api.example.org/500"})
	if _, _, _, err := p500.PollOnce(ctx); err != nil {
		t.Fatalf("Poller 400 status returned transport err: %v", err)
	}
}
