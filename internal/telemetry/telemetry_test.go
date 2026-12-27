// SPDX-License-Identifier: MPL-2.0

package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:     make(chan net.Conn, 8),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4317}
}

func (l *pipeListener) dial(ctx context.Context, _ string) (net.Conn, error) {
	srvConn, cliConn := net.Pipe()
	select {
	case l.ch <- srvConn:
		return cliConn, nil
	case <-l.closed:
		_ = srvConn.Close()
		_ = cliConn.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = srvConn.Close()
		_ = cliConn.Close()
		return nil, ctx.Err()
	}
}

func TestTraceparentParseInjectAndSlogCorrelation(t *testing.T) {
	tp := "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	hdr := http.Header{}
	hdr.Set(HeaderTraceparent, tp)
	hdr.Set(HeaderTracestate, "rojo=00f067aa0ba902b7")

	ctx := ExtractHTTP(context.Background(), hdr)
	sc := SpanContextFromContext(ctx)
	if !sc.Valid || !sc.IsSampled() {
		t.Fatalf("expected valid sampled SpanContext, got %+v", sc)
	}
	if sc.TraceIDHex() != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("TraceIDHex = %s", sc.TraceIDHex())
	}

	var logBuf bytes.Buffer
	log := slog.New(logging.NewRedactingHandler(slog.NewJSONHandler(&logBuf, nil), nil))

	prov, err := NewProvider(ProviderOptions{
		Config: config.OTelConfig{
			Enabled:        true,
			Protocol:       "http",
			Endpoint:       "http://127.0.0.1:4318",
			Insecure:       true,
			SampleRatio:    1.0,
			ExportInterval: config.Duration(time.Hour),
		},
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	defer func() { _ = prov.Shutdown(context.Background()) }()

	childCtx, sp := prov.StartSpan(ctx, "node.execute", SpanKindInternal,
		AttrString("flow.id", "flow-1"),
		AttrString("patient.mrn", "SHOULD_BE_STRIPPED"),
		AttrString("payload", "MSH|^~\\&|PHI"),
	)
	log.InfoContext(childCtx, "processing step")
	sp.End()

	outHdr := http.Header{}
	InjectHTTP(childCtx, outHdr)
	if !strings.HasPrefix(outHdr.Get(HeaderTraceparent), "00-4bf92f3577b34da6a3ce929d0e0e4736-") {
		t.Fatalf("injected traceparent lost parent trace ID: %q", outHdr.Get(HeaderTraceparent))
	}

	var rec map[string]any
	if err := json.Unmarshal(logBuf.Bytes(), &rec); err != nil {
		t.Fatalf("unmarshal correlated log: %v", err)
	}
	if rec["trace_id"] != "4bf92f3577b34da6a3ce929d0e0e4736" || rec["span_id"] == "" {
		t.Fatalf("expected trace_id and span_id in log record: %+v", rec)
	}

	sp.mu.Lock()
	defer sp.mu.Unlock()
	if len(sp.attrs) != 1 || sp.attrs[0].Key != "flow.id" {
		t.Fatalf("expected only PHI-safe allow-listed attributes, got %+v", sp.attrs)
	}
}

func TestOTLPHTTPExportTracesAndMetrics(t *testing.T) {
	var mu sync.Mutex
	var tracePayloads [][]byte
	var metricPayloads [][]byte
	var gotAuth string

	hc := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			gotAuth = r.Header.Get("Authorization")
			switch r.URL.Path {
			case "/v1/traces":
				tracePayloads = append(tracePayloads, body)
			case "/v1/metrics":
				metricPayloads = append(metricPayloads, body)
			}
			mu.Unlock()
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			return rec.Result(), nil
		}),
	}

	mreg, _ := metrics.NewRegistry()
	mreg.Counter("joyconnect_test_counter", "test").Add(7)

	prov, err := NewProvider(ProviderOptions{
		Config: config.OTelConfig{
			Enabled:        true,
			Protocol:       "http",
			Endpoint:       "http://otlp.local",
			Insecure:       true,
			ServiceName:    "joy-connect-test",
			SampleRatio:    1.0,
			ExportInterval: config.Duration(time.Hour),
			Headers:        map[string]string{"Authorization": "Bearer tok"},
		},
		ServiceVersion: "1.2.3",
		InstanceID:     "node-1",
		Metrics:        mreg,
		Clock:          clock.NewFake(time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)),
		HTTPClient:     hc,
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	defer func() { _ = prov.Shutdown(context.Background()) }()

	_, sp := prov.StartSpan(context.Background(), "http.server", SpanKindServer,
		AttrString("http.request.method", "POST"),
		AttrString("http.route", "/api/v1/flows"),
	)
	sp.End()

	if err := prov.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer tok" {
		t.Fatalf("Authorization header = %q", gotAuth)
	}
	if len(tracePayloads) != 1 || len(metricPayloads) != 1 {
		t.Fatalf("expected 1 trace + 1 metric payload, got traces=%d metrics=%d", len(tracePayloads), len(metricPayloads))
	}
	if !strings.Contains(string(tracePayloads[0]), `"http.route"`) || !strings.Contains(string(metricPayloads[0]), `"joyconnect_test_counter"`) {
		t.Fatalf("unexpected OTLP JSON payloads:\ntrace=%s\nmetric=%s", tracePayloads[0], metricPayloads[0])
	}
}

type otlpGRPCStub struct {
	mu          sync.Mutex
	traceReqs   [][]byte
	metricReqs  [][]byte
	headerToken string
}

func (s *otlpGRPCStub) record(kind string, md metadata.MD, payload []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if vals := md.Get("x-api-key"); len(vals) > 0 {
		s.headerToken = vals[0]
	}
	if kind == "trace" {
		s.traceReqs = append(s.traceReqs, payload)
	} else {
		s.metricReqs = append(s.metricReqs, payload)
	}
}

func TestOTLPGRPCExportTracesAndMetrics(t *testing.T) {
	stub := &otlpGRPCStub{}
	gs := grpc.NewServer(grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		var raw []byte
		if err := stream.RecvMsg(&raw); err != nil {
			return err
		}
		md, _ := metadata.FromIncomingContext(stream.Context())
		method, _ := grpc.MethodFromServerStream(stream)
		if strings.Contains(method, "TraceService") {
			stub.record("trace", md, raw)
		} else {
			stub.record("metric", md, raw)
		}
		return stream.SendMsg([]byte{})
	}), grpc.ForceServerCodec(rawProtoCodec{}))

	ln := newPipeListener()
	go func() { _ = gs.Serve(ln) }()
	defer gs.Stop()

	mreg, _ := metrics.NewRegistry()
	mreg.Gauge("joyconnect_test_gauge", "g").Set(42)

	prov, err := NewProvider(ProviderOptions{
		Config: config.OTelConfig{
			Enabled:        true,
			Protocol:       "grpc",
			Endpoint:       "127.0.0.1:4317",
			Insecure:       true,
			SampleRatio:    1.0,
			ExportInterval: config.Duration(time.Hour),
			Headers:        map[string]string{"x-api-key": "secret-key"},
		},
		Metrics:     mreg,
		DialContext: ln.dial,
	})
	if err != nil {
		t.Fatalf("NewProvider(grpc): %v", err)
	}
	defer func() { _ = prov.Shutdown(context.Background()) }()

	_, sp := prov.StartSpan(context.Background(), "mllp.ingest", SpanKindConsumer, AttrString("flow.id", "f-grpc"))
	sp.End()

	if err := prov.Flush(context.Background()); err != nil {
		t.Fatalf("Flush(grpc): %v", err)
	}

	stub.mu.Lock()
	defer stub.mu.Unlock()
	if stub.headerToken != "secret-key" {
		t.Fatalf("gRPC metadata x-api-key = %q", stub.headerToken)
	}
	if len(stub.traceReqs) != 1 || len(stub.metricReqs) != 1 {
		t.Fatalf("expected 1 gRPC trace + 1 gRPC metric export, got %d / %d", len(stub.traceReqs), len(stub.metricReqs))
	}
	if !bytes.Contains(stub.traceReqs[0], []byte("f-grpc")) || !bytes.Contains(stub.metricReqs[0], []byte("joyconnect_test_gauge")) {
		t.Fatal("missing expected span/metric bytes in gRPC OTLP payload")
	}
}
