// SPDX-License-Identifier: MPL-2.0

package telemetry

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

const (
	scopeName            = "github.com/pjlammertyn/joy-connect"
	defaultExportTimeout = 5 * time.Second
	maxQueuedSpans       = 2048
	exportBatchSize      = 128

	grpcTraceMethod   = "/opentelemetry.proto.collector.trace.v1.TraceService/Export"
	grpcMetricsMethod = "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export"
)

// ProviderOptions configures the opt-in OTel telemetry Provider.
type ProviderOptions struct {
	Config         config.OTelConfig
	ServiceVersion string
	InstanceID     string
	Metrics        *metrics.Registry
	Clock          clock.Clock
	Logger         *slog.Logger
	HTTPClient     *http.Client
	DialContext    func(ctx context.Context, addr string) (net.Conn, error)
}

// Provider manages OTLP span batching, metrics export, and trace sampling (§16.1.17).
type Provider struct {
	enabled       bool
	protocol      string
	endpoint      string
	headers       map[string]string
	sampleRatio   float64
	propagateHL7  bool
	exportInt     time.Duration
	scopeVer      string
	resourceAttrs []Attribute

	clk    clock.Clock
	log    *slog.Logger
	mreg   *metrics.Registry
	http   *http.Client
	dialFn func(ctx context.Context, addr string) (net.Conn, error)
	tlsCfg *tls.Config
	insec  bool

	grpcMu   sync.Mutex
	grpcConn *grpc.ClientConn

	mu        sync.Mutex
	queue     []spanRecord
	flushCh   chan chan error
	stopCh    chan struct{}
	doneCh    chan struct{}
	closeOnce sync.Once
}

// NewProvider initializes the OTLP telemetry provider. When opts.Config.Enabled is false,
// returns an inactive zero-overhead Provider with no background goroutines.
func NewProvider(opts ProviderOptions) (*Provider, error) {
	cfg := opts.Config
	clk := opts.Clock
	if clk == nil {
		clk = clock.Real()
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	if !cfg.Enabled {
		return &Provider{enabled: false, clk: clk, log: log}, nil
	}

	proto := strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if proto == "" {
		proto = "http"
	}
	if proto != "http" && proto != "grpc" {
		return nil, fmt.Errorf("unsupported telemetry.otel.protocol %q", cfg.Protocol)
	}
	svcName := strings.TrimSpace(cfg.ServiceName)
	if svcName == "" {
		svcName = "joy-connect"
	}
	ratio := cfg.SampleRatio
	if ratio <= 0 {
		ratio = 1.0
	} else if ratio > 1.0 {
		ratio = 1.0
	}
	expInt := cfg.ExportInterval.Std()
	if expInt <= 0 {
		expInt = 15 * time.Second
	}

	endpoint := strings.TrimSpace(cfg.Endpoint)
	if strings.HasPrefix(strings.ToLower(endpoint), "http://") && !cfg.Insecure {
		return nil, fmt.Errorf("insecure http:// telemetry.otel.endpoint %q requires insecure=true", endpoint)
	}
	if endpoint == "" && proto == "http" && !cfg.Insecure {
		return nil, fmt.Errorf("empty telemetry.otel.endpoint defaults to insecure http://localhost:4318 and requires insecure=true")
	}

	var tlsCfg *tls.Config
	if !cfg.Insecure || cfg.TLS.CertFile != "" || cfg.TLS.ClientCAFile != "" {
		var err error
		tlsCfg, err = buildClientTLS(cfg.TLS)
		if err != nil {
			return nil, fmt.Errorf("build otel tls config: %w", err)
		}
	}

	hc := opts.HTTPClient
	if hc == nil {
		tr := &http.Transport{TLSClientConfig: tlsCfg}
		hc = &http.Client{Timeout: defaultExportTimeout, Transport: tr}
	}

	resAttrs := []Attribute{
		AttrString("service.name", svcName),
	}
	if strings.TrimSpace(opts.ServiceVersion) != "" {
		resAttrs = append(resAttrs, AttrString("service.version", strings.TrimSpace(opts.ServiceVersion)))
	}
	if strings.TrimSpace(opts.InstanceID) != "" {
		resAttrs = append(resAttrs, AttrString("service.instance.id", strings.TrimSpace(opts.InstanceID)))
	}

	hdrs := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		hdrs[k] = v
	}

	p := &Provider{
		enabled:       true,
		protocol:      proto,
		endpoint:      strings.TrimSpace(cfg.Endpoint),
		headers:       hdrs,
		sampleRatio:   ratio,
		propagateHL7:  cfg.PropagateHL7,
		exportInt:     expInt,
		scopeVer:      opts.ServiceVersion,
		resourceAttrs: resAttrs,
		clk:           clk,
		log:           log,
		mreg:          opts.Metrics,
		http:          hc,
		dialFn:        opts.DialContext,
		tlsCfg:        tlsCfg,
		insec:         cfg.Insecure,
		flushCh:       make(chan chan error, 8),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}
	go p.loop()
	return p, nil
}

// Enabled reports whether OTLP export is enabled.
func (p *Provider) Enabled() bool { return p != nil && p.enabled }

// PropagateHL7 reports whether W3C traceparent propagation in HL7/flow maps is enabled.
func (p *Provider) PropagateHL7() bool { return p != nil && p.enabled && p.propagateHL7 }

// Span represents an active instrumentation span. Nil-safe when telemetry is disabled.
type Span struct {
	p            *Provider
	sc           SpanContext
	parentSpanID [8]byte
	hasParent    bool
	sampled      bool
	name         string
	kind         SpanKind
	startNs      uint64
	mu           sync.Mutex
	attrs        []Attribute
	statusCode   SpanStatusCode
	statusMsg    string
	ended        bool
}

// StartSpan begins a child span using any upstream W3C SpanContext in ctx and binds
// trace_id/span_id onto ctx for slog correlation.
func (p *Provider) StartSpan(ctx context.Context, name string, kind SpanKind, attrs ...Attribute) (context.Context, *Span) {
	if p == nil || !p.enabled {
		return ctx, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	parent := SpanContextFromContext(ctx)
	var traceID [16]byte
	var parentSpanID [8]byte
	var hasParent bool
	var traceState string
	var sampled bool

	if parent.Valid {
		traceID = parent.TraceID
		parentSpanID = parent.SpanID
		hasParent = true
		traceState = parent.TraceState
		sampled = parent.IsSampled()
	} else {
		traceID = newRandomTraceID()
		sampled = p.shouldSample(traceID)
	}

	spanID := newRandomSpanID()
	var flags byte
	if sampled {
		flags = 0x01
	}
	child := SpanContext{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: flags,
		TraceState: traceState,
		Valid:      true,
	}
	ctx = ContextWithSpanContext(ctx, child)

	sp := &Span{
		p:            p,
		sc:           child,
		parentSpanID: parentSpanID,
		hasParent:    hasParent,
		sampled:      sampled,
		name:         name,
		kind:         kind,
		startNs:      uint64(p.clk.Now().UnixNano()),
		attrs:        FilterAttributes(attrs),
	}
	return ctx, sp
}

// SpanContext returns the SpanContext of this span.
func (s *Span) SpanContext() SpanContext {
	if s == nil {
		return SpanContext{}
	}
	return s.sc
}

// SetAttributes appends PHI-filtered attributes to the span.
func (s *Span) SetAttributes(attrs ...Attribute) {
	if s == nil || !s.sampled {
		return
	}
	filtered := FilterAttributes(attrs)
	if len(filtered) == 0 {
		return
	}
	s.mu.Lock()
	s.attrs = append(s.attrs, filtered...)
	s.mu.Unlock()
}

// RecordError marks the span status as ERROR with a sanitized structural error.type attribute.
func (s *Span) RecordError(err error) {
	if s == nil || err == nil || !s.sampled {
		return
	}
	errType := fmt.Sprintf("%T", err)
	s.mu.Lock()
	s.statusCode = StatusError
	s.statusMsg = errType
	s.attrs = append(s.attrs, FilterAttributes([]Attribute{AttrString("error.type", errType)})...)
	s.mu.Unlock()
}

// SetStatus sets the OTLP status code and optional sanitized non-PHI message.
func (s *Span) SetStatus(code SpanStatusCode, msg string) {
	if s == nil || !s.sampled {
		return
	}
	clean := sanitizeStatusMessage(msg)
	s.mu.Lock()
	s.statusCode = code
	s.statusMsg = clean
	s.mu.Unlock()
}

// End completes the span and enqueues it for OTLP export if sampled.
func (s *Span) End(attrs ...Attribute) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return
	}
	s.ended = true
	if len(attrs) > 0 && s.sampled {
		s.attrs = append(s.attrs, FilterAttributes(attrs)...)
	}
	rec := spanRecord{
		TraceID:      s.sc.TraceID,
		SpanID:       s.sc.SpanID,
		ParentSpanID: s.parentSpanID,
		HasParent:    s.hasParent,
		TraceState:   s.sc.TraceState,
		Name:         s.name,
		Kind:         s.kind,
		StartUnixNs:  s.startNs,
		EndUnixNs:    uint64(s.p.clk.Now().UnixNano()),
		Attributes:   append([]Attribute(nil), s.attrs...),
		StatusCode:   s.statusCode,
		StatusMsg:    s.statusMsg,
	}
	sampled := s.sampled
	p := s.p
	s.mu.Unlock()

	if sampled {
		p.enqueueSpan(rec)
	}
}

func (p *Provider) shouldSample(traceID [16]byte) bool {
	if p.sampleRatio >= 1.0 {
		return true
	}
	if p.sampleRatio <= 0 {
		return false
	}
	threshold := uint64(p.sampleRatio * float64(math.MaxUint64))
	val := binary.BigEndian.Uint64(traceID[8:])
	return val < threshold
}

func (p *Provider) enqueueSpan(rec spanRecord) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.queue) >= maxQueuedSpans {
		// Drop oldest entry under backpressure to stay bounded.
		copy(p.queue, p.queue[1:])
		p.queue[len(p.queue)-1] = rec
		return
	}
	p.queue = append(p.queue, rec)
}

// Flush immediately exports any queued spans and current metrics snapshot.
func (p *Provider) Flush(ctx context.Context) error {
	if p == nil || !p.enabled {
		return nil
	}
	ch := make(chan error, 1)
	select {
	case p.flushCh <- ch:
	case <-p.doneCh:
		return p.exportOnce(ctx)
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-ch:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Shutdown flushes queued spans/metrics, closes gRPC connections, and stops background export.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil || !p.enabled {
		return nil
	}
	p.closeOnce.Do(func() {
		close(p.stopCh)
	})
	select {
	case <-p.doneCh:
	case <-ctx.Done():
		return ctx.Err()
	}
	p.grpcMu.Lock()
	conn := p.grpcConn
	p.grpcConn = nil
	p.grpcMu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

func (p *Provider) loop() {
	defer close(p.doneCh)
	t := time.NewTicker(p.exportInt)
	defer t.Stop()

	for {
		select {
		case <-t.C:
			expCtx, cancel := context.WithTimeout(context.Background(), defaultExportTimeout)
			_ = p.exportOnce(expCtx)
			cancel()
		case reply := <-p.flushCh:
			expCtx, cancel := context.WithTimeout(context.Background(), defaultExportTimeout)
			reply <- p.exportOnce(expCtx)
			cancel()
		case <-p.stopCh:
			expCtx, cancel := context.WithTimeout(context.Background(), defaultExportTimeout)
			_ = p.exportOnce(expCtx)
			cancel()
			return
		}
	}
}

func (p *Provider) exportOnce(ctx context.Context) error {
	var firstErr error
	for {
		p.mu.Lock()
		if len(p.queue) == 0 {
			p.mu.Unlock()
			break
		}
		n := len(p.queue)
		if n > exportBatchSize {
			n = exportBatchSize
		}
		batch := make([]spanRecord, n)
		copy(batch, p.queue[:n])
		p.queue = append(p.queue[:0], p.queue[n:]...)
		p.mu.Unlock()

		if err := p.exportSpans(ctx, batch); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if p.mreg != nil {
		if fams := p.mreg.Snapshot(); len(fams) > 0 {
			if err := p.exportMetrics(ctx, fams); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (p *Provider) exportSpans(ctx context.Context, spans []spanRecord) error {
	if p.protocol == "grpc" {
		body := encodeExportTraceProto(p.resourceAttrs, scopeName, p.scopeVer, spans)
		return p.invokeGRPC(ctx, grpcTraceMethod, body)
	}
	body, err := encodeExportTraceJSON(p.resourceAttrs, scopeName, p.scopeVer, spans)
	if err != nil {
		return err
	}
	return p.postHTTPJSON(ctx, "/v1/traces", body)
}

func (p *Provider) exportMetrics(ctx context.Context, families []metrics.MetricFamilySnapshot) error {
	nowNs := uint64(p.clk.Now().UnixNano())
	if p.protocol == "grpc" {
		body := encodeExportMetricsProto(p.resourceAttrs, scopeName, p.scopeVer, nowNs, families)
		return p.invokeGRPC(ctx, grpcMetricsMethod, body)
	}
	body, err := encodeExportMetricsJSON(p.resourceAttrs, scopeName, p.scopeVer, nowNs, families)
	if err != nil {
		return err
	}
	return p.postHTTPJSON(ctx, "/v1/metrics", body)
}

func (p *Provider) postHTTPJSON(ctx context.Context, suffix string, body []byte) error {
	target := resolveOTLPHTTPURL(p.endpoint, suffix)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range p.headers {
		req.Header.Set(k, v)
	}
	resp, err := p.http.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("otlp http %s status %d", suffix, resp.StatusCode)
	}
	return nil
}

func (p *Provider) invokeGRPC(ctx context.Context, method string, payload []byte) error {
	conn, err := p.getGRPCConn()
	if err != nil {
		return err
	}
	if len(p.headers) > 0 {
		md := metadata.New(p.headers)
		ctx = metadata.NewOutgoingContext(ctx, md)
	}
	var resp []byte
	return conn.Invoke(ctx, method, payload, &resp, grpc.ForceCodec(rawProtoCodec{}))
}

func (p *Provider) getGRPCConn() (*grpc.ClientConn, error) {
	p.grpcMu.Lock()
	defer p.grpcMu.Unlock()
	if p.grpcConn != nil {
		return p.grpcConn, nil
	}

	target := normalizeGRPCTarget(p.endpoint)
	if p.dialFn != nil && target != "" && !strings.Contains(target, ":///") {
		target = "passthrough:///" + target
	}
	var creds credentials.TransportCredentials
	if p.insec {
		creds = insecure.NewCredentials()
	} else {
		creds = credentials.NewTLS(p.tlsCfg)
	}
	dialOpts := []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(rawProtoCodec{})),
	}
	if p.dialFn != nil {
		dialOpts = append(dialOpts, grpc.WithContextDialer(p.dialFn))
	}
	conn, err := grpc.NewClient(target, dialOpts...)
	if err != nil {
		return nil, err
	}
	p.grpcConn = conn
	return conn, nil
}

func resolveOTLPHTTPURL(endpoint, suffix string) string {
	ep := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if ep == "" {
		ep = "http://localhost:4318"
	}
	if strings.HasSuffix(ep, suffix) {
		return ep
	}
	return ep + suffix
}

func normalizeGRPCTarget(endpoint string) string {
	ep := strings.TrimSpace(endpoint)
	if strings.Contains(ep, "://") {
		if u, err := url.Parse(ep); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return strings.TrimRight(ep, "/")
}

func buildClientTLS(cfg config.TLSConfig) (*tls.Config, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(cfg.CertFile) != "" && strings.TrimSpace(cfg.KeyFile) != "" {
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, err
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	if strings.TrimSpace(cfg.ClientCAFile) != "" {
		pemBytes, err := os.ReadFile(cfg.ClientCAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("invalid CA certificate PEM in %q", cfg.ClientCAFile)
		}
		tlsCfg.RootCAs = pool
	}
	return tlsCfg, nil
}
