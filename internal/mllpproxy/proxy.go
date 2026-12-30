// SPDX-License-Identifier: MPL-2.0

// Package mllpproxy implements the edge MLLP-to-TLS/mTLS tunnel proxy specified
// in docs/spec/mllp-proxy.md, reusing internal/connector/mllp and internal/metrics.
package mllpproxy

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/connector/mllp"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
)

var (
	ErrNonLoopbackListen = errors.New("mllpproxy: non-loopback listen address requires allow_non_loopback=true")
	ErrNoTunnels         = errors.New("mllpproxy: at least one tunnel must be configured")
	ErrUnsupportedMode   = errors.New("mllpproxy: tunnel mode must be \"mllp\" or \"tcp\"")
)

// TunnelTLSOverride lets callers/tests provide in-memory PEMs alongside ProxyTunnelConfig.
type TunnelTLSOverride struct {
	CAPEM         []byte
	ClientCertPEM []byte
	ClientKeyPEM  []byte
	IUnderstand   bool
}

// Options configures a Proxy instance (optional test hooks, metrics registry, overrides).
type Options struct {
	Logger        *slog.Logger
	Registry      *metrics.Registry
	DialContext   func(ctx context.Context, network, addr string) (net.Conn, error)
	Listen        func(network, addr string) (net.Listener, error)
	TLSOverrides  map[string]TunnelTLSOverride
	AllowedCIDRs  []string
	MaxConnsPerIP int
	AdminToken    string // optional bearer token protecting /healthz and /metrics
	IdleTimeout   time.Duration
	WriteTimeout  time.Duration
}

type tunnelMetrics struct {
	connsOpen     *metrics.Gauge
	connAccepted  *metrics.Counter
	connRejMax    *metrics.Counter
	connUpFailed  *metrics.Counter
	connTLSFailed *metrics.Counter
	framesOut     *metrics.Counter
	framesAck     *metrics.Counter
	bytesOut      *metrics.Counter
	bytesIn       *metrics.Counter
	frameErrs     *metrics.Counter
	ackLatency    *metrics.Histogram
	tlsHandshake  *metrics.Histogram
	certExpiryCA  *metrics.Gauge
	certExpiryCli *metrics.Gauge
}

func newTunnelMetrics(reg *metrics.Registry, name string) *tunnelMetrics {
	if reg == nil {
		reg, _ = metrics.NewRegistry()
	}
	return &tunnelMetrics{
		connsOpen:     reg.GaugeVec("joyconnect_proxy_connections_open", "Open proxy connections", "tunnel").With(name),
		connAccepted:  reg.CounterVec("joyconnect_proxy_connections_total", "Proxy connections by result", "tunnel", "result").With(name, "accepted"),
		connRejMax:    reg.CounterVec("joyconnect_proxy_connections_total", "Proxy connections by result", "tunnel", "result").With(name, "rejected_max"),
		connUpFailed:  reg.CounterVec("joyconnect_proxy_connections_total", "Proxy connections by result", "tunnel", "result").With(name, "upstream_failed"),
		connTLSFailed: reg.CounterVec("joyconnect_proxy_connections_total", "Proxy connections by result", "tunnel", "result").With(name, "tls_failed"),
		framesOut:     reg.CounterVec("joyconnect_proxy_frames_forwarded_total", "Forwarded MLLP frames", "tunnel", "dir").With(name, "out"),
		framesAck:     reg.CounterVec("joyconnect_proxy_frames_forwarded_total", "Forwarded MLLP frames", "tunnel", "dir").With(name, "ack"),
		bytesOut:      reg.CounterVec("joyconnect_proxy_bytes_total", "Proxied bytes", "tunnel", "dir").With(name, "out"),
		bytesIn:       reg.CounterVec("joyconnect_proxy_bytes_total", "Proxied bytes", "tunnel", "dir").With(name, "in"),
		frameErrs:     reg.CounterVec("joyconnect_proxy_frame_errors_total", "Proxy frame errors", "tunnel", "kind").With(name, "error"),
		ackLatency:    reg.HistogramVec("joyconnect_proxy_ack_latency_seconds", "Upstream ACK round-trip latency", nil, "tunnel").With(name),
		tlsHandshake:  reg.HistogramVec("joyconnect_proxy_tls_handshake_seconds", "Upstream TLS handshake duration", nil, "tunnel").With(name),
		certExpiryCA:  reg.GaugeVec("joyconnect_proxy_tls_cert_expiry_timestamp_seconds", "Certificate expiry timestamp", "tunnel", "role").With(name, "ca"),
		certExpiryCli: reg.GaugeVec("joyconnect_proxy_tls_cert_expiry_timestamp_seconds", "Certificate expiry timestamp", "tunnel", "role").With(name, "client"),
	}
}

// TunnelStatus summarizes live runtime status for one tunnel.
type TunnelStatus struct {
	Name      string `json:"name"`
	Listen    string `json:"listen"`
	Target    string `json:"target"`
	Mode      string `json:"mode"`
	Listening bool   `json:"listening"`
	OpenConns int64  `json:"open_conns"`
	LastTLS   string `json:"last_tls,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

// Tunnel runs a single local-loopback -> upstream TLS proxy tunnel.
type Tunnel struct {
	cfg           config.ProxyTunnelConfig
	override      TunnelTLSOverride
	logger        *slog.Logger
	metrics       *tunnelMetrics
	dialFn        func(ctx context.Context, network, addr string) (net.Conn, error)
	cidrs         []netip.Prefix
	maxConnsPerIP int
	idleTimeout   time.Duration
	writeTimeout  time.Duration

	tlsCfg    atomic.Pointer[tls.Config]
	openConns atomic.Int64
	listening atomic.Bool
	lastTLS   atomic.Value
	lastErr   atomic.Value

	mu       sync.Mutex
	ln       net.Listener
	active   map[net.Conn]struct{}
	ipCounts map[string]int
	wg       sync.WaitGroup
	stopping atomic.Bool
}

// Proxy orchestrates all configured MLLP proxy tunnels and the optional loopback admin server.
type Proxy struct {
	cfg        config.ProxyConfig
	logger     *slog.Logger
	registry   *metrics.Registry
	listenFn   func(network, addr string) (net.Listener, error)
	adminToken string
	tunnels    []*Tunnel

	adminMu  sync.Mutex
	adminSrv *http.Server
}

// ValidateListenAddress verifies addr is loopback unless allowNonLoopback is true.
func ValidateListenAddress(addr string, allowNonLoopback bool) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 0 || p > 65535 {
		return fmt.Errorf("invalid listen port in %q", addr)
	}
	if allowNonLoopback {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("%w: %q", ErrNonLoopbackListen, addr)
	}
	return nil
}

// New constructs and validates a Proxy from ProxyConfig and Options.
func New(cfg config.ProxyConfig, opts Options) (*Proxy, error) {
	if len(cfg.Tunnels) == 0 {
		return nil, ErrNoTunnels
	}
	if cfg.Admin.Listen != "" {
		if err := ValidateListenAddress(cfg.Admin.Listen, false); err != nil {
			return nil, fmt.Errorf("admin.listen %w", err)
		}
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	reg := opts.Registry
	if reg == nil {
		reg, _ = metrics.NewRegistry()
	}
	dialFn := opts.DialContext
	if dialFn == nil {
		d := &net.Dialer{}
		dialFn = d.DialContext
	}
	listenFn := opts.Listen
	if listenFn == nil {
		listenFn = net.Listen
	}

	cidrs := make([]netip.Prefix, 0, len(opts.AllowedCIDRs))
	for _, s := range opts.AllowedCIDRs {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("mllpproxy: invalid allowed_cidr %q: %w", s, err)
		}
		cidrs = append(cidrs, pfx)
	}
	maxPerIP := opts.MaxConnsPerIP
	if maxPerIP <= 0 {
		maxPerIP = 25
	}
	defIdle := opts.IdleTimeout
	if defIdle <= 0 {
		defIdle = 5 * time.Minute
	}
	defWrite := opts.WriteTimeout
	if defWrite <= 0 {
		defWrite = 30 * time.Second
	}

	p := &Proxy{
		cfg:        cfg,
		logger:     logger,
		registry:   reg,
		listenFn:   listenFn,
		adminToken: opts.AdminToken,
		tunnels:    make([]*Tunnel, 0, len(cfg.Tunnels)),
	}

	for _, tc := range cfg.Tunnels {
		if tc.Mode == "" {
			tc.Mode = "mllp"
		}
		if tc.Mode != "mllp" && tc.Mode != "tcp" {
			return nil, fmt.Errorf("%w: tunnel %q has mode %q", ErrUnsupportedMode, tc.Name, tc.Mode)
		}
		if err := ValidateListenAddress(tc.Listen, tc.AllowNonLoopback); err != nil {
			return nil, fmt.Errorf("tunnel %q: %w", tc.Name, err)
		}
		if tc.Target == "" {
			return nil, fmt.Errorf("tunnel %q: target must not be empty", tc.Name)
		}
		ov := opts.TLSOverrides[tc.Name]
		t := &Tunnel{
			cfg:           tc,
			override:      ov,
			logger:        logger.With("tunnel", tc.Name),
			metrics:       newTunnelMetrics(reg, tc.Name),
			dialFn:        dialFn,
			cidrs:         cidrs,
			maxConnsPerIP: maxPerIP,
			idleTimeout:   defIdle,
			writeTimeout:  defWrite,
			active:        make(map[net.Conn]struct{}),
			ipCounts:      make(map[string]int),
		}
		if err := t.ReloadTLS(); err != nil {
			return nil, fmt.Errorf("tunnel %q TLS config: %w", tc.Name, err)
		}
		p.tunnels = append(p.tunnels, t)
	}
	return p, nil
}

// Registry returns the proxy metrics registry.
func (p *Proxy) Registry() *metrics.Registry { return p.registry }

// Tunnels returns the configured Tunnel slice.
func (p *Proxy) Tunnels() []*Tunnel { return p.tunnels }

// ReloadTLS refreshes upstream TLS configs for every tunnel atomically.
func (p *Proxy) ReloadTLS() error {
	for _, t := range p.tunnels {
		if err := t.ReloadTLS(); err != nil {
			return err
		}
	}
	return nil
}

// ReloadTLS builds and swaps the tunnel's upstream *tls.Config atomically.
func (t *Tunnel) ReloadTLS() error {
	targetHost := t.cfg.Target
	if h, _, err := net.SplitHostPort(t.cfg.Target); err == nil {
		targetHost = h
	}
	cliCfg := mllp.ClientTLSConfig{
		Enabled:            true,
		CAFile:             t.cfg.TLS.CAFile,
		CAPEM:              t.override.CAPEM,
		ClientCertFile:     t.cfg.TLS.CertFile,
		ClientKeyFile:      t.cfg.TLS.KeyFile,
		ClientCertPEM:      t.override.ClientCertPEM,
		ClientKeyPEM:       t.override.ClientKeyPEM,
		MinVersion:         t.cfg.TLS.MinVersion,
		ServerName:         t.cfg.TLS.ServerName,
		PinSHA256:          t.cfg.TLS.PinSHA256,
		InsecureSkipVerify: t.cfg.TLS.InsecureSkipVerify,
		IUnderstand:        t.override.IUnderstand,
	}
	tc, err := mllp.BuildClientTLSConfig(cliCfg, targetHost)
	if err != nil {
		return err
	}
	if len(tc.Certificates) > 0 && tc.Certificates[0].Leaf != nil {
		t.metrics.certExpiryCli.Set(float64(tc.Certificates[0].Leaf.NotAfter.Unix()))
	}
	t.tlsCfg.Store(tc)
	return nil
}

// Status returns a snapshot of TunnelStatus.
func (t *Tunnel) Status() TunnelStatus {
	var lt, le string
	if v := t.lastTLS.Load(); v != nil {
		lt = v.(string)
	}
	if v := t.lastErr.Load(); v != nil {
		le = v.(string)
	}
	return TunnelStatus{
		Name:      t.cfg.Name,
		Listen:    t.cfg.Listen,
		Target:    t.cfg.Target,
		Mode:      t.cfg.Mode,
		Listening: t.listening.Load(),
		OpenConns: t.openConns.Load(),
		LastTLS:   lt,
		LastError: le,
	}
}

// Start binds all configured tunnel listeners (and optional admin HTTP endpoint) and runs until ctx cancels or Stop is called.
func (p *Proxy) Start(ctx context.Context) error {
	var errCh = make(chan error, len(p.tunnels)+1)
	var wg sync.WaitGroup

	for _, t := range p.tunnels {
		ln, err := p.listenFn("tcp", t.cfg.Listen)
		if err != nil {
			_ = p.Stop(context.Background())
			return fmt.Errorf("listen tunnel %q on %s: %w", t.cfg.Name, t.cfg.Listen, err)
		}
		wg.Add(1)
		go func(tun *Tunnel, l net.Listener) {
			defer wg.Done()
			if err := tun.Serve(ctx, l); err != nil {
				errCh <- err
			}
		}(t, ln)
	}

	if p.cfg.Admin.Listen != "" {
		ln, err := p.listenFn("tcp", p.cfg.Admin.Listen)
		if err != nil {
			_ = p.Stop(context.Background())
			return fmt.Errorf("listen admin on %s: %w", p.cfg.Admin.Listen, err)
		}
		srv := &http.Server{
			Handler:           p.AdminHandler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		p.adminMu.Lock()
		p.adminSrv = srv
		p.adminMu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	<-ctx.Done()
	stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = p.Stop(stopCtx)
	wg.Wait()

	select {
	case err := <-errCh:
		return err
	default:
		return nil
	}
}

// Stop shuts down all tunnels and the admin endpoint gracefully.
func (p *Proxy) Stop(ctx context.Context) error {
	p.adminMu.Lock()
	srv := p.adminSrv
	p.adminMu.Unlock()
	var firstErr error
	if srv != nil {
		if err := srv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, t := range p.tunnels {
		if err := t.Stop(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// AdminHandler exposes `/healthz` and `/metrics` for loopback monitoring.
func (p *Proxy) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		statuses := make([]TunnelStatus, 0, len(p.tunnels))
		allUp := len(p.tunnels) > 0
		for _, t := range p.tunnels {
			st := t.Status()
			if !st.Listening {
				allUp = false
			}
			if st.LastError != "" {
				st.LastError = "error"
			}
			statuses = append(statuses, st)
		}
		w.Header().Set("Content-Type", "application/json")
		if !allUp {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":      allUp,
			"tunnels": statuses,
		})
	})
	mux.Handle("GET /metrics", p.registry.Handler())
	if p.adminToken == "" {
		return mux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		authz := r.Header.Get("Authorization")
		if !strings.HasPrefix(authz, prefix) || subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(authz, prefix)), []byte(p.adminToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// TestTLS probes each configured upstream TLS target without listening locally.
func (p *Proxy) TestTLS(ctx context.Context) error {
	for _, t := range p.tunnels {
		conn, peer, err := t.dialUpstreamTLS(ctx)
		if err != nil {
			return fmt.Errorf("tunnel %q TLS check to %s failed: %w", t.cfg.Name, t.cfg.Target, err)
		}
		_ = conn.Close()
		t.logger.Info("TLS check passed", "target", t.cfg.Target, "version", peer.Version, "cipher", peer.Cipher)
	}
	return nil
}

// Serve accepts local connections on ln until Stop is called or ctx cancels.
func (t *Tunnel) Serve(ctx context.Context, ln net.Listener) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	t.mu.Lock()
	t.ln = ln
	t.mu.Unlock()
	t.listening.Store(true)
	defer t.listening.Store(false)

	go func() {
		<-runCtx.Done()
		t.stopping.Store(true)
		_ = ln.Close()
	}()

	maxConns := t.cfg.MaxConnections
	if maxConns <= 0 {
		maxConns = 100
	}

	for {
		localConn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || t.stopping.Load() || runCtx.Err() != nil {
				return nil
			}
			t.lastErr.Store(err.Error())
			continue
		}

		if !t.cidrAllowed(localConn.RemoteAddr()) {
			t.metrics.connRejMax.Inc()
			_ = localConn.Close()
			continue
		}

		ip := extractProxyIP(localConn.RemoteAddr())
		t.mu.Lock()
		if t.stopping.Load() || int(t.openConns.Load()) >= maxConns || (t.maxConnsPerIP > 0 && ip != "" && t.ipCounts[ip] >= t.maxConnsPerIP) {
			t.mu.Unlock()
			t.metrics.connRejMax.Inc()
			_ = localConn.Close()
			continue
		}
		t.openConns.Add(1)
		t.metrics.connsOpen.Inc()
		if t.ipCounts == nil {
			t.ipCounts = make(map[string]int)
		}
		if ip != "" {
			t.ipCounts[ip]++
		}
		t.active[localConn] = struct{}{}
		t.mu.Unlock()

		t.metrics.connAccepted.Inc()
		t.wg.Add(1)
		go func(c net.Conn, remoteIP string) {
			defer t.wg.Done()
			defer func() {
				t.mu.Lock()
				delete(t.active, c)
				if remoteIP != "" && t.ipCounts[remoteIP] > 0 {
					t.ipCounts[remoteIP]--
					if t.ipCounts[remoteIP] == 0 {
						delete(t.ipCounts, remoteIP)
					}
				}
				t.mu.Unlock()
				t.openConns.Add(-1)
				t.metrics.connsOpen.Dec()
				_ = c.Close()
			}()
			t.handleConn(runCtx, c)
		}(localConn, ip)
	}
}

// Stop closes the listener and waits for active connections to finish or ctx to expire.
func (t *Tunnel) Stop(ctx context.Context) error {
	t.stopping.Store(true)
	t.mu.Lock()
	ln := t.ln
	t.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}

	done := make(chan struct{})
	go func() {
		t.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		t.mu.Lock()
		for c := range t.active {
			_ = c.Close()
		}
		t.mu.Unlock()
		<-done
		return ctx.Err()
	}
}

func (t *Tunnel) dialUpstreamTLS(ctx context.Context) (*tls.Conn, mllp.PeerInfo, error) {
	connTimeout := time.Duration(t.cfg.ConnectTimeout)
	if connTimeout <= 0 {
		connTimeout = 10 * time.Second
	}
	dCtx, cancel := context.WithTimeout(ctx, connTimeout)
	defer cancel()

	rawConn, err := t.dialFn(dCtx, "tcp", t.cfg.Target)
	if err != nil {
		t.metrics.connUpFailed.Inc()
		t.lastErr.Store(err.Error())
		return nil, mllp.PeerInfo{}, err
	}

	tc := tls.Client(rawConn, t.tlsCfg.Load())
	hsStart := time.Now()
	if err := tc.HandshakeContext(dCtx); err != nil {
		t.metrics.tlsHandshake.Observe(time.Since(hsStart).Seconds())
		t.metrics.connTLSFailed.Inc()
		t.lastErr.Store(err.Error())
		_ = rawConn.Close()
		return nil, mllp.PeerInfo{}, err
	}
	t.metrics.tlsHandshake.Observe(time.Since(hsStart).Seconds())
	peer := mllp.ExtractPeerInfo(tc)
	t.lastTLS.Store(peer.Version + " " + peer.Cipher)
	return tc, peer, nil
}

func (t *Tunnel) handleConn(ctx context.Context, localConn net.Conn) {
	upstreamConn, _, err := t.dialUpstreamTLS(ctx)
	if err != nil {
		t.logger.Warn("upstream dial/TLS failed; closing local connection", "error", err)
		return
	}
	defer upstreamConn.Close()

	if t.cfg.Mode == "tcp" {
		t.pipeTCP(localConn, upstreamConn)
		return
	}
	t.pipeMLLP(ctx, localConn, upstreamConn)
}

func (t *Tunnel) pipeMLLP(ctx context.Context, localConn, upstreamConn net.Conn) {
	framing := mllp.Framing{
		Start:      t.cfg.Framing.Start,
		End1:       t.cfg.Framing.End1,
		End2:       t.cfg.Framing.End2,
		LenientEnd: t.cfg.Framing.LenientEnd,
	}
	maxSize := int(t.cfg.MaxMessageSize)
	if maxSize <= 0 {
		maxSize = mllp.DefaultMaxFrameSize
	}
	writeTimeout := time.Duration(t.cfg.WriteTimeout)
	if writeTimeout <= 0 {
		writeTimeout = t.writeTimeout
		if writeTimeout <= 0 {
			writeTimeout = 30 * time.Second
		}
	}
	idleTimeout := time.Duration(t.cfg.IdleTimeout)
	if idleTimeout <= 0 {
		idleTimeout = t.idleTimeout
		if idleTimeout <= 0 {
			idleTimeout = 5 * time.Minute
		}
	}
	recvTimeout := time.Duration(t.cfg.ReceiveTimeout)
	if recvTimeout <= 0 {
		recvTimeout = 30 * time.Second
	}
	respTimeout := time.Duration(t.cfg.ResponseTimeout)
	if respTimeout <= 0 {
		respTimeout = 30 * time.Second
	}

	localReader := mllp.NewFrameReader(localConn, mllp.ReaderOptions{
		Framing:        framing,
		MaxFrameSize:   maxSize,
		IdleTimeout:    idleTimeout,
		ReceiveTimeout: recvTimeout,
	})
	upReader := mllp.NewFrameReader(upstreamConn, mllp.ReaderOptions{
		Framing:        framing,
		MaxFrameSize:   maxSize,
		IdleTimeout:    respTimeout,
		ReceiveTimeout: respTimeout,
	})

	for {
		if ctx.Err() != nil {
			return
		}
		frame, err := localReader.Next()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				t.metrics.frameErrs.Inc()
				t.lastErr.Store(err.Error())
				t.logger.Debug("local frame read ended", "error", err)
			}
			return
		}
		t.metrics.bytesOut.Add(uint64(len(frame)))

		start := time.Now()
		if err := mllp.WriteFrame(upstreamConn, framing, frame, writeTimeout); err != nil {
			t.metrics.frameErrs.Inc()
			t.lastErr.Store(err.Error())
			t.logger.Warn("upstream frame write failed; closing tunnel connection", "bytes", len(frame), "error", err)
			return
		}
		t.metrics.framesOut.Inc()

		if !t.cfg.ExpectACK {
			continue
		}

		ack, err := upReader.Next()
		t.metrics.ackLatency.Observe(time.Since(start).Seconds())
		if err != nil {
			t.metrics.frameErrs.Inc()
			t.lastErr.Store(err.Error())
			t.logger.Warn("upstream ACK read failed or timed out; closing tunnel connection", "error", err)
			return
		}
		t.metrics.bytesIn.Add(uint64(len(ack)))

		if err := mllp.WriteFrame(localConn, framing, ack, writeTimeout); err != nil {
			t.metrics.frameErrs.Inc()
			t.lastErr.Store(err.Error())
			t.logger.Debug("local ACK write failed", "bytes", len(ack), "error", err)
			return
		}
		t.metrics.framesAck.Inc()
	}
}

func (t *Tunnel) pipeTCP(localConn, upstreamConn net.Conn) {
	idleTO := time.Duration(t.cfg.IdleTimeout)
	if idleTO <= 0 {
		idleTO = t.idleTimeout
		if idleTO <= 0 {
			idleTO = 5 * time.Minute
		}
	}
	writeTO := time.Duration(t.cfg.WriteTimeout)
	if writeTO <= 0 {
		writeTO = t.writeTimeout
		if writeTO <= 0 {
			writeTO = 30 * time.Second
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)

	copySide := func(dst, src net.Conn, counter *metrics.Counter) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			_ = src.SetReadDeadline(time.Now().Add(idleTO))
			n, err := src.Read(buf)
			if n > 0 {
				counter.Add(uint64(n))
				written := 0
				for written < n {
					_ = dst.SetWriteDeadline(time.Now().Add(writeTO))
					wn, wErr := dst.Write(buf[written:n])
					written += wn
					if wErr != nil {
						_ = localConn.Close()
						_ = upstreamConn.Close()
						return
					}
				}
			}
			if err != nil {
				_ = localConn.Close()
				_ = upstreamConn.Close()
				return
			}
		}
	}

	go copySide(upstreamConn, localConn, t.metrics.bytesOut)
	go copySide(localConn, upstreamConn, t.metrics.bytesIn)
	wg.Wait()
}

func (t *Tunnel) cidrAllowed(addr net.Addr) bool {
	if len(t.cidrs) == 0 {
		return true
	}
	if addr == nil {
		return false
	}
	ip, err := netip.ParseAddr(extractProxyIP(addr))
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range t.cidrs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func extractProxyIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	h, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return h
}

// CheckFilePermissions returns a warning message if keyPath is group/world readable on POSIX platforms.
func CheckFilePermissions(keyPath string) string {
	if runtime.GOOS == "windows" || keyPath == "" {
		return ""
	}
	st, err := os.Stat(keyPath)
	if err != nil {
		return ""
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Sprintf("key file %q permissions %o are overly permissive", keyPath, st.Mode().Perm())
	}
	return ""
}
