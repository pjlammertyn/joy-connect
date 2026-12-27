// SPDX-License-Identifier: MPL-2.0

package mllp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
)

// ACKModePolicy controls listener acknowledgment mode (`original`, `enhanced`, `auto`).
type ACKModePolicy string

const (
	ACKModeOriginal ACKModePolicy = "original"
	ACKModeEnhanced ACKModePolicy = "enhanced"
	ACKModeAuto     ACKModePolicy = "auto"
)

// ListenerConfig configures an MLLP input listener (docs/spec/mllp.md §4).
type ListenerConfig struct {
	FlowID            string
	ConnectorName     string
	Framing           Framing
	MaxMessageSize    int
	MaxConnections    int
	MaxConnsPerIP     int
	ConsecutiveErrors int
	IdleTimeout       time.Duration
	ReceiveTimeout    time.Duration
	WriteTimeout      time.Duration
	HandshakeTimeout  time.Duration
	AllowedCIDRs      []string
	ExpectACK         *bool
	ACKMode           ACKModePolicy
	NAKOnError        hl7v2.AckCode
	ACKErrorDetail    bool
	TLS               ServerTLSConfig
	Registry          *metrics.Registry
}

func (c ListenerConfig) expectACK() bool {
	if c.ExpectACK == nil {
		return true
	}
	return *c.ExpectACK
}

// InboundMessage is delivered sequentially per connection from Listener to Dispatcher.
type InboundMessage struct {
	Raw          []byte
	SourceMap    map[string]string
	ConnectionID string
	FrameSeq     uint64
}

// DispatchResult carries the engine response back to the MLLP listener.
type DispatchResult struct {
	ACK      []byte // complete response frame payload if already built by engine
	Accepted bool
}

// Dispatcher handles inbound MLLP payloads (blocking on queue backpressure).
type Dispatcher interface {
	Dispatch(ctx context.Context, msg InboundMessage) (DispatchResult, error)
}

// ErrBusy signals temporary engine overload / shutdown to emit a retryable NAK.
var ErrBusy = errors.New("mllp: downstream temporarily unavailable")

// ListenerMetrics exposes MLLP listener counters, gauges, and histograms (docs/spec/mllp.md §7).
type ListenerMetrics struct {
	Registry      *metrics.Registry
	Connections   *metrics.Gauge
	ConnAccepted  *metrics.Counter
	ConnRejMax    *metrics.Counter
	ConnRejCIDR   *metrics.Counter
	ConnTLSFailed *metrics.Counter
	FramesRecv    *metrics.Counter
	FramesSent    *metrics.Counter
	FrameBytes    *metrics.Histogram
	ErrTooLarge   *metrics.Counter
	ErrIncomplete *metrics.Counter
	ErrProtocol   *metrics.Counter
	ErrGarbage    *metrics.Counter
	ErrResync     *metrics.Counter
	LenientFrames *metrics.Counter
	AckSentTotal  *metrics.Counter
	TLSHandshake  *metrics.Histogram
	TLSRejected   *metrics.Counter
	TLSCertExpiry *metrics.Gauge
}

func newListenerMetrics(reg *metrics.Registry, flow, conn string) *ListenerMetrics {
	if reg == nil {
		reg, _ = metrics.NewRegistry()
	}
	return &ListenerMetrics{
		Registry:      reg,
		Connections:   reg.GaugeVec("joyconnect_mllp_connections_open", "Open MLLP connections", "flow", "connector").With(flow, conn),
		ConnAccepted:  reg.CounterVec("joyconnect_mllp_connections_total", "MLLP connections by result", "flow", "connector", "result").With(flow, conn, "accepted"),
		ConnRejMax:    reg.CounterVec("joyconnect_mllp_connections_total", "MLLP connections by result", "flow", "connector", "result").With(flow, conn, "rejected_max"),
		ConnRejCIDR:   reg.CounterVec("joyconnect_mllp_connections_total", "MLLP connections by result", "flow", "connector", "result").With(flow, conn, "rejected_cidr"),
		ConnTLSFailed: reg.CounterVec("joyconnect_mllp_connections_total", "MLLP connections by result", "flow", "connector", "result").With(flow, conn, "tls_failed"),
		FramesRecv:    reg.CounterVec("joyconnect_mllp_frames_received_total", "Total MLLP frames received", "flow", "connector").With(flow, conn),
		FramesSent:    reg.CounterVec("joyconnect_mllp_frames_sent_total", "Total MLLP frames sent", "flow", "connector").With(flow, conn),
		FrameBytes:    reg.HistogramVec("joyconnect_mllp_frame_bytes", "MLLP frame sizes", []float64{128, 512, 1024, 4096, 16384, 65536, 1 << 20}, "flow", "connector").With(flow, conn),
		ErrTooLarge:   reg.CounterVec("joyconnect_mllp_frame_errors_total", "MLLP frame errors", "flow", "connector", "kind").With(flow, conn, "too_large"),
		ErrIncomplete: reg.CounterVec("joyconnect_mllp_frame_errors_total", "MLLP frame errors", "flow", "connector", "kind").With(flow, conn, "incomplete"),
		ErrProtocol:   reg.CounterVec("joyconnect_mllp_frame_errors_total", "MLLP frame errors", "flow", "connector", "kind").With(flow, conn, "protocol"),
		ErrGarbage:    reg.CounterVec("joyconnect_mllp_frame_errors_total", "MLLP frame errors", "flow", "connector", "kind").With(flow, conn, "garbage"),
		ErrResync:     reg.CounterVec("joyconnect_mllp_frame_errors_total", "MLLP frame errors", "flow", "connector", "kind").With(flow, conn, "resync"),
		LenientFrames: reg.CounterVec("joyconnect_mllp_lenient_frames_total", "Lenient MLLP end frames", "flow", "connector").With(flow, conn),
		AckSentTotal:  reg.CounterVec("joyconnect_mllp_ack_total", "MLLP ACK/NAK sent", "flow", "connector").With(flow, conn),
		TLSHandshake:  reg.HistogramVec("joyconnect_mllp_tls_handshake_seconds", "TLS handshake duration", nil, "flow", "connector").With(flow, conn),
		TLSRejected:   reg.CounterVec("joyconnect_mllp_tls_rejected_total", "TLS rejections", "flow", "connector").With(flow, conn),
		TLSCertExpiry: reg.GaugeVec("joyconnect_mllp_tls_cert_expiry_timestamp_seconds", "TLS leaf cert expiry unix timestamp", "flow", "connector").With(flow, conn),
	}
}

// ListenerHealth summarizes current listener state.
type ListenerHealth struct {
	Listening    bool
	OpenConns    int64
	LastError    string
	CertExpiryTS int64
}

// Listener accepts inbound MLLP connections and forwards sequential frames to a Dispatcher.
type Listener struct {
	cfg      ListenerConfig
	cidrs    []netip.Prefix
	reloader *TLSReloader
	metrics  *ListenerMetrics

	mu         sync.Mutex
	ln         net.Listener
	openConns  atomic.Int64
	ipCounts   map[string]int
	active     map[net.Conn]struct{}
	wg         sync.WaitGroup
	stopping   atomic.Bool
	lastErr    atomic.Value
	cancelFunc context.CancelFunc
}

// NewListener validates cfg and constructs a Listener.
func NewListener(cfg ListenerConfig) (*Listener, error) {
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = 100
	}
	if cfg.MaxConnsPerIP <= 0 {
		cfg.MaxConnsPerIP = 25
	}
	if cfg.MaxMessageSize <= 0 {
		cfg.MaxMessageSize = DefaultMaxFrameSize
	}
	if cfg.ConsecutiveErrors <= 0 {
		cfg.ConsecutiveErrors = DefaultConsecutiveErrors
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if cfg.ReceiveTimeout <= 0 {
		cfg.ReceiveTimeout = 30 * time.Second
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 30 * time.Second
	}
	if cfg.NAKOnError == "" {
		cfg.NAKOnError = hl7v2.AckAR
	}
	if cfg.ACKMode == "" {
		cfg.ACKMode = ACKModeOriginal
	}

	cidrs := make([]netip.Prefix, 0, len(cfg.AllowedCIDRs))
	for _, s := range cfg.AllowedCIDRs {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("mllp: invalid allowed_cidr %q: %w", s, err)
		}
		cidrs = append(cidrs, p)
	}

	m := newListenerMetrics(cfg.Registry, cfg.FlowID, cfg.ConnectorName)
	var reloader *TLSReloader
	if cfg.TLS.Enabled {
		var err error
		reloader, err = NewTLSReloader(cfg.TLS, func(_ string) {
			m.TLSRejected.Inc()
		})
		if err != nil {
			return nil, err
		}
		m.TLSCertExpiry.Set(float64(reloader.ExpiryUnix()))
	}

	return &Listener{
		cfg:      cfg,
		cidrs:    cidrs,
		reloader: reloader,
		metrics:  m,
		ipCounts: make(map[string]int),
		active:   make(map[net.Conn]struct{}),
	}, nil
}

// Metrics returns the ListenerMetrics instance for Prometheus scraping.
func (l *Listener) Metrics() *ListenerMetrics { return l.metrics }

// TLSReloader returns the active TLSReloader when TLS is enabled (nil otherwise).
func (l *Listener) TLSReloader() *TLSReloader { return l.reloader }

// Health returns a snapshot of listener health.
func (l *Listener) Health() ListenerHealth {
	var lastErr string
	if v := l.lastErr.Load(); v != nil {
		lastErr = v.(string)
	}
	var exp int64
	if l.reloader != nil {
		exp = l.reloader.ExpiryUnix()
	}
	l.mu.Lock()
	listening := l.ln != nil && !l.stopping.Load()
	l.mu.Unlock()
	return ListenerHealth{
		Listening:    listening,
		OpenConns:    l.openConns.Load(),
		LastError:    lastErr,
		CertExpiryTS: exp,
	}
}

// ReloadTLS hot-swaps the listener's TLS certificates/CA/allow-list cleanly.
func (l *Listener) ReloadTLS(cfg ServerTLSConfig) error {
	if l.reloader == nil {
		return errors.New("mllp: TLS is not enabled on listener")
	}
	if err := l.reloader.Reload(cfg); err != nil {
		return err
	}
	l.metrics.TLSCertExpiry.Set(float64(l.reloader.ExpiryUnix()))
	return nil
}

// Serve runs the accept loop on ln until Stop is called or ctx is cancelled.
func (l *Listener) Serve(ctx context.Context, ln net.Listener, dispatcher Dispatcher) error {
	runCtx, cancel := context.WithCancel(ctx)
	l.mu.Lock()
	l.ln = ln
	l.cancelFunc = cancel
	l.mu.Unlock()

	go func() {
		<-runCtx.Done()
		l.stopping.Store(true)
		_ = ln.Close()
	}()

	backoff := 5 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || l.stopping.Load() || runCtx.Err() != nil {
				return nil
			}
			l.lastErr.Store(err.Error())
			select {
			case <-runCtx.Done():
				return nil
			case <-time.After(backoff):
			}
			if backoff < time.Second {
				backoff *= 2
				if backoff > time.Second {
					backoff = time.Second
				}
			}
			continue
		}
		backoff = 5 * time.Millisecond

		if !l.cidrAllowed(conn.RemoteAddr()) {
			l.metrics.ConnRejCIDR.Inc()
			_ = conn.Close()
			continue
		}

		if !l.tryAcquireConn(conn) {
			l.metrics.ConnRejMax.Inc()
			_ = conn.Close()
			continue
		}

		l.metrics.ConnAccepted.Inc()
		l.wg.Add(1)
		go func(c net.Conn) {
			defer l.wg.Done()
			defer l.releaseConn(c)
			defer func() {
				if rec := recover(); rec != nil {
					l.lastErr.Store(fmt.Sprintf("panic in MLLP handler: %v", rec))
				}
				_ = c.Close()
			}()
			l.handleConn(runCtx, c, dispatcher)
		}(conn)
	}
}

// Stop stops accepting new connections and waits until active in-flight frames finish or ctx expires.
func (l *Listener) Stop(ctx context.Context) error {
	l.stopping.Store(true)
	l.mu.Lock()
	ln := l.ln
	cancel := l.cancelFunc
	l.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}

	done := make(chan struct{})
	go func() {
		l.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		l.mu.Lock()
		for c := range l.active {
			_ = c.Close()
		}
		l.mu.Unlock()
		<-done
		return ctx.Err()
	}
}

func (l *Listener) cidrAllowed(addr net.Addr) bool {
	if len(l.cidrs) == 0 {
		return true
	}
	if addr == nil {
		return false
	}
	host := extractIPHost(addr)
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range l.cidrs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (l *Listener) tryAcquireConn(conn net.Conn) bool {
	ip := extractIPHost(conn.RemoteAddr())
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stopping.Load() || int(l.openConns.Load()) >= l.cfg.MaxConnections {
		return false
	}
	if l.cfg.MaxConnsPerIP > 0 && ip != "" && l.ipCounts[ip] >= l.cfg.MaxConnsPerIP {
		return false
	}
	l.openConns.Add(1)
	l.metrics.Connections.Inc()
	if ip != "" {
		l.ipCounts[ip]++
	}
	l.active[conn] = struct{}{}
	return true
}

func (l *Listener) releaseConn(conn net.Conn) {
	ip := extractIPHost(conn.RemoteAddr())
	l.mu.Lock()
	if _, ok := l.active[conn]; ok {
		delete(l.active, conn)
		if ip != "" && l.ipCounts[ip] > 0 {
			l.ipCounts[ip]--
			if l.ipCounts[ip] == 0 {
				delete(l.ipCounts, ip)
			}
		}
		l.openConns.Add(-1)
		l.metrics.Connections.Dec()
	}
	l.mu.Unlock()
}

func (l *Listener) handleConn(ctx context.Context, rawConn net.Conn, dispatcher Dispatcher) {
	conn := rawConn
	if l.reloader != nil {
		tlsConn := tls.Server(rawConn, l.reloader.ListenerTLSConfig())
		hsCtx, cancel := context.WithTimeout(ctx, l.cfg.HandshakeTimeout)
		start := time.Now()
		err := tlsConn.HandshakeContext(hsCtx)
		cancel()
		l.metrics.TLSHandshake.Observe(time.Since(start).Seconds())
		if err != nil {
			l.metrics.ConnTLSFailed.Inc()
			l.metrics.TLSRejected.Inc()
			l.lastErr.Store(err.Error())
			_ = tlsConn.Close()
			return
		}
		conn = tlsConn
	}

	connID := ulid.Make().String()
	peer := ExtractPeerInfo(conn)

	var consecErrs int
	reader := NewFrameReader(conn, ReaderOptions{
		Framing:        l.cfg.Framing,
		MaxFrameSize:   l.cfg.MaxMessageSize,
		IdleTimeout:    l.cfg.IdleTimeout,
		ReceiveTimeout: l.cfg.ReceiveTimeout,
		OnEvent: func(ev FrameEvent) {
			switch ev.Kind {
			case FrameEventGarbage:
				l.metrics.ErrGarbage.Inc()
			case FrameEventResync:
				l.metrics.ErrResync.Inc()
			case FrameEventLenientEnd:
				l.metrics.LenientFrames.Inc()
			}
		},
	})

	var seq uint64
	for {
		if ctx.Err() != nil {
			return
		}
		payload, err := reader.Next()
		if err != nil {
			if errors.Is(err, io.EOF) || l.stopping.Load() {
				return
			}
			switch {
			case errors.Is(err, ErrFrameTooLarge):
				l.metrics.ErrTooLarge.Inc()
				return
			case errors.Is(err, ErrIncompleteFrame):
				l.metrics.ErrIncomplete.Inc()
				return
			case errors.Is(err, ErrProtocol):
				l.metrics.ErrProtocol.Inc()
				consecErrs++
				if consecErrs >= l.cfg.ConsecutiveErrors {
					return
				}
				return
			default:
				l.lastErr.Store(err.Error())
				return
			}
		}
		consecErrs = 0
		seq++
		l.metrics.FramesRecv.Inc()
		l.metrics.FrameBytes.Observe(float64(len(payload)))

		srcMap := buildSourceMap(conn, connID, seq, peer)
		res, dispErr := dispatcher.Dispatch(ctx, InboundMessage{
			Raw:          payload,
			SourceMap:    srcMap,
			ConnectionID: connID,
			FrameSeq:     seq,
		})

		if !l.cfg.expectACK() {
			continue
		}

		ackBytes := l.resolveACK(payload, res, dispErr)
		if len(ackBytes) == 0 {
			continue
		}
		if err := WriteFrame(conn, l.cfg.Framing, ackBytes, l.cfg.WriteTimeout); err != nil {
			l.lastErr.Store(err.Error())
			return
		}
		l.metrics.FramesSent.Inc()
		l.metrics.AckSentTotal.Inc()
	}
}

func (l *Listener) resolveACK(raw []byte, res DispatchResult, dispErr error) []byte {
	if dispErr == nil && len(res.ACK) > 0 {
		return res.ACK
	}

	parsed, parseErr := hl7v2.Parse(raw, hl7v2.ParseOptions{})
	if parseErr != nil {
		code := l.cfg.NAKOnError
		if code == "" {
			code = hl7v2.AckAR
		}
		text := "invalid HL7 message"
		if l.cfg.ACKErrorDetail {
			text = parseErr.Error()
		}
		nak := hl7v2.BuildFallbackNAK(raw, parseErr, hl7v2.AckOptions{
			Code: code,
			Text: text,
		})
		return nak.Serialize()
	}

	mode := l.selectAckMode(parsed)
	if dispErr != nil {
		var code hl7v2.AckCode
		var text string
		if errors.Is(dispErr, ErrBusy) {
			if mode == hl7v2.AckEnhanced {
				code = hl7v2.AckCE
			} else {
				code = hl7v2.AckAE
			}
			text = "temporarily unavailable"
		} else {
			if mode == hl7v2.AckEnhanced {
				code = hl7v2.AckCE
			} else {
				code = hl7v2.AckAE
			}
			text = "message processing error"
			if l.cfg.ACKErrorDetail {
				text = dispErr.Error()
			}
		}
		ack, err := hl7v2.BuildACK(parsed, hl7v2.AckOptions{Mode: mode, Code: code, Text: text})
		if err != nil {
			return hl7v2.BuildFallbackNAK(raw, dispErr, hl7v2.AckOptions{Code: hl7v2.AckAR, Text: text}).Serialize()
		}
		return ack.Serialize()
	}

	code := hl7v2.AckAA
	if mode == hl7v2.AckEnhanced {
		code = hl7v2.AckCA
	}
	ack, err := hl7v2.BuildACK(parsed, hl7v2.AckOptions{Mode: mode, Code: code})
	if err != nil {
		return hl7v2.BuildFallbackNAK(raw, err, hl7v2.AckOptions{Code: hl7v2.AckAR}).Serialize()
	}
	return ack.Serialize()
}

func (l *Listener) selectAckMode(m *hl7v2.Message) hl7v2.AckMode {
	switch l.cfg.ACKMode {
	case ACKModeEnhanced:
		return hl7v2.AckEnhanced
	case ACKModeAuto:
		if v, _ := m.Get("MSH.15"); v != "" {
			return hl7v2.AckEnhanced
		}
		if v, _ := m.Get("MSH.16"); v != "" {
			return hl7v2.AckEnhanced
		}
		return hl7v2.AckOriginal
	default:
		return hl7v2.AckOriginal
	}
}

func buildSourceMap(conn net.Conn, connID string, seq uint64, peer PeerInfo) map[string]string {
	rHost, rPort := splitAddrPort(conn.RemoteAddr())
	lHost, lPort := splitAddrPort(conn.LocalAddr())
	m := map[string]string{
		"remote_addr":   rHost,
		"remote_port":   rPort,
		"local_addr":    lHost,
		"local_port":    lPort,
		"connection_id": connID,
		"frame_seq":     strconv.FormatUint(seq, 10),
		"tls":           strconv.FormatBool(peer.Enabled),
		"received_ns":   strconv.FormatInt(time.Now().UnixNano(), 10),
	}
	if peer.Enabled {
		m["tls_version"] = peer.Version
		m["tls_cipher"] = peer.Cipher
		m["tls_peer_cn"] = peer.PeerCN
		m["tls_peer_san"] = peer.PeerSAN
		m["tls_peer_sha256"] = peer.PeerSHA256
	}
	return m
}

func extractIPHost(addr net.Addr) string {
	h, _ := splitAddrPort(addr)
	return h
}

func splitAddrPort(addr net.Addr) (string, string) {
	if addr == nil {
		return "", ""
	}
	h, p, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String(), ""
	}
	return h, p
}
