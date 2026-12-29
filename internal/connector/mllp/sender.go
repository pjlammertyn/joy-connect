// SPDX-License-Identifier: MPL-2.0

package mllp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
)

// AckOutcomePolicy controls how sender maps AE/AR/garbage ACKs (`retry`, `error`, `sent`).
type AckOutcomePolicy string

const (
	AckPolicyRetry AckOutcomePolicy = "retry"
	AckPolicyError AckOutcomePolicy = "error"
	AckPolicySent  AckOutcomePolicy = "sent"
)

// SenderConfig configures an MLLP destination connector (docs/spec/mllp.md §5).
type SenderConfig struct {
	FlowID          string
	ConnectorName   string
	Address         string
	Framing         Framing
	MaxMessageSize  int
	KeepConnection  *bool
	IdleClose       time.Duration
	ConnectTimeout  time.Duration
	WriteTimeout    time.Duration
	ResponseTimeout time.Duration
	ExpectACK       *bool
	ACKCorrelation  string // "strict" (default) | "lenient"
	OnAE            AckOutcomePolicy
	OnAR            AckOutcomePolicy
	OnGarbageACK    AckOutcomePolicy
	TLS             ClientTLSConfig
	DialContext     func(ctx context.Context, network, addr string) (net.Conn, error)
	Clock           clockwork.Clock
	Registry        *metrics.Registry
}

func (c SenderConfig) keepConnection() bool {
	if c.KeepConnection == nil {
		return true
	}
	return *c.KeepConnection
}

func (c SenderConfig) expectACK() bool {
	if c.ExpectACK == nil {
		return true
	}
	return *c.ExpectACK
}

// OutboundMessage holds a framed payload ready to send over MLLP.
type OutboundMessage struct {
	Payload   []byte
	ControlID string // optional expected MSH-10; auto-extracted from Payload if empty
}

// SendResult captures the validated ACK / outcome of an MLLP Send operation.
type SendResult struct {
	ACKRaw  []byte
	AckCode string
	AckText string
	Status  string // "SENT" | "ERROR"
	Warning string
	TLS     PeerInfo
}

// SendError wraps a send failure with explicit queue retryability.
type SendError struct {
	Err       error
	Retryable bool
}

func (e *SendError) Error() string { return e.Err.Error() }
func (e *SendError) Unwrap() error { return e.Err }

// SenderHealth reports connection pool & backoff diagnostics (docs/spec/mllp.md §5.5).
type SenderHealth struct {
	Connected           bool
	Degraded            bool
	LastSuccess         time.Time
	LastError           string
	ConsecutiveFailures int
	CurrentBackoff      time.Duration
	DialCount           int64
}

// Sender transmits MLLP frames sequentially with strict response correlation and desync closing.
type Sender struct {
	cfg     SenderConfig
	clk     clockwork.Clock
	tlsCfg  *tls.Config
	metrics *SenderMetrics

	mu                  sync.Mutex
	conn                net.Conn
	reader              *FrameReader
	lastUsed            time.Time
	lastSuccess         time.Time
	lastError           string
	consecutiveFailures int
	currentBackoff      time.Duration
	dialCount           int64
	lastPeer            PeerInfo

	healthMu   sync.RWMutex
	healthSnap SenderHealth
}

// SenderMetrics exposes MLLP sender counters and histograms.
type SenderMetrics struct {
	Registry        *metrics.Registry
	FramesSent      *metrics.Counter
	FramesRecv      *metrics.Counter
	AckTotal        *metrics.Counter
	AckLatency      *metrics.Histogram
	ConnectFailures *metrics.Counter
	TLSHandshake    *metrics.Histogram
}

func newSenderMetrics(reg *metrics.Registry, flow, conn string) *SenderMetrics {
	if reg == nil {
		reg, _ = metrics.NewRegistry()
	}
	return &SenderMetrics{
		Registry:        reg,
		FramesSent:      reg.CounterVec("joyconnect_mllp_frames_sent_total", "Total MLLP frames sent", "flow", "connector").With(flow, conn),
		FramesRecv:      reg.CounterVec("joyconnect_mllp_frames_received_total", "Total MLLP frames received", "flow", "connector").With(flow, conn),
		AckTotal:        reg.CounterVec("joyconnect_mllp_ack_total", "MLLP ACKs received", "flow", "connector").With(flow, conn),
		AckLatency:      reg.HistogramVec("joyconnect_mllp_ack_latency_seconds", "MLLP ACK latency", nil, "flow", "connector").With(flow, conn),
		ConnectFailures: reg.CounterVec("joyconnect_mllp_connect_failures_total", "MLLP connect failures", "flow", "connector").With(flow, conn),
		TLSHandshake:    reg.HistogramVec("joyconnect_mllp_tls_handshake_seconds", "TLS handshake duration", nil, "flow", "connector").With(flow, conn),
	}
}

// NewSender constructs an MLLP Sender.
func NewSender(cfg SenderConfig) (*Sender, error) {
	if cfg.MaxMessageSize <= 0 {
		cfg.MaxMessageSize = DefaultMaxFrameSize
	}
	if cfg.IdleClose <= 0 {
		cfg.IdleClose = 5 * time.Minute
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 10 * time.Second
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = 30 * time.Second
	}
	if cfg.ResponseTimeout <= 0 {
		cfg.ResponseTimeout = 30 * time.Second
	}
	if cfg.ACKCorrelation == "" {
		cfg.ACKCorrelation = "strict"
	}
	if cfg.OnAE == "" {
		cfg.OnAE = AckPolicyRetry
	}
	if cfg.OnAR == "" {
		cfg.OnAR = AckPolicyError
	}
	if cfg.OnGarbageACK == "" {
		cfg.OnGarbageACK = AckPolicyRetry
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clockwork.NewRealClock()
	}

	var tc *tls.Config
	if cfg.TLS.Enabled {
		host := cfg.Address
		if h, _, err := net.SplitHostPort(cfg.Address); err == nil {
			host = h
		}
		var err error
		tc, err = BuildClientTLSConfig(cfg.TLS, host)
		if err != nil {
			return nil, err
		}
	}

	return &Sender{
		cfg:     cfg,
		clk:     clk,
		tlsCfg:  tc,
		metrics: newSenderMetrics(cfg.Registry, cfg.FlowID, cfg.ConnectorName),
	}, nil
}

func (s *Sender) updateHealthLocked() {
	snap := SenderHealth{
		Connected:           s.conn != nil,
		Degraded:            s.consecutiveFailures >= 3,
		LastSuccess:         s.lastSuccess,
		LastError:           s.lastError,
		ConsecutiveFailures: s.consecutiveFailures,
		CurrentBackoff:      s.currentBackoff,
		DialCount:           s.dialCount,
	}
	s.healthMu.Lock()
	s.healthSnap = snap
	s.healthMu.Unlock()
}

// Health returns connection and backoff state without blocking on in-flight Send I/O.
func (s *Sender) Health() SenderHealth {
	s.healthMu.RLock()
	snap := s.healthSnap
	s.healthMu.RUnlock()
	return snap
}

// Close closes any pooled idle connection.
func (s *Sender) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		err := s.conn.Close()
		s.conn = nil
		s.reader = nil
		s.updateHealthLocked()
		return err
	}
	return nil
}

// Send transmits msg synchronously and validates the returned MLLP ACK when expect_ack is true.
func (s *Sender) Send(ctx context.Context, msg OutboundMessage) (SendResult, error) {
	if len(msg.Payload) > s.cfg.MaxMessageSize {
		return SendResult{}, &SendError{
			Err:       fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(msg.Payload), s.cfg.MaxMessageSize),
			Retryable: false,
		}
	}
	f := s.cfg.Framing.withDefaults()
	for _, b := range msg.Payload {
		if b == f.Start || b == f.End1 {
			return SendResult{}, &SendError{
				Err:       fmt.Errorf("%w", ErrPayloadContainsFrameByte),
				Retryable: false,
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.conn != nil && s.cfg.keepConnection() && s.cfg.IdleClose > 0 && s.clk.Since(s.lastUsed) > s.cfg.IdleClose {
		_ = s.conn.Close()
		s.conn = nil
		s.reader = nil
		s.updateHealthLocked()
	}

	if err := s.ensureConnected(ctx); err != nil {
		s.recordConnectFailure(err)
		return SendResult{}, &SendError{Err: err, Retryable: true}
	}

	if !s.cfg.keepConnection() {
		defer func() {
			if s.conn != nil {
				_ = s.conn.Close()
				s.conn = nil
				s.reader = nil
				s.updateHealthLocked()
			}
		}()
	}

	writeStart := s.clk.Now()
	if err := WriteFrame(s.conn, s.cfg.Framing, msg.Payload, s.cfg.WriteTimeout); err != nil {
		s.dropConnLocked(err)
		return SendResult{}, &SendError{Err: err, Retryable: true}
	}
	s.metrics.FramesSent.Inc()
	s.lastUsed = s.clk.Now()

	if !s.cfg.expectACK() {
		s.consecutiveFailures = 0
		s.currentBackoff = 0
		s.lastSuccess = s.clk.Now()
		s.updateHealthLocked()
		return SendResult{Status: "SENT", TLS: s.lastPeer}, nil
	}

	// Read response enforcing response_timeout strictly; close connection on any error to avoid desync.
	ackPayload, err := s.reader.Next()
	s.metrics.AckLatency.Observe(s.clk.Since(writeStart).Seconds())
	if err != nil {
		s.dropConnLocked(err)
		return SendResult{}, &SendError{Err: err, Retryable: true}
	}
	s.metrics.FramesRecv.Inc()
	s.lastUsed = s.clk.Now()

	expectedID := msg.ControlID
	if expectedID == "" {
		if parsedOrig, pErr := hl7v2.Parse(msg.Payload, hl7v2.ParseOptions{}); pErr == nil {
			expectedID = parsedOrig.Info().ControlID
		}
	}

	res, err := s.validateACK(ackPayload, expectedID)
	if err != nil {
		var se *SendError
		if errors.As(err, &se) {
			s.lastError = se.Error()
			s.updateHealthLocked()
		}
		// Close connection on strict correlation mismatch to avoid reading stale frames next send
		if strings.Contains(err.Error(), "MSA-2") {
			s.dropConnLocked(err)
		}
		return res, err
	}

	s.consecutiveFailures = 0
	s.currentBackoff = 0
	s.lastError = ""
	s.lastSuccess = s.clk.Now()
	s.updateHealthLocked()
	res.TLS = s.lastPeer
	return res, nil
}

func (s *Sender) ensureConnected(ctx context.Context) error {
	if s.conn != nil {
		return nil
	}
	dialFn := s.cfg.DialContext
	if dialFn == nil {
		d := &net.Dialer{Timeout: s.cfg.ConnectTimeout}
		dialFn = d.DialContext
	}
	dialCtx, cancel := context.WithTimeout(ctx, s.cfg.ConnectTimeout)
	defer cancel()

	rawConn, err := dialFn(dialCtx, "tcp", s.cfg.Address)
	if err != nil {
		return err
	}
	s.dialCount++

	conn := rawConn
	if s.tlsCfg != nil {
		tc := tls.Client(rawConn, s.tlsCfg)
		hsStart := s.clk.Now()
		if err := tc.HandshakeContext(dialCtx); err != nil {
			_ = rawConn.Close()
			return err
		}
		s.metrics.TLSHandshake.Observe(s.clk.Since(hsStart).Seconds())
		conn = tc
	}
	s.lastPeer = ExtractPeerInfo(conn)
	s.conn = conn
	s.reader = NewFrameReader(conn, ReaderOptions{
		Framing:        s.cfg.Framing,
		MaxFrameSize:   s.cfg.MaxMessageSize,
		ReceiveTimeout: s.cfg.ResponseTimeout,
		IdleTimeout:    s.cfg.ResponseTimeout,
	})
	s.updateHealthLocked()
	return nil
}

func (s *Sender) dropConnLocked(cause error) {
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
		s.reader = nil
	}
	if cause != nil {
		s.lastError = cause.Error()
	}
	s.updateHealthLocked()
}

func (s *Sender) recordConnectFailure(err error) {
	s.metrics.ConnectFailures.Inc()
	s.consecutiveFailures++
	s.lastError = err.Error()
	if s.currentBackoff == 0 {
		s.currentBackoff = time.Second
	} else {
		s.currentBackoff *= 2
		if s.currentBackoff > 60*time.Second {
			s.currentBackoff = 60 * time.Second
		}
	}
	s.updateHealthLocked()
}

func (s *Sender) validateACK(ackPayload []byte, expectedID string) (SendResult, error) {
	ackMsg, err := hl7v2.Parse(ackPayload, hl7v2.ParseOptions{})
	if err != nil {
		return s.applyPolicy(SendResult{ACKRaw: ackPayload, Status: "ERROR"}, s.cfg.OnGarbageACK, fmt.Errorf("unparseable ACK: %w", err))
	}
	if ackMsg.Count("MSA") == 0 {
		return s.applyPolicy(SendResult{ACKRaw: ackPayload, Status: "ERROR"}, s.cfg.OnGarbageACK, errors.New("ACK missing MSA segment"))
	}

	msa1, _ := ackMsg.Get("MSA.1")
	msa2, _ := ackMsg.Get("MSA.2")
	msa3, _ := ackMsg.Get("MSA.3")
	res := SendResult{
		ACKRaw:  ackPayload,
		AckCode: msa1,
		AckText: msa3,
	}

	if expectedID != "" && msa2 != expectedID {
		if s.cfg.ACKCorrelation == "lenient" {
			res.Warning = fmt.Sprintf("MSA-2 %q does not match sent MSH-10 %q", msa2, expectedID)
		} else {
			res.Status = "ERROR"
			return res, &SendError{
				Err:       fmt.Errorf("MSA-2 mismatch: got %q, want %q", msa2, expectedID),
				Retryable: true,
			}
		}
	}

	s.metrics.AckTotal.Inc()
	switch msa1 {
	case "AA", "CA":
		res.Status = "SENT"
		return res, nil
	case "AE", "CE":
		res.Status = "ERROR"
		return s.applyPolicy(res, s.cfg.OnAE, fmt.Errorf("receiver returned %s: %s", msa1, msa3))
	case "AR", "CR":
		res.Status = "ERROR"
		return s.applyPolicy(res, s.cfg.OnAR, fmt.Errorf("receiver rejected (%s): %s", msa1, msa3))
	default:
		res.Status = "ERROR"
		return s.applyPolicy(res, s.cfg.OnGarbageACK, fmt.Errorf("unknown MSA-1 code %q", msa1))
	}
}

func (s *Sender) applyPolicy(res SendResult, policy AckOutcomePolicy, cause error) (SendResult, error) {
	switch policy {
	case AckPolicySent:
		res.Status = "SENT"
		return res, nil
	case AckPolicyError:
		res.Status = "ERROR"
		return res, &SendError{Err: cause, Retryable: false}
	default: // AckPolicyRetry
		res.Status = "ERROR"
		return res, &SendError{Err: cause, Retryable: true}
	}
}
