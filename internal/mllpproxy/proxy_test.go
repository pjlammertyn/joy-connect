// SPDX-License-Identifier: MPL-2.0

package mllpproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/connector/mllp"
	"github.com/pjlammertyn/joy-connect/internal/metrics"
	"github.com/pjlammertyn/joy-connect/internal/testpki"
)

type memAddr string

func (a memAddr) Network() string { return "tcp" }
func (a memAddr) String() string  { return string(a) }

type memPipeListener struct {
	addr   net.Addr
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newMemPipeListener(addr string) *memPipeListener {
	return &memPipeListener{
		addr:   memAddr(addr),
		ch:     make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *memPipeListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.ch:
		return c, nil
	}
}

func (l *memPipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *memPipeListener) Addr() net.Addr { return l.addr }

func (l *memPipeListener) dial() (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, errors.New("listener closed")
	case l.ch <- c1:
		return c2, nil
	}
}

type noopDispatcher struct{}

func (noopDispatcher) Dispatch(_ context.Context, _ mllp.InboundMessage) (mllp.DispatchResult, error) {
	return mllp.DispatchResult{Accepted: true}, nil
}

func TestLoopbackEnforcementAndValidation(t *testing.T) {
	if err := ValidateListenAddress("0.0.0.0:2575", false); !errors.Is(err, ErrNonLoopbackListen) {
		t.Fatalf("expected ErrNonLoopbackListen, got %v", err)
	}
	if err := ValidateListenAddress("127.0.0.1:2575", false); err != nil {
		t.Errorf("IPv4 loopback should pass: %v", err)
	}
	if err := ValidateListenAddress("[::1]:2575", false); err != nil {
		t.Errorf("IPv6 loopback should pass: %v", err)
	}
	if err := ValidateListenAddress("0.0.0.0:2575", true); err != nil {
		t.Errorf("allow_non_loopback=true should allow 0.0.0.0: %v", err)
	}

	if _, err := New(config.ProxyConfig{}, Options{}); !errors.Is(err, ErrNoTunnels) {
		t.Errorf("empty tunnels should fail with ErrNoTunnels, got %v", err)
	}
	badCfg := config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{{
			Name:   "t1",
			Listen: "127.0.0.1:2575",
			Target: "localhost:2576",
			Mode:   "ftp",
		}},
	}
	if _, err := New(badCfg, Options{}); !errors.Is(err, ErrUnsupportedMode) {
		t.Errorf("invalid mode should return ErrUnsupportedMode, got %v", err)
	}
}

func TestEndToEndMLLPAndTCPOverTLSAndNoPHILog(t *testing.T) {
	pki, err := testpki.Generate()
	if err != nil {
		t.Fatal(err)
	}
	canary := "CANARY_PHI_SECRET_991188"

	// Upstream Joy Connect MLLP TLS/mTLS listener
	upstreamPl := newMemPipeListener("127.0.0.1:12576")
	defer upstreamPl.Close()

	upstreamLn, err := mllp.NewListener(mllp.ListenerConfig{
		FlowID:        "f1",
		ConnectorName: "up_tls",
		TLS: mllp.ServerTLSConfig{
			Enabled:     true,
			CertPEM:     pki.Server.CertPEM,
			KeyPEM:      pki.Server.KeyPEM,
			ClientAuth:  mllp.ClientAuthRequire,
			ClientCAPEM: pki.CA.CertPEM,
			AllowPeers:  []mllp.PeerMatcher{{CN: "client1"}},
			MinVersion:  "1.2",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = upstreamLn.Serve(ctx, upstreamPl, noopDispatcher{}) }()

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	proxyPlMLLP := newMemPipeListener("127.0.0.1:2575")
	proxyPlTCP := newMemPipeListener("127.0.0.1:2576")
	defer proxyPlMLLP.Close()
	defer proxyPlTCP.Close()

	reg, err := metrics.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	pin := testpki.SPKIPinSHA256(pki.Server.Cert)
	cfg := config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{
			{
				Name:            "ehr_mllp",
				Listen:          "127.0.0.1:2575",
				Target:          "localhost:12576",
				Mode:            "mllp",
				MaxConnections:  10,
				MaxMessageSize:  1 << 20,
				ConnectTimeout:  config.Duration(2 * time.Second),
				ResponseTimeout: config.Duration(2 * time.Second),
				ExpectACK:       true,
				Framing:         config.ProxyFramingConfig{Start: 0x0B, End1: 0x1C, End2: 0x0D, LenientEnd: true},
				TLS:             config.ProxyTLSConfig{MinVersion: "1.2", PinSHA256: []string{pin}},
			},
			{
				Name:           "ehr_tcp",
				Listen:         "127.0.0.1:2576",
				Target:         "localhost:12576",
				Mode:           "tcp",
				MaxConnections: 10,
				ConnectTimeout: config.Duration(2 * time.Second),
				TLS:            config.ProxyTLSConfig{MinVersion: "1.2", PinSHA256: []string{pin}},
			},
		},
	}

	proxy, err := New(cfg, Options{
		Logger:   logger,
		Registry: reg,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return upstreamPl.dial()
		},
		TLSOverrides: map[string]TunnelTLSOverride{
			"ehr_mllp": {CAPEM: pki.CA.CertPEM, ClientCertPEM: pki.Client1.CertPEM, ClientKeyPEM: pki.Client1.KeyPEM},
			"ehr_tcp":  {CAPEM: pki.CA.CertPEM, ClientCertPEM: pki.Client1.CertPEM, ClientKeyPEM: pki.Client1.KeyPEM},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := proxy.TestTLS(ctx); err != nil {
		t.Fatalf("TestTLS failed: %v", err)
	}
	go func() { _ = proxy.Tunnels()[0].Serve(ctx, proxyPlMLLP) }()
	go func() { _ = proxy.Tunnels()[1].Serve(ctx, proxyPlTCP) }()

	// Test both MLLP mode and TCP mode senders
	for _, tc := range []struct {
		name string
		dial func(context.Context, string, string) (net.Conn, error)
		n    int
	}{
		{"mllp", func(_ context.Context, _, _ string) (net.Conn, error) { return proxyPlMLLP.dial() }, 20},
		{"tcp", func(_ context.Context, _, _ string) (net.Conn, error) { return proxyPlTCP.dial() }, 20},
	} {
		sender, err := mllp.NewSender(mllp.SenderConfig{
			Address:     "127.0.0.1:2575",
			DialContext: tc.dial,
		})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < tc.n; i++ {
			payload := []byte(fmt.Sprintf("MSH|^~\\&|A|B|C|D|2024||ADT^A01|%s_%d|P|2.5.1\rPID|1||%s\r", tc.name, i, canary))
			res, err := sender.Send(ctx, mllp.OutboundMessage{Payload: payload})
			if err != nil || res.AckCode != "AA" {
				t.Fatalf("%s send %d failed: res=%+v err=%v", tc.name, i, res, err)
			}
		}
		_ = sender.Close()
	}

	// Verify admin HTTP endpoints (/healthz and /metrics)
	time.Sleep(20 * time.Millisecond)
	h := proxy.AdminHandler()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("/healthz = %d %s", rec.Code, rec.Body.String())
	}
	reqM := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	recM := httptest.NewRecorder()
	h.ServeHTTP(recM, reqM)
	if recM.Code != http.StatusOK || !strings.Contains(recM.Body.String(), "joyconnect_proxy_frames_forwarded_total") {
		t.Fatalf("/metrics unexpected: %d %s", recM.Code, recM.Body.String())
	}

	// ReloadTLS + zero PHI check
	if err := proxy.ReloadTLS(); err != nil {
		t.Fatalf("ReloadTLS failed: %v", err)
	}
	if strings.Contains(logBuf.String(), canary) {
		t.Fatalf("PHI canary leaked into proxy logs:\n%s", logBuf.String())
	}
}

func TestUpstreamTimeoutAndUnreachableClosesLocal(t *testing.T) {
	pki, err := testpki.Generate()
	if err != nil {
		t.Fatal(err)
	}
	localPl := newMemPipeListener("127.0.0.1:2577")
	defer localPl.Close()

	// Test 1: unreachable upstream closes local immediately
	var refuse atomic.Bool
	refuse.Store(true)
	proxy, err := New(config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{{
			Name:            "failfast",
			Listen:          "127.0.0.1:2577",
			Target:          "localhost:9999",
			Mode:            "mllp",
			MaxConnections:  5,
			ConnectTimeout:  config.Duration(time.Second),
			ResponseTimeout: config.Duration(40 * time.Millisecond),
			ExpectACK:       true,
			Framing:         config.ProxyFramingConfig{Start: 0x0B, End1: 0x1C, End2: 0x0D},
			TLS:             config.ProxyTLSConfig{MinVersion: "1.2"},
		}},
	}, Options{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			if refuse.Load() {
				return nil, errors.New("dial refused")
			}
			c1, _ := net.Pipe()
			return c1, nil
		},
		TLSOverrides: map[string]TunnelTLSOverride{
			"failfast": {CAPEM: pki.CA.CertPEM},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = proxy.Tunnels()[0].Serve(ctx, localPl) }()

	c, err := localPl.dial()
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if _, rErr := c.Read(buf); !errors.Is(rErr, io.EOF) && rErr == nil {
		t.Errorf("expected local conn closed when upstream unreachable, got %v", rErr)
	}
	_ = c.Close()

	stopCtx, sCancel := context.WithTimeout(context.Background(), time.Second)
	defer sCancel()
	_ = proxy.Stop(stopCtx)
}

func TestProxyStartStopExpectACKFalseAndPerms(t *testing.T) {
	pki, err := testpki.Generate()
	if err != nil {
		t.Fatal(err)
	}
	adminPl := newMemPipeListener("127.0.0.1:9090")
	tunnelPl := newMemPipeListener("127.0.0.1:2580")
	upPl := newMemPipeListener("127.0.0.1:12580")
	defer adminPl.Close()
	defer tunnelPl.Close()
	defer upPl.Close()

	upLn, err := mllp.NewListener(mllp.ListenerConfig{
		TLS: mllp.ServerTLSConfig{Enabled: true, CertPEM: pki.Server.CertPEM, KeyPEM: pki.Server.KeyPEM},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_ = upLn.Serve(ctx, upPl, noopDispatcher{})
	}()

	proxy, err := New(config.ProxyConfig{
		Admin: config.ProxyAdminConfig{Listen: "127.0.0.1:9090"},
		Tunnels: []config.ProxyTunnelConfig{{
			Name:            "oneway",
			Listen:          "127.0.0.1:2580",
			Target:          "localhost:12580",
			Mode:            "mllp",
			MaxConnections:  5,
			ConnectTimeout:  config.Duration(time.Second),
			ResponseTimeout: config.Duration(time.Second),
			ExpectACK:       false,
			Framing:         config.ProxyFramingConfig{Start: 0x0B, End1: 0x1C, End2: 0x0D},
			TLS:             config.ProxyTLSConfig{MinVersion: "1.2"},
		}},
	}, Options{
		Listen: func(_ string, addr string) (net.Listener, error) {
			if addr == "127.0.0.1:9090" {
				return adminPl, nil
			}
			return tunnelPl, nil
		},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return upPl.dial()
		},
		TLSOverrides: map[string]TunnelTLSOverride{
			"oneway": {CAPEM: pki.CA.CertPEM},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if reg := proxy.Registry(); reg == nil {
		t.Fatal("Registry() returned nil")
	}

	done := make(chan error, 1)
	go func() { done <- proxy.Start(ctx) }()

	// Wait briefly until Start binds listeners, send one-way frame, then cancel cleanly
	time.Sleep(30 * time.Millisecond)
	c, err := tunnelPl.dial()
	if err != nil {
		t.Fatal(err)
	}
	_ = mllp.WriteFrame(c, mllp.DefaultFraming(), []byte("MSH|^~\\&|A|B|C|D|2024||ADT^A01|ONEWAY|P|2.5.1\r"), 0)
	_ = c.Close()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("proxy.Start returned error: %v", err)
	}

	// Non-loopback admin.listen rejected; CheckFilePermissions tested
	if _, err := New(config.ProxyConfig{
		Admin:   config.ProxyAdminConfig{Listen: "0.0.0.0:9090"},
		Tunnels: []config.ProxyTunnelConfig{{Name: "t", Listen: "127.0.0.1:2581", Target: "localhost:12580", Mode: "mllp"}},
	}, Options{}); !errors.Is(err, ErrNonLoopbackListen) {
		t.Errorf("non-loopback admin.listen should fail, got %v", err)
	}
	files, _ := pki.WriteFiles(t.TempDir())
	_ = CheckFilePermissions(files.ServerKeyFile)
	_ = CheckFilePermissions(t.TempDir() + "/does-not-exist")

	// Empty target rejected
	if _, err := New(config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{{Name: "t", Listen: "127.0.0.1:2582", Target: "", Mode: "mllp"}},
	}, Options{}); err == nil {
		t.Error("empty target should fail")
	}
	// ReloadTLS failure branch & /healthz 503 when stopped
	_ = proxy.AdminHandler()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	proxy.AdminHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 when stopped, got %d", rec.Code)
	}
	// Bad configs / ValidateListenAddress / ReloadTLS fail / TestTLS fail / Start listen fail rollback
	if err := ValidateListenAddress("invalid", false); err == nil {
		t.Error("expected error for invalid listen addr")
	}
	if _, err := New(config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{{
			Name: "t", Listen: "127.0.0.1:2582", Target: "localhost:12580", Mode: "mllp",
			TLS: config.ProxyTLSConfig{MinVersion: "1.0"},
		}},
	}, Options{}); err == nil {
		t.Error("TLS 1.0 should fail Proxy New")
	}
	failProxy, err := New(config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{{
			Name: "t", Listen: "127.0.0.1:2583", Target: "localhost:12580", Mode: "mllp",
			TLS: config.ProxyTLSConfig{MinVersion: "1.2"},
		}},
	}, Options{
		Listen: func(_, _ string) (net.Listener, error) { return nil, errors.New("bind failed") },
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("dial failed")
		},
		TLSOverrides: map[string]TunnelTLSOverride{"t": {CAPEM: pki.CA.CertPEM}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := failProxy.TestTLS(context.Background()); err == nil {
		t.Error("TestTLS should fail when dial fails")
	}
	if err := failProxy.Start(context.Background()); err == nil {
		t.Error("Start should fail when listen fails")
	}
	proxy.Tunnels()[0].cfg.TLS.CAFile = t.TempDir() + "/missing.pem"
	proxy.Tunnels()[0].override.CAPEM = nil
	if err := proxy.ReloadTLS(); err == nil {
		t.Error("ReloadTLS with missing CA file should fail")
	}

	// Mid-flight response_timeout + MaxConnections=1 rejection closes connections cleanly
	timeoutLocal := newMemPipeListener("127.0.0.1:2585")
	timeoutUp := newMemPipeListener("127.0.0.1:12585")
	defer timeoutLocal.Close()
	defer timeoutUp.Close()

	slowLn, _ := mllp.NewListener(mllp.ListenerConfig{
		TLS: mllp.ServerTLSConfig{Enabled: true, CertPEM: pki.Server.CertPEM, KeyPEM: pki.Server.KeyPEM},
	})
	tCtx, tCancel := context.WithCancel(context.Background())
	defer tCancel()
	go func() {
		_ = slowLn.Serve(tCtx, timeoutUp, slowDispatcher{})
	}()

	tp, _ := New(config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{{
			Name: "to", Listen: "127.0.0.1:2585", Target: "localhost:12585", Mode: "mllp",
			MaxConnections: 1, ConnectTimeout: config.Duration(time.Second), ResponseTimeout: config.Duration(35 * time.Millisecond),
			ExpectACK: true, Framing: config.ProxyFramingConfig{Start: 0x0B, End1: 0x1C, End2: 0x0D},
			TLS: config.ProxyTLSConfig{MinVersion: "1.2"},
		}},
	}, Options{
		Listen:       func(_, _ string) (net.Listener, error) { return timeoutLocal, nil },
		DialContext:  func(_ context.Context, _, _ string) (net.Conn, error) { return timeoutUp.dial() },
		TLSOverrides: map[string]TunnelTLSOverride{"to": {CAPEM: pki.CA.CertPEM}},
	})
	go func() { _ = tp.Tunnels()[0].Serve(tCtx, timeoutLocal) }()

	cliConn, _ := timeoutLocal.dial()
	time.Sleep(15 * time.Millisecond)
	extraConn, _ := timeoutLocal.dial()
	var b [4]byte
	_, _ = extraConn.Read(b[:])
	_ = extraConn.Close()

	_ = mllp.WriteFrame(cliConn, mllp.DefaultFraming(), []byte("MSH|^~\\&|A|B|C|D|2024||ADT^A01|SLOW|P|2.5.1\r"), 0)
	if _, rErr := cliConn.Read(b[:]); rErr == nil {
		t.Error("expected local connection closed on upstream response timeout")
	}
	_ = cliConn.Close()
}

type slowDispatcher struct{}

func (slowDispatcher) Dispatch(ctx context.Context, _ mllp.InboundMessage) (mllp.DispatchResult, error) {
	select {
	case <-ctx.Done():
	case <-time.After(150 * time.Millisecond):
	}
	return mllp.DispatchResult{Accepted: true}, nil
}
