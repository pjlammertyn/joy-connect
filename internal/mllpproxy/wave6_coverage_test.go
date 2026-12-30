// SPDX-License-Identifier: MPL-2.0

package mllpproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/connector/mllp"
	"github.com/pjlammertyn/joy-connect/internal/testpki"
)

type errOnceListener struct {
	addr   net.Addr
	calls  atomic.Int32
	closed atomic.Bool
	ch     chan net.Conn
}

func (l *errOnceListener) Accept() (net.Conn, error) {
	if l.closed.Load() {
		return nil, net.ErrClosed
	}
	if l.calls.Add(1) == 1 {
		return nil, errors.New("transient accept error")
	}
	if c, ok := <-l.ch; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}

func (l *errOnceListener) Close() error {
	if l.closed.CompareAndSwap(false, true) {
		close(l.ch)
	}
	return nil
}

func (l *errOnceListener) Addr() net.Addr { return l.addr }

func TestValidationAndHelperBranches(t *testing.T) {
	if m := newTunnelMetrics(nil, "t1"); m == nil {
		t.Fatal("newTunnelMetrics(nil) returned nil")
	}
	if err := ValidateListenAddress("127.0.0.1:99999", false); err == nil {
		t.Fatal("expected error for port > 65535")
	}
	if err := ValidateListenAddress("127.0.0.1:notaport", false); err == nil {
		t.Fatal("expected error for non-numeric port")
	}
	if err := ValidateListenAddress("0.0.0.0:2575", true); err != nil {
		t.Fatalf("allowNonLoopback=true should accept 0.0.0.0:2575, got %v", err)
	}

	if got := extractProxyIP(nil); got != "" {
		t.Fatalf("extractProxyIP(nil) = %q, want empty", got)
	}
	if got := extractProxyIP(memAddr("192.0.2.10")); got != "192.0.2.10" {
		t.Fatalf("extractProxyIP(bare IP) = %q", got)
	}

	tun := &Tunnel{cidrs: nil}
	if !tun.cidrAllowed(nil) {
		t.Fatal("empty cidrs should allow any addr")
	}
	_, err := New(config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{{Name: "t1", Listen: "127.0.0.1:0", Target: "127.0.0.1:1"}},
	}, Options{AllowedCIDRs: []string{"bad-cidr"}})
	if err == nil {
		t.Fatal("expected error for invalid AllowedCIDRs")
	}
	_, err = New(config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{{Name: "t1", Listen: "127.0.0.1:0", Target: ""}},
	}, Options{})
	if err == nil {
		t.Fatal("expected error for empty target")
	}

	p, err := New(config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{{Name: "t1", Listen: "127.0.0.1:0", Target: "127.0.0.1:1"}},
	}, Options{AllowedCIDRs: []string{"127.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	cidrTun := p.tunnels[0]
	if cidrTun.cidrAllowed(nil) {
		t.Fatal("nil addr should be rejected when cidrs configured")
	}
	if cidrTun.cidrAllowed(memAddr("not-an-ip")) {
		t.Fatal("unparseable addr should be rejected")
	}
	if cidrTun.cidrAllowed(memAddr("192.0.2.1:1234")) {
		t.Fatal("outside cidr should be rejected")
	}
	if !cidrTun.cidrAllowed(memAddr("127.0.0.1:1234")) {
		t.Fatal("loopback should be allowed")
	}

	// CheckFilePermissions branches.
	if w := CheckFilePermissions(""); w != "" {
		t.Fatalf("empty path warning = %q", w)
	}
	if w := CheckFilePermissions(filepath.Join(t.TempDir(), "missing.key")); w != "" {
		t.Fatalf("missing path warning = %q", w)
	}
	kf := filepath.Join(t.TempDir(), "k.pem")
	if err := os.WriteFile(kf, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := CheckFilePermissions(kf); w != "" {
		t.Fatalf("0600 key warning = %q", w)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(kf, 0o644); err != nil {
			t.Fatal(err)
		}
		if w := CheckFilePermissions(kf); !strings.Contains(w, "overly permissive") {
			t.Fatalf("0644 key warning = %q", w)
		}
	}
}

func TestStartListenErrorsAndServeAcceptErrorAndStopTimeout(t *testing.T) {
	pki, err := testpki.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pin := testpki.SPKIPinSHA256(pki.Server.Cert)

	// Tunnel listen error.
	p, err := New(config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{{Name: "t1", Listen: "127.0.0.1:0", Target: "localhost:12576"}},
	}, Options{
		TLSOverrides: map[string]TunnelTLSOverride{"t1": {CAPEM: pki.CA.CertPEM, ClientCertPEM: pki.Client1.CertPEM, ClientKeyPEM: pki.Client1.KeyPEM}},
		Listen:       func(_, _ string) (net.Listener, error) { return nil, errors.New("tunnel bind fail") },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "tunnel bind fail") {
		t.Fatalf("expected tunnel bind fail, got %v", err)
	}

	// Admin listen error after tunnel binds cleanly.
	var count atomic.Int32
	p2, err := New(config.ProxyConfig{
		Admin:   config.ProxyAdminConfig{Listen: "127.0.0.1:0"},
		Tunnels: []config.ProxyTunnelConfig{{Name: "t1", Listen: "127.0.0.1:0", Target: "localhost:12576"}},
	}, Options{
		TLSOverrides: map[string]TunnelTLSOverride{"t1": {CAPEM: pki.CA.CertPEM, ClientCertPEM: pki.Client1.CertPEM, ClientKeyPEM: pki.Client1.KeyPEM}},
		Listen: func(_, _ string) (net.Listener, error) {
			if count.Add(1) == 1 {
				return newMemPipeListener("127.0.0.1:0"), nil
			}
			return nil, errors.New("admin bind fail")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p2.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "admin bind fail") {
		t.Fatalf("expected admin bind fail, got %v", err)
	}

	// Serve transient accept error + Stop expiring with active conn + dialUpstreamTLS handshake fail.
	ln := &errOnceListener{addr: memAddr("127.0.0.1:0"), ch: make(chan net.Conn, 1)}
	dialStarted := make(chan struct{}, 1)
	releaseDial := make(chan struct{})
	p3, err := New(config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{{
			Name:   "t1",
			Listen: "127.0.0.1:0",
			Target: "localhost:12576",
			TLS:    config.ProxyTLSConfig{PinSHA256: []string{pin}},
		}},
	}, Options{
		TLSOverrides: map[string]TunnelTLSOverride{"t1": {CAPEM: pki.CA.CertPEM, ClientCertPEM: pki.Client1.CertPEM, ClientKeyPEM: pki.Client1.KeyPEM}},
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			select {
			case dialStarted <- struct{}{}:
			default:
			}
			<-releaseDial
			return nil, errors.New("aborted")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tun := p3.tunnels[0]
	serveDone := make(chan error, 1)
	go func() { serveDone <- tun.Serve(context.Background(), ln) }()

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	ln.ch <- serverConn
	<-dialStarted

	stopCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	releaseDone := make(chan struct{})
	go func() {
		defer close(releaseDone)
		_, _ = clientConn.Read(make([]byte, 1))
		close(releaseDial)
	}()
	if err := p3.Stop(stopCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded from Stop, got %v", err)
	}
	<-releaseDone
	<-serveDone

	// Direct dialUpstreamTLS handshake failure.
	badPeerDone := make(chan struct{})
	badPeer := func(_ context.Context, _, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer close(badPeerDone)
			_, _ = c2.Read(make([]byte, 1024))
			_, _ = c2.Write([]byte("not-tls"))
			_ = c2.Close()
		}()
		return c1, nil
	}
	tun.dialFn = badPeer
	if _, _, err := tun.dialUpstreamTLS(context.Background()); err == nil {
		t.Fatal("expected TLS handshake failure")
	}
	<-badPeerDone

	// pipeMLLP canceled context branch and upstream write/ACK failures.
	{
		canceled, cxl := context.WithCancel(context.Background())
		cxl()
		lc1, lc2 := net.Pipe()
		uc1, uc2 := net.Pipe()
		tun.pipeMLLP(canceled, lc1, uc1)
		_ = lc1.Close()
		_ = lc2.Close()
		_ = uc1.Close()
		_ = uc2.Close()
	}

	// pipeMLLP upstream write fails immediately.
	{
		lc1, lc2 := net.Pipe()
		uc1, uc2 := net.Pipe()
		_ = uc2.Close()
		done := make(chan struct{})
		go func(c net.Conn) {
			defer close(done)
			_ = mllp.WriteFrame(c, mllp.DefaultFraming(), []byte("MSH|^~\\&|A"), time.Second)
			_ = c.Close()
		}(lc2)
		tun.cfg.ExpectACK = true
		tun.pipeMLLP(context.Background(), lc1, uc1)
		_ = lc1.Close()
		_ = uc1.Close()
		<-done
	}

	// pipeMLLP upstream closes before sending ACK.
	{
		lc1, lc2 := net.Pipe()
		uc1, uc2 := net.Pipe()
		doneLocal := make(chan struct{})
		go func(c net.Conn) {
			defer close(doneLocal)
			_ = mllp.WriteFrame(c, mllp.DefaultFraming(), []byte("MSH|^~\\&|B"), time.Second)
			_ = c.Close()
		}(lc2)
		doneUp := make(chan struct{})
		go func(c net.Conn) {
			defer close(doneUp)
			r := mllp.NewFrameReader(c, mllp.ReaderOptions{Framing: mllp.DefaultFraming(), MaxFrameSize: 1024, ReceiveTimeout: time.Second, IdleTimeout: time.Second})
			_, _ = r.Next()
			_ = c.Close()
		}(uc2)
		tun.pipeMLLP(context.Background(), lc1, uc1)
		_ = lc1.Close()
		_ = uc1.Close()
		<-doneLocal
		<-doneUp
	}

	_ = tls.VersionTLS13
}
