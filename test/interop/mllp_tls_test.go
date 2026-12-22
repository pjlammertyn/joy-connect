//go:build interop

// SPDX-License-Identifier: MPL-2.0

package interop_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/connector/mllp"
	"github.com/pjlammertyn/joy-connect/internal/mllpproxy"
)

type ackDisp struct {
	lastSourceMap map[string]string
}

func (d *ackDisp) Dispatch(_ context.Context, msg mllp.InboundMessage) (mllp.DispatchResult, error) {
	d.lastSourceMap = msg.SourceMap
	return mllp.DispatchResult{Accepted: true}, nil
}

const sampleInteropADT = "MSH|^~\\&|EDGE|CLINIC|JOY|PROD|20261213100000||ADT^A01|ITLP1001|P|2.5.1\rPID|1||MRN1001||Doe^Jane||19800101|F\r"

type dialFunc = func(context.Context, string, string) (net.Conn, error)

func startTLSListener(t *testing.T, srvTLS mllp.ServerTLSConfig) (string, dialFunc, *ackDisp) {
	t.Helper()
	ln, dialFn, addr := listenOrPipe(t, 2575)
	listener, err := mllp.NewListener(mllp.ListenerConfig{
		FlowID:        "interop-tls",
		ConnectorName: "mllp-tls",
		ACKMode:       mllp.ACKModeOriginal,
		TLS:           srvTLS,
	})
	if err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	disp := &ackDisp{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = listener.Serve(ctx, ln, disp)
	}()
	t.Cleanup(func() {
		cancel()
		stopCtx, c := context.WithTimeout(context.Background(), 2*time.Second)
		_ = listener.Stop(stopCtx)
		c()
		<-done
	})
	return addr, dialFn, disp
}

func TestInteropMLLPTLSValidAndNegativeCases(t *testing.T) {
	pki := makeTestPKI(t)

	// 1. Valid mTLS over TLS 1.3 with peer CN allowlist.
	addr, dialFn, disp := startTLSListener(t, mllp.ServerTLSConfig{
		Enabled:     true,
		CertPEM:     pki.ServerValid.CertPEM,
		KeyPEM:      pki.ServerValid.KeyPEM,
		MinVersion:  "1.3",
		ClientAuth:  mllp.ClientAuthRequire,
		ClientCAPEM: pki.CAPEM,
		AllowPeers:  []mllp.PeerMatcher{{CN: "edge-client-01"}},
	})

	sender, err := mllp.NewSender(mllp.SenderConfig{
		FlowID:        "interop-tls",
		ConnectorName: "cli-valid",
		Address:       addr,
		DialContext:   dialFn,
		TLS: mllp.ClientTLSConfig{
			Enabled:       true,
			CAPEM:         pki.CAPEM,
			ServerName:    "localhost",
			ClientCertPEM: pki.ClientValid.CertPEM,
			ClientKeyPEM:  pki.ClientValid.KeyPEM,
			MinVersion:    "1.3",
		},
	})
	if err != nil {
		t.Fatalf("NewSender valid: %v", err)
	}
	defer sender.Close()

	res, err := sender.Send(context.Background(), mllp.OutboundMessage{Payload: []byte(sampleInteropADT)})
	if err != nil || res.AckCode != "AA" || res.TLS.Version != "TLS1.3" {
		t.Fatalf("valid mTLS Send = (%+v, %v)", res, err)
	}
	if disp.lastSourceMap["tls_peer_cn"] != "edge-client-01" {
		t.Fatalf("expected peer CN edge-client-01 in SourceMap, got %+v", disp.lastSourceMap)
	}

	// 2. Reject expired client cert.
	cliExpired, err := mllp.NewSender(mllp.SenderConfig{
		Address:     addr,
		DialContext: dialFn,
		TLS: mllp.ClientTLSConfig{
			Enabled:       true,
			CAPEM:         pki.CAPEM,
			ServerName:    "localhost",
			ClientCertPEM: pki.ClientExpired.CertPEM,
			ClientKeyPEM:  pki.ClientExpired.KeyPEM,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliExpired.Close()
	if _, err := cliExpired.Send(context.Background(), mllp.OutboundMessage{Payload: []byte(sampleInteropADT)}); err == nil {
		t.Fatal("expected expired client cert to fail mTLS handshake")
	}

	// 3. Reject untrusted client CA.
	cliUntrusted, err := mllp.NewSender(mllp.SenderConfig{
		Address:     addr,
		DialContext: dialFn,
		TLS: mllp.ClientTLSConfig{
			Enabled:       true,
			CAPEM:         pki.CAPEM,
			ServerName:    "localhost",
			ClientCertPEM: pki.ClientUntrusted.CertPEM,
			ClientKeyPEM:  pki.ClientUntrusted.KeyPEM,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cliUntrusted.Close()
	if _, err := cliUntrusted.Send(context.Background(), mllp.OutboundMessage{Payload: []byte(sampleInteropADT)}); err == nil {
		t.Fatal("expected untrusted client cert to fail mTLS handshake")
	}

	// 4. Reject expired server cert.
	expAddr, expDial, _ := startTLSListener(t, mllp.ServerTLSConfig{
		Enabled:    true,
		CertPEM:    pki.ServerExpired.CertPEM,
		KeyPEM:     pki.ServerExpired.KeyPEM,
		ClientAuth: mllp.ClientAuthNone,
	})
	cliCheckExp, _ := mllp.NewSender(mllp.SenderConfig{
		Address:     expAddr,
		DialContext: expDial,
		TLS:         mllp.ClientTLSConfig{Enabled: true, CAPEM: pki.CAPEM, ServerName: "localhost"},
	})
	defer cliCheckExp.Close()
	if _, err := cliCheckExp.Send(context.Background(), mllp.OutboundMessage{Payload: []byte(sampleInteropADT)}); err == nil {
		t.Fatal("expected expired server cert to be rejected")
	}

	// 5. Reject wrong server SAN.
	wrongAddr, wrongDial, _ := startTLSListener(t, mllp.ServerTLSConfig{
		Enabled:    true,
		CertPEM:    pki.ServerWrongSAN.CertPEM,
		KeyPEM:     pki.ServerWrongSAN.KeyPEM,
		ClientAuth: mllp.ClientAuthNone,
	})
	cliWrongSAN, _ := mllp.NewSender(mllp.SenderConfig{
		Address:     wrongAddr,
		DialContext: wrongDial,
		TLS:         mllp.ClientTLSConfig{Enabled: true, CAPEM: pki.CAPEM, ServerName: "localhost"},
	})
	defer cliWrongSAN.Close()
	if _, err := cliWrongSAN.Send(context.Background(), mllp.OutboundMessage{Payload: []byte(sampleInteropADT)}); err == nil {
		t.Fatal("expected wrong-SAN server cert to be rejected")
	}
}

func TestInteropMLLPProxyMTLS(t *testing.T) {
	pki := makeTestPKI(t)
	upAddr, upDial, _ := startTLSListener(t, mllp.ServerTLSConfig{
		Enabled:     true,
		CertPEM:     pki.ServerValid.CertPEM,
		KeyPEM:      pki.ServerValid.KeyPEM,
		ClientAuth:  mllp.ClientAuthRequire,
		ClientCAPEM: pki.CAPEM,
	})

	proxyLn, proxyDial, proxyAddr := listenOrPipe(t, 2576)
	_ = proxyLn.Close()
	var listenFn func(string, string) (net.Listener, error)
	if proxyDial != nil {
		pl := newMemPipeListener(2576)
		proxyDial = pl.dialCtx
		proxyAddr = pl.Addr().String()
		listenFn = func(_, _ string) (net.Listener, error) { return pl, nil }
	}

	pxy, err := mllpproxy.New(config.ProxyConfig{
		Tunnels: []config.ProxyTunnelConfig{{
			Name:      "edge-mtls",
			Mode:      "mllp",
			Listen:    proxyAddr,
			Target:    upAddr,
			ExpectACK: true,
			TLS: config.ProxyTLSConfig{
				ServerName: "localhost",
				MinVersion: "1.3",
			},
		}},
	}, mllpproxy.Options{
		DialContext: upDial,
		Listen:      listenFn,
		TLSOverrides: map[string]mllpproxy.TunnelTLSOverride{
			"edge-mtls": {
				CAPEM:         pki.CAPEM,
				ClientCertPEM: pki.ClientValid.CertPEM,
				ClientKeyPEM:  pki.ClientValid.KeyPEM,
			},
		},
	})
	if err != nil {
		t.Fatalf("mllpproxy.New: %v", err)
	}

	if err := pxy.TestTLS(context.Background()); err != nil {
		t.Fatalf("Proxy TestTLS: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- pxy.Start(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})

	if proxyDial == nil {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if c, derr := net.DialTimeout("tcp", proxyAddr, 100*time.Millisecond); derr == nil {
				_ = c.Close()
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
	} else {
		time.Sleep(50 * time.Millisecond)
	}

	plainSender, err := mllp.NewSender(mllp.SenderConfig{
		FlowID:      "proxy-client",
		Address:     proxyAddr,
		DialContext: proxyDial,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer plainSender.Close()

	res, err := plainSender.Send(context.Background(), mllp.OutboundMessage{Payload: []byte(sampleInteropADT)})
	if err != nil || res.AckCode != "AA" {
		t.Fatalf("proxied MLLP Send = (%+v, %v)", res, err)
	}
}
