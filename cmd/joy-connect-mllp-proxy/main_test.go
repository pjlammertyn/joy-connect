// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/connector/mllp"
	"github.com/pjlammertyn/joy-connect/internal/mllpproxy"
	"github.com/pjlammertyn/joy-connect/internal/testpki"
)

type pipeLN struct {
	addr   net.Addr
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeLN() *pipeLN {
	return &pipeLN{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12576}, ch: make(chan net.Conn, 8), closed: make(chan struct{})}
}

func (l *pipeLN) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.ch:
		return c, nil
	}
}
func (l *pipeLN) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *pipeLN) Addr() net.Addr { return l.addr }
func (l *pipeLN) dial() (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case <-l.closed:
		_ = c1.Close()
		_ = c2.Close()
		return nil, errors.New("closed")
	case l.ch <- c1:
		return c2, nil
	}
}

type nopDisp struct{}

func (nopDisp) Dispatch(_ context.Context, _ mllp.InboundMessage) (mllp.DispatchResult, error) {
	return mllp.DispatchResult{Accepted: true}, nil
}

func TestCLISubcommands(t *testing.T) {
	var out, errBuf bytes.Buffer

	if code := runCLI([]string{"version"}, &out, &errBuf, mllpproxy.Options{}); code != 0 || !strings.Contains(out.String(), "joy-connect-mllp-proxy") {
		t.Fatalf("version failed: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := runCLI([]string{"help"}, &out, &errBuf, mllpproxy.Options{}); code != 0 || !strings.Contains(out.String(), "usage:") {
		t.Fatalf("help failed: code=%d", code)
	}
	if code := runCLI([]string{"unknown"}, &out, &errBuf, mllpproxy.Options{}); code != 2 {
		t.Fatalf("unknown should return 2, got %d", code)
	}

	// Write valid config + PKI files to TempDir
	pki, err := testpki.Generate()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	files, err := pki.WriteFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "mllp-proxy.toml")
	pin := testpki.SPKIPinSHA256(pki.Server.Cert)
	tomlBody := `
[logging]
level = "info"
format = "json"

[[tunnels]]
name = "t1"
listen = "127.0.0.1:2575"
target = "localhost:12576"
mode = "mllp"
[tunnels.tls]
min_version = "1.2"
ca_file = "` + strings.ReplaceAll(files.CAFile, `\`, `\\`) + `"
cert_file = "` + strings.ReplaceAll(files.ClientCertFile, `\`, `\\`) + `"
key_file = "` + strings.ReplaceAll(files.ClientKeyFile, `\`, `\\`) + `"
pin_sha256 = ["` + pin + `"]
`
	if err := os.WriteFile(cfgPath, []byte(tomlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"check", "--config", cfgPath}, &out, &errBuf, mllpproxy.Options{}); code != 0 {
		t.Fatalf("check failed: code=%d err=%s", code, errBuf.String())
	}

	// check --test-tls against live in-process TLS MLLP listener
	pln := newPipeLN()
	defer pln.Close()
	ln, err := mllp.NewListener(mllp.ListenerConfig{
		FlowID:        "f1",
		ConnectorName: "c1",
		TLS: mllp.ServerTLSConfig{
			Enabled:     true,
			CertPEM:     pki.Server.CertPEM,
			KeyPEM:      pki.Server.KeyPEM,
			ClientAuth:  mllp.ClientAuthRequire,
			ClientCAPEM: pki.CA.CertPEM,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ln.Serve(ctx, pln, nopDisp{}) }()

	out.Reset()
	errBuf.Reset()
	code := runCLI([]string{"check", "--config", cfgPath, "--test-tls"}, &out, &errBuf, mllpproxy.Options{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return pln.dial()
		},
	})
	if code != 0 {
		t.Fatalf("check --test-tls failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Failing TLS check when upstream pin fails
	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{"check", "--config", cfgPath, "--test-tls"}, &out, &errBuf, mllpproxy.Options{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("unreachable")
		},
	})
	if code == 0 {
		t.Fatal("expected check --test-tls to return non-zero on unreachable target")
	}

	// Missing config & usage & runServeContext coverage
	if code := runCLI(nil, &out, &errBuf, mllpproxy.Options{}); code != 2 {
		t.Errorf("empty args should return 2, got %d", code)
	}
	if code := runCLI([]string{"check", "--config", filepath.Join(dir, "missing.toml")}, &out, &errBuf, mllpproxy.Options{}); code != 1 {
		t.Errorf("missing config should return 1, got %d", code)
	}
	if code := runCLI([]string{"check", "--badflag"}, &out, &errBuf, mllpproxy.Options{}); code != 2 {
		t.Errorf("bad flag should return 2, got %d", code)
	}

	for _, lvl := range []string{"debug", "warn", "error", "info"} {
		_ = newProxyLogger(config.LoggingConfig{Level: lvl, Format: "text"}, &out)
	}

	runLn := newPipeLN()
	defer runLn.Close()
	runCtx, runCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer runCancel()
	if code := runServeContext(runCtx, []string{"--config", cfgPath}, &errBuf, mllpproxy.Options{
		Listen: func(_, _ string) (net.Listener, error) { return runLn, nil },
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return pln.dial()
		},
	}); code != 0 {
		t.Errorf("runServeContext returned %d (%s)", code, errBuf.String())
	}
}

func TestCLIConfigPathFromEnv(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "env-proxy.toml")
	tomlBody := `
[logging]
level = "info"
format = "json"

[[tunnels]]
name = "env-t1"
listen = "127.0.0.1:2575"
target = "localhost:12576"
mode = "mllp"
`
	if err := os.WriteFile(cfgPath, []byte(tomlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv(config.EnvProxyConfigPath, cfgPath)

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"check"}, &out, &errBuf, mllpproxy.Options{}); code != 0 {
		t.Fatalf("check via %s failed: code=%d err=%s", config.EnvProxyConfigPath, code, errBuf.String())
	}

	// Explicit --config flag overrides JOY_CONNECT_PROXY_CONFIG.
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"check", "--config", filepath.Join(dir, "missing.toml")}, &out, &errBuf, mllpproxy.Options{}); code != 1 {
		t.Fatalf("expected --config flag override to fail with 1, got %d", code)
	}
}
