// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type cliMemListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newCLIMemListener() *cliMemListener {
	return &cliMemListener{
		ch:     make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (m *cliMemListener) Accept() (net.Conn, error) {
	select {
	case c := <-m.ch:
		return c, nil
	case <-m.closed:
		return nil, net.ErrClosed
	}
}

func (m *cliMemListener) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

func (m *cliMemListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8445}
}

func (m *cliMemListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	sConn, cConn := net.Pipe()
	select {
	case m.ch <- sConn:
		return cConn, nil
	case <-m.closed:
		_ = sConn.Close()
		_ = cConn.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = sConn.Close()
		_ = cConn.Close()
		return nil, ctx.Err()
	}
}

type stubRoundTripper struct {
	fn func(*http.Request) (*http.Response, error)
}

func (s stubRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return s.fn(r)
}

func writeValidViewerConfig(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "viewer.toml")
	content := `app = "viewer"

[server]
listen = "127.0.0.1:8445"
allow_plaintext_loopback = true

[engine]
url = "http://127.0.0.1:8443"

[logging]
level = "info"
format = "json"
`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestViewerCLIHelpVersionAndUnknown(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run(nil, &out, &errBuf); code != 2 {
		t.Fatalf("empty args = %d, want 2", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "usage: joy-connect-viewer") {
		t.Fatalf("help = (%d, %q)", code, out.String())
	}
	out.Reset()
	if code := run([]string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("--help = %d, want 0", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"bogus"}, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), "unknown subcommand") {
		t.Fatalf("bogus = (%d, %q)", code, errBuf.String())
	}

	out.Reset()
	if code := run([]string{"version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "joy-connect-viewer") {
		t.Fatalf("version = (%d, %q)", code, out.String())
	}
	out.Reset()
	if code := run([]string{"version", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("version --json = %d", code)
	}
	var vMap map[string]any
	if err := json.Unmarshal(out.Bytes(), &vMap); err != nil || vMap["component"] != "joy-connect-viewer" {
		t.Fatalf("version json = %v (%s)", err, out.String())
	}
	if code := run([]string{"version", "--bad-flag"}, &out, &errBuf); code != 2 {
		t.Fatalf("version bad flag = %d, want 2", code)
	}
}

func TestViewerCLICheck(t *testing.T) {
	cfgPath := writeValidViewerConfig(t)
	var out, errBuf bytes.Buffer
	if code := run([]string{"check", "--config", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("check toml = %d (%s)", code, errBuf.String())
	}
	out.Reset()
	if code := run([]string{"check", "--config", cfgPath, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("check --json = %d (%s)", code, errBuf.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil || parsed["app"] != "viewer" {
		t.Fatalf("check json invalid: %v (%s)", err, out.String())
	}

	if code := run([]string{"check", "--bad-flag"}, &out, &errBuf); code != 2 {
		t.Fatalf("check bad flag = %d, want 2", code)
	}

	errBuf.Reset()
	if code := run([]string{"check", "--config", filepath.Join(t.TempDir(), "missing.toml")}, &out, &errBuf); code != 1 {
		t.Fatalf("check missing config = %d, want 1", code)
	}

	badCfg := filepath.Join(t.TempDir(), "bad.toml")
	_ = os.WriteFile(badCfg, []byte("[server]\nlisten = \"\"\n[logging]\nlevel = \"bogus\"\n"), 0o600)
	errBuf.Reset()
	if code := run([]string{"check", "--config", badCfg}, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "config error") {
		t.Fatalf("check invalid config = (%d, %q)", code, errBuf.String())
	}
}

func TestViewerCLIServeLifecycleAndMutationBlock(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"serve", "--bad-flag"}, &out, &errBuf); code != 2 {
		t.Fatalf("serve bad flag = %d, want 2", code)
	}
	if code := run([]string{"serve", "--config", filepath.Join(t.TempDir(), "missing.toml")}, &out, &errBuf); code != 1 {
		t.Fatalf("serve missing config = %d, want 1", code)
	}

	cfgPath := writeValidViewerConfig(t)
	ln := newCLIMemListener()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upstreamCalled := false
	rt := stubRoundTripper{fn: func(r *http.Request) (*http.Response, error) {
		upstreamCalled = true
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"items":[]}`)),
		}, nil
	}}

	done := make(chan int, 1)
	go func() {
		done <- runWithOptions([]string{"serve", "--config", cfgPath}, &out, &errBuf, runOptions{
			ctx:               ctx,
			listener:          ln,
			upstreamTransport: rt,
			lookupEnv:         func(string) (string, bool) { return "", false },
		})
	}()

	client := &http.Client{
		Transport: &http.Transport{DialContext: ln.DialContext},
		Timeout:   3 * time.Second,
	}

	// /livez
	resp, err := client.Get("http://viewer.local/livez")
	if err != nil {
		t.Fatalf("GET /livez: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /livez = %d", resp.StatusCode)
	}

	// Embedded index.html with CSP and no-store
	resp, err = client.Get("http://viewer.local/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Joy Connect Viewer") {
		t.Fatalf("GET / = (%d, %q)", resp.StatusCode, string(body))
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'self'") || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected SPA headers: CSP=%q Cache=%q", resp.Header.Get("Content-Security-Policy"), resp.Header.Get("Cache-Control"))
	}

	// Immutable hashed assets referenced by index.html
	assetRe := regexp.MustCompile(`(/assets/[^"']+\.(?:js|css))`)
	assetMatches := assetRe.FindAllString(string(body), -1)
	if len(assetMatches) == 0 {
		t.Fatalf("expected hashed /assets/*.js or *.css in index.html, got %q", string(body))
	}
	for _, assetPath := range assetMatches {
		resp, err = client.Get("http://viewer.local" + assetPath)
		if err != nil {
			t.Fatalf("GET %s: %v", assetPath, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") {
			t.Fatalf("GET %s = (%d, %q)", assetPath, resp.StatusCode, resp.Header.Get("Cache-Control"))
		}
	}

	// Viewer hard-blocks authoring mutations with 403 before upstream
	resp, err = client.Post("http://viewer.local/api/v1/flows", "application/json", strings.NewReader(`{"name":"x"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/flows: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || upstreamCalled {
		t.Fatalf("viewer POST /api/v1/flows = %d, upstreamCalled=%v", resp.StatusCode, upstreamCalled)
	}

	// Viewer allows GET /api/v1/flows
	resp, err = client.Get("http://viewer.local/api/v1/flows")
	if err != nil {
		t.Fatalf("GET /api/v1/flows: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !upstreamCalled {
		t.Fatalf("viewer GET /api/v1/flows = %d, upstreamCalled=%v", resp.StatusCode, upstreamCalled)
	}

	// Close keep-alive connections and cancel ctx BEFORE closing listener so Serve exits cleanly with 0.
	client.CloseIdleConnections()
	cancel()
	select {
	case code := <-done:
		_ = ln.Close()
		if code != 0 {
			t.Fatalf("serve exit code = %d, stderr=%s", code, errBuf.String())
		}
	case <-time.After(10 * time.Second):
		_ = ln.Close()
		t.Fatal("timed out waiting for serve shutdown")
	}
}
