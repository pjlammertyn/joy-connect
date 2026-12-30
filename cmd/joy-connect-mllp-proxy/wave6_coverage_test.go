// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/mllpproxy"
	"github.com/pjlammertyn/joy-connect/internal/testpki"
)

func TestResolveProxyConfigPathDefault(t *testing.T) {
	t.Setenv(config.EnvProxyConfigPath, "")
	if got := resolveProxyConfigPath(""); got != "mllp-proxy.toml" {
		t.Fatalf("resolveProxyConfigPath(\"\") = %q, want mllp-proxy.toml", got)
	}
	if got := resolveProxyConfigPath("  custom.toml  "); got != "custom.toml" {
		t.Fatalf("resolveProxyConfigPath(custom) = %q, want custom.toml", got)
	}
}

func TestRunCheckAndServeErrorBranches(t *testing.T) {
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

	var out, errBuf bytes.Buffer

	// runCLI "run" subcommand -> runServe -> runServeContext bad flag exit 2.
	if code := runCLI([]string{"run", "--badflag"}, &out, &errBuf, mllpproxy.Options{}); code != 2 {
		t.Fatalf("runCLI(run --badflag) = %d, want 2", code)
	}

	// runCheck: proxy validation error via invalid AllowedCIDRs in baseOpts.
	errBuf.Reset()
	if code := runCheck([]string{"--config", cfgPath}, &out, &errBuf, mllpproxy.Options{
		AllowedCIDRs: []string{"not-a-cidr"},
	}); code != 1 {
		t.Fatalf("runCheck invalid proxy opts = %d, want 1", code)
	}

	// runServeContext: missing config.
	errBuf.Reset()
	if code := runServeContext(context.Background(), []string{"--config", filepath.Join(dir, "missing.toml")}, &errBuf, mllpproxy.Options{}); code != 1 {
		t.Fatalf("runServeContext missing config = %d, want 1", code)
	}

	// runServeContext: proxy init error.
	errBuf.Reset()
	if code := runServeContext(context.Background(), []string{"--config", cfgPath}, &errBuf, mllpproxy.Options{
		AllowedCIDRs: []string{"not-a-cidr"},
	}); code != 1 {
		t.Fatalf("runServeContext init error = %d, want 1", code)
	}

	// runServeContext: proxy.Start error when listener fails.
	errBuf.Reset()
	if code := runServeContext(context.Background(), []string{"--config", cfgPath}, &errBuf, mllpproxy.Options{
		Listen: func(_, _ string) (net.Listener, error) {
			return nil, errors.New("listen failed")
		},
	}); code != 1 {
		t.Fatalf("runServeContext listen error = %d, want 1", code)
	}

	// World-readable key triggers warning in runCheck and failure in runServeContext (POSIX mode bits).
	if runtime.GOOS != "windows" {
		if err := os.Chmod(files.ClientKeyFile, 0o644); err != nil {
			t.Fatal(err)
		}
		errBuf.Reset()
		out.Reset()
		if code := runCheck([]string{"--config", cfgPath}, &out, &errBuf, mllpproxy.Options{}); code != 0 {
			t.Fatalf("runCheck permissive key = %d, want 0 (err=%s)", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "warning:") {
			t.Fatalf("expected permission warning in stderr, got %q", errBuf.String())
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		errBuf.Reset()
		if code := runServeContext(ctx, []string{"--config", cfgPath}, &errBuf, mllpproxy.Options{}); code != 1 {
			t.Fatalf("runServeContext permissive key = %d, want 1", code)
		}
	}
}
