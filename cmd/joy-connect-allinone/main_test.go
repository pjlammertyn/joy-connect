// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/config"
)

func TestMain(m *testing.M) {
	switch os.Getenv("JOY_CONNECT_ALLINONE_TEST_HELPER") {
	case "exit0":
		os.Exit(0)
	case "exit1":
		os.Exit(1)
	case "1":
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		os.Exit(0)
	default:
		os.Exit(m.Run())
	}
}

func installFakeEngine(t *testing.T, binDir, src string) {
	t.Helper()
	name := "joy-connect-engine"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	dst := filepath.Join(binDir, name)
	if err := os.Symlink(src, dst); err == nil {
		return
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("open %s: %v", src, err)
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatalf("create %s: %v", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		t.Fatalf("copy %s -> %s: %v", src, dst, err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close %s: %v", dst, err)
	}
}

func TestVersionHelpAndInvalidArgs(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"version"}, runOptions{stdout: &stdout, stderr: &stderr}); code != 0 {
		t.Fatalf("version code = %d", code)
	}
	stdout.Reset()
	if code := run([]string{"version", "--json"}, runOptions{stdout: &stdout, stderr: &stderr}); code != 0 || !strings.Contains(stdout.String(), `"joy-connect-allinone"`) {
		t.Fatalf("version --json: code=%d out=%q", code, stdout.String())
	}
	stdout.Reset()
	if code := run([]string{"version", "-bogus"}, runOptions{stdout: &stdout, stderr: &stderr}); code != 2 {
		t.Fatalf("version -bogus: code=%d, want 2", code)
	}
	stdout.Reset()
	if code := run([]string{"help"}, runOptions{stdout: &stdout, stderr: &stderr}); code != 0 || !strings.Contains(stdout.String(), "JOY_CONNECT_ALLINONE_DIR") {
		t.Fatalf("help: code=%d out=%q", code, stdout.String())
	}
	if code := run([]string{"bogus"}, runOptions{stdout: &stdout, stderr: &stderr}); code != 2 {
		t.Fatalf("bogus: code=%d, want 2", code)
	}
	if code := run([]string{"serve", "-bogus"}, runOptions{stdout: &stdout, stderr: &stderr}); code != 2 {
		t.Fatalf("serve -bogus: code=%d, want 2", code)
	}
}

func TestLoadSettingsValidation(t *testing.T) {
	mkEnv := func(m map[string]string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			v, ok := m[k]
			return v, ok
		}
	}
	execFn := func() (string, error) { return "/opt/bin/joy-connect-allinone", nil }

	cfg, err := loadSettings(mkEnv(map[string]string{
		"JOY_CONNECT_ALLINONE_DIR":   "/tmp/jc",
		"JOY_CONNECT_TLS_HOSTS":      "jc.example.org, 10.0.0.5",
		"JOY_CONNECT_EXPOSE_ENGINE":  "true",
		"JOY_CONNECT_SCRIPT_SANDBOX": "inprocess",
		"JOY_CONNECT_LOG_LEVEL":      "debug",
		"JOY_CONNECT_LOG_FORMAT":     "json",
		"JOY_CONNECT_INSTALL_DEMOS":  "1",
	}), execFn)
	if err != nil {
		t.Fatalf("loadSettings valid: %v", err)
	}
	if !cfg.exposeEngine || !cfg.installDemos || cfg.scriptSandbox != "inprocess" || len(cfg.extraTLSHosts) != 2 || cfg.binDir != filepath.FromSlash("/opt/bin") {
		t.Fatalf("unexpected settings: %+v", cfg)
	}

	for name, env := range map[string]map[string]string{
		"half_designer_tls": {"JOY_CONNECT_DESIGNER_TLS_CERT": "/a.crt"},
		"half_viewer_tls":   {"JOY_CONNECT_VIEWER_TLS_KEY": "/b.key"},
		"bad_sandbox":       {"JOY_CONNECT_SCRIPT_SANDBOX": "docker"},
		"bad_log_level":     {"JOY_CONNECT_LOG_LEVEL": "verbose"},
		"bad_log_format":    {"JOY_CONNECT_LOG_FORMAT": "yaml"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadSettings(mkEnv(env), execFn); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}

func TestBootstrapPKIAndGeneratedConfigsValidate(t *testing.T) {
	base := t.TempDir()
	env := map[string]string{
		"JOY_CONNECT_ALLINONE_DIR": base,
		"JOY_CONNECT_TLS_HOSTS":    "jc.local, 10.1.2.3",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
	cfg, err := loadSettings(lookup, func() (string, error) { return "/usr/local/bin/joy-connect-allinone", nil })
	if err != nil {
		t.Fatalf("loadSettings: %v", err)
	}
	paths, err := bootstrap(cfg)
	if err != nil {
		t.Fatalf("bootstrap #1: %v", err)
	}

	// Second bootstrap reuses existing master key & CA/leaf certs cleanly.
	keyBefore, err := os.ReadFile(filepath.Join(cfg.keysDir, "master.key"))
	if err != nil {
		t.Fatalf("read master.key: %v", err)
	}
	if _, err := bootstrap(cfg); err != nil {
		t.Fatalf("bootstrap #2: %v", err)
	}
	keyAfter, _ := os.ReadFile(filepath.Join(cfg.keysDir, "master.key"))
	if !bytes.Equal(keyBefore, keyAfter) {
		t.Fatal("master.key changed across idempotent bootstrap")
	}

	// Verify all three generated TOML configs pass official Joy Connect validators.
	if _, err := config.LoadEngine(paths.engineCfg, lookup); err != nil {
		t.Fatalf("config.LoadEngine failed on generated config: %v", err)
	}
	if _, err := config.LoadBFF("designer", paths.designerCfg, lookup); err != nil {
		t.Fatalf("config.LoadBFF(designer) failed on generated config: %v", err)
	}
	if _, err := config.LoadBFF("viewer", paths.viewerCfg, lookup); err != nil {
		t.Fatalf("config.LoadBFF(viewer) failed on generated config: %v", err)
	}

	// Verify client cert CNs match resolveRequestAppFromTLS expectations.
	for file, wantCN := range map[string]string{
		"designer-client.crt": "joy-connect-designer",
		"viewer-client.crt":   "joy-connect-viewer",
	} {
		raw, err := os.ReadFile(filepath.Join(cfg.tlsDir, file))
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(raw)
		if block == nil {
			t.Fatalf("failed to decode %s", file)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if cert.Subject.CommonName != wantCN {
			t.Fatalf("%s CN = %q, want %q", file, cert.Subject.CommonName, wantCN)
		}
	}

	// External config dir mode.
	envExt := map[string]string{
		"JOY_CONNECT_ALLINONE_DIR": base,
		"JOY_CONNECT_CONFIG_DIR":   cfg.configDir,
	}
	cfgExt, err := loadSettings(func(k string) (string, bool) { v, ok := envExt[k]; return v, ok }, os.Executable)
	if err != nil {
		t.Fatalf("loadSettings ext: %v", err)
	}
	if _, err := bootstrap(cfgExt); err != nil {
		t.Fatalf("bootstrap ext: %v", err)
	}
	envBadExt := map[string]string{"JOY_CONNECT_CONFIG_DIR": t.TempDir()}
	cfgBadExt, _ := loadSettings(func(k string) (string, bool) { v, ok := envBadExt[k]; return v, ok }, os.Executable)
	if _, err := bootstrap(cfgBadExt); err == nil {
		t.Fatal("expected error for incomplete external config dir")
	}

	// Env master key mode.
	envKey := map[string]string{
		"JOY_CONNECT_ALLINONE_DIR": t.TempDir(),
		"JOY_CONNECT_MASTER_KEY":   strings.Repeat("ab", 32),
	}
	lookupEnvKey := func(k string) (string, bool) { v, ok := envKey[k]; return v, ok }
	cfgEnvKey, err := loadSettings(lookupEnvKey, os.Executable)
	if err != nil {
		t.Fatal(err)
	}
	pathsEnvKey, err := bootstrap(cfgEnvKey)
	if err != nil {
		t.Fatal(err)
	}
	engCfg, err := config.LoadEngine(pathsEnvKey.engineCfg, lookupEnvKey)
	if err != nil || engCfg.Secrets.Provider != "env" {
		t.Fatalf("env master key config invalid: cfg=%+v err=%v", engCfg, err)
	}
}

func TestWaitForReadyAndProcLifecycle(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	caFile := filepath.Join(t.TempDir(), "srv.crt")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := waitForReady(context.Background(), srv.URL+"/readyz", caFile, "", 2*time.Second); err != nil {
		t.Fatalf("waitForReady valid TLS: %v", err)
	}

	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := waitForReady(cCtx, "https://127.0.0.1:1/readyz", caFile, "", 500*time.Millisecond); err == nil {
		t.Fatal("expected cancelled context error")
	}

	// Test startProc / stopProc cleanly using this test binary as a sleeping subprocess.
	t.Setenv("JOY_CONNECT_ALLINONE_TEST_HELPER", "1")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	proc, err := startProc(self, "helper", []string{"-test.run=TestHelperProcess"}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("startProc: %v", err)
	}
	stopProc(proc, 2*time.Second)
	stopProc(nil, time.Second)

	// Test waitForReady error cases: bad CA PEM, timeout on 503.
	badCA := filepath.Join(t.TempDir(), "bad.crt")
	_ = os.WriteFile(badCA, []byte("not pem"), 0o600)
	if err := waitForReady(context.Background(), srv.URL+"/readyz", badCA, "", 200*time.Millisecond); err == nil {
		t.Fatal("expected bad CA PEM error")
	}
	unavail := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unavail.Close()
	unavailCA := filepath.Join(t.TempDir(), "unavail.crt")
	_ = os.WriteFile(unavailCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: unavail.Certificate().Raw}), 0o600)
	if err := waitForReady(context.Background(), unavail.URL+"/readyz", unavailCA, "", 250*time.Millisecond); err == nil {
		t.Fatal("expected timeout on 503")
	}
}

func TestSuperviseMaybeInstallDemosAndExtraBranches(t *testing.T) {
	// run() with invalid env config returns 1.
	var stdout, stderr bytes.Buffer
	t.Setenv("JOY_CONNECT_SCRIPT_SANDBOX", "invalid")
	if code := run([]string{"serve"}, runOptions{stdout: &stdout, stderr: &stderr}); code != 1 {
		t.Fatalf("bad env config: code=%d, want 1", code)
	}
	t.Setenv("JOY_CONNECT_SCRIPT_SANDBOX", "")

	// run() with incomplete external config dir returns 1.
	t.Setenv("JOY_CONNECT_CONFIG_DIR", t.TempDir())
	if code := run([]string{"serve"}, runOptions{stdout: &stdout, stderr: &stderr}); code != 1 {
		t.Fatalf("bad external cfg dir: code=%d, want 1", code)
	}
	t.Setenv("JOY_CONNECT_CONFIG_DIR", "")

	// bootstrap with custom designer/viewer TLS certs + explicit master key file + expose engine.
	base := t.TempDir()
	keyFile := filepath.Join(t.TempDir(), "ext.key")
	_ = os.WriteFile(keyFile, []byte(strings.Repeat("cd", 32)), 0o600)
	env := map[string]string{
		"JOY_CONNECT_ALLINONE_DIR":      base,
		"JOY_CONNECT_MASTER_KEY_FILE":   keyFile,
		"JOY_CONNECT_DESIGNER_TLS_CERT": "/tmp/d.crt",
		"JOY_CONNECT_DESIGNER_TLS_KEY":  "/tmp/d.key",
		"JOY_CONNECT_VIEWER_TLS_CERT":   "/tmp/v.crt",
		"JOY_CONNECT_VIEWER_TLS_KEY":    "/tmp/v.key",
		"JOY_CONNECT_EXPOSE_ENGINE":     "true",
		"JOY_CONNECT_INSTALL_DEMOS":     "true",
		"JOY_CONNECT_BIN_DIR":           t.TempDir(),
	}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	cfg, err := loadSettings(lookup, os.Executable)
	if err != nil {
		t.Fatalf("loadSettings custom: %v", err)
	}
	paths, err := bootstrap(cfg)
	if err != nil {
		t.Fatalf("bootstrap custom: %v", err)
	}
	rawEng, _ := os.ReadFile(paths.engineCfg)
	if !strings.Contains(string(rawEng), `listen = ":8443"`) {
		t.Fatalf("expected exposed engine listen, got:\n%s", rawEng)
	}
	rawDes, _ := os.ReadFile(paths.designerCfg)
	if !strings.Contains(string(rawDes), "/tmp/d.crt") {
		t.Fatalf("expected custom designer cert, got:\n%s", rawDes)
	}

	// Corrupt CA PEM triggers clean error.
	badTLS := t.TempDir()
	_ = os.WriteFile(filepath.Join(badTLS, "ca.crt"), []byte("corrupt"), 0o600)
	_ = os.WriteFile(filepath.Join(badTLS, "ca.key"), []byte("corrupt"), 0o600)
	if _, _, err := ensureCA(filepath.Join(badTLS, "ca.crt"), filepath.Join(badTLS, "ca.key")); err == nil {
		t.Fatal("expected error for corrupt CA PEM")
	}

	// maybeInstallDemos: disabled, external cfg, success (exit0), marker skip, warning on failure (exit1).
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("JOY_CONNECT_ALLINONE_TEST_HELPER", "exit0")
	maybeInstallDemos(context.Background(), settings{installDemos: false}, self, paths.engineCfg, &stdout, &stderr)
	maybeInstallDemos(context.Background(), settings{installDemos: true, useExternalCfgs: true}, self, paths.engineCfg, &stdout, &stderr)
	t.Setenv("JOY_CONNECT_ALLINONE_TEST_HELPER", "exit1")
	maybeInstallDemos(context.Background(), cfg, self, paths.engineCfg, &stdout, &stderr)
	if fileExists(filepath.Join(cfg.dataDir, ".demos-installed")) {
		t.Fatal("marker must not be created when install-demos fails")
	}
	t.Setenv("JOY_CONNECT_ALLINONE_TEST_HELPER", "exit0")
	maybeInstallDemos(context.Background(), cfg, self, paths.engineCfg, &stdout, &stderr)
	if !fileExists(filepath.Join(cfg.dataDir, ".demos-installed")) {
		t.Fatal("marker should be created when install-demos succeeds")
	}
	stdout.Reset()
	t.Setenv("JOY_CONNECT_ALLINONE_TEST_HELPER", "exit1")
	maybeInstallDemos(context.Background(), cfg, self, paths.engineCfg, &stdout, &stderr)
	if strings.Contains(stdout.String(), "Installing") {
		t.Fatal("second maybeInstallDemos should skip when marker exists")
	}

	// supervise: missing engine binary, and engine exiting before ready.
	if err := supervise(context.Background(), cfg, paths, &stdout, &stderr); err == nil {
		t.Fatal("expected error when engine binary missing")
	}
	binDir := t.TempDir()
	t.Setenv("JOY_CONNECT_ALLINONE_TEST_HELPER", "exit1")
	installFakeEngine(t, binDir, self)
	cfgEarly := cfg
	cfgEarly.binDir = binDir
	cfgEarly.readyTimeout = 2 * time.Second
	if err := supervise(context.Background(), cfgEarly, paths, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "exited before becoming ready") {
		t.Fatalf("expected early-exit error, got %v", err)
	}

	// supervise: cancelled context stops engine cleanly.
	binDir2 := t.TempDir()
	t.Setenv("JOY_CONNECT_ALLINONE_TEST_HELPER", "1")
	installFakeEngine(t, binDir2, self)
	cfgCancel := cfg
	cfgCancel.binDir = binDir2
	cfgCancel.readyTimeout = 5 * time.Second
	cCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if err := supervise(cCtx, cfgCancel, paths, &stdout, &stderr); err != nil {
		t.Fatalf("expected clean nil on ctx cancel, got %v", err)
	}

	// run() end-to-end failure path when sibling engine binary is missing, plus extra bool/env branches.
	t.Setenv("JOY_CONNECT_ALLINONE_TEST_HELPER", "")
	t.Setenv("JOY_CONNECT_ALLINONE_DIR", t.TempDir())
	t.Setenv("JOY_CONNECT_BIN_DIR", t.TempDir())
	t.Setenv("JOY_CONNECT_MASTER_KEY", "")
	if code := run([]string{}, runOptions{stdout: &stdout, stderr: &stderr}); code != 1 {
		t.Fatalf("run() missing sibling binary: code=%d, want 1", code)
	}
	if parseBool("no") || !parseBool("yes") || !parseBool("ON") {
		t.Fatal("parseBool mismatch")
	}
	if fileExists(filepath.Join(t.TempDir(), "does-not-exist")) {
		t.Fatal("fileExists should be false for missing path")
	}
}
