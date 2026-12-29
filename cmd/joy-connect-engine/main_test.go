// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/msglog"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

var cliFastArgon2 = auth.Argon2Params{
	MemoryKiB:   1024,
	Iterations:  1,
	Parallelism: 1,
	SaltLen:     16,
	KeyLen:      32,
}

type cliMemListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newCLIMemListener() *cliMemListener {
	return &cliMemListener{
		ch:     make(chan net.Conn, 16),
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
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8443}
}

func (m *cliMemListener) httpClient() *http.Client {
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				serverConn, clientConn := net.Pipe()
				select {
				case m.ch <- serverConn:
					return clientConn, nil
				case <-m.closed:
					_ = serverConn.Close()
					_ = clientConn.Close()
					return nil, net.ErrClosed
				case <-ctx.Done():
					_ = serverConn.Close()
					_ = clientConn.Close()
					return nil, ctx.Err()
				}
			},
		},
	}
}

func writeCLITestEnv(t *testing.T) (cfgPath string, dataDir string, masterKeyFile string) {
	t.Helper()
	base := t.TempDir()
	dataDir = filepath.Join(base, "data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	masterKeyFile = filepath.Join(base, "keys", "master.key")
	if err := os.MkdirAll(filepath.Dir(masterKeyFile), 0o700); err != nil {
		t.Fatal(err)
	}
	keyBytes := make([]byte, 32)
	_, _ = rand.Read(keyBytes)
	if err := os.WriteFile(masterKeyFile, []byte(hex.EncodeToString(keyBytes)), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath = filepath.Join(base, "joy-connect.toml")
	tomlCfg := "[server.http]\n" +
		"listen = \"127.0.0.1:8443\"\n" +
		"allow_plaintext_loopback = true\n" +
		"[storage]\n" +
		"data_dir = " + strconvQuote(dataDir) + "\n" +
		"[storage.sqlite]\n" +
		"path = " + strconvQuote(filepath.Join(dataDir, "control-plane.db")) + "\n" +
		"durability = \"normal\"\n" +
		"reader_pool = 4\n" +
		"[secrets]\n" +
		"provider = \"file\"\n" +
		"master_key_file = " + strconvQuote(masterKeyFile) + "\n" +
		"[audit]\n" +
		"db = " + strconvQuote(filepath.Join(dataDir, "audit.db")) + "\n" +
		"[auth]\n" +
		"local = true\n"
	if err := os.WriteFile(cfgPath, []byte(tomlCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, dataDir, masterKeyFile
}

func strconvQuote(p string) string {
	b, _ := json.Marshal(filepath.ToSlash(p))
	return string(b)
}

func TestEngineCLISubcommands(t *testing.T) {
	var out, errBuf bytes.Buffer

	// No args -> usage + exit 2
	if code := run(nil, &out, &errBuf); code != 2 {
		t.Fatalf("empty args exit = %d, want 2", code)
	}

	// help -> exit 0
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, &out, &errBuf); code != 0 {
		t.Fatalf("help exit = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "usage:") {
		t.Fatalf("expected usage in stdout: %s", out.String())
	}

	// unknown subcommand -> exit 2
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"bogus"}, &out, &errBuf); code != 2 {
		t.Fatalf("unknown subcommand exit = %d, want 2", code)
	}

	// version text & --json
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"version"}, &out, &errBuf); code != 0 {
		t.Fatalf("version text exit = %d", code)
	}
	if !strings.Contains(out.String(), "joy-connect-engine") {
		t.Fatalf("unexpected version text: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"version", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("version --json exit = %d, stderr=%s", code, errBuf.String())
	}
	var verMap map[string]any
	if err := json.Unmarshal(out.Bytes(), &verMap); err != nil {
		t.Fatalf("invalid version JSON: %v", err)
	}
	if verMap["component"] != "joy-connect-engine" {
		t.Fatalf("component = %v", verMap["component"])
	}

	// Default config check (TOML & JSON)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check"}, &out, &errBuf); code != 0 {
		t.Fatalf("check default exit = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "node-1") {
		t.Fatalf("expected default server id in check output:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("check --json exit = %d, stderr=%s", code, errBuf.String())
	}

	// Invalid flag -> exit 2
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--unknown-flag"}, &out, &errBuf); code != 2 {
		t.Fatalf("check unknown flag exit = %d, want 2", code)
	}

	// Missing config file -> exit 1
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--config", filepath.Join(t.TempDir(), "missing.toml")}, &out, &errBuf); code != 1 {
		t.Fatalf("missing config exit = %d, want 1", code)
	}

	// Invalid config file exits 1 with field error on stderr.
	badFile := filepath.Join(t.TempDir(), "bad.toml")
	if err := os.WriteFile(badFile, []byte("[storage.sqlite]\ndurability = \"broken\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--config", badFile}, &out, &errBuf); code != 1 {
		t.Fatalf("bad check exit = %d, want 1", code)
	}
	if !strings.Contains(errBuf.String(), "/storage/sqlite/durability") {
		t.Fatalf("expected field pointer in stderr: %s", errBuf.String())
	}
}

func TestEngineCLIOperationsMigrateUserSecretsAuditBackupAndServe(t *testing.T) {
	cfgPath, dataDir, mkPath := writeCLITestEnv(t)
	fc := clock.NewFake(time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC))
	opts := runOptions{
		ctx:            context.Background(),
		clock:          fc,
		argon2Override: &cliFastArgon2,
	}

	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := runWithOptions(args, &out, &errBuf, opts)
		return code, out.String(), errBuf.String()
	}

	// 1. completion shells + invalid args
	for _, sh := range []string{"bash", "zsh", "powershell"} {
		if code, out, _ := runCLI("completion", sh); code != 0 || out == "" {
			t.Fatalf("completion %s = (%d, %q)", sh, code, out)
		}
	}
	if code, _, _ := runCLI("completion", "fish"); code != 2 {
		t.Fatalf("completion fish exit = %d, want 2", code)
	}

	// 2. migrate (text & JSON)
	if code, out, errStr := runCLI("migrate", "--config", cfgPath); code != 0 || !strings.Contains(out, "control_plane_version=") {
		t.Fatalf("migrate failed: code=%d out=%q err=%q", code, out, errStr)
	}
	if code, out, errStr := runCLI("migrate", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(out, "audit_migrated") {
		t.Fatalf("migrate --json failed: code=%d out=%q err=%q", code, out, errStr)
	}

	// 3. user create / list / unlock / reset / revoke-all
	if code, _, _ := runCLI("user"); code != 2 {
		t.Fatalf("user empty exit = %d, want 2", code)
	}
	if code, _, _ := runCLI("user", "nope"); code != 2 {
		t.Fatalf("user unknown exit = %d, want 2", code)
	}
	if code, out, errStr := runCLI("user", "create", "--config", cfgPath, "--username", "cli-admin", "--password", "CLI-Admin-Strong-Pass-99!", "--role", "admin"); code != 0 || !strings.Contains(out, "cli-admin") {
		t.Fatalf("user create failed: code=%d out=%q err=%q", code, out, errStr)
	}
	if code, out, errStr := runCLI("user", "create", "--config", cfgPath, "--username", "svc-cli", "--type", "service"); code != 0 || !strings.Contains(out, "svc-cli") {
		t.Fatalf("user create service failed: code=%d out=%q err=%q", code, out, errStr)
	}
	if code, out, _ := runCLI("user", "list", "--config", cfgPath); code != 0 || !strings.Contains(out, "cli-admin") {
		t.Fatalf("user list failed: code=%d out=%q", code, out)
	}
	if code, out, _ := runCLI("user", "list", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(out, "svc-cli") {
		t.Fatalf("user list --json failed: code=%d out=%q", code, out)
	}
	if code, _, errStr := runCLI("user", "unlock", "--config", cfgPath, "--username", "cli-admin"); code != 0 {
		t.Fatalf("user unlock failed: code=%d err=%q", code, errStr)
	}
	if code, _, errStr := runCLI("user", "reset", "--config", cfgPath, "--username", "cli-admin", "--password", "CLI-Admin-New-Pass-100!"); code != 0 {
		t.Fatalf("user reset failed: code=%d err=%q", code, errStr)
	}
	if code, _, errStr := runCLI("user", "revoke-all", "--config", cfgPath, "--username", "cli-admin"); code != 0 {
		t.Fatalf("user revoke-all failed: code=%d err=%q", code, errStr)
	}

	// 4. secrets rekey (with stored encrypted secret)
	cfg, err := config.LoadEngine(cfgPath, os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	cpDB, err := openControlPlane(context.Background(), cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	curRing, err := loadMasterKeyRing(context.Background(), cfg, os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	secStore, err := secrets.NewStore(cpDB, curRing, fc, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := secStore.Put(context.Background(), "mllp_secret", []byte("top-secret-value"), "test", "test"); err != nil {
		t.Fatal(err)
	}
	_ = cpDB.Close()

	curActive := curRing.Active()
	oldKeyHex := hex.EncodeToString(curActive.Key[:])
	newKeyBytes := make([]byte, 32)
	_, _ = rand.Read(newKeyBytes)
	newKeyHex := hex.EncodeToString(newKeyBytes)
	newKeyRingJSON := `{"active":2,"keys":{"1":"` + oldKeyHex + `","2":"` + newKeyHex + `"}}`
	if code, _, _ := runCLI("secrets"); code != 2 {
		t.Fatalf("secrets empty exit = %d, want 2", code)
	}
	if code, _, _ := runCLI("secrets", "rekey", "--config", cfgPath); code != 2 {
		t.Fatalf("secrets rekey without new key exit = %d, want 2", code)
	}
	// Raw single key colliding on key id 1 must be rejected cleanly with actionable guidance.
	rawCollideOpts := opts
	rawCollideOpts.lookupEnv = func(k string) (string, bool) {
		if k == "JC_NEW_KEY" {
			return newKeyHex, true
		}
		return os.LookupEnv(k)
	}
	var colOut, colErr bytes.Buffer
	if code := runWithOptions([]string{"secrets", "rekey", "--config", cfgPath, "--new-key-env", "JC_NEW_KEY"}, &colOut, &colErr, rawCollideOpts); code != 1 || !strings.Contains(colErr.String(), "keyring JSON") {
		t.Fatalf("expected colliding raw key rekey to fail with keyring JSON guidance, got code=%d err=%q", code, colErr.String())
	}

	rekeyOpts := opts
	rekeyOpts.lookupEnv = func(k string) (string, bool) {
		if k == "JC_NEW_KEY" {
			return newKeyRingJSON, true
		}
		return os.LookupEnv(k)
	}
	var rekOut, rekErr bytes.Buffer
	if code := runWithOptions([]string{"secrets", "rekey", "--config", cfgPath, "--new-key-env", "JC_NEW_KEY"}, &rekOut, &rekErr, rekeyOpts); code != 0 || !strings.Contains(rekOut.String(), "rekeyed 1 secrets") {
		t.Fatalf("secrets rekey failed: code=%d out=%q err=%q", code, rekOut.String(), rekErr.String())
	}

	// Replace master.key with rotated keyring JSON so subsequent secret operations decrypt key 2 and retained key 1.
	if err := os.WriteFile(mkPath, []byte(newKeyRingJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// 5. audit verify (valid)
	if code, _, _ := runCLI("audit"); code != 2 {
		t.Fatalf("audit empty exit = %d, want 2", code)
	}
	if code, out, errStr := runCLI("audit", "verify", "--config", cfgPath); code != 0 || !strings.Contains(out, "valid=true") {
		t.Fatalf("audit verify failed: code=%d out=%q err=%q", code, out, errStr)
	}
	if code, out, errStr := runCLI("audit", "verify", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(out, `"valid":true`) {
		t.Fatalf("audit verify --json failed: code=%d out=%q err=%q", code, out, errStr)
	}

	// 6. backup creates consistent DB snapshots + manifest.json, and NEVER copies master.key
	if code, _, _ := runCLI("backup", "--config", cfgPath); code != 2 {
		t.Fatalf("backup missing --out exit = %d, want 2", code)
	}
	if code, _, _ := runCLI("backup", "--config", cfgPath, "--out", dataDir); code != 2 {
		t.Fatalf("backup out==dataDir exit = %d, want 2", code)
	}
	backupDir := filepath.Join(t.TempDir(), "snap")
	code, backOut, backErr := runCLI("backup", "--config", cfgPath, "--out", backupDir, "--json")
	if code != 0 {
		t.Fatalf("backup failed: code=%d out=%q err=%q", code, backOut, backErr)
	}
	if _, err := os.Stat(filepath.Join(backupDir, "master.key")); !os.IsNotExist(err) {
		t.Fatal("master.key must never be copied into backup directory")
	}
	var man backupManifest
	manBytes, err := os.ReadFile(filepath.Join(backupDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(manBytes, &man); err != nil || !man.MasterKeyExcluded || len(man.Files) < 2 {
		t.Fatalf("unexpected manifest: (%+v, %v)", man, err)
	}
	for _, entry := range man.Files {
		raw, err := os.ReadFile(filepath.Join(backupDir, entry.Name))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != entry.SHA256 {
			t.Fatalf("manifest SHA-256 mismatch for %s", entry.Name)
		}
	}

	// 7. serve over memListener + HTTP probe + graceful cancel shutdown
	// Also test bootstrap token printing on a fresh database.
	srvCfgPath, _, _ := writeCLITestEnv(t)
	ln := newCLIMemListener()
	defer func() { _ = ln.Close() }()
	srvCtx, cancelSrv := context.WithCancel(context.Background())
	defer cancelSrv()
	var srvOut, srvErr bytes.Buffer
	doneCh := make(chan int, 1)
	go func() {
		doneCh <- runWithOptions([]string{"serve", "--config", srvCfgPath}, &srvOut, &srvErr, runOptions{
			ctx:            srvCtx,
			listener:       ln,
			clock:          fc,
			argon2Override: &cliFastArgon2,
		})
	}()

	client := ln.httpClient()
	resp, err := client.Get("http://mem/livez")
	if err != nil {
		t.Fatalf("GET /livez: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /livez = %d, want 200", resp.StatusCode)
	}
	respReady, err := client.Get("http://mem/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	_ = respReady.Body.Close()
	if respReady.StatusCode != http.StatusOK {
		t.Fatalf("GET /readyz = %d, want 200", respReady.StatusCode)
	}
	respLib, err := client.Get("http://mem/api/v1/libraries")
	if err != nil {
		t.Fatalf("GET /api/v1/libraries: %v", err)
	}
	_ = respLib.Body.Close()
	if respLib.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET /api/v1/libraries unauthenticated = %d, want 401", respLib.StatusCode)
	}
	respSysHealth, err := client.Get("http://mem/api/v1/system/health")
	if err != nil {
		t.Fatalf("GET /api/v1/system/health: %v", err)
	}
	_ = respSysHealth.Body.Close()

	cancelSrv()
	exitCode := <-doneCh
	if exitCode != 0 {
		t.Fatalf("serve exit = %d, want 0 (stderr=%s)", exitCode, srvErr.String())
	}
	if !strings.Contains(srvErr.String(), "bootstrap_token=") {
		t.Fatalf("expected bootstrap token logged on initial fresh serve, stderr=%s", srvErr.String())
	}

	// 8. Additional coverage: --new-key-file rekey, env key provider, hardenProcess, error exits
	newKeyFile2 := filepath.Join(t.TempDir(), "new2.key")
	key2Bytes := make([]byte, 32)
	_, _ = rand.Read(key2Bytes)
	key2RingJSON := `{"active":3,"keys":{"2":"` + newKeyHex + `","3":"` + hex.EncodeToString(key2Bytes) + `"}}`
	if err := os.WriteFile(newKeyFile2, []byte(key2RingJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errStr := runCLI("secrets", "rekey", "--config", cfgPath, "--new-key-file", newKeyFile2); code != 0 || !strings.Contains(out, "rekeyed 1 secrets") {
		t.Fatalf("secrets rekey --new-key-file failed: code=%d out=%q err=%q", code, out, errStr)
	}
	envCfg := *cfg
	envCfg.Secrets = config.SecretsConfig{Provider: "env", MasterKeyEnv: "JC_ENV_MASTER"}
	if _, err := loadMasterKeyRing(context.Background(), &envCfg, func(k string) (string, bool) {
		if k == "JC_ENV_MASTER" {
			return hex.EncodeToString(key2Bytes), true
		}
		return "", false
	}); err != nil {
		t.Fatalf("loadMasterKeyRing(env): %v", err)
	}
	envCfg.Secrets.Provider = "kms-invalid"
	if _, err := loadMasterKeyRing(context.Background(), &envCfg, os.LookupEnv); err == nil {
		t.Fatal("expected unsupported secrets provider error")
	}
	if err := hardenProcess(); err != nil {
		t.Fatalf("hardenProcess: %v", err)
	}
	// Unknown user & missing-config & invalid flag exit paths
	missingCfg := filepath.Join(t.TempDir(), "missing.toml")
	for _, errArgs := range [][]string{
		{"serve", "--config", missingCfg},
		{"migrate", "--config", missingCfg},
		{"user", "list", "--config", missingCfg},
		{"user", "create", "--config", cfgPath, "--username", ""},
		{"user", "reset", "--config", cfgPath, "--username", "nobody", "--password", "x"},
		{"user", "unlock", "--config", cfgPath, "--username", "nobody"},
		{"user", "revoke-all", "--config", cfgPath, "--username", "nobody"},
		{"secrets", "rekey", "--config", missingCfg, "--new-key-file", newKeyFile2},
		{"audit", "verify", "--config", missingCfg},
		{"backup", "--config", missingCfg, "--out", t.TempDir()},
		{"serve", "--unknown-flag"},
		{"migrate", "--unknown-flag"},
		{"backup", "--unknown-flag"},
		{"secrets", "rekey", "--unknown-flag"},
		{"audit", "verify", "--unknown-flag"},
		{"user", "create", "--unknown-flag"},
		{"user", "list", "--unknown-flag"},
		{"user", "reset", "--unknown-flag"},
		{"user", "unlock", "--unknown-flag"},
		{"user", "revoke-all", "--unknown-flag"},
		{"user"},
		{"user", "nope"},
		{"secrets"},
		{"secrets", "nope"},
		{"audit"},
		{"audit", "nope"},
		{"unknown-subcmd"},
	} {
		if code, _, _ := runCLI(errArgs...); code == 0 {
			t.Errorf("expected non-zero exit for %v", errArgs)
		}
	}
	// Missing master.key on serve fails closed
	badMKCfg := filepath.Join(t.TempDir(), "nomk.toml")
	if err := os.WriteFile(badMKCfg, []byte("[server.http]\nallow_plaintext_loopback = true\n[secrets]\nmaster_key_file = \"/no/such/master.key\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI("serve", "--config", badMKCfg); code != 1 {
		t.Fatalf("serve missing master.key exit = %d, want 1", code)
	}

	// 8. checkFilePermissions direct sanity + tamper audit check returning exit 1
	if err := checkFilePermissions(mkPath, false); err != nil {
		t.Fatalf("checkFilePermissions(master.key): %v", err)
	}
	if err := checkFilePermissions(dataDir, true); err != nil {
		t.Fatalf("checkFilePermissions(dataDir): %v", err)
	}
	if err := checkFilePermissions(mkPath, true); err == nil {
		t.Fatal("expected checkFilePermissions error on file when wantDir=true")
	}

	// Tamper audit record directly using sqlite.Open? Audit table has append-only triggers blocking UPDATE,
	// so drop trigger then tamper in test to prove CLI `audit verify` returns exit code 1 on corruption!
	audPath := resolvedAuditPath(cfg)
	rawAud, err := sql.Open("sqlite", audPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawAud.Exec(`DROP TRIGGER IF EXISTS trg_audit_no_update`); err != nil {
		_ = rawAud.Close()
		t.Fatal(err)
	}
	if _, err := rawAud.Exec(`UPDATE audit_events SET action = 'tampered.action' WHERE id = 1`); err != nil {
		_ = rawAud.Close()
		t.Fatal(err)
	}
	_ = rawAud.Close()
	if code, _, _ := runCLI("audit", "verify", "--config", cfgPath); code != 1 {
		t.Fatalf("tampered audit verify exit = %d, want 1", code)
	}
	// Additional CLI error/edge branches: wrong key file, completion arg count, user create bad role
	badMKFile := filepath.Join(t.TempDir(), "nonexistent.key")
	if code, _, _ := runCLI("secrets", "rekey", "--config", cfgPath, "--new-key-file", badMKFile); code != 1 {
		t.Fatalf("rekey nonexistent key file exit = %d, want 1", code)
	}
	if code, _, _ := runCLI("completion"); code != 2 {
		t.Fatalf("completion no args exit = %d, want 2", code)
	}
	if code, _, _ := runCLI("user", "create", "--config", cfgPath, "--username", "rolefail", "--password", "RoleFail-Strong-Pass-9!", "--role", "missing-role"); code != 1 {
		t.Fatalf("user create invalid role exit = %d, want 1", code)
	}
	// checkFilePermissions missing file
	if err := checkFilePermissions(badMKFile, false); err == nil {
		t.Fatal("expected checkFilePermissions error on missing file")
	}

	// Default DB paths (no explicit [storage.sqlite].path or [audit].db), backup custody guard, and serve failure path
	defDataDir := t.TempDir()
	defMKDir := t.TempDir()
	defMKFile := filepath.Join(defMKDir, "master.key")
	if err := os.WriteFile(defMKFile, []byte(newKeyHex), 0o600); err != nil {
		t.Fatal(err)
	}
	defCfgFile := filepath.Join(t.TempDir(), "def.toml")
	defCpPath := filepath.Join(defDataDir, "cp.db")
	defAudPath := filepath.Join(defDataDir, "aud.db")
	defTOML := "[server.http]\nlisten = \"127.0.0.1:0\"\nallow_plaintext_loopback = true\n[storage]\ndata_dir = " + strconvQuote(defDataDir) + "\n[storage.sqlite]\npath = " + strconvQuote(defCpPath) + "\ndurability = \"normal\"\n[audit]\ndb = " + strconvQuote(defAudPath) + "\n[secrets]\nmaster_key_file = " + strconvQuote(defMKFile) + "\n"
	if err := os.WriteFile(defCfgFile, []byte(defTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errStr := runCLI("migrate", "--config", defCfgFile); code != 0 {
		t.Fatalf("migrate default paths failed: code=%d err=%q", code, errStr)
	}
	if code, _, _ := runCLI("backup", "--config", defCfgFile, "--out", defMKDir); code != 2 {
		t.Fatalf("backup into master.key dir exit = %d, want 2", code)
	}
	defBackupOut := filepath.Join(t.TempDir(), "out")
	if code, _, errStr := runCLI("backup", "--config", defCfgFile, "--out", defBackupOut); code != 0 {
		t.Fatalf("backup default paths failed: code=%d err=%q", code, errStr)
	}
	// Extra error branches to verify fail-closed CLI behavior
	if code, _, _ := runCLI("backup", "--config", defCfgFile, "--out", filepath.Join(defMKFile, "cannot-create-dir")); code != 1 {
		t.Fatalf("backup into file path exit = %d, want 1", code)
	}
	if code, _, _ := runCLI("backup", "--config", badFileForMissingPaths(), "--out", filepath.Join(t.TempDir(), "b2")); code != 1 {
		t.Fatalf("backup bad config exit = %d, want 1", code)
	}
	// Duplicate backup onto existing control-plane.db fails VACUUM INTO cleanly
	if code, _, _ := runCLI("backup", "--config", defCfgFile, "--out", defBackupOut); code != 1 {
		t.Fatalf("duplicate backup target exit = %d, want 1", code)
	}
	// Serve with empty master.key fails loadMasterKeyRing
	emptyMKFile := filepath.Join(t.TempDir(), "empty.key")
	_ = os.WriteFile(emptyMKFile, []byte(""), 0o600)
	emptyMKCfg := filepath.Join(t.TempDir(), "emk.toml")
	_ = os.WriteFile(emptyMKCfg, []byte("[server.http]\nallow_plaintext_loopback = true\n[storage]\ndata_dir = "+strconvQuote(defDataDir)+"\n[storage.sqlite]\npath = "+strconvQuote(defCpPath)+"\n[audit]\ndb = "+strconvQuote(defAudPath)+"\n[secrets]\nmaster_key_file = "+strconvQuote(emptyMKFile)+"\n"), 0o600)
	if code, _, _ := runCLI("secrets", "rekey", "--config", emptyMKCfg, "--new-key-file", defMKFile); code != 1 {
		t.Fatalf("rekey with empty current master key exit = %d, want 1", code)
	}
	if code, _, _ := runCLI("secrets", "rekey", "--config", defCfgFile, "--new-key-file", emptyMKFile); code != 1 {
		t.Fatalf("rekey to empty new master key exit = %d, want 1", code)
	}
	// Duplicate user create fails
	if code, _, _ := runCLI("user", "create", "--config", cfgPath, "--username", "cli-admin", "--password", "Another-Pass-2026!"); code != 1 {
		t.Fatalf("duplicate user create exit = %d, want 1", code)
	}
	// Serve fails when listener addr requires TLS (non-loopback without certs)
	badServeCfg := filepath.Join(t.TempDir(), "notls.toml")
	if err := os.WriteFile(badServeCfg, []byte("[server.http]\nlisten = \"0.0.0.0:8443\"\n[storage]\ndata_dir = "+strconvQuote(defDataDir)+"\n[storage.sqlite]\npath = "+strconvQuote(defCpPath)+"\ndurability = \"normal\"\n[audit]\ndb = "+strconvQuote(defAudPath)+"\n[secrets]\nmaster_key_file = "+strconvQuote(defMKFile)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI("serve", "--config", badServeCfg); code != 1 {
		t.Fatalf("serve non-loopback without TLS exit = %d, want 1", code)
	}
	// Corrupt logging format triggers logger init error in serve
	badLogCfg := filepath.Join(t.TempDir(), "badlog.toml")
	_ = os.WriteFile(badLogCfg, []byte("[server.http]\nallow_plaintext_loopback = true\n[storage]\ndata_dir = "+strconvQuote(defDataDir)+"\n[storage.sqlite]\npath = "+strconvQuote(defCpPath)+"\n[audit]\ndb = "+strconvQuote(defAudPath)+"\n[secrets]\nmaster_key_file = "+strconvQuote(defMKFile)+"\n[logging]\nformat = \"xml\"\n"), 0o600)
	if code, _, _ := runCLI("serve", "--config", badLogCfg); code != 1 {
		t.Fatalf("serve bad log format exit = %d, want 1", code)
	}
	_ = os.WriteFile(badServeCfg, []byte("[server.http]\nlisten = \"127.0.0.1:badport\"\nallow_plaintext_loopback = true\n[storage]\ndata_dir = "+strconvQuote(defDataDir)+"\n[storage.sqlite]\npath = "+strconvQuote(defCpPath)+"\ndurability = \"normal\"\n[audit]\ndb = "+strconvQuote(defAudPath)+"\n[secrets]\nmaster_key_file = "+strconvQuote(defMKFile)+"\n"), 0o600)
	if code, _, _ := runCLI("serve", "--config", badServeCfg); code != 1 {
		t.Fatalf("serve badport exit = %d, want 1", code)
	}
	if code, _, _ := runCLI("version", "--unknown-flag"); code != 2 {
		t.Fatalf("version unknown flag exit = %d, want 2", code)
	}
	if p := resolvedControlPlanePath(&config.EngineConfig{Storage: config.StorageConfig{DataDir: defDataDir}}); !strings.HasSuffix(p, "control-plane.db") {
		t.Fatalf("resolvedControlPlanePath = %q", p)
	}
	if p := resolvedAuditPath(&config.EngineConfig{Storage: config.StorageConfig{DataDir: defDataDir}}); !strings.HasSuffix(p, "audit.db") {
		t.Fatalf("resolvedAuditPath = %q", p)
	}
	if _, err := loadMasterKeyRing(context.Background(), &config.EngineConfig{Storage: config.StorageConfig{DataDir: t.TempDir()}}, os.LookupEnv); err == nil {
		t.Fatal("expected error loading default master.key from empty temp dir")
	}
	if _, err := hashFileEntry("missing", badMKFile); err == nil {
		t.Fatal("expected hashFileEntry error on missing file")
	}
	notifyReloadSignals(context.Background(), func() {})
	// openUserTooling, runMigrate, runBackup, runAudit error branches
	badDBCfg := filepath.Join(t.TempDir(), "baddb.toml")
	_ = os.WriteFile(badDBCfg, []byte("[server.http]\nallow_plaintext_loopback = true\n[storage]\ndata_dir = "+strconvQuote(defDataDir)+"\n[storage.sqlite]\npath = "+strconvQuote(filepath.Join(defMKFile, "sub", "cp.db"))+"\n[audit]\ndb = "+strconvQuote(filepath.Join(defMKFile, "sub", "aud.db"))+"\n[secrets]\nmaster_key_file = "+strconvQuote(defMKFile)+"\n"), 0o600)
	if code, _, _ := runCLI("user", "list", "--config", badDBCfg); code != 1 {
		t.Fatalf("user list bad db path exit = %d, want 1", code)
	}
	if code, _, _ := runCLI("migrate", "--config", badDBCfg); code != 1 {
		t.Fatalf("migrate bad db path exit = %d, want 1", code)
	}
	if code, _, _ := runCLI("audit", "verify", "--config", badDBCfg); code != 1 {
		t.Fatalf("audit verify bad db path exit = %d, want 1", code)
	}
	badAudOnlyCfg := filepath.Join(t.TempDir(), "badaud.toml")
	_ = os.WriteFile(badAudOnlyCfg, []byte("[server.http]\nallow_plaintext_loopback = true\n[storage]\ndata_dir = "+strconvQuote(defDataDir)+"\n[storage.sqlite]\npath = "+strconvQuote(defCpPath)+"\n[audit]\ndb = "+strconvQuote(filepath.Join(defMKFile, "sub", "aud.db"))+"\n[secrets]\nmaster_key_file = "+strconvQuote(defMKFile)+"\n"), 0o600)
	if code, _, _ := runCLI("user", "list", "--config", badAudOnlyCfg); code != 1 {
		t.Fatalf("user list bad audit path exit = %d, want 1", code)
	}
	if code, _, _ := runCLI("serve", "--config", badDBCfg); code != 1 {
		t.Fatalf("serve bad db path exit = %d, want 1", code)
	}
	if code, _, _ := runCLI("serve", "--config", badAudOnlyCfg); code != 1 {
		t.Fatalf("serve bad audit path exit = %d, want 1", code)
	}
}

func badFileForMissingPaths() string {
	return filepath.Join("Z:\\does-not-exist-anywhere-ever", "missing.toml")
}

func TestStorageCLISubcommands(t *testing.T) {
	cfgPath, _, mkPath := writeCLITestEnv(t)
	opts := runOptions{clock: clock.NewFake(time.Unix(1700000000, 0)), argon2Override: &cliFastArgon2}
	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := runWithOptions(args, &out, &errBuf, opts)
		return code, out.String(), errBuf.String()
	}

	if code, _, _ := runCLI("storage"); code != 2 {
		t.Fatalf("storage no args = %d, want 2", code)
	}
	if code, _, _ := runCLI("storage", "bogus"); code != 2 {
		t.Fatalf("storage unknown sub = %d, want 2", code)
	}
	if code, outStr, errStr := runCLI("storage", "rescan", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(outStr, "rescanned_files") {
		t.Fatalf("storage rescan = (%d, %q, %q)", code, outStr, errStr)
	}
	if code, outStr, errStr := runCLI("storage", "verify", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(outStr, "verified_files") {
		t.Fatalf("storage verify = (%d, %q, %q)", code, outStr, errStr)
	}
	if code, outStr, errStr := runCLI("storage", "compact", "--config", cfgPath); code != 0 || !strings.Contains(outStr, "storage compact ok") {
		t.Fatalf("storage compact = (%d, %q, %q)", code, outStr, errStr)
	}
	if code, outStr, errStr := runCLI("storage", "rescan", "--config", cfgPath); code != 0 || !strings.Contains(outStr, "storage rescan ok") {
		t.Fatalf("storage rescan text = (%d, %q, %q)", code, outStr, errStr)
	}
	if code, outStr, errStr := runCLI("storage", "verify", "--config", cfgPath); code != 0 || !strings.Contains(outStr, "storage verify ok") {
		t.Fatalf("storage verify text = (%d, %q, %q)", code, outStr, errStr)
	}
	if code, outStr, errStr := runCLI("storage", "compact", "--config", cfgPath, "--flow", "f1", "--json"); code != 0 || !strings.Contains(outStr, "compacted_files") {
		t.Fatalf("storage compact --flow --json = (%d, %q, %q)", code, outStr, errStr)
	}
	if code, _, _ := runCLI("storage", "rescan", "--unknown-flag"); code != 2 {
		t.Fatalf("storage bad flag = %d, want 2", code)
	}
	if code, _, _ := runCLI("storage", "rescan", "--config", badFileForMissingPaths()); code != 1 {
		t.Fatalf("storage missing config = %d, want 1", code)
	}
	if code, _, _ := runCLI("secrets", "rekey", "--unknown-flag"); code != 2 {
		t.Fatalf("secrets bad flag = %d, want 2", code)
	}
	if code, _, _ := runCLI("audit", "verify", "--unknown-flag"); code != 2 {
		t.Fatalf("audit bad flag = %d, want 2", code)
	}
	if code, _, _ := runCLI("backup", "verify", "--unknown-flag"); code != 2 {
		t.Fatalf("backup bad flag = %d, want 2", code)
	}
	if code, _, _ := runCLI("storage", "compact", "--config", filepath.Join(t.TempDir(), "nope.toml")); code != 1 {
		t.Fatalf("storage missing config = %d, want 1", code)
	}
	// Cover OIDC/LDAP init failure branches in runServe without network listeners
	badOIDCCfg := filepath.Join(t.TempDir(), "bad_oidc.toml")
	_ = os.WriteFile(badOIDCCfg, []byte("[server.http]\nallow_plaintext_loopback = true\n[storage]\ndata_dir = "+strconvQuote(filepath.Join(filepath.Dir(cfgPath), "data_o"))+"\n[secrets]\nmaster_key_file = "+strconvQuote(mkPath)+"\n[auth.oidc]\nenabled = true\nissuer = \"https://idp.local\"\nclient_id = \"c\"\nclient_secret_ref = \"secret:missing_oidc\"\n"), 0o600)
	if code, _, _ := runCLI("serve", "--config", badOIDCCfg); code != 1 {
		t.Fatalf("serve missing oidc secret = %d, want 1", code)
	}
	badOIDCNoSec := filepath.Join(t.TempDir(), "bad_oidc_disc.toml")
	_ = os.WriteFile(badOIDCNoSec, []byte("[server.http]\nallow_plaintext_loopback = true\n[storage]\ndata_dir = "+strconvQuote(filepath.Join(filepath.Dir(cfgPath), "data_od"))+"\n[secrets]\nmaster_key_file = "+strconvQuote(mkPath)+"\n[auth.oidc]\nenabled = true\nissuer = \"http://127.0.0.1:0\"\nclient_id = \"c\"\n"), 0o600)
	if code, _, _ := runCLI("serve", "--config", badOIDCNoSec); code != 1 {
		t.Fatalf("serve oidc discovery fail = %d, want 1", code)
	}
	badLDAPCfg := filepath.Join(t.TempDir(), "bad_ldap.toml")
	_ = os.WriteFile(badLDAPCfg, []byte("[server.http]\nallow_plaintext_loopback = true\n[storage]\ndata_dir = "+strconvQuote(filepath.Join(filepath.Dir(cfgPath), "data_l"))+"\n[secrets]\nmaster_key_file = "+strconvQuote(mkPath)+"\n[auth.ldap]\nenabled = true\nurl = \"ldap://bad.local\"\nuser_base_dn = \"dc=x\"\n"), 0o600)
	if code, _, _ := runCLI("serve", "--config", badLDAPCfg); code != 1 {
		t.Fatalf("serve bad ldap tls = %d, want 1", code)
	}
	badLDAPSec := filepath.Join(t.TempDir(), "bad_ldap_sec.toml")
	_ = os.WriteFile(badLDAPSec, []byte("[server.http]\nallow_plaintext_loopback = true\n[storage]\ndata_dir = "+strconvQuote(filepath.Join(filepath.Dir(cfgPath), "data_ls"))+"\n[secrets]\nmaster_key_file = "+strconvQuote(mkPath)+"\n[auth.ldap]\nenabled = true\nurl = \"ldaps://bad.local\"\nuser_base_dn = \"dc=x\"\nbind_dn = \"cn=b\"\nbind_password_ref = \"secret:missing_ldap\"\n"), 0o600)
	if code, _, _ := runCLI("serve", "--config", badLDAPSec); code != 1 {
		t.Fatalf("serve missing ldap bind secret = %d, want 1", code)
	}
	if code, _, _ := runCLI("user", "reset", "--config", cfgPath); code != 1 {
		t.Fatalf("user reset missing args = %d, want 1", code)
	}
	if code, _, _ := runCLI("user", "unlock", "--config", cfgPath); code != 1 {
		t.Fatalf("user unlock missing args = %d, want 1", code)
	}
	if code, _, _ := runCLI("user", "revoke-all", "--config", cfgPath); code != 1 {
		t.Fatalf("user revoke-all missing args = %d, want 1", code)
	}
	// Write a real Parquet archive file and run storage verify & compact over it
	stCfg, err := loadValidatedConfig(cfgPath, opts.lookupEnv, &bytes.Buffer{})
	if err == nil {
		cpDB, dbErr := openControlPlane(context.Background(), stCfg, opts)
		if dbErr == nil {
			idg := ids.NewGenerator(opts.clock, nil)
			cat, cErr := msglog.NewCatalog(cpDB, opts.clock, filepath.Join(stCfg.Storage.DataDir, "parquet"))
			if cErr == nil {
				codec := msglog.NewParquetCodec()
				p, wErr := codec.WriteFile(context.Background(), msglog.Schema{FlowID: "f-cli"}, []msglog.Row{{
					MessageID: 1, NodeSeq: 0, NodeID: "in1", NodeKind: "input", NodeName: "in1",
					TsNs: opts.clock.Now().UnixNano(), CompletedTsNs: opts.clock.Now().UnixNano(),
					Status: "SENT", ServerID: "srv-cli",
				}}, msglog.WriteOptions{DataDir: cat.DataDir(), Clock: opts.clock, IDGen: idg})
				if wErr == nil && p.Commit() == nil {
					_ = cpDB.Submit(context.Background(), sqlite.Unit{
						Flow: "_sys", Prio: sqlite.PrioNormal,
						Fn: func(_ context.Context, tx *sql.Tx) error {
							_, e := tx.Exec(`INSERT OR IGNORE INTO flows(id, name, enabled, definition_json, revision, ui_revision, definition_hash, created_at_ns, updated_at_ns) VALUES('f-cli', 'fcli', 1, '{}', 1, 1, 'h', 1, 1)`)
							return e
						},
					})
					_, _, _ = runCLI("storage", "rescan", "--config", cfgPath)
					if code, outStr, errStr := runCLI("storage", "verify", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(outStr, `"verified_files":1`) {
						t.Fatalf("storage verify 1 file = (%d, %q, %q)", code, outStr, errStr)
					}
					if code, outStr, errStr := runCLI("storage", "compact", "--config", cfgPath); code != 0 || !strings.Contains(outStr, "storage compact ok") {
						t.Fatalf("storage compact all flows = (%d, %q, %q)", code, outStr, errStr)
					}
					if code, outStr, errStr := runCLI("storage", "compact", "--config", cfgPath, "--flow", "f-cli", "--json"); code != 0 || !strings.Contains(outStr, "compacted_files") {
						t.Fatalf("storage compact 1 file = (%d, %q, %q)", code, outStr, errStr)
					}
				}
			}
			_ = cpDB.Close()
		}
	}
	// loadMasterKeyRing env & unsupported provider branches
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	hexKey := hex.EncodeToString(rawKey)
	if kr, err := loadMasterKeyRing(context.Background(), &config.EngineConfig{
		Secrets: config.SecretsConfig{Provider: "env", MasterKeyEnv: "JC_TEST_MK"},
	}, func(k string) (string, bool) {
		return hexKey, k == "JC_TEST_MK"
	}); err != nil || kr == nil {
		t.Fatalf("loadMasterKeyRing env = (%v, %v)", kr, err)
	}
	if _, err := loadMasterKeyRing(context.Background(), &config.EngineConfig{
		Secrets: config.SecretsConfig{Provider: "kms-unknown"},
	}, os.LookupEnv); err == nil {
		t.Fatal("expected unsupported secrets provider err")
	}
	if code, _, _ := runCLI("migrate", "--unknown-flag"); code != 2 {
		t.Fatalf("migrate bad flag = %d, want 2", code)
	}
	if code, _, _ := runCLI("user", "create", "--config", cfgPath, "--username", "badtype", "--type", "robot"); code != 1 {
		t.Fatalf("user create invalid type = %d, want 1", code)
	}
	badOutFile := filepath.Join(t.TempDir(), "existing_file")
	_ = os.WriteFile(badOutFile, []byte("x"), 0o600)
	if code, _, _ := runCLI("backup", "--config", cfgPath, "--out", badOutFile); code != 1 {
		t.Fatalf("backup into file path = %d, want 1", code)
	}
	for _, args := range [][]string{
		{"user", "create", "--unknown-flag"},
		{"user", "list", "--unknown-flag"},
		{"user", "reset", "--unknown-flag"},
		{"user", "unlock", "--unknown-flag"},
		{"user", "revoke-all", "--unknown-flag"},
		{"check", "--config", badFileForMissingPaths()},
		{"backup", "--unknown-flag"},
	} {
		if code, _, _ := runCLI(args...); code != 2 && code != 1 {
			t.Fatalf("CLI %v = %d", args, code)
		}
	}
	if code, _, _ := runCLI("backup", "--config", badFileForMissingPaths(), "--out", filepath.Join(t.TempDir(), "b")); code != 1 {
		t.Fatalf("backup missing cfg = %d, want 1", code)
	}
	if code, _, _ := runCLI("backup", "--config", cfgPath, "--out", filepath.Dir(mkPath)); code != 2 {
		t.Fatalf("backup into master.key custody dir = %d, want 2", code)
	}
	if code, outStr, errStr := runCLI("backup", "--config", cfgPath, "--out", filepath.Join(t.TempDir(), "text_snap")); code != 0 || !strings.Contains(outStr, "backup written to") {
		t.Fatalf("backup text output = (%d, %q, %q)", code, outStr, errStr)
	}
	for _, args := range [][]string{
		{"migrate", "--config", badFileForMissingPaths()},
		{"user", "create", "--config", badFileForMissingPaths(), "--username", "x"},
		{"user", "list", "--config", badFileForMissingPaths()},
		{"user", "reset", "--config", badFileForMissingPaths(), "--username", "x", "--password", "Pass-123456!"},
		{"user", "unlock", "--config", badFileForMissingPaths(), "--username", "x"},
		{"user", "revoke-all", "--config", badFileForMissingPaths(), "--username", "x"},
		{"secrets", "rekey", "--config", badFileForMissingPaths(), "--new-key-env", "K"},
	} {
		if code, _, _ := runCLI(args...); code != 1 {
			t.Fatalf("missing config CLI %v = %d, want 1", args, code)
		}
	}
	// Cover invalid TLS cert path error in runServe + missing secrets key in runSecrets + empty verify error
	badTLSCfg := filepath.Join(t.TempDir(), "bad_tls.toml")
	_ = os.WriteFile(badTLSCfg, []byte("[server.http]\nlisten = \"127.0.0.1:8443\"\ncert_file = \"no-such.crt\"\nkey_file = \"no-such.key\"\n[storage]\ndata_dir = "+strconvQuote(filepath.Join(filepath.Dir(cfgPath), "data_t"))+"\n[secrets]\nmaster_key_file = "+strconvQuote(mkPath)+"\n"), 0o600)
	if code, _, _ := runCLI("serve", "--config", badTLSCfg); code != 1 {
		t.Fatalf("serve missing TLS files = %d, want 1", code)
	}
	badRec := filepath.Join(t.TempDir(), "bad_rekey.toml")
	_ = os.WriteFile(badRec, []byte("[server.http]\nallow_plaintext_loopback = true\n[storage]\ndata_dir = "+strconvQuote(filepath.Join(filepath.Dir(cfgPath), "data_r"))+"\n[secrets]\nmaster_key_file = "+strconvQuote(filepath.Join(t.TempDir(), "missing_mk"))+"\n"), 0o600)
	if code, _, _ := runCLI("secrets", "rekey", "--config", badRec, "--new-key-file", mkPath); code != 1 {
		t.Fatalf("secrets rekey missing current mk = %d, want 1", code)
	}
	// Cover invalid data_dir failing blob store creation in runServe
	fileAsDataDir := filepath.Join(t.TempDir(), "not-a-dir")
	_ = os.WriteFile(fileAsDataDir, []byte("x"), 0o600)
	badDataCfg := filepath.Join(t.TempDir(), "bad_datadir.toml")
	_ = os.WriteFile(badDataCfg, []byte("[server.http]\nlisten = \"127.0.0.1:8443\"\nallow_plaintext_loopback = true\n[storage]\ndata_dir = "+strconvQuote(fileAsDataDir)+"\n[storage.sqlite]\npath = "+strconvQuote(filepath.Join(filepath.Dir(cfgPath), "data_dd.db"))+"\n[secrets]\nmaster_key_file = "+strconvQuote(mkPath)+"\n"), 0o600)
	if code, _, _ := runCLI("serve", "--config", badDataCfg); code != 1 {
		t.Fatalf("serve file-as-datadir = %d, want 1", code)
	}
}

func TestServeRestoresDeployedFlowsAcrossRestart(t *testing.T) {
	cfgPath, _, _ := writeCLITestEnv(t)
	fc := clock.NewFake(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))

	// Create an admin user up front (MFA optional so password login works directly in test).
	var out, errBuf bytes.Buffer
	if code := runWithOptions([]string{
		"user", "create", "--config", cfgPath,
		"--username", "restart-admin",
		"--password", "Restart-Admin-Strong-99!",
		"--role", "admin",
	}, &out, &errBuf, runOptions{clock: fc, argon2Override: &cliFastArgon2}); code != 0 {
		t.Fatalf("user create failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	startServe := func() (*cliMemListener, context.CancelFunc, chan int, *bytes.Buffer) {
		ln := newCLIMemListener()
		srvCtx, cancel := context.WithCancel(context.Background())
		var srvOut, srvErr bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- runWithOptions([]string{"serve", "--config", cfgPath}, &srvOut, &srvErr, runOptions{
				ctx:            srvCtx,
				listener:       ln,
				clock:          fc,
				argon2Override: &cliFastArgon2,
			})
		}()
		// Wait until /readyz responds 200.
		client := ln.httpClient()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			resp, err := client.Get("http://mem/readyz")
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return ln, cancel, done, &srvErr
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		cancel()
		_ = ln.Close()
		t.Fatalf("serve did not become ready: stderr=%s", srvErr.String())
		return nil, nil, nil, nil
	}

	login := func(client *http.Client) (string, string) {
		body := `{"username":"restart-admin","password":"Restart-Admin-Strong-99!"}`
		req, _ := http.NewRequest(http.MethodPost, "http://mem/api/v1/auth/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("login request: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("login status = %d", resp.StatusCode)
		}
		var out struct {
			CSRFToken string `json:"csrf_token"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode login: %v", err)
		}
		var cookies []string
		for _, c := range resp.Cookies() {
			cookies = append(cookies, c.Name+"="+c.Value)
		}
		return strings.Join(cookies, "; "), out.CSRFToken
	}

	doJSON := func(client *http.Client, cookie, csrf, method, url string, payload any) (int, []byte) {
		var rdr *bytes.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, url, rdr)
		req.Header.Set("Cookie", cookie)
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, url, err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.Bytes()
	}

	// Instance 1: create and deploy started + stopped flows, plus one undeployed flow.
	ln1, cancel1, done1, err1 := startServe()
	client1 := ln1.httpClient()
	cookie1, csrf1 := login(client1)

	makeFlowPayload := func(name, initState string) map[string]any {
		return map[string]any{
			"name":    name,
			"enabled": true,
			"spec": map[string]any{
				"initial_state": initState,
				"storage":       map[string]any{"preset": "production"},
				"nodes": []map[string]any{
					{"id": "in1", "kind": "input", "type": "memory"},
					{"id": "out1", "kind": "output", "type": "memory"},
				},
				"edges": []map[string]any{{"from": "in1", "to": "out1"}},
			},
		}
	}

	createFlow := func(name, initState string) string {
		code, body := doJSON(client1, cookie1, csrf1, http.MethodPost, "http://mem/api/v1/flows", makeFlowPayload(name, initState))
		if code != http.StatusCreated {
			t.Fatalf("create flow %s = %d %s", name, code, string(body))
		}
		var out struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out.ID
	}

	idStarted := createFlow("srv-started", "started")
	idStopped := createFlow("srv-stopped", "stopped")
	idUndeployed := createFlow("srv-undeployed", "started")

	for _, fid := range []string{idStarted, idStopped} {
		code, body := doJSON(client1, cookie1, csrf1, http.MethodPost, "http://mem/api/v1/flows/"+fid+"/deploy", nil)
		if code != http.StatusOK {
			t.Fatalf("deploy flow %s = %d %s", fid, code, string(body))
		}
	}

	cancel1()
	if code := <-done1; code != 0 {
		_ = ln1.Close()
		t.Fatalf("instance 1 exit = %d, stderr=%s", code, err1.String())
	}
	_ = ln1.Close()

	// Instance 2: restart against the same config/DB and verify deployments & initial_state autostart.
	ln2, cancel2, done2, err2 := startServe()
	defer func() {
		cancel2()
		code := <-done2
		_ = ln2.Close()
		if code != 0 {
			t.Fatalf("instance 2 exit = %d, stderr=%s", code, err2.String())
		}
	}()
	client2 := ln2.httpClient()
	cookie2, _ := login(client2)

	code, depBody := doJSON(client2, cookie2, "", http.MethodGet, "http://mem/api/v1/flows?deployed=true", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/flows?deployed=true = %d %s", code, string(depBody))
	}
	depStr := string(depBody)
	if !strings.Contains(depStr, idStarted) || !strings.Contains(depStr, idStopped) || strings.Contains(depStr, idUndeployed) {
		t.Fatalf("unexpected deployed flows after restart: %s", depStr)
	}

	code, stBody := doJSON(client2, cookie2, "", http.MethodGet, "http://mem/api/v1/flows/status", nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/flows/status = %d %s", code, string(stBody))
	}
	var stResp struct {
		Items []struct {
			FlowID string `json:"flow_id"`
			State  string `json:"state"`
		} `json:"items"`
	}
	if err := json.Unmarshal(stBody, &stResp); err != nil {
		t.Fatal(err)
	}
	states := make(map[string]string, len(stResp.Items))
	for _, it := range stResp.Items {
		states[it.FlowID] = it.State
	}
	if states[idStarted] != "STARTED" {
		t.Fatalf("idStarted state after restart = %q, want STARTED (all=%+v)", states[idStarted], states)
	}
	if states[idStopped] != "STOPPED" {
		t.Fatalf("idStopped state after restart = %q, want STOPPED (all=%+v)", states[idStopped], states)
	}
	if _, found := states[idUndeployed]; found {
		t.Fatalf("idUndeployed must not be present in deployed statuses after restart: %+v", states)
	}
}
