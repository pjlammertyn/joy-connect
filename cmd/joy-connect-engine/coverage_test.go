// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/auth"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/cluster"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/msglog"
	"github.com/pjlammertyn/joy-connect/internal/ops"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestResolveHelpersAndPostgresDSN(t *testing.T) {
	// resolvedDataDir cluster override
	cfg := &config.EngineConfig{}
	cfg.Storage.DataDir = "/var/data"
	cfg.Cluster.Enabled = true
	cfg.Cluster.SharedDataDir = "  /shared/data  "
	if got := resolvedDataDir(cfg); got != "/shared/data" {
		t.Fatalf("resolvedDataDir = %q, want /shared/data", got)
	}

	// resolvedAuditPath ${data_dir} expansion
	cfg.Audit.DB = "${data_dir}/custom-audit.db"
	if got := resolvedAuditPath(cfg); got != filepath.Clean("/var/data/custom-audit.db") {
		t.Fatalf("resolvedAuditPath = %q", got)
	}
	cfg.Audit.DB = ""
	if got := resolvedAuditPath(cfg); got != filepath.Join("/var/data", "audit.db") {
		t.Fatalf("resolvedAuditPath default = %q", got)
	}

	// resolvedAuditPostgresDSN
	cfg.Storage.Postgres.DSN = "postgres://fallback/db"
	cfg.Audit.DB = "postgres://audit/db"
	if got := resolvedAuditPostgresDSN(cfg); got != "postgres://audit/db" {
		t.Fatalf("resolvedAuditPostgresDSN postgres:// = %q", got)
	}
	cfg.Audit.DB = "postgresql://audit2/db"
	if got := resolvedAuditPostgresDSN(cfg); got != "postgresql://audit2/db" {
		t.Fatalf("resolvedAuditPostgresDSN postgresql:// = %q", got)
	}
	cfg.Audit.DB = "host=db.local dbname=audit"
	if got := resolvedAuditPostgresDSN(cfg); got != "host=db.local dbname=audit" {
		t.Fatalf("resolvedAuditPostgresDSN host= = %q", got)
	}
	cfg.Audit.DB = ""
	if got := resolvedAuditPostgresDSN(cfg); got != "postgres://fallback/db" {
		t.Fatalf("resolvedAuditPostgresDSN fallback = %q", got)
	}

	// deniedLocalVFSPaths with empty master key file and duplicate paths
	cfg.Secrets.MasterKeyFile = ""
	denied := deniedLocalVFSPaths(cfg, "")
	if len(denied) == 0 {
		t.Fatal("expected non-empty deniedLocalVFSPaths")
	}

	// resolvePostgresDSN: DSNFile valid, empty, missing, insecure perms
	tmp := t.TempDir()
	dsnFile := filepath.Join(tmp, "dsn.txt")
	if err := os.WriteFile(dsnFile, []byte("postgres://user:pass@localhost/db\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := resolvePostgresDSN(config.PostgresConfig{DSNFile: dsnFile}, nil); err != nil || got != "postgres://user:pass@localhost/db" {
		t.Fatalf("DSNFile valid: got=%q err=%v", got, err)
	}
	emptyDSN := filepath.Join(tmp, "empty.txt")
	if err := os.WriteFile(emptyDSN, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := resolvePostgresDSN(config.PostgresConfig{DSNFile: emptyDSN}, nil); err == nil {
		t.Fatal("expected error for empty DSNFile")
	}
	if _, err := resolvePostgresDSN(config.PostgresConfig{DSNFile: filepath.Join(tmp, "missing.txt")}, nil); err == nil {
		t.Fatal("expected error for missing DSNFile")
	}
	// DSNEnv set, unset, nil lookup
	env := func(k string) (string, bool) {
		if k == "PG_DSN" {
			return "postgres://env/db", true
		}
		return "", false
	}
	if got, err := resolvePostgresDSN(config.PostgresConfig{DSNEnv: "PG_DSN"}, env); err != nil || got != "postgres://env/db" {
		t.Fatalf("DSNEnv valid: got=%q err=%v", got, err)
	}
	if _, err := resolvePostgresDSN(config.PostgresConfig{DSNEnv: "MISSING_PG_DSN"}, env); err == nil {
		t.Fatal("expected error for unset DSNEnv")
	}
	if _, err := resolvePostgresDSN(config.PostgresConfig{DSNEnv: "JOY_CONNECT_DEFINITELY_UNSET_DSN_ENV"}, nil); err == nil {
		t.Fatal("expected error for unset DSNEnv with nil lookup")
	}
	// Inline DSN
	if got, err := resolvePostgresDSN(config.PostgresConfig{DSN: "postgres://inline/db"}, nil); err != nil || got != "postgres://inline/db" {
		t.Fatalf("inline DSN: got=%q err=%v", got, err)
	}
}

func TestResolveCLIPasswordAndOpenControlPlaneAndAudit(t *testing.T) {
	var stderr bytes.Buffer
	if _, err := resolveCLIPassword("pw", true, &stderr); err == nil {
		t.Fatal("expected error combining --password and --password-stdin")
	}
	if got, err := resolveCLIPassword("secret123", false, &stderr); err != nil || got != "secret123" {
		t.Fatalf("flagVal: got=%q err=%v", got, err)
	}
	if !strings.Contains(stderr.String(), "warning:") {
		t.Fatalf("expected warning on stderr, got %q", stderr.String())
	}

	// Test stdin reading cleanly with redirected os.Stdin.
	origStdin := os.Stdin
	t.Cleanup(func() { os.Stdin = origStdin })

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString("from-stdin-pw\r\n")
	_ = w.Close()
	os.Stdin = r
	got, err := resolveCLIPassword("", true, &stderr)
	_ = r.Close()
	if err != nil || got != "from-stdin-pw" {
		t.Fatalf("stdin pw: got=%q err=%v", got, err)
	}

	r2, w2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w2.WriteString("\r\n")
	_ = w2.Close()
	os.Stdin = r2
	_, err = resolveCLIPassword("", true, &stderr)
	_ = r2.Close()
	if err == nil {
		t.Fatal("expected error for empty stdin password")
	}

	// openControlPlane postgres error branch (missing env var)
	cfg := &config.EngineConfig{}
	cfg.Storage.Backend = sqlite.DialectPostgres
	cfg.Storage.Postgres.DSNEnv = "MISSING_DSN_ENV"
	opts := runOptions{
		clock:     clock.Real(),
		lookupEnv: func(string) (string, bool) { return "", false },
	}
	if _, err := openControlPlane(context.Background(), cfg, opts); err == nil {
		t.Fatal("expected error opening postgres control plane with unset env")
	}
	cfg.Storage.Postgres.DSNEnv = ""
	cfg.Storage.Postgres.DSN = "not-a-valid-dsn://\x00bad"
	if _, err := openControlPlane(context.Background(), cfg, opts); err == nil {
		t.Fatal("expected error opening postgres control plane with invalid DSN")
	}

	// openAuditStore postgres error branch
	cfg.Audit.DB = "not-a-valid-dsn://\x00bad"
	if _, err := openAuditStore(context.Background(), cfg, opts); err == nil {
		t.Fatal("expected error opening postgres audit store with invalid DSN")
	}
}

func TestPrepareConfinedDataDirAndBackupHelpers(t *testing.T) {
	if err := prepareConfinedDataDir("  "); err == nil {
		t.Fatal("expected error for empty dataDir")
	}
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	staleDir := filepath.Join(dataDir, "tmp", "stale-dir")
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := prepareConfinedDataDir(dataDir); err != nil {
		t.Fatalf("prepareConfinedDataDir: %v", err)
	}
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Fatal("expected stale tmp entry to be removed")
	}

	// validateBackupRelPath edge cases
	for _, bad := range []string{"", "  ", "a\x00b", "a\\b", "/abs", "dir/", "c:file", "../esc", "a/../b"} {
		if _, err := validateBackupRelPath(bad); err == nil {
			t.Fatalf("expected error for bad rel path %q", bad)
		}
	}

	// rootMkdirAll invalid segment
	root, err := os.OpenRoot(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := rootMkdirAll(root, "../bad"); err == nil {
		t.Fatal("expected error for invalid dir segment")
	}
	if err := rootMkdirAll(root, "sub/nested"); err != nil {
		t.Fatalf("rootMkdirAll valid: %v", err)
	}

	// loadRaw32Key edge cases
	if _, err := loadRaw32Key("", "", nil); err == nil {
		t.Fatal("expected error when no key file or env provided")
	}
	if _, err := loadRaw32Key("", "UNSET_BACKUP_KEY_VAR", func(string) (string, bool) { return "", false }); err == nil {
		t.Fatal("expected error for unset env var")
	}
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	hexKey := hex.EncodeToString(rawKey)
	got, err := loadRaw32Key("", "BK", func(k string) (string, bool) {
		if k == "BK" {
			return hexKey, true
		}
		return "", false
	})
	if err != nil || len(got) != 32 {
		t.Fatalf("loadRaw32Key hex env: len=%d err=%v", len(got), err)
	}
	if _, err := loadRaw32Key("", "BK", func(string) (string, bool) { return "short", true }); err == nil {
		t.Fatal("expected error for short backup key")
	}
	if _, err := loadRaw32Key(filepath.Join(tmp, "missing.key"), "", nil); err == nil {
		t.Fatal("expected error for missing key file")
	}

	// encrypt/decrypt backup bytes edge cases
	if _, err := encryptBackupBytes([]byte("short"), "f", []byte("hi")); err == nil {
		t.Fatal("expected error encrypting with invalid key length")
	}
	if _, err := decryptBackupBytes(rawKey, "f", []byte("bad")); err == nil {
		t.Fatal("expected error decrypting bad header")
	}
	if _, err := decryptBackupBytes([]byte("short"), "f", []byte(backupEncMagic+strings.Repeat("x", 40))); err == nil {
		t.Fatal("expected error decrypting with invalid key length")
	}
}

func TestRunFlowImportMirthAndRunWithOptionsBranches(t *testing.T) {
	var stdout, stderr bytes.Buffer

	// Unknown/bad flags and missing args
	if code := runWithOptions([]string{"flow", "import-mirth"}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("import-mirth missing --in: code=%d, want 2", code)
	}
	if code := runWithOptions([]string{"flow", "import-mirth", "-bogus"}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("import-mirth bad flag: code=%d, want 2", code)
	}
	if code := runWithOptions([]string{"flow", "import-mirth", "--in", filepath.Join(t.TempDir(), "nope.xml")}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("import-mirth missing file: code=%d, want 1", code)
	}
	badXML := filepath.Join(t.TempDir(), "bad.xml")
	_ = os.WriteFile(badXML, []byte("<not-a-channel/>"), 0o600)
	if code := runWithOptions([]string{"flow", "import-mirth", "--in", badXML}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("import-mirth invalid xml: code=%d, want 1", code)
	}

	// Valid Mirth XML with --out-dir and text summary output (non-JSON).
	goodXML := filepath.Join(t.TempDir(), "chan.xml")
	xmlBody := `<?xml version="1.0" encoding="UTF-8"?>
<channel version="3.12.0">
  <id>ch-1</id>
  <name>Test Mirth</name>
  <enabled>true</enabled>
  <sourceConnector>
    <metaDataId>0</metaDataId>
    <name>sourceConnector</name>
    <transportName>TCP Listener</transportName>
    <properties>
      <listenerConnectorProperties><host>127.0.0.1</host><port>6661</port></listenerConnectorProperties>
    </properties>
  </sourceConnector>
  <destinationConnectors/>
</channel>`
	if err := os.WriteFile(goodXML, []byte(xmlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "out")
	stdout.Reset()
	stderr.Reset()
	if code := runWithOptions([]string{"flow", "import-mirth", "--in", goodXML, "--out-dir", outDir}, &stdout, &stderr, runOptions{}); code != 0 {
		t.Fatalf("import-mirth valid: code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "converted Mirth channel") {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}

	// runCheck / runVersion / runStorage / runFlow / runUser bad flags
	if code := runWithOptions([]string{"check", "-bogus"}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("check bad flag: code=%d", code)
	}
	if code := runWithOptions([]string{"version", "-bogus"}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("version bad flag: code=%d", code)
	}
	if code := runWithOptions([]string{"flow"}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("flow no subcommand: code=%d", code)
	}
	if code := runWithOptions([]string{"flow", "bogus"}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("flow bogus subcommand: code=%d", code)
	}
	if code := runWithOptions([]string{"help"}, &stdout, &stderr, runOptions{}); code != 0 {
		t.Fatalf("help: code=%d", code)
	}
	if code := runWithOptions([]string{"unknown-cmd"}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("unknown cmd: code=%d", code)
	}
	if code := runWithOptions([]string{"serve", "-bogus"}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("serve bad flag: code=%d", code)
	}
	if code := runWithOptions([]string{"serve", "--config", filepath.Join(t.TempDir(), "missing.toml")}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("serve missing config: code=%d", code)
	}

	// runStoragePurgeImpl validation branches
	if code := runStoragePurgeImpl(context.Background(), &config.EngineConfig{}, runOptions{}, nil, nil, nil, "", "1", "r", false, &stdout, &stderr); code != 2 {
		t.Fatalf("purge empty flow: code=%d", code)
	}
	if code := runStoragePurgeImpl(context.Background(), &config.EngineConfig{}, runOptions{}, nil, nil, nil, "f1", "bad-id", "r", false, &stdout, &stderr); code != 2 {
		t.Fatalf("purge bad ids: code=%d", code)
	}
}

func TestBuildServeHTTPHandlerClusterAndErrors(t *testing.T) {
	cfgPath, _, _ := writeCLITestEnv(t)
	cfg, err := config.LoadEngine(cfgPath, os.LookupEnv)
	if err != nil {
		t.Fatalf("LoadEngine: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opts := runOptions{
		ctx:            ctx,
		clock:          clock.Real(),
		argon2Override: &cliFastArgon2,
		lookupEnv:      os.LookupEnv,
	}

	cpDB, audStore, azStore, idg, err := openControlStores(cfg, opts)
	if err != nil {
		t.Fatalf("openControlStores: %v", err)
	}
	defer func() { _ = cpDB.Close() }()
	defer func() { _ = audStore.Close() }()

	roles, err := azStore.ListRoles(ctx)
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	eval, err := authz.NewEvaluator(roles, authz.PolicyConfig{})
	if err != nil {
		t.Fatalf("NewEvaluator: %v", err)
	}
	ring, err := loadMasterKeyRing(ctx, cfg, os.LookupEnv)
	if err != nil {
		t.Fatalf("loadMasterKeyRing: %v", err)
	}
	secStore, err := secrets.NewStore(cpDB, ring, opts.clock, nil)
	if err != nil {
		t.Fatalf("secrets.NewStore: %v", err)
	}
	authSvc, err := auth.NewService(auth.Options{
		DB: cpDB, Authz: azStore, KeyRing: ring, Audit: audStore,
		Config: cfg.Auth, RateLimit: cfg.API.RateLimit,
		Clock: opts.clock, IDGen: idg, Argon2Override: opts.argon2Override,
	})
	if err != nil {
		t.Fatalf("auth.NewService: %v", err)
	}
	approvals, err := ops.NewApprovalStore(cpDB, opts.clock, idg, audStore)
	if err != nil {
		t.Fatalf("NewApprovalStore: %v", err)
	}
	alerts, err := ops.NewAlertStore(cpDB, opts.clock, idg, nil)
	if err != nil {
		t.Fatalf("NewAlertStore: %v", err)
	}

	var stderr bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&stderr, nil))

	// Invalid OTel protocol exercises buildServeHTTPHandler error return.
	badCfg := *cfg
	badCfg.Telemetry.OTel.Enabled = true
	badCfg.Telemetry.OTel.Protocol = "invalid-proto"
	if _, _, err := buildServeHTTPHandler(&badCfg, opts, &stderr, cpDB, audStore, azStore, eval, secStore, authSvc, ring, nil, approvals, alerts, idg, logger); err == nil {
		t.Fatal("expected error for invalid OTel protocol")
	}

	// Enable cluster mode & daily audit anchor on SQLite directly to cover wiring & cleanup.
	cfg.Cluster.Enabled = true
	cfg.Cluster.AdvertiseURL = "http://127.0.0.1:8443"
	cfg.Cluster.EventPollInterval = config.Duration(20 * time.Millisecond)
	cfg.Audit.Anchor.Daily = true
	handler, cleanup, err := buildServeHTTPHandler(cfg, opts, &stderr, cpDB, audStore, azStore, eval, secStore, authSvc, ring, nil, approvals, alerts, idg, logger)
	if err != nil {
		t.Fatalf("buildServeHTTPHandler cluster: %v", err)
	}
	if handler == nil {
		t.Fatal("expected non-nil handler")
	}

	// Publish cluster events from a peer node so StartEventBridge callback runs.
	peer, err := cluster.New(cluster.Options{
		Store:  cpDB,
		NodeID: "peer-cov-node",
		Clock:  opts.clock,
	})
	if err != nil {
		t.Fatalf("peer cluster.New: %v", err)
	}
	// Wait briefly for StartEventBridge goroutine to record baseline afterSeq, then publish events.
	time.Sleep(60 * time.Millisecond)
	if _, err := peer.PublishEventWithMeta(ctx, cluster.ClusterEvent{
		Topic:        "roles",
		EventType:    "roles.reloaded",
		PayloadJSON:  "not-json",
		FlowTagsJSON: `["tag-a"]`,
	}); err != nil {
		t.Fatalf("publish roles.reloaded cluster event: %v", err)
	}
	if _, err := peer.PublishEventWithMeta(ctx, cluster.ClusterEvent{
		Topic:        "runtime",
		EventType:    "flow.updated",
		PayloadJSON:  `{"ok":true}`,
		RequiredPerm: string(authz.PermFlowRead),
		ResourceKind: string(authz.ResourceFlow),
	}); err != nil {
		t.Fatalf("publish flow.updated cluster event: %v", err)
	}
	// Also publish an event with empty RequiredPerm/ResourceKind to exercise defaults.
	if _, err := peer.PublishEventWithMeta(ctx, cluster.ClusterEvent{
		Topic:       "runtime",
		EventType:   "flow.ping",
		PayloadJSON: `{"ping":1}`,
	}); err != nil {
		t.Fatalf("publish flow.ping cluster event: %v", err)
	}
	time.Sleep(200 * time.Millisecond)

	// Cancel context and run cleanup promptly.
	cancel()
	cleanup()

	// Exercise cluster.New with a nil DB returns an error.
	badClusterCfg := *cfg
	badClusterCfg.Cluster.Enabled = true
	badOpts := opts
	badOpts.ctx = context.Background()
	if _, _, err := buildServeHTTPHandler(&badClusterCfg, badOpts, &stderr, nil, audStore, azStore, eval, secStore, authSvc, ring, nil, approvals, alerts, idg, logger); err == nil {
		t.Fatal("expected error for nil control-plane DB")
	}

	// Exercise additional CLI flag/usage error branches for flow/backup/storage/user.
	var stdout bytes.Buffer
	for _, argv := range [][]string{
		{"flow", "list", "-bogus"},
		{"flow", "list", "--config", filepath.Join(t.TempDir(), "missing.toml")},
		{"flow", "export", "-bogus"},
		{"flow", "export", "--config", filepath.Join(t.TempDir(), "missing.toml")},
		{"flow", "import", "-bogus"},
		{"storage", "verify", "-bogus"},
		{"storage", "purge", "-bogus"},
		{"storage", "reindex", "-bogus"},
		{"backup", "verify", "-bogus"},
		{"backup", "verify"},
		{"backup", "complete", "-bogus"},
		{"user", "create", "-bogus"},
		{"user", "reset-password", "-bogus"},
		{"user", "unlock", "-bogus"},
		{"user", "revoke-sessions", "-bogus"},
	} {
		if code := runWithOptions(argv, &stdout, &stderr, runOptions{}); code == 0 {
			t.Fatalf("expected non-zero exit for %v", argv)
		}
	}
	// openControlStores/openUserTooling error branch via invalid postgres config.
	pgCfg := &config.EngineConfig{}
	pgCfg.Storage.Backend = sqlite.DialectPostgres
	pgCfg.Storage.Postgres.DSNEnv = "MISSING_DSN_ENV"
	if _, _, _, _, err := openControlStores(pgCfg, runOptions{clock: clock.Real(), lookupEnv: func(string) (string, bool) { return "", false }}); err == nil {
		t.Fatal("expected openControlStores error")
	}
	if _, _, _, _, err := openUserTooling(pgCfg, runOptions{clock: clock.Real(), lookupEnv: func(string) (string, bool) { return "", false }}); err == nil {
		t.Fatal("expected openUserTooling error")
	}
}

func TestAdditionalCLIBranchCoverage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	tmp := t.TempDir()

	// runBackupVerify error branches
	if code := runBackupVerify([]string{"--in", filepath.Join(tmp, "nope")}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup verify missing dir: code=%d", code)
	}
	emptyDir := filepath.Join(tmp, "empty")
	_ = os.MkdirAll(emptyDir, 0o700)
	if code := runBackupVerify([]string{"--in", emptyDir}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup verify missing manifest: code=%d", code)
	}

	writeMan := func(dir string, m any) {
		t.Helper()
		_ = os.MkdirAll(dir, 0o700)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	badJSONDir := filepath.Join(tmp, "badjson")
	_ = os.MkdirAll(badJSONDir, 0o700)
	_ = os.WriteFile(filepath.Join(badJSONDir, "manifest.json"), []byte("{bad"), 0o600)
	if code := runBackupVerify([]string{"--in", badJSONDir}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup verify bad json: code=%d", code)
	}

	keyCustodyDir := filepath.Join(tmp, "custody")
	writeMan(keyCustodyDir, backupManifest{MasterKeyExcluded: false})
	if code := runBackupVerify([]string{"--in", keyCustodyDir}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup verify master_key_excluded=false: code=%d", code)
	}

	encNoKeyDir := filepath.Join(tmp, "encnokey")
	writeMan(encNoKeyDir, backupManifest{MasterKeyExcluded: true, Encrypted: true})
	if code := runBackupVerify([]string{"--in", encNoKeyDir}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup verify encrypted without key: code=%d", code)
	}

	missingFileDir := filepath.Join(tmp, "missfile")
	writeMan(missingFileDir, backupManifest{
		MasterKeyExcluded: true,
		Files:             []backupFileEntry{{Name: "a.db", SizeBytes: 1, SHA256: "00"}},
	})
	if code := runBackupVerify([]string{"--in", missingFileDir}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup verify missing file: code=%d", code)
	}

	mismatchDir := filepath.Join(tmp, "mismatch")
	writeMan(mismatchDir, backupManifest{
		MasterKeyExcluded: true,
		Files:             []backupFileEntry{{Name: "a.db", SizeBytes: 5, SHA256: "deadbeef"}},
	})
	_ = os.WriteFile(filepath.Join(mismatchDir, "a.db"), []byte("hello"), 0o600)
	if code := runBackupVerify([]string{"--in", mismatchDir}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup verify checksum mismatch: code=%d", code)
	}

	badDecryptDir := filepath.Join(tmp, "baddec")
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	wrongKey := make([]byte, 32)
	_, _ = rand.Read(wrongKey)
	ct, err := encryptBackupBytes(rawKey, "a.db", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(badDecryptDir, 0o700)
	_ = os.WriteFile(filepath.Join(badDecryptDir, "a.db.enc"), ct, 0o600)
	root, err := os.OpenRoot(badDecryptDir)
	if err != nil {
		t.Fatal(err)
	}
	ent, err := hashFileEntryRoot(root, "a.db.enc", "a.db.enc")
	_ = root.Close()
	if err != nil {
		t.Fatal(err)
	}
	ent.Encrypted = true
	writeMan(badDecryptDir, backupManifest{
		MasterKeyExcluded: true,
		Encrypted:         true,
		Files:             []backupFileEntry{ent},
	})
	if code := runBackupVerify([]string{"--in", badDecryptDir, "--backup-key-env", "BK"}, &stdout, &stderr, runOptions{
		lookupEnv: func(k string) (string, bool) {
			if k == "BK" {
				return hex.EncodeToString(wrongKey), true
			}
			return "", false
		},
	}); code != 1 {
		t.Fatalf("backup verify wrong decrypt key: code=%d", code)
	}

	// runBackupVerify decrypt-to happy path with valid key (including nested subdir path)
	nestedDir := filepath.Join(tmp, "nested-enc")
	_ = os.MkdirAll(filepath.Join(nestedDir, "sub"), 0o700)
	ctNested, err := encryptBackupBytes(rawKey, "sub/b.db", []byte("nested-secret"))
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(nestedDir, "sub", "b.db.enc"), ctNested, 0o600)
	nRoot, err := os.OpenRoot(nestedDir)
	if err != nil {
		t.Fatal(err)
	}
	nEnt, err := hashFileEntryRoot(nRoot, "sub/b.db.enc", "sub/b.db.enc")
	_ = nRoot.Close()
	if err != nil {
		t.Fatal(err)
	}
	nEnt.Encrypted = true
	writeMan(nestedDir, backupManifest{
		MasterKeyExcluded: true,
		Encrypted:         true,
		Files:             []backupFileEntry{nEnt},
	})
	decOut := filepath.Join(tmp, "dec-out")
	if code := runBackupVerify([]string{"--in", nestedDir, "--backup-key-env", "BK", "--decrypt-to", decOut}, &stdout, &stderr, runOptions{
		lookupEnv: func(k string) (string, bool) {
			if k == "BK" {
				return hex.EncodeToString(rawKey), true
			}
			return "", false
		},
	}); code != 0 {
		t.Fatalf("backup verify decrypt-to nested valid: code=%d stderr=%s", code, stderr.String())
	}
	// decrypt-to pointing at a regular file fails MkdirAll
	decFile := filepath.Join(tmp, "not-a-dir")
	_ = os.WriteFile(decFile, []byte("x"), 0o600)
	if code := runBackupVerify([]string{"--in", nestedDir, "--backup-key-env", "BK", "--decrypt-to", decFile}, &stdout, &stderr, runOptions{
		lookupEnv: func(k string) (string, bool) {
			if k == "BK" {
				return hex.EncodeToString(rawKey), true
			}
			return "", false
		},
	}); code != 1 {
		t.Fatalf("backup verify decrypt-to regular file: code=%d", code)
	}
	// backup --out equal to master key dir fails
	cfgPath3, _, mkFile3 := writeCLITestEnv(t)
	if code := runWithOptions([]string{"backup", "--out", filepath.Dir(mkFile3), "--config", cfgPath3}, &stdout, &stderr, runOptions{}); code == 0 {
		t.Fatal("expected backup out==masterKeyDir to fail")
	}
	// backup --encrypt with missing key file fails
	if code := runWithOptions([]string{"backup", "--out", filepath.Join(tmp, "b-misskey"), "--config", cfgPath3, "--encrypt", "--backup-key-file", filepath.Join(tmp, "no.key")}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup encrypt missing key file: code=%d", code)
	}
	// backup --out pointing at a regular file fails MkdirAll / OpenRoot
	if code := runWithOptions([]string{"backup", "--out", decFile, "--config", cfgPath3}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup out is regular file: code=%d", code)
	}
	// backup --in verify with --json flag and clean non-encrypted backup
	if code := runBackupVerify([]string{"--in", nestedDir, "--backup-key-env", "BK", "--json"}, &stdout, &stderr, runOptions{
		lookupEnv: func(k string) (string, bool) {
			if k == "BK" {
				return hex.EncodeToString(rawKey), true
			}
			return "", false
		},
	}); code != 0 {
		t.Fatalf("backup verify json: code=%d stderr=%s", code, stderr.String())
	}
	// loadRaw32Key with raw 32-byte env value and 0600 key file containing raw 32 bytes
	if got, err := loadRaw32Key("", "BK_RAW", func(k string) (string, bool) {
		if k == "BK_RAW" {
			return string(rawKey), true
		}
		return "", false
	}); err != nil || len(got) != 32 {
		t.Fatalf("loadRaw32Key raw env: len=%d err=%v", len(got), err)
	}
	rawKeyFile := filepath.Join(tmp, "raw32.key")
	_ = os.WriteFile(rawKeyFile, rawKey, 0o600)
	if got, err := loadRaw32Key(rawKeyFile, "", nil); err != nil || len(got) != 32 {
		t.Fatalf("loadRaw32Key raw file: len=%d err=%v", len(got), err)
	}
	// runCheck with invalid config file
	if code := runWithOptions([]string{"check", "--config", filepath.Join(tmp, "missing.toml")}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("check missing config: code=%d", code)
	}
	// runBackupVerify with master.key present inside backup dir
	mkInsideDir := filepath.Join(tmp, "mkinside")
	writeMan(mkInsideDir, backupManifest{MasterKeyExcluded: true})
	_ = os.WriteFile(filepath.Join(mkInsideDir, "master.key"), rawKey, 0o600)
	if code := runBackupVerify([]string{"--in", mkInsideDir}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup verify with master.key inside dir: code=%d", code)
	}
	// runBackupVerify with regular file missing encryption key check via non-regular entry (directory)
	dirEntDir := filepath.Join(tmp, "dirent")
	writeMan(dirEntDir, backupManifest{
		MasterKeyExcluded: true,
		Files:             []backupFileEntry{{Name: "subdir", SizeBytes: 0, SHA256: ""}},
	})
	_ = os.MkdirAll(filepath.Join(dirEntDir, "subdir"), 0o700)
	if code := runBackupVerify([]string{"--in", dirEntDir}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup verify directory entry: code=%d", code)
	}

	// runBackupVerify manifest referencing master.key directly
	mkRefDir := filepath.Join(tmp, "mkref")
	writeMan(mkRefDir, backupManifest{
		MasterKeyExcluded: true,
		Files:             []backupFileEntry{{Name: "sub/master.key", SizeBytes: 1, SHA256: "00"}},
	})
	if code := runBackupVerify([]string{"--in", mkRefDir}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup verify manifest ref master.key: code=%d", code)
	}

	// runBackupVerify with dir instead of regular manifest.json
	dirManDir := filepath.Join(tmp, "dirman")
	_ = os.MkdirAll(filepath.Join(dirManDir, "manifest.json"), 0o700)
	if code := runBackupVerify([]string{"--in", dirManDir}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup verify dir manifest: code=%d", code)
	}

	// runBackupComplete missing --out / bad config / output dir equal to data_dir
	if code := runWithOptions([]string{"backup", "-bogus"}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("backup bad flag: code=%d", code)
	}
	if code := runWithOptions([]string{"backup"}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("backup missing --out: code=%d", code)
	}
	if code := runWithOptions([]string{"backup", "--out", filepath.Join(tmp, "bout"), "--config", filepath.Join(tmp, "missing.toml")}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("backup missing config: code=%d", code)
	}
	cfgPath2, dataDir2, _ := writeCLITestEnv(t)
	if code := runWithOptions([]string{"backup", "--out", dataDir2, "--config", cfgPath2}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("backup out==dataDir: code=%d", code)
	}
	if code := runWithOptions([]string{"backup", "--out", filepath.Join(tmp, "bout2"), "--config", cfgPath2, "--encrypt"}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("backup encrypt missing key: code=%d", code)
	}

	// runFlowImport / runFlowExport missing required args
	for _, argv := range [][]string{
		{"flow", "import"},
		{"flow", "import", "--in", filepath.Join(tmp, "missing.yaml"), "--config", filepath.Join(tmp, "missing.toml")},
		{"flow", "import", "--file", filepath.Join(tmp, "missing.yaml"), "--config", filepath.Join(tmp, "missing.toml")},
		{"flow", "export"},
		{"flow", "export", "--out", filepath.Join(tmp, "exp.yaml"), "--config", filepath.Join(tmp, "missing.toml")},
	} {
		if code := runWithOptions(argv, &stdout, &stderr, runOptions{}); code == 0 {
			t.Fatalf("expected non-zero exit for %v", argv)
		}
	}

	// runStorage missing/unknown subcommand and missing config
	if code := runWithOptions([]string{"storage"}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("storage no sub: code=%d", code)
	}
	if code := runWithOptions([]string{"storage", "nope"}, &stdout, &stderr, runOptions{}); code != 2 {
		t.Fatalf("storage unknown sub: code=%d", code)
	}
	if code := runWithOptions([]string{"storage", "compact", "--config", filepath.Join(tmp, "missing.toml")}, &stdout, &stderr, runOptions{}); code != 1 {
		t.Fatalf("storage compact missing config: code=%d", code)
	}

	// runUser / runSecrets missing required args
	for _, argv := range [][]string{
		{"user"},
		{"user", "nope"},
		{"user", "create"},
		{"user", "reset-password"},
		{"user", "unlock"},
		{"user", "revoke-sessions"},
		{"secrets"},
		{"secrets", "nope"},
		{"secrets", "set"},
		{"secrets", "delete"},
		{"secrets", "list", "-bogus"},
		{"secrets", "rotate-master-key", "-bogus"},
	} {
		if code := runWithOptions(argv, &stdout, &stderr, runOptions{}); code == 0 {
			t.Fatalf("expected non-zero exit for %v", argv)
		}
	}

	// runServe with bad master key file and bad logging level
	cfgPath, _, mkFile := writeCLITestEnv(t)
	_ = os.Remove(mkFile)
	if code := runWithOptions([]string{"serve", "--config", cfgPath}, &stdout, &stderr, runOptions{
		clock:          clock.Real(),
		argon2Override: &cliFastArgon2,
	}); code != 1 {
		t.Fatalf("serve missing master key: code=%d", code)
	}
	_ = os.WriteFile(mkFile, rawKey, 0o600)
	rawCfg, _ := os.ReadFile(cfgPath)
	badLogCfg := filepath.Join(tmp, "badlog.toml")
	_ = os.WriteFile(badLogCfg, append(rawCfg, []byte("\n[logging]\nlevel = \"not-a-level\"\n")...), 0o600)
	if code := runWithOptions([]string{"serve", "--config", badLogCfg}, &stdout, &stderr, runOptions{
		clock:          clock.Real(),
		argon2Override: &cliFastArgon2,
	}); code != 1 {
		t.Fatalf("serve bad log level: code=%d", code)
	}
}

func TestFinalCMDCoverageBoost(t *testing.T) {
	var stdout, stderr bytes.Buffer
	tmp := t.TempDir()
	cfgPath, _, mkFile := writeCLITestEnv(t)
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	opts := runOptions{
		clock:          clock.Real(),
		argon2Override: &cliFastArgon2,
		lookupEnv:      os.LookupEnv,
	}

	// runServe LDAP enabled with missing bind password secret ref
	ldapCfg := filepath.Join(tmp, "ldap.toml")
	_ = os.WriteFile(ldapCfg, append(rawCfg, []byte("\n[auth.ldap]\nenabled = true\nurl = \"ldaps://ldap.local:636\"\nbase_dn = \"dc=example,dc=com\"\nbind_dn = \"cn=admin,dc=example,dc=com\"\nbind_password_ref = \"missing_ldap_pw\"\n")...), 0o600)
	_ = runWithOptions([]string{"serve", "--config", ldapCfg}, &stdout, &stderr, opts)

	// runServe OIDC enabled with missing client secret ref
	oidcCfg := filepath.Join(tmp, "oidc.toml")
	_ = os.WriteFile(oidcCfg, append(rawCfg, []byte("\n[auth.oidc]\nenabled = true\nissuer_url = \"https://idp.example.com\"\nclient_id = \"jc\"\nclient_secret_ref = \"missing_oidc_sec\"\n")...), 0o600)
	_ = runWithOptions([]string{"serve", "--config", oidcCfg}, &stdout, &stderr, opts)

	// runMigrate invalid config
	if code := runWithOptions([]string{"migrate", "--config", filepath.Join(tmp, "missing.toml")}, &stdout, &stderr, opts); code != 1 {
		t.Fatalf("migrate missing config: code=%d", code)
	}

	// runUser subcommands error paths with real names
	for _, argv := range [][]string{
		{"user", "list", "-bogus"},
		{"user", "list", "--config", filepath.Join(tmp, "missing.toml")},
		{"user", "reset", "-bogus"},
		{"user", "reset", "--username", "x", "--password", "a", "--password-stdin"},
		{"user", "reset", "--username", "x", "--config", filepath.Join(tmp, "missing.toml")},
		{"user", "reset", "--username", "nobody", "--password", "Str0ng!Pass1234", "--config", cfgPath},
		{"user", "unlock", "--username", "nobody", "--config", cfgPath},
		{"user", "revoke-all", "-bogus"},
		{"user", "revoke-all", "--username", "nobody", "--config", cfgPath},
	} {
		if code := runWithOptions(argv, &stdout, &stderr, opts); code == 0 {
			t.Fatalf("expected non-zero exit for %v", argv)
		}
	}

	// runSecrets error paths
	for _, argv := range [][]string{
		{"secrets", "set", "--config", filepath.Join(tmp, "missing.toml"), "--name", "k", "--value", "v"},
		{"secrets", "delete", "--config", filepath.Join(tmp, "missing.toml"), "--name", "k"},
		{"secrets", "list", "--config", filepath.Join(tmp, "missing.toml")},
		{"secrets", "rotate", "--config", filepath.Join(tmp, "missing.toml")},
	} {
		if code := runWithOptions(argv, &stdout, &stderr, opts); code == 0 {
			t.Fatalf("expected non-zero exit for %v", argv)
		}
	}

	// runFlow list / export / import against valid config with no matching flow/file
	if code := runWithOptions([]string{"flow", "list", "--config", cfgPath, "--json"}, &stdout, &stderr, opts); code != 0 {
		t.Fatalf("flow list json: code=%d stderr=%s", code, stderr.String())
	}
	if code := runWithOptions([]string{"flow", "list", "--config", cfgPath}, &stdout, &stderr, opts); code != 0 {
		t.Fatalf("flow list text: code=%d stderr=%s", code, stderr.String())
	}
	if code := runWithOptions([]string{"flow", "export", "--config", cfgPath, "--flow", "no-such-flow"}, &stdout, &stderr, opts); code == 0 {
		t.Fatal("expected non-zero exit exporting missing flow")
	}
	if code := runWithOptions([]string{"flow", "import", "--config", cfgPath, "--file", filepath.Join(tmp, "missing.yaml")}, &stdout, &stderr, opts); code == 0 {
		t.Fatal("expected non-zero exit importing missing file")
	}

	// runStorage compact / rescan / verify against valid config
	if code := runWithOptions([]string{"storage", "compact", "--config", cfgPath}, &stdout, &stderr, opts); code != 0 {
		t.Fatalf("storage compact empty: code=%d stderr=%s", code, stderr.String())
	}
	if code := runWithOptions([]string{"storage", "compact", "--config", cfgPath, "--json"}, &stdout, &stderr, opts); code != 0 {
		t.Fatalf("storage compact json: code=%d stderr=%s", code, stderr.String())
	}
	if code := runWithOptions([]string{"storage", "rescan", "--config", cfgPath, "--json"}, &stdout, &stderr, opts); code != 0 {
		t.Fatalf("storage rescan json: code=%d stderr=%s", code, stderr.String())
	}
	if code := runWithOptions([]string{"storage", "verify", "--config", cfgPath, "--json"}, &stdout, &stderr, opts); code != 0 {
		t.Fatalf("storage verify json: code=%d stderr=%s", code, stderr.String())
	}

	// runStorage with missing master key file
	_ = os.Remove(mkFile)
	if code := runWithOptions([]string{"storage", "compact", "--config", cfgPath}, &stdout, &stderr, opts); code != 1 {
		t.Fatalf("storage compact missing master key: code=%d", code)
	}
}

func TestFlowInstallDemosCLI(t *testing.T) {
	cfgPath, _, _ := writeCLITestEnv(t)
	fc := clock.NewFake(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	opts := runOptions{
		ctx:            context.Background(),
		clock:          fc,
		argon2Override: &cliFastArgon2,
		lookupEnv:      func(string) (string, bool) { return "", false },
	}
	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := runWithOptions(args, &out, &errBuf, opts)
		return code, out.String(), errBuf.String()
	}

	if code, _, _ := runCLI("flow", "install-demos", "-bogus"); code != 2 {
		t.Fatalf("bad flag: code=%d, want 2", code)
	}
	if code, _, _ := runCLI("flow", "install-demos", "--config", "/no/such/config.toml"); code != 1 {
		t.Fatalf("missing config: code=%d, want 1", code)
	}

	// Fresh install with --json
	code, outStr, errStr := runCLI("flow", "install-demos", "--config", cfgPath, "--json")
	if code != 0 {
		t.Fatalf("install-demos json failed: code=%d err=%s", code, errStr)
	}
	var installed []flows.Flow
	if err := json.Unmarshal([]byte(outStr), &installed); err != nil || len(installed) == 0 {
		t.Fatalf("unexpected json output: len=%d err=%v out=%q", len(installed), err, outStr)
	}

	// Second run updates existing demo flows, text output
	code, outStr, errStr = runCLI("flow", "install-demos", "--config", cfgPath)
	if code != 0 || !strings.Contains(outStr, "rev=") {
		t.Fatalf("install-demos update failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
}

func TestRunBackgroundMsglogLoop(t *testing.T) {
	cfgPath, dataDir, _ := writeCLITestEnv(t)
	cfg, err := config.LoadEngine(cfgPath, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("LoadEngine: %v", err)
	}
	fc := clock.Real()
	opts := runOptions{
		ctx:            context.Background(),
		clock:          fc,
		argon2Override: &cliFastArgon2,
		lookupEnv:      func(string) (string, bool) { return "", false },
	}
	cpDB, audStore, _, idg, err := openControlStores(cfg, opts)
	if err != nil {
		t.Fatalf("openControlStores: %v", err)
	}
	defer func() {
		_ = audStore.Close()
		_ = cpDB.Close()
	}()

	flowStore, err := flows.NewStore(cpDB, fc, idg, nil)
	if err != nil {
		t.Fatalf("flows.NewStore: %v", err)
	}
	fl, err := flowStore.Create(context.Background(), flows.CreateInput{
		Name:    "bg-loop-flow",
		Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in1", Kind: flows.NodeInput, Type: "mllp"},
				{ID: "out1", Kind: flows.NodeOutput, Type: "mllp"},
			},
			Edges: []flows.Edge{{From: "in1", To: "out1"}},
		},
		ActorID: "test",
	})
	if err != nil {
		t.Fatalf("flowStore.Create: %v", err)
	}

	liveStore, err := livestore.New(cpDB, fc, idg)
	if err != nil {
		t.Fatalf("livestore.New: %v", err)
	}
	oldTs := time.Now().Add(-10 * time.Minute).UTC().UnixNano()
	msgID, err := liveStore.NextMessageID(context.Background(), fl.ID)
	if err != nil {
		t.Fatalf("NextMessageID: %v", err)
	}
	if err := liveStore.RecordReceiptT1(context.Background(), livestore.ReceiptInput{
		FlowID:       fl.ID,
		MessageID:    msgID,
		SourceNodeID: "in1",
		ReceivedAtNs: oldTs,
		MessageType:  "ADT^A01",
		InboundType:  "hl7v2",
		RawPayload:   []byte("MSH|^~\\&|A|B|C|D|20261213||ADT^A01|1|P|2.5\r"),
		Preset:       flows.PresetProduction,
	}); err != nil {
		t.Fatalf("RecordReceiptT1: %v", err)
	}
	if err := liveStore.CommitFanoutT2(context.Background(), livestore.FanoutInput{
		FlowID:      fl.ID,
		MessageID:   msgID,
		MessageType: "ADT^A01",
		Preset:      flows.PresetProduction,
		Source:      livestore.NodeOutcome{NodeID: "in1", NodeKind: "input", NodeSeq: 0, Status: livestore.StatusTransformed},
		Children:    []livestore.NodeOutcome{{NodeID: "out1", NodeKind: "output", NodeSeq: 1, Status: livestore.StatusSent}},
	}); err != nil {
		t.Fatalf("CommitFanoutT2: %v", err)
	}

	cat, err := msglog.NewCatalog(cpDB, fc, filepath.Join(dataDir, "parquet"))
	if err != nil {
		t.Fatalf("msglog.NewCatalog: %v", err)
	}
	codec := msglog.NewParquetCodec()
	flusher, err := msglog.NewFlusher(cpDB, cat, codec, fc, idg)
	if err != nil {
		t.Fatalf("msglog.NewFlusher: %v", err)
	}
	compactor, err := msglog.NewCompactor(cat, codec, codec, fc, idg)
	if err != nil {
		t.Fatalf("msglog.NewCompactor: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	ctx, cancel := context.WithTimeout(context.Background(), 2300*time.Millisecond)
	defer cancel()
	runBackgroundMsglogLoop(
		ctx,
		cpDB,
		flowStore,
		cat,
		flusher,
		compactor,
		"srv-test",
		100*time.Millisecond,
		time.Hour,
		true,
		1024*1024,
		nil,
		logger,
	)
	if !strings.Contains(logBuf.String(), "flushed messages to parquet") {
		t.Fatalf("expected flush log line, got:\n%s", logBuf.String())
	}

	// Cancelled context returns immediately without waiting for startup timer.
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	runBackgroundMsglogLoop(cCtx, cpDB, flowStore, cat, flusher, compactor, "srv-test", time.Second, time.Hour, false, 0, nil, logger)
}

func TestCLISubcommandMargin(t *testing.T) {
	cfgPath, _, _ := writeCLITestEnv(t)
	fc := clock.NewFake(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	opts := runOptions{
		ctx:            context.Background(),
		clock:          fc,
		argon2Override: &cliFastArgon2,
		lookupEnv:      func(string) (string, bool) { return "", false },
	}
	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := runWithOptions(args, &out, &errBuf, opts)
		return code, out.String(), errBuf.String()
	}

	// Install demos first so flow list and flow export exercise non-empty loops.
	if code, _, errStr := runCLI("flow", "install-demos", "--config", cfgPath); code != 0 {
		t.Fatalf("install-demos: code=%d err=%s", code, errStr)
	}
	if code, outStr, errStr := runCLI("flow", "list", "--config", cfgPath); code != 0 || !strings.Contains(outStr, "enabled=") {
		t.Fatalf("flow list text: code=%d out=%q err=%q", code, outStr, errStr)
	}
	if code, outStr, errStr := runCLI("flow", "list", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(outStr, `"name"`) {
		t.Fatalf("flow list json: code=%d out=%q err=%q", code, outStr, errStr)
	}
	if code, _, _ := runCLI("flow", "list", "-bogus"); code != 2 {
		t.Fatalf("flow list bad flag: code=%d", code)
	}
	if code, _, _ := runCLI("flow", "list", "--config", "/no/such/config.toml"); code != 1 {
		t.Fatalf("flow list missing config: code=%d", code)
	}
	if code, _, _ := runCLI("flow", "export", "-bogus"); code != 2 {
		t.Fatalf("flow export bad flag: code=%d", code)
	}
	if code, _, _ := runCLI("flow", "export", "--config", "/no/such/config.toml", "--flow", "x"); code != 1 {
		t.Fatalf("flow export missing config: code=%d", code)
	}

	// Export first installed demo flow.
	_, listJSON, _ := runCLI("flow", "list", "--config", cfgPath, "--json")
	var fls []flows.Flow
	if err := json.Unmarshal([]byte(listJSON), &fls); err != nil || len(fls) == 0 {
		t.Fatalf("unmarshal flows: len=%d err=%v", len(fls), err)
	}
	outYAML := filepath.Join(t.TempDir(), "exported.yaml")
	if code, _, errStr := runCLI("flow", "export", "--config", cfgPath, "--flow", fls[0].ID, "--out", outYAML); code != 0 {
		t.Fatalf("flow export --out: code=%d err=%s", code, errStr)
	}

	// Bad flags / unknown subcommands across CLI groups.
	for _, argv := range [][]string{
		{},
		{"user"},
		{"user", "bogus"},
		{"user", "create", "-bogus"},
		{"user", "unlock", "-bogus"},
		{"secrets"},
		{"secrets", "bogus"},
		{"secrets", "set", "-bogus"},
		{"secrets", "delete", "-bogus"},
		{"secrets", "list", "-bogus"},
		{"secrets", "rotate", "-bogus"},
		{"audit"},
		{"audit", "bogus"},
		{"audit", "verify", "-bogus"},
		{"audit", "export", "-bogus"},
		{"storage"},
		{"storage", "bogus"},
		{"storage", "compact", "-bogus"},
		{"storage", "rescan", "-bogus"},
		{"storage", "verify", "-bogus"},
		{"storage", "purge", "-bogus"},
		{"storage", "reindex", "-bogus"},
		{"backup"},
		{"backup", "bogus"},
		{"completion", "invalid-shell"},
	} {
		if code, _, _ := runCLI(argv...); code != 2 {
			t.Fatalf("expected exit 2 for %v, got %d", argv, code)
		}
	}

	// Shell completions
	for _, sh := range []string{"bash", "zsh", "powershell"} {
		if code, outStr, errStr := runCLI("completion", sh); code != 0 || strings.TrimSpace(outStr) == "" {
			t.Fatalf("completion %s: code=%d err=%q", sh, code, errStr)
		}
	}
}

func TestRunServeGracefulShutdown(t *testing.T) {
	cfgPath, _, _ := writeCLITestEnv(t)
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	clusterCfg := filepath.Join(t.TempDir(), "cluster.toml")
	extra := "\n[audit.anchor]\ndaily = true\n"
	if err := os.WriteFile(clusterCfg, append(rawCfg, []byte(extra)...), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pr, pw := io.Pipe()
	go func() {
		defer func() { _ = pr.Close() }()
		buf := make([]byte, 4096)
		var seen strings.Builder
		for {
			n, rErr := pr.Read(buf)
			if n > 0 && ctx.Err() == nil {
				seen.Write(buf[:n])
				if strings.Contains(seen.String(), "listening on") {
					cancel()
				}
			}
			if rErr != nil {
				return
			}
		}
	}()
	var stderr bytes.Buffer
	code := runWithOptions([]string{"serve", "--config", clusterCfg}, pw, &stderr, runOptions{
		ctx:            ctx,
		clock:          clock.Real(),
		argon2Override: &cliFastArgon2,
		lookupEnv:      func(string) (string, bool) { return "", false },
		listener:       ln,
	})
	_ = pw.Close()
	if code != 0 {
		t.Fatalf("runServe graceful shutdown: code=%d stderr=%s", code, stderr.String())
	}
}

func TestCLIAdditionalErrorPaths(t *testing.T) {
	tmp := t.TempDir()
	missing := filepath.Join(tmp, "missing.toml")
	opts := runOptions{
		ctx:            context.Background(),
		clock:          clock.Real(),
		argon2Override: &cliFastArgon2,
		lookupEnv:      func(string) (string, bool) { return "", false },
	}
	for _, argv := range [][]string{
		{"user", "create", "--config", missing, "--username", "alice", "--password", "Str0ng!Pass1234"},
		{"user", "unlock", "--config", missing, "--username", "alice"},
		{"user", "revoke-all", "--config", missing, "--username", "alice"},
		{"audit", "verify", "--config", missing},
		{"audit", "export", "--config", missing},
		{"storage", "compact", "--config", missing},
		{"storage", "rescan", "--config", missing},
		{"storage", "verify", "--config", missing},
		{"storage", "purge", "--config", missing, "--flow", "f1", "--ids", "1"},
		{"storage", "reindex", "--config", missing, "--flow", "f1"},
		{"flow", "import", "--config", missing, "--file", filepath.Join(tmp, "x.yaml")},
		{"flow", "install-demos", "--config", missing},
		{"backup", "--config", missing, "--out", filepath.Join(tmp, "bk")},
		{"backup", "verify", "--in", filepath.Join(tmp, "nope")},
	} {
		var stdout, stderr bytes.Buffer
		if code := runWithOptions(argv, &stdout, &stderr, opts); code == 0 {
			t.Fatalf("expected non-zero exit for %v", argv)
		}
	}

	// Verify runFlowInstallDemos with --config pointing at a fresh env and runStoragePurgeImpl with missing flow.
	cfgPath, _, _ := writeCLITestEnv(t)
	var stdout, stderr bytes.Buffer
	if code := runWithOptions([]string{"storage", "purge", "--config", cfgPath, "--flow", "no-flow", "--ids", "1,2,3", "--reason", "test"}, &stdout, &stderr, opts); code != 0 && code != 1 {
		t.Fatalf("unexpected purge exit code: %d stderr=%s", code, stderr.String())
	}
	// Verify runBackupComplete rejects missing out dir flag / missing key file.
	if code := runWithOptions([]string{"backup", "--config", cfgPath}, &stdout, &stderr, opts); code != 2 {
		t.Fatalf("backup missing --out: code=%d, want 2", code)
	}
	if code := runWithOptions([]string{"backup", "--config", cfgPath, "--out", filepath.Join(tmp, "bk-enc"), "--encrypt", "--backup-key-file", filepath.Join(tmp, "no.key")}, &stdout, &stderr, opts); code != 1 {
		t.Fatalf("backup missing key file: code=%d, want 1", code)
	}
	if code := runWithOptions([]string{"backup", "verify", "--in", filepath.Join(tmp, "nope"), "--json"}, &stdout, &stderr, opts); code != 1 {
		t.Fatalf("backup verify missing dir json: code=%d, want 1", code)
	}
	// Verify runFlowExport text to stdout.
	_ = runWithOptions([]string{"flow", "install-demos", "--config", cfgPath}, &stdout, &stderr, opts)
	stdout.Reset()
	_ = runWithOptions([]string{"flow", "list", "--config", cfgPath, "--json"}, &stdout, &stderr, opts)
	var fls []flows.Flow
	if err := json.Unmarshal(stdout.Bytes(), &fls); err == nil && len(fls) > 0 {
		stdout.Reset()
		stderr.Reset()
		if code := runWithOptions([]string{"flow", "export", "--config", cfgPath, "--flow", fls[0].ID}, &stdout, &stderr, opts); code != 0 || !strings.Contains(stdout.String(), "apiVersion:") {
			t.Fatalf("flow export stdout: code=%d err=%s", code, stderr.String())
		}
	}
}
