// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/msglog"
)

func TestFlowCLIImportExportAndList(t *testing.T) {
	cfgPath, _, _ := writeCLITestEnv(t)
	fc := clock.NewFake(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	opts := runOptions{ctx: context.Background(), clock: fc, argon2Override: &cliFastArgon2}
	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := runWithOptions(args, &out, &errBuf, opts)
		return code, out.String(), errBuf.String()
	}

	if code, _, _ := runCLI("flow"); code != 2 {
		t.Fatalf("flow no args = %d, want 2", code)
	}
	if code, _, _ := runCLI("flow", "bogus"); code != 2 {
		t.Fatalf("flow unknown = %d, want 2", code)
	}
	if code, _, _ := runCLI("flow", "import", "--config", cfgPath); code != 2 {
		t.Fatalf("flow import missing --file = %d, want 2", code)
	}
	if code, _, _ := runCLI("flow", "export", "--config", cfgPath); code != 2 {
		t.Fatalf("flow export missing --flow = %d, want 2", code)
	}

	// Write a GitOps Flow YAML referencing a local file:// script.
	gitopsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(gitopsDir, "scripts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitopsDir, "scripts", "norm.lua"), []byte("function transform(msg, ctx) return msg end\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	flowFile := filepath.Join(gitopsDir, "adt.yaml")
	yamlBody := `apiVersion: joy-connect/v1
kind: Flow
metadata:
  name: adt-gitops
  enabled: true
spec:
  storage:
    preset: production
  nodes:
    - id: in1
      kind: input
      type: mllp
      transformer: { script: file://scripts/norm.lua }
    - id: out1
      kind: output
      type: mllp
  edges:
    - { from: in1, to: out1 }
`
	if err := os.WriteFile(flowFile, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	code, outStr, errStr := runCLI("flow", "import", "--config", cfgPath, "--file", flowFile, "--json")
	if code != 0 || !strings.Contains(outStr, `"name":"adt-gitops"`) {
		t.Fatalf("flow import failed: code=%d out=%q err=%q", code, outStr, errStr)
	}

	// Re-importing identical YAML with --update is a no-op and keeps revision=1.
	code, outStr, errStr = runCLI("flow", "import", "--config", cfgPath, "--file", flowFile, "--update")
	if code != 0 || !strings.Contains(outStr, "revision=1") {
		t.Fatalf("flow import identical --update failed: code=%d out=%q err=%q", code, outStr, errStr)
	}

	// Re-importing modified YAML with --update increments revision to 2.
	updatedYAML := strings.Replace(yamlBody, "type: mllp", "type: mllp\n      name: MLLP In", 1)
	if err := os.WriteFile(flowFile, []byte(updatedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	code, outStr, errStr = runCLI("flow", "import", "--config", cfgPath, "--file", flowFile, "--update")
	if code != 0 || !strings.Contains(outStr, "revision=2") {
		t.Fatalf("flow import --update failed: code=%d out=%q err=%q", code, outStr, errStr)
	}

	// List flows (text + json)
	if code, outStr, errStr = runCLI("flow", "list", "--config", cfgPath); code != 0 || !strings.Contains(outStr, "adt-gitops") {
		t.Fatalf("flow list text failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	if code, outStr, errStr = runCLI("flow", "list", "--config", cfgPath, "--json"); code != 0 || !strings.Contains(outStr, "adt-gitops") {
		t.Fatalf("flow list json failed: code=%d out=%q err=%q", code, outStr, errStr)
	}

	// Export by name to stdout and to file.
	if code, outStr, errStr = runCLI("flow", "export", "--config", cfgPath, "--flow", "adt-gitops"); code != 0 || !strings.Contains(outStr, "function transform") {
		t.Fatalf("flow export stdout failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	exportPath := filepath.Join(t.TempDir(), "exported.yaml")
	if code, outStr, errStr = runCLI("flow", "export", "--config", cfgPath, "--flow", "adt-gitops", "--out", exportPath); code != 0 || !strings.Contains(outStr, "exported flow") {
		t.Fatalf("flow export --out failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	if code, _, _ = runCLI("flow", "export", "--config", cfgPath, "--flow", "no-such-flow"); code != 1 {
		t.Fatalf("flow export missing = %d, want 1", code)
	}
}

func TestStoragePurgeReindexAndEnhancedVerify(t *testing.T) {
	cfgPath, dataDir, _ := writeCLITestEnv(t)
	fc := clock.NewFake(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	opts := runOptions{ctx: context.Background(), clock: fc, argon2Override: &cliFastArgon2}
	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := runWithOptions(args, &out, &errBuf, opts)
		return code, out.String(), errBuf.String()
	}

	cfg, err := loadValidatedConfig(cfgPath, opts.lookupEnv, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	cpDB, err := openControlPlane(context.Background(), cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	idg := ids.NewGenerator(fc, nil)
	cat, err := msglog.NewCatalog(cpDB, fc, filepath.Join(dataDir, "parquet"))
	if err != nil {
		t.Fatal(err)
	}
	schema, err := cat.UpsertSchemaFields(context.Background(), "f-purge", []msglog.FieldDef{
		{Name: "mrn", Type: msglog.FieldString, Indexed: true, Active: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	codec := msglog.NewParquetCodec()
	var p1, p2 [7][]byte
	p1[msglog.StageIdxRaw] = []byte("MSH|^~\\&|HIS|HOSP|JC|PROD|2026||ADT^A01|1|P|2.5\rPID|1||SECRET_ERASE_MRN\r")
	p2[msglog.StageIdxRaw] = []byte("MSH|^~\\&|HIS|HOSP|JC|PROD|2026||ADT^A01|2|P|2.5\rPID|1||KEEP_SAFE_MRN\r")
	pf, err := codec.WriteFile(context.Background(), schema, []msglog.Row{
		{
			MessageID: 101, NodeSeq: 0, NodeID: "in1", NodeKind: "input", NodeName: "in1",
			TsNs: fc.Now().UnixNano(), CompletedTsNs: fc.Now().UnixNano(),
			Status: "SENT", ServerID: "srv-1", Payloads: p1,
			Meta: map[string]msglog.Value{"mrn": {Type: msglog.FieldString, S: "SECRET_ERASE_MRN"}},
		},
		{
			MessageID: 102, NodeSeq: 0, NodeID: "in1", NodeKind: "input", NodeName: "in1",
			TsNs: fc.Now().Add(time.Second).UnixNano(), CompletedTsNs: fc.Now().Add(time.Second).UnixNano(),
			Status: "SENT", ServerID: "srv-1", Payloads: p2,
			Meta: map[string]msglog.Value{"mrn": {Type: msglog.FieldString, S: "KEEP_SAFE_MRN"}},
		},
	}, msglog.WriteOptions{DataDir: cat.DataDir(), TrigramStages: []string{"raw"}, Clock: fc, IDGen: idg})
	if err != nil || pf.Commit() != nil {
		t.Fatalf("write/commit parquet: %v", err)
	}
	if err := cat.RegisterFileAndDeleteLive(context.Background(), pf.Info, nil); err != nil {
		t.Fatal(err)
	}
	_ = cpDB.Close()

	// Storage reindex
	if code, _, _ := runCLI("storage", "reindex", "--config", cfgPath); code != 2 {
		t.Fatalf("reindex missing --flow = %d, want 2", code)
	}
	if code, outStr, errStr := runCLI("storage", "reindex", "--config", cfgPath, "--flow", "f-purge", "--trigram-stages", "raw", "--json"); code != 0 || !strings.Contains(outStr, `"reindexed_files":1`) {
		t.Fatalf("storage reindex failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	if code, outStr, errStr := runCLI("storage", "reindex", "--config", cfgPath, "--flow", "f-purge"); code != 0 || !strings.Contains(outStr, "storage reindex ok") {
		t.Fatalf("storage reindex text failed: code=%d out=%q err=%q", code, outStr, errStr)
	}

	// Storage purge (missing flags -> exit 2; valid purge -> purges msg 101, keeps msg 102, rewrites trigrams)
	if code, _, _ := runCLI("storage", "purge", "--config", cfgPath); code != 2 {
		t.Fatalf("purge missing --flow = %d, want 2", code)
	}
	if code, _, _ := runCLI("storage", "purge", "--config", cfgPath, "--flow", "f-purge", "--ids", "bad"); code != 2 {
		t.Fatalf("purge invalid --ids = %d, want 2", code)
	}
	code, outStr, errStr := runCLI("storage", "purge", "--config", cfgPath, "--flow", "f-purge", "--ids", "101", "--reason", "gdpr_erasure", "--json")
	if code != 0 || !strings.Contains(outStr, `"rows_purged":1`) || !strings.Contains(outStr, `"rows_kept":1`) {
		t.Fatalf("storage purge failed: code=%d out=%q err=%q", code, outStr, errStr)
	}

	// Verify passes cleanly after purge.
	if code, outStr, errStr := runCLI("storage", "verify", "--config", cfgPath, "--flow", "f-purge", "--json"); code != 0 || !strings.Contains(outStr, `"ok":true`) {
		t.Fatalf("storage verify after purge failed: code=%d out=%q err=%q", code, outStr, errStr)
	}

	// Introduce an orphan .parquet file on disk and verify catches it with exit 1!
	orphanPath := filepath.Join(dataDir, "parquet", "flow_id=f-purge", "date=2026-12-13", "part-orphan.parquet")
	if err := os.MkdirAll(filepath.Dir(orphanPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphanPath, []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, outStr, _ := runCLI("storage", "verify", "--config", cfgPath, "--flow", "f-purge", "--json"); code != 1 || !strings.Contains(outStr, "part-orphan.parquet") {
		t.Fatalf("expected verify to fail on orphan parquet, got code=%d out=%q", code, outStr)
	}
}

func TestEncryptedBackupWithDataAndVerifyAndHealthcheck(t *testing.T) {
	cfgPath, dataDir, mkPath := writeCLITestEnv(t)
	fc := clock.NewFake(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	opts := runOptions{ctx: context.Background(), clock: fc, argon2Override: &cliFastArgon2}
	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := runWithOptions(args, &out, &errBuf, opts)
		return code, out.String(), errBuf.String()
	}

	// Seed control-plane, audit, a Parquet file, and a content-addressed blob.
	if code, _, errStr := runCLI("migrate", "--config", cfgPath); code != 0 {
		t.Fatalf("migrate failed: %s", errStr)
	}
	cfg, err := loadValidatedConfig(cfgPath, opts.lookupEnv, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	cpDB, err := openControlPlane(context.Background(), cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	bs, err := blob.NewStore(blob.StoreOptions{RootDir: dataDir, DB: cpDB, Clock: fc})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bs.Put(context.Background(), bytes.NewReader([]byte("immutable-dicom-blob-bytes")), blob.PutOptions{Type: "application/octet-stream", Owner: "test"}); err != nil {
		t.Fatal(err)
	}
	pqFile := filepath.Join(dataDir, "parquet", "flow_id=f1", "date=2026-12-13", "part-01.parquet")
	if err := os.MkdirAll(filepath.Dir(pqFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pqFile, []byte("PAR1-mock-archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = cpDB.Close()

	// Separate backup key file
	rawBK := make([]byte, 32)
	_, _ = rand.Read(rawBK)
	bkFile := filepath.Join(t.TempDir(), "backup.key")
	if err := os.WriteFile(bkFile, []byte(hex.EncodeToString(rawBK)), 0o600); err != nil {
		t.Fatal(err)
	}

	// Guard: --encrypt without key fails exit 2; using master.key as backup key fails exit 2.
	if code, _, _ := runCLI("backup", "--config", cfgPath, "--out", filepath.Join(t.TempDir(), "e1"), "--encrypt"); code != 2 {
		t.Fatalf("encrypt without key = %d, want 2", code)
	}
	if code, _, _ := runCLI("backup", "--config", cfgPath, "--out", filepath.Join(t.TempDir(), "e2"), "--encrypt", "--backup-key-file", mkPath); code != 2 {
		t.Fatalf("encrypt with master.key = %d, want 2", code)
	}

	// Perform encrypted backup including DBs, parquet, and blobs.
	encDir := filepath.Join(t.TempDir(), "enc-backup")
	code, outStr, errStr := runCLI("backup", "--config", cfgPath, "--out", encDir, "--encrypt", "--backup-key-file", bkFile, "--json")
	if code != 0 {
		t.Fatalf("encrypted backup failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	var man backupManifest
	if err := json.Unmarshal([]byte(outStr), &man); err != nil || !man.Encrypted || !man.MasterKeyExcluded || len(man.Files) < 4 {
		t.Fatalf("unexpected encrypted manifest: %+v err=%v", man, err)
	}

	// Verify encrypted backup and decrypt to a restore directory.
	restoreDir := filepath.Join(t.TempDir(), "restored")
	code, outStr, errStr = runCLI("backup", "verify", "--in", encDir, "--backup-key-file", bkFile, "--decrypt-to", restoreDir, "--json")
	if code != 0 || !strings.Contains(outStr, `"valid":true`) {
		t.Fatalf("backup verify encrypted failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	gotPQ, err := os.ReadFile(filepath.Join(restoreDir, "parquet", "flow_id=f1", "date=2026-12-13", "part-01.parquet"))
	if err != nil || string(gotPQ) != "PAR1-mock-archive" {
		t.Fatalf("decrypted parquet mismatch: (%q, %v)", string(gotPQ), err)
	}

	// Wrong backup key fails verify.
	wrongBK := filepath.Join(t.TempDir(), "wrong.key")
	_ = os.WriteFile(wrongBK, []byte(strings.Repeat("ab", 32)), 0o600)
	if code, _, _ := runCLI("backup", "verify", "--in", encDir, "--backup-key-file", wrongBK); code != 1 {
		t.Fatalf("verify wrong key = %d, want 1", code)
	}

	// Tampering with an encrypted file fails verify.
	if err := os.WriteFile(filepath.Join(encDir, "control-plane.db.enc"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI("backup", "verify", "--in", encDir, "--backup-key-file", bkFile); code != 1 {
		t.Fatalf("verify tampered file = %d, want 1", code)
	}

	// Healthcheck CLI flags & failure exits (offline-safe).
	if code, _, _ := runCLI("healthcheck", "--unknown-flag"); code != 2 {
		t.Fatalf("healthcheck bad flag = %d, want 2", code)
	}
	if code, _, _ := runCLI("healthcheck", "--url", "://bad-url"); code != 2 {
		t.Fatalf("healthcheck invalid url = %d, want 2", code)
	}
	if code, _, _ := runCLI("healthcheck", "--url", "http://127.0.0.1:1/readyz", "--timeout", "50ms"); code != 1 {
		t.Fatalf("healthcheck unreachable = %d, want 1", code)
	}
}

type mockRoundTripper func(*http.Request) (*http.Response, error)

func (m mockRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }

func TestCLICoverageEdgePaths(t *testing.T) {
	cfgPath, dataDir, mkPath := writeCLITestEnv(t)
	fc := clock.NewFake(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	envMap := map[string]string{
		"BK_HEX": strings.Repeat("cd", 32),
		"BK_BAD": "short",
	}
	opts := runOptions{
		ctx:            context.Background(),
		clock:          fc,
		argon2Override: &cliFastArgon2,
		lookupEnv:      func(k string) (string, bool) { v, ok := envMap[k]; return v, ok },
	}
	runCLI := func(customOpts runOptions, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := runWithOptions(args, &out, &errBuf, customOpts)
		return code, out.String(), errBuf.String()
	}

	// Confined <data_dir>/tmp setup
	if err := prepareConfinedDataDir(dataDir); err != nil {
		t.Fatalf("prepareConfinedDataDir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "tmp")); err != nil {
		t.Fatalf("expected confined tmp dir: %v", err)
	}

	// Healthcheck 200 OK & 503 Unhealthy via mocked RoundTripper (no loopback socket needed)
	okOpts := opts
	okOpts.httpTransport = mockRoundTripper(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ready"))}, nil
	})
	if code, outStr, _ := runCLI(okOpts, "healthcheck", "--url", "https://127.0.0.1:8442/readyz", "--insecure-skip-verify"); code != 0 || !strings.Contains(outStr, "ok (200)") {
		t.Fatalf("healthcheck 200 failed: code=%d out=%q", code, outStr)
	}
	failOpts := opts
	failOpts.httpTransport = mockRoundTripper(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("down"))}, nil
	})
	if code, _, errStr := runCLI(failOpts, "healthcheck"); code != 1 || !strings.Contains(errStr, "status=503") {
		t.Fatalf("healthcheck 503 = code=%d err=%q", code, errStr)
	}

	// Flow import error cases and non-JSON text output
	if code, _, _ := runCLI(opts, "flow", "import", "--config", cfgPath, "--file", filepath.Join(t.TempDir(), "missing.yaml")); code != 1 {
		t.Fatalf("flow import missing file = %d, want 1", code)
	}
	badYaml := filepath.Join(t.TempDir(), "bad.yaml")
	_ = os.WriteFile(badYaml, []byte("not: valid: [yaml"), 0o600)
	if code, _, _ := runCLI(opts, "flow", "import", "--config", cfgPath, "--file", badYaml); code != 1 {
		t.Fatalf("flow import bad yaml = %d, want 1", code)
	}

	// Encrypted backup with env key (hex + bad env key), plus plaintext backup & verify text modes
	encEnvDir := filepath.Join(t.TempDir(), "enc-env")
	if code, outStr, errStr := runCLI(opts, "backup", "--config", cfgPath, "--out", encEnvDir, "--encrypt", "--backup-key-env", "BK_HEX"); code != 0 || !strings.Contains(outStr, "backup written to") {
		t.Fatalf("backup with BK_HEX failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	if code, outStr, errStr := runCLI(opts, "backup", "verify", "--in", encEnvDir, "--backup-key-env", "BK_HEX"); code != 0 || !strings.Contains(outStr, "backup verify ok") {
		t.Fatalf("backup verify text failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	if code, _, _ := runCLI(opts, "backup", "--config", cfgPath, "--out", filepath.Join(t.TempDir(), "b-bad"), "--encrypt", "--backup-key-env", "BK_BAD"); code != 1 {
		t.Fatalf("backup invalid key = %d, want 1", code)
	}
	if code, _, _ := runCLI(opts, "backup", "--config", cfgPath, "--out", filepath.Join(t.TempDir(), "b-unset"), "--encrypt", "--backup-key-env", "MISSING_ENV"); code != 1 {
		t.Fatalf("backup unset env key = %d, want 1", code)
	}
	// Plaintext backup & verify edge errors
	plainDir := filepath.Join(t.TempDir(), "plain-bk")
	if code, _, errStr := runCLI(opts, "backup", "--config", cfgPath, "--out", plainDir, "--include-data=false"); code != 0 {
		t.Fatalf("plaintext backup failed: %s", errStr)
	}
	if code, outStr, _ := runCLI(opts, "backup", "verify", "--in", plainDir, "--json"); code != 0 || !strings.Contains(outStr, `"valid":true`) {
		t.Fatalf("plaintext backup verify failed: code=%d out=%q", code, outStr)
	}
	if code, _, _ := runCLI(opts, "backup", "verify"); code != 2 {
		t.Fatalf("backup verify missing --in = %d, want 2", code)
	}
	if code, _, _ := runCLI(opts, "backup", "verify", "--in", t.TempDir()); code != 1 {
		t.Fatalf("backup verify missing manifest = %d, want 1", code)
	}
	// master.key illegally placed in backup dir fails verify
	if err := os.WriteFile(filepath.Join(plainDir, "master.key"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(opts, "backup", "verify", "--in", plainDir); code != 1 {
		t.Fatalf("backup verify with co-located master.key = %d, want 1", code)
	}
	// Backup directory co-located with master.key directory rejected
	if code, _, _ := runCLI(opts, "backup", "--config", cfgPath, "--out", filepath.Dir(mkPath)); code != 2 {
		t.Fatalf("backup out dir == master.key dir = %d, want 2", code)
	}

	// Storage purge missing flags & verify detecting missing parquet file
	if code, _, _ := runCLI(opts, "storage", "purge", "--config", cfgPath, "--flow", "f1"); code != 2 {
		t.Fatalf("purge missing --ids = %d, want 2", code)
	}
	cfg, _ := loadValidatedConfig(cfgPath, opts.lookupEnv, &bytes.Buffer{})
	cpDB, err := openControlPlane(context.Background(), cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := msglog.NewCatalog(cpDB, fc, filepath.Join(dataDir, "parquet"))
	if err != nil {
		t.Fatal(err)
	}
	schema, _ := cat.UpsertSchemaFields(context.Background(), "f-miss", nil)
	codec := msglog.NewParquetCodec()
	var pl [7][]byte
	pl[msglog.StageIdxRaw] = []byte("raw")
	pf, err := codec.WriteFile(context.Background(), schema, []msglog.Row{{MessageID: 1, NodeSeq: 0, NodeID: "i", NodeKind: "input", TsNs: 1, CompletedTsNs: 1, Payloads: pl}}, msglog.WriteOptions{DataDir: cat.DataDir(), Clock: fc, IDGen: ids.NewGenerator(fc, nil)})
	if err != nil || pf.Commit() != nil {
		t.Fatal(err)
	}
	if err := cat.RegisterFileAndDeleteLive(context.Background(), pf.Info, nil); err != nil {
		t.Fatal(err)
	}
	_ = cpDB.Close()
	_ = os.Remove(pf.Info.AbsPath)
	if code, _, errStr := runCLI(opts, "storage", "verify", "--config", cfgPath, "--flow", "f-miss"); code != 1 || !strings.Contains(errStr, "storage verify failed") {
		t.Fatalf("expected verify text failed on missing parquet, got code=%d err=%q", code, errStr)
	}
}

func TestFlowCLIMirthImport(t *testing.T) {
	xmlBody := `<channel version="4.5.0">
  <id>cli-mirth-1</id>
  <name>CLI Mirth Test</name>
  <enabled>true</enabled>
  <sourceConnector version="4.5.0">
    <metaDataId>0</metaDataId>
    <name>sourceConnector</name>
    <enabled>true</enabled>
    <transportName>TCP Listener</transportName>
    <properties class="com.mirth.connect.connectors.tcp.TcpReceiverProperties">
      <listenerConnectorProperties><port>6661</port></listenerConnectorProperties>
    </properties>
    <transformer><steps/></transformer>
    <filter><elements/></filter>
  </sourceConnector>
  <destinationConnectors>
    <connector version="4.5.0">
      <metaDataId>1</metaDataId>
      <name>Dest1</name>
      <enabled>true</enabled>
      <transportName>TCP Sender</transportName>
      <properties class="com.mirth.connect.connectors.tcp.TcpDispatcherProperties">
        <remoteAddress>127.0.0.1</remoteAddress>
        <remotePort>6662</remotePort>
      </properties>
      <transformer><steps/></transformer>
      <filter><elements/></filter>
    </connector>
  </destinationConnectors>
</channel>`

	tmp := t.TempDir()
	inPath := filepath.Join(tmp, "channel.xml")
	outDir := filepath.Join(tmp, "converted")
	if err := os.WriteFile(inPath, []byte(xmlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := runWithOptions([]string{"flow", "import-mirth", "--in", inPath, "--out-dir", outDir, "--lang", "js", "--json"}, &stdout, &stderr, runOptions{
		ctx:   context.Background(),
		clock: clock.Real(),
	})
	if code != 0 {
		t.Fatalf("flow import-mirth failed code=%d err=%s", code, stderr.String())
	}
	var summary struct {
		Name     string `json:"name"`
		Language string `json:"language"`
		YAML     string `json:"yaml"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &summary); err != nil {
		t.Fatalf("decode JSON output: %v (raw=%s)", err, stdout.String())
	}
	if summary.Name == "" || summary.Language != "js" || !strings.Contains(summary.YAML, "kind: Flow") {
		t.Fatalf("unexpected CLI summary: %+v", summary)
	}
	if _, err := os.Stat(filepath.Join(outDir, "cli_mirth_test.yaml")); err != nil {
		t.Fatalf("missing cli_mirth_test.yaml: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "migration-report.json")); err != nil {
		t.Fatalf("missing migration-report.json: %v", err)
	}
}

func TestBackupVerifyRejectsTraversalNestedMasterKeyAndSymlinks(t *testing.T) {
	fc := clock.NewFake(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	opts := runOptions{ctx: context.Background(), clock: fc, argon2Override: &cliFastArgon2}
	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := runWithOptions(args, &out, &errBuf, opts)
		return code, out.String(), errBuf.String()
	}

	// Bad manifest entry paths (traversal, absolute, backslash, drive letter)
	for _, badName := range []string{"../escape.txt", "sub/../../escape.txt", "/etc/passwd", `sub\file`, "C:file", "master.key", "nested/master.key"} {
		bkDir := t.TempDir()
		man := backupManifest{
			CreatedAt:         fc.Now().UTC(),
			EngineVersion:     "test",
			MasterKeyExcluded: true,
			Files:             []backupFileEntry{{Name: badName, SizeBytes: 1, SHA256: strings.Repeat("0", 64)}},
		}
		b, _ := json.Marshal(man)
		if err := os.WriteFile(filepath.Join(bkDir, "manifest.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := runCLI("backup", "verify", "--in", bkDir); code != 1 {
			t.Errorf("expected verify to reject manifest path %q, got code=%d", badName, code)
		}
	}

	// Nested master.key anywhere under backup dir must fail verify.
	bkNested := t.TempDir()
	man := backupManifest{CreatedAt: fc.Now().UTC(), EngineVersion: "test", MasterKeyExcluded: true}
	b, _ := json.Marshal(man)
	_ = os.WriteFile(filepath.Join(bkNested, "manifest.json"), b, 0o600)
	_ = os.MkdirAll(filepath.Join(bkNested, "sub", "deep"), 0o700)
	_ = os.WriteFile(filepath.Join(bkNested, "sub", "deep", "master.key"), []byte("secret"), 0o600)
	if code, _, errStr := runCLI("backup", "verify", "--in", bkNested); code != 1 || !strings.Contains(errStr, "master.key") {
		t.Fatalf("expected nested master.key to fail verify, got code=%d err=%q", code, errStr)
	}

	// Symlink entry inside backup dir must fail verify.
	bkSym := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	_ = os.WriteFile(outside, []byte("secret"), 0o600)
	linkPath := filepath.Join(bkSym, "control-plane.db")
	if err := os.Symlink(outside, linkPath); err == nil {
		entry, _ := hashFileEntry("control-plane.db", outside)
		manSym := backupManifest{CreatedAt: fc.Now().UTC(), EngineVersion: "test", MasterKeyExcluded: true, Files: []backupFileEntry{entry}}
		bs, _ := json.Marshal(manSym)
		_ = os.WriteFile(filepath.Join(bkSym, "manifest.json"), bs, 0o600)
		if code, _, _ := runCLI("backup", "verify", "--in", bkSym); code != 1 {
			t.Fatalf("expected symlink manifest entry to fail verify, got code=%d", code)
		}
	}
}

func TestEncryptedBackupLeavesNoPlaintextInOutOrTmp(t *testing.T) {
	cfgPath, dataDir, _ := writeCLITestEnv(t)
	fc := clock.NewFake(time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC))
	opts := runOptions{ctx: context.Background(), clock: fc, argon2Override: &cliFastArgon2}
	var out, errBuf bytes.Buffer
	if code := runWithOptions([]string{"migrate", "--config", cfgPath}, &out, &errBuf, opts); code != 0 {
		t.Fatalf("migrate failed: %s", errBuf.String())
	}
	bkKey := filepath.Join(t.TempDir(), "bk.key")
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	_ = os.WriteFile(bkKey, []byte(hex.EncodeToString(raw)), 0o600)
	encDir := filepath.Join(t.TempDir(), "enc-out")
	out.Reset()
	errBuf.Reset()
	if code := runWithOptions([]string{"backup", "--config", cfgPath, "--out", encDir, "--encrypt", "--backup-key-file", bkKey}, &out, &errBuf, opts); code != 0 {
		t.Fatalf("encrypted backup failed: code=%d err=%s", code, errBuf.String())
	}
	entries, err := os.ReadDir(encDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".plain") || strings.HasSuffix(e.Name(), ".db") {
			t.Fatalf("unexpected plaintext file %q in encrypted backup dir", e.Name())
		}
	}
	if tmpEntries, err := os.ReadDir(filepath.Join(dataDir, "tmp")); err == nil {
		for _, e := range tmpEntries {
			if strings.HasSuffix(e.Name(), ".plain") {
				t.Fatalf("leftover plaintext staging file %q in data_dir/tmp", e.Name())
			}
		}
	}
}
