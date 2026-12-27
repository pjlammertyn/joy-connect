// SPDX-License-Identifier: MPL-2.0

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func TestParseByteSizeAndDuration(t *testing.T) {
	sizeCases := []struct {
		in   string
		want ByteSize
		ok   bool
	}{
		{"0", 0, true},
		{"+1024", 1024, true},
		{"64B", 64, true},
		{"256KiB", 256 << 10, true},
		{"64MiB", 64 << 20, true},
		{"2GiB", 2 << 30, true},
		{"1TiB", 1 << 40, true},
		{"10MB", 10_000_000, true},
		{"", 0, false},
		{"-1MiB", 0, false},
		{"64ZiB", 0, false},
		{"99999999TiB", 0, false},
		{"99999999999999999999999", 0, false},
		{"abc", 0, false},
	}
	for _, tc := range sizeCases {
		got, err := ParseByteSize(tc.in)
		if tc.ok && (err != nil || got != tc.want) {
			t.Errorf("ParseByteSize(%q) = (%d, %v), want (%d, nil)", tc.in, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Errorf("ParseByteSize(%q) succeeded, expected error", tc.in)
		}
	}

	if got := ByteSize(1 << 40).String(); got != "1TiB" {
		t.Fatalf("1TiB.String() = %q", got)
	}
	if got := ByteSize(2 << 30).String(); got != "2GiB" {
		t.Fatalf("2GiB.String() = %q", got)
	}
	if got := ByteSize(3 << 20).String(); got != "3MiB" {
		t.Fatalf("3MiB.String() = %q", got)
	}
	if got := ByteSize(4 << 10).String(); got != "4KiB" {
		t.Fatalf("4KiB.String() = %q", got)
	}
	if got := ByteSize(123).String(); got != "123B" {
		t.Fatalf("123B.String() = %q", got)
	}
	if got := ByteSize(123).Int64(); got != 123 {
		t.Fatalf("Int64() = %d", got)
	}
	if txt, err := ByteSize(64 << 20).MarshalText(); err != nil || string(txt) != "64MiB" {
		t.Fatalf("MarshalText = %q, %v", txt, err)
	}

	durCases := []struct {
		in   string
		want Duration
		ok   bool
	}{
		{"30s", Duration(30 * time.Second), true},
		{"5m", Duration(5 * time.Minute), true},
		{"168h", Duration(168 * time.Hour), true},
		{"", 0, false},
		{"-5s", 0, false},
		{"abc", 0, false},
	}
	for _, tc := range durCases {
		got, err := ParseDuration(tc.in)
		if tc.ok && (err != nil || got != tc.want) {
			t.Errorf("ParseDuration(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Errorf("ParseDuration(%q) succeeded, expected error", tc.in)
		}
	}

	d := Duration(15 * time.Second)
	if d.Std() != 15*time.Second || d.String() != "15s" {
		t.Fatalf("Duration methods unexpected: %v %q", d.Std(), d.String())
	}
	if txt, err := d.MarshalText(); err != nil || string(txt) != "15s" {
		t.Fatalf("Duration.MarshalText = %q, %v", txt, err)
	}
	if err := (SecretRef("${secret: }")).ValidateSyntax(); err == nil {
		t.Fatal("expected error for blank secret name")
	}
}

func TestLoadEngineSpecExampleAndEnvOverrides(t *testing.T) {
	specTOML := `
[server]
id = "prod-1"

[server.http]
listen = ":9443"

[server.http.tls]
cert_file = "/etc/joy-connect/tls/server.crt"
key_file  = "/etc/joy-connect/tls/server.key"

[storage]
data_dir   = "/var/lib/joy-connect"
error_hold = "168h"

[storage.sqlite]
path        = "/var/lib/joy-connect/joy-connect.db"
durability  = "full"
reader_pool = 8

[storage.message_log]
flush_interval  = "10s"
flush_max_bytes = "64MiB"
row_group_rows  = 16384
compression     = "zstd"

[storage.message_log.compaction]
enabled      = true
target_bytes = "256MiB"
window       = "01:00-05:00"

[storage.message_log.bloom]
false_positive_rate         = 0.01
max_bytes_per_field         = "256KiB"
trigram_false_positive_rate = 0.05
trigram_max_bytes_per_stage = "256KiB"

[storage.search]
max_concurrent    = 4
timeout           = "30s"
max_payload_bytes = "2GiB"

[secrets]
provider        = "file"
master_key_file = "/etc/joy-connect/master.key"

[logging]
level  = "info"
format = "json"

[retention]
default_days = 30

[engine]
script_timeout           = "5s"
max_script_memory_mb     = 64
lua_pool_size_per_script = 8
`

	env := map[string]string{
		"JOY_CONNECT_STORAGE_SQLITE_DURABILITY":                     "normal",
		"JOY_CONNECT_STORAGE_SQLITE_READER_POOL":                    "12",
		"JOY_CONNECT_STORAGE_MESSAGE_LOG_COMPACTION_ENABLED":        "false",
		"JOY_CONNECT_STORAGE_MESSAGE_LOG_BLOOM_FALSE_POSITIVE_RATE": "0.02",
		"JOY_CONNECT_AUTH_PASSWORD_ARGON2_MEMORY_KIB":               "32768",
		"JOY_CONNECT_AUTH_PASSWORD_ARGON2_PARALLELISM":              "2",
		"JOY_CONNECT_API_CORS_ALLOWED_ORIGINS":                      "https://a.example, https://b.example",
		"JOY_CONNECT_SECURITY_FOUR_EYES":                            "",
		"JOY_CONNECT_LOGGING_LEVEL":                                 "debug",
		"JOY_CONNECT_SERVER_HTTP_LISTEN":                            ":10443",
	}
	lookup := func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}

	cfg, err := LoadEngineBytes([]byte(specTOML), lookup)
	if err != nil {
		t.Fatalf("LoadEngineBytes: %v", err)
	}
	if cfg.Server.ID != "prod-1" {
		t.Fatalf("Server.ID = %q, want prod-1", cfg.Server.ID)
	}
	if cfg.Storage.SQLite.Durability != "normal" || cfg.Storage.SQLite.ReaderPool != 12 {
		t.Fatalf("SQLite overrides failed: %+v", cfg.Storage.SQLite)
	}
	if cfg.Storage.MessageLog.Compaction.Enabled {
		t.Fatal("expected compaction enabled=false from env")
	}
	if cfg.Storage.MessageLog.Bloom.FalsePositiveRate != 0.02 {
		t.Fatalf("FalsePositiveRate = %v, want 0.02", cfg.Storage.MessageLog.Bloom.FalsePositiveRate)
	}
	if cfg.Auth.Password.Argon2.MemoryKiB != 32768 || cfg.Auth.Password.Argon2.Parallelism != 2 {
		t.Fatalf("Argon2 overrides failed: %+v", cfg.Auth.Password.Argon2)
	}
	if len(cfg.API.CORS.AllowedOrigins) != 2 || cfg.API.CORS.AllowedOrigins[0] != "https://a.example" {
		t.Fatalf("AllowedOrigins = %v", cfg.API.CORS.AllowedOrigins)
	}
	if cfg.Security.FourEyes != nil {
		t.Fatalf("expected empty FourEyes slice, got %v", cfg.Security.FourEyes)
	}

	// File loading happy path and error paths
	dir := t.TempDir()
	path := filepath.Join(dir, "joy-connect.toml")
	if err := os.WriteFile(path, []byte(specTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEngine(path, lookup); err != nil {
		t.Fatalf("LoadEngine(file): %v", err)
	}
	if _, err := LoadEngine(filepath.Join(dir, "missing.toml"), nil); err == nil {
		t.Fatal("expected missing file error")
	}
	if _, err := LoadEngineBytes([]byte("bad = [unterminated"), nil); err == nil {
		t.Fatal("expected TOML syntax error")
	}
}

func TestUnknownFieldAndAllValidationBranches(t *testing.T) {
	unknownTOML := `
[server]
id = "node-1"
unknown_knob = true
`
	_, err := LoadEngineBytes([]byte(unknownTOML), nil)
	if err == nil {
		t.Fatal("expected unknown field error")
	}
	var e *errs.Error
	if !errors.As(err, &e) || e.Kind != errs.KindValidation || len(e.Fields) == 0 {
		t.Fatalf("unexpected error: %v", err)
	}
	if e.Fields[0].Pointer != "/server/unknown_knob" {
		t.Fatalf("pointer = %q, want /server/unknown_knob", e.Fields[0].Pointer)
	}

	tests := []struct {
		name        string
		tomlData    string
		env         map[string]string
		wantPointer string
	}{
		{"empty server id", "[server]\nid = \" \"\n", nil, "/server/id"},
		{"empty http listen", "[server.http]\nlisten = \"\"\n", nil, "/server/http/listen"},
		{"zero read header timeout", "[server.http]\nread_header_timeout = \"0s\"\n", nil, "/server/http/read_header_timeout"},
		{"zero idle timeout", "[server.http]\nidle_timeout = \"0s\"\n", nil, "/server/http/idle_timeout"},
		{"zero max header bytes", "[server.http]\nmax_header_bytes = \"0B\"\n", nil, "/server/http/max_header_bytes"},
		{"mismatched tls cert/key", "[server.http.tls]\ncert_file = \"server.crt\"\n", nil, "/server/http/tls"},
		{"empty data dir", "[storage]\ndata_dir = \"\"\n", nil, "/storage/data_dir"},
		{"empty sqlite path", "[storage.sqlite]\npath = \"\"\n", nil, "/storage/sqlite/path"},
		{"bad durability", "[storage.sqlite]\ndurability = \"off\"\n", nil, "/storage/sqlite/durability"},
		{"bad reader pool", "[storage.sqlite]\nreader_pool = 0\n", nil, "/storage/sqlite/reader_pool"},
		{"zero flush interval", "[storage.message_log]\nflush_interval = \"0s\"\n", nil, "/storage/message_log/flush_interval"},
		{"zero flush max bytes", "[storage.message_log]\nflush_max_bytes = \"0B\"\n", nil, "/storage/message_log/flush_max_bytes"},
		{"zero row group rows", "[storage.message_log]\nrow_group_rows = 0\n", nil, "/storage/message_log/row_group_rows"},
		{"bad compression", "[storage.message_log]\ncompression = \"lz4\"\n", nil, "/storage/message_log/compression"},
		{"zero compaction target", "[storage.message_log.compaction]\ntarget_bytes = \"0B\"\n", nil, "/storage/message_log/compaction/target_bytes"},
		{"bad compaction window", "[storage.message_log.compaction]\nwindow = \"99:00-25:00\"\n", nil, "/storage/message_log/compaction/window"},
		{"bad bloom fpr", "[storage.message_log.bloom]\nfalse_positive_rate = 1.2\n", nil, "/storage/message_log/bloom/false_positive_rate"},
		{"zero max bytes per field", "[storage.message_log.bloom]\nmax_bytes_per_field = \"0B\"\n", nil, "/storage/message_log/bloom/max_bytes_per_field"},
		{"bad trigram fpr", "[storage.message_log.bloom]\ntrigram_false_positive_rate = 0\n", nil, "/storage/message_log/bloom/trigram_false_positive_rate"},
		{"zero trigram max bytes", "[storage.message_log.bloom]\ntrigram_max_bytes_per_stage = \"0B\"\n", nil, "/storage/message_log/bloom/trigram_max_bytes_per_stage"},
		{"zero search concurrent", "[storage.search]\nmax_concurrent = 0\n", nil, "/storage/search/max_concurrent"},
		{"zero search timeout", "[storage.search]\ntimeout = \"0s\"\n", nil, "/storage/search/timeout"},
		{"zero search max payload", "[storage.search]\nmax_payload_bytes = \"0B\"\n", nil, "/storage/search/max_payload_bytes"},
		{"secrets file empty path", "[secrets]\nprovider = \"file\"\nmaster_key_file = \"\"\n", nil, "/secrets/master_key_file"},
		{"secrets env empty var", "[secrets]\nprovider = \"env\"\nmaster_key_env = \"\"\n", nil, "/secrets/master_key_env"},
		{"secrets bad provider", "[secrets]\nprovider = \"kms\"\n", nil, "/secrets/provider"},
		{"bad log level", "[logging]\nlevel = \"trace\"\n", nil, "/logging/level"},
		{"bad log format", "[logging]\nformat = \"yaml\"\n", nil, "/logging/format"},
		{"negative retention", "[retention]\ndefault_days = -1\n", nil, "/retention/default_days"},
		{"zero script timeout", "[engine]\nscript_timeout = \"0s\"\n", nil, "/engine/script_timeout"},
		{"zero script mem", "[engine]\nmax_script_memory_mb = 0\n", nil, "/engine/max_script_memory_mb"},
		{"zero lua pool", "[engine]\nlua_pool_size_per_script = 0\n", nil, "/engine/lua_pool_size_per_script"},
		{"zero inflight", "[engine]\nmax_inflight_bytes = \"0B\"\n", nil, "/engine/max_inflight_bytes"},
		{"zero api max body", "[api]\nmax_body = \"0B\"\n", nil, "/api/max_body"},
		{"zero idempotency ttl", "[api]\nidempotency_ttl = \"0s\"\n", nil, "/api/idempotency_ttl"},
		{"zero rate limit", "[api.rate_limit]\nper_principal_per_min = 0\n", nil, "/api/rate_limit/per_principal_per_min"},
		{"zero rate burst", "[api.rate_limit]\nburst = 0\n", nil, "/api/rate_limit/burst"},
		{"wildcard cors", "[api.cors]\nallowed_origins = [\"*\"]\n", nil, "/api/cors/allowed_origins"},
		{"bad auth mfa", "[auth]\nmfa = \"always\"\n", nil, "/auth/mfa"},
		{"short password min", "[auth.password]\nmin_length = 4\n", nil, "/auth/password/min_length"},
		{"low argon2 mem", "[auth.password.argon2]\nmemory_kib = 1024\n", nil, "/auth/password/argon2/memory_kib"},
		{"zero argon2 iter", "[auth.password.argon2]\niterations = 0\n", nil, "/auth/password/argon2/iterations"},
		{"zero argon2 par", "[auth.password.argon2]\nparallelism = 0\n", nil, "/auth/password/argon2/parallelism"},
		{"bad token max days", "[auth.token]\ndefault_days = 90\nmax_days = 30\n", nil, "/auth/token/max_days"},
		{"invalid oidc secret ref", "[auth.oidc]\nclient_secret_ref = \"raw-secret\"\n", nil, "/auth/oidc/client_secret_ref"},
		{"invalid ldap secret ref", "[auth.ldap]\nbind_password_ref = \"raw-secret\"\n", nil, "/auth/ldap/bind_password_ref"},
		{"plaintext ldap without ack", "[auth.ldap]\nenabled = true\nurl = \"ldap://ldap.example.org:389\"\nstart_tls = false\n", nil, "/auth/ldap/start_tls"},
		{"zero audit retention", "[audit]\nretention_days = 0\n", nil, "/audit/retention_days"},
		{"bad storage backend", "[storage]\nbackend = \"mysql\"\n", nil, "/storage/backend"},
		{"postgres missing dsn", "[storage]\nbackend = \"postgres\"\n", nil, "/storage/postgres/dsn"},
		{"cluster requires postgres", "[cluster]\nenabled = true\n", nil, "/cluster/enabled"},
		{"cluster bad renew", "[storage]\nbackend = \"postgres\"\n[storage.postgres]\ndsn = \"postgres://localhost/jc\"\n[cluster]\nenabled = true\nlease_ttl = \"5s\"\nrenew_interval = \"10s\"\n", nil, "/cluster/renew_interval"},
		{"content retention ge total", "[retention]\ndefault_days = 30\ndefault_content_days = 30\n", nil, "/retention/default_content_days"},
		{"otel missing endpoint", "[telemetry.otel]\nenabled = true\n", nil, "/telemetry/otel/endpoint"},
		{"otel bad protocol", "[telemetry.otel]\nenabled = true\nendpoint = \"https://otel:4318\"\nprotocol = \"thrift\"\n", nil, "/telemetry/otel/protocol"},
		{"otel bad sample ratio", "[telemetry.otel]\nsample_ratio = 1.5\n", nil, "/telemetry/otel/sample_ratio"},
		{"invalid env duration", "", map[string]string{"JOY_CONNECT_ENGINE_SCRIPT_TIMEOUT": "notaduration"}, "/engine/script_timeout"},
		{"invalid env bool", "", map[string]string{"JOY_CONNECT_AUTH_LOCAL": "notabool"}, "/auth/local"},
		{"invalid env int", "", map[string]string{"JOY_CONNECT_STORAGE_SQLITE_READER_POOL": "abc"}, "/storage/sqlite/reader_pool"},
		{"invalid env uint", "", map[string]string{"JOY_CONNECT_AUTH_PASSWORD_ARGON2_MEMORY_KIB": "-5"}, "/auth/password/argon2/memory_kib"},
		{"invalid env float", "", map[string]string{"JOY_CONNECT_STORAGE_MESSAGE_LOG_BLOOM_FALSE_POSITIVE_RATE": "notafloat"}, "/storage/message_log/bloom/false_positive_rate"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lookup := func(k string) (string, bool) {
				v, ok := tc.env[k]
				return v, ok
			}
			_, err := LoadEngineBytes([]byte(tc.tomlData), lookup)
			if err == nil {
				t.Fatal("expected validation error, got nil")
			}
			var ve *errs.Error
			if !errors.As(err, &ve) || ve.Kind != errs.KindValidation {
				t.Fatalf("unexpected error kind: %v", err)
			}
			found := false
			for _, f := range ve.Fields {
				if f.Pointer == tc.wantPointer {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected pointer %q in %+v", tc.wantPointer, ve.Fields)
			}
		})
	}

	// Valid env secrets provider check
	if _, err := LoadEngineBytes([]byte("[secrets]\nprovider = \"env\"\nmaster_key_env = \"JC_KEY\"\n"), nil); err != nil {
		t.Fatalf("valid env secrets provider failed: %v", err)
	}
	// Valid single-node PostgreSQL config (SQLite path not needed)
	if _, err := LoadEngineBytes([]byte("[storage]\nbackend = \"postgres\"\n[storage.postgres]\ndsn = \"postgres://user:pass@localhost:5432/joyconnect\"\n"), nil); err != nil {
		t.Fatalf("valid single-node postgres config failed: %v", err)
	}
	// Valid HA PostgreSQL + OTel + Two-Tier Retention config
	haTOML := `
[storage]
backend = "postgres"
[storage.postgres]
dsn = "${secret:pg_dsn}"
[cluster]
enabled = true
shared_data_dir = "/mnt/shared/joy-connect"
[retention]
default_days = 365
default_content_days = 30
[telemetry.otel]
enabled = true
protocol = "grpc"
endpoint = "https://otel-collector:4317"
`
	if _, err := LoadEngineBytes([]byte(haTOML), nil); err != nil {
		t.Fatalf("valid HA + OTel config failed: %v", err)
	}
}

func TestFormatEffectiveRedaction(t *testing.T) {
	cfg := DefaultEngineConfig()
	cfg.Auth.OIDC.ClientSecretRef = "${secret:oidc_secret}"
	cfg.Auth.LDAP.BindPasswordRef = "raw-should-be-redacted"
	cfg.Storage.Postgres.DSN = "postgres://u:supersecret@db:5432/jc"
	cfg.Telemetry.OTel.Headers = map[string]string{"Authorization": "Bearer secret-tok"}

	outJSON, err := FormatEffective(&cfg, true)
	if err != nil {
		t.Fatalf("FormatEffective JSON: %v", err)
	}
	s := string(outJSON)
	if strings.Contains(s, "raw-should-be-redacted") || strings.Contains(s, "supersecret") || strings.Contains(s, "secret-tok") {
		t.Fatalf("raw secret/DSN/header leaked into effective JSON:\n%s", s)
	}
	if !strings.Contains(s, "${secret:oidc_secret}") {
		t.Fatalf("expected unresolved secret ref placeholder preserved:\n%s", s)
	}
	if !strings.Contains(s, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in effective JSON:\n%s", s)
	}

	outTOML, err := FormatEffective(&cfg, false)
	if err != nil {
		t.Fatalf("FormatEffective TOML: %v", err)
	}
	if strings.Contains(string(outTOML), "raw-should-be-redacted") {
		t.Fatalf("raw secret leaked into effective TOML")
	}

	// Proxy config slice-of-maps redaction
	pc := DefaultProxyConfig()
	pc.Tunnels = append(pc.Tunnels, ProxyTunnelConfig{
		Name:           "t1",
		Listen:         "127.0.0.1:6661",
		Target:         "host:6661",
		Mode:           "mllp",
		MaxConnections: 10,
		MaxMessageSize: 1024,
		TLS:            ProxyTLSConfig{MinVersion: "1.2", PinSHA256: []string{"abc"}},
	})
	if _, err := FormatEffective(&pc, true); err != nil {
		t.Fatalf("FormatEffective proxy: %v", err)
	}
}

func TestLoadBFFAndProxyConfigsAndErrors(t *testing.T) {
	dir := t.TempDir()
	bffFile := filepath.Join(dir, "viewer.toml")
	if err := os.WriteFile(bffFile, []byte("app = \"viewer\"\n[server]\nlisten = \"127.0.0.1:8445\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bffCfg, err := LoadBFF("viewer", bffFile, func(k string) (string, bool) {
		if k == "JOY_CONNECT_VIEWER_LOGGING_LEVEL" {
			return "warn", true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("LoadBFF: %v", err)
	}
	if bffCfg.Logging.Level != "warn" {
		t.Fatalf("BFF Logging.Level = %q, want warn", bffCfg.Logging.Level)
	}
	if _, err := LoadBFF("designer", filepath.Join(dir, "missing.toml"), nil); err == nil {
		t.Fatal("expected missing BFF config error")
	}
	for _, bad := range []string{
		"app = \"other\"\n",
		"[server]\nlisten = \"\"\n",
		"[engine]\nurl = \"\"\n",
		"[server.tls]\ncert_file = \"c\"\n",
		"unknown = 1\n",
	} {
		if _, err := LoadBFFBytes("designer", []byte(bad), nil); err == nil {
			t.Errorf("expected error for BFF config %q", bad)
		}
	}

	proxyTOML := `
[logging]
level = "info"
format = "json"

[admin]
listen = "127.0.0.1:9109"

[[tunnels]]
name   = "adt-out"
listen = "localhost:6661"
target = "joy-connect.example.org:6661"
`
	proxyFile := filepath.Join(dir, "mllp-proxy.toml")
	if err := os.WriteFile(proxyFile, []byte(proxyTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	proxyCfg, err := LoadProxy(proxyFile, nil)
	if err != nil {
		t.Fatalf("LoadProxy: %v", err)
	}
	if len(proxyCfg.Tunnels) != 1 || proxyCfg.Tunnels[0].Mode != "mllp" || proxyCfg.Tunnels[0].Framing.Start != 0x0B {
		t.Fatalf("unexpected proxy defaults: %+v", proxyCfg.Tunnels)
	}
	if _, err := LoadProxy(filepath.Join(dir, "missing-proxy.toml"), nil); err == nil {
		t.Fatal("expected missing proxy config error")
	}

	badProxies := []string{
		"bad = [",
		"unknown = 1\n",
		"[admin]\nlisten = \"0.0.0.0:9109\"\n",
		"[admin]\nlisten = \"not-host-port\"\n",
		"[[tunnels]]\nname = \"\"\nlisten = \"127.0.0.1:6661\"\ntarget = \"t:1\"\n",
		"[[tunnels]]\nname = \"a\"\nlisten = \"127.0.0.1:6661\"\ntarget = \"t:1\"\n[[tunnels]]\nname = \"a\"\nlisten = \"127.0.0.1:6662\"\ntarget = \"t:2\"\n",
		"[[tunnels]]\nname = \"a\"\nlisten = \"\"\ntarget = \"t:1\"\n",
		"[[tunnels]]\nname = \"a\"\nlisten = \"0.0.0.0:6661\"\ntarget = \"t:1\"\n",
		"[[tunnels]]\nname = \"a\"\nlisten = \"127.0.0.1:6661\"\ntarget = \"\"\n",
		"[[tunnels]]\nname = \"a\"\nlisten = \"127.0.0.1:6661\"\ntarget = \"t:1\"\nmode = \"http\"\n",
		"[[tunnels]]\nname = \"a\"\nlisten = \"127.0.0.1:6661\"\ntarget = \"t:1\"\nmax_connections = -1\n",
		"[[tunnels]]\nname = \"a\"\nlisten = \"127.0.0.1:6661\"\ntarget = \"t:1\"\nmax_message_size = \"0B\"\n",
		"[[tunnels]]\nname = \"a\"\nlisten = \"127.0.0.1:6661\"\ntarget = \"t:1\"\n[tunnels.tls]\nmin_version = \"1.0\"\n",
	}
	for _, bp := range badProxies {
		if _, err := LoadProxyBytes([]byte(bp), nil); err == nil {
			t.Errorf("expected error for proxy config:\n%s", bp)
		}
	}
}

func TestLoadConfigPathFromEnv(t *testing.T) {
	dir := t.TempDir()

	engTOML := "[server]\nid = \"from-env-file\"\n[logging]\nlevel = \"warn\"\n"
	engFile := filepath.Join(dir, "engine.toml")
	if err := os.WriteFile(engFile, []byte(engTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	otherEngTOML := "[server]\nid = \"from-explicit-flag\"\n"
	otherEngFile := filepath.Join(dir, "explicit.toml")
	if err := os.WriteFile(otherEngFile, []byte(otherEngTOML), 0o600); err != nil {
		t.Fatal(err)
	}

	engEnv := map[string]string{
		EnvEngineConfigPath:         engFile,
		"JOY_CONNECT_LOGGING_LEVEL": "debug",
	}
	engLookup := func(k string) (string, bool) { v, ok := engEnv[k]; return v, ok }

	cfg, err := LoadEngine("", engLookup)
	if err != nil {
		t.Fatalf("LoadEngine via env: %v", err)
	}
	if cfg.Server.ID != "from-env-file" {
		t.Fatalf("Server.ID = %q, want from-env-file", cfg.Server.ID)
	}
	if cfg.Logging.Level != "debug" {
		t.Fatalf("Logging.Level = %q, want debug (env override should win over TOML)", cfg.Logging.Level)
	}

	// Explicit path takes precedence over JOY_CONNECT_CONFIG.
	explicitCfg, err := LoadEngine(otherEngFile, engLookup)
	if err != nil {
		t.Fatalf("LoadEngine explicit: %v", err)
	}
	if explicitCfg.Server.ID != "from-explicit-flag" {
		t.Fatalf("explicit Server.ID = %q, want from-explicit-flag", explicitCfg.Server.ID)
	}

	// Whitespace-only env var falls back cleanly to defaults.
	blankCfg, err := LoadEngine("", func(k string) (string, bool) {
		if k == EnvEngineConfigPath {
			return "   ", true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("LoadEngine blank env: %v", err)
	}
	if blankCfg.Server.ID != "node-1" {
		t.Fatalf("blank env Server.ID = %q, want node-1", blankCfg.Server.ID)
	}

	// Designer & Viewer BFF config paths from env.
	desFile := filepath.Join(dir, "designer.toml")
	if err := os.WriteFile(desFile, []byte("app = \"designer\"\n[server]\nlisten = \"127.0.0.1:9444\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	desCfg, err := LoadBFF("designer", "", func(k string) (string, bool) {
		if k == EnvDesignerConfigPath {
			return desFile, true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("LoadBFF designer via env: %v", err)
	}
	if desCfg.Server.Listen != "127.0.0.1:9444" {
		t.Fatalf("designer Listen = %q, want 127.0.0.1:9444", desCfg.Server.Listen)
	}

	viewFile := filepath.Join(dir, "viewer.toml")
	if err := os.WriteFile(viewFile, []byte("app = \"viewer\"\n[server]\nlisten = \"127.0.0.1:9445\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	viewCfg, err := LoadBFF("viewer", "", func(k string) (string, bool) {
		if k == EnvViewerConfigPath {
			return viewFile, true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("LoadBFF viewer via env: %v", err)
	}
	if viewCfg.Server.Listen != "127.0.0.1:9445" {
		t.Fatalf("viewer Listen = %q, want 127.0.0.1:9445", viewCfg.Server.Listen)
	}

	// MLLP Proxy config path from env.
	proxyFile := filepath.Join(dir, "proxy.toml")
	proxyTOML := "[[tunnels]]\nname = \"env-tunnel\"\nlisten = \"127.0.0.1:6661\"\ntarget = \"upstream:6662\"\n"
	if err := os.WriteFile(proxyFile, []byte(proxyTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	proxyCfg, err := LoadProxy("", func(k string) (string, bool) {
		if k == EnvProxyConfigPath {
			return proxyFile, true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("LoadProxy via env: %v", err)
	}
	if len(proxyCfg.Tunnels) != 1 || proxyCfg.Tunnels[0].Name != "env-tunnel" {
		t.Fatalf("unexpected proxy tunnels: %+v", proxyCfg.Tunnels)
	}
}

func FuzzParseByteSize(f *testing.F) {
	for _, seed := range []string{"", "0", "64MiB", "256KiB", "2GiB", "-1B", "999999999999TiB", "10MB", "abc"} {
		f.Add(seed)
	}
	f.Fuzz(func(_ *testing.T, s string) {
		_, _ = ParseByteSize(s)
	})
}

func FuzzParseDuration(f *testing.F) {
	for _, seed := range []string{"", "0s", "30s", "168h", "-5s", "10m5s", "bad"} {
		f.Add(seed)
	}
	f.Fuzz(func(_ *testing.T, s string) {
		_, _ = ParseDuration(s)
	})
}

func TestSecurityValidationHardening(t *testing.T) {
	// Default Postgres SSLMode must be verify-full; Audit.DB must be empty (resolved under data_dir).
	def := DefaultEngineConfig()
	if def.Storage.Postgres.SSLMode != "verify-full" {
		t.Fatalf("default postgres ssl_mode = %q, want verify-full", def.Storage.Postgres.SSLMode)
	}
	if def.Audit.DB != "" {
		t.Fatalf("default audit.db = %q, want empty", def.Audit.DB)
	}

	// Reject insecure postgres ssl_mode values.
	for _, mode := range []string{"disable", "allow", "prefer", "bogus"} {
		_, err := LoadEngineBytes([]byte("[storage]\nbackend = \"postgres\"\n[storage.postgres]\ndsn = \"postgres://localhost/jc\"\nssl_mode = \""+mode+"\"\n"), nil)
		if err == nil {
			t.Errorf("expected postgres ssl_mode=%q to be rejected", mode)
		}
	}
	// Accept valid strict modes.
	for _, mode := range []string{"require", "verify-ca", "verify-full"} {
		_, err := LoadEngineBytes([]byte("[storage]\nbackend = \"postgres\"\n[storage.postgres]\ndsn = \"postgres://localhost/jc\"\nssl_mode = \""+mode+"\"\n"), nil)
		if err != nil {
			t.Errorf("expected postgres ssl_mode=%q to be accepted, got %v", mode, err)
		}
	}
	// Reject postgres dsn secret mismatch syntax.
	if _, err := LoadEngineBytes([]byte("[storage]\nbackend = \"postgres\"\n[storage.postgres]\ndsn = \"${secret: }\"\n"), nil); err == nil {
		t.Error("expected malformed postgres secret ref to be rejected")
	}

	// WebAuthn origin prefix bypass (http://localhost.attacker.example) must fail.
	if _, err := LoadEngineBytes([]byte("[auth.webauthn]\nenabled = true\nrp_id = \"localhost\"\nrp_origins = [\"http://localhost.attacker.example\"]\n"), nil); err == nil {
		t.Error("expected WebAuthn origin prefix bypass to be rejected")
	}

	// Proxy InsecureSkipVerify requires i_understand = true; mismatched cert/key rejected.
	if _, err := LoadProxyBytes([]byte("[[tunnels]]\nname = \"t1\"\nlisten = \"127.0.0.1:6661\"\ntarget = \"h:6661\"\n[tunnels.tls]\ninsecure_skip_verify = true\n"), nil); err == nil {
		t.Error("expected proxy insecure_skip_verify without i_understand to fail")
	}
	if _, err := LoadProxyBytes([]byte("[[tunnels]]\nname = \"t1\"\nlisten = \"127.0.0.1:6661\"\ntarget = \"h:6661\"\n[tunnels.tls]\ninsecure_skip_verify = true\ni_understand = true\n"), nil); err != nil {
		t.Errorf("expected proxy insecure_skip_verify with i_understand=true to pass, got %v", err)
	}
	if _, err := LoadProxyBytes([]byte("[[tunnels]]\nname = \"t1\"\nlisten = \"127.0.0.1:6661\"\ntarget = \"h:6661\"\n[tunnels.tls]\ncert_file = \"only-cert.pem\"\n"), nil); err == nil {
		t.Error("expected proxy mismatched cert_file/key_file to fail")
	}
}
