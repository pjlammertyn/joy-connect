// SPDX-License-Identifier: MPL-2.0

package config

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

var windowPattern = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d$`)

// ValidateEngine validates all fields in EngineConfig and returns field-path errors if invalid.
func ValidateEngine(cfg *EngineConfig) error {
	var fe []errs.FieldError
	add := func(pointer, code, msg string) {
		fe = append(fe, errs.FieldError{Pointer: pointer, Code: code, Message: msg})
	}

	if strings.TrimSpace(cfg.Server.ID) == "" {
		add("/server/id", "required", "server.id must not be empty")
	}
	if strings.TrimSpace(cfg.Server.HTTP.Listen) == "" {
		add("/server/http/listen", "required", "server.http.listen must not be empty")
	}
	if cfg.Server.HTTP.ReadHeaderTimeout <= 0 {
		add("/server/http/read_header_timeout", "out_of_range", "must be > 0")
	}
	if cfg.Server.HTTP.IdleTimeout <= 0 {
		add("/server/http/idle_timeout", "out_of_range", "must be > 0")
	}
	if cfg.Server.HTTP.MaxHeaderBytes <= 0 {
		add("/server/http/max_header_bytes", "out_of_range", "must be > 0")
	}
	validateTLSFiles("/server/http/tls", cfg.Server.HTTP.TLS, add)

	if strings.TrimSpace(cfg.Storage.DataDir) == "" {
		add("/storage/data_dir", "required", "storage.data_dir must not be empty")
	}
	backend := strings.ToLower(strings.TrimSpace(cfg.Storage.Backend))
	if backend == "" {
		backend = "sqlite"
	}
	switch backend {
	case "sqlite":
		if strings.TrimSpace(cfg.Storage.SQLite.Path) == "" {
			add("/storage/sqlite/path", "required", "storage.sqlite.path must not be empty")
		}
		switch cfg.Storage.SQLite.Durability {
		case "full", "normal":
		default:
			add("/storage/sqlite/durability", "invalid_enum", "must be \"full\" or \"normal\"")
		}
		if cfg.Storage.SQLite.ReaderPool < 1 {
			add("/storage/sqlite/reader_pool", "out_of_range", "must be >= 1")
		}
	case "postgres":
		dsnStr := strings.TrimSpace(string(cfg.Storage.Postgres.DSN))
		hasDSNFile := strings.TrimSpace(cfg.Storage.Postgres.DSNFile) != ""
		hasDSNEnv := strings.TrimSpace(cfg.Storage.Postgres.DSNEnv) != ""
		if dsnStr == "" && !hasDSNFile && !hasDSNEnv {
			add("/storage/postgres/dsn", "required", "one of storage.postgres.dsn, dsn_file, or dsn_env is required when storage.backend = \"postgres\"")
		} else if dsnStr != "" && strings.HasPrefix(dsnStr, "${") {
			if err := cfg.Storage.Postgres.DSN.ValidateSyntax(); err != nil {
				add("/storage/postgres/dsn", "invalid_secret_ref", err.Error())
			}
		}
		if sm := strings.ToLower(strings.TrimSpace(cfg.Storage.Postgres.SSLMode)); sm != "" {
			switch sm {
			case "verify-full", "verify-ca", "require":
			default:
				add("/storage/postgres/ssl_mode", "invalid_enum", "must be \"verify-full\", \"verify-ca\", or \"require\"")
			}
		}
		if cfg.Storage.Postgres.MaxOpenConns < 1 {
			add("/storage/postgres/max_open_conns", "out_of_range", "must be >= 1")
		}
		if cfg.Storage.Postgres.MaxIdleConns < 0 {
			add("/storage/postgres/max_idle_conns", "out_of_range", "must be >= 0")
		}
		if cfg.Storage.Postgres.ConnMaxLifetime < 0 {
			add("/storage/postgres/conn_max_lifetime", "out_of_range", "must be >= 0")
		}
	default:
		add("/storage/backend", "invalid_enum", "must be \"sqlite\" or \"postgres\"")
	}
	if cfg.Storage.MessageLog.FlushInterval <= 0 {
		add("/storage/message_log/flush_interval", "out_of_range", "must be > 0")
	}
	if cfg.Storage.MessageLog.FlushMaxBytes <= 0 {
		add("/storage/message_log/flush_max_bytes", "out_of_range", "must be > 0")
	}
	if cfg.Storage.MessageLog.RowGroupRows < 1 {
		add("/storage/message_log/row_group_rows", "out_of_range", "must be >= 1")
	}
	switch cfg.Storage.MessageLog.Compression {
	case "zstd", "none":
	default:
		add("/storage/message_log/compression", "invalid_enum", "must be \"zstd\" or \"none\"")
	}
	if cfg.Storage.MessageLog.Compaction.TargetBytes <= 0 {
		add("/storage/message_log/compaction/target_bytes", "out_of_range", "must be > 0")
	}
	if w := cfg.Storage.MessageLog.Compaction.Window; w != "" && !windowPattern.MatchString(w) {
		add("/storage/message_log/compaction/window", "invalid_format", "must match HH:MM-HH:MM (24h)")
	}
	if fpr := cfg.Storage.MessageLog.Bloom.FalsePositiveRate; fpr <= 0 || fpr >= 1 {
		add("/storage/message_log/bloom/false_positive_rate", "out_of_range", "must be in (0, 1)")
	}
	if cfg.Storage.MessageLog.Bloom.MaxBytesPerField <= 0 {
		add("/storage/message_log/bloom/max_bytes_per_field", "out_of_range", "must be > 0")
	}
	if tfpr := cfg.Storage.MessageLog.Bloom.TrigramFalsePositiveRate; tfpr <= 0 || tfpr >= 1 {
		add("/storage/message_log/bloom/trigram_false_positive_rate", "out_of_range", "must be in (0, 1)")
	}
	if cfg.Storage.MessageLog.Bloom.TrigramMaxBytesPerStage <= 0 {
		add("/storage/message_log/bloom/trigram_max_bytes_per_stage", "out_of_range", "must be > 0")
	}
	if cfg.Storage.Search.MaxConcurrent < 1 {
		add("/storage/search/max_concurrent", "out_of_range", "must be >= 1")
	}
	if cfg.Storage.Search.Timeout <= 0 {
		add("/storage/search/timeout", "out_of_range", "must be > 0")
	}
	if cfg.Storage.Search.MaxPayloadBytes <= 0 {
		add("/storage/search/max_payload_bytes", "out_of_range", "must be > 0")
	}

	switch cfg.Secrets.Provider {
	case "file":
		if strings.TrimSpace(cfg.Secrets.MasterKeyFile) == "" {
			add("/secrets/master_key_file", "required", "required when secrets.provider = \"file\"")
		}
	case "env":
		if strings.TrimSpace(cfg.Secrets.MasterKeyEnv) == "" {
			add("/secrets/master_key_env", "required", "required when secrets.provider = \"env\"")
		}
	default:
		add("/secrets/provider", "invalid_enum", "must be \"file\" or \"env\"")
	}

	validateLogging("/logging", cfg.Logging, add)

	if cfg.Retention.DefaultDays < 0 {
		add("/retention/default_days", "out_of_range", "must be >= 0")
	}
	if cfg.Retention.DefaultContentDays < 0 {
		add("/retention/default_content_days", "out_of_range", "must be >= 0")
	} else if cfg.Retention.DefaultContentDays > 0 && cfg.Retention.DefaultDays > 0 && cfg.Retention.DefaultContentDays >= cfg.Retention.DefaultDays {
		add("/retention/default_content_days", "out_of_range", "must be less than retention.default_days")
	}
	if cfg.Engine.ScriptTimeout <= 0 {
		add("/engine/script_timeout", "out_of_range", "must be > 0")
	}
	if cfg.Engine.MaxScriptMemoryMB < 1 {
		add("/engine/max_script_memory_mb", "out_of_range", "must be >= 1")
	}
	if cfg.Engine.LuaPoolSizePerScript < 1 {
		add("/engine/lua_pool_size_per_script", "out_of_range", "must be >= 1")
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Engine.ScriptSandbox)) {
	case "", "inprocess", "wasm", "subprocess":
	default:
		add("/engine/script_sandbox", "invalid_enum", "must be inprocess, wasm, or subprocess")
	}
	if cfg.Engine.MaxInflightBytes <= 0 {
		add("/engine/max_inflight_bytes", "out_of_range", "must be > 0")
	}
	if cfg.API.MaxBody <= 0 {
		add("/api/max_body", "out_of_range", "must be > 0")
	}
	if cfg.API.IdempotencyTTL <= 0 {
		add("/api/idempotency_ttl", "out_of_range", "must be > 0")
	}
	if cfg.API.RateLimit.PerPrincipalPerMin < 1 {
		add("/api/rate_limit/per_principal_per_min", "out_of_range", "must be >= 1")
	}
	if cfg.API.RateLimit.Burst < 1 {
		add("/api/rate_limit/burst", "out_of_range", "must be >= 1")
	}
	for _, orig := range cfg.API.CORS.AllowedOrigins {
		if strings.TrimSpace(orig) == "*" {
			add("/api/cors/allowed_origins", "insecure_value", "wildcard '*' is forbidden with credentialed CORS")
			break
		}
	}

	switch cfg.Auth.MFA {
	case "off", "optional", "required_for_roles", "required":
	default:
		add("/auth/mfa", "invalid_enum", "must be off, optional, required_for_roles, or required")
	}
	profile := strings.ToLower(strings.TrimSpace(cfg.Security.Profile))
	switch profile {
	case "", "standard", "production", "strict":
	default:
		add("/security/profile", "invalid_enum", "must be standard, production, or strict")
	}
	if profile == "production" || profile == "strict" {
		if cfg.Server.HTTP.AllowPlaintextLoopback {
			add("/server/http/allow_plaintext_loopback", "insecure_value", "allow_plaintext_loopback is forbidden under security.profile=production")
		}
		if cfg.Auth.MFA == "off" {
			add("/auth/mfa", "insecure_value", "auth.mfa=off is forbidden under security.profile=production")
		}
	}
	if cfg.Auth.Password.MinLength < 8 || cfg.Auth.Password.MinLength > 128 {
		add("/auth/password/min_length", "out_of_range", "must be between 8 and 128")
	}
	if cfg.Auth.Password.Argon2.MemoryKiB < 16384 {
		add("/auth/password/argon2/memory_kib", "out_of_range", "must be >= 16384 KiB")
	}
	if cfg.Auth.Password.Argon2.Iterations < 1 {
		add("/auth/password/argon2/iterations", "out_of_range", "must be >= 1")
	}
	if cfg.Auth.Password.Argon2.Parallelism < 1 {
		add("/auth/password/argon2/parallelism", "out_of_range", "must be >= 1")
	}
	if cfg.Auth.Token.DefaultDays < 1 || cfg.Auth.Token.MaxDays < cfg.Auth.Token.DefaultDays {
		add("/auth/token/max_days", "out_of_range", "must be >= auth.token.default_days >= 1")
	}
	if err := cfg.Auth.OIDC.ClientSecretRef.ValidateSyntax(); err != nil {
		add("/auth/oidc/client_secret_ref", "invalid_secret_ref", err.Error())
	}
	if ru := strings.TrimSpace(cfg.Auth.OIDC.RedirectURL); ru != "" {
		parsed, err := url.Parse(ru)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && !(parsed.Scheme == "http" && isLoopbackHostName(parsed.Hostname()))) {
			add("/auth/oidc/redirect_url", "insecure_value", "auth.oidc.redirect_url must use https:// (or loopback http for local dev)")
		}
	}
	if err := cfg.Auth.LDAP.BindPasswordRef.ValidateSyntax(); err != nil {
		add("/auth/ldap/bind_password_ref", "invalid_secret_ref", err.Error())
	}
	if cfg.Auth.LDAP.Enabled && !cfg.Auth.LDAP.StartTLS && !strings.HasPrefix(strings.ToLower(cfg.Auth.LDAP.URL), "ldaps://") {
		if !cfg.Auth.LDAP.InsecureAllowPlaintext || !cfg.Auth.LDAP.IUnderstand {
			add("/auth/ldap/start_tls", "insecure_value", "plaintext LDAP requires both insecure_allow_plaintext=true and i_understand=true")
		}
	}
	validateWebAuthnConfig(cfg.Auth.WebAuthn, add)
	if cfg.Audit.RetentionDays < 1 {
		add("/audit/retention_days", "out_of_range", "must be >= 1")
	}
	validateClusterConfig(cfg.Cluster, backend, add)
	validateOTelConfig(cfg.Telemetry.OTel, add)

	if len(fe) > 0 {
		return errs.Validation("invalid engine configuration", fe...)
	}
	return nil
}

// ValidateBFF validates BFFConfig for designer or viewer.
func ValidateBFF(cfg *BFFConfig) error {
	var fe []errs.FieldError
	add := func(pointer, code, msg string) {
		fe = append(fe, errs.FieldError{Pointer: pointer, Code: code, Message: msg})
	}
	switch cfg.App {
	case "designer", "viewer":
	default:
		add("/app", "invalid_enum", "must be \"designer\" or \"viewer\"")
	}
	if strings.TrimSpace(cfg.Server.Listen) == "" {
		add("/server/listen", "required", "server.listen must not be empty")
	}
	if strings.TrimSpace(cfg.Engine.URL) == "" {
		add("/engine/url", "required", "engine.url must not be empty")
	}
	validateTLSFiles("/server/tls", cfg.Server.TLS, add)
	validateTLSFiles("/engine/tls", cfg.Engine.TLS, add)
	validateLogging("/logging", cfg.Logging, add)

	if len(fe) > 0 {
		return errs.Validation("invalid BFF configuration", fe...)
	}
	return nil
}

// ValidateProxy validates ProxyConfig per docs/spec/mllp-proxy.md.
func ValidateProxy(cfg *ProxyConfig) error {
	var fe []errs.FieldError
	add := func(pointer, code, msg string) {
		fe = append(fe, errs.FieldError{Pointer: pointer, Code: code, Message: msg})
	}
	validateLogging("/logging", cfg.Logging, add)

	if cfg.Admin.Listen != "" && !isLoopbackListen(cfg.Admin.Listen) {
		add("/admin/listen", "insecure_value", "admin.listen must bind to a loopback address")
	}
	seenNames := make(map[string]struct{}, len(cfg.Tunnels))
	for i, tun := range cfg.Tunnels {
		prefix := "/tunnels/" + strconv.Itoa(i)
		if strings.TrimSpace(tun.Name) == "" {
			add(prefix+"/name", "required", "tunnel name must not be empty")
		} else {
			if _, dup := seenNames[tun.Name]; dup {
				add(prefix+"/name", "duplicate", fmt.Sprintf("duplicate tunnel name %q", tun.Name))
			}
			seenNames[tun.Name] = struct{}{}
		}
		if strings.TrimSpace(tun.Listen) == "" {
			add(prefix+"/listen", "required", "listen address must not be empty")
		} else if !tun.AllowNonLoopback && !isLoopbackListen(tun.Listen) {
			add(prefix+"/listen", "insecure_value", "tunnel listen must be loopback unless allow_non_loopback=true")
		}
		if strings.TrimSpace(tun.Target) == "" {
			add(prefix+"/target", "required", "target address must not be empty")
		}
		switch tun.Mode {
		case "mllp", "tcp":
		default:
			add(prefix+"/mode", "invalid_enum", "must be \"mllp\" or \"tcp\"")
		}
		if tun.MaxConnections < 1 {
			add(prefix+"/max_connections", "out_of_range", "must be >= 1")
		}
		if tun.MaxMessageSize <= 0 {
			add(prefix+"/max_message_size", "out_of_range", "must be > 0")
		}
		if tun.TLS.MinVersion != "1.2" && tun.TLS.MinVersion != "1.3" {
			add(prefix+"/tls/min_version", "invalid_enum", "must be \"1.2\" or \"1.3\"")
		}
		validateTLSFiles(prefix+"/tls", TLSConfig{CertFile: tun.TLS.CertFile, KeyFile: tun.TLS.KeyFile}, add)
		if tun.TLS.InsecureSkipVerify && !tun.TLS.IUnderstand {
			add(prefix+"/tls/insecure_skip_verify", "insecure_value", "insecure_skip_verify requires i_understand=true")
		}
	}

	if len(fe) > 0 {
		return errs.Validation("invalid mllp-proxy configuration", fe...)
	}
	return nil
}

func validateClusterConfig(c ClusterConfig, backend string, add func(string, string, string)) {
	if !c.Enabled {
		return
	}
	if backend != "postgres" {
		add("/cluster/enabled", "invalid_state", "cluster HA mode requires storage.backend = \"postgres\"")
	}
	if c.LeaseTTL <= 0 {
		add("/cluster/lease_ttl", "out_of_range", "must be > 0")
	}
	if c.RenewInterval <= 0 || (c.LeaseTTL > 0 && c.RenewInterval >= c.LeaseTTL) {
		add("/cluster/renew_interval", "out_of_range", "must be > 0 and < cluster.lease_ttl")
	}
	if c.HeartbeatInterval <= 0 {
		add("/cluster/heartbeat_interval", "out_of_range", "must be > 0")
	}
	if c.NodeTTL <= 0 || (c.HeartbeatInterval > 0 && c.NodeTTL <= c.HeartbeatInterval) {
		add("/cluster/node_ttl", "out_of_range", "must be > cluster.heartbeat_interval")
	}
	if c.EventPollInterval <= 0 {
		add("/cluster/event_poll_interval", "out_of_range", "must be > 0")
	}
}

func validateOTelConfig(o OTelConfig, add func(string, string, string)) {
	if o.SampleRatio < 0 || o.SampleRatio > 1 {
		add("/telemetry/otel/sample_ratio", "out_of_range", "must be in [0, 1]")
	}
	switch strings.ToLower(strings.TrimSpace(o.Protocol)) {
	case "", "http", "grpc":
	default:
		add("/telemetry/otel/protocol", "invalid_enum", "must be \"http\" or \"grpc\"")
	}
	if !o.Enabled {
		return
	}
	if strings.TrimSpace(o.Endpoint) == "" {
		add("/telemetry/otel/endpoint", "required", "telemetry.otel.endpoint must not be empty when enabled")
	}
	if o.ExportInterval <= 0 {
		add("/telemetry/otel/export_interval", "out_of_range", "must be > 0")
	}
	validateTLSFiles("/telemetry/otel/tls", o.TLS, add)
}

func validateWebAuthnConfig(w WebAuthnConfig, add func(string, string, string)) {
	switch strings.ToLower(strings.TrimSpace(w.UserVerification)) {
	case "", "preferred", "required", "discouraged":
	default:
		add("/auth/webauthn/user_verification", "invalid_enum", "must be preferred, required, or discouraged")
	}
	for _, act := range w.StepUpRequired {
		switch strings.TrimSpace(act) {
		case "message:read_content", "secrets:write", "approvals":
		default:
			add("/auth/webauthn/step_up_required", "invalid_enum", fmt.Sprintf("unsupported step_up_required action %q", act))
		}
	}
	if w.StepUpTTL < 0 {
		add("/auth/webauthn/step_up_ttl", "out_of_range", "must be >= 0")
	}
	if !w.Enabled {
		return
	}
	if strings.TrimSpace(w.RPID) == "" {
		add("/auth/webauthn/rp_id", "required", "auth.webauthn.rp_id must not be empty when enabled")
	}
	if len(w.RPOrigins) == 0 {
		add("/auth/webauthn/rp_origins", "required", "auth.webauthn.rp_origins must contain at least one pinned origin when enabled")
	}
	for _, orig := range w.RPOrigins {
		parsed, err := url.Parse(strings.TrimSpace(orig))
		var okHTTPS, okLoopback bool
		if err == nil && parsed != nil {
			scheme := strings.ToLower(parsed.Scheme)
			host := strings.ToLower(parsed.Hostname())
			okHTTPS = scheme == "https" && host != ""
			okLoopback = scheme == "http" && isLoopbackHostName(host)
		}
		if !okHTTPS && !okLoopback {
			add("/auth/webauthn/rp_origins", "insecure_value", fmt.Sprintf("webauthn origin %q must use https:// (or loopback http for local dev)", orig))
		}
	}
}

func isLoopbackHostName(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validateLogging(prefix string, l LoggingConfig, add func(string, string, string)) {
	switch strings.ToLower(l.Level) {
	case "debug", "info", "warn", "error":
	default:
		add(prefix+"/level", "invalid_enum", "must be debug, info, warn, or error")
	}
	switch strings.ToLower(l.Format) {
	case "json", "text":
	default:
		add(prefix+"/format", "invalid_enum", "must be json or text")
	}
}

func validateTLSFiles(prefix string, t TLSConfig, add func(string, string, string)) {
	hasCert := strings.TrimSpace(t.CertFile) != ""
	hasKey := strings.TrimSpace(t.KeyFile) != ""
	if hasCert != hasKey {
		add(prefix, "invalid_pair", "cert_file and key_file must both be set or both be empty")
	}
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
