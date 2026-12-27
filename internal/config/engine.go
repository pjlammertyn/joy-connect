// SPDX-License-Identifier: MPL-2.0

package config

import "time"

// EngineConfig represents joy-connect.toml (SPEC §12.1, api.md §13, engine.md §14).
type EngineConfig struct {
	Server     ServerConfig     `toml:"server" json:"server"`
	Storage    StorageConfig    `toml:"storage" json:"storage"`
	Secrets    SecretsConfig    `toml:"secrets" json:"secrets"`
	Logging    LoggingConfig    `toml:"logging" json:"logging"`
	Retention  RetentionConfig  `toml:"retention" json:"retention"`
	Engine     EngineRunConfig  `toml:"engine" json:"engine"`
	API        APIConfig        `toml:"api" json:"api"`
	Operations OperationsConfig `toml:"operations" json:"operations"`
	Auth       AuthConfig       `toml:"auth" json:"auth"`
	Security   SecurityConfig   `toml:"security" json:"security"`
	Audit      AuditConfig      `toml:"audit" json:"audit"`
	Metrics    MetricsConfig    `toml:"metrics" json:"metrics"`
	Cluster    ClusterConfig    `toml:"cluster" json:"cluster"`
	Telemetry  TelemetryConfig  `toml:"telemetry" json:"telemetry"`
}

type ServerConfig struct {
	ID   string     `toml:"id" json:"id"`
	HTTP HTTPConfig `toml:"http" json:"http"`
}

type HTTPConfig struct {
	Listen                 string    `toml:"listen" json:"listen"`
	AllowPlaintextLoopback bool      `toml:"allow_plaintext_loopback" json:"allow_plaintext_loopback"`
	ReadHeaderTimeout      Duration  `toml:"read_header_timeout" json:"read_header_timeout"`
	IdleTimeout            Duration  `toml:"idle_timeout" json:"idle_timeout"`
	MaxHeaderBytes         ByteSize  `toml:"max_header_bytes" json:"max_header_bytes"`
	TrustedProxies         []string  `toml:"trusted_proxies" json:"trusted_proxies"`
	TrustedBFFCerts        []string  `toml:"trusted_bff_certs" json:"trusted_bff_certs"`
	TLS                    TLSConfig `toml:"tls" json:"tls"`
}

type TLSConfig struct {
	CertFile     string `toml:"cert_file" json:"cert_file"`
	KeyFile      string `toml:"key_file" json:"key_file"`
	ClientCAFile string `toml:"client_ca_file" json:"client_ca_file"`
}

type StorageConfig struct {
	Backend            string           `toml:"backend" json:"backend"` // sqlite (default) | postgres
	DataDir            string           `toml:"data_dir" json:"data_dir"`
	ErrorHold          Duration         `toml:"error_hold" json:"error_hold"`
	BlobHMACAddressing bool             `toml:"blob_hmac_addressing" json:"blob_hmac_addressing"`
	SQLite             SQLiteConfig     `toml:"sqlite" json:"sqlite"`
	Postgres           PostgresConfig   `toml:"postgres" json:"postgres"`
	MessageLog         MessageLogConfig `toml:"message_log" json:"message_log"`
	Search             SearchConfig     `toml:"search" json:"search"`
}

type PostgresConfig struct {
	DSN             SecretRef `toml:"dsn" json:"dsn"`
	DSNFile         string    `toml:"dsn_file" json:"dsn_file"`
	DSNEnv          string    `toml:"dsn_env" json:"dsn_env"`
	MaxOpenConns    int       `toml:"max_open_conns" json:"max_open_conns"`
	MaxIdleConns    int       `toml:"max_idle_conns" json:"max_idle_conns"`
	ConnMaxLifetime Duration  `toml:"conn_max_lifetime" json:"conn_max_lifetime"`
	SSLMode         string    `toml:"ssl_mode" json:"ssl_mode"`
	Schema          string    `toml:"schema" json:"schema"`
}

type ClusterConfig struct {
	Enabled           bool     `toml:"enabled" json:"enabled"`
	LeaseTTL          Duration `toml:"lease_ttl" json:"lease_ttl"`
	RenewInterval     Duration `toml:"renew_interval" json:"renew_interval"`
	HeartbeatInterval Duration `toml:"heartbeat_interval" json:"heartbeat_interval"`
	NodeTTL           Duration `toml:"node_ttl" json:"node_ttl"`
	EventPollInterval Duration `toml:"event_poll_interval" json:"event_poll_interval"`
	SharedDataDir     string   `toml:"shared_data_dir" json:"shared_data_dir"`
	AdvertiseURL      string   `toml:"advertise_url" json:"advertise_url"`
}

type TelemetryConfig struct {
	OTel OTelConfig `toml:"otel" json:"otel"`
}

type OTelConfig struct {
	Enabled        bool              `toml:"enabled" json:"enabled"`
	Protocol       string            `toml:"protocol" json:"protocol"` // http | grpc
	Endpoint       string            `toml:"endpoint" json:"endpoint"`
	ServiceName    string            `toml:"service_name" json:"service_name"`
	SampleRatio    float64           `toml:"sample_ratio" json:"sample_ratio"`
	ExportInterval Duration          `toml:"export_interval" json:"export_interval"`
	Headers        map[string]string `toml:"headers" json:"headers"`
	Insecure       bool              `toml:"insecure" json:"insecure"`
	TLS            TLSConfig         `toml:"tls" json:"tls"`
	PropagateHL7   bool              `toml:"propagate_hl7" json:"propagate_hl7"`
}

type SQLiteConfig struct {
	Path       string `toml:"path" json:"path"`
	Durability string `toml:"durability" json:"durability"`
	ReaderPool int    `toml:"reader_pool" json:"reader_pool"`
}

type MessageLogConfig struct {
	FlushInterval Duration         `toml:"flush_interval" json:"flush_interval"`
	FlushMaxBytes ByteSize         `toml:"flush_max_bytes" json:"flush_max_bytes"`
	RowGroupRows  int              `toml:"row_group_rows" json:"row_group_rows"`
	Compression   string           `toml:"compression" json:"compression"`
	Compaction    CompactionConfig `toml:"compaction" json:"compaction"`
	Bloom         BloomConfig      `toml:"bloom" json:"bloom"`
}

type CompactionConfig struct {
	Enabled     bool     `toml:"enabled" json:"enabled"`
	TargetBytes ByteSize `toml:"target_bytes" json:"target_bytes"`
	Window      string   `toml:"window" json:"window"`
}

type BloomConfig struct {
	FalsePositiveRate        float64  `toml:"false_positive_rate" json:"false_positive_rate"`
	MaxBytesPerField         ByteSize `toml:"max_bytes_per_field" json:"max_bytes_per_field"`
	TrigramFalsePositiveRate float64  `toml:"trigram_false_positive_rate" json:"trigram_false_positive_rate"`
	TrigramMaxBytesPerStage  ByteSize `toml:"trigram_max_bytes_per_stage" json:"trigram_max_bytes_per_stage"`
}

type SearchConfig struct {
	MaxConcurrent   int      `toml:"max_concurrent" json:"max_concurrent"`
	Timeout         Duration `toml:"timeout" json:"timeout"`
	MaxPayloadBytes ByteSize `toml:"max_payload_bytes" json:"max_payload_bytes"`
}

type SecretsConfig struct {
	Provider      string `toml:"provider" json:"provider"`
	MasterKeyFile string `toml:"master_key_file" json:"master_key_file"`
	MasterKeyEnv  string `toml:"master_key_env" json:"master_key_env"`
}

type LoggingConfig struct {
	Level  string `toml:"level" json:"level"`
	Format string `toml:"format" json:"format"`
}

type RetentionConfig struct {
	DefaultDays        int `toml:"default_days" json:"default_days"`
	DefaultContentDays int `toml:"default_content_days" json:"default_content_days"`
}

type EngineRunConfig struct {
	ScriptTimeout        Duration `toml:"script_timeout" json:"script_timeout"`
	MaxScriptMemoryMB    int      `toml:"max_script_memory_mb" json:"max_script_memory_mb"`
	LuaPoolSizePerScript int      `toml:"lua_pool_size_per_script" json:"lua_pool_size_per_script"`
	ScriptSandbox        string   `toml:"script_sandbox" json:"script_sandbox"` // inprocess | wasm | subprocess
	AllowGlobalMap       bool     `toml:"allow_global_map" json:"allow_global_map"`
	MaxInflightBytes     ByteSize `toml:"max_inflight_bytes" json:"max_inflight_bytes"`
	StopGrace            Duration `toml:"stop_grace" json:"stop_grace"`
	ProcessingGrace      Duration `toml:"processing_grace" json:"processing_grace"`
	SendGrace            Duration `toml:"send_grace" json:"send_grace"`
	OperationTimeout     Duration `toml:"operation_timeout" json:"operation_timeout"`
	AutoRestart          bool     `toml:"auto_restart" json:"auto_restart"`
	UnitSlowMS           int      `toml:"unit_slow_ms" json:"unit_slow_ms"`
	LeaseReaperInterval  Duration `toml:"lease_reaper_interval" json:"lease_reaper_interval"`
}

type APIConfig struct {
	MaxBody        ByteSize        `toml:"max_body" json:"max_body"`
	IdempotencyTTL Duration        `toml:"idempotency_ttl" json:"idempotency_ttl"`
	RateLimit      RateLimitConfig `toml:"rate_limit" json:"rate_limit"`
	CORS           CORSConfig      `toml:"cors" json:"cors"`
	SSE            SSEConfig       `toml:"sse" json:"sse"`
}

type RateLimitConfig struct {
	PerPrincipalPerMin int `toml:"per_principal_per_min" json:"per_principal_per_min"`
	Burst              int `toml:"burst" json:"burst"`
	LoginPerIPPerMin   int `toml:"login_per_ip_per_min" json:"login_per_ip_per_min"`
	LoginPerUserPerMin int `toml:"login_per_user_per_min" json:"login_per_user_per_min"`
}

type CORSConfig struct {
	AllowedOrigins []string `toml:"allowed_origins" json:"allowed_origins"`
}

type SSEConfig struct {
	MaxPerPrincipal int      `toml:"max_per_principal" json:"max_per_principal"`
	MaxTotal        int      `toml:"max_total" json:"max_total"`
	BufferEvents    int      `toml:"buffer_events" json:"buffer_events"`
	RingEvents      int      `toml:"ring_events" json:"ring_events"`
	RingAge         Duration `toml:"ring_age" json:"ring_age"`
}

type OperationsConfig struct {
	Retention Duration `toml:"retention" json:"retention"`
}

type AuthConfig struct {
	Local           bool           `toml:"local" json:"local"`
	MFA             string         `toml:"mfa" json:"mfa"`
	BreakglassAdmin string         `toml:"breakglass_admin" json:"breakglass_admin"`
	Password        PasswordConfig `toml:"password" json:"password"`
	Lockout         LockoutConfig  `toml:"lockout" json:"lockout"`
	Session         SessionConfig  `toml:"session" json:"session"`
	Token           TokenConfig    `toml:"token" json:"token"`
	OIDC            OIDCConfig     `toml:"oidc" json:"oidc"`
	LDAP            LDAPConfig     `toml:"ldap" json:"ldap"`
	WebAuthn        WebAuthnConfig `toml:"webauthn" json:"webauthn"`
}

type WebAuthnConfig struct {
	Enabled          bool     `toml:"enabled" json:"enabled"`
	RPDisplayName    string   `toml:"rp_display_name" json:"rp_display_name"`
	RPID             string   `toml:"rp_id" json:"rp_id"`
	RPOrigins        []string `toml:"rp_origins" json:"rp_origins"`
	UserVerification string   `toml:"user_verification" json:"user_verification"`
	StepUpRequired   []string `toml:"step_up_required" json:"step_up_required"`
	StepUpTTL        Duration `toml:"step_up_ttl" json:"step_up_ttl"`
}

type PasswordConfig struct {
	MinLength int          `toml:"min_length" json:"min_length"`
	Argon2    Argon2Config `toml:"argon2" json:"argon2"`
}

type Argon2Config struct {
	MemoryKiB   uint32 `toml:"memory_kib" json:"memory_kib"`
	Iterations  uint32 `toml:"iterations" json:"iterations"`
	Parallelism uint8  `toml:"parallelism" json:"parallelism"`
}

type LockoutConfig struct {
	Threshold int      `toml:"threshold" json:"threshold"`
	MaxDelay  Duration `toml:"max_delay" json:"max_delay"`
}

type SessionConfig struct {
	Idle       Duration `toml:"idle" json:"idle"`
	Absolute   Duration `toml:"absolute" json:"absolute"`
	MaxPerUser int      `toml:"max_per_user" json:"max_per_user"`
}

type TokenConfig struct {
	DefaultDays int `toml:"default_days" json:"default_days"`
	MaxDays     int `toml:"max_days" json:"max_days"`
}

type OIDCConfig struct {
	Enabled         bool                `toml:"enabled" json:"enabled"`
	Issuer          string              `toml:"issuer" json:"issuer"`
	ClientID        string              `toml:"client_id" json:"client_id"`
	ClientSecretRef SecretRef           `toml:"client_secret_ref" json:"client_secret_ref"`
	RedirectURL     string              `toml:"redirect_url" json:"redirect_url"`
	RoleClaim       string              `toml:"role_claim" json:"role_claim"`
	JIT             bool                `toml:"jit" json:"jit"`
	DefaultRoles    []string            `toml:"default_roles" json:"default_roles"`
	RequiredACR     string              `toml:"required_acr" json:"required_acr"`
	RoleMap         map[string][]string `toml:"role_map" json:"role_map"`
}

type LDAPConfig struct {
	Enabled                bool                `toml:"enabled" json:"enabled"`
	URL                    string              `toml:"url" json:"url"`
	StartTLS               bool                `toml:"start_tls" json:"start_tls"`
	InsecureAllowPlaintext bool                `toml:"insecure_allow_plaintext" json:"insecure_allow_plaintext"`
	IUnderstand            bool                `toml:"i_understand" json:"i_understand"`
	CAFile                 string              `toml:"ca_file" json:"ca_file"`
	Timeout                Duration            `toml:"timeout" json:"timeout"`
	BindDN                 string              `toml:"bind_dn" json:"bind_dn"`
	BindPasswordRef        SecretRef           `toml:"bind_password_ref" json:"bind_password_ref"`
	UserBaseDN             string              `toml:"user_base_dn" json:"user_base_dn"`
	UserFilter             string              `toml:"user_filter" json:"user_filter"`
	GroupBaseDN            string              `toml:"group_base_dn" json:"group_base_dn"`
	GroupFilter            string              `toml:"group_filter" json:"group_filter"`
	GroupAttr              string              `toml:"group_attr" json:"group_attr"`
	NestedGroups           bool                `toml:"nested_groups" json:"nested_groups"`
	JIT                    bool                `toml:"jit" json:"jit"`
	DefaultRoles           []string            `toml:"default_roles" json:"default_roles"`
	GroupMap               map[string][]string `toml:"group_map" json:"group_map"`
}

type SecurityConfig struct {
	Profile              string   `toml:"profile" json:"profile"` // "" | "standard" | "production" | "strict"
	SeparatePHIDuty      bool     `toml:"separate_phi_duty" json:"separate_phi_duty"`
	RequireAccessReason  bool     `toml:"require_access_reason" json:"require_access_reason"`
	FourEyes             []string `toml:"four_eyes" json:"four_eyes"`
	AllowedLocalVFSRoots []string `toml:"allowed_local_vfs_roots" json:"allowed_local_vfs_roots"`
}

type AuditConfig struct {
	DB            string            `toml:"db" json:"db"`
	RetentionDays int               `toml:"retention_days" json:"retention_days"`
	Anchor        AuditAnchorConfig `toml:"anchor" json:"anchor"`
}

type AuditAnchorConfig struct {
	Syslog string `toml:"syslog" json:"syslog"`
	Daily  bool   `toml:"daily" json:"daily"`
}

type MetricsConfig struct {
	Listen string `toml:"listen" json:"listen"`
}

// StrictProductionEngineConfig returns an EngineConfig initialized with hardened production defaults.
func StrictProductionEngineConfig() EngineConfig {
	cfg := DefaultEngineConfig()
	cfg.Security.Profile = "production"
	cfg.Security.SeparatePHIDuty = true
	cfg.Security.RequireAccessReason = true
	cfg.Security.FourEyes = []string{"flow.deploy", "secret.write", "role.write", "message.erase"}
	cfg.Engine.ScriptSandbox = "wasm"
	cfg.Auth.MFA = "required"
	cfg.Storage.BlobHMACAddressing = true
	return cfg
}

// DefaultEngineConfig returns an EngineConfig initialized with spec defaults.
func DefaultEngineConfig() EngineConfig {
	return EngineConfig{
		Server: ServerConfig{
			ID: "node-1",
			HTTP: HTTPConfig{
				Listen:            ":8443",
				ReadHeaderTimeout: Duration(10 * time.Second),
				IdleTimeout:       Duration(120 * time.Second),
				MaxHeaderBytes:    ByteSize(64 << 10),
			},
		},
		Storage: StorageConfig{
			Backend:   "sqlite",
			DataDir:   "/var/lib/joy-connect",
			ErrorHold: Duration(168 * time.Hour),
			SQLite: SQLiteConfig{
				Path:       "/var/lib/joy-connect/joy-connect.db",
				Durability: "full",
				ReaderPool: 8,
			},
			Postgres: PostgresConfig{
				MaxOpenConns:    16,
				MaxIdleConns:    4,
				ConnMaxLifetime: Duration(30 * time.Minute),
				SSLMode:         "verify-full",
			},
			MessageLog: MessageLogConfig{
				FlushInterval: Duration(10 * time.Second),
				FlushMaxBytes: ByteSize(64 << 20),
				RowGroupRows:  16384,
				Compression:   "zstd",
				Compaction: CompactionConfig{
					Enabled:     true,
					TargetBytes: ByteSize(256 << 20),
					Window:      "01:00-05:00",
				},
				Bloom: BloomConfig{
					FalsePositiveRate:        0.01,
					MaxBytesPerField:         ByteSize(256 << 10),
					TrigramFalsePositiveRate: 0.05,
					TrigramMaxBytesPerStage:  ByteSize(256 << 10),
				},
			},
			Search: SearchConfig{
				MaxConcurrent:   4,
				Timeout:         Duration(30 * time.Second),
				MaxPayloadBytes: ByteSize(2 << 30),
			},
		},
		Secrets: SecretsConfig{
			Provider:      "file",
			MasterKeyFile: "/etc/joy-connect/master.key",
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "json",
		},
		Retention: RetentionConfig{
			DefaultDays: 30,
		},
		Engine: EngineRunConfig{
			ScriptTimeout:        Duration(5 * time.Second),
			MaxScriptMemoryMB:    64,
			LuaPoolSizePerScript: 8,
			ScriptSandbox:        "inprocess",
			AllowGlobalMap:       false,
			MaxInflightBytes:     ByteSize(1 << 30),
			StopGrace:            Duration(30 * time.Second),
			ProcessingGrace:      Duration(30 * time.Second),
			SendGrace:            Duration(30 * time.Second),
			OperationTimeout:     Duration(60 * time.Second),
			AutoRestart:          true,
			UnitSlowMS:           200,
			LeaseReaperInterval:  Duration(10 * time.Second),
		},
		API: APIConfig{
			MaxBody:        ByteSize(10 << 20),
			IdempotencyTTL: Duration(24 * time.Hour),
			RateLimit: RateLimitConfig{
				PerPrincipalPerMin: 600,
				Burst:              100,
				LoginPerIPPerMin:   5,
				LoginPerUserPerMin: 10,
			},
			SSE: SSEConfig{
				MaxPerPrincipal: 5,
				MaxTotal:        500,
				BufferEvents:    1000,
				RingEvents:      10000,
				RingAge:         Duration(5 * time.Minute),
			},
		},
		Operations: OperationsConfig{
			Retention: Duration(168 * time.Hour),
		},
		Auth: AuthConfig{
			Local: true,
			MFA:   "optional",
			Password: PasswordConfig{
				MinLength: 12,
				Argon2: Argon2Config{
					MemoryKiB:   65536,
					Iterations:  3,
					Parallelism: 1,
				},
			},
			Lockout: LockoutConfig{
				Threshold: 5,
				MaxDelay:  Duration(15 * time.Minute),
			},
			Session: SessionConfig{
				Idle:       Duration(30 * time.Minute),
				Absolute:   Duration(12 * time.Hour),
				MaxPerUser: 10,
			},
			Token: TokenConfig{
				DefaultDays: 90,
				MaxDays:     365,
			},
			OIDC: OIDCConfig{
				RoleClaim:    "roles",
				DefaultRoles: []string{"viewer"},
			},
			LDAP: LDAPConfig{
				StartTLS:    true,
				Timeout:     Duration(10 * time.Second),
				UserFilter:  "(&(objectClass=person)(sAMAccountName=%s))",
				GroupFilter: "(member=%s)",
				GroupAttr:   "memberOf",
			},
			WebAuthn: WebAuthnConfig{
				RPDisplayName:    "Joy Connect",
				RPID:             "localhost",
				UserVerification: "preferred",
				StepUpTTL:        Duration(5 * time.Minute),
			},
		},
		Audit: AuditConfig{
			DB:            "",
			RetentionDays: 2555,
			Anchor: AuditAnchorConfig{
				Daily: true,
			},
		},
		Cluster: ClusterConfig{
			Enabled:           false,
			LeaseTTL:          Duration(15 * time.Second),
			RenewInterval:     Duration(5 * time.Second),
			HeartbeatInterval: Duration(5 * time.Second),
			NodeTTL:           Duration(30 * time.Second),
			EventPollInterval: Duration(500 * time.Millisecond),
		},
		Telemetry: TelemetryConfig{
			OTel: OTelConfig{
				Enabled:        false,
				Protocol:       "http",
				ServiceName:    "joy-connect-engine",
				SampleRatio:    1.0,
				ExportInterval: Duration(10 * time.Second),
			},
		},
	}
}
