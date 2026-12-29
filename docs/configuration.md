<!-- SPDX-License-Identifier: MPL-2.0 -->

# Joy Connect Configuration Reference

This document details every configuration parameter for Joy Connect's four binaries:

- `joy-connect-engine` (`joy-connect.toml`)
- `joy-connect-designer` (`designer.toml`)
- `joy-connect-viewer` (`viewer.toml`)
- `joy-connect-mllp-proxy` (`mllp-proxy.toml`)

All schemas, defaults, environment overrides, and validation rules are implemented in [`internal/config/`](../internal/config/).

---

## 1. Loading Order, Strict Parsing & Environment Overrides

### Precedence

Configuration is resolved in four steps:

1. **Built-in defaults**: `DefaultEngineConfig()`, `DefaultBFFConfig(app)`, or `DefaultProxyConfig()`.
2. **TOML file** *(optional)*: Loaded from `--config <path>`, or from the binary's config-path environment variable (`JOY_CONNECT_CONFIG`, `JOY_CONNECT_DESIGNER_CONFIG`, `JOY_CONNECT_VIEWER_CONFIG`, or `JOY_CONNECT_PROXY_CONFIG`) when `--config` is omitted. An explicit `--config` flag always overrides the environment variable. Parsing is **strict**—any unknown TOML key fails validation immediately with `unknown_field`. On `joy-connect-engine`, `joy-connect-designer`, and `joy-connect-viewer`, omitting both `--config` and the config-path env var uses built-in defaults plus field-level env overrides; `joy-connect-mllp-proxy` falls back to `mllp-proxy.toml`.
3. **Field-level environment variable overrides**: Applied on top of defaults and any loaded TOML file.
4. **Validation**: Every field is validated before the process opens storage or binds sockets.

### Environment Variable Mapping Rules

Each binary uses a distinct environment variable prefix and config-path variable:

| Binary | Config File | Config Path Env Var | Field Override Prefix |
| --- | --- | --- | --- |
| `joy-connect-engine` | `joy-connect.toml` | `JOY_CONNECT_CONFIG` | `JOY_CONNECT_` |
| `joy-connect-designer` | `designer.toml` | `JOY_CONNECT_DESIGNER_CONFIG` | `JOY_CONNECT_DESIGNER_` |
| `joy-connect-viewer` | `viewer.toml` | `JOY_CONNECT_VIEWER_CONFIG` | `JOY_CONNECT_VIEWER_` |
| `joy-connect-mllp-proxy` | `mllp-proxy.toml` | `JOY_CONNECT_PROXY_CONFIG` | `JOY_CONNECT_PROXY_` |

To form an environment variable name, join `<PREFIX>` with each nested TOML table and field name in uppercase separated by `_`:

- `server.http.allow_plaintext_loopback` → `JOY_CONNECT_SERVER_HTTP_ALLOW_PLAINTEXT_LOOPBACK=true`
- `storage.message_log.flush_interval` → `JOY_CONNECT_STORAGE_MESSAGE_LOG_FLUSH_INTERVAL=5s`
- `auth.password.argon2.memory_kib` → `JOY_CONNECT_AUTH_PASSWORD_ARGON2_MEMORY_KIB=65536`
- `engine.url` (in `designer.toml`) → `JOY_CONNECT_DESIGNER_ENGINE_URL=https://127.0.0.1:8443`

Additional rules from `internal/config/loader.go`:

- **String slices (`[]string`)**: Override with a comma-separated list (entries are whitespace-trimmed; empty entries are dropped; setting an empty string clears the slice).
- **Maps (`map[string]...`) and struct slices (`[[tunnels]]`)**: Not overridden via environment variables; configure these in TOML (`telemetry.otel.headers`, `auth.oidc.role_map`, `auth.ldap.group_map`, `tunnels`).

### Inspecting & Validating Effective Config

All four binaries provide a `check` subcommand that validates the merged configuration and prints the effective redacted output:

```sh
joy-connect-engine check --config joy-connect.toml [--json]
joy-connect-designer check --config designer.toml [--json]
joy-connect-viewer check --config viewer.toml [--json]
joy-connect-mllp-proxy check --config mllp-proxy.toml [--test-tls]
```

`FormatEffective` automatically redacts non-empty string values for keys containing `password`, `secret`, `token`, `private_key`, `passphrase`, `pin_sha256`, `dsn`, `api_key`, or `authorization`, as well as all entries under `headers`. Unresolved `${secret:<name>}` placeholders and file-path pointers (`master_key_file`, `master_key_env`, `cert_file`, `key_file`, `client_ca_file`, `ca_file`) are preserved.

---

## 2. Value Types & Master Key Formats

### `Duration`

Non-negative Go duration strings accepted by `time.ParseDuration` (units: `ns`, `us`/`µs`, `ms`, `s`, `m`, `h`), such as `"500ms"`, `"10s"`, `"30m"`, or `"168h"`. Negative durations are rejected.

### `ByteSize`

Non-negative integer with optional binary (`B`, `KiB`, `MiB`, `GiB`, `TiB`) or SI (`KB`, `MB`, `GB`, `TB`) suffix (case-insensitive), such as `"64KiB"`, `"64MiB"`, `"1GiB"`, or `"1024"`.

### `SecretRef`

Unresolved reference placeholder of the form `"${secret:<name>}"`. `internal/config` validates the syntax only; secrets are decrypted at runtime from the control-plane secrets store using the configured master key ring.

### Master Key Material (`internal/secrets/provider.go`)

Whether loaded from `secrets.master_key_file` or `secrets.master_key_env`, master key material accepts four formats:

1. **Raw 32-byte binary** (e.g. `head -c 32 /dev/urandom > master.key`).
2. **64-character hex string** (32 bytes hex-encoded).
3. **Base64-encoded 32-byte key** (standard, raw, or URL-safe base64).
4. **Keyring JSON** for zero-downtime key rotation:
   ```json
   {
     "active": 2,
     "keys": {
       "1": "<base64-or-hex-32-byte-key>",
       "2": "<base64-or-hex-32-byte-key>"
     }
   }
   ```

> **Permissions**: On Unix, `master_key_file` must have mode `0600` or `0400` (no group or world bits). On Windows, the file's NTFS DACL must only grant access to the service/current user SID, `SYSTEM`, `BUILTIN\Administrators`, `LOCAL SERVICE`, `NETWORK SERVICE`, or `CREATOR OWNER`.

---

## 3. Engine Configuration (`joy-connect.toml`)

### `[server]`, `[server.http]`, and `[server.http.tls]`

Controls node identity, API/SSE HTTP binding, Slowloris limits, trusted proxies/BFFs, and TLS/mTLS.

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `server.id` | `string` | `"node-1"` | Non-empty | Unique node identifier used in cluster coordination, `/system/info`, and telemetry `instance.id`. |
| `server.http.listen` | `string` | `":8443"` | Non-empty `host:port` | TCP bind address for the engine REST API, `/metrics`, `/healthz`, `/readyz`, and SSE endpoints. |
| `server.http.allow_plaintext_loopback` | `bool` | `false` | Loopback host only when no TLS | Permits HTTP without TLS **only** if `listen` binds to `127.0.0.1`, `::1`, or `localhost`. Non-loopback or production listeners always require `tls.cert_file` and `tls.key_file`. |
| `server.http.read_header_timeout` | `Duration` | `"10s"` | `> 0` | Maximum time allowed to read HTTP request headers (Slowloris protection). |
| `server.http.idle_timeout` | `Duration` | `"120s"` | `> 0` | Maximum idle keep-alive duration between HTTP requests. |
| `server.http.max_header_bytes` | `ByteSize` | `"64KiB"` | `> 0` | Maximum size of HTTP request headers. |
| `server.http.trusted_proxies` | `[]string` | `[]` | — | IP addresses or CIDRs of trusted reverse proxies allowed to supply forwarded client IP headers. |
| `server.http.trusted_bff_certs` | `[]string` | `[]` | — | Client certificate CNs/SANs trusted as `joy-connect-designer` or `joy-connect-viewer` BFF peers over mTLS. |
| `server.http.tls.cert_file` | `string` | `""` | Must pair with `key_file` | Path to PEM server certificate chain. TLS minimum version is enforced at TLS 1.2; hot-reloaded on Linux via `SIGHUP`. |
| `server.http.tls.key_file` | `string` | `""` | Must pair with `cert_file` | Path to PEM private key for the server certificate. |
| `server.http.tls.client_ca_file` | `string` | `""` | Valid PEM CA bundle | Optional CA bundle enabling mTLS client certificate verification (`VerifyClientCertIfGiven`) for BFFs and API clients. |

### `[storage]`

Top-level persistence settings for the control plane, live store, blobs, and Parquet archives.

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `storage.backend` | `string` | `"sqlite"` | `"sqlite"` \| `"postgres"` | Control-plane and live-store database backend. |
| `storage.data_dir` | `string` | `"/var/lib/joy-connect"` | Non-empty | Base directory for `parquet/`, `blobs/sha256/`, confined `tmp/`, and default SQLite files. Must have strict permissions (`0700` Unix / strict NTFS DACL Windows). |
| `storage.error_hold` | `Duration` | `"0s"` | Non-negative | Optional hold window to keep unblocked `ERROR` messages in SQLite for in-place retry before archiving to Parquet (`0s` archives on the normal batch cycle; paused ordering keys stay in SQLite until resolved). |

### `[storage.sqlite]`

Used when `storage.backend = "sqlite"`.

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `storage.sqlite.path` | `string` | `"/var/lib/joy-connect/joy-connect.db"` | Non-empty | File path to the SQLite WAL database for control-plane metadata, live store, and message catalog. |
| `storage.sqlite.durability` | `string` | `"full"` | `"full"` \| `"normal"` | SQLite `PRAGMA synchronous` mode (`full` for strict healthcare T1 receipt durability). |
| `storage.sqlite.reader_pool` | `int` | `8` | `>= 1` | Maximum concurrent SQLite WAL read-only connections. |

### `[storage.postgres]`

Used when `storage.backend = "postgres"`. Required for active-active `[cluster]` HA mode.

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `storage.postgres.dsn` | `SecretRef` / `string` | `""` | Required when `backend = "postgres"` | PostgreSQL connection string or `${secret:<name>}` reference. |
| `storage.postgres.max_open_conns` | `int` | `16` | `>= 1` | Maximum open PostgreSQL connections in the pool. |
| `storage.postgres.max_idle_conns` | `int` | `4` | `>= 0` | Maximum idle PostgreSQL connections kept in the pool. |
| `storage.postgres.conn_max_lifetime` | `Duration` | `"30m"` | `>= 0` | Maximum lifetime of a pooled PostgreSQL connection (`0` disables max lifetime). |
| `storage.postgres.ssl_mode` | `string` | `""` | — | Optional PostgreSQL SSL mode override (e.g. `"verify-full"`). |
| `storage.postgres.schema` | `string` | `""` | — | Optional PostgreSQL schema name. |

### `[storage.message_log]`, `[storage.message_log.compaction]`, and `[storage.message_log.bloom]`

Controls Parquet message archival flushing, background compaction, and Bloom/trigram index sizing.

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `storage.message_log.flush_interval` | `Duration` | `"10s"` | `> 0` | Maximum interval before flushing buffered completed messages to Parquet. |
| `storage.message_log.flush_max_bytes` | `ByteSize` | `"64MiB"` | `> 0` | Buffer byte threshold triggering an immediate Parquet flush. |
| `storage.message_log.row_group_rows` | `int` | `16384` | `>= 1` | Target rows per Parquet row group. |
| `storage.message_log.compression` | `string` | `"zstd"` | `"zstd"` \| `"none"` | Parquet column compression codec. |
| `storage.message_log.compaction.enabled` | `bool` | `true` | — | Enables automatic background Parquet file compaction. |
| `storage.message_log.compaction.target_bytes` | `ByteSize` | `"256MiB"` | `> 0` | Target size of compacted Parquet partition files. |
| `storage.message_log.compaction.window` | `string` | `"01:00-05:00"` | Empty or 24h `HH:MM-HH:MM` | Daily local-time maintenance window during which scheduled compaction runs. |
| `storage.message_log.bloom.false_positive_rate` | `float64` | `0.01` | `(0, 1)` | Target false-positive rate for per-field metadata Bloom filters. |
| `storage.message_log.bloom.max_bytes_per_field` | `ByteSize` | `"256KiB"` | `> 0` | Memory/storage cap per field Bloom filter in each Parquet partition. |
| `storage.message_log.bloom.trigram_false_positive_rate` | `float64` | `0.05` | `(0, 1)` | Target false-positive rate for stage payload trigram Bloom filters. |
| `storage.message_log.bloom.trigram_max_bytes_per_stage` | `ByteSize` | `"256KiB"` | `> 0` | Maximum trigram filter size per message stage per partition. |

### `[storage.search]`

Controls concurrency and resource bounds for message archive search queries.

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `storage.search.max_concurrent` | `int` | `4` | `>= 1` | Maximum concurrent message search executions across workers. |
| `storage.search.timeout` | `Duration` | `"30s"` | `> 0` | Maximum execution timeout for a single search query. |
| `storage.search.max_payload_bytes` | `ByteSize` | `"2GiB"` | `> 0` | Maximum total payload bytes scanned/materialized for a search query. |

### `[secrets]`

Configures how the engine loads its AES-256-GCM master key ring.

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `secrets.provider` | `string` | `"file"` | `"file"` \| `"env"` | Source for loading master key material. |
| `secrets.master_key_file` | `string` | `"/etc/joy-connect/master.key"` | Required when `provider = "file"` | Path to master key file. Must reside outside `storage.data_dir` and backup destinations. |
| `secrets.master_key_env` | `string` | `""` | Required when `provider = "env"` | Name of the environment variable containing the master key material (e.g. `"JOY_CONNECT_MASTER_KEY"`). |

### `[logging]`

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `logging.level` | `string` | `"info"` | `"debug"` \| `"info"` \| `"warn"` \| `"error"` | Minimum structured log severity emitted to stderr. |
| `logging.format` | `string` | `"json"` | `"json"` \| `"text"` | Log encoding format (`json` for production log shippers; `text` for local dev). |

### `[retention]`

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `retention.default_days` | `int` | `30` | `>= 0` | Default archive retention in days (`0` disables automatic age-based purge). |
| `retention.default_content_days` | `int` | `0` | `>= 0`; if `> 0` and `default_days > 0`, must be `< default_days` | Optional shorter retention window for PHI message payloads while retaining metadata/headers until `default_days`. |

### `[engine]`

Runtime behavior for Flow DAGs, script sandboxes, graceful shutdown, and lease reaping.

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `engine.script_timeout` | `Duration` | `"5s"` | `> 0` | Maximum wall-clock duration for a single Lua/JS script invocation. |
| `engine.max_script_memory_mb` | `int` | `64` | `>= 1` | Memory limit in MiB per script runtime / WASI guest instance. |
| `engine.lua_pool_size_per_script` | `int` | `8` | `>= 1` | Number of pre-warmed Lua VM instances pooled per script unit. |
| `engine.script_sandbox` | `string` | `"inprocess"` | `"inprocess"` \| `"wasm"` \| `"subprocess"` | Script isolation mode: pooled in-process VMs, `wazero` WASI guests, or isolated `script-worker` subprocesses. |
| `engine.allow_global_map` | `bool` | `false` | — | Enables cross-flow `ctx.global_map` sharing. Disabled by default to preserve flow isolation (prefer flow-scoped `ctx.global_flow_map`). |
| `engine.max_inflight_bytes` | `ByteSize` | `"1GiB"` | `> 0` | Backpressure cap on total inflight payload bytes across active flows. |
| `engine.stop_grace` | `Duration` | `"30s"` | Non-negative | Grace period when stopping a flow before cancelling active listeners. |
| `engine.processing_grace` | `Duration` | `"30s"` | Non-negative | Grace period allowed for in-flight DAG transform stages during flow stop. |
| `engine.send_grace` | `Duration` | `"30s"` | Non-negative | Grace period allowed for active outbound connector deliveries during stop. |
| `engine.operation_timeout` | `Duration` | `"60s"` | Non-negative | Default timeout for async control-plane runtime operations. |
| `engine.auto_restart` | `bool` | `true` | — | Automatically restarts failed flow source connectors with backoff. |
| `engine.unit_slow_ms` | `int` | `200` | — | Threshold in milliseconds above which a DAG unit execution is flagged as slow. |
| `engine.lease_reaper_interval` | `Duration` | `"10s"` | Non-negative | Interval for reaping expired execution/debug leases. |

### `[api]`, `[api.rate_limit]`, `[api.cors]`, and `[api.sse]`

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `api.max_body` | `ByteSize` | `"10MiB"` | `> 0` | Maximum accepted API HTTP request body size. |
| `api.idempotency_ttl` | `Duration` | `"24h"` | `> 0` | Retention TTL for `Idempotency-Key` response deduplication records. |
| `api.rate_limit.per_principal_per_min` | `int` | `600` | `>= 1` | Sustained per-principal API request rate limit (requests/minute). |
| `api.rate_limit.burst` | `int` | `100` | `>= 1` | Token-bucket burst allowance per principal. |
| `api.rate_limit.login_per_ip_per_min` | `int` | `5` | — | Login attempt limit per client IP per minute. |
| `api.rate_limit.login_per_user_per_min` | `int` | `10` | — | Login attempt limit per username per minute. |
| `api.cors.allowed_origins` | `[]string` | `[]` | Wildcard `"*"` forbidden | Explicit allowed origins for credentialed CORS requests. |
| `api.sse.max_per_principal` | `int` | `5` | — | Maximum concurrent SSE event streams per authenticated principal. |
| `api.sse.max_total` | `int` | `500` | — | Maximum total concurrent SSE streams on the node. |
| `api.sse.buffer_events` | `int` | `1000` | — | Per-subscriber outbound SSE event queue depth before dropping slow clients. |
| `api.sse.ring_events` | `int` | `10000` | — | In-memory replay ring buffer capacity for `Last-Event-ID` resume. |
| `api.sse.ring_age` | `Duration` | `"5m"` | — | Maximum age of events retained in the SSE replay ring. |

### `[operations]`

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `operations.retention` | `Duration` | `"168h"` | Non-negative | Retention duration for async operation job records (7 days default). |

### `[auth]` (Local, MFA, Passwords, Lockout, Sessions, Tokens, OIDC, LDAP, WebAuthn)

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `auth.local` | `bool` | `true` | — | Enables local username/password authentication. |
| `auth.mfa` | `string` | `"optional"` | `"off"` \| `"optional"` \| `"required_for_roles"` \| `"required"` | Multi-factor authentication policy for interactive users. |
| `auth.breakglass_admin` | `string` | `""` | — | Local username permitted to authenticate locally even when LDAP is enabled for normal users. |
| `auth.password.min_length` | `int` | `12` | `8..128` | Minimum required password length for local accounts. |
| `auth.password.argon2.memory_kib` | `uint32` | `65536` | `>= 16384` | Argon2id memory parameter in KiB (64 MiB default). |
| `auth.password.argon2.iterations` | `uint32` | `3` | `>= 1` | Argon2id time-cost iterations. |
| `auth.password.argon2.parallelism` | `uint8` | `1` | `>= 1` | Argon2id parallelism lanes. |
| `auth.lockout.threshold` | `int` | `5` | — | Failed login attempts before progressive lockout backoff engages. |
| `auth.lockout.max_delay` | `Duration` | `"15m"` | — | Maximum lockout backoff duration. |
| `auth.session.idle` | `Duration` | `"30m"` | — | Session idle inactivity timeout. |
| `auth.session.absolute` | `Duration` | `"12h"` | — | Maximum absolute session lifetime regardless of activity. |
| `auth.session.max_per_user` | `int` | `10` | — | Maximum concurrent active interactive sessions per user. |
| `auth.token.default_days` | `int` | `90` | `>= 1` | Default API bearer token TTL in days when not explicitly requested. |
| `auth.token.max_days` | `int` | `365` | `>= auth.token.default_days` | Maximum allowed API token TTL in days. |

#### `[auth.oidc]`

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `auth.oidc.enabled` | `bool` | `false` | — | Enables OpenID Connect login with PKCE (`S256`). |
| `auth.oidc.issuer` | `string` | `""` | — | OIDC discovery issuer URL (`https://...`). |
| `auth.oidc.client_id` | `string` | `""` | — | OIDC client identifier. |
| `auth.oidc.client_secret_ref` | `SecretRef` | `""` | `${secret:<name>}` syntax if non-empty | Secret reference for the OIDC client secret. |
| `auth.oidc.role_claim` | `string` | `"roles"` | — | JWT/ID-token claim name containing group/role names. |
| `auth.oidc.jit` | `bool` | `false` | — | Enables Just-In-Time user provisioning on first OIDC login. |
| `auth.oidc.default_roles` | `[]string` | `["viewer"]` | — | Fallback roles assigned to JIT-provisioned OIDC users when no `role_map` matches. |
| `auth.oidc.required_acr` | `string` | `""` | — | Optional required Authentication Context Class Reference (`acr`) claim value. |
| `auth.oidc.role_map` | `map[string][]string` | `{}` | TOML only | Maps external IdP claim values to Joy Connect RBAC role names. |

#### `[auth.ldap]`

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `auth.ldap.enabled` | `bool` | `false` | — | Enables LDAP/Active Directory authentication. |
| `auth.ldap.url` | `string` | `""` | — | Directory URL (`ldaps://host:636` or `ldap://host:389`). |
| `auth.ldap.start_tls` | `bool` | `true` | Plaintext `ldap://` without `start_tls` requires opt-in | Upgrades `ldap://` connections via StartTLS. |
| `auth.ldap.insecure_allow_plaintext` | `bool` | `false` | Must also set `i_understand = true` | Explicit opt-in allowing unencrypted `ldap://` when `start_tls = false`. |
| `auth.ldap.i_understand` | `bool` | `false` | Must pair with `insecure_allow_plaintext = true` | Confirmation guard against accidental plaintext credential transport. |
| `auth.ldap.ca_file` | `string` | `""` | — | Custom PEM CA certificate file for verifying the LDAP server certificate. |
| `auth.ldap.timeout` | `Duration` | `"10s"` | — | Network dial and bind/search timeout for LDAP operations. |
| `auth.ldap.bind_dn` | `string` | `""` | — | Service bind Distinguished Name used to search users/groups. |
| `auth.ldap.bind_password_ref` | `SecretRef` | `""` | `${secret:<name>}` syntax if non-empty | Secret reference for the service bind password. |
| `auth.ldap.user_base_dn` | `string` | `""` | — | Base DN for user searches. |
| `auth.ldap.user_filter` | `string` | `"(&(objectClass=person)(sAMAccountName=%s))"` | — | LDAP filter template (`%s` replaced with escaped username). |
| `auth.ldap.group_base_dn` | `string` | `""` | — | Base DN for group membership queries. |
| `auth.ldap.group_filter` | `string` | `"(member=%s)"` | — | LDAP filter template for group lookup. |
| `auth.ldap.group_attr` | `string` | `"memberOf"` | — | User attribute holding group DNs. |
| `auth.ldap.nested_groups` | `bool` | `false` | — | Enables recursive nested group resolution. |
| `auth.ldap.jit` | `bool` | `false` | — | Enables Just-In-Time user provisioning on first LDAP login. |
| `auth.ldap.default_roles` | `[]string` | `[]` | — | Fallback roles for JIT LDAP users when no `group_map` matches. |
| `auth.ldap.group_map` | `map[string][]string` | `{}` | TOML only | Maps LDAP group DNs/names to Joy Connect RBAC roles. |

#### `[auth.webauthn]`

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `auth.webauthn.enabled` | `bool` | `false` | — | Enables Passkey / FIDO2 WebAuthn registration, login, and step-up verification. |
| `auth.webauthn.rp_display_name` | `string` | `"Joy Connect"` | — | Relying Party display name shown by browser authenticators. |
| `auth.webauthn.rp_id` | `string` | `"localhost"` | Required when enabled | Relying Party domain ID (e.g. `"connect.hospital.org"`). |
| `auth.webauthn.rp_origins` | `[]string` | `[]` | Required non-empty when enabled; `https://` or `http://localhost` / `http://127.0.0.1` | Pinned origin URLs permitted for WebAuthn ceremonies. |
| `auth.webauthn.user_verification` | `string` | `"preferred"` | `"preferred"` \| `"required"` \| `"discouraged"` | Authenticator user verification requirement. |
| `auth.webauthn.step_up_required` | `[]string` | `[]` | Allowed: `"message:read_content"`, `"secrets:write"`, `"approvals"` | High-sensitivity actions requiring a fresh WebAuthn assertion. |
| `auth.webauthn.step_up_ttl` | `Duration` | `"5m"` | `>= 0` | Grace window during which a step-up assertion remains valid. |

### `[security]`

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `security.separate_phi_duty` | `bool` | `false` | — | When `true`, strips `message:read_content` and `message:export` from the built-in `admin` role so admins cannot inspect PHI unless explicitly granted `phi-reader`. |
| `security.require_access_reason` | `bool` | `false` | — | Requires users to provide an audited reason string before viewing/exporting PHI message content. |
| `security.four_eyes` | `[]string` | `[]` | — | Actions guarded by dual-control approval where `approver != requester` (e.g. `["grant:approve", "library:publish", "message:erase"]`). |

### `[audit]` and `[audit.anchor]`

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `audit.db` | `string` | `"${data_dir}/audit.db"` | Explicit path recommended | SQLite file path for the hash-chained audit database, or a PostgreSQL DSN when `storage.backend = "postgres"`. **Note:** `${data_dir}` is a placeholder string in defaults and is **not** interpolated at runtime—set an explicit path in TOML or via `JOY_CONNECT_AUDIT_DB` (otherwise `"${data_dir}/audit.db"` is treated literally on SQLite; on Postgres, non-DSN values fall back to `storage.postgres.dsn`). |
| `audit.retention_days` | `int` | `2555` | `>= 1` | Audit log retention period in days (~7 years default). |
| `audit.anchor.syslog` | `string` | `""` | — | Optional remote syslog target for external audit chain hash anchoring. |
| `audit.anchor.daily` | `bool` | `true` | — | Enables daily cryptographic anchor checkpoints in the audit log. |

### `[metrics]`

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `metrics.listen` | `string` | `""` | — | Reserved dedicated metrics listener address. By default, Prometheus exposition is served at `/metrics` on `server.http.listen` (protected by `metrics:read`). |

### `[cluster]`

Active-active high-availability coordination (requires `storage.backend = "postgres"`).

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `cluster.enabled` | `bool` | `false` | Requires `storage.backend = "postgres"` | Enables multi-node cluster coordination, flow leases, and SSE event bridging. |
| `cluster.lease_ttl` | `Duration` | `"15s"` | `> 0` when enabled | Duration before an unrenewed flow ownership lease expires. |
| `cluster.renew_interval` | `Duration` | `"5s"` | `> 0` and `< lease_ttl` when enabled | Interval at which the owning node renews its flow leases. |
| `cluster.heartbeat_interval` | `Duration` | `"5s"` | `> 0` when enabled | Interval at which the node records its liveness heartbeat in PostgreSQL. |
| `cluster.node_ttl` | `Duration` | `"30s"` | `> heartbeat_interval` when enabled | Duration after which a silent node is considered dead/stale. |
| `cluster.event_poll_interval` | `Duration` | `"500ms"` | `> 0` when enabled | Poll interval for bridging cross-node cluster SSE events. |
| `cluster.shared_data_dir` | `string` | `""` | — | Shared filesystem path (NFS/SMB) overriding `storage.data_dir` for Parquet archives and blobs across HA nodes. |
| `cluster.advertise_url` | `string` | `""` | — | URL advertised by this node in cluster node discovery metadata. |

### `[telemetry.otel]` and `[telemetry.otel.tls]`

OpenTelemetry tracing and metrics export (`internal/telemetry`).

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `telemetry.otel.enabled` | `bool` | `false` | — | Enables OpenTelemetry OTLP export. |
| `telemetry.otel.protocol` | `string` | `"http"` | `"http"` \| `"grpc"` | OTLP transport protocol. |
| `telemetry.otel.endpoint` | `string` | `""` | Required when `enabled = true` | OTLP collector endpoint URL or `host:port`. |
| `telemetry.otel.service_name` | `string` | `"joy-connect-engine"` | — | OpenTelemetry `service.name` resource attribute. |
| `telemetry.otel.sample_ratio` | `float64` | `1.0` | `[0.0, 1.0]` | Head-based trace sampling ratio (`1.0` = 100%). |
| `telemetry.otel.export_interval` | `Duration` | `"10s"` | `> 0` when `enabled = true` | Periodic OTLP export interval. |
| `telemetry.otel.headers` | `map[string]string` | `{}` | TOML only; redacted in `check` | Extra HTTP/gRPC metadata headers (e.g. collector bearer tokens). |
| `telemetry.otel.insecure` | `bool` | `false` | — | Allows plaintext OTLP transport without TLS. |
| `telemetry.otel.tls.cert_file` | `string` | `""` | Must pair with `key_file` | Client mTLS certificate for the OTLP collector. |
| `telemetry.otel.tls.key_file` | `string` | `""` | Must pair with `cert_file` | Client mTLS private key for the OTLP collector. |
| `telemetry.otel.tls.client_ca_file` | `string` | `""` | — | Custom CA bundle to verify the OTLP collector certificate. |
| `telemetry.otel.propagate_hl7` | `bool` | `false` | — | Injects/extracts W3C `traceparent` metadata across HL7 messages and flow maps. |

---

## 4. BFF Configuration (`designer.toml` & `viewer.toml`)

Both `joy-connect-designer` (`JOY_CONNECT_DESIGNER_*`) and `joy-connect-viewer` (`JOY_CONNECT_VIEWER_*`) share the `BFFConfig` schema (`internal/config/bff.go`):

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `app` | `string` | `"designer"` or `"viewer"` | `"designer"` \| `"viewer"` | Identifies the BFF policy profile (`IsRouteAllowed`). Set automatically by each binary. |
| `server.listen` | `string` | `":8444"` (designer) / `":8445"` (viewer) | Non-empty | Bind address for serving the embedded Lit SPA and proxied `/api/*` endpoints. |
| `server.allow_plaintext_loopback` | `bool` | `false` | Loopback host only when no TLS | Allows HTTP without TLS when `server.listen` binds to `127.0.0.1`, `::1`, or `localhost`. |
| `server.read_header_timeout` | `Duration` | `"10s"` | `> 0` (at runtime) | Maximum time allowed to read client request headers. |
| `server.idle_timeout` | `Duration` | `"120s"` | `> 0` (at runtime) | Idle HTTP keep-alive timeout. |
| `server.max_header_bytes` | `ByteSize` | `"64KiB"` | `> 0` (at runtime) | Maximum incoming HTTP header bytes. |
| `server.tls.cert_file` | `string` | `""` | Must pair with `key_file` | BFF HTTPS server certificate PEM. |
| `server.tls.key_file` | `string` | `""` | Must pair with `cert_file` | BFF HTTPS server private key PEM. |
| `server.tls.client_ca_file` | `string` | `""` | — | Optional CA bundle for client certificates presented to the BFF. |
| `engine.url` | `string` | `"https://127.0.0.1:8443"` | Non-empty | Upstream URL of `joy-connect-engine`. |
| `engine.server_name` | `string` | `""` | — | Optional TLS SNI / server name override when verifying the engine certificate. |
| `engine.tls.cert_file` | `string` | `""` | Must pair with `key_file` | BFF mTLS client certificate presented to the engine (matched against `trusted_bff_certs`). |
| `engine.tls.key_file` | `string` | `""` | Must pair with `cert_file` | BFF mTLS client private key. |
| `engine.tls.client_ca_file` | `string` | `""` | — | CA bundle used by the BFF to verify the engine's TLS certificate. |
| `logging.level` | `string` | `"info"` | `"debug"` \| `"info"` \| `"warn"` \| `"error"` | Minimum log severity. |
| `logging.format` | `string` | `"json"` | `"json"` \| `"text"` | Structured log format. |

---

## 5. MLLP Proxy Configuration (`mllp-proxy.toml`)

Configured for `joy-connect-mllp-proxy` (`JOY_CONNECT_PROXY_*`, schema in `internal/config/proxy.go`):

### Top-Level & `[admin]`

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `logging.level` | `string` | `"info"` | `"debug"` \| `"info"` \| `"warn"` \| `"error"` | Minimum log severity. |
| `logging.format` | `string` | `"json"` | `"json"` \| `"text"` | Log output format. |
| `admin.listen` | `string` | `""` | Must be loopback if set | Optional loopback HTTP admin/status listener address. |

### `[[tunnels]]`

Define one or more `[[tunnels]]` tables in TOML (struct slices are configured in TOML, not via env vars).

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `tunnels[].name` | `string` | `""` | Required, unique | Logical tunnel name used in logs and metrics. |
| `tunnels[].listen` | `string` | `""` | Required; loopback unless `allow_non_loopback = true` | Local TCP listener address accepting inbound MLLP/TCP connections. |
| `tunnels[].target` | `string` | `""` | Required | Upstream TLS target `host:port`. |
| `tunnels[].mode` | `string` | `"mllp"` | `"mllp"` \| `"tcp"` | Framing-aware MLLP proxy or raw TCP tunnel. |
| `tunnels[].allow_non_loopback` | `bool` | `false` | — | Explicit opt-in required to bind `tunnels[].listen` on a non-loopback interface. |
| `tunnels[].max_connections` | `int` | `100` | `>= 1` | Maximum concurrent active connections on this tunnel. |
| `tunnels[].max_message_size` | `ByteSize` | `"16MiB"` | `> 0` | Maximum single MLLP message frame size. |
| `tunnels[].connect_timeout` | `Duration` | `"10s"` | — | Upstream TCP/TLS dial timeout. |
| `tunnels[].idle_timeout` | `Duration` | `"5m"` | — | Idle connection timeout. |
| `tunnels[].receive_timeout` | `Duration` | `"60s"` | — | Read timeout while receiving a framed message. |
| `tunnels[].write_timeout` | `Duration` | `"30s"` | — | Write timeout forwarding bytes to target. |
| `tunnels[].response_timeout` | `Duration` | `"30s"` | — | Timeout waiting for an upstream ACK. |
| `tunnels[].expect_ack` | `bool` | `true` | — | Waits for and relays MLLP ACK responses per message. |

#### `[tunnels.framing]`

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `tunnels[].framing.start` | `uint8` | `11` (`0x0B`) | — | MLLP start-of-block byte (`VT`). |
| `tunnels[].framing.end1` | `uint8` | `28` (`0x1C`) | — | First MLLP end-of-block byte (`FS`). |
| `tunnels[].framing.end2` | `uint8` | `13` (`0x0D`) | — | Second MLLP end-of-block byte (`CR`). |
| `tunnels[].framing.lenient_end` | `bool` | `true` | — | Accepts framing terminated with `end1` even if `end2` is omitted by legacy peers. |

#### `[tunnels.tls]`

| Parameter | Type | Default | Constraints | Description |
| --- | --- | --- | --- | --- |
| `tunnels[].tls.min_version` | `string` | `"1.2"` | `"1.2"` \| `"1.3"` | Minimum TLS protocol version for upstream connections. |
| `tunnels[].tls.ca_file` | `string` | `""` | — | PEM CA bundle to verify the upstream server certificate. |
| `tunnels[].tls.cert_file` | `string` | `""` | — | Client mTLS certificate PEM presented to upstream target. |
| `tunnels[].tls.key_file` | `string` | `""` | — | Client mTLS private key PEM. |
| `tunnels[].tls.server_name` | `string` | `""` | — | TLS SNI / hostname override for upstream certificate verification. |
| `tunnels[].tls.pin_sha256` | `[]string` | `[]` | — | Optional SHA-256 SPKI/certificate pins required on the upstream peer certificate. |
| `tunnels[].tls.insecure_skip_verify` | `bool` | `false` | — | Disables upstream TLS certificate verification (development only; avoid in production). |

---

## 6. Example Configurations

Ready-to-copy TOML templates live under [`configs/`](../configs/):

- [`configs/joy-connect.example.toml`](../configs/joy-connect.example.toml) — complete production/reference configuration for `joy-connect-engine`
- [`configs/joy-connect.dev.example.toml`](../configs/joy-connect.dev.example.toml) — minimal local loopback development configuration for `joy-connect-engine`
- [`configs/designer.example.toml`](../configs/designer.example.toml) — Designer BFF configuration (`joy-connect-designer`)
- [`configs/viewer.example.toml`](../configs/viewer.example.toml) — Viewer BFF configuration (`joy-connect-viewer`)
- [`configs/mllp-proxy.example.toml`](../configs/mllp-proxy.example.toml) — Edge MLLP proxy configuration (`joy-connect-mllp-proxy`)

### Minimal Local Development (`joy-connect.dev.toml`)

```toml
[server]
id = "dev-node-1"

[server.http]
listen = "127.0.0.1:8443"
allow_plaintext_loopback = true

[storage]
backend = "sqlite"
data_dir = "./.devdata"

[storage.sqlite]
path = "./.devdata/joy-connect.db"

[audit]
db = "./.devdata/audit.db"

[secrets]
provider = "env"
master_key_env = "JOY_CONNECT_DEV_MASTER_KEY"

[logging]
level = "debug"
format = "text"
```

### Hardened Production Single-Node (`joy-connect.toml`)

```toml
[server]
id = "prod-node-1"

[server.http]
listen = "10.20.1.10:8443"
trusted_bff_certs = ["joy-connect-designer", "joy-connect-viewer"]

[server.http.tls]
cert_file = "/etc/joy-connect/tls/engine.crt"
key_file = "/etc/joy-connect/tls/engine.key"
client_ca_file = "/etc/joy-connect/tls/bff-ca.crt"

[storage]
backend = "sqlite"
data_dir = "/var/lib/joy-connect"
error_hold = "0s"

[storage.sqlite]
path = "/var/lib/joy-connect/joy-connect.db"
durability = "full"
reader_pool = 8

[audit]
db = "/var/lib/joy-connect/audit.db"
retention_days = 2555

[secrets]
provider = "file"
master_key_file = "/etc/joy-connect/master.key"

[retention]
default_days = 30
default_content_days = 7

[engine]
script_sandbox = "wasm"
allow_global_map = false

[security]
separate_phi_duty = true
require_access_reason = true
four_eyes = ["grant:approve", "library:publish", "message:erase"]
```

### Designer & Viewer BFFs (`designer.toml` / `viewer.toml`)

```toml
# designer.toml (for viewer.toml, change listen to ":8445" and cert/key)
[server]
listen = "10.20.1.11:8444"

[server.tls]
cert_file = "/etc/joy-connect/tls/designer-web.crt"
key_file = "/etc/joy-connect/tls/designer-web.key"

[engine]
url = "https://10.20.1.10:8443"
server_name = "engine.internal"

[engine.tls]
cert_file = "/etc/joy-connect/tls/designer-client.crt"
key_file = "/etc/joy-connect/tls/designer-client.key"
client_ca_file = "/etc/joy-connect/tls/engine-ca.crt"
```

### MLLP Edge Proxy (`mllp-proxy.toml`)

```toml
[logging]
level = "info"
format = "json"

[admin]
listen = "127.0.0.1:9091"

[[tunnels]]
name = "ehr-adt-out"
listen = "127.0.0.1:6661"
target = "mllp.partner-hospital.org:6662"
mode = "mllp"
expect_ack = true

[tunnels.tls]
min_version = "1.3"
ca_file = "/etc/joy-connect/tls/partner-ca.crt"
cert_file = "/etc/joy-connect/tls/mllp-client.crt"
key_file = "/etc/joy-connect/tls/mllp-client.key"
```

When `--config` is omitted, `joy-connect-mllp-proxy` checks `JOY_CONNECT_PROXY_CONFIG` and then falls back to `./mllp-proxy.toml`, so release `.zip` bundles work directly after unzipping and editing the bundled TOML file.

### All-in-One Container Environment Variables (`joy-connect-allinone`)

The `ghcr.io/pjlammertyn/joy-connect-all-in-one` image auto-generates `joy-connect.toml`, `designer.toml`, and `viewer.toml` plus internal mTLS certs and an isolated `master.key` under `/var/lib/joy-connect` when no existing configs are mounted:

- `JOY_CONNECT_ALLINONE_DIR` (default `/var/lib/joy-connect`) — base dir containing `data/`, `keys/`, `tls/`, `config/`.
- `JOY_CONNECT_CONFIG_DIR` — path to custom `{joy-connect,designer,viewer}.toml` files (auto-detected if present in `/etc/joy-connect`).
- `JOY_CONNECT_MASTER_KEY` — hex/base64 key setting `secrets.provider = "env"`.
- `JOY_CONNECT_MASTER_KEY_FILE` — external key file path (e.g. `/run/secrets/master.key`).
- `JOY_CONNECT_TLS_HOSTS` — comma-separated extra DNS names/IPs for generated TLS cert SANs.
- `JOY_CONNECT_DESIGNER_TLS_CERT` / `JOY_CONNECT_DESIGNER_TLS_KEY` — custom Designer server cert/key pair.
- `JOY_CONNECT_VIEWER_TLS_CERT` / `JOY_CONNECT_VIEWER_TLS_KEY` — custom Viewer server cert/key pair.
- `JOY_CONNECT_EXPOSE_ENGINE` — `true` binds Engine on `:8443` (default `false` → `127.0.0.1:8443`).
- `JOY_CONNECT_SCRIPT_SANDBOX` — `wasm` (default), `inprocess`, or `subprocess`.
- `JOY_CONNECT_LOG_LEVEL` / `JOY_CONNECT_LOG_FORMAT` — `info` / `text` by default.
- `JOY_CONNECT_INSTALL_DEMOS` — `true` installs built-in demo flows once on first boot.
- `JOY_CONNECT_BIN_DIR` — override directory containing `joy-connect-{engine,designer,viewer}`.
