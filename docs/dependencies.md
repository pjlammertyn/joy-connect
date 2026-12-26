# Dependencies

Per `SPEC.md` §2.2, Joy Connect follows a pragmatic standard-library-first supply-chain policy:
- **Allow-list gate:** Every direct Go dependency in `go.mod` must appear in the table below with its exact pinned version, written purpose, licence, transitive count, and originating work package. `make check-deps` fails on undocumented modules or version drift.
- **No cgo:** `CGO_ENABLED=0` for all builds and releases.
- **Module integrity:** `go.sum` committed and verified via `go mod verify`; CI runs with `-mod=readonly` (`vendor/` is gitignored).
- **Security audit:** `govulncheck` runs in CI and blocks releases.

For step-by-step upgrade procedures, see [Updating Go Modules (`go.mod`)](development.md#updating-go-modules-gomod) and [Updating Frontend Packages (`web/package.json`)](development.md#updating-frontend-packages-webpackagejson).

## Direct Go Modules (Core)

| Module | Version | Purpose | Licence | Transitive | Added-by |
|---|---|---|---|---|---|
| `github.com/BurntSushi/toml` | v1.6.0 | TOML configuration parsing (`joy-connect.toml`, `designer.toml`, `viewer.toml`, `mllp-proxy.toml`) with unknown-field detection | MIT | 0 | WP0.2 |
| `github.com/cloudsoda/go-smb2` | v0.0.0-20261105190815-95be04a983b8 | Pure-Go SMB2/3 client (NTLMv2 + Kerberos SPNEGO via `Krb5Initiator`) for confined VFS share polling and atomic delivery | BSD-2-Clause | 2 | M4 / §16.1.2 |
| `github.com/coreos/go-oidc/v3` | v3.22.0 | OpenID Connect discovery, JWKS/ID-token verification, and nonce/ACR validation | Apache-2.0 | 1 | M5 |
| `github.com/emersion/go-smtp` | v0.26.0 | Pure-Go SMTP client with STARTTLS/AUTH for `mail.send` and outbound alerts | MIT | 1 | M7 |
| `github.com/go-jose/go-jose/v4` | v4.1.9 | Pure-Go JWS/JWT signing and verification for `oauth2_jwt`, SMART Backend Services, and `jwt` Lua module | Apache-2.0 | 0 | M7 |
| `github.com/go-ldap/ldap/v3` | v3.4.15 | Pure-Go LDAPv3 / Active Directory authentication, StartTLS/LDAPS, and filter/DN escaping | MIT | 2 | M5 |
| `github.com/go-webauthn/webauthn` | v0.18.2 | W3C WebAuthn / FIDO2 passkey registration, discoverable assertions, origin/RP-ID pinning, and `uv=required` step-up verification | BSD-3-Clause | 8 | §16.1.1 |
| `github.com/jcmturner/gokrb5/v8` | v8.4.4 | Pure-Go Kerberos v5 / SPNEGO / GSSAPI client (keytab + password, AES-256-CTS session keys, automatic TGT renewal) for SMB auth | Apache-2.0 | 5 | §16.1.2 |
| `github.com/jonboulle/clockwork` | v0.5.0 | Injectable real/fake clock interface for deterministic timer/ticker testing | Apache-2.0 | 0 | WP0.3 |
| `github.com/oklog/ulid/v2` | v2.1.2 | Lexicographically sortable monotonic ULID generation and strict parsing | Apache-2.0 | 0 | WP0.3 |
| `github.com/parquet-go/parquet-go` | v0.34.1 | Pure-Go Parquet writer/reader with dynamic schemas, Zstd compression, and column chunk projection | MIT | 7 | M3 |
| `github.com/pkg/sftp` | v1.13.13 | Pure-Go SFTP client over `x/crypto/ssh` for confined file polling, POSIX rename, and atomic delivery | BSD-2-Clause | 1 | M4 |
| `github.com/pquerna/otp` | v1.5.0 | RFC 6238 TOTP generation, `otpauth://` URI encoding, and validation | Apache-2.0 | 1 | WP0.7 |
| `github.com/pressly/goose/v3` | v3.30.2 | Embedded forward-only SQLite schema migrations (`goose.NewProvider`) | MIT | 3 | WP0.4 |
| `github.com/suyashkumar/dicom` | v1.1.0 | Pure-Go DICOM Part 10 streaming parser/writer with `SkipProcessingPixelDataValue` bulk offload | MIT | 0 | M9 |
| `github.com/tetratelabs/wazero` | v1.12.0 | Pure-Go WebAssembly / WASI runtime (`CGO_ENABLED=0`, 0 transitive deps) hosting sandboxed Lua & JS WASI reactors (`engine.script_sandbox = "wasm"`) | Apache-2.0 | 0 | §16.1.3 / §16.1.4 |
| `github.com/yuin/gopher-lua` | v1.1.2 | Sandboxed Lua 5.1 script execution runtime for M1/M2 transformer, filter, and router stages (in-process and WASM guest reactor) | MIT | 0 | M1 / §16.1.3 |
| `go.yaml.in/yaml/v3` | v3.0.6 | GitOps Flow YAML (`kind: Flow`) import and export with strict `KnownFields` decoding | MIT / Apache-2.0 | 0 | WP0.12 |
| `golang.org/x/crypto` | v0.62.0 | Argon2id password hashing (`argon2.IDKey`) | BSD-3-Clause | 0 | WP0.7 |
| `golang.org/x/oauth2` | v0.38.0 | OAuth 2.0 Authorization Code + PKCE S256 client for OIDC login | BSD-3-Clause | 0 | M5 |
| `golang.org/x/text` | v0.45.0 | Character set decoding/encoding (ISO-8859-x, ISO 2022 IR 87, GB18030/GBK) for DICOM datasets | BSD-3-Clause | 0 | M9 |
| `golang.org/x/time` | v0.16.0 | Token-bucket rate limiting (`rate.Limiter`) for login and API endpoints | BSD-3-Clause | 0 | WP0.7 / WP0.10 |
| `google.golang.org/grpc` | v1.86.0 | Unary gRPC server/client transport with raw codec and `UnknownServiceHandler` | Apache-2.0 | 2 | M8 |
| `google.golang.org/protobuf` | v1.36.12 | Protocol Buffers runtime and well-known wrappers for gRPC messaging | BSD-3-Clause | 0 | M8 |
| `modernc.org/sqlite` | v1.64.0 | Pure-Go SQLite driver (`CGO_ENABLED=0`) for control plane, live store, catalog, and audit DB | BSD-3-Clause | 9 | WP0.4 |

## Extension Go Modules (Build-Tagged)

Per `SPEC.md` §2.2 item 9 and §12.3, optional external database drivers are included in the default `joy-connect-engine` build and excluded from `joy-connect-engine-slim` (`-tags slim`; individual drivers can be selectively re-enabled via `-tags "slim db_postgres"` etc.):

| Module | Version | Purpose | Licence | Transitive | Build-Tags | Added-by |
|---|---|---|---|---|---|---|
| `github.com/dop251/goja` | v0.0.0-20261224144934-61795315d335 | Pure-Go ES5.1+ JavaScript engine (`CGO_ENABLED=0`, in-process, WASI `guest_js.wasm`, and subprocess) | MIT | 2 | `default (excl. slim; opt-in js)` | §16.1.4 |
| `github.com/go-sql-driver/mysql` | v1.11.0 | Pure-Go MySQL/MariaDB `database/sql` driver (`CGO_ENABLED=0`) for `db` connection profiles | MPL-2.0 | 1 | `default (excl. slim; opt-in db_mysql)` | M7 |
| `github.com/jackc/pgx/v5` | v5.14.0 | Pure-Go PostgreSQL `database/sql` (`stdlib`) driver (`CGO_ENABLED=0`) for `db` connection profiles | MIT | 3 | `default (excl. slim; opt-in db_postgres)` | M7 |
| `github.com/microsoft/go-mssqldb` | v1.12.0 | Pure-Go Microsoft SQL Server `database/sql` driver (`CGO_ENABLED=0`) for `db` connection profiles | MIT | 2 | `default (excl. slim; opt-in db_mssql)` | M7 |

## Frontend Runtime Packages (G0)

| Package | Version | Purpose | Licence | Added-by |
|---|---|---|---|---|
| `lit` | 3.3.3 | Lit 3 web-component base classes and reactive templates | BSD-3-Clause | WPG0.1 |
| `@lit/context` | 1.1.6 | Scoped dependency/store injection across Lit component trees | BSD-3-Clause | WPG0.1 |
| `@lit-labs/signals` | 0.3.0 | Fine-grained reactive signals (`signal`, `computed`, `SignalWatcher`) for shared GUI state | BSD-3-Clause | WPG0.1 |
| `@codemirror/state` | 6.7.6 | CodeMirror 6 immutable editor state (lazy-loaded in Designer only) | MIT | SPEC §10.2 |
| `@codemirror/view` | 6.44.5 | CodeMirror 6 DOM view, gutter breakpoints, and themes (lazy-loaded in Designer only) | MIT | SPEC §10.2 |
| `@codemirror/language` | 6.13.1 | CodeMirror 6 StreamLanguage adapter and syntax highlighting (lazy-loaded in Designer only) | MIT | SPEC §10.2 |
| `@codemirror/commands` | 6.11.2 | CodeMirror 6 default keymap and editing commands (lazy-loaded in Designer only) | MIT | SPEC §10.2 |
| `@codemirror/autocomplete` | 6.20.4 | CodeMirror 6 autocompletion engine for `msg`/`ctx`/stdlib completions (lazy-loaded in Designer only) | MIT | SPEC §10.2 |
| `@codemirror/lint` | 6.9.8 | CodeMirror 6 inline lint diagnostics mapped from `/api/v1/scripts/lint` (lazy-loaded in Designer only) | MIT | SPEC §10.2 |
| `@codemirror/legacy-modes` | 6.5.5 | CodeMirror Lua 5.1 tokenizer mode (lazy-loaded in Designer only) | MIT | SPEC §10.2 |

## Frontend Dev-Only Tooling (Never Shipped)

| Package | Version | Purpose | Licence | Added-by |
|---|---|---|---|---|
| `esbuild` | 0.28.2 | Build-time bundler/minifier with bundle isolation checks | MIT | WPG0.1 |
| `typescript` | 7.1.2 | Static type-checking (`tsc --noEmit`) | Apache-2.0 | WPG0.1 |
| `vitest` | 5.1.2 | Unit and component test runner for `web/` | MIT | Frontend Tests |
| `@vitest/coverage-v8` | 5.1.2 | V8 code coverage provider and per-file thresholds for Vitest | MIT | Frontend Tests |
| `vite` | 8.4.6 | Vite 8 transform/module engine required by Vitest (`oxc` config) | MIT | Frontend Tests |
| `jsdom` | 31.3.0 | DOM environment for Lit Web Component unit tests | MIT | Frontend Tests |
| `@types/node` | 26.6.12 | TypeScript definitions for Node.js APIs in tests and scripts | MIT | Frontend Tests |
| `@playwright/test` | 1.66.1 | Headless Chromium browser E2E test runner | Apache-2.0 | SPEC §15 |
| `@axe-core/playwright` | 4.14.1 | Automated WCAG 2.1 AA accessibility checks in E2E | MPL-2.0 | SPEC §15 |
