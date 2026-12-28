# Package spec: `internal/connector/db`, `internal/connector/smtp`, and `internal/connector/document`

This document specifies the built-in Mirth-style Database, SMTP, and Document Writer connectors introduced with zero additional third-party Go or npm dependencies.

## 1. Database connectors (`internal/connector/db`)

Built-in types:
- **`db-reader`** (`kind: input`, default `inbound_type: json`) — polling SQL source with optional post-process SQL.
- **`db-writer`** (`kind: output`, default `outbound_type: json`) — parameterized SQL DML destination (`INSERT` / `UPDATE` / `DELETE`).

Supported drivers (sharing the existing build tags in `go.mod`): `postgres` (`pgx/v5/stdlib`, `!slim || db_postgres`), `mysql` (`go-sql-driver/mysql`, `!slim || db_mysql`), `mssql` (`go-mssqldb`, `!slim || db_mssql`), and `sqlite` (`modernc.org/sqlite`, always enabled).

### 1.1 Shared connection properties

| Property | Default | Notes |
|---|---|---|
| `connection_profile` | `""` | Optional saved `db` connection profile (authorized via `connections.Store`) |
| `driver` | `postgres` | `postgres \| mysql \| mssql \| sqlite` |
| `host`, `port` | — | Remote host & port (defaults: `5432` postgres, `3306` mysql, `1433` mssql) |
| `database` | — | Database name or SQLite file path |
| `username` | `""` | Database user |
| `password_ref` | `""` | Secret ref (`${secret:name}` or `secret:name`); plaintext `password` is rejected |
| `encrypt` | `true` | TLS enabled by default (`sslmode=verify-full` / MySQL `tls=true` / MSSQL `encrypt=true`); UI warns when disabled |
| `keep_connection_open` | `true` | Reuse `*sql.DB` pool across polls/writes |
| `query_timeout_ms` | `10000` | Per-query context timeout |
| `retries` / `retry_interval_ms` | `3` / `10000` | Connector retry settings |

### 1.2 `db-reader` properties

| Property | Default | Notes |
|---|---|---|
| `poll_interval_ms` | `5000` | Polling interval in milliseconds |
| `poll_once_on_start` | `false` | Execute one poll immediately on flow start |
| `aggregate_results` | `false` | `false`: emit one JSON object message per row; `true`: emit one JSON array message |
| `fetch_size` | `1000` | Max rows scanned per poll (capped at `10000`) |
| `encoding` | `UTF-8` | Character encoding selection |
| `sql` | — | Read query; must start with `SELECT` or `WITH` |
| `post_process_mode` | `never` | `never \| after_each \| after_all` |
| `post_process_sql` | `""` | Optional DML run after each row (bound with row columns) or once after all rows (`:row_count`) |

### 1.3 `db-writer` properties & parameter binding

- `sql`: DML statement using named parameters `:field` or `${field}` (Postgres `::type` casts and quoted literals/comments are ignored).
- Named parameters are **always compiled to driver-specific positional placeholders** (`?` for SQLite/MySQL, `$N` for Postgres, `@pN` for MSSQL) and passed as bound `args...`; untrusted values are never interpolated into SQL text.
- Available parameters for `db-writer`: top-level JSON object fields from the outbound payload plus `payload`, `message_id`, `flow_id`, and `node_id`.

### 1.4 Security guarantees

- Rejects plaintext `password` fields and URL userinfo credentials in `host`/`database`.
- SQL tokenizer rejects multi-statement `;` and forbidden DDL/admin keywords (`CREATE`, `DROP`, `ALTER`, `TRUNCATE`, `ATTACH`, `DETACH`, `PRAGMA`, `VACUUM`, `COPY`, `DO`, `GRANT`, `REVOKE`).
- `db-reader` executes queries inside a read-only transaction (`sql.TxOptions{ReadOnly: true}`).
- `encrypt` defaults to `true` (radio button in Designer with plaintext security warning when disabled).

---

## 2. SMTP sender (`internal/connector/smtp`)

Built-in type: **`smtp-sender`** (`kind: output`, default `outbound_type: raw`).

Uses `github.com/emersion/go-smtp` with an internal RFC 4616 `PLAIN` SASL client (zero promotion of `go-sasl` to a direct dependency).

| Property | Default | Notes |
|---|---|---|
| `connection_profile` | `""` | Optional saved `smtp` profile (`connections.Store`, enforces `allowed_recipient_domains` if configured) |
| `host` / `port` | — / `587` | SMTP relay host and port |
| `local_address` / `local_port` | `""` / `0` | Optional local TCP binding |
| `send_timeout_ms` | `10000` | Dial/TLS/SMTP command deadline |
| `encryption` | `starttls` | `starttls \| tls \| none` (TLS 1.2+ minimum; Designer shows security warning for `none`) |
| `use_auth` | `true` | Authenticate via SASL `PLAIN` when `username` is set |
| `username` / `password_ref` | `""` | Secret ref (`${secret:name}`) only; plaintext `password` rejected |
| `to` / `cc` / `bcc` / `from` / `reply_to` | `""` | Comma-separated address lists for recipients; validated via `net/mail.ParseAddress` |
| `subject` | `""` | Supports `${message.toString()}`, `${message_id}`, `${flow_id}`, `${node_id}` |
| `charset` | `UTF-8` | MIME Content-Type charset |
| `html_body` | `false` | `false`: `text/plain`; `true`: `text/html` |
| `body_template` | `${message.toString()}` | Message body template |
| `headers` | `""` | Optional custom headers (`Name: Value` per line) |

Security & retry semantics:
- Rejects CR (`\r`), LF (`\n`), and NUL (`\x00`) in all header names and values (including after template substitution).
- 4xx SMTP errors and dial/timeout errors are classified as retryable; 5xx and validation errors are non-retryable.

---

## 3. Document writer (`internal/connector/document`)

Built-in type: **`document-writer`** (`kind: output`, default `outbound_type: raw`).

Zero-dependency, pure-Go (`CGO_ENABLED=0`) renderer supporting `pdf` (minimal PDF 1.4 with Helvetica Type1, word wrapping, multi-page xref table, string escaping), `rtf` (RTF 1.x with `\`, `{`, `}` and Unicode escaping), and `html`.

| Property | Default | Notes |
|---|---|---|
| `output` | `file` | `file` (write to VFS) \| `attachment` (return bytes in `RESPONSE` stage) \| `both` |
| `vfs.scheme` | `local` | `local \| sftp \| smb` (also accepts legacy top-level `scheme`) |
| `directory` | `/var/lib/joy-connect/docs` | Confined VFS directory when `output` is `file` or `both` |
| `filename_template` | `{message_id}_{ts}.{ext}` | Sanitized output filename template |
| `document_type` | `pdf` | `pdf \| rtf \| html` |
| `page_size` | `Letter` | `Letter \| A4 \| Legal` |
| `create_dirs` | `true` | Create missing parent directories on VFS |
| `html_template` | `${message.toString()}` | HTML-escapes substituted payload/variables to prevent markup injection |

When writing to disk/VFS, `document-writer` delegates to `internal/connector/file.Writer` for atomic temp-file + sync + rename writes.
