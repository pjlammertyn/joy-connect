<!-- SPDX-License-Identifier: MPL-2.0 -->

# Connectors & Data Types

This guide documents Joy Connect's built-in message data types, cross-type conversions, Connector SPI overview, and all built-in connector families (MLLP, MLLP Proxy, File/VFS, Database, SMTP, Document Writer, Web Services, FHIR, DICOM, Script, and Flow links).

For Flow DAG execution, edges, ACK aggregation, and GitOps YAML, see [flows-and-engine.md](flows-and-engine.md). For Lua/JS scripting APIs and Connection Profile grants, see [scripting-and-libraries.md](scripting-and-libraries.md).

---

## 1. Data Types & Cross-Type Conversion

All parsed data types implement a uniform `Document` interface exposed in both Go and Lua:

- `Type()` (`"hl7v2" | "json" | "xml" | "fhir" | "dicom" | "raw"`)
- `Get(path)` / `GetAll(path)` / `Set(path, value)` / `Delete(path)` / `Serialize()` / `Clone()`

### 1.1 HL7 v2.x (`internal/datatype/hl7v2`)

- **Versions:** 2.1–2.8.x generic parsing (Z-segments and unknown segments preserved verbatim; no strict schema validation by default).
- **Wire format & delimiters:** `\r` segment terminator on wire (tolerates `\n` / `\r\n` on input). Delimiters are read dynamically from `MSH.1` / `MSH.2` (field, component, repetition, escape, subcomponent). `MSH-1` and `MSH-2` are handled specially as the delimiters themselves.
- **Character encoding:** UTF-8 default; supports ISO-8859-1 and Windows-1252; honours `MSH-18` when `charset_from_msh18 = true`.
- **Escape sequences:** decodes on leaf `Get` and encodes on `Set` (`getRaw` bypasses decoding):
  - `\F\` (field), `\S\` (component), `\R\` (repetition), `\T\` (subcomponent), `\E\` (escape char), `\.br\` (`\n`), `\Xhh…\` (even-length hex bytes; `\r` → `\X0D\`).
  - Formatting/charset escapes (`\H\`, `\N\`, `\Cxxyy\`, `\.sp\`, etc.) are left unchanged. Lone or invalid escapes remain literal with a `W_BAD_ESCAPE` warning (never fatal).
- **Path syntax (1-based indexes):**
  ```text
  SEG           whole segment ("PID")
  SEG.F         field ("PID.5")
  SEG.F.C       component ("PID.5.1")
  SEG.F.C.S     subcomponent ("PID.5.1.1")
  SEG[n].…      nth segment occurrence ("OBX[3].5")
  SEG.F[r].…    rth repetition ("PID.13[2].1")
  SEG[*].…      all occurrences (GetAll / iteration)
  ```
- **Default auto-extracted metadata (`auto_metadata = true`):**
  `patient_id` (`PID.3.1`, fallback `PID.2.1`; sensitive), `visit_id` (`PV1.19.1`, fallback `PID.18.1`; sensitive), `placer_order_number` (`ORC.2.1`, `OBR.2.1`), `filler_order_number` (`ORC.3.1`, `OBR.3.1`), `accession_number` (`OBR.18`, `OBR.3.1`, `IPC.1.1`), `message_control_id` (`MSH.10`), `sending_application` (`MSH.3.1`), `sending_facility` (`MSH.4.1`), `receiving_application` (`MSH.5.1`), `receiving_facility` (`MSH.6.1`). `message_type` (`MSH.9`) is a fixed envelope column.
- **ACK builder:** supports `AA/AE/AR` (original mode) and `CA/CE/CR` (enhanced mode), copying `MSH-10` into `MSA-2`, swapping sender/receiver fields, setting `MSH-9` to `ACK^<trigger>`, and optionally appending `ERR`.

### 1.2 JSON, XML & Raw

- **JSON:** ordered tree preserving key order and `json.Number` precision (max depth `64`, max size `32 MiB`). Dotted/indexed paths (`patient.name[0].family`) plus JSONPath subset (`$`, `.key`, `['key']`, `[n]`, `[*]`, `..key`, simple `[?(@.k=='v')]`). `Set` creates missing intermediates.
- **XML:** `encoding/xml` tree retaining attributes, namespaces, comments, CDATA, PIs, and order. XPath 1.0 subset (child/descendant axes, attributes, positional/equality predicates, `text()`, namespace prefixes). DTD and external entity processing are **disabled** (XXE-safe by design) with entity expansion limits.
- **Raw:** byte/text pass-through without parsing.

### 1.3 FHIR & DICOM

- **FHIR (`internal/datatype/fhir`):** lossless JSON (`R4` default, `R5` supported) with `Get/Set/Delete/Count/Each`, FHIRPath subset, and structural validation.
- **DICOM (`internal/datatype/dicom`):** DICOM JSON with content-addressed blob-referenced bulkdata (`blob:sha256:...`), VR validation (`strict=true` default; `lenient` per flow), UID helpers, character-set handling, and safe bounded parsing.

### 1.4 Cross-Type Converters

Exposed in Lua and as built-in `internal` DAG nodes:
- `convert.hl7_to_xml(doc)` / `convert.xml_to_hl7(doc)` (Mirth-style `<MSH><MSH.1>…</MSH.1>…</MSH>`)
- `convert.hl7_to_json(doc)` (segment/field/component tree)
- `convert.xml_to_json(doc)` / `convert.json_to_xml(doc)` (attributes prefixed `@`, text key `#text`)
- Built-in `std.v2tofhir` Lua pack for HL7 v2 → FHIR mapping (see [scripting-and-libraries.md](scripting-and-libraries.md)).

---

## 2. Connector SPI & Built-in Internal Nodes

Connectors are compiled into the static Go binary and registered by kind (`input`, `internal`, `output`). Each implements lifecycle hooks (`Start`, `Stop`, `Health`), typed property validation, and retry error classification (`retryable` vs non-retryable).

Built-in `internal` nodes (run inline inside the DAG):

| Type | Purpose |
| --- | --- |
| `hl7-to-xml` / `xml-to-hl7` | Lossless HL7 v2 ↔ Mirth-style XML conversion |
| `hl7-to-json` | HL7 v2 → structured JSON tree |
| `xml-to-json` / `json-to-xml` | XML ↔ JSON conversion |
| `script` | Custom Lua or JavaScript filter/transformer/router/enricher step |
| `lookup-enricher` | Declarative field enrichment / code translation via lookup tables |
| `validator` | Structural/rule validation (HL7/JSON/XML/FHIR) before fan-out |

---

## 3. MLLP & MLLP Edge Proxy

### 3.1 MLLP Listener (`mllp`, `input`) & Sender (`mllp-sender`, `output`)

- **Framing:** standard MLLP (`0x0B` start, `0x1C 0x0D` end; lenient end optional). One message in flight per connection (no pipelining).
- **TLS (listener & sender):** Go `crypto/tls`, **minimum TLS 1.2** (TLS 1.3 supported), secure cipher defaults (no RC4/3DES/CBC-SHA1). Supports PEM files or secret refs, hot reload without dropping listeners, mTLS (`client_auth = none | request | require`), peer CN/SAN/SHA-256 fingerprint allow-lists, and cert-expiry alerts (30/14/7 days).
- **Sender defaults & options:**
  - `host`, `port`, `connect_timeout` (`10s`), `response_timeout` (`30s`), `keep_connection` (`true`), `max_connections` (`1` = queue threads).
  - `tls.enabled` (`true` default in GUI), `ca_ref`, optional mTLS (`client_cert_ref` / `client_key_ref`), `server_name`, `pin_sha256`, `insecure_skip_verify` (off; requires explicit `i_understand`).
  - `expect_ack` (`true`), `ack_validation` (`MSA-1 in (AA, CA)`; `AE/AR/CE/CR` configurable as retry vs error), `template` (`${message.toString()}`).
  - Correlates ACK by `MSA-2` = sent `MSH-10` and stores ACK as `RESPONSE`.
- **Listener `sourceMap`:** `remote_addr`, `remote_port`, `local_port`, `tls_peer_cn`, `tls_peer_san`, `tls_version`.
- **Health isolation:** `mllp.Sender.Health()` reads a dedicated `healthMu`-protected snapshot so status/SSE checks never block on in-flight `Send()` I/O.

### 3.2 Edge MLLP/TLS Proxy (`joy-connect-mllp-proxy`)

For sending systems lacking native TLS, the standalone static binary `joy-connect-mllp-proxy` accepts local plaintext MLLP and forwards over TLS ≥ 1.2 (optional mTLS + SPKI/leaf SHA-256 pinning) to Joy Connect:

- **Loopback-only by default:** tunnel `listen` must resolve to `127.0.0.1`, `::1`, or `localhost` unless `allow_non_loopback: true` (logs persistent `WARN`).
- **TLS mandatory upstream:** plaintext upstream is unsupported; `insecure_skip_verify` requires `i_understand: true`.
- **Modes:** framed `mllp` (default, reusing `internal/connector/mllp`) or transparent `tcp`.
- **Zero PHI persistence:** never logs payloads or writes messages to disk; disables core dumps (`RLIMIT_CORE=0`, `GOTRACEBACK=none`).
- **Key permissions:** refuses to start if `tls.key_file` is group/world-readable (Unix `0600`/`0400`; strict NTFS ACL on Windows).
- **Download, unzip & run:** GitHub Releases ship ready-to-run `.zip` archives for Linux (`amd64`/`arm64`), Windows (`amd64`), and macOS (`amd64`/`arm64`) containing the binary, `mllp-proxy.toml`, `README.txt`, `LICENSE`, and the OS service file (`joy-connect-mllp-proxy.service` or `install-service.ps1`). Edit `mllp-proxy.toml`, validate with `joy-connect-mllp-proxy check --test-tls`, and start with `joy-connect-mllp-proxy run` (defaults to `./mllp-proxy.toml`). See [operations.md](operations.md) §4 for service installation and signature verification.
- Configuration reference: [configuration.md](configuration.md) §5.

---

## 4. File / VFS Connectors (`internal/vfs`, `internal/connector/file`)

Supports `local`, `sftp`, and `smb` backends under a common `vfs` interface with **path normalization & strict confinement** (rejects `..` escapes, absolute traversal, and hostile names with `/` or NUL) and sanitized destination filenames.

- **Local backend:** confined under configured `base_dir` with symlink checks and atomic temp-file + `fsync` + rename writes.
- **SFTP backend:**
  - SSH host-key verification via `known_hosts` (hashed hosts, `@revoked`, `@cert-authority`). Unknown or changed keys fail with `ErrHostKey`; `tofu` records the key as pending and fails until approved.
  - Detects `posix-rename@openssh.com` for atomic overwrite; otherwise falls back to remove+rename and flags non-atomic overwrite in `Capabilities`.
  - Handles 1s mtime resolution, `.`/`..` filtering, `MaxPacket` auto-reduction, and Windows OpenSSH paths; reconnects with exponential backoff (`1s → 60s` + jitter).
- **SMB backend:**
  - Defaults: port `445`, NTLMv2 (`domain`, `username`, `password_ref`) or Kerberos, `min_dialect: 2.1` (`2.1 | 3.0 | 3.0.2 | 3.1.1`; SMB1 never), `require_signing: true`, `require_encryption: false`, `connect_timeout: 10s`, `keepalive: 30s`.
  - **No silent downgrade:** closes session if negotiated signing, encryption (SMB3+), or dialect fails policy. Empty username/guest rejected unless `allow_guest: true` + `i_understand`.
- **File source (`file` input):** polling cycle with readiness stability check, optional batch splitting, idempotent ingest tracking (`file_seen`), post-processing (move/archive/delete/error directory) executed only after durable ingest (or full processing).
- **File destination (`file` output):** atomic temp + sync + rename (where supported by backend), orphan temp cleanup, configurable overwrite mode (`create` / `overwrite` / `append`).

---

## 5. Database, SMTP & Document Writer

### 5.1 Database (`db-reader` / `db-writer`, `internal/connector/db`)

Drivers: `postgres` (`pgx/v5/stdlib`, `!slim || db_postgres`), `mysql` (`go-sql-driver/mysql`, `!slim || db_mysql`), `mssql` (`go-mssqldb`, `!slim || db_mssql`), and `sqlite` (`modernc.org/sqlite`, always enabled).

- **Shared properties:** `connection_profile` (optional `db` profile), `driver` (`postgres`), `host`, `port` (`5432`/`3306`/`1433`), `database`, `username`, `password_ref` (secret ref only; plaintext `password` rejected), `encrypt` (`true` default; TLS enabled), `keep_connection_open` (`true`), `query_timeout_ms` (`10000`), `retries` (`3`), `retry_interval_ms` (`10000`).
- **`db-reader` (`input`, default `json`):** `poll_interval_ms` (`5000`), `poll_once_on_start` (`false`), `aggregate_results` (`false`: row-per-message; `true`: JSON array), `fetch_size` (`1000`, max `10000`), `sql` (must start with `SELECT` or `WITH`), `post_process_mode` (`never | after_each | after_all`), `post_process_sql`. Runs inside a read-only transaction (`sql.TxOptions{ReadOnly: true}`).
- **`db-writer` (`output`, default `json`):** parameterized DML using `:field` or `${field}` compiled to native positional placeholders (`?`, `$N`, `@pN`) — untrusted values are never interpolated. Available parameters: top-level JSON fields plus `payload`, `message_id`, `flow_id`, `node_id`.
- **Security guarantees:** rejects plaintext `password`, URL userinfo in `host`/`database`, multi-statement `;`, and DDL/admin keywords (`CREATE`, `DROP`, `ALTER`, `TRUNCATE`, `ATTACH`, `DETACH`, `PRAGMA`, `VACUUM`, `COPY`, `DO`, `GRANT`, `REVOKE`).

### 5.2 SMTP Sender (`smtp-sender`, `internal/connector/smtp`)

Pure-Go client (`github.com/emersion/go-smtp` + internal RFC 4616 `PLAIN` SASL).

- **Properties:** `connection_profile` (enforces `allowed_recipient_domains` when set), `host`, `port` (`587`), `send_timeout_ms` (`10000`), `encryption` (`starttls | tls | none`; TLS ≥ 1.2), `use_auth` (`true`), `username`, `password_ref` (secret ref only), `to`/`cc`/`bcc`/`from`/`reply_to` (validated via `net/mail.ParseAddress`), `subject`, `charset` (`UTF-8`), `html_body` (`false`), `body_template` (`${message.toString()}`), `headers`.
- **Security & retries:** rejects `\r`, `\n`, and `\x00` in all header names/values (including after template substitution). 4xx/dial/timeout errors are retryable; 5xx and validation errors are non-retryable.

### 5.3 Document Writer (`document-writer`, `internal/connector/document`)

Zero-dependency pure-Go renderer for `pdf` (PDF 1.4, Helvetica Type1, word wrap, multi-page xref), `rtf` (RTF 1.x with Unicode escaping), and `html` (HTML-escaped template substitutions).

- **Properties:** `output` (`file | attachment | both`), `vfs.scheme` (`local | sftp | smb`), `directory` (`/var/lib/joy-connect/docs`), `filename_template` (`{message_id}_{ts}.{ext}`), `document_type` (`pdf | rtf | html`), `page_size` (`Letter | A4 | Legal`), `create_dirs` (`true`), `html_template` (`${message.toString()}`). Delegates disk/VFS writes to `file.Writer` for atomic temp+sync+rename.

---

## 6. Web Service Connectors (`internal/httpx`, `internal/connector/http`)

Built on Go stdlib plus in-repo JOSE/JWT, OAuth2, SOAP, GraphQL, gRPC framing/protobuf wire codec, and WSDL subset parser.

| Connector | Direction | Profiles |
| --- | --- | --- |
| `http-listener` | `input` | `rest`, `soap` (1.1/1.2), `grpc` (unary), `webhook` (signature verification) |
| `http-sender` | `output` | `rest`, `soap`, `graphql`, `grpc` (unary), templated styles (`jsonrpc`, OData) |
| `http-poller` | `input` | `rest` (paginated GET/POST), `graphql` |

### 6.1 Shared HTTP Client & Egress Policy (SSRF Protection)

- **Transport:** pooled per profile (`MaxIdleConns` `100`, `MaxConnsPerHost` `20`, `IdleConnTimeout` `90s`), `connect_timeout: 10s`, `request_timeout: 60s`, HTTP/2 over TLS, gzip/deflate decoding capped on decoded bytes (`max_response_bytes`, ratio ≤ 100:1), `follow_redirects: same_host` (max 5; strips `Authorization`/cookies cross-host; re-checks egress). Plaintext `http://` on non-loopback requires `allow_plaintext: true`.
- **Auth providers:** `none`, `basic`, `bearer`/API key, OAuth2 client credentials / JWT, mTLS.
- **Egress policy** (applies to every request, redirect, WSDL import, JWKS fetch, FHIR `next` link, and OAuth token fetch):
  1. `allowed_hosts`: empty list means **only the profile's `base_url` host** (never wildcard).
  2. `deny_private: true` (default): blocks loopback, link-local, RFC 1918/ULA, multicast, and cloud metadata (`169.254.169.254`, `fd00:ec2::254`) unless `internal: true` (admin only) or explicit CIDR allow-list.
  3. **DNS rebinding defence:** resolves DNS, checks every IP against policy, and dials the validated IP while preserving TLS `ServerName`.
  4. `allowed_ports` defaults to `[80, 443]` + `base_url` port. Schemes limited to `http`/`https`, no URL userinfo, max URL length `8 KiB`. Violations return non-retryable `ErrEgressDenied`.

---

## 7. Healthcare Protocol Connectors

### 7.1 FHIR (`internal/connector/fhir`, R4/R5)

Reuses `internal/httpx` TLS, auth, and egress controls.

- **`fhir-listener` (`input`):** RESTful FHIR endpoints, Bundle handling, receipt validation, ACK policy responses, `sourceMap` metadata for single-resource messages.
- **`fhir-poller` (`input`):** incremental polling per resource type using `_lastUpdated` / cursor paging.
- **`fhir-bulk` (`input`):** Bulk Data `$export` ingestion.
- **`fhir-sender` (`output`):** create/update/conditional/batch/transaction/operation requests with deterministic IDs, Bundle helpers, and `OperationOutcome` classification.

### 7.2 DICOM (`internal/dicom`, `internal/connector/dicom`)

Pure-Go PS3.8 Upper Layer + DIMSE engine with DICOMweb support and built-in `dicom_ae` connection profiles.

- **`dicom-scp` (`input`):**
  - `ae_titles` (exact match, trimmed), `listen_address` (`0.0.0.0`), `port` (`11112`), optional TLS/mTLS (`tls.*`).
  - `calling_ae_allow` (required; note AE titles are not authentication), `allowed_cidrs`, `accepted_sop_classes`, `max_pdu` (`65536`), `max_associations` (`10`, plus `4` per IP / `4` per AE), `max_object_size` (`4 GiB`), `inline_limit` (`64 KiB` — larger bulkdata stored in blob store).
  - `dedupe`: `exact` (SOP Instance UID + content hash, default) | `uid` | `none` (`dedupe_retention: 30d`).
  - `ack_policy` (`ON_RECEIPT_STORED`), `charset_policy` (`reject`), `store_move_correlation` (`true`).
- **`dicom-sender` (`output`):** Storage SCU with transfer-syntax negotiation, association reuse, and series ordering.
- **`dicom-op` (`output`) / Lua `dicom` module:** `c_echo`, `c_find`, `c_move` (correlated with local Storage SCP), `c_get`, `c_store`, `worklist`.
- **DICOMweb & de-identification:** `dicomweb-sender` (STOW-RS / QIDO-RS / WADO-RS) and `dicom-deidentify` internal node.
- **Conformance summary:** exposed in **Designer → Administration → DICOM Conformance**.

---

## 8. Script Connectors (`internal/connector/script`)

Run sandboxed Lua or JavaScript scripts with granted external modules enabled plus `util.sleep(ms)` (≤ 5s) and `retry.run`:

- **Common properties:** `language` (`""` inherit flow `script_language`, `"lua"`, `"js"`), `script`, `limits.timeout` (source `5m`, dest `60s`, max `1h`), `limits.max_external_calls` (`1000`), `limits.max_output_bytes` (`64 MiB`), `log_level` (`info`), `data_type`.
- **`script-poller` (`input`):** `schedule` (`interval: 60s`, 5-field `cron`, or `once`), `poll_on_start` (`true`), `jitter`, `max_messages_per_poll` (`10000`), `commit_batch` (`100`), `state_initial` (`{}`), `overlap_policy` (`skip`), `on_error` (`backoff | fixed`), `trigger_api` (`true` for `POST /flows/{id}/source/poll`). Implements `poll(ctx)` calling `ctx.emit(item)` (string, `{ raw, source_map, idempotency_key, blobs }`, or `{ json }`) and returning the new checkpoint table committed atomically with emitted messages.
- **`script-sender` (`output`):** implements `send(msg, ctx)` returning outcome/response mapped to `SENT` / retryable / non-retryable error.

For cross-flow `flow-reader` / `flow-writer` connectors, see [flows-and-engine.md](flows-and-engine.md) §7.
