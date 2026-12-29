<!-- SPDX-License-Identifier: MPL-2.0 -->

# Joy Connect Architecture

This document describes Joy Connect's runtime topology, message processing and storage lifecycle, security and BFF isolation boundaries, script sandboxing, high-availability clustering, and repository package layout.

---

## 1. System Overview & Deployment Topology

Joy Connect separates runtime message processing from human-facing web UIs across four pure-Go static binaries (`CGO_ENABLED=0`):

1. **`joy-connect-engine`** *(or `-tags slim` SQLite-only `joy-connect-engine-slim`)*: Headless integration engine exposing the REST/SSE API (`:8443` by default), Prometheus `/metrics`, health probes (`/healthz`, `/readyz`), protocol listeners/pollers, Flow DAG runtime, script sandboxes, live store, Parquet archive flusher/compactor/searcher, auth/RBAC, and hash-chained audit store.
2. **`joy-connect-designer`**: Standalone Backend-for-Frontend (BFF) and embedded Lit 3 SPA (`:8444`) for authoring flows, editing Lua/JS scripts, managing libraries/connections, and running system administration. Hard-blocked from reading live message payloads or PHI blobs.
3. **`joy-connect-viewer`**: Separate least-privilege BFF and embedded Lit 3 SPA (`:8445`) for operations dashboards, message search, audit inspection, and PHI-gated payload viewing. Hard-blocked from script debugging and flow authoring mutations.
4. **`joy-connect-mllp-proxy`** *(optional)*: Edge MLLP/TCP tunnel proxy converting plaintext loopback clinical traffic into TLS/mTLS (with optional SHA-256 certificate pinning) across site boundaries.

```mermaid
flowchart TB
    subgraph Peers["Clinical Systems & Identity Providers"]
        EHR["EHR / HIS (MLLP)"]
        PACS["PACS / Modalities (DICOM DIMSE / DICOMweb)"]
        FHIR["FHIR R4/R5 Servers"]
        FILES["SFTP / SMB+Kerberos / Local Files"]
        HTTP["HTTP / SOAP / GraphQL / gRPC Clients"]
        IDP["OIDC & LDAP / LDAPS IdPs"]
    end

    subgraph Edge["Optional Site Edge"]
        PROXY["joy-connect-mllp-proxy (MLLP/TCP to TLS/mTLS + Pinning)"]
    end

    subgraph BFFs["Origin-Isolated Web BFFs (Lit 3 SPAs)"]
        DES["joy-connect-designer (:8444) - Authoring & Admin"]
        VIEW["joy-connect-viewer (:8445) - Ops, Search & Audit"]
    end

    subgraph Engine["joy-connect-engine (:8443)"]
        API["API & SSE Hub (TLS 1.2+ / mTLS, RBAC, Rate Limit)"]
        CONN["Inbound & Outbound Connectors"]
        DAG["Flow DAG Engine & Durable Outbox"]
        SCRIPT["Script Sandbox (Lua / JS)"]
        MSGLOG["Msglog Flusher, Compactor & Searcher"]
        AUTH["Auth, Authz, Secrets & Audit"]
    end

    subgraph Storage["Persistence & Key Custody"]
        CP["Control Plane & Live Store (SQLite WAL or PostgreSQL)"]
        AUD["Tamper-Evident Audit DB (SQLite or PostgreSQL)"]
        PARQ["Parquet Archive (zstd + Bloom / Trigram Indexes)"]
        BLOB["Encrypted Blob Store (data_dir/blobs/sha256)"]
        MK["Master Key Custody (External File or Env)"]
    end

    subgraph Obs["Observability"]
        PROM["Prometheus (/metrics)"]
        OTEL["OTLP Collector (HTTP / gRPC)"]
    end

    EHR -->|"MLLP"| PROXY
    PROXY -->|"TLS / mTLS"| CONN
    EHR -->|"MLLP / TLS"| CONN
    PACS <-->|"DIMSE / DICOMweb"| CONN
    FHIR <-->|"REST / Bulk"| CONN
    FILES <-->|"VFS"| CONN
    HTTP <-->|"HTTPS / gRPC"| CONN
    IDP <-->|"OIDC PKCE / LDAPS"| AUTH

    DES -->|"mTLS (trusted_bff_certs)"| API
    VIEW -->|"mTLS (trusted_bff_certs)"| API

    API --> AUTH
    API --> MSGLOG
    API --> DAG
    CONN <--> DAG
    DAG <--> SCRIPT
    DAG --> CP
    DAG --> BLOB
    AUTH --> CP
    AUTH --> AUD
    AUTH --> MK
    DAG --> MSGLOG
    MSGLOG --> PARQ
    MSGLOG --> CP
    API --> PROM
    DAG --> OTEL
```

---

## 2. Message Processing & Storage Lifecycle

Every inbound message follows a durability-first pipeline (`internal/engine`, `internal/livestore`, `internal/message`, `internal/msglog`, `internal/search`):

1. **Ingress & Large Payload Offload**: Inbound connectors (`mllp`, `http`, `fhir`, `dicom`, `file`, `script`, `flow`) accept the payload. Large binary payloads (such as DICOM Part 10 objects and attachments) stream directly into `internal/blob` as AES-256-GCM encrypted, SHA-256 content-addressed blobs with bounded heap usage.
2. **T1 Durable Receipt (`livestore`)**: `internal/livestore` persists the inbound message record (with ordering keys and status transitions tracked by `internal/message`) before downstream processing or outbound delivery. Connectors configured for `ON_RECEIPT_STORED` return their transport ACK immediately after this commit.
3. **Flow DAG Execution**: `internal/engine` routes the message through **Preprocess → Filter → Transform → Route** stages. Script nodes execute in `internal/script` against pooled Lua or JS runtimes.
4. **Durable Outbox & Error Hold**: Outbound destinations enqueue work onto per-destination outbox queues with retry backoff. Failed messages enter an error-hold window (`storage.error_hold`) for inspection or reprocessing.
5. **Parquet Archival & Indexing (`msglog`)**: `internal/msglog.Flusher` drains completed messages on `flush_interval` or `flush_max_bytes` into zstd-compressed Parquet files partitioned by flow, writing `row_group_rows` batches alongside per-field Bloom filters and stage trigram Bloom filters (`storage.message_log.bloom`), then records the file metadata in the catalog.
6. **Compaction & Retention (`msglog.Compactor`)**: Inside `compaction.window`, small Parquet files are merged toward `compaction.target_bytes`. `retention.default_content_days` can purge PHI payloads earlier than metadata retention (`retention.default_days`), and `storage purge` tombstones are physically rewritten out.
7. **Pruned Search (`internal/search`)**: Queries prune candidate Parquet partitions via SQLite/Postgres catalog time bounds, field Bloom filters, and trigram filters before late-materializing matching rows.

```mermaid
sequenceDiagram
    autonumber
    participant Peer as External Peer (MLLP/HTTP/DICOM/File)
    participant Conn as Inbound Connector
    participant Blob as Blob Store (AES-256-GCM)
    participant Live as Live Store (SQLite/Postgres)
    participant DAG as Flow DAG & Script Sandbox
    participant Out as Outbound Connector
    participant Flush as Msglog Flusher & Compactor
    participant Parq as Parquet Archive & Catalog

    Peer->>Conn: Send message / stream
    opt Large binary / DICOM attachment
        Conn->>Blob: Stream & encrypt (SHA-256 content-addressed)
        Blob-->>Conn: BlobRef
    end
    Conn->>Live: T1 durable receipt commit (status=RECEIVED)
    Live-->>Conn: Committed (msg_id)
    Conn-->>Peer: Receipt ACK (ON_RECEIPT_STORED)

    Live->>DAG: Dispatch to Flow DAG
    DAG->>DAG: Preprocess -> Filter -> Transform (Lua/JS) -> Route
    DAG->>Live: Enqueue per-destination outbox
    DAG->>Out: Deliver transformed payload
    Out-->>DAG: Delivery status (SENT or ERROR hold)
    DAG->>Live: Update final stage status

    Flush->>Live: Poll completed messages (flush_interval / flush_max_bytes)
    Flush->>Parq: Write zstd Parquet + Bloom & trigram indexes
    Flush->>Parq: Register partition in catalog
    Note over Flush,Parq: Compactor merges files in compaction.window and enforces retention / tombstones
```

---

## 3. Security Architecture, BFF Isolation & Governance

Joy Connect enforces defense-in-depth across network boundaries, BFF route policies, RBAC, secrets custody, and audit logging:

- **Hard BFF Boundary (`internal/guibff/policy.go`)**:
  - `joy-connect-designer` (`IsRouteAllowed("designer", ...)`) **blocks** `/api/v1/blobs/*` and `/api/v1/flows/*/messages*` so flow authors and admins cannot read PHI payloads through the Designer origin.
  - `joy-connect-viewer` (`IsRouteAllowed("viewer", ...)`) **blocks** `/api/v1/debug*` (including `/api/v1/debug/library-sessions`), `/api/v1/flows/*/debug*`, `/api/v1/flows/*/export*`, `/api/v1/export/flow/*` (preventing YAML config snapshot leaks), `/api/v1/audit*`, `/api/v1/users*`, `/api/v1/roles*`, `/api/v1/sessions*`, and all mutating routes except self-service auth (`/api/v1/auth/login`, `/api/v1/auth/logout`, `/api/v1/auth/webauthn/*`, `/api/v1/me/*`), client-error reporting, and operational message actions (`search`, `export`, `reprocess`, `resolve`).
- **Mutual TLS & Trusted Origins**: Both BFFs present client certificates to the engine, which validates certificate CNs/SANs against `server.http.trusted_bff_certs` (`api.Server` enforces TLS 1.2+ everywhere unless `allow_plaintext_loopback = true` on loopback).
- **Authentication & RBAC (`internal/auth`, `internal/authz`)**:
  - Supports local Argon2id passwords + TOTP MFA + WebAuthn/Passkeys (including step-up verification for `message:read_content`, `secret:write`, `approvals`), OIDC (PKCE `S256`), and LDAP/LDAPS (`StartTLS` by default).
  - Six immutable built-in roles: `viewer`, `operator`, `phi-reader`, `flow-developer`, `auditor`, `admin`.
  - Policy guardrails: `security.separate_phi_duty` strips `message:read_content` and `message:export` from `admin`; `security.require_access_reason` requires a logged justification before reading PHI payloads; `security.four_eyes` enforces one-time administrative approval tickets (`internal/ops`, consumed once via `X-Approval-Id`, managed in **Administration → Approvals**, distinct requester and approver). These are separate from standing runtime **Flow Grants** (`internal/connections`, managed in **Connections → Flow Grants**), which authorize flows to access Connection Profiles until revoked.
- **Secrets Custody & Audit Chain (`internal/secrets`, `internal/audit`)**:
  - Master key material is loaded from an external file (`0600` on Unix; strict NTFS DACL on Windows) or environment variable—never stored inside `storage.data_dir` or backups. Secrets are envelope-encrypted with AES-256-GCM and rotatable via `joy-connect-engine secrets rekey`.
  - Every security-sensitive action appends to a hash-chained audit database (`audit.db` or Postgres), verifiable offline via `joy-connect-engine audit verify`.
- **OS Process Hardening (`cmd/joy-connect-engine/hardening_*.go`)**:
  - Disables core dumps (`RLIMIT_CORE=0` on Unix), suppresses Go panic stack dumps (`GOTRACEBACK=none` unless overridden), confines `TMPDIR`/`TEMP`/`TMP` to `<data_dir>/tmp` (`0700`), and verifies `data_dir` permissions/ACLs on startup.

```mermaid
flowchart LR
    UserDes["Author / Admin Browser"] -->|"HTTPS"| DesBFF["joy-connect-designer BFF"]
    UserView["Ops / PHI Reader Browser"] -->|"HTTPS"| ViewBFF["joy-connect-viewer BFF"]

    DesBFF -->|"Policy: blocks /blobs/* and /flows/*/messages*"| MTLS["mTLS + trusted_bff_certs"]
    ViewBFF -->|"Policy: blocks /debug* and config/flow mutations"| MTLS

    MTLS --> AuthMW["AuthN: Session / Token / OIDC / LDAP / WebAuthn"]
    AuthMW --> Policy["AuthZ Evaluator (RBAC + separate_phi_duty + require_access_reason + four_eyes)"]
    Policy --> Handlers["Engine API & SSE Hub"]
    Policy --> AuditLog["Hash-Chained Audit Store (audit.db)"]
```

---

## 4. Script Sandboxing & High Availability

### Script Execution Sandboxes (`internal/script`)

Each flow can run Lua 5.1 (`gopher-lua`) or JavaScript (`goja`) transformers under one of three sandbox modes configured by `engine.script_sandbox`:

- **`inprocess`** *(default)*: Pooled VMs (`lua_pool_size_per_script`) with wall-clock `script_timeout` and memory limits (`max_script_memory_mb`). Fastest path for trusted scripts.
- **`wasm`**: Executes embedded WASI WebAssembly guest modules (`internal/script/wasmguest/guest.wasm` for Lua; `internal/script/wasmguestjs/guest_js.wasm` for JS) inside `wazero` with linear-memory bounds and deterministic isolation.
- **`subprocess`**: Spawns an isolated `joy-connect-engine script-worker` child process communicating over a framed stdin/stdout protocol (`sandbox_wire.go`).

### High Availability Clustering (`internal/cluster`)

When `storage.backend = "postgres"` and `cluster.enabled = true`, multiple `joy-connect-engine` nodes coordinate active-active execution:

- **Flow Leases**: `internal/cluster.Coordinator` acquires and renews per-flow ownership leases (`lease_ttl`, `renew_interval`) in PostgreSQL so singleton source listeners/pollers run on one active owner at a time and fail over automatically if a node stops renewing.
- **Node Heartbeats & Shared Storage**: Nodes publish heartbeats (`heartbeat_interval`, `node_ttl`) and share Parquet archives and encrypted blobs via `cluster.shared_data_dir`.
- **Cross-Node SSE Event Bridge**: Runtime and audit events published on any node are persisted and polled (`event_poll_interval`) so connected Designer/Viewer SSE clients stay synchronized regardless of which node handles a flow.

```mermaid
flowchart TD
    subgraph Sandbox["Script Execution Modes (engine.script_sandbox)"]
        Exec["DAG Script Stage"] -->|"inprocess"| Pool["Pooled Lua / Goja VMs"]
        Exec -->|"wasm"| Waz["wazero WASI Runtime (guest.wasm / guest_js.wasm)"]
        Exec -->|"subprocess"| Sub["joy-connect-engine script-worker (stdin/stdout)"]
    end

    subgraph Cluster["HA Cluster Mode (storage.backend = postgres, cluster.enabled = true)"]
        N1["Engine Node 1 (Coordinator)"] <-->|"Leases, Heartbeats & Events"| PG["PostgreSQL Primary"]
        N2["Engine Node 2 (Coordinator)"] <-->|"Leases, Heartbeats & Events"| PG
        N1 <-->|"Parquet & Blobs"| SharedFS["cluster.shared_data_dir"]
        N2 <-->|"Parquet & Blobs"| SharedFS
        PG -->|"SSE Event Bridge (event_poll_interval)"| N1
        PG -->|"SSE Event Bridge (event_poll_interval)"| N2
    end
```

---

## 5. Frontend Architecture & Codebase Map

### Frontend (`web/`)

The Designer and Viewer SPAs are built with **Lit 3**, **`@lit/context`**, **`@lit-labs/signals`**, and **esbuild** (`web/scripts/build.mjs`), with no runtime CDN dependencies:

- **Shared Core (`web/packages/core/`)**: Reusable `jc-*` UI components (flow canvas, minimap, HL7 viewer, schema form, table, tabs, dialogs, RBAC `<jc-can>` gate), generated TypeScript API client (`api/generated.ts`), SSE event stream client, client-side router, keyboard shortcuts, and `en`/`nl` i18n dictionaries.
- **Bundle Isolation (`web/scripts/build.mjs`)**:
  - `viewer` builds fail if CodeMirror, `designer/src/`, `flow-editor`, `jc-code-editor`, or `jc-rule-builder` are pulled into the bundle.
  - `designer` builds fail if `viewer/src/`, `viewer-dashboard-view`, `viewer-flows-view`, `message-browser`, or `audit-view` are pulled in.
  - Both initial shells must stay within a **150 KiB gzip** budget (`SHELL_GZIP_BUDGET_BYTES`), and `web/scripts/build.test.ts` (run via Vitest) asserts deterministic SHA-256 build reproducibility across separate output directories.
- **Static Security & CSP Linter (`web/scripts/lint.mjs`)**: Scans all `.ts` and `.html` sources and rejects `innerHTML`, `outerHTML`, `unsafeHTML`, `document.write`, `eval`, `new Function`, inline `style=`, inline `<script>` tags, and external `http(s)://` CDN links.
- **Go Binary Embedding**: `web/scripts/build.mjs` outputs directly to `cmd/joy-connect-designer/dist/` and `cmd/joy-connect-viewer/dist/`, which are embedded via `//go:embed all:dist` into the respective Go BFF binaries.

### Repository Package Map

| Path | Responsibility |
| --- | --- |
| `cmd/joy-connect-engine/` | Engine daemon, CLI (`serve`, `migrate`, `check`, `user`, `flow`, `secrets`, `storage`, `audit`, `backup`, `healthcheck`, `script-worker`, `completion`, `version`), OS hardening |
| `cmd/joy-connect-designer/` | Designer BFF server (`serve`, `check`, `version`) with embedded Designer SPA |
| `cmd/joy-connect-viewer/` | Viewer BFF server (`serve`, `check`, `version`) with embedded Viewer SPA |
| `cmd/joy-connect-mllp-proxy/` | Edge MLLP/TCP TLS proxy CLI (`run`, `check`, `version`) |
| `cmd/joy-connect-bench/` | Scale benchmark harness (`mllp`, `script`, `search`, `dicom-stream`, `all`) |
| `internal/config/` | Strict TOML loading, `JOY_CONNECT_*` env overrides, validation, and secret redaction |
| `internal/api/` | HTTP/TLS server, cert hot-reloader, route registry, middleware, OpenAPI & TS codegen, SSE hub |
| `internal/guibff/` | BFF reverse proxy and `IsRouteAllowed` isolation policy enforcement |
| `internal/auth/`, `internal/authz/` | Local Argon2id, TOTP, WebAuthn, OIDC, LDAP, sessions/tokens, RBAC roles & policies |
| `internal/audit/`, `internal/secrets/` | Hash-chained audit log store and AES-256-GCM envelope secrets + key ring |
| `internal/engine/`, `internal/flows/` | Flow DAG model, YAML/Mirth import, lifecycle manager, pipeline, debug sessions |
| `internal/connector/` | Protocol connectors: `mllp`, `http` (REST/SOAP/GraphQL/gRPC), `fhir`, `dicom`, `file`, `script`, `flow` |
| `internal/datatype/` | Parsers, serializers, and converters for `hl7v2`, `fhir`, `dicom` (streaming Part 10), `json`, `xml` |
| `internal/script/` | Lua (`gopher-lua`) & JS (`goja`) runtimes, stdlib modules (`modules/`), WASI & subprocess sandboxes |
| `internal/store/sqlite/`, `internal/livestore/` | SQLite WAL & PostgreSQL stores, Goose migrations, T1 live store & outbox |
| `internal/msglog/`, `internal/search/`, `internal/blob/` | Zstd Parquet writer/flusher/compactor, Bloom/trigram search, encrypted blob store |
| `internal/cluster/`, `internal/ops/` | PostgreSQL HA lease/heartbeat/event coordinator, alert rules, four-eyes approvals |
| `internal/telemetry/`, `internal/metrics/`, `internal/logging/` | OTLP HTTP/gRPC tracing, HL7 `traceparent` propagation, Prometheus metrics, structured logging |
| `internal/vfs/`, `internal/httpx/` | Virtual filesystem (local, SFTP, SMB/Kerberos) and hardened outbound HTTP client |
| `internal/tools/checkdeps/`, `internal/tools/sbom/` | Dependency allow-list/license verifier and CycloneDX 1.5 JSON SBOM generator |
| `web/` | Shared Lit core (`packages/core`), Designer SPA (`designer`), Viewer SPA (`viewer`), build/lint/test/E2E |
| `deploy/` | Systemd units, Podman Quadlets, Windows service installer, and `interop/compose.yml` stack |
| `test/interop/` | Real container and loopback interoperability tests (`//go:build interop`) |
