# SPEC: Joy Connect — Open Integration Engine

A Mirth Connect–inspired healthcare integration engine written in Go, with a web GUI built on Lit web components. Integrations are organized into **Flows** (e.g., *ADT Flow*, *Labo Flow*) — each Flow is a directed acyclic graph (**DAG**) of **Input**, **Internal**, and **Output** connectors (and may contain multiple disconnected subgraphs). Every connector supports filtering, Lua transformation, and templates. Control-plane state lives in SQLite; the searchable message history lives in columnar Parquet files indexed by a SQLite catalog (OpenObserve-style).

Status: Draft v0.2

Changes from v0.1: Go rationale and **minimal supply-chain policy** added (§2.1–2.3); storage redesigned as **SQLite control plane + live store + Parquet message log** with dynamic per-flow schemas, SQLite-resident Bloom filters, and late-materialization search (§8); PostgreSQL, WebSocket, chi, Prometheus client, Vite and OpenTelemetry dropped from v1 to keep the dependency tree small; implementation guidance for AI-assisted development added (§18).

**Companion behavioural specs** (normative for their areas; they win over this overview where they differ): `docs/spec/hl7v2.md`, `mllp.md`, `mllp-proxy.md` (client MLLP/TLS wrapper), `script.md`, `msglog.md`, `file.md`, `engine.md` (core); `luastd.md` (prebuilt Lua modules, connection profiles, grants), `libraries.md` (code/snippet libraries), `attachments.md` (blob store), `connector-script.md`, `connector-flow.md` (flow reader/writer), `connector-webservice.md` (REST/SOAP/GraphQL/gRPC), `connector-fhir.md`, `connector-dicom.md` (extension connectors); `api.md` (REST/SSE API, authentication, RBAC, audit), `gui.md` (Lit GUI: app shell, in-repo node-graph library `jc-flow`, drag-and-drop flow builder, multi-flow workspace). **Implementation plan** for the spike phase, M0 and G0: `docs/plan/m0-g0.md`.

---

## 1. Goals and non-goals

### 1.1 Goals

- **Security-isolated multi-module architecture** — separate static Go binaries (`CGO_ENABLED=0`, no JVM, no external runtime, no external database server):
  1. **`joy-connect-engine`** (headless): runs all Flow DAGs, storage, search, and the authenticated `/api/v1` REST/SSE API; **no GUI assets embedded**.
  2. **`joy-connect-designer`**: standalone web GUI binary (Lit, `go:embed`) for **designing Flow DAGs and Lua scripts** (libraries, templates, script tester, deploy, admin); no live PHI message browser. Gated by RBAC permission `gui:designer` (mapped from OIDC claims, LDAP/AD groups, or local roles).
  3. **`joy-connect-viewer`**: standalone web GUI binary (Lit, `go:embed`) for **read-only viewing of Flow DAGs** (cannot edit DAGs or scripts) plus **all messages, search, statistics, dashboards, alerts, and audit**. Gated by RBAC permission `gui:viewer` (mapped from OIDC claims, LDAP/AD groups, or local roles).
  4. **`joy-connect-mllp-proxy`**: standalone client binary wrapping legacy plain MLLP sockets in MLLP/TLS (`docs/spec/mllp-proxy.md`).
- **Flow DAG model** matching hospital domain flows (e.g., *ADT Flow*, *Labo Flow*): each Flow is a deployment, storage, schema, and RBAC container holding a DAG of **Input**, **Internal**, and **Output** connectors (including multiple disconnected subgraphs), with per-connector filters, Lua transformers, templates, response handling, durable output queues, message store, and reprocessing.
- Filters and transformers written in **Lua** (see §5.1 for the feasibility decision).
- Content types in v1: **HL7 v2.x**, **JSON**, **XML**.
- Transports in v1:
  - **MLLP**, plain and **over TLS** (listener and sender), plus `joy-connect-mllp-proxy`.
  - **File** connector over **local FS**, **SMB** (file shares) and **SFTP**.
- **Small, auditable supply chain**: standard library first; a hard budget on direct and transitive dependencies enforced in CI (§2.2).
- **Fast search over large message history** without a database server: Parquet files + SQLite catalog with time, min/max and Bloom-filter pruning and late payload materialization (§8).
- Operationally safe for PHI: TLS everywhere, encrypted secrets, optional content encryption, audit log, retention controls.
- GitOps-friendly: flows are plain YAML files that can be exported/imported/versioned.

### 1.2 Non-goals (v1)

- Wire or API compatibility with Mirth Connect (no Mirth Administrator, no flow XML import in v1; a converter is a possible later addition).
- Java/JavaScript (Rhino) script compatibility. (A `goja`-based JS engine is a planned later option behind the same interface, §5.1.)
- In the first release (M0–M6): HTTP/SOAP/GraphQL/gRPC, FHIR, DICOM, database access and the script connector. They are **specified** (`docs/spec/connector-*.md`, `luastd.md`) and scheduled in M7–M10 (§16). Not specified at all yet: WebSocket/SSE sources, gRPC streaming, generic JDBC/ODBC.
- PostgreSQL or any external database; multi-node clustering / HA (single node in v1, see §16).
- HL7 v3/CDA-specific tooling (XML is supported as generic XML).
- Per-message in-place updates or deletes of historical messages (history is immutable columnar data; erasure is handled by tombstones + compaction, §8.9).

### 1.3 Terminology

| Term | Meaning |
|---|---|
| Flow | A deployment, storage, schema, and RBAC container holding a DAG of connectors (e.g., *ADT Flow*, *Labo Flow*); may contain multiple disconnected subgraphs |
| Connector (Node) | A unit in a Flow DAG of kind `input` (e.g., MLLP Listener, File Reader), `internal` (e.g., HL7-to-XML, Lua Script, Enricher), or `output` (e.g., MLLP Sender, File Writer); every connector supports filter, transform, and templates |
| Edge | A directed link `from → to` between two connectors inside a Flow (acyclic; may be enabled/disabled) |
| Message | One unit ingested by an `input` connector in a Flow, tracked across every node it traverses |
| Node message | The state of a message at one connector node (`node_id`, `node_kind`, status, content stages, maps, metadata) |
| Content stage | RAW, PROCESSED_RAW, TRANSFORMED, ENCODED, SENT, RESPONSE, RESPONSE_TRANSFORMED |
| Live store | SQLite tables holding messages that are in flight or not yet archived |
| Message log | Immutable Parquet files holding completed messages, partitioned by `flow_id` and date |
| Catalog | SQLite tables describing every Parquet file (time range, stats, Bloom & trigram filters) |
| Flush | Moving completed messages from the live store into a new Parquet file |

---

## 2. Architecture

```mermaid
flowchart LR
  RemoteIn["Remote systems (MLLP/TLS, SMB, SFTP, local)"]
  RemoteOut["Remote systems (MLLP/TLS, SMB, SFTP, local)"]

  subgraph GUIs["Separate GUI Modules (deployable in separate VLANs)"]
    Designer["joy-connect-designer (Lit SPA + BFF: DAG & script authoring, requires gui:designer)"]
    Viewer["joy-connect-viewer (Lit SPA + read-only BFF: read-only DAGs, messages & stats, requires gui:viewer)"]
  end

  subgraph Engine["joy-connect-engine (headless process, NO GUI)"]
    subgraph FlowDAG["Flow DAG (1..N disconnected subgraphs)"]
      InConn["Input connectors (MLLP, File, HTTP, FHIR, DICOM, Flow Reader)"]
      IntConn["Internal connectors (HL7-to-XML, HL7-to-JSON, Script, Enricher — inline DAG)"]
      OutQ["Output connectors + durable queues (filter / transform / send / response)"]
      InConn --> IntConn --> OutQ
      InConn --> OutQ
    end
    SQLite["SQLite (WAL): control plane + live store + queues + catalog"]
    Parquet["Parquet message log (data/flow_id=.../date=.../part-....parquet, zstd)"]
    Search["Search executor (catalog, Bloom, trigram, pushdown)"]
    API["REST / SSE API + RBAC (Local+TOTP / OIDC claims / LDAP groups)"]
    Lua["Lua runtime (pooled VMs, sandboxed)"]

    InConn -- "durable write before ACK (T1)" --> SQLite
    IntConn -- "atomic DAG fan-out (T2)" --> SQLite
    OutQ -- "state transitions" --> SQLite
    SQLite -- "flusher (10 s / 64 MiB)" --> Parquet
    Parquet --> Search
    Search -- "catalog pruning" --> SQLite
    API --> SQLite
    API --> Search
    InConn -.-> Lua
    IntConn -.-> Lua
    OutQ -.-> Lua
  end

  RemoteIn --> InConn
  OutQ --> RemoteOut
  Designer -- "HTTPS / mTLS (gui:designer)" --> API
  Viewer -- "HTTPS / mTLS (gui:viewer)" --> API
```

### 2.1 Why Go

An integration engine is an I/O switchboard (TCP/MLLP, TLS, files, SSH, XML/JSON parsing) with embedded user scripting and a long-lived storage layer. Go fits because:

| Criterion | Go | Rust | Elixir / Erlang / Gleam (BEAM) |
|---|---|---|---|
| Standard library breadth | `net`, `net/http`, `crypto/tls`, `encoding/xml\|json`, `database/sql`, `log/slog` cover most of the I/O surface | Minimal std; HTTP/TLS/async/serde via crates | Strong OTP/networking stdlib; enterprise healthcare/binary protocols rely on Hex or NIFs |
| Typical dependency tree | Small (tens of packages) | Large (hundreds of crates for async + TLS + Parquet) | Moderate, plus native NIF toolchains for binary work |
| Fault isolation & supervision | Manual (`recover()`, `context`, bounded queues) | Manual (`catch_unwind`, Tokio task supervision) | Best-in-class (OTP supervision trees, per-flow crash isolation, preemptive scheduler) |
| Parquet, DICOM, SQLite & crypto | `parquet-go`, pure-Go `modernc.org/sqlite` (no cgo), stdlib + small pure-Go modules | Best-in-class raw speed (`arrow-rs`, `rusqlite`) | Needs C/Rust NIFs for heavy binary workloads, eroding BEAM crash isolation |
| Embedded scripting | Pure-Go Lua (`gopher-lua`) and JS (`goja`) | Heavy C++ bindings or `wasmtime` | Weak without native NIFs |
| Static single binary & Windows Server ops | First-class (`CGO_ENABLED=0` static binary; trivial Linux systemd / Windows Service) | Single binary, with heavier C/MSVC build friction for SQLite/TLS toolchains | Linux-first; requires an ERTS release bundle, which is heavier/clunkier on Windows |
| Productivity with AI-assisted coding | Simple type system, large corpus, fast compiles | Borrow-checker friction in async/flow code | Smaller healthcare/systems corpus (good OTP patterns, slower binary integration) |

Goroutines plus bounded flows map directly onto Mirth-style source → pipeline → destination-queue fan-out. Joy Connect borrows OTP's operational discipline inside Go: per-flow isolation, bounded queues, explicit backpressure, panic recovery, and graceful shutdown.

Dependency counts above are **estimates**; the real numbers are measured and gated in CI (§2.2).

### 2.2 Supply-chain policy (hard requirements)

1. **Standard library first for small utilities — ask before hand-rolling or adopting modules.** Keep trivial helpers in-repo when stdlib suffices, while preferring solid, reputable Go modules with small dependency trees over hand-rolling non-trivial infrastructure, cryptography, auth protocols (OIDC/JOSE/LDAP), database migrations, or domain/binary formats (Parquet, DICOM, SMB, SFTP). Before implementing any non-trivial capability in-repo, the AI agent **must check whether a reputable, low-dependency Go module exists**, report its licence, maintenance health, and transitive dependency footprint, and **ask the user** whether to adopt it or build in-repo. Every adopted third-party dependency needs a written justification in `docs/dependencies.md` (what it replaces, why it was chosen, maintenance health, licence, transitive count).
2. **Allow-list gate (no arbitrary module cap):** Every direct Go module in `go.mod` must be recorded in `docs/dependencies.md` with its pinned version, purpose, licence, and transitive count (`go list -m all` tracked in PRs). `make check-deps` fails on any undocumented module or version drift.
3. **No cgo.** `CGO_ENABLED=0` for all release builds (pure-Go SQLite and everything else).
4. **Verify and lock:** `go.sum` committed and verified (`go mod verify`); `GOFLAGS=-mod=readonly` in CI (`vendor/` gitignored); `govulncheck` blocks releases.
5. **Pinned versions** only; upgrades are explicit PRs with a changelog review. Dependencies younger than 14 days at selection time are not adopted.
6. **Reproducible builds** (`-trimpath`, fixed `-ldflags`), SBOM (CycloneDX) generated per release, release artifacts signed (cosign/minisign).
7. **Frontend:** runtime dependencies are **Lit 3** (`lit`, `@lit/context`, `@lit-labs/signals`) and CodeMirror 6 (for the script editor, lazy-loaded); both vendored in-repo or locked via `web/package-lock.json` and built with a **single esbuild binary** (build-time only). `npm ci --ignore-scripts`; no runtime `node_modules`; no CDN assets; no third-party scripts at runtime.
8. **Dev-only tooling** (TypeScript type-check, Playwright, axe) is isolated from the shipped artifact and never imported by it.
9. **Extension modules** behind build tags (database drivers, extra DICOM character sets, optional FHIR versions) are recorded in their own section of `docs/dependencies.md` (`docs/spec/luastd.md` §2.5); the core allow-list in item 2 is unaffected. Release variants: `joy-connect` (default tags) and `joy-connect-slim` (no external drivers). Protocol/domain stacks (gRPC, SOAP, GraphQL, FHIR, DICOM) may adopt reputable pure-Go modules with small dependency trees (for example, `github.com/suyashkumar/dicom` for extracting pixel images and metadata from DICOM objects) after asking the user and documenting the module in `docs/dependencies.md`.

### 2.3 Technology choices

| Concern | Choice | Notes |
|---|---|---|
| Language | Go ≥ 1.26 | `slog`, generics, `iter`, `ServeMux` method/pattern routing, `http.Protocols` |
| HTTP/API | `net/http` stdlib | Routing by `ServeMux` patterns; **SSE** for live updates (no WebSocket dependency) |
| Script runtimes & sandbox | `github.com/yuin/gopher-lua` (Lua 5.1) + build-tagged `github.com/dop251/goja` (ES5.1+ JS, excluded in `-tags slim` unless `-tags js`) + `github.com/tetratelabs/wazero` (`CGO_ENABLED=0`) | Pure Go, no cgo; `engine.script_sandbox = "inprocess" \| "wasm" \| "subprocess"` (`guest.wasm` & `guest_js.wasm` WASI reactors, or `joy-connect-engine script-worker`) |
| Control plane / live store / catalog | SQLite via `modernc.org/sqlite`, or optional PostgreSQL via `github.com/jackc/pgx/v5/stdlib` (`!slim \|\| db_postgres`) | SQLite WAL mode (single writer + reader pool) or PostgreSQL single-node / active-active HA (`§16.1.6`) |
| Database migrations | `github.com/pressly/goose/v3` | Embedded forward-only SQLite & PostgreSQL migrations (`goose.NewProvider`; `goose_db_version`, `goose_db_version_audit`) |
| Message log | Parquet via `github.com/parquet-go/parquet-go` | Zstd compression, dynamic schemas; API usage verified against the pinned version (§17 R10) |
| DICOM (image & metadata) | Candidate: `github.com/suyashkumar/dicom` (MIT, pure Go) | Extracts pixel data/images and DICOM dataset metadata; confirm adoption before M9 |
| Bloom filters, metrics exposition, cron parsing, router | **In-repo** (small, tested) | Avoids `prometheus/client_golang`, `chi`, etc. |
| SMB | `github.com/cloudsoda/go-smb2` + `github.com/jcmturner/gokrb5/v8` | SMB2/3 with NTLMv2 (`ntlm`) and Kerberos SPNEGO (`kerberos`, AES-256-CTS, keytab/password, no silent NTLM fallback) |
| WebAuthn / FIDO2 | `github.com/go-webauthn/webauthn` | Hardware passkeys (registration, discoverable login, clone detection, `uv=required` step-up) |
| SFTP/SSH, argon2id | `github.com/pkg/sftp`, `golang.org/x/crypto` (`ssh`, `ssh/knownhosts`, `argon2`) | |
| TOML | `github.com/BurntSushi/toml` (0 transitive deps) | Primary config format (`joy-connect.toml`, `designer.toml`, `viewer.toml`, `mllp-proxy.toml`); env overrides secondary |
| YAML | One maintained YAML library | Only needed for GitOps flow/library import/export; JSON remains the API format |
| GUI | Lit 3 + `@lit/context` + `@lit-labs/signals` (+ CodeMirror 6, lazy) via esbuild | Native ES modules; embedded with `go:embed` |

Dropped from v1 (compared with v0.1): `chi`, `prometheus/client_golang`, Vite, WebSocket library, `@vaadin/router`, OpenAPI codegen toolchain *(PostgreSQL via existing `pgx/v5/stdlib` and in-repo opt-in OpenTelemetry OTLP export in `internal/telemetry` were later added with zero new external modules per `§16.1.6` & `§16.1.17`)*.

### 2.4 Package layout

```
cmd/joy-connect-engine/          headless engine binary & CLI (serve, migrate, user, flow import/export, check, storage compact/verify) — NO GUI
cmd/joy-connect-designer/        standalone Designer GUI server (embeds web/designer/dist + BFF proxy to engine; requires gui:designer)
cmd/joy-connect-viewer/          standalone Viewer GUI server (embeds web/viewer/dist + read-only BFF proxy to engine; requires gui:viewer)
cmd/joy-connect-mllp-proxy/      standalone client tool: localhost plain MLLP -> MLLP/TLS proxy to Joy Connect (docs/spec/mllp-proxy.md)
internal/mllpproxy/              proxy tunnel listener, mllp/tcp forwarder, TLS hot reload
internal/guibff/                 shared HTTPS reverse-proxy/BFF + route allow-list enforcement for designer and viewer binaries
internal/engine/           flow lifecycle, pipeline, queues, scheduler
internal/message/          Message, ConnectorMessage, content stages, status enums
internal/datatype/hl7v2/   parser, serializer, ACK builder, path accessor
internal/datatype/json/    document model + path accessor
internal/datatype/xml/     document model + path accessor
internal/script/           Lua runtime, VM pool, sandbox, API bindings
internal/connector/        Connector SPI, registry
internal/connector/mllp/   listener + sender, TLS
internal/connector/file/   reader/writer over a vfs
internal/connector/http/   HTTP listener/sender/poller + SOAP/GraphQL/gRPC profiles (shared client in internal/httpx)
internal/connector/fhir/   FHIR sender/listener/poller/bulk (internal/fhir, internal/datatype/fhir)
internal/connector/dicom/  Storage SCP/SCU, Q/R client ops, worklist (internal/dicom, internal/datatype/dicom)
internal/connector/script/ Lua script source/destination
internal/connections/      connection profiles + grants
internal/library/          code libraries, snippets, test runner
internal/blob/             content-addressed attachment store
internal/vfs/              FS interface: local, smb, sftp
internal/store/sqlite/     control plane, live store, queues, catalog, migrations (embedded SQL)
internal/msglog/           Parquet writer/reader, dynamic schema, flusher, compactor
internal/search/           catalog pruning, Bloom filters, pushdown, late materialization
internal/api/              REST handlers, SSE hub, route registry (OpenAPI generated from it)
internal/auth/             users, roles, sessions, API tokens (OIDC later)
internal/secrets/          secret encryption, key-provider interface
internal/audit/            audit log
internal/metrics/          Prometheus text exposition (in-repo)
web/                       Lit app (src/, esbuild script); built into web/dist
docs/ testdata/ examples/
```

---

## 3. Core concepts and processing pipeline

### 3.1 Flow (DAG container) and the 3 connector kinds

A **Flow** models a hospital domain data flow (e.g., *ADT Flow*, *Labo Flow*, *Billing Flow*) and is the container for deployment, versioning, storage, metadata schema, retention, encryption, grants, and RBAC:

- `id` (UUID), `name`, `description`, `enabled`, `revision`, `tags` / `groups`
- **Graph (`nodes` and `edges`):** a directed acyclic graph (**DAG**) of connectors. A single Flow may contain **one or more completely separate, disconnected subgraphs** (e.g., an MLLP ADT ingest graph and an SFTP ADT reconciliation graph side by side in the same *ADT Flow*).
- **Three connector kinds**:
  1. **`input`** (in-degree = 0; 1..N per flow): receives external or cross-flow messages (e.g., `mllp`, `file` reader, `db-reader`, `http-listener`, `soap-listener`, `fhir-listener`, `fhir-bulk`, `dicom-scp`, `script-source`, `flow-reader`). Owns `inbound_type`, `inbound_properties`, `ack_policy`, `response_from`, and backpressure gate.
  2. **`internal`** (in-degree ≥ 1, out-degree ≥ 1; 0..N per flow): in-process conversion, routing, enrichment, or validation step (e.g., `hl7-to-fhir`, `dicom-deidentify`, `script`). Runs **inline** during DAG traversal.
  3. **`output`** (in-degree ≥ 1, out-degree = 0; 0..N per flow): delivers messages to external systems or another Flow (e.g., `mllp`, `file` writer, `db-writer`, `document-writer`, `http-sender`, `soap-sender`, `smtp-sender`, `fhir-sender`, `dicom-sender`, `dicom-worklist`, `dicom-commit`, `dicom-mpps`, `dicomweb-sender`, `script-dest`, `flow-writer`). Owns `outbound_type`, `outbound_properties`, `template`, `response_transformer`, and a **durable queue** with retry/backoff and worker pool.
- **Arrow (`edge`) scripts and routing properties:** directed edges between connectors own ordered lists of per-route `filters` and `transformers` steps (`EdgeScriptStep` with optional `id`, `name`, `enabled`, `language`, `script`, `source_hash`, and `operator` `AND` | `OR` on filter steps; evaluated left-to-right with boolean short-circuiting for filters and sequential document chaining for transformers), alongside backwards-compatible single `filter` and `transformer` scripts (and legacy fallback to node-level `filter`/`transformer` when an edge defines none), ensuring multiplexed fan-out branches never collide on shared target scripts. Edges also support optional `name`, `description`, `priority` (ascending fan-out dispatch order; `0` preserves declaration order), `wait_for_previous` (wait for preceding sibling destination before dispatching), and `error_action` (`continue` default | `fail_message`).
- **Graph invariants** (enforced on save and deploy):
  - **Acyclic:** cycles are rejected with the cycle path.
  - **Valid edge directions:** `input` has no incoming edges; `output` has no outgoing edges; `internal` sits between `input` and `output` (or other `internal` nodes).
  - **No same-input diamond:** two *different* `input` nodes may converge into a shared `internal` or `output` node (e.g., MLLP and SFTP both feeding `hl7-normalize → ehr-out`), but a single `input` node's reachable subgraph must be a **tree** (at most one path from a given `input` node to any downstream node). This guarantees `(message_id, node_id)` is unique per message with zero duplicate-node execution ambiguity.
- **Flow-level scripts:** `on_deploy`, `on_undeploy`, optional `preprocess` / `postprocess`.
- **Storage settings:** which content stages are written to the message log, `payload_trigram_stages`, retention, encryption (§8.10).
- **Metadata columns:** named, typed values extracted per message; become dynamic Parquet columns and searchable fields (§3.6, §8.5).

Flow states: `UNDEPLOYED → DEPLOYING → STARTED ⇄ PAUSED ⇄ STOPPED → UNDEPLOYED`, plus `ERROR`.

### 3.2 Message flow and content stages

The content stages mirror Mirth's message lifecycle: **Raw → ProcessedRaw → Transformed → Encoded → Sent → Response (→ ResponseTransformed)**.

```
1. Input connector receives bytes ─► RAW written durably to the live store (T1, before any ACK per policy)
2. Preprocessor script (optional, may modify raw text)  ─► PROCESSED_RAW
3. Parse into the input connector's inbound data type (HL7 / JSON / XML / FHIR / DICOM / raw)
4. Input connector filter   ── false ──► status FILTERED, stop (ACK still returned per input ACK policy)
5. Input connector transformer                          ─► TRANSFORMED (input node)
6. Inline DAG traversal (topological order from this input node along enabled edges):
     For each reachable internal connector:
       a. Filter  ── false ──► node status FILTERED (downstream branch stops; sibling branches continue)
       b. Built-in conversion / transformer / template  ─► TRANSFORMED (node); error ─► node ERROR (branch stops)
     For each reachable output connector (prepared in same atomic transaction T2):
       a. Filter  ── false ──► node status FILTERED
       b. Transformer + template                        ─► TRANSFORMED, then ENCODED (serialized outbound form)
       c. Enqueued into the output connector's durable queue (or sent inline if queue_mode = never/queue_on_failure)
7. Output connector worker sends (with retry/queue policy) ─► SENT, RESPONSE, RESPONSE_TRANSFORMED
8. Postprocessor script
9. Input response generated (e.g. HL7 ACK/NAK) and returned to sender
10. When every node message of the message is flush-eligible (§8.3), the message is archived to the message log
```

Input ACK policy (configurable per MLLP/HTTP/FHIR `input` connector):

- `ON_RECEIPT_STORED`: ACK `AA` once the message is durably stored in the live store (default; fastest, safest for senders).
- `AFTER_INLINE_PROCESSING`: ACK after the input + all reachable `internal` connectors and output encodings commit in T2; `AE` on script/parse error.
- `AFTER_ALL_OUTPUTS`: ACK after all synchronous `output` attempts reachable from this input finish (optionally mapped from an output's response via `response_from`).

### 3.3 Message and node message statuses

`RECEIVED`, `FILTERED`, `TRANSFORMED`, `SENT`, `QUEUED`, `ERROR`, `PENDING`.

A message's overall status is derived: `ERROR` if any node message is `ERROR`; `QUEUED`/`PENDING` if any is still in-flight; otherwise `SENT`/`FILTERED`.

### 3.4 Maps (script-visible state)

| Map | Lifetime | Access |
|---|---|---|
| `ctx.sourceMap` | One message; read-only, set by the `input` connector (remote IP, file name, MLLP port, …) | read |
| `ctx.flowMap` | One message, shared across all nodes visited by the message (alias `ctx.flowMap` kept for Lua ergonomics) | read/write |
| `ctx.nodeMap` | One node message (alias `ctx.connectorMap`) | read/write |
| `ctx.responseMap` | One message; output responses keyed by `output` node name | read/write |
| `globalFlowMap` | Per flow, until undeploy | read/write (thread-safe) |
| `globalMap` | Engine lifetime (memory only) | read/write (thread-safe) |
| `configMap` | Persisted key/value configuration (editable in GUI) | read |

Per-message maps (`sourceMap`, `flowMap`, `nodeMap`, `responseMap`) are stored with the message as JSON (`maps_json`) when the flow's storage settings include maps.

### 3.5 Ordering and concurrency

- Input connector: configurable `max_concurrent` processing threads (default 1 for MLLP-per-connection ordering; file reader default 1).
- Internal connectors run **inline** on the triggering input's processor worker (no extra queue hop, preserving order and atomic T2).
- **Per-output queue** with `threads` setting. With `threads = 1`, messages are delivered in receive order. With `threads > 1`, ordering is not guaranteed (documented in GUI).
- Optional `ordering_key` expression (e.g. `PID.3.1`) to serialize per patient while parallelizing across patients (v1.1).
- All state transitions are written to the live store **before** being acted on (write-ahead semantics) so a crash resumes cleanly.
- Runtime shape: each deployed Flow is a supervision struct under a root `context.Context`; each `input` connector pushes into a bounded `chan` (backpressure propagates to that input: MLLP stops reading, file reader stops polling); each `output` connector runs a worker pool draining its queue.

### 3.6 Metadata columns (auto-extracted defaults + custom)

Per Flow, metadata columns (`string`, `int`, `double`, `bool`, `timestamp`) with `indexed` and `sensitive` flags drive **search** and **Bloom-filter pruning** (§8.7). Column names are `lower_snake_case`, must not collide with envelope columns (§8.4), and are limited to 64 per flow (configurable).

**Ownership split (Flow schema vs `input` connector extraction):**
- **Schema on the Flow:** column names, types, `indexed`, `case_insensitive`, and `sensitive` flags live on the Flow (`flow_schema_fields` → Parquet columns + Bloom filters) so all subgraphs share one searchable schema in the Viewer.
- **Extraction rules on each `input` connector:** each `input` connector holds its own `metadata_extract` mapping (`column → [fallback paths]`, editable in the Designer GUI). Adding an `hl7v2` or `dicom` `input` connector pre-fills `metadata_extract` from the built-in preset (when `auto_metadata: true`, default), so different senders in the same Flow can use different path overrides (e.g., `ZOR.4.1` vs `OBR.18`) while writing to the same Flow column. Mapped fields auto-register in the Flow schema; Flow validation rejects type mismatches if two `input` connectors map the same column name to conflicting types.
- **HL7 v2 built-in preset** (`docs/spec/hl7v2.md`): `patient_id` (`PID.3.1`, `PID.2.1`; `sensitive: true`), `visit_id` (`PV1.19.1`, `PID.18.1`; `sensitive: true`), `placer_order_number` (`ORC.2.1`, `OBR.2.1`), `filler_order_number` (`ORC.3.1`, `OBR.3.1`), `accession_number` (`OBR.18`, `OBR.3.1`, `IPC.1.1`), `message_control_id` (`MSH.10`), `sending_application` (`MSH.3.1`), `sending_facility` (`MSH.4.1`), `receiving_application` (`MSH.5.1`), `receiving_facility` (`MSH.6.1`). (`message_type` from `MSH.9` is already a fixed envelope column.)
- **DICOM built-in preset** (`docs/spec/connector-dicom.md`): `patient_id` (`(0010,0020)`; `sensitive: true`), `accession_number` (`(0008,0050)`), `study_instance_uid` (`(0020,000D)`), `series_instance_uid` (`(0020,000E)`), `sop_instance_uid` (`(0008,0018)`), `sop_class_uid` (`(0008,0016)`), `modality` (`(0008,0060)`), `study_id` (`(0020,0010)`), `calling_ae`, `called_ae`.
- **Execution & overrides:** `metadata_extract` runs right after parsing (before filters/transformers); Lua scripts can read or override any value via `ctx.metadata:set(...)`. All columns inherit down the Flow DAG (`engine.md` §6.4) and obey `sensitive` / `encrypt_metadata` PHI rules (§8.10).

### 3.7 Delivery guarantees

- At-least-once delivery to `output` connectors. Idempotent delivery is the receiver's responsibility; every message carries a stable `messageId` and `nodeId` available in scripts and file-name templates.
- Input: for MLLP, an ACK is sent only after the configured ACK point; for file readers, a file is moved/deleted only after the message is durably stored (default) or fully processed (configurable).

---

## 4. Data types

All data types share a common `Document` Go interface and a Lua binding with a uniform API (§5.3).

```go
type Document interface {
    Type() string                         // "hl7v2" | "json" | "xml"
    Get(path string) (string, bool)       // first match
    GetAll(path string) []string
    Set(path, value string) error
    Delete(path string) error
    Serialize() ([]byte, error)
    Clone() Document
}

type DataType interface {
    Name() string
    Parse(raw []byte, opts ParseOptions) (Document, error)
    New(opts ParseOptions) Document       // empty document for generating output
}
```

### 4.1 HL7 v2.x

- Versions: 2.1–2.8.x parsed generically (no strict schema validation by default; optional validation profiles are a later milestone).
- Segment terminator `\r` on the wire; tolerate `\n` and `\r\n` on input (configurable), always emit `\r` unless configured otherwise.
- Encoding characters read from `MSH.1`/`MSH.2` (field, component, repetition, escape, subcomponent); no hard-coded delimiters.
- Full hierarchy: segment → field → repetition → component → subcomponent.
- Escape sequences (`\F\ \S\ \R\ \E\ \T\ \Xhh..\ \.br\`) decoded on `get` and encoded on `set`; raw access available via `getRaw`.
- Handle `MSH-1`/`MSH-2` specially (they are the delimiters themselves).
- Z-segments and unknown segments preserved verbatim.
- Segment groups are **not** modelled; access is by segment name + occurrence index (§4.1.1).
- Character encoding: configurable per connector (UTF-8 default; ISO-8859-1, windows-1252 supported); `MSH-18` honoured when `charset_from_msh18 = true`.
- ACK builder: `AA/AE/AR` (original mode) and `CA/CE/CR` (enhanced mode), copying `MSH-10` into `MSA-2`, swapping sending/receiving fields, setting `MSH-9` to `ACK^<trigger>`, optional `ERR` segment with error text.
- The envelope column `message_type` (§8.4) is populated from `MSH-9` (e.g. `ADT^A01`).

#### 4.1.1 HL7 path syntax

```
SEG                 whole segment (e.g. "PID")
SEG.F               field          "PID.5"
SEG.F.C             component      "PID.5.1"
SEG.F.C.S           subcomponent   "PID.5.1.1"
SEG[n].…            nth occurrence of segment (1-based; default 1)   "OBX[3].5"
SEG.F[r].…          rth repetition (1-based; default 1)              "PID.13[2].1"
SEG[*].…            all occurrences (GetAll / iteration)
```

Examples: `MSH.9.1`, `PID.3[1].1`, `OBX[2].5.1`, `NK1[*].2.1`.

### 4.2 JSON

- Parsed into an ordered tree preserving key order and number precision (use `json.Number`/raw literal; do not round-trip through `float64`).
- Path syntax: dotted with indexes, plus optional JSONPath subset:
  - `patient.name[0].family`
  - `$.entry[*].resource.id` (JSONPath subset: `$`, `.key`, `['key']`, `[n]`, `[*]`, `..key`, simple `[?(@.k=='v')]`)
- `Set` creates intermediate objects/arrays when absent.
- Streaming parse limits: max depth (default 64), max size (default 32 MiB).
- Lua gets native table conversion helpers as well (`json.decode` / `json.encode`).

### 4.3 XML

- Parsed with `encoding/xml` token API into an internal tree retaining attributes, namespaces, comments, CDATA (as flagged text), processing instructions, and document order.
- Path syntax: XPath 1.0 **subset** — child/descendant axes, attributes, positional and simple equality predicates, `text()`, namespace prefixes via a per-flow prefix map:
  - `/ClinicalDocument/recordTarget/patientRole/id/@extension`
  - `//obs[@code='8480-6']/value/@value`
- DTD/external entity processing **disabled** (XXE-safe by design); entity expansion limits enforced.
- Pretty-print and canonical (no-whitespace) serialization options.

### 4.4 Raw

A `raw` pass-through type (bytes/text, no parsing) is provided so file/MLLP payloads of other formats can be moved without transformation.

### 4.5 Cross-type conversion

Transformers may produce output in a different type than the input (`inbound_type = hl7v2`, `outbound_type = json`). Built-in converters exposed in Lua:

- `convert.hl7_to_xml(doc)` / `convert.xml_to_hl7(doc)` (Mirth-style XML representation: `<MSH><MSH.1>…</MSH.1>…</MSH>`)
- `convert.hl7_to_json(doc)` (segment/field/component tree)
- `convert.xml_to_json(doc)` / `convert.json_to_xml(doc)` (documented, lossless-where-possible mapping, with attribute prefix `@`, text key `#text`)

---

### 4.6 FHIR and DICOM (specified separately)

`fhir` (lossless JSON with FHIRPath reads, structural validation; R4 default) and `dicom` (DICOM JSON with blob-referenced bulk data) are additional data types: see `docs/spec/connector-fhir.md` §2 and `docs/spec/connector-dicom.md` §2.

## 5. Scripting (Lua)

### 5.1 Feasibility decision

Lua is technically feasible in pure Go via **gopher-lua** (Lua 5.1; no cgo; embeddable; cancellable via `context`). Trade-offs:

- Lua 5.1 semantics (no integer subtype, no `goto`, no `utf8` library). A UTF-8 helper library is provided by the engine.
- gopher-lua is slower than LuaJIT/PUC-Lua but adequate for HL7 workloads (targets in §14). VMs are pooled and pre-compiled (`FunctionProto` cached) to avoid per-message compile cost.
- Fallback / extension: a **JavaScript** engine (`github.com/dop251/goja`, pure Go, ES5.1+) behind the same `ScriptEngine` interface — attractive for teams migrating Mirth JavaScript. Engine choice is per-flow (`script_language: lua | js`), but **only `lua` is in scope for v1**; `js` is listed under "Later" and would add one dependency (counted against the §2.2 budget).

### 5.2 Script types and entry points

Each script is a Lua chunk defining a well-known function.

| Script | Entry point | Return value |
|---|---|---|
| Source/destination **filter** | `function filter(msg, ctx)` | `true` = accept, `false` = filter out. Error = ERROR status. |
| Source/destination **transformer** | `function transform(msg, ctx)` | Optional: a Document / string to use as the *output* template. If `nil`, the (mutated) `msg` is the output. |
| **Response transformer** | `function transform_response(resp, ctx)` | Optional status override: `"SENT"`, `"QUEUED"` (retry), `"ERROR"` |
| **Preprocessor** | `function preprocess(raw, ctx)` | New raw string (or `nil` for unchanged) |
| **Postprocessor** | `function postprocess(ctx)` | none |
| **Deploy / Undeploy** | `function on_deploy(ctx)` / `function on_undeploy(ctx)` | none |
| **Source ACK builder** (optional) | `function build_ack(msg, ctx, status, err)` | ACK string |

Filters and transformers may be authored as **rule lists** in the GUI (simple field mappings, conditions) which compile to Lua; the generated Lua is viewable/editable ("convert to script").

### 5.3 Lua API

#### `msg` / output documents (uniform across hl7v2/json/xml)

```lua
msg:get(path)            -- string|nil, first match
msg:get_all(path)        -- table of strings
msg:set(path, value)     -- creates missing nodes
msg:delete(path)
msg:exists(path)         -- bool
msg:count(path)          -- number of matches (e.g. "OBX")
msg:each(path)           -- iterator over matches: for seg in msg:each("OBX") do ... end
msg:clone()
msg:to_string()
msg:type()               -- "hl7v2" | "json" | "xml"
```

HL7-specific extras: `msg:add_segment("ZXX|1|foo", after?)`, `msg:remove_segment("NTE", index?)`, `msg:get_raw(path)`, `msg:set_raw(path, value)` (value defines structure, not escaped), `msg:set_null(path)` / `msg:is_null(path)` (the HL7 `""` null), `msg:ack(code, text)`. Exact semantics: `docs/spec/hl7v2.md`.
JSON-specific extras: `msg:to_table()`, `msg:from_table(t)`.
XML-specific extras: `msg:set_attr(path, name, value)`, `msg:append(path, xml_string)`.

#### `ctx`

```lua
ctx.message_id, ctx.connector_id, ctx.flow_id, ctx.flow_name
ctx.connector_name, ctx.received_at          -- RFC 3339 string
ctx.source_map:get(k)
ctx.flow_map:get(k) / :set(k, v)
ctx.connector_map:get(k) / :set(k, v)
ctx.response_map:get(name)
ctx.metadata:set(column, value)              -- must match a declared metadata column (typed)
ctx.config:get(key)                          -- configMap
ctx.global_flow_map / ctx.global_map      -- :get / :set / :delete
ctx.log:info(...) / :warn(...) / :error(...) / :debug(...)
```

`ctx.metadata:set` with an undeclared column or a value that cannot be converted to the column type is a script error (ERROR status), never a silent schema change.

#### Standard library available to scripts

| Module | Contents |
|---|---|
| `string`, `table`, `math` | Lua 5.1 standard (minus unsafe functions) |
| `json` | `decode`, `encode`, `null` sentinel |
| `xml` | `parse`, `serialize`, `xpath` |
| `hl7` | `parse`, `new`, `escape`, `unescape`, `ack`, `datetime` helpers (HL7 TS ↔ time) |
| `convert` | cross-type conversion (§4.5) |
| `time` | `now`, `format`, `parse`, `add` (Go layouts + strftime-style) |
| `utf8` | `len`, `sub`, `upper`, `lower`, `codepoints` |
| `base64`, `hex`, `hash` (`sha256`, `sha1`, `md5`, `hmac_sha256`), `uuid` | |
| `regexp` | RE2 syntax: `match`, `find`, `gsub` (ReDoS-safe) |
| `lookup` | Lookup tables managed in the GUI (code-system maps), `lookup.get("table", key, default)` |
| `template` | Simple `${var}` substitution helper |

Additional prebuilt modules — `db` (SQL Server, PostgreSQL, MySQL, Oracle, SQLite), `http`, `soap`, `graphql`, `grpc`, `fhir`, `dicom`, `file`, `mail`, `csv`, `text`, `validate`, `util`, `compress`, `crypto`, `jwt`, `kv`, `metrics`, `alert`, extended `convert` — and the **connection profile / grant** model that gates external access are specified in `docs/spec/luastd.md`.

### 5.4 Sandbox and safety

- **Removed**: `os`, `io`, `debug`, `package`/`require` (except engine-provided modules and Code Template libraries), `dofile`, `loadfile`, `load` of binary chunks, `collectgarbage` (stubbed).
- **No network or filesystem access** from scripts in v1. (An optional, off-by-default `http` module with allow-list can come later.)
- **Resource limits** per script invocation: wall-clock timeout (default 5 s, enforced through `LState.SetContext`), Lua stack/call-stack caps (`RegistryMaxSize`, `CallStackSize`), size caps inside engine-provided functions (strings, patterns, tables built by bindings), and max output size. `gopher-lua` has no instruction-count hook and cannot cap Go heap use per VM, so memory is bounded **best-effort** (cooperative caps + process-level `GOMEMLIMIT`); see `docs/spec/script.md` §8 and risk R2.
- A script error produces an `ERROR` connector message with the Lua stack trace (script name, line) stored and shown in the GUI.
- VMs are isolated per goroutine from a **pool per script** (no shared mutable Lua state between concurrent messages); shared state exists only via the thread-safe maps.
- Globals defined by one invocation do not leak to the next (fresh global environment table per invocation, with the proto precompiled).

### 5.5 Code libraries, snippets and templates

Versioned, testable, Git-friendly libraries of Lua modules, editor snippets, rule/flow templates and tests, with immutable published versions, per-flow pins resolved at deploy, a mock-based test runner and RBAC/review gates, are specified in `docs/spec/libraries.md` (replaces the earlier two-line description). Shipped read-only packs (`std.*`) are listed in `docs/spec/luastd.md` §14.

### 5.6 Examples

Filter:

```lua
-- Accept only ADT A01/A04/A08 from facility "MAIN"
function filter(msg, ctx)
  local trigger = msg:get("MSH.9.2")
  return msg:get("MSH.4.1") == "MAIN"
     and (trigger == "A01" or trigger == "A04" or trigger == "A08")
end
```

Transformer (HL7 → HL7):

```lua
function transform(msg, ctx)
  -- normalize name casing
  msg:set("PID.5.1", string.upper(msg:get("PID.5.1") or ""))

  -- map a local code system through a lookup table
  local gender = msg:get("PID.8")
  msg:set("PID.8", lookup.get("gender_map", gender, "U"))

  -- drop all NTE segments
  while msg:count("NTE") > 0 do msg:remove_segment("NTE") end

  ctx.flow_map:set("mrn", msg:get("PID.3.1"))
  ctx.metadata:set("patient_mrn", msg:get("PID.3.1"))   -- searchable + Bloom-indexed
  ctx.metadata:set("ward", msg:get("PV1.3.1"))
end
```

Transformer (HL7 → JSON):

```lua
function transform(msg, ctx)
  local out = json.decode("{}")
  out.patient = {
    mrn    = msg:get("PID.3.1"),
    family = msg:get("PID.5.1"),
    given  = msg:get("PID.5.2"),
    dob    = hl7.datetime(msg:get("PID.7")):format("2006-01-02"),
  }
  out.observations = {}
  for obx in msg:each("OBX") do
    table.insert(out.observations, {
      code  = obx:get("3.1"),
      value = obx:get("5"),
      unit  = obx:get("6.1"),
    })
  end
  return json.encode(out)
end
```

### 5.7 Interactive Web Lua Debugging & DAG Simulation

Flow developers working in `joy-connect-designer` MUST be able to debug any Lua code from the web client and simulate end-to-end Flow DAG execution under the debugger:

1. **Universal Cross-DAG Breakpoints:** Developers can set, toggle, enable/disable, or attach conditional expressions (`lua_expr`) to line breakpoints in **every Lua script belonging to a Flow DAG**, including:
   - Flow-level hooks: `preprocess`, `postprocess`, `on_deploy`, `on_undeploy`.
   - Every `input`, `internal`, and `output` connector node script: `filter`, `transformer`, `response_transformer`, `build_ack`, and script connector `poll(ctx)` / `send(msg, ctx)`.
   - Any attached Code Template library module (`require("lib.*")`) resolved by the Flow.
2. **DAG Simulation with Message Injection:** From the Flow Editor, a developer can start a debug simulation session by selecting an `input` node, supplying a sample inbound payload (`inbound_type`, raw text/HL7/JSON/XML/FHIR/DICOM), optional initial `sourceMap`/`flowMap` overrides, and the active breakpoint set (`POST /api/v1/flows/{id}/debug/sessions`).
   - The engine traverses the **draft or saved DAG inline** (`input` → reachable `internal` nodes → `output` encoding/response dry-run) with **zero live-store/Parquet writes**, **zero external connector network/file writes**, and **isolated ephemeral copies** of `flowMap` / `nodeMap` / `globalFlowMap`.
   - Whenever execution hits an active breakpoint anywhere in the DAG (across source scripts, inline internal nodes, library modules, or destination stages), the simulator suspends the debug VM and emits a `debug.{sid}` SSE `paused` event with node ID, script role, source line, call stack, locals/upvalues, current `msg` snapshot (renderable in the Visual HL7 Tree), maps, extracted metadata, and accumulated logs.
   - The Designer highlights the currently paused node on `<jc-flow-canvas>`, automatically opens/focuses the matching script and highlighted execution line in `<jc-code-editor>`, and exposes interactive controls: **Continue**, **Step Over**, **Step Into**, **Step Out**, **Pause**, **Stop**, live breakpoint editing, and safe bounded watch expression evaluation (`POST /api/v1/debug/sessions/{sid}/eval`).
3. **Production Isolation & Security:**
   - Debug line hooks NEVER run on production pooled VMs (§5.4); debug sessions run only in dedicated, short-lived single-invocation debug VMs with strict step, idle-pause (e.g., 5 min), and concurrent-session caps.
   - Requires `gui:designer` + `script:test` (or `script:debug`). Hard-blocked in `joy-connect-viewer`. Sample payloads and debug frames are memory-only (never logged at INFO+ or persisted to SQLite/Parquet); session start/stop is audited.

---

## 6. Connector SPI

Connectors are compiled into the binary and registered by kind (`input`, `internal`, `output`) and type name. Every connector node in a Flow may additionally attach a filter, Lua transformer, and template. The SPI is deliberately small so new connector types can be added cleanly.

```go
type ConnectorKind string // "input" | "internal" | "output"

type InputConnector interface {
    Type() string
    Validate(props map[string]any) []ValidationError
    // Start begins receiving. For each inbound payload call sink.Dispatch.
    Start(ctx context.Context, cfg InputConfig, sink Dispatcher) error
    Stop(ctx context.Context) error
    Health() Health
}

type Dispatcher interface {
    // Dispatch submits a message and (depending on ACK policy) returns a response to send back.
    Dispatch(ctx context.Context, in InboundMessage) (Response, error)
}

type InternalConnector interface {
    Type() string
    Validate(props map[string]any) []ValidationError
    // Process transforms, converts, validates, or enriches a document inline inside the Flow DAG.
    // Returning (nil, ErrFiltered) stops only downstream branches from this node.
    Process(ctx context.Context, in Document, exec *ExecContext) (Document, error)
}

type OutputConnector interface {
    Type() string
    Validate(props map[string]any) []ValidationError
    Start(ctx context.Context, cfg OutputConfig) error
    Stop(ctx context.Context) error
    // Send delivers one prepared payload. Return a typed error for retry decisions.
    Send(ctx context.Context, out OutboundMessage) (Response, error)
    Health() Health
}

// Error classification drives queue/retry behaviour.
type SendError struct {
    Err       error
    Retryable bool
}
```

Each connector publishes a **JSON Schema** for its properties; the GUI renders connector forms from this schema (with per-connector custom Lit elements where needed). Fields marked `secret` are write-only in the API.

---

## 7. Connectors in scope

### 7.1 MLLP listener (source)

Standard-library only (`net`, `crypto/tls`).

| Property | Default | Notes |
|---|---|---|
| `listen_address` | `0.0.0.0` | |
| `port` | — | required |
| `tls.enabled` | `true` (GUI default) | see §7.1.1; disabling in the Designer shows a security warning. Legacy flows omitting `tls` stay plaintext for compatibility. |
| `max_connections` | 100 | |
| `idle_timeout` | 0 (none) | |
| `receive_timeout` | 0 | per-frame read deadline |
| `max_message_size` | 16 MiB | frame larger → close connection |
| `framing.start` / `end1` / `end2` | `0x0B` / `0x1C` / `0x0D` | configurable |
| `charset` | `UTF-8` | |
| `ack_policy` | `ON_RECEIPT_STORED` | §3.2 |
| `ack_mode` | `original` | or `enhanced` |
| `nak_on_error` | `AE` | |
| `keepalive` | 30 s | TCP keepalive |
| `allowed_cidrs` | empty (all) | IP allow-list |

Behaviour:

- Frame = `<SB> data <EB><CR>`; tolerate missing trailing `<CR>` when configured.
- Multiple messages per connection supported sequentially (request/response); pipelining is not supported (documented).
- Malformed frames: log, optional NAK, close connection after N consecutive errors.
- Sets `sourceMap`: `remote_addr`, `remote_port`, `local_port`, `tls_peer_cn`, `tls_peer_san`, `tls_version`.

#### 7.1.1 TLS (listener)

- Go `crypto/tls`; **minimum TLS 1.2** (default), TLS 1.3 supported; configurable min/max and cipher suites (secure defaults, no RC4/3DES/CBC-SHA1 by default).
- Server certificate + key from PEM files, from secret store, or uploaded in the GUI (stored encrypted). **Hot reload** on file change/GUI update without dropping the listener.
- **Mutual TLS** option: `client_auth = none | request | require`, with CA bundle for client verification.
- Optional **peer allow-list** on CN/SAN/SHA-256 fingerprint.
- Certificate expiry surfaced in the dashboard and as an alert (30/14/7 days).

### 7.2 MLLP sender (destination)

| Property | Default | Notes |
|---|---|---|
| `host`, `port` | — | |
| `tls.*` | `enabled: true` (GUI default) | client TLS: `ca_ref`/`ca_bundle`, optional mTLS (`mtls_enabled`, `client_cert_ref`/`client_key_ref`), `server_name`, `pin_sha256`, `insecure_skip_verify` (**off**, requires explicit `I_UNDERSTAND` flag shown with a warning in GUI). Disabling TLS shows a security warning. |
| `connect_timeout` | 10 s | |
| `response_timeout` | 30 s | wait for ACK |
| `keep_connection` | `true` | persistent connection, reconnect on error |
| `max_connections` | 1 | = queue threads |
| `expect_ack` | `true` | |
| `ack_validation` | `MSA-1 in (AA, CA)` | `AE/AR/CE/CR` → configurable: retry vs. error |
| `charset`, `framing.*` | as listener | |
| `template` | `${message.toString()}` | outbound payload |

Behaviour: reconnect with backoff; correlate ACK by `MSA-2` = sent `MSH-10` (configurable strict/lenient); store ACK as RESPONSE content.

#### 7.2.1 Client MLLP/TLS Proxy (`joy-connect-mllp-proxy`)

For sending applications that cannot speak TLS natively, a separate static client binary (`cmd/joy-connect-mllp-proxy`, normative spec `docs/spec/mllp-proxy.md`) runs on the sender host, listens on `localhost` (`127.0.0.1` / `::1`) for plain MLLP, and forwards traffic over MLLP/TLS (TLS ≥ 1.2, optional mTLS, CA/SPKI pinning, cert hot reload) to the Joy Connect server. Supports framed `mllp` mode (default, reusing `internal/connector/mllp`) and transparent `tcp` mode, single-tunnel CLI flags or multi-tunnel YAML, and writes no PHI to disk.

### 7.3 File connector (source and destination)

A single connector type, `file`, over pluggable **schemes** implemented by the `vfs` package:

```go
type FS interface {
    List(ctx context.Context, dir string, opts ListOptions) ([]FileInfo, error)
    Open(ctx context.Context, path string) (io.ReadCloser, error)
    Create(ctx context.Context, path string, overwrite bool) (io.WriteCloser, error)
    Rename(ctx context.Context, from, to string) error
    Remove(ctx context.Context, path string) error
    MkdirAll(ctx context.Context, dir string) error
    Stat(ctx context.Context, path string) (FileInfo, error)
    Close() error
}
```

Schemes: `local`, `smb`, `sftp`.

#### 7.3.1 Common file source properties

| Property | Notes |
|---|---|
| `directory` | Path on the target FS |
| `file_pattern` | Glob (`*.hl7`, `ADT_*.txt`), optional regex mode |
| `recursive` | bool |
| `poll_interval` | e.g. `30s`, or cron expression |
| `min_file_age` | Skip files modified within N seconds |
| `stable_size_check` | Require unchanged size across two polls (guards against partial writes) |
| `sort_by` | `name`, `modified`, `size` (asc/desc) |
| `after_processing` | `none` \| `delete` \| `move` (`move_to`, with `${filename}`, `${timestamp}` templates) |
| `on_error` | `none` \| `move` (`error_dir`) |
| `batch` | `single_message` \| `split_hl7_by_msh` \| `split_lines` \| `split_json_array` \| `split_xml(xpath)` (one file → many messages) |
| `charset` | |
| `max_file_size` | default 64 MiB |
| `check_lock` | Optional: skip files with a `.lock`/`.tmp` companion or matching `ignore_pattern` |

`sourceMap`: `file_name`, `file_path`, `file_size`, `file_modified`, `scheme`, `host`.

Idempotency: when `after_processing = none`, the engine records processed file identity (`path + size + mtime`) in the SQLite `file_seen` table to prevent reprocessing on restart; configurable retention.

#### 7.3.2 Common file destination properties

| Property | Notes |
|---|---|
| `directory` | Target directory (supports `${...}` templates) |
| `file_name` | Template, e.g. `${message.id}_${date:yyyyMMddHHmmss}.hl7` |
| `write_mode` | `create` (fail if exists) \| `overwrite` \| `append` \| `unique` (auto-suffix) |
| `atomic` | `true` (default): write `<name>.tmp` then rename |
| `temp_suffix` | `.tmp` |
| `create_dirs` | bool |
| `charset`, `line_ending` | |
| `template` | Content template, default `${message.toString()}` |

Template variables: `${message.id}`, `${message.toString()}`, `${flow.name}`, `${date:<layout>}`, `${uuid}`, `${sourceMap.<k>}`, `${flowMap.<k>}`, `${metadata.<col>}`.

#### 7.3.3 SMB (file shares)

| Property | Notes |
|---|---|
| `host`, `port` (445) | |
| `share` | Share name |
| `username`, `password`, `domain` | NTLMv2 via `go-smb2`; password is a `secret` |
| `dialect` | min SMB 2.1; prefer 3.x |
| `require_signing` | default `true` |
| `require_encryption` | default `false`; `true` enforces SMB3 encryption (fails if unsupported) |
| `timeout` | per operation |
| `path_separator` handling | Paths are normalized; backslash/forward slash accepted in GUI |

Constraints and notes:

- SMB1 is **not** supported.
- Kerberos authentication is out of scope for v1 (NTLMv2 only); tracked as a later enhancement.
- Connection pooling with automatic reconnect; session re-establishment on `STATUS_NETWORK_NAME_DELETED`/`ECONNRESET`.
- Handle Windows file locking (sharing violations) as *retryable* (skip this poll, retry next poll).

#### 7.3.4 SFTP

| Property | Notes |
|---|---|
| `host`, `port` (22) | |
| `username` | |
| `auth` | `password` \| `private_key` (PEM, optional passphrase) \| `agent` (later) |
| `host_key_verification` | `known_hosts` file/inline (default, required) \| `fingerprint` (SHA-256 pinned) \| `insecure` (explicit warning, off by default) |
| `ciphers`, `kex`, `macs` | Go defaults; configurable allow-list |
| `timeout`, `keepalive` | |
| `preserve_mtime` | on destination |
| `concurrent_reads` / `max_packet` | tuning |

Notes: atomic write via temp name + `rename` (POSIX rename extension if available, fallback to remove+rename); resume not required in v1.

---

### 7.4 Built-in Internal connectors (`kind: internal`)

Internal connectors run inline inside a Flow DAG between `input` and `output` connectors (or chained with other `internal` connectors). Every internal connector also supports optional filter, Lua transformer, and template steps:

| Type | Purpose |
|---|---|
| `hl7-to-xml` / `xml-to-hl7` | Mirth-style lossless HL7 v2 ↔ XML conversion (§4.5) |
| `hl7-to-json` | HL7 v2 → structured segment/field/component JSON (§4.5) |
| `xml-to-json` / `json-to-xml` | Lossless-where-possible XML ↔ JSON conversion (§4.5) |
| `script` | Custom Lua filter/transformer/router/enricher step (using `luastd.md` modules & grants) |
| `lookup-enricher` | Declarative field enrichment / code-system translation via lookup tables (compiles to Lua) |
| `validator` | Structural/rule validation (HL7/JSON/XML/FHIR); fails or filters invalid messages before fan-out |

### 7.5 Additional built-in Input and Output connectors (specified separately)

| Connector type(s) | Kind | Spec |
|---|---|---|
| `script-poller`, `script-sender` | `input` / `output` (Lua) | `docs/spec/connector-script.md` |
| `flow-reader`, `flow-writer` | `input` / `output` — cross-flow hand-off (durable, exactly-once ingest, loop-safe) | `docs/spec/connector-flow.md` |
| `http-listener`, `http-sender`, `http-poller`, `soap-listener`, `soap-sender` (REST, SOAP 1.1/1.2, GraphQL, gRPC unary, webhook) | `input` / `output` | `docs/spec/connector-webservice.md` |
| `db-reader`, `db-writer` (PostgreSQL, MySQL, MSSQL, SQLite) | `input` / `output` | `docs/spec/connector-db-smtp-document.md` |
| `smtp-sender` (STARTTLS / implicit TLS, PLAIN auth, HTML/text) | `output` | `docs/spec/connector-db-smtp-document.md` |
| `document-writer` (pure-Go PDF 1.4, RTF, HTML; file / attachment / both) | `output` | `docs/spec/connector-db-smtp-document.md` |
| `fhir-listener`, `fhir-poller`, `fhir-bulk`, `fhir-sender` | `input` / `output` | `docs/spec/connector-fhir.md` |
| `dicom-scp`, `dicom-sender`, `dicom-op` (C-ECHO/C-FIND/C-MOVE/C-GET), later `dicom-worklist`, DICOMweb | `input` / `output` | `docs/spec/connector-dicom.md` |

Shared infrastructure: connection profiles and grants (`luastd.md` §2), the blob store for large content (`attachments.md`), atomic batch ingest with checkpoints (`connector-script.md` §3.3).

## 8. Storage

### 8.1 Design overview

Storage is split by access pattern, following an OpenObserve-style architecture:

| Layer | Technology | Holds | Access pattern |
|---|---|---|---|
| **Control plane** | SQLite (WAL) | flow definitions + revisions, users/roles/sessions/tokens, config map, lookup tables, code libraries, alerts, settings, audit log, certificates/secrets, per-flow schema definitions, message-ID counters, runtime flags; behavioural detail in `docs/spec/engine.md` | small, transactional, frequent updates |
| **Live store** | SQLite (WAL) | messages that are in flight, queued, errored-and-held, or completed but not yet flushed; destination queue state; per-flow counters | high-rate small writes, point reads, queue scans |
| **Message log** | Parquet files (zstd) on disk | immutable history of completed messages (all stored content stages + metadata columns + errors) | append in batches; read by filtered scans |
| **Catalog** | SQLite | one row per Parquet file: time range, row counts, status mask, per-field min/max/Bloom filters | pruning before any Parquet file is opened |

Rationale:

- **Why not one Parquet file per message.** Parquet is a columnar bulk format; per-message files would destroy disk I/O and compression ratios. Messages are therefore **batched** (§8.4) and flushed from the live store.
- **Why not SQLite for all history.** Payload tables grow without bound, deletion causes fragmentation and WAL churn, and a metadata filter over large blob tables is expensive. Parquet gives ~5–20× compression on HL7/XML/JSON text, trivial retention (delete a file), and columnar reads that skip payload bytes entirely when only metadata is needed.
- **Why SQLite for state.** In-flight state needs transactions, indexes and crash safety; SQLite in WAL mode provides them with zero operational footprint.

### 8.2 SQLite configuration and write path

- Pragmas: `journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=5000`, `wal_autocheckpoint` tuned, `temp_store=MEMORY`.
- **Single writer goroutine** (dedicated writer connection, `SetMaxOpenConns(1)`) receiving write requests over a Go channel, plus a **reader pool** (default `max(4, NumCPU)` connections, `query_only`). This avoids `SQLITE_BUSY` under load.
- **Group commit:** the writer batches queued write requests into one transaction (bounded by count and ~2 ms latency), so durable commits stay cheap at high message rates.
- **Durability setting** `storage.sqlite.durability`:
  - `full` (**default**): `synchronous=FULL` — an acknowledged message survives power loss; the group commit keeps throughput acceptable.
  - `normal`: `synchronous=NORMAL` — survives process crash, but the last few committed transactions may be lost on OS crash/power loss; documented as an explicit trade-off for throughput.
- Schema migrations: numbered `.sql` files embedded in the binary and applied via `github.com/pressly/goose/v3` (`goose.NewProvider`, recorded in `goose_db_version`).

### 8.3 Live store and message lifecycle

Live-store tables (abridged):

```
live_messages(flow_id, message_id, received_ts_ns, original_message_id, message_type, server_id, state)
live_connector_messages(flow_id, message_id, connector_id, connector_name, status,
                        send_attempts, queue_state, next_attempt_at, lease_until, lease_token, ordering_key,
                        error_text, error_stack, resolved, updated_at_ns)
live_content(flow_id, message_id, connector_id, stage, data_type, content BLOB, encrypted)
live_maps(flow_id, message_id, connector_id, maps_json)
live_metadata(flow_id, message_id, connector_id, values_json)   -- typed metadata column values
flow_stats(flow_id, received, filtered, sent, errored, queued, updated_at_ns)
file_seen(flow_id, source_key, size, mtime, seen_at, status, post_state)   -- unique (flow_id, source_key): exactly-once file ingest
flow_counters(flow_id, next_id)                       -- message-ID block allocation
flow_deployments(flow_id, revision, deployed_at_ns)   -- persisted deployed revisions restored on engine restart (auto-starts initial_state=started)
flow_runtime_state(flow_id, queue_paused_json, ...)   -- operator pause flags that survive restarts
connector_stats(flow_id, connector_id, filtered, sent, errored, queued)
```

`message_id` is a per-flow monotonically increasing `INT64` allocated from SQLite (stable across restarts). Connector 0 is the source; destinations are 1..N.

**Flush eligibility.** A message is *complete* (and moves to the message log) when **every** connector message is flush-eligible:

| Connector message status | Flush-eligible when |
|---|---|
| `SENT`, `FILTERED` | immediately |
| `ERROR` (retries exhausted or non-retryable) | immediately (default `error_hold = 0s`) **unless** blocking a paused ordering key (`live_ordering_paused_keys`) or within a configured `error_hold` window; archived `ERROR` messages remain reprocessable via Parquet fallback in `ReprocessMessage` |
| `QUEUED`, `PENDING`, `RECEIVED`, `TRANSFORMED` | never (still in flight) |

The **flush unit is the whole message** (all its connector messages go to the same Parquet file) so message detail views read one file.

**Reprocess/resend** of a message already in the message log creates a **new message** (new `message_id`) whose `original_message_id` references the source, with RAW (or PROCESSED_RAW) loaded from Parquet by late materialization (§8.8). History is never modified.

### 8.4 Message log: Parquet files

**Layout** (partitioned by flow and flush date, UTC):

```
data/flow_id=<uuid>/date=2026-11-08/part-<ulid>.parquet
```

Files are written to `part-<ulid>.parquet.tmp`, fsynced, atomically renamed, and only then registered in the catalog (§8.12 recovery).

**Row granularity:** one row per **connector message** (source row + one row per destination), sorted by `(ts_ns, message_id, connector_id)` within the file.

**Fixed envelope columns** (always present, identical for every flow; flat uniform schema):

| Column | Parquet type | Encoding | Notes |
|---|---|---|---|
| `message_id` | INT64 | plain | per-flow sequence |
| `connector_id` | INT32 | plain | 0 = source |
| `connector_name` | UTF8 | RLE dictionary | |
| `ts_ns` | INT64 | delta | message received time (UTC ns); the time-pruning key |
| `completed_ts_ns` | INT64 | delta | |
| `status` | UTF8 | RLE dictionary | `SENT`, `FILTERED`, `ERROR`, … |
| `message_type` | UTF8 optional | RLE dictionary | e.g. `ADT^A01`; root element / `resourceType` for XML/JSON when configured |
| `original_message_id` | INT64 optional | | set for reprocessed messages |
| `send_attempts` | INT32 | | |
| `server_id` | UTF8 | RLE dictionary | |
| `error_trace` | UTF8 optional | zstd | |
| `maps_json` | UTF8 optional | zstd | |
| `raw` | BYTE_ARRAY optional | zstd | stage RAW |
| `processed_raw` | BYTE_ARRAY optional | zstd | |
| `transformed` | BYTE_ARRAY optional | zstd | |
| `encoded` | BYTE_ARRAY optional | zstd | |
| `sent` | BYTE_ARRAY optional | zstd | |
| `response` | BYTE_ARRAY optional | zstd | |
| `response_transformed` | BYTE_ARRAY optional | zstd | |

Payload columns are optional so a flow's storage preset (§8.10) simply leaves unstored stages `NULL`. Payload columns live in their own column chunks, so **a query that only needs metadata never reads or decompresses payload bytes**.

**Dynamic columns:** one optional column per flow metadata column (§8.5), named exactly as declared.

**Batching rules:** the flusher runs per flow and writes a file when **either** `flush_interval` (default 10 s) elapses **or** `flush_max_bytes` (default 64 MiB of uncompressed payload) is reached — and only if there are flush-eligible messages. Row group size ≈ 16k rows or 64 MiB, whichever first (tunable). Page statistics and the column index are written so row/page skipping works.

### 8.5 Dynamic per-flow schema and evolution

Schema definitions live in SQLite:

```sql
CREATE TABLE flow_schema_fields (
    flow_id    TEXT    NOT NULL,
    field_name    TEXT    NOT NULL,            -- e.g. 'patient_mrn', 'ward', 'order_id'
    parquet_type  TEXT    NOT NULL,            -- 'UTF8' | 'INT64' | 'DOUBLE' | 'BOOLEAN' (timestamp = INT64 ns)
    is_indexed    BOOLEAN NOT NULL DEFAULT 1,  -- build a Bloom filter + min/max stats for this field
    case_insens   BOOLEAN NOT NULL DEFAULT 0,  -- normalize to lower-case for equality/Bloom
    added_at      INTEGER NOT NULL,
    removed_at    INTEGER,                     -- soft removal (history keeps the column)
    PRIMARY KEY (flow_id, field_name)
);

CREATE TABLE flow_schema_versions (
    flow_id     TEXT    NOT NULL,
    schema_version INTEGER NOT NULL,
    created_at     INTEGER NOT NULL,
    fields_json    TEXT    NOT NULL,           -- snapshot of the active field list
    PRIMARY KEY (flow_id, schema_version)
);
```

Writer: at flush time the Parquet schema is **built at runtime** from the envelope plus the flow's active fields (using the library's dynamic schema API — `parquet.Group`/`parquet.NewSchema` or equivalent — not static struct tags). Every dynamic column is `optional`, so older and newer files merge cleanly.

```go
func BuildFlowSchema(fields []SchemaField) *parquet.Schema {
    g := parquet.Group{}
    // fixed envelope (abridged)
    g["message_id"]   = parquet.Int(64)
    g["ts_ns"]        = parquet.Int(64)
    g["status"]       = parquet.Encoded(parquet.String(), &parquet.RLEDictionary)
    g["raw"]          = parquet.Optional(parquet.Compressed(parquet.Leaf(parquet.ByteArrayType), &parquet.Zstd))
    // ... remaining envelope columns ...
    for _, f := range fields {            // dynamic, loaded from SQLite
        switch f.ParquetType {
        case "UTF8":    g[f.Name] = parquet.Optional(parquet.String())
        case "INT64":   g[f.Name] = parquet.Optional(parquet.Int(64))
        case "DOUBLE":  g[f.Name] = parquet.Optional(parquet.Leaf(parquet.DoubleType))
        case "BOOLEAN": g[f.Name] = parquet.Optional(parquet.Leaf(parquet.BooleanType))
        }
    }
    return parquet.NewSchema("joy-connect_message", g)
}
```

(The exact `parquet-go` API calls are illustrative and must be verified against the pinned version — §17 R10.)

**Evolution rules:**

1. **Add a column** (e.g. user adds `insurance_code` at 14:00): insert into `flow_schema_fields`, bump `schema_version`. Files written before 14:00 lack the column; files after contain it. No rewrite.
2. **Reading a file that lacks a column:** the reader inspects the file's own schema (footer). A missing column is treated as `NULL` for the whole file: an equality/range filter on it **skips the file with no I/O**; `IS NULL` matches all rows; projections return `null`.
3. **Remove a column:** soft-remove (`removed_at`); new files omit it; old files keep it and remain searchable until retention deletes them.
4. **Change a column's type: not allowed in place.** Add a new column under a new name (the GUI offers "migrate to new column"; old files keep the old one). This avoids per-file type reconciliation.
5. **Toggle `is_indexed`:** applies to files written/compacted afterwards. A **reindex** job (§8.9) rebuilds Bloom filters/stats for existing files by scanning only the affected column. Files without a Bloom filter for a field are always treated as candidates.
6. **Rename:** not supported (equivalent to add + remove); aliases may be added to the search UI later.
7. Name rules: `^[a-z][a-z0-9_]{0,62}$`, not an envelope column, max 64 active fields.

### 8.6 Catalog (file list)

```sql
CREATE TABLE parquet_files (
    file_id         TEXT    PRIMARY KEY,           -- ulid
    flow_id      TEXT    NOT NULL,
    file_path       TEXT    NOT NULL,              -- relative to data_dir
    schema_version  INTEGER NOT NULL,
    min_ts          INTEGER NOT NULL,              -- min(ts_ns)
    max_ts          INTEGER NOT NULL,              -- max(ts_ns)
    max_completed_ts INTEGER NOT NULL,             -- retention key
    row_count       INTEGER NOT NULL,
    message_count   INTEGER NOT NULL,
    min_message_id  INTEGER NOT NULL,              -- for message-detail lookup
    max_message_id  INTEGER NOT NULL,
    file_size_bytes INTEGER NOT NULL,
    status_mask     INTEGER NOT NULL,              -- bit per status present in file
    has_errors      BOOLEAN NOT NULL,
    state           TEXT    NOT NULL DEFAULT 'active',  -- active | obsolete | missing
    obsolete_at     INTEGER,
    replaced_by     TEXT,                          -- compaction output file_id
    created_at      INTEGER NOT NULL,
    format_version  INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX idx_files_flow_time ON parquet_files(flow_id, state, min_ts, max_ts);

-- one row per (file, dynamic field); loaded only for the fields a query filters on
CREATE TABLE parquet_file_fields (
    file_id      TEXT    NOT NULL,
    field_name   TEXT    NOT NULL,
    null_count   INTEGER NOT NULL,
    distinct_est INTEGER,
    min_i        INTEGER,                 -- int / timestamp / boolean fields (exact, no REAL rounding)
    max_i        INTEGER,
    min_f        REAL,                    -- double fields
    max_f        REAL,
    min_s        BLOB,                    -- string fields: bytewise, truncated to ≤ 64 bytes (max_s is an upper bound)
    max_s        BLOB,
    bloom        BLOB,                    -- NULL if not indexed or over the size cap
    bloom_k      INTEGER,
    bloom_bits   INTEGER,
    PRIMARY KEY (file_id, field_name)
);

CREATE TABLE parquet_file_trigrams (
    file_id       TEXT NOT NULL,
    stage         TEXT NOT NULL,                   -- e.g. 'raw', 'encoded', 'response'
    trigram_count INTEGER NOT NULL,
    bloom         BLOB,                            -- NULL if over size cap
    bloom_k       INTEGER,
    bloom_bits    INTEGER,
    PRIMARY KEY (file_id, stage)
);

CREATE TABLE message_tombstones (
    flow_id TEXT NOT NULL, message_id INTEGER NOT NULL,
    connector_id INTEGER,                          -- NULL = whole message
    created_at INTEGER NOT NULL, reason TEXT,
    PRIMARY KEY (flow_id, message_id, connector_id)
);
```

The catalog DDL, Bloom filter algorithm (metadata and payload trigram) and search semantics are specified normatively in `docs/spec/msglog.md`.

Bloom filters are kept in a separate table (not one JSON blob per file) so a query loads **only the fields it filters on**.

### 8.7 Bloom filters and statistics

Why catalog-resident filters: Parquet's built-in min/max statistics prune well on `ts_ns` (messages arrive in roughly chronological order) but fail on high-cardinality, randomly ordered IDs such as `patient_mrn` or `order_id` — nearly every file spans `000001…999999`. A tiny per-file Bloom filter stored in the catalog lets the planner discard files **in memory, from a single SQLite query, before opening any `.parquet` file**.

Specification:

- In-repo implementation (no dependency): bit array with `k` hash functions via double hashing (Kirsch–Mitzenmacher) over a **stable, versioned 64-bit hash** (FNV-1a or equivalent, never Go's randomized `maphash`). Filter parameters and hash version are stored with the blob (`bloom_k`, `bloom_bits`, version in a 1-byte header).
- Target false-positive rate **1%** (≈ 9.6 bits/element; ≈ 12 KB for 10,000 distinct values). Size is computed from the **actual distinct count** gathered while writing the file.
- **Cap** per field per file (default 256 KiB): above it the filter is not stored and the file is a candidate for every query on that field (a metric and a GUI hint recommend lowering flush interval/file size or un-indexing the field).
- Built for string fields with `is_indexed`; values are matched **exactly** after one normalization: lower-casing (`strings.ToLower`) when `case_insens` is set (no trimming). Exact algorithm and golden vectors: `docs/spec/msglog.md` §6. The envelope fields `message_type` and `connector_name` are also catalogued (system fields). Numeric fields use min/max stats plus a Bloom filter for integer-like identifiers when `is_indexed`.
- Metadata Bloom filters answer **equality** and `IN (…)` only. Range, prefix and contains predicates on metadata fields use min/max (when meaningful) and then column scans.
- **Payload trigram Bloom filters (full-text search):** for each stage listed in the flow's `payload_trigram_stages` (default `["raw"]` when `raw` is stored and `encrypt_content` is off), the writer extracts deduplicated 3-byte trigrams over ASCII-lowercased payload bytes and stores one per-file Bloom filter in `parquet_file_trigrams` using the same FNV-1a-64 + splitmix64 hash (target FPR 5 %, cap 256 KiB per stage; oversize stores `NULL` and falls back to scan). A payload `contains` query of length ≥ 3 bytes (case-sensitive, or case-insensitive when pure ASCII) prunes any file missing at least one query trigram in Phase 2 before opening the Parquet file. **Strictly disabled when `encrypt_content` is enabled** to prevent leaking PHI trigrams into the catalog. Normative rules: `docs/spec/msglog.md` §6.7, §8.2.
- **No false negatives, ever** (invariant tested by property tests, §15). False positives only cost an extra column read.
- Optional later: native Parquet split-block Bloom filters in the file footer as a second-level check (requires opening the file; not used for catalog pruning).

### 8.8 Search execution

Request (see §9): flow, time range, optional filters on `status`, `connector`, `message_type`, metadata fields (`eq`, `in`, `gt/lt/between`, `prefix`, `contains`, `is_null`), optional **payload contains** (stage selectable, default `raw`), limit, direction (default newest first), cursor.

Example: *flow `ADT_In`, last 24 h, `patient_mrn = '987654'`, payload contains `PENICILLIN`.*

**Phase 0 — Live store (unflushed data).** Query the live-store tables with the same filters (metadata in `live_metadata`, payload via `instr`/`LIKE` on the bounded set of live rows). These rows are always newer than archived ones for the same time range and are merged into the result stream.

**Phase 1 — Catalog pruning (sub-millisecond).**

```sql
SELECT file_id, file_path, schema_version
FROM parquet_files
WHERE flow_id = ? AND state = 'active'
  AND max_ts >= ? AND min_ts <= ?
  AND (? = 0 OR (status_mask & ?) != 0)      -- status filter (e.g. only files with ERROR)
ORDER BY max_ts DESC;
```

Typical result: ~200 candidate files out of tens of thousands on disk.

**Phase 2 — In-memory field and trigram pruning (~1–2 ms).**
Load `parquet_file_fields` rows for the candidate files and **only the filtered fields** (and `parquet_file_trigrams` for the requested payload stage when a payload predicate is eligible). For each file apply: field missing in the file's schema version → skip (for non-null predicates); `eq`/`in` → Bloom test; range → min/max overlap; `null_count == row_count` → skip for non-null predicates; eligible payload `contains` (≥ 3 bytes; case-sensitive or pure-ASCII case-insensitive) → trigram Bloom test (skip file if any query trigram is absent). In the example, ~197 files fail the `patient_mrn` Bloom test; ~3 survive (matches plus ≈1% false positives).

**Phase 3 — Columnar predicate pushdown (metadata only).**
Surviving files are opened concurrently by a **bounded worker pool** (default `NumCPU`). For each file read **only** the filter columns (`patient_mrn`, `ts_ns`, plus `message_id`/`connector_id`), skipping row groups via min/max/page statistics where available. **Do not read payload columns yet** — they are ~95 % of file bytes. Record exact matching **row indices** (e.g. rows 412 and 8,104). Tombstoned messages are dropped here.

**Phase 4 — Late materialization of payloads.**
For matching rows only: seek to the row (`SeekToRow`/page index) in the requested payload column(s), decompress just the containing pages, and apply the payload predicate (`bytes.Contains`, case-insensitive option; RE2 regex later). Rows that pass are fully materialized (remaining requested columns) and streamed to the caller as NDJSON/SSE.

**Merge, order, paginate.** Results from phases 0 and 4 are merged by `(ts_ns, message_id, connector_id)`; pagination is **cursor-based** on that key (never `OFFSET`). The API returns `{rows, next_cursor, stats}` where `stats` reports files considered / pruned by catalog / pruned by Bloom / pruned by trigram / opened / bytes read, which the GUI shows ("searched 3 of 50,000 files").

**Payload-only searches** (no metadata filter) are pruned in Phase 2 by per-file **trigram Bloom filters** (`parquet_file_trigrams`, §8.7) whenever the stage is indexed, the flow is unencrypted, and the query is ≥ 3 bytes (case-sensitive or pure-ASCII case-insensitive). Queries that cannot be trigram-pruned (shorter than 3 bytes, encrypted flows, unindexed stages, oversize filters, or common substrings present in most files) decompress surviving payload columns and remain **budgeted**: `search.max_payload_bytes` (default 2 GiB decompressed), `search.timeout` (default 30 s), `search.max_concurrent` (default 4). When a budget is hit the response sets `truncated: true` with a `resume_cursor`, so the user can continue or narrow the time range. (Optional later: SQLite FTS5 or inverted index for token-level full-text ranking.)

**Message detail** (`GET /flows/{id}/messages/{mid}`): live store first; on `KindNotFound`, falls back automatically to the Parquet archive via `Searcher.GetMessageDetail` (catalog lookup by `message_id` range, decrypting `JCEMSG02:` `error_trace`/`maps_json` columns via `msglog.DecryptTextColumn` and projecting payload stages only when `include_content=true` after PHI authorization, access reason, step-up, and synchronous audit).

### 8.9 Compaction, retention, erasure, reindex

- **Compaction & flush batching:** background flushes batch via `MinMessages=1000` / `MaxAge=2m` (manual flush remains immediate) to avoid tiny Parquet files. Background compaction uses **size-tiered, per-`date=`-partition** compaction (`CompactOptions.Tiered: true`, tiers `< 4 MiB`, `4–32 MiB`, `32 MiB–target_bytes`, `MinTierFiles=6`, target `compaction.target_bytes`, default 256 MiB / fallback 64 MiB, running on startup and every 1 min) so small recent flushes never repeatedly rewrite larger files and past UTC days finalize once. Tombstone purges rewrite only overlapping files within their original `date=` partition. A merged file is written like any other (tmp → fsync → rename), its catalog row inserted and the source rows marked `obsolete` **in one SQLite transaction**; obsolete files are deleted after a grace period (default 10 min) so in-flight searches finish. Bloom filters/stats are recomputed during the merge.
- **Retention:** per flow `retention_days` (default 30, 0 = keep). A file is deleted when `max_completed_ts` is older than the cutoff: catalog row first, then the file. Cheap and fragmentation-free. `content_retention_days` (shorter retention for payload columns only) is implemented as a compaction rewrite that nulls payload columns (v1.1).
- **Erasure of individual messages:** history is immutable, so deletion inserts a **tombstone** (audited). Tombstoned rows are excluded from all reads immediately and **physically removed at the next compaction** of the containing file (forced rewrite on request via `joy-connect storage purge --flow … --ids …`, with a completion report).
- **Reindex:** rebuild Bloom filters/stats for a field across existing files (reads only that column), used after toggling `is_indexed` or fixing a filter-size cap.
- **Verification:** `joy-connect storage verify` checks catalog ↔ filesystem consistency, Parquet footers, row counts, and Bloom invariants on a sample.

### 8.10 Content options (per flow)

- Which stages are stored in the message log: `raw`, `processed_raw`, `transformed`, `encoded`, `sent`, `response`, `response_transformed`, `maps`, `error_trace`. Unselected stages are written as `NULL` at flush time.
- Presets: **Development** (everything), **Production** (`raw` + `encoded` + `response` + errors + maps), **Metadata-only** (no payload columns; envelope + metadata + errors only), **Disabled** (messages are not archived; only counters and queues/error holds in the live store).
- The **live store** always keeps what the pipeline needs to function (RAW, ENCODED for queued sends) until the message is flushed, regardless of preset.
- **Compression:** Parquet zstd per column chunk (default level 3).
- **Encryption at rest (optional per flow):** payload columns are stored as `nonce ‖ AES-256-GCM(zstd(payload))` (envelope key from §11.2, key id stored in the file's key-value metadata); Parquet-level compression is disabled for those columns since ciphertext is incompressible. Envelope and metadata columns remain plaintext to preserve pruning — flows with **PHI in metadata columns** can additionally enable `encrypt_metadata`, which disables Bloom/min-max pruning for those fields (they are matched via keyed HMAC tokens for equality only). Live-store content is encrypted with the same keys when enabled. Disk-level encryption of `data_dir` is still recommended.

### 8.11 Queues

- Destination queue state lives in `live_connector_messages` (`queue_state`, `next_attempt_at`); no separate broker.
- Retry policy per destination: `max_attempts` (0 = infinite), `initial_delay`, `backoff = fixed | exponential`, `max_delay`, `jitter`.
- Queue modes: `queue_always`, `queue_on_failure` (try synchronously first), `never` (sync; error returns to source).
- Rotation (optional): on failure, move the failing message to the back so later messages are not blocked (breaks ordering; off by default).
- Operator actions: pause/resume queue, retry now, remove from queue, reprocess.

### 8.12 Crash recovery and invariants

1. A message exists in exactly one of: live store, or message log (+ catalog). A message is deleted from the live store **only after** its Parquet file is fsynced, renamed, and its catalog rows are committed; the delete of live rows and the catalog insert happen in **one SQLite transaction** after the file is durable.
2. On startup: delete `*.parquet.tmp`; list data files not present in the catalog (crash between rename and commit) and either re-register them (verify footer + row count; live rows for those messages are still present and are then removed) or delete them; adopt-or-delete compaction outputs (files carrying `joy-connect.compaction_of`) as specified in `docs/spec/msglog.md` §9.2 and §10.3.
3. Queued sends resume from `live_connector_messages`; at-least-once semantics apply (a send acknowledged by the remote but not recorded may repeat).
4. The flusher is idempotent: re-flushing the same live rows produces a file with the same content; duplicate rows across files are eliminated at read time by `(message_id, connector_id)` with preference for the file with the newest `created_at`.

---

## 9. REST and SSE API

> **Normative detail:** `docs/spec/api.md` (conventions, authentication, RBAC, audit, endpoint permissions, async operations, SSE, OpenAPI generation). This section is an overview.

Base path `/api/v1`, JSON, served by `net/http`. The OpenAPI 3.1 document is **generated from the in-repo route registry** (`/api/v1/openapi.json`); the GUI's TypeScript types come from the same registry via a small in-repo generator (no third-party codegen).

### 9.1 Resources

```
POST   /auth/login | /auth/logout            GET /auth/me
GET    /flows                                 POST /flows
GET    /flows/{id}                            PUT  /flows/{id}            DELETE /flows/{id}
GET    /flows/{id}/revisions                  POST /flows/{id}/rollback
POST   /flows/{id}/deploy | /undeploy | /start | /stop | /pause | /resume
GET    /flows/{id}/status                     GET /flows/status   -- in-memory runtime state & counters (no SQLite/Parquet reads)
GET    /flows/{id}/stats                      -- in-memory per-flow and per-node counters
GET    /flows/{id}/schema                     PUT /flows/{id}/schema      -- metadata columns (§8.5)
POST   /flows/{id}/reindex                    -- rebuild metadata Bloom/stats or payload trigram Bloom
GET    /flows/{id}/messages                   -- simple search (query string)
POST   /flows/{id}/messages/search            -- full search body (§8.8), NDJSON stream or paged
GET    /flows/{id}/messages/{mid}             -- with content stages, maps, errors across visited nodes
POST   /flows/{id}/messages                   -- inject a test message into a chosen input node
POST   /flows/{id}/messages/{mid}/reprocess
POST   /flows/{id}/messages/reprocess         -- bulk, by search body
POST   /flows/{id}/messages/{mid}/resolve     -- release an ERROR hold (flush-eligible)
DELETE /flows/{id}/messages                   -- bulk tombstone by search body (audited)
GET    /flows/{id}/messages/export            -- NDJSON/ZIP stream
POST   /flows/{id}/queues/{node_id}/pause | /resume | /retry
POST   /scripts/test                          -- run filter/transformer on supplied sample (§10.5)
GET/PUT /code-libraries[/{id}]                GET/PUT /lookup-tables[/{name}]   GET/PUT /config-map
GET/POST/PUT/DELETE /users, /roles, /api-tokens
GET    /audit                                 GET /alerts   POST /alerts
GET    /system/info | /system/health | /system/settings | /system/certificates
GET    /system/storage                        -- files, bytes, flush lag, compaction state
POST   /system/storage/compact | /verify | /purge
POST   /import/flow | GET /export/flow/{id}   (YAML)
GET/POST/PUT/DELETE /connections[/{name}]   POST /connections/{name}/test   GET /connections/{name}/used-by   -- profiles (admin); secrets write-only
GET/POST /grants   POST /grants/{id}/approve   DELETE /grants/{id}   -- flow grants with four-eyes approval (docs/spec/luastd.md §2.3)
GET/POST/PUT /libraries...  GET /snippets  GET /library-index   -- docs/spec/libraries.md §11.2
POST   /flows/{id}/source/poll[?dry_run=true]   GET/PUT /flows/{id}/source/checkpoint   -- script/http/fhir pollers
GET    /blobs/{sha256}                        -- attachments (PHI permission, audited, range requests)
GET    /metrics                               -- Prometheus text format (§13)
```

- Pagination: cursor-based for messages; `limit` ≤ 1000.
- Errors: RFC 9457 `application/problem+json`.
- Idempotency keys supported on `POST /flows/{id}/messages`.

### 9.2 Server-Sent Events `/api/v1/events`

Authenticated SSE stream (standard `EventSource`, stdlib only); topics selected by query string:

- `flow.status` — state changes, per-flow counters (throttled to ≤ 1 update/s per flow).
- `flow.log.{id}` — live log tail (with level filter).
- `messages.{id}` — live message arrival feed (metadata only, from the live store).
- `alerts` — newly fired alerts.

`Last-Event-ID` resume supported for status/alerts; the browser's automatic reconnect is used with jittered server-sent `retry:` hints. (A WebSocket transport can be added later if bidirectional needs arise; not required in v1.)

---

## 10. GUI (Lit)

> **Normative detail:** `docs/spec/gui.md` — application architecture, design system, the **flow library `jc-flow`** (Svelte-Flow-style canvas with nodes, handles, edges, minimap, controls, drag-and-drop, undo/redo, keyboard/touch support, all in Lit with no third-party runtime dependency), the **flow builder** (drag a source and destinations from a palette; edges enable/disable destinations; live status overlay) and the **workspace canvas** (many flows, links created by drawing edges between flows). This section is an overview.

### 10.1 Stack and conventions

- **Lit 3** web components in **TypeScript**, built with a single **esbuild** invocation (bundle + minify + content-hashed filenames); native ES modules and import maps in development. No framework router: a small in-repo History API router (~100 lines).
- Shared state through lightweight reactive stores (`@lit/context` or plain `EventTarget`-based stores) — no global mutable singletons.
- Design tokens in CSS custom properties; **light/dark themes**; Shadow-DOM-scoped styles; `part` exports for theming.
- Component prefix: `jc-` (e.g. `jc-flow-list`, `jc-code-editor`).
- Accessibility: WCAG 2.1 AA — keyboard navigation, focus management, ARIA roles, sufficient contrast.
- i18n: `@lit/localize` (or an in-repo message catalog if the dependency is rejected under §2.2); shipped locales: `en`, `nl` (extensible).
- Bundle target: ≤ 400 KiB gzip for the core shell; heavy views (CodeMirror editor, charts) lazy-loaded.
- Built assets embedded in the Go binary via `//go:embed` and served with strong caching (content hashes) and CSP: `default-src 'self'` (no inline scripts, no third-party origins).
- Type-checking (`tsc --noEmit`), unit tests (`@web/test-runner`) and e2e (Playwright against a seeded engine) run in CI only.

### 10.2 Views

1. **Login** — local credentials (with optional TOTP step), LDAP credentials (same login form when enabled, plus optional TOTP), and OIDC button when configured.
2. **Dashboard (Viewer)** — OPNsense-inspired real-time dashboard with a 60s multi-series **Message Throughput** SVG area/line graph, **Delivery Breakdown** donut chart (with accessible `<dl>` legend), **Live** (reset on deploy) vs **Lifetime** (persisted asynchronously in `flow_stats`) toggle, and Mirth-style per-flow counters with inline **Activity** mini-graph columns (also shown in the Viewer Flows list). Counters and rolling 60s `history` live strictly in memory (zero SQLite/Parquet reads), hydrated via bulk `GET /api/v1/flows/status` with in-flight request coalescing (no self-aborts) and streamed **SSE-first** via `flow.status` (zero redundant 5s HTTP polling while SSE is connected; automatic 5s fallback polling only when disconnected, rehydrating on `resync`/reconnect). Undeployed flows are hidden in Viewer (`GET /flows?deployed=true`), and YAML config snapshots are blocked at the Viewer BFF. Double-clicking a flow opens its canvas or message browser.
3. **Flows & Workspace Map** — **Workspace Map** appears before **Flows** in navigation; draggable flow nodes with saved layout persistence (including `"all"` workspace), port-to-port flow links gated strictly to `flow-writer` → `flow-reader`, double-click opens flow, New Workspace popup dialog. Flows list supports create, import/export YAML, built-in HL7 MLLP demo flows (`Install Demo Flows` hidden once installed), revision history with full-height colored side-by-side diff (`All lines | Changes only`, hunk navigation, confirm before rollback, no-op save deduplication).
4. **Flow editor & canvas (Designer)** — full-height drag-and-drop canvas (click-add removed, internal connector IDs hidden, enabled/disabled connector indicators, port-to-port arrow drawing with pointer preview and hover highlight, grid toggle). Double-clicking a connector opens a full-viewport tabbed dialog (5% margin) covering settings, security/TLS/mTLS, outbound template (`${message.toString()}`), ACK template, and configurable data types (`hl7v2`, `xml`, `json`, `fhir`, `dicom`, `raw`). Double-clicking an arrow opens a dialog for multiple ordered **Filters**, **Transformers**, and **Response Transformers** (indicated visually by arrow badges). **Flow Settings** dialog edits name, description, enabled, group, tags, storage preset (with live descriptions for `production`/`development`/`metadata-only`/`disabled`), and **Initial State** (`started`/`stopped`, default `started`). **Hooks** tab provides a full-height CodeMirror 6 Lua editor with drag-and-drop reference snippets; **Config** tab is read-only syntax-highlighted YAML with line numbers. Adaptive Start/Pause/Stop + Deploy/Undeploy + validated-DAG button state + **Discard Changes**.
5. **Filter/Transformer editor** — rule-list mode (with "convert to script") and interactive CodeMirror 6 Lua editor (highlighting, line numbers, `msg`/`ctx`/stdlib autocomplete, drag-and-drop reference snippets, inline lint, and clickable breakpoint gutter on every script in the DAG). Side panels: *Sample input* (incl. Visual HL7 tree) ↔ *Output* ↔ *Maps*.
6. **Message browser (Viewer)** — per flow: protocol-agnostic top bar (**Start Time / End Time** with `All day`, **Status**, payload "contains" with a **`Slow`** badge; `message_type` lives in Metadata Filters), collapsible **Advanced Search** panel with **Connector** checkboxes (`Select All` / `Deselect All`), **Message ID / Original ID / Send Attempts** min–max ranges, **Has Error / Has Attachment** flags, a **Metadata Key** dropdown (including `message_type`, API `metadata_keys`, declared schema columns, and loaded rows) with multi-condition **`AND` / `OR`** (`pred_logic`), typed operators (`eq`, `contains`, `prefix`, `in`, `gt`, `ge`, `lt`, `le`, `not_null`, `is_null`), per-row **Ignore case** toggle, and flexible `msglog.Value` JSON decoding, plus a **Content Search** section (quick search stage selector defaulting to **`all`** and multi-stage ANDed `payloads[]` rows). Active filters render as removable **"Current Search"** summary chips above the table. Includes prominent **`Search took …`** duration display, `skip_count: true` fast paging with an on-demand **`Count`** button in the pager, and an SSE-first live-tail toggle (`Auto-update: On` / `Auto-update: Paused` with `+{N} new` counter fed by metadata-only `message.processed` events gated by `message:read_meta`; updates page 1 in place without HTTP polling or payload exposure). Paged message datatable keeps parent rows as the message summary (`ID`, `Timestamp`, `Connector`, `Type`, `Status`, plus user-added metadata columns; `Tier` and `Inspect` removed) with a `+` / `−` toggle revealing ordered hop-specific connector sub-rows (`from → to` arrow, duration `ms`, attempts, node status, error summary / ACK code, and metadata left `—` unless modified on that hop), drag-to-reorder and resizable columns, and per-flow `localStorage` persistence for layout, metadata columns, and page size. Clicking a row or navigating with arrow keys immediately updates the bottom detail pane showing **Content** (left, defaulting to text representation with a **Tree** view toggle) and structured key-value **Metadata** and per-scope **Maps** lists (right) side-by-side alongside errors, attempts, and actions (reprocess, resend, resolve error hold, export, tombstone/erase).
7. **Test & Debug & DAG Lua Debugger** — read-only input type matching the selected input connector, Raw / HL7 Tree toggle after the input selector, smart sample payloads, input-matched preselected script, clickable breakpoints across flow/node/edge/library Lua scripts, VS Code-style debug controls (**Continue / Step Over / Step Into / Step Out / Stop**), paused node highlight on the canvas and current line in the editor, and inspection of stack frames, locals/upvalues, filter verdicts, output, maps, metadata, logs, watch evaluations, timing, and errors.
8. **Libraries & Packs** — two-column **Custom Libraries** sidebar (add/edit/publish/delete with confirmations, `Edit as New Version` for immutable published versions, collapsible read-only `std.*` packs) and four full-height tabs: **Module Code** (breakpoint gutter), **Unit Tests**, **Simulate & Debug** (exported function picker, live Lua call harness + module debugger via `POST /api/v1/debug/library-sessions`), and **Versions** (colored side-by-side diff). Deployed flows, dry-runs, and debuggers load published `library_versions` alongside `std.*` packs (`docs/spec/libraries.md` §11.2, §12). **Connections & Grants** — two-tab management view (**Connection Profiles** & **Flow Grants**) with a structured 8-kind profile editor (`http`, `fhir`, `db`, `smtp`, `dicom_ae`, `file`, `grpc_descriptors`, `wsdl`), secret-ref validation and `<datalist>` autocomplete, preserved unknown keys, copyable Lua usage snippet preview, inline probe results with negotiated `details`, clickable **Used By** grant counts, and standing runtime flow-to-connection grant `request → approve` / revoke workflows (active until revoked, with built-in dual control, confirmations, and an explanatory banner contrasting them with one-time **Administration → Approvals**; `docs/spec/luastd.md` §2). **Lookup tables**, **Config map** — CRUD with versioning.
9. **Administration** — Secrets (write-only AES-256-GCM store with explanatory banner), Storage, Approvals (one-time `security.four_eyes` administrative sign-off tickets consumed via `X-Approval-Id`, with an explanatory banner contrasting them with standing **Connections → Flow Grants**), Alerts, and **DICOM Conformance** summary (moved out of Workspace Map).
10. **Split Account & Security** — **Account** (`/account`) is accessed behind the top-right user icon (Profile summary, TOTP MFA, Change Password, Personal API Tokens); **Security** (`/security`) sits in the left sidebar across Designer and Viewer (**Active Sessions** for own/all users, **Session History**, and **Users** with identity provider status and Local DB user add/disable/unlock/revoke/delete in Designer when `local_auth_enabled` is true). Uniform page framing (`<h1>` outside `.panel`) across Designer and Viewer.
11. **Audit log** (+ verify), **Operations** (async jobs), **Settings**, **About**.

### 10.3 Visual HL7 viewer

Segment rows with expandable fields/components; hover shows path (`PID.5.1`), click copies the path to the clipboard or inserts it in the editor; optional field-name tooltips (HL7 2.5 dictionary, bundled).

### 10.4 Live updates

Dashboard and message browser subscribe to the SSE stream; `EventSource` reconnects automatically; stale-data indicator when disconnected.

### 10.5 Script test endpoint

`POST /api/v1/scripts/test`

```json
{
  "kind": "transformer",
  "script": "function transform(msg, ctx) ... end",
  "inbound_type": "hl7v2",
  "outbound_type": "json",
  "sample": "MSH|^~\\&|...",
  "metadata_columns": [{"name": "patient_mrn", "type": "string"}],
  "maps": { "flowMap": {}, "sourceMap": {} }
}
```

Response: `{ "accepted": true, "output": "...", "maps": {...}, "metadata": {"patient_mrn": "123"}, "logs": [...], "duration_ms": 3, "error": null }`. Executed in the same sandbox, with stricter limits, and never touches the live store or message log.

---

## 11. Security

### 11.1 Authentication and authorization

> **Normative detail:** `docs/spec/api.md` §3 (authentication: local + optional TOTP, OIDC with role/group claims, LDAP with groups as roles, sessions, API tokens) and §4 (RBAC: permission list, roles, scoped bindings, separation of PHI duty, four-eyes approvals).

Three supported primary credential mechanisms (plus optional WebAuthn/FIDO2 passkeys):
1. **Local users + optional TOTP + WebAuthn passkeys (`§16.1.1`):** **argon2id** password hashes, password policy (length ≥ 12 default, configurable), lockout/backoff on repeated failures, RFC 6238 TOTP MFA (`optional` by default; configurable `off | optional | required_for_roles | required`, with single-use recovery codes), and W3C WebAuthn/FIDO2 passkeys (`internal/auth/webauthn.go`) with discoverable login, origin/RP-ID pinning, sign-count clone detection, and optional `uv=required` step-up enforcement (`StepUpTTL`) for PHI payload inspection (`message:read_content`), `secrets:write`, and four-eyes approvals.
2. **OIDC with role/group claims (M5):** Authorization Code + PKCE (S256), using `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`; maps configurable role/group claims (e.g. `roles`, `groups`, or dotted paths like `realm_access.roles`) to RBAC roles on every login, with optional JIT provisioning.
3. **LDAP with groups as roles (M5):** LDAPS or LDAP + mandatory StartTLS (TLS ≥ 1.2) using `github.com/go-ldap/ldap/v3`, RFC 4515-escaped user search + user DN bind, maps LDAP group memberships (`memberOf` or group search, optional AD nested groups) to RBAC roles on every login, with optional JIT provisioning and Joy Connect TOTP MFA support.

- Sessions: secure, `HttpOnly`, `SameSite=Strict` cookie; CSRF token for state-changing requests; sessions are bound to the target GUI app (`designer` or `viewer`) when created through a GUI BFF.
- API tokens: hashed at rest, scoped, revocable, optional expiry.
- **GUI module RBAC (`gui:designer`, `gui:viewer`):** access to `joy-connect-designer` requires `gui:designer` and access to `joy-connect-viewer` requires `gui:viewer`. Both permissions are granted via RBAC roles mapped from **OIDC role/group claims** (`oidc.role_map`), **LDAP/AD groups** (`ldap.group_map`), or local role bindings, and are enforced by both the Engine API (on login and every session request) and the GUI BFF.
- **RBAC** roles: `admin` (all incl. both GUIs), `flow-developer` (`gui:designer`, DAG/script authoring), `operator` (`gui:viewer`, start/stop/deploy/reprocess), `phi-reader` (`gui:viewer`, content/export), `auditor` (`gui:viewer`, read-only incl. audit), `viewer` (`gui:viewer`, read-only DAGs, messages metadata, and stats), plus custom roles and optional **per-flow / tag / group scoping**.
- Separate permission for **viewing message content (PHI)** vs. only metadata/status; search endpoints enforce it (a metadata-only role gets payload columns stripped and payload predicates rejected).

### 11.2 Secrets and key management

- Connector secrets (passwords, private keys, TLS keys) are stored encrypted (AES-256-GCM) with a data key wrapped by a master key.
- Master key provider interface: `file` (default; 32-byte key file, mode 0600), `env`, or external KMS/secret-manager plugin (later). Key rotation supported (`joy-connect secrets rekey`), including re-wrapping content keys for encrypted flows; Parquet files record the key id so old files stay readable until compacted/re-encrypted.
- Secrets are write-only in API and GUI; never logged; redacted in exports (placeholders `${secret:name}` for GitOps).

### 11.3 Transport security

- GUI/API served over **HTTPS** (TLS ≥ 1.2); HTTP→HTTPS redirect option; HSTS.
- All outbound connectors verify server certificates by default.
- Security headers: CSP, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, `frame-ancestors 'none'`.

### 11.4 PHI handling

- Log redaction: message content never logged at INFO or above; DEBUG content logging requires an explicit per-flow toggle with GUI warning and audit entry.
- Message content access is audited (who viewed/exported/searched-by-payload which flow and message IDs).
- Optional per-flow "mask in GUI" rules (e.g. mask `PID.19`, `PID.3`) applied in the message viewer for roles without the PHI-reveal permission.
- Metadata columns and payload trigram Bloom filters (`parquet_file_trigrams` on unencrypted flows) can contain or reveal probabilistic PHI; treat `joy-connect.db` with the same disk-encryption and access posture as Parquet payloads, and `joy-connect-engine storage purge` must rewrite/recompute trigram rows alongside Parquet files.
- **Core dumps & temp files:** disable core dumps in production (`RLIMIT_CORE=0`, `GOTRACEBACK=none`) so heap PHI is never written on crash; confine all temporary files (`*.parquet.tmp`, uploads) to `<data_dir>/tmp` (`0700`), never world-readable `/tmp`.
- **Cross-flow state isolation:** engine-wide `globalMap` is **disabled by default** (`engine.allow_global_map = false`) so a script in Flow A cannot read or poison Flow B's state; use flow-scoped `globalFlowMap` instead unless an admin explicitly enables `globalMap`.
- **File permissions & Windows ACLs:** Unix `data_dir` `0700`, Parquet/DB/`master.key` `0600`; on Windows, startup verifies NTFS ACLs restrict `master.key` and `data_dir` to the service account and Administrators/SYSTEM only (fail startup on overly permissive ACLs).
- **Backup encryption & key custody (§12.3):** `master.key` must never be stored in the same backup archive as `data_dir`; `joy-connect-engine backup` supports `--encrypt` (AES-256-GCM with a separate backup key) and emits a SHA-256 integrity manifest.

### 11.5 Audit log

> **Normative detail:** `docs/spec/api.md` §9 (what is recorded, hash-chained append-only store in `audit.db`, fail-closed PHI reads, verification, retention, forwarding).

Append-only table: login/logout/failures, flow create/update/delete/deploy, message view/export/reprocess/tombstone, user/role changes, certificate/secret changes, settings and storage actions (compact/purge/reindex). Fields: timestamp, actor, source IP, action, target, before/after diff (secrets redacted). Exportable; optional syslog forward.

---

## 12. Configuration and deployment

### 12.1 Configuration (`joy-connect.toml`, `designer.toml`, `viewer.toml`)

All runtime configuration prefers **TOML files** (`--config /etc/joy-connect/joy-connect.toml`, `designer.toml`, `viewer.toml`); every setting is also overridable via environment variables (`JOY_CONNECT_STORAGE_SQLITE_DURABILITY`, …). Precedence: CLI flags > env vars > TOML file > defaults. Validated on start (`joy-connect-engine check`).

```toml
[server]
id = "node-1"

[server.http]
listen = ":8443"

[server.http.tls]
cert_file = "/etc/joy-connect/tls/server.crt"
key_file  = "/etc/joy-connect/tls/server.key"

[storage]
data_dir   = "/var/lib/joy-connect"
error_hold = "0s"               # optional hold window for in-place retry; paused ordering keys always stay in SQLite

[storage.sqlite]
path        = "/var/lib/joy-connect/joy-connect.db"
durability  = "full"           # full | normal
reader_pool = 8

[storage.message_log]
flush_interval  = "10s"
flush_max_bytes = "64MiB"
row_group_rows  = 16384
compression     = "zstd"

[storage.message_log.compaction]
enabled      = true
target_bytes = "256MiB"
window       = "01:00-05:00"   # optional off-peak window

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
```

### 12.2 Flow file format (GitOps)

```yaml
apiVersion: joy-connect/v1
kind: Flow
metadata:
  name: adt-flow
  tags: [adt, prod]
spec:
  storage:
    preset: production
    retention_days: 30
    payload_trigram_stages: [raw]
    metadata_columns:
      - { name: patient_mrn, type: string, indexed: true }
      - { name: ward,        type: string, indexed: true, case_insensitive: true }
      - { name: order_id,    type: string, indexed: true }
  nodes:
    # Subgraph 1: live MLLP ADT ingest -> normalize -> EHR + XML/SFTP archive
    - id: adt-mllp-in
      kind: input
      type: mllp
      inbound_type: hl7v2
      properties:
        port: 6661
        tls:
          enabled: true
          cert_ref: ${secret:mllp_server_cert}
          client_auth: require
          client_ca_ref: ${secret:hospital_ca}
        ack_policy: ON_RECEIPT_STORED
      filter:      { script: file://scripts/adt_filter.lua }
      transformer: { script: file://scripts/adt_normalize.lua }

    - id: hl7-to-xml
      kind: internal
      type: hl7-to-xml

    - id: to-ehr
      kind: output
      type: mllp-sender
      outbound_type: hl7v2
      queue: { mode: queue_always, threads: 1, retry: { initial_delay: 5s, backoff: exponential, max_delay: 5m } }
      properties: { host: ehr.example.org, port: 6662, tls: { enabled: true, ca_ref: ${secret:ehr_ca} } }

    - id: archive-sftp
      kind: output
      type: file
      outbound_type: xml
      properties:
        scheme: sftp
        host: sftp.example.org
        username: joy-connect
        auth: { private_key_ref: ${secret:sftp_key} }
        host_key_verification: { known_hosts_ref: ${secret:sftp_known_hosts} }
        directory: /inbound/adt
        file_name: "${message.id}.xml"
        atomic: true

    # Subgraph 2 (disconnected, inside the same ADT Flow): SMB batch -> SMB archive
    - id: adt-batch-in
      kind: input
      type: file
      inbound_type: hl7v2
      properties:
        scheme: smb
        host: fileserver.example.org
        share: interfaces
        directory: adt/in
        file_pattern: "*.hl7"
        username: svc-joy-connect
        password_ref: ${secret:smb_pw}
        require_signing: true

    - id: archive-smb
      kind: output
      type: file
      outbound_type: hl7v2
      properties:
        scheme: smb
        host: fileserver.example.org
        share: interfaces
        directory: adt/out
        file_name: "${message.id}.hl7"
        username: svc-joy-connect
        password_ref: ${secret:smb_pw}
        require_signing: true

  edges:
    - { from: adt-mllp-in,  to: to-ehr,       name: EHR,     priority: 1, enabled: true }
    - { from: adt-mllp-in,  to: hl7-to-xml,   name: Archive, priority: 2, wait_for_previous: true, error_action: continue, enabled: true }
    - { from: hl7-to-xml,   to: archive-sftp, enabled: true }
    - { from: adt-batch-in, to: archive-smb,  enabled: true }
```

Each node also supports optional `inbound_properties` / `outbound_properties` JSON objects (mirroring Mirth Connect's per-connector Data Type properties, exposed via `GET /api/v1/datatypes`), and each edge supports optional `filters`, `transformers`, legacy `filter`, `transformer`, `name`, `description`, `priority`, `wait_for_previous`, and `error_action`.

`file://` script references are resolved at import; the engine stores the resolved script text and its source hash. Changing `metadata_columns` on import goes through the same schema-evolution rules as the GUI (§8.5) and is rejected if it violates them (e.g. type change).

### 12.3 Packaging

- Separate static binaries (`CGO_ENABLED=0`) for linux/amd64, linux/arm64, windows/amd64, darwin/arm64; SBOM + signatures per release:
  - `joy-connect-engine` (headless, no GUI; default extension tags `db_mssql db_postgres db_mysql`) and `joy-connect-engine-slim` (core only); optional tags `db_oracle`, `dicom_charsets`, `fhir_r4b`, `fhir_r5`.
  - `joy-connect-designer` (Designer GUI + BFF proxy; requires `gui:designer`).
  - `joy-connect-viewer` (Read-only Viewer GUI + read-only BFF proxy; requires `gui:viewer`).
  - `joy-connect-mllp-proxy` (client MLLP-to-MLLP/TLS wrapper; `docs/spec/mllp-proxy.md`).
- Separate OCI images (distroless/static, non-root, multi-stage `Containerfile` targets `engine`, `designer`, `viewer`, `mllp-proxy`) so Engine, Designer, and Viewer can be deployed in distinct network zones/VLANs; `HEALTHCHECK` / Podman `HealthCmd` on `/readyz`; `data_dir` volume on Engine only.
- Example systemd units (`deploy/systemd/`), Windows service installer (`deploy/windows/install-service.ps1`), and **Podman Quadlet** systemd container units (`deploy/quadlet/*.container`, `joy-connect.network`, `joy-connect-data.volume`) with `ReadOnly=true`, `DropCapability=ALL`, `NoNewPrivileges=true`, and Podman secret custody (`joy_connect_master_key` mounted at `/run/secrets/master.key`); see [`docs/podman-quadlet.md`](docs/podman-quadlet.md).
- Consolidated GitHub Actions CI/CD and tag-release pipeline (`.github/workflows/ci-release.yml`).
- Graceful shutdown: stop sources → drain in-flight → **final flush** of complete messages → persist queue state → checkpoint WAL → close DB (configurable timeout).
- Backup: `joy-connect backup` uses SQLite's online backup API for the control plane/live store + a consistent snapshot of the catalog and file list; Parquet files are immutable so they can be copied with ordinary tools while the engine runs. The **blob store** (`<data_dir>/blobs`, `docs/spec/attachments.md`) is immutable content-addressed files and is copied alongside, consistently with the `blob_links` tables in the SQLite snapshot.

---

## 13. Observability

- **Logging**: `log/slog`, JSON or text; fields `flow_id`, `connector`, `message_id`; per-flow log buffer retained for GUI tail (ring buffer, N lines).
- **Metrics** (`/metrics`, Prometheus **text exposition implemented in-repo**): per flow/connector counters (`received_total`, `filtered_total`, `sent_total`, `errored_total`), gauges (`queue_depth`, `connections_open`, `live_messages`, `flush_lag_seconds`, `catalog_files`, `data_bytes`), histograms (`processing_seconds`, `script_seconds`, `send_seconds`, `flush_seconds`, `search_seconds`), search pruning ratios (`search_files_considered/pruned_catalog/pruned_bloom/opened`), Bloom stats (`bloom_oversize_total`), cert expiry timestamps, SQLite writer queue depth and commit latency, Go runtime.
- **Health**: `/livez` (process), `/readyz` (DB reachable, migrations current, flusher healthy, deployed flows started), `/api/v1/system/health` (details, authenticated).
- **Tracing**: out of scope for v1 (OpenTelemetry would add a large dependency tree); revisit as an optional build-tagged module.

---

## 14. Non-functional requirements

Targets are **design goals to be validated** by `joy-connect-bench` and the §15 load tests, on a reference machine of 4 vCPU, 8 GiB RAM, NVMe SSD.

| Area | Target |
|---|---|
| Ingest throughput | ≥ 500 msg/s sustained, simple HL7 ADT (≈ 1.5 KB), one transformer, one MLLP destination, production preset, `durability=full` (group commit) |
| Receive → ACK latency | p99 < 20 ms (`ON_RECEIPT_STORED`) |
| Script overhead | p99 < 2 ms for a typical 30-line transformer (precompiled, pooled) |
| Flush | Time from message completion to Parquet visibility ≤ `flush_interval` + 2 s; flush CPU < 15 % of one core at 500 msg/s |
| Search (metadata-filtered) | p95 < 500 ms for "last 24 h + one indexed metadata equality" over ≥ 50,000 files / 100 M messages; ≥ 99 % of non-matching files eliminated before any file open (1 % Bloom FPR) |
| Search (payload-only) | Rare substring ≥ 5 bytes on trigram-indexed stage (24 h): p95 < 1 s warm; unprunable/short/encrypted queries bounded by decompression throughput and budgeted per §8.8; progress streamed |
| Compression | ≥ 5× on typical HL7/XML/JSON payloads vs. raw bytes |
| Memory | < 300 MiB RSS at idle with 50 deployed flows; search workers bounded (`max_concurrent × NumCPU × row-group buffers`) |
| Startup | < 3 s to serve GUI (excluding recovery scan); flow deploy < 1 s each |
| Durability | No acknowledged message lost on process crash; with `durability=full` also none on power loss |
| Availability | Auto-restart of failed connectors with backoff; a failing flow never affects other flows; search load cannot starve ingest (separate pools, lower priority) |
| Portability | Linux first-class; Windows supported for service install |
| Compatibility | Browsers: current and previous major of Chrome, Firefox, Safari, Edge |

---

## 15. Testing strategy

- **Unit**: HL7 parser/serializer round-trips, escape handling, path accessor edge cases (repetitions, empty vs. absent fields, `MSH-1/2`), JSON number fidelity, XML namespaces and XXE rejection, Lua sandbox escapes, template expansion.
- **Storage unit/property tests**:
  - Dynamic schema building from `flow_schema_fields`; **schema evolution** (files written before/after adding a column read correctly; missing column → NULL; filter on missing column skips file).
  - **Bloom filter**: no false negatives (property test over random value sets), measured FPR within tolerance, stable hash across processes/versions (golden vectors), size-cap fallback.
  - **Search equivalence oracle**: for random corpora and random filters, pruned search results ≡ brute-force scan of all rows (including live-store rows and tombstones). This is the key correctness gate for the catalog/Bloom/pushdown/late-materialization stack.
  - Cursor pagination stability under concurrent flush and compaction.
  - Compaction correctness (row multiset preserved, tombstones applied, catalog swap atomic).
- **Crash/recovery**: `kill -9` and fault injection at each step of flush (before rename, after rename, before catalog commit, after commit before live-row delete) and compaction; verify no loss, no duplicates visible to search, and startup recovery per §8.12.
- **Fuzzing** (`go test -fuzz`): HL7 parser, MLLP framer, JSON/XML paths, template engine, Bloom/catalog blob decoders.
- **Golden tests**: corpus of real-world-shaped (synthetic, **no real PHI**) ADT/ORU/ORM/MDM/SIU messages across HL7 2.3–2.8, with expected transformer output.
- **Integration (containers)**:
  - MLLP + TLS: self-signed CA, mTLS accept/reject, expired cert, wrong SAN, TLS version/cipher negotiation.
  - SMB: Samba container (signing required / encryption required cases), locked-file behaviour.
  - SFTP: OpenSSH container (password and key auth, host-key mismatch rejection, atomic rename).
- **Chaos / resilience**: network partition during send; disk full (flush fails safe, ingest back-pressures, alerts fire); slow disk.
- **Load**: `joy-connect-bench` generating MLLP traffic and large synthetic history (≥ 100 M rows) for search benchmarks; CI regression gate on the §14 targets.
- **GUI**: component tests, Playwright e2e (create flow → deploy → send message via MLLP → search by metadata → inspect → reprocess), axe accessibility checks.
- **Supply chain**: `govulncheck`, `npm audit`, dependency-budget check (§2.2), licence check, SBOM diff on PRs, secret scanning, container scanning.

---

## 16. Milestones

GUI work is planned separately in `docs/spec/gui.md` §15 (G0–G5) and aligned with these milestones.

| M | Scope | Exit criteria |
|---|---|---|
| **M0** — Foundations | Repo, CI incl. dependency-budget gate, config, SQLite control plane + migration runner, message model, **route registry + OpenAPI generation, local auth/sessions/CSRF/API tokens, RBAC core, audit chain** (`api.md`), Lit shell + login | Flow CRUD via API and GUI |
| **M1** — HL7 + MLLP | HL7 parser/serializer/ACK, MLLP listener + sender (plain), pipeline, live store + queues/retry, Lua runtime with filter/transform, dashboard, basic message browser (live store only) | End-to-end MLLP → transform → MLLP with ACK; golden tests green; crash tests on the live store |
| **M2** — TLS + JSON/XML | MLLP TLS (incl. mTLS, hot reload), `joy-connect-mllp-proxy` client tool (`mllp-proxy.md`), JSON and XML data types, cross-type conversion, script tester, code libraries, lookup tables, metadata columns (typed) in scripts | TLS + proxy integration suites green; HL7→JSON transformer works |
| **M3** — Message log + search | Parquet writer with dynamic schema, flusher, catalog, recovery protocol, time/min-max pruning, **metadata + payload trigram Bloom filters**, column pushdown + late materialization, search API + GUI, schema evolution UI, tombstones | Search oracle tests green; crash/flush fault-injection suite green; metadata and trigram payload search targets met on 100 M-row corpus |
| **M4** — Files | `vfs` local + SFTP + SMB, file source/destination, batch splitting, idempotency, cert/key/secret management UI | Samba and OpenSSH integration suites green |
| **M5** — Operations | Compaction + retention + reindex + purge, content encryption, alerts, audit, RBAC scoping (flow/tag/group bindings), MFA/OIDC/LDAP, four-eyes approvals, metrics, revisions + rollback, import/export YAML, storage admin UI | Load and chaos targets met |
| **M6** — Hardening & GA | Docs, packaging, signed releases + SBOM, security review, accessibility pass, `nl` locale | v1.0 release |
| **M7** — Scripting platform & web services | Connection profiles + grants, blob store (`attachments.md`), `luastd` modules (convert ext., csv, text, validate, util, compress, crypto/jwt, `db` with SQL Server/PostgreSQL/MySQL/SQLite, `http`, `kv`, `metrics`, `alert`, `mail`, `file`), script connector with atomic checkpoint ingest (`DispatchBatch`), **flow reader/writer + Lua `flow` module**, libraries system + test runner + `std.*` packs, `http-listener`/`http-sender`/`http-poller` (REST, webhook), SOAP, GraphQL | `luastd`/`libraries`/`connector-script`/`connector-webservice` acceptance criteria met; SQL Server/PostgreSQL/MariaDB container suites green |
| **M8** — gRPC & FHIR | in-repo gRPC unary (client/server) + protobuf codec, `fhir` data type (+ element tables, FHIRPath subset), `fhir-sender`/`listener`/`poller`, SMART backend auth, `fhir` Lua module, `std.v2tofhir` starter | HAPI interop suite green; official FHIR examples round-trip; gRPC interop green |
| **M9** — DICOM | Upper Layer + DIMSE (in-repo, after the build-vs-adopt decision), `dicom` data type + dictionary tables, `dicom-scp`, `dicom-sender`, `dicom-op` (C-ECHO/C-FIND/C-MOVE/C-GET), Lua `dicom` module, move-job correlation | dcmtk/dcm4che/Orthanc interop suites green; 4 GiB streaming memory test; conformance statement generated |
| **M10** — Phase-2 extensions | Worklist provider (MWL SCP) + `dicom-worklist`, DICOMweb (STOW/QIDO/WADO), de-identification, FHIR Bulk Data, SOAP/FHIR XML options as scheduled | per-spec acceptance criteria |
| **Later** | HA / multi-node (PostgreSQL), native Parquet Bloom filters, inverted/FTS5 payload index (token ranking), content-only retention, WebSocket/SSE sources, gRPC streaming, GraphQL subscriptions, WS-Security signatures/MTOM, SigV4 auth, Oracle/Azure AD/Kerberos database auth, OpenTelemetry, DICOM N-services *(detailed in §16.1; **§16.1.1 WebAuthn passkeys, §16.1.2 Kerberos SMB, §16.1.3 WASM/subprocess script sandbox, §16.1.4 Goja JS engine, §16.1.5 Mirth Connect flow importer, §16.1.6 PostgreSQL HA / single-node PostgreSQL, §16.1.7 per-entity FIFO ordering keys, §16.1.10 content-only retention, §16.1.17 OpenTelemetry OTLP, and §16.1.18 DICOM N-Services implemented**)* | — |

### 16.1 Post-v1 Roadmap ("Later" Specifications)

This section expands every item listed in the **Later** milestone row above so post-v1 engineering can proceed package-by-package without ambiguity. Note that the **flow-to-flow connector** (`R16`), originally deferred during v0.1 drafting, was closed and implemented in **M7** (`docs/spec/connector-flow.md`, `internal/connector/flow`). All external Go modules proposed below remain strictly gated by the §2.2 supply-chain budget, OSI-licence check, and explicit user approval rule (§18.4).

#### A. Identity, Security & Sandboxing (**Implemented**)

1. **WebAuthn / FIDO2 Passkeys (`§16.1.1`) — Implemented**
   - **Goal & Rationale**: Provide phishing-resistant, hardware-backed (YubiKey, Windows Hello, Touch ID) authentication alongside TOTP MFA in clinical/admin deployments.
   - **Design & Touchpoints**: W3C WebAuthn/CTAP2 registration, username/discoverable assertion, and step-up ceremonies implemented in `internal/auth/webauthn.go`, `internal/api/handlers_webauthn.go`, and Designer/Viewer BFFs (`internal/guibff/policy.go`, `web/packages/core/src/api/client.ts`), backed by migration `0008_webauthn.sql` (`user_webauthn_credentials` table and `sessions.step_up_at_ns`). Enforces `auth.webauthn` config (`rp_display_name`, `rp_id`, `rp_origins`, `user_verification`, `step_up_required`, `step_up_ttl`), optional `uv=required` step-up assertions across `message:read_content`, `secrets:write`, and four-eyes approvals (`internal/api/middleware.go`, `handlers_runtime.go`, `handlers_search_ops.go`), sign-count clone detection (`clone_warning`), and hash-chained audit logging (`internal/audit`).
   - **Supply-Chain & Acceptance**: Uses `github.com/go-webauthn/webauthn` (BSD-3-Clause) recorded in `docs/dependencies.md`; verified with `internal/auth/webauthn_test.go` (origin pinning, discoverable login, sign-count clone blocking, `uv=required` step-up + TTL expiry), `internal/api/handlers_webauthn_test.go`, OpenAPI/TS schema checks, and Playwright CDP virtual-authenticator spec (`web/e2e/webauthn.spec.ts`).

2. **Kerberos (SPNEGO / GSSAPI) for SMB (`§16.1.2`) — Implemented**
   - **Goal & Rationale**: Many hospital Active Directory file servers disable NTLMv2 (`§17 R3`) and mandate Kerberos authentication on SMB2/3 shares.
   - **Design & Touchpoints**: Extended `internal/vfs` (`vfs.go`, `smb.go`, `smb_kerberos.go`) with `auth_mode: ntlm | kerberos`, `realm`, `spn`, `krb5_conf` (inline or file path), `keytab_secret` (`secret:...` resolved via `SecretResolver`), and `keytab_base64`. Swapped `go-smb2` fork to `github.com/cloudsoda/go-smb2` (`Krb5Initiator`) paired with pure-Go `github.com/jcmturner/gokrb5/v8` enforcing AES-256-CTS session keys (`AllowWeakCrypto = false`), automatic TGT verification/renewal (`AffirmLogin()` / `Destroy()` on `Close()`), fail-closed SPN verification, and zero silent NTLM fallback.
   - **Supply-Chain & Acceptance**: Uses `github.com/cloudsoda/go-smb2` (BSD-2-Clause) and `github.com/jcmturner/gokrb5/v8` (Apache-2.0) recorded in `docs/dependencies.md`; verified via `internal/vfs/smb_kerberos_test.go` and build-tagged `test/interop/smb_kerberos_test.go` (`-tags interop`).

3. **WASM Script Sandbox (Hard Sandbox) (`§16.1.3`) — Implemented**
   - **Goal & Rationale**: Closes the threat-model gap noted in §17 R2/R17 and `docs/spec/script.md` §1 where in-process `gopher-lua` cannot enforce hard per-VM linear memory quotas or capability-based isolation across Linux and Windows while preserving `CGO_ENABLED=0` static binaries and interactive debugging.
   - **Design & Touchpoints**: Added `engine.script_sandbox` (`"inprocess" | "wasm" | "subprocess"`) and `engine.max_script_memory_mb` in `internal/config/engine.go`, `internal/engine/manager.go`, `cmd/joy-connect-engine`, and `internal/script` (`wasm_sandbox.go`, `subprocess.go`, `sandbox_wire.go`). In `"wasm"` mode, pure-Go **`github.com/tetratelabs/wazero`** hosts `gopher-lua` compiled with Go 1.26 (`GOOS=wasip1 GOARCH=wasm -buildmode=c-shared`) as an embedded WASI reactor (`internal/script/wasmguest/guest.wasm`) enforcing page-granular linear memory ceilings (`WithMemoryLimitPages`), hard context-cancellation preemption (`WithCloseOnContextDone(true)`), and zero ambient filesystem/network/env authority, while bridging `msg`, `ctx`, `luastd` core modules, live host `SharedMap` (`jc_host.host_call`), and interactive web Lua debugging (§5.7) via blocking `jc_host.host_dbg_pause` (`DebugController.SetRemotePause` / `hostDebugTurn`) with zero AST overhead on production pools. In `"subprocess"` mode, `ServeSubprocessWorker` (`joy-connect-engine script-worker`) executes scripts in an isolated OS child process with stripped `cmd.Env = []string{}`, stdio NDJSON framing, and hard process kill/respawn on timeout.
   - **Supply-Chain & Acceptance**: Uses `github.com/tetratelabs/wazero` (Apache-2.0, 0 transitive deps) recorded in `docs/dependencies.md` with reproducible `make build-wasm-guest` (`CGO_ENABLED=0`); verified via `internal/script/wasm_sandbox_test.go` covering HL7v2/JSON/XML/library parity, live `SharedMap` bridging, escape resistance (`os`/`io`/`debug`/`loadfile` blocked), infinite-loop preemption, 24 MiB allocation-bomb containment + pool recovery, interactive WASM breakpoint/watch-eval/stepping, and subprocess stripped-env + timeout kill/respawn.

#### B. Scripting & Migration (**Implemented**)

4. **JavaScript Scripting Engine (`goja`, ES5.1+) (`§16.1.4`) — Implemented**
   - **Goal & Rationale**: Lowers migration friction for teams with large libraries of Mirth Connect JavaScript transformers while keeping pure-Go static builds (`CGO_ENABLED=0`) and identical sandbox isolation guarantees across Lua and JavaScript.
   - **Design & Touchpoints**: Implemented the JS `ScriptEngine` backend using `github.com/dop251/goja` (`internal/script/js_engine.go`, `js_debug.go`, build-tagged `!slim || js` with `js_engine_stub.go` under `slim && !js`, recorded under `docs/dependencies.md`) selected per flow or script via `script_language: lua | javascript` (`internal/flows/model.go`, `validate.go`, `yaml.go`, wired across `internal/engine/manager.go`, `pipeline.go`, `debug_session.go`, and `/api/v1/scripts/lint` / `/api/v1/scripts/test`). Exposes `msg` (HL7v2/JSON/XML/FHIR/DICOM/Raw + ACK), `ctx` (`flow_map`, `connector_map`, `metadata`, `global_flow_map`, `global_map`, `log`), `require("lib.*")`, and stdlib modules (`json`, `xml`, `hl7`, `convert`, `time`, `utf8`, `base64`, `hex`, `hash`, `uuid`, `regexp`, `lookup`, `template`) with precompiled `goja.Program` caching, sandboxed `eval`/`Function` blocking in production VMs, call-stack/size caps, and `vm.Interrupt` timeout preemption across `"inprocess"`, `"wasm"`, and `"subprocess"` modes:
     - **`wasm` mode**: Dedicated WASI reactor (`internal/script/wasmguestjs/main.go` compiled via `GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -buildmode=c-shared` to `guest_js.wasm`, while `make build-wasm-guest` keeps `guest.wasm` Lua-only with `-tags slim`) lazy-compiled and pooled separately in `internal/script/wasm_sandbox.go` with page-granular memory ceilings (`WithMemoryLimitPages`), hard context-cancellation preemption, zero ambient FS/network/env authority, and `jc_host.host_call` SharedMap bridging.
     - **`subprocess` mode**: Reuses `joy-connect-engine script-worker` (`internal/script/subprocess.go`) with stripped `cmd.Env` and process kill/respawn on timeout.
     - **Interactive debugging (§5.7)**: Debug-only `goja/parser` AST statement-probe instrumentation (`instrumentJSForDebug`, zero overhead on production pools) drives `DebugController` breakpoints, conditional breakpoints, `step_over`/`step_into`/`step_out`, call-stack inspection, and frame-local watch `eval` across both in-process and `wazero` WASM (`jc_host.host_dbg_pause`) sessions.
   - **Supply-Chain & Acceptance**: Verified via `internal/script/js_engine_test.go` (JS parity, stdlib, CommonJS + `return` libraries, security escape blocking, timeout preemption, `inprocess`/`wasm`/`subprocess` execution, interactive JS debugging in `inprocess` & `wasm`), `internal/script/js_engine_slim_test.go` (`-tags slim`), and `CGO_ENABLED=0` builds.

5. **Mirth Connect Flow Importer (`§16.1.5`) — Implemented**
   - **Goal & Rationale**: Automates channel migration from legacy Mirth Connect XML exports without translating Mirth Java internals (§18.1).
   - **Design & Touchpoints**: Implemented clean-room XML importer in `internal/flows/mirthimport` (`schema.go`, `converter.go`) plus CLI `joy-connect-engine flow import-mirth --in <channel.xml> [--out-dir <dir>] [--lang js|lua]` (`cmd/joy-connect-engine/cli_ops.go`), REST endpoint `POST /api/v1/flows/import-mirth` (`importMirthFlow` in `internal/api/handlers_flows.go` supporting `?dry_run=true`, `?language=js|lua`, and `?mode=upsert`), and TypeScript API client method `importMirthFlow` (`web/packages/core/src/api/client.ts` & generated schema). Translates Mirth source/destination connectors (MLLP/LLP, File/SFTP/SMB, HTTP, DB), metadata columns, transformers/filters/response transformers, and code template libraries into Joy Connect Flow YAML (`apiVersion: joy-connect/v1`) and extracted files while emitting structured `MigrationReport` items (`mapped`, `converted_with_notes`, `manual_action_required`).
   - **Supply-Chain & Acceptance**: Pure Go stdlib `encoding/xml` (zero new modules); verified via `internal/flows/mirthimport/mirthimport_test.go`, `internal/api/handlers_flows_mirth_test.go`, and `TestFlowCLIMirthImport` in `cmd/joy-connect-engine/cli_ops_test.go`.

#### C. High Availability, Ordering & Storage

6. **High Availability (HA) / Multi-Node Clustering (`§16.1.6`) — Implemented (PostgreSQL Only)**
   - **Goal & Rationale**: Removes the v1 single-node limitation (§17 Assumption 1) for active/active HTTP/MLLP ingest and automatic failover of singleton pollers, while also allowing single-node deployments to run on PostgreSQL alongside SQLite.
   - **Design & Touchpoints**: Added `storage.backend = "sqlite" | "postgres"` (`[storage.postgres]` with `dsn`, `max_open_conns`, `max_idle_conns`, `conn_max_lifetime`, `ssl_mode`, `schema`) and `[cluster]` (`enabled`, `lease_ttl`, `renew_interval`, `heartbeat_interval`, `node_ttl`, `event_poll_interval`, `shared_data_dir`, `advertise_url`) in `internal/config/{engine.go, validate.go, redact.go}` (PostgreSQL backend build-tagged `!slim || db_postgres` with `internal/store/sqlite/postgres_driver_stub.go` under `slim && !db_postgres`). Implemented SQL/migration rewriting and PG tx retry in `internal/store/sqlite/{postgres_sql.go, postgres_driver.go, migrations.go, store.go}` (`DialectSQLite` / `DialectPostgres`, `MigrateFSWithOptions`) plus dedicated PostgreSQL append-only audit schema/table locking in `internal/audit/{store.go, migrations_pg/0001_audit.sql}` (`LOCK TABLE audit_events IN EXCLUSIVE MODE`, `goose_db_version_audit`). Implemented `internal/cluster/coordinator.go` backed by `0010_ha_and_content_retention.sql` (`cluster_leases` with monotonic fencing tokens, `cluster_nodes` heartbeats, `cluster_events` cross-node SSE notification bridge), wired into `internal/engine/manager.go` (`m.cluster.RunWithLease` supervising singleton `file` input pollers while MLLP/HTTP remain active/active), `internal/api/{sse.go, handlers_audit.go}` (`SetClusterPublisher`/`PublishLocal`, `GET /api/v1/cluster/status`), and `cmd/joy-connect-engine/commands.go` (`cluster.shared_data_dir` for shared Parquet/blob storage). *(Raft-embedded SQLite is intentionally omitted.)*
   - **Supply-Chain & Acceptance**: Reuses existing `github.com/jackc/pgx/v5/stdlib` and `github.com/pressly/goose/v3` (zero new external modules); verified via `internal/store/sqlite/postgres_test.go` (SQL/migration rewriting and `-tags slim`, with live PG test gated by `JOY_TEST_POSTGRES_DSN`), `internal/cluster/coordinator_test.go`, `internal/api/cluster_test.go`, and `internal/audit`.

7. **Ordering Keys (Per-Entity FIFO Delivery) (`§16.1.7`) — Implemented**
   - **Goal & Rationale**: Clinical HL7 ADT/Order streams require strict per-patient or per-visit ordering (`PID.3` / MRN) while scaling throughput across distinct patients in parallel.
   - **Design & Touchpoints**: Added `ordering_key_expr`, `ordering_key_column`, and `poison_policy` (`pause_key` | `dead_letter_and_continue`) on output node `QueueConfig` in `internal/flows` (`model.go`, `validate.go`, `yaml.go`), backed by SQLite migration `0009_ordering_keys.sql` (`live_node_messages.ordering_key`, `idx_live_node_ordering`, and `live_ordering_paused_keys` table) and `internal/livestore/store.go` (`ClaimReady` head-of-line FIFO filtering + `live_ordering_paused_keys` checks, `RecordOutcome` `pause_key` handling, automatic unblock on `RetryNode` / `ResolveNode`, `ListPausedOrderingKeys`, `ResumeOrderingKey`). Updated `internal/engine/pipeline.go` (`extractOrderingKey` and `claimLimit = 1` per worker on ordered output queues for cross-entity parallelism with `Queue.Threads > 1`).
   - **Supply-Chain & Acceptance**: Pure Go + SQLite (zero new modules); verified via `internal/store/sqlite/migrations_test.go`, `internal/engine/ordering_keys_test.go` (YAML/validation round-trip, concurrent distinct-entity parallelism with strict per-entity FIFO, retry backoff head-of-line preservation, `pause_key` blocking + `ResolveNode` unblock, and `dead_letter_and_continue`).

8. **Native Parquet Bloom Filters (`§16.1.8`)**
   - **Goal & Rationale**: Makes archived `.parquet` files self-describing for external lakehouse/BI readers (DuckDB, Trino, Spark) and reduces SQLite catalog size for high-cardinality columns.
   - **Design & Touchpoints**: Enable Parquet Split Block Bloom Filters (xxHash64) directly inside `.parquet` column chunks (`internal/msglog/parquet.go`) configurable per indexed metadata column (`parquet_bloom: true`, target `ndv` / `fpp`), leveraging native column-chunk pruning while keeping fallback compatibility with v1 SQLite catalog Bloom blobs (`§8.7`).

9. **Inverted / FTS5 Payload Index (Tokenized Search & Ranking) (`§16.1.9`)**
   - **Goal & Rationale**: Trigram Bloom filters (§8.7, §17 R12) cannot accelerate queries on `< 3`-byte tokens (codes, flags, ages) or rank relevance.
   - **Design & Touchpoints**: Add opt-in per-flow tokenized indexing (`search.full_text_index: true`) using SQLite FTS5 or segmented compressed posting lists per flow/day partition for `< 3`-byte tokens, boolean `AND`/`OR`/`NOT` operators, phrase matching, prefix search, and BM25 snippet ranking. Enforce PHI encryption guards (only unencrypted stages indexed; disabled when `encrypt_metadata` forbids plaintext index material) and update `storage purge` / `storage reindex` to remove erased message tokens atomically.

10. **Content-Only Retention (Two-Tier Lifecycle) (`§16.1.10`) — Implemented**
    - **Goal & Rationale**: Hospitals frequently purge raw PHI payloads after 30–90 days while retaining operational metadata, message IDs, statuses, and timestamps for 5–7 years for SLA and audit traceability.
    - **Design & Touchpoints**: Added global `retention.default_content_days` (`internal/config/{engine.go, validate.go}`) and per-flow `storage.content_retention_days` (`internal/flows/{model.go, validate.go, yaml.go}`, validated `< retention_days` when both > 0), backed by migration `0010_ha_and_content_retention.sql` (`parquet_files.content_purged`, `parquet_files.content_purged_at`). Implemented `Compactor.EnforceContentRetention` and `Compactor.EnforceTwoTierRetention` in `internal/msglog/{types.go, catalog.go, compactor.go}` to rewrite expired Parquet files with nilled payload columns (`Payloads[0..6]`) and cleared payload trigram indexes while preserving metadata columns and timeline rows, unlink `message` owners in `internal/blob` (`Compactor.SetBlobStore`) and run `GC`, skip content-purged archives on payload predicates in `internal/search/searcher.go` (`pruneFile`), and accept `content_retention_days` on `POST /api/v1/storage/retention` (`internal/api/handlers_search_ops.go`, wired with `blStore` in `cmd/joy-connect-engine/commands.go`).
    - **Supply-Chain & Acceptance**: Pure Go + SQLite/Parquet (zero new modules); verified via `internal/flows/flows_test.go`, `internal/msglog/content_retention_test.go`, `internal/search/content_retention_search_test.go`, and `internal/api/handlers_search_ops_test.go`.

#### D. Real-Time Streaming, Web Services & Enterprise Auth

11. **WebSocket & Server-Sent Events (SSE) Sources (`§16.1.11`)**
    - **Goal & Rationale**: Consumes continuous event feeds such as FHIR Subscriptions over WebSocket or clinical telemetry/monitor streams without polling.
    - **Design & Touchpoints**: Add `ws-source` and `sse-source` input connectors (`internal/connector/http`) supporting `wss://` and `text/event-stream`, connection profile auth (Bearer/OAuth2/mTLS), exponential-backoff reconnect, WebSocket ping/pong & close handling, durable `Last-Event-ID` resume cursors stored in `internal/livestore`, and bounded backpressure pausing socket reads when downstream queues saturate.

12. **gRPC Streaming (Server, Client & Bidirectional) (`§16.1.12`)**
    - **Goal & Rationale**: Extends M8 unary gRPC to continuous telemetry, bulk clinical record streams, and bidirectional RPC protocols.
    - **Design & Touchpoints**: Extend the in-repo gRPC transport with HTTP/2 stream framing for server-streaming, client-streaming, and bidi-streaming RPCs; bind stream lifecycle, correlation metadata, and HTTP/2 window backpressure to flow message pipelines, plus graceful `GOAWAY`/stream drain during flow stop or `SIGHUP` shutdown.

13. **GraphQL Subscriptions (`§16.1.13`)**
    - **Goal & Rationale**: Enables reactive event ingestion from modern healthcare API gateways supporting GraphQL subscriptions.
    - **Design & Touchpoints**: Extend the M7 GraphQL client connector to speak `graphql-transport-ws` and GraphQL-over-SSE subprotocols (`connection_init` auth, parameterized variables, heartbeat/reconnect/resubscribe), injecting each `next` data frame as an inbound DAG message.

14. **WS-Security XML Signatures / Encryption & MTOM/XOP (`§16.1.14`)**
    - **Goal & Rationale**: Required for cross-enterprise clinical exchange profiles such as IHE XDS.b/XCA, Carequality, Twiin, and Dutch LSP that mandate SOAP message-level security and binary document attachments.
    - **Design & Touchpoints**: Extend the M7 SOAP connector (`internal/connector/webservice`) with Exclusive XML Canonicalization (`exc-c14n`), XML-DSig signing/verification and XML-Enc using `internal/secrets` X.509 certificates, SAML 2.0 Assertion / BinarySecurityToken attachment hooks, and streaming MIME `multipart/related` MTOM/XOP (`<xop:Include>`) parsing directly into/out of `internal/blob` (`attachments.md`).

15. **AWS Signature Version 4 (SigV4) Authentication (`§16.1.15`)**
    - **Goal & Rationale**: Authenticates REST, FHIR, and object-storage traffic to AWS HealthLake, API Gateway, S3, and on-prem MinIO/Ceph clusters without bundling the AWS SDK.
    - **Design & Touchpoints**: Implement pure-Go SigV4 request signing (`crypto/hmac`, `crypto/sha256`, zero external modules) as a first-class auth type in `internal/httpx` (reused by HTTP/FHIR connectors and Lua `http` client), supporting static IAM keys in `internal/secrets` (`secret:...`) as well as IMDSv2/IRSA/STS short-lived credential refresh with `X-Amz-Security-Token`.

16. **Oracle Database Driver & Enterprise DB Auth (Azure AD / Kerberos) (`§16.1.16`)**
    - **Goal & Rationale**: Supports legacy Oracle EHR/RIS databases and passwordless Active Directory / Entra ID authentication policies required in hospital DB environments.
    - **Design & Touchpoints**: Gate a pure-Go Oracle `database/sql` driver behind an explicit opt-in build tag (`//go:build db_oracle`, e.g., `github.com/sijms/go-ora/v2`, excluded from default and `-tags slim` binaries per §2.2/R18). Add `azure_ad_token` (Managed Identity / OAuth2 client-assertion token injection) and `kerberos` (GSSAPI) connection-profile auth modes across SQL Server, PostgreSQL, and Oracle with automatic short-lived token refresh.

#### E. Observability & Advanced Medical Imaging

17. **OpenTelemetry (OTLP Tracing, Metrics & Log Correlation) (`§16.1.17`) — Implemented**
    - **Goal & Rationale**: Integrates Joy Connect pipelines into enterprise distributed APM stacks while strictly protecting clinical privacy.
    - **Design & Touchpoints**: Added opt-in `[telemetry.otel]` config (`enabled`, `protocol: "http" | "grpc"`, `endpoint`, `service_name`, `sample_ratio`, `export_interval`, `headers`, `insecure`, `tls`, `propagate_hl7`) in `internal/config/{engine.go, validate.go, redact.go}` and implemented zero-new-module `internal/telemetry/{tracecontext.go, attributes.go, otlp_proto.go, provider.go}` providing W3C `traceparent`/`tracestate` propagation, trace-ID ratio sampling, strict PHI-free structural attribute allow-list filtering, OTLP/HTTP JSON (`/v1/traces`, `/v1/metrics`), and pure-Go protobuf OTLP/gRPC (`google.golang.org/protobuf/encoding/protowire` + `rawProtoCodec` via `google.golang.org/grpc`) over TLS/mTLS. Added `WithTrace`/`Trace` and automatic `trace_id`/`span_id` injection into `internal/logging/{context.go, redact.go}` (`slog`), `Registry.Snapshot` in `internal/metrics/snapshot.go`, and instrumentation in `internal/api/middleware.go` (`wrapTracing`), `internal/httpx/client.go` (`InjectHTTP`), `internal/engine/{manager.go, pipeline.go}` (`flow.ingest`, `flow.process`, `node.execute`, `connector.send`), and `cmd/joy-connect-engine/commands.go`.
    - **Supply-Chain & Acceptance**: Zero new external modules (reuses existing `google.golang.org/grpc` and `google.golang.org/protobuf/encoding/protowire`); verified via `internal/telemetry/telemetry_test.go` (W3C header propagation, PHI allow-list filtering, `slog` correlation, OTLP/HTTP JSON and OTLP/gRPC protobuf exports) and `internal/metrics/snapshot_test.go`.

18. **DICOM N-Services (Storage Commitment & MPPS) (`§16.1.18`) — Implemented**
    - **Goal & Rationale**: Completes hospital PACS/RIS workflows where modalities must verify durable archival before freeing scanner SSDs (`N-ACTION` / `N-EVENT-REPORT`) and report exam progress/radiation dose (`MPPS`).
    - **Design & Touchpoints**: Extended `internal/dicom` (`pdu.go`, `ul.go`, `dimse.go`, `dimse_n.go`, `conformance.go`) with PS3.7 SCU/SCP Role Selection negotiation (`0x54`, `AssociateWithRoles`), DIMSE-N command encoding/decoding (`CmdNActionRQ`/`RSP`, `CmdNEventReportRQ`/`RSP`, `CmdNCreateRQ`/`RSP`, `CmdNSetRQ`/`RSP`, `RequestedSOPInstanceUID`, `EventTypeID`, `ActionTypeID`), SCU/SCP dispatchers (`NAction`, `NEventReport`, `ReceiveNEventReport`, `NCreate`, `NSet`, `Handlers.OnNAction`/`OnNEventReport`/`OnNCreate`/`OnNSet`), and updated `DefaultConformanceStatement()`, plus `internal/datatype/dicom/dictionary.go` Storage Commitment & MPPS/dose attributes and migration `0011_dicom_n_services.sql` (`dicom_committed_instances`, `dicom_storage_commitments`, `dicom_mpps`):
      - **Storage Commitment Push Model (`1.2.840.10008.1.20.1`)**: Implemented `StorageCommitmentStore` and dual JSON / Explicit VR LE codecs in `internal/connector/dicom/nservices.go`, SCP handling (`SCPConfig.StorageCommitment`, auto-recording C-STORE instances, `CommitVerifier`, `ReverseAEResolver`, same-association or asynchronous reverse-AET `N-EVENT-REPORT-RQ`) in `internal/connector/dicom/scp.go`, and SCU helper `Client.CommitRequest` in `internal/connector/dicom/op.go`.
      - **Modality Performed Procedure Step (`1.2.840.10008.3.1.2.3.3`)**: Implemented `MPPSStore` (`IN PROGRESS` → `COMPLETED` | `DISCONTINUED` state machine with duplicate and terminal-immutability enforcement + `DoseSummary` extraction and `OnMPPSEvent` callback forwarding) in `nservices.go`/`scp.go` and `Client.MPPSCreate` / `Client.MPPSSet` in `op.go`.
      - **Lua, Engine & GUI Catalog**: Added grant-gated `dicom.commit_request` and `dicom.mpps_event` in `internal/connector/dicom/lua_module.go`, `dicom-commit` and `dicom-mpps` flow output destinations in `internal/engine/pipeline.go`, and connector catalog entries in `internal/api/handlers_gui.go`.
    - **Supply-Chain & Acceptance**: Zero new external Go modules; verified via `internal/store/sqlite/migrations_test.go`, `internal/dicom/dimse_n_test.go`, `internal/connector/dicom/nservices_test.go`, `internal/engine/dicom_nservices_test.go`, and build-tagged `test/interop/dicom_nservices_interop_test.go` (`-tags interop`).

---

## 17. Risks and open questions

| # | Item | Mitigation / decision needed |
|---|---|---|
| R1 | gopher-lua is Lua 5.1 and slower than native Lua/LuaJIT | Precompile + pool; benchmark in M1; `ScriptEngine` interface keeps `goja` (JS) as fallback |
| R2 | Sandboxing/timeouts in in-process `gopher-lua` rely on hook/context cancellation | **Mitigated (§16.1.3):** Keep all Go-bound functions bounded; deploy `engine.script_sandbox = "wasm"` (`wazero` linear memory + context preemption) or `"subprocess"` (`script-worker`) for hard sandboxing |
| R3 | ~~`go-smb2` supports NTLM only; no Kerberos~~ **Mitigated (§16.1.2):** Swapped to `github.com/cloudsoda/go-smb2` + `github.com/jcmturner/gokrb5/v8` (SPNEGO/Kerberos AES-256-CTS, fail-closed SPN, no NTLM fallback) | Integration tests against Samba/KDC (`-tags interop`); document server dialect/encryption constraints |
| R4 | SQLite single-writer ceiling at very high rates; WAL growth under long readers | Group commit, bounded reader transactions, WAL checkpoint monitoring; revisit sharding the live store per flow if M3 benchmarks fall short |
| R5 | HL7 real-world messages violate the spec (bad delimiters, missing `MSH` fields, mixed encodings) | Lenient parser with warnings |
| R6 | Terms: "MLP" and "SFT" in the original request are interpreted as **MLLP** and **SFTP** | **Confirm** — if "SFT" means something else (e.g. a vendor protocol), §7.3.4 changes |
| R7 | Scope of "SMB file sharing": assumed client-side access to a remote SMB share (read/write files). Hosting an SMB server is **not** in scope | Confirm |
| R8 | Name/branding and licence (e.g. Apache-2.0 / MPL-2.0) not yet chosen | Decide before first public commit |
| R9 | Lit GUI decisions on router/state/i18n libraries vs. in-repo equivalents | Prototype in M0; default to in-repo to honour §2.2 |
| R10 | **`parquet-go` API details** (dynamic `Group` schema, `SeekToRow`, page indexes, encoding options) and its transitive dependencies must be verified; the snippets in §8.5 are illustrative | Spike in M0/M3 pinned to a specific version; measure transitive module count; keep the Parquet access behind `internal/msglog` interfaces so the library can be swapped |
| R11 | `modernc.org/sqlite` has a sizeable transitive tree (`modernc.org/libc`, …) and is slower than C SQLite | Accept for the no-cgo goal; record in `docs/dependencies.md`; benchmark; the store sits behind interfaces |
| R12 | Payload-only searches on short (< 3 byte), common, or encrypted substrings remain scan-bound (trigram Bloom prunes rare substrings ≥ 3 bytes on unencrypted stages only) | Per-file trigram Bloom (§8.7) + budgets/truncation (§8.8); later FTS5/inverted index option |
| R13 | PHI in metadata columns and Bloom filters (filters leak set membership only probabilistically, but min/max strings and `distinct_est` are plaintext in SQLite) | Optional `encrypt_metadata` (§8.10); disk encryption recommended; avoid storing min/max strings for sensitive fields (`sensitive: true` flag disables them) |
| R14 | Immutable history conflicts with erasure obligations | Tombstones + forced compaction purge (§8.9), audited; documented retention policy |
| R15 | Many tiny files on busy flows | Flush thresholds + compaction; metrics for file count; alert on catalog growth |
| R16 | ~~No flow-to-flow connector~~ **Closed:** specified in `docs/spec/connector-flow.md` (durable hand-off, exactly-once ingest via idempotency keys, loop protection, authorization via `accept_from`) | Implement in M7; keep the shared simulation harness covering multi-flow crash cases |
| R17 | Script-accessible external systems (`db`, `http`, `file`, `mail`, `dicom`, `fhir`) widen the blast radius of a script; in-process `gopher-lua` has no per-VM heap limit (`script.md` §1) | **Mitigated (§16.1.3):** Grants + least-privilege profiles + hot-path limits (`luastd.md` §2); review gates for libraries; `engine.script_sandbox = "wasm"` (`wazero` linear-memory limit, zero ambient authority) & `"subprocess"` implemented |
| R18 | Database drivers add third-party code to a healthcare engine (SQL Server, PostgreSQL, MySQL, Oracle) | Build-tag extension budget (`luastd.md` §2.5), per-driver dependency records, `joy-connect-slim` variant; **decision needed**: which drivers are in the default build |
| R19 | In-repo gRPC, SOAP/WSDL subset, FHIR element tables and the DICOM UL/DIMSE/codec are substantial engineering and interoperability risks | Spikes (`connector-webservice.md` §14, `connector-fhir.md` §16, `connector-dicom.md` §15) with explicit build-vs-adopt decisions; interop suites against HAPI, Orthanc, dcmtk, dcm4che; staged phases (phase-2 items can slip without blocking GA) |
| R20 | Licensing/attribution of embedded standard data (DICOM dictionary/UID tables, FHIR definitions) | Record terms in `docs/dependencies.md` before first release (`connector-dicom.md` §13, `connector-fhir.md` §13) |

### Assumptions

1. Single-node deployment is sufficient for v1.
2. Flows are authored in the GUI; YAML import/export is primarily for versioning and promotion between environments.
3. HL7 content passes through unvalidated unless the user's script enforces rules.
4. Operators accept at-least-once delivery semantics.
5. Search latency of a few seconds for payload-only queries over large ranges is acceptable if progress is streamed.

---

## 18. Implementation guidance (AI-assisted development)

The project is expected to be built largely with LLM assistance. To keep that reliable:

1. **Do not translate Mirth's Java line by line.** Its engine (Donkey) is tied to Java classloaders, thread pools and JDBC row locking. Instead, treat **behaviour** as the specification: MLLP framing (`0x0B` start block; `0x1C 0x0D` end block), the message lifecycle stages (Raw → ProcessedRaw → Transformed → Encoded → Sent → Response), statuses, queue/retry semantics, and the flow export JSON/XML schema (for a later importer) — each written down in short Markdown spec files under `docs/spec/` (one per package) before code is generated.
2. **One package per prompt**, with the interface (§4, §6, §8) and its tests written first. Generated code must pass the package's golden/property tests before integration.
3. **Keep generated code boring**: stdlib-first, explicit error handling, no reflection-heavy frameworks, small interfaces at package boundaries (`Store`, `MessageLog`, `Catalog`, `FS`, `ScriptEngine`, `Connector`).
4. **Ask before hand-rolling & gate every dependency** (§2.2): before implementing non-trivial functionality from scratch, the AI agent must check whether a solid, reputable Go module with a small dependency tree exists (e.g., `github.com/suyashkumar/dicom` for DICOM image/metadata extraction) and **ask the user** whether to adopt it or build in-repo. An LLM must never add modules silently; CI fails on `go.mod`/`go.sum` drift without an accompanying `docs/dependencies.md` entry.
5. **Oracle tests over trust**: the search equivalence oracle (§15), HL7 round-trip corpus and crash-injection suite are the acceptance criteria for generated storage and parsing code.
6. **Verify library APIs against pinned versions** (notably `parquet-go`, §17 R10) with small compiled spikes before building on remembered or generated API names.
