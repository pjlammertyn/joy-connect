<!-- SPDX-License-Identifier: MPL-2.0 -->

# Flows, Engine & Cross-Flow Links

This guide covers Joy Connect's Flow DAG model, message lifecycle, state machines, delivery guarantees, in-memory statistics, cross-flow links (`flow-reader` / `flow-writer`), and GitOps Flow YAML format.

For system topology and package layout, see [architecture.md](architecture.md). For connector types and data types, see [connectors-and-datatypes.md](connectors-and-datatypes.md). For Lua/JS scripting and grants, see [scripting-and-libraries.md](scripting-and-libraries.md).

---

## 1. Flow DAG Model & Connector Kinds

A **Flow** models a healthcare integration domain (for example *ADT Flow*, *Lab Flow*, *Billing Flow*) and is the unit of deployment, versioning, storage, metadata schema, retention, encryption, grants, and RBAC:

- **Identity & metadata:** `id` (ULID/UUID), `name`, `description`, `enabled`, `revision`, `tags`, `groups`, and `initial_state` (`started` | `stopped`).
- **Graph (`nodes` and `edges`):** a directed acyclic graph (DAG) of connectors. One Flow may hold multiple disconnected subgraphs (for example, a live MLLP ingest graph alongside an SFTP reconciliation graph).
- **Flow-level scripts:** `on_deploy`, `on_undeploy`, optional `preprocess` / `postprocess`.
- **Storage settings:** content stages retained in the message log, `payload_trigram_stages`, retention, and encryption (see [storage-and-search.md](storage-and-search.md)).
- **Metadata columns:** typed, searchable per-flow columns (see §4).

### 1.1 Three Connector Kinds

| Kind | Degree | Execution | Examples |
| --- | --- | --- | --- |
| `input` | in-degree = 0 (1..N per flow) | Receives external or cross-flow messages; owns `inbound_type`, `inbound_properties`, `ack_policy`, `response_from`, and backpressure gate | `mllp`, `file`, `db-reader`, `http-listener`, `soap-listener`, `fhir-listener`, `fhir-bulk`, `dicom-scp`, `script-source`, `flow-reader` |
| `internal` | in-degree ≥ 1, out-degree ≥ 1 (0..N per flow) | Runs **inline** during DAG traversal | `hl7-to-xml`, `hl7-to-fhir`, `dicom-deidentify`, `script` |
| `output` | in-degree ≥ 1, out-degree = 0 (0..N per flow) | Delivers messages via a durable queue (or inline per queue mode) with retry/backoff and worker pool; owns `outbound_type`, `outbound_properties`, `template`, `response_transformer` | `mllp-sender`, `file`, `db-writer`, `document-writer`, `http-sender`, `soap-sender`, `smtp-sender`, `fhir-sender`, `dicom-sender`, `dicom-worklist`, `dicom-commit`, `dicom-mpps`, `dicomweb-sender`, `script-dest`, `flow-writer` |

### 1.2 Directed Edges (Arrows)

Directed edges connect nodes and own per-route logic so fan-out branches do not collide on shared target scripts:

- Ordered `filters` and `transformers` steps (`EdgeScriptStep`: optional `id`, `name`, `enabled`, `language`, `script`, `source_hash`, and `operator` `AND` | `OR` on filter steps). Filters evaluate left-to-right with boolean short-circuiting; transformers chain documents sequentially.
- Backwards-compatible single `filter` and `transformer` scripts (and fallback to legacy node-level scripts when an edge defines none).
- Optional routing metadata: `name`, `description`, `priority` (ascending fan-out dispatch order; `0` keeps declaration order), `wait_for_previous` (wait for preceding sibling destination), and `error_action` (`continue` default | `fail_message`).

### 1.3 Graph Invariants

Enforced on save and deploy:

1. **Acyclic:** cycles are rejected with the cycle path.
2. **Valid edge directions:** `input` has no incoming edges; `output` has no outgoing edges; `internal` sits between `input` and `output` (or other `internal` nodes).
3. **No same-input diamond:** distinct `input` nodes may converge into a shared `internal` or `output` node, but a single `input` node's reachable subgraph must be a **tree** (at most one path from any `input` node to any downstream node). This guarantees `(message_id, node_id)` is unique per message.

---

## 2. Flow Lifecycle & Persisted State

States: `UNDEPLOYED → DEPLOYING → STARTED ⇄ PAUSED ⇄ STOPPED → UNDEPLOYED`, plus `ERROR`.

- **`initial_state`:** `started` (default for running channels) or `stopped`.
- **Persisted deployment across restarts:** deployed flows remain deployed when `joy-connect-engine` restarts. Flows with `initial_state: started` auto-start on engine startup; flows with `initial_state: stopped` remain deployed in `STOPPED` state until started.
- **Undeployed flows** are hidden in `joy-connect-viewer` (`GET /api/v1/flows?deployed=true`).
- **Pause/resume destination queues:** stops workers from claiming new items while in-flight sends complete; queue pause state is persisted in `flow_runtime_state`.
- **Graceful stop/drain:** inputs stop accepting new messages, in-flight DAG executions finish, output workers drain or release leases cleanly, and live stats are flushed asynchronously.

---

## 3. Message Lifecycle, Content Stages & Statuses

Content stages mirror Mirth Connect: **Raw → ProcessedRaw → Transformed → Encoded → Sent → Response (→ ResponseTransformed)**.

```text
1. Input receives bytes  -> RAW stored durably in live store (T1, before ACK per policy)
2. Preprocessor (opt.)   -> PROCESSED_RAW
3. Parse using input inbound_type (HL7 / JSON / XML / FHIR / DICOM / raw)
4. Input filter          -- false --> status FILTERED (ACK still returned per policy)
5. Input transformer     -> TRANSFORMED (input node)
6. Inline DAG traversal (topological order along enabled edges):
   - Internal nodes: filter -> transform/convert (FILTERED stops only this branch)
   - Output nodes (prepared atomically in T2):
       filter -> transformer + template -> TRANSFORMED, ENCODED
       enqueue into output queue (or send inline when queue mode = never / queue_on_failure)
7. Output worker sends   -> SENT, RESPONSE, RESPONSE_TRANSFORMED
8. Postprocessor script
9. Input ACK / response returned to sender
10. When all node rows are flush-eligible, message is archived to Parquet
```

### 3.1 Input ACK Policies

| Policy | Behaviour |
| --- | --- |
| `ON_RECEIPT_STORED` | Default. ACK `AA` once RAW is durably stored in T1 (fastest and safest for upstream senders). |
| `AFTER_INLINE_PROCESSING` | ACK after input + reachable `internal` nodes and output encodings commit in T2; `AE` on parse/script error. |
| `AFTER_ALL_OUTPUTS` | Wait for all synchronous `output` attempts reachable from the input. `response_from` (`none` \| `<destination name>` \| `auto`) can return a downstream HL7 ACK with `MSA-2` rewritten to the original `MSH-10` and a fresh `MSH-10`. |

Outcome aggregation for `AFTER_ALL_DESTINATIONS` / `AFTER_ALL_OUTPUTS`:
- Source `FILTERED` → `AA` (intentional drop is not an error).
- Source `ERROR` → `AE` (or `AR` for parse errors when `nak_on_error=AR`).
- Every inline attempt `SENT`, or retryably failed and queued with `ack_on_queued: AA` → `AA`.
- Non-retryable inline `ERROR`, queued destination with `ack_on_queued: AE`, or processing timeout → `AE`.

### 3.2 Message & Node Statuses

Statuses: `RECEIVED`, `FILTERED`, `TRANSFORMED`, `SENT`, `QUEUED`, `ERROR`, `PENDING`.

A message's overall status is derived from its node rows: `ERROR` if any node row is `ERROR`; `QUEUED` / `PENDING` if any is still in flight; otherwise `SENT` / `FILTERED`.

---

## 4. Script-Visible Maps & Metadata Columns

### 4.1 Maps

| Map | Lifetime | Access |
| --- | --- | --- |
| `ctx.sourceMap` | One message; set by `input` connector (remote IP, filename, port, cross-flow origin) | read |
| `ctx.flowMap` | One message; shared across all nodes visited by the message | read/write |
| `ctx.nodeMap` (`ctx.connectorMap`) | One node message | read/write |
| `ctx.responseMap` | One message; output responses keyed by `output` node name (available to response transformers and postprocessor) | read/write |
| `globalFlowMap` | Per flow, until undeploy | read/write (thread-safe) |
| `globalMap` | Engine lifetime (memory only; disabled by default unless `engine.allow_global_map = true`) | read/write (thread-safe) |
| `configMap` | Persisted key/value configuration | read |

Per-message maps are stored as JSON (`maps_json`) when the flow's storage preset retains maps.

### 4.2 Metadata Columns

Metadata columns (`string`, `int`, `double`, `bool`, `timestamp`) with `indexed`, `case_insensitive`, and `sensitive` flags drive fast search and Bloom-filter pruning (see [storage-and-search.md](storage-and-search.md)). Names are `lower_snake_case`, cannot collide with fixed envelope columns, and default to a cap of 64 per flow.

- **Schema lives on the Flow** (`flow_schema_fields` → Parquet columns + Bloom filters) so all subgraphs share one searchable schema.
- **Extraction rules (`metadata_extract`) live on each `input` connector** (`column → [fallback paths]`). Adding an `hl7v2` or `dicom` input pre-fills from built-in presets when `auto_metadata: true` (default). Flow validation rejects conflicting types across inputs writing to the same column name.
- **Built-in presets:**
  - **HL7 v2:** `patient_id` (`PID.3.1`, `PID.2.1`; `sensitive: true`), `visit_id` (`PV1.19.1`), `sending_application` (`MSH.3.1`), `sending_facility` (`MSH.4.1`), `receiving_application` (`MSH.5.1`), `receiving_facility` (`MSH.6.1`). (`message_type` from `MSH.9` is a fixed envelope column.)
  - **DICOM:** `patient_id` (`(0010,0020)`; `sensitive: true`), `accession_number` (`(0008,0050)`), `study_instance_uid` (`(0020,000D)`), `series_instance_uid` (`(0020,000E)`), `sop_instance_uid` (`(0008,0018)`), `sop_class_uid` (`(0008,0016)`), `modality` (`(0008,0060)`), `study_id` (`(0020,0010)`), `calling_ae`, `called_ae`.
- Extraction runs right after parsing (before filters/transformers). Scripts can override values via `ctx.metadata:set(...)`. Metadata propagates down the DAG and obeys `sensitive` / `encrypt_metadata` PHI rules.

---

## 5. Ordering, Concurrency, Queues & Operator Actions

- **At-least-once delivery** to `output` connectors; every message carries a stable `messageId` and `nodeId`.
- **Input concurrency:** configurable `max_concurrent` (default `1` for MLLP-per-connection ordering and file readers). Backpressure propagates via bounded channels.
- **Internal nodes:** run inline on the triggering input's processor worker (no extra queue hop; preserves order and atomic T2).
- **Per-output durable queues:** `threads = 1` preserves receive order; `threads > 1` sacrifices strict ordering for throughput. Queue modes control inline vs queued dispatch (`queue_always`, `queue_on_failure`, `never`).
- **Inline synchronous attempts:** destinations with `queue_on_failure` / `never` send sequentially in declared order during step 7. Because destination transformers run before step 7, `ctx.responseMap` is visible to **response transformers and the postprocessor** (not to sibling destination transformers).
- **Write-ahead durability:** state transitions commit to the live store before being acted on so crash recovery resumes cleanly on restart.

### 5.1 Operator Actions

All actions are idempotent and audited:

| Action | Behaviour |
| --- | --- |
| Pause / resume destination queue | Stops workers from claiming; in-flight sends finish; state persists in `flow_runtime_state`. |
| Retry now (queue or item) | Sets `next_attempt_at = now` for `READY` items; resets `ERROR` item to `QUEUED/READY`, `send_attempts = 0`, `resolved = 0`. |
| Resend | Creates a new message (`original_message_id`) with stored `ENCODED` content sent only to the selected destination. |
| Reprocess | Runs a new message from `RAW` (or `PROCESSED_RAW`) through the **current** deployed revision (optionally filtered to named destinations). |
| Resolve | Sets `resolved = 1` on an `ERROR` row so it becomes flush-eligible for archival. |
| Remove from queue | Marks `ERROR`, `resolved = 1`, `error_text = "removed by operator <user>"`. |
| Tombstone (erase) | Writes a `msglog` tombstone and deletes any live rows in the same unit. |

---

## 6. In-Memory Statistics

Flow counters (`received`, `filtered`, `transformed`, `sent`, `errored`, `queued`) are maintained **strictly in memory** inside `livestore.Store` (protected by `RWMutex`), never queried from SQLite or Parquet on status endpoints or SSE pushes:

- **Live stats (`stats`):** reset on every deploy.
- **Lifetime stats (`lifetime_stats`):** seeded once from `flow_stats` on startup, preserved across deploys and restarts, and flushed asynchronously on a 10s housekeeping ticker and on stop/undeploy/shutdown.
- **Throughput ring buffer (`history`):** rolling 60-second per-second history for dashboard charts (omitted from `flow.status` SSE frames to keep pushes compact).
- **Non-blocking health checks:** `mllp.Sender.Health()` reads a dedicated `healthMu`-protected snapshot so status calls and SSE broadcasts never block on in-flight `Send()` I/O.

---

## 7. Cross-Flow Links (`flow-reader` / `flow-writer`)

Flows connect directly without opening network sockets via `flow-reader` (`input`) and `flow-writer` (`output`), and through the Workspace Map UI (`POST /api/v1/flow-links`).

### 7.1 `flow-reader` Properties

| Property | Default | Notes |
| --- | --- | --- |
| `accept_from` | `[]` | **Required.** Flow names/ids (or `tag:<name>`) allowed to send here. Empty rejects writers (only Lua `lua:<flow>` if listed). `*` requires admin + `i_understand`. |
| `data_type` | flow inbound type | Writers must deliver this type. |
| `ack_policy` | `AFTER_SOURCE_PROCESSING` | Used when a writer sets `ack_mode: processed`; for `stored`, behaves as `ON_RECEIPT_STORED`. |
| `response_from` | `none` | `none`, destination name, or `auto` — returned to `processed` writers. |
| `max_hops` | `8` | Rejects messages with `hop_count >= max_hops` (`ErrLoop`). |
| `queue_capacity` | engine default | Target flow's ingest gate applies normally. |
| `propagate_in` | `maps, metadata, blobs` | Restricts which parent context parts are accepted. |

### 7.2 `flow-writer` Properties

| Property | Default | Notes |
| --- | --- | --- |
| `target` | — | Target flow name (resolved to ID in `flow_links` so renames remain safe). |
| `content` | `encoded` | `encoded`, `raw`, `source_transformed`, or `template`. |
| `ack_mode` | `stored` | `stored` completes on target T1 commit; `processed` waits for processing outcome. |
| `processed_timeout` | `30s` | Timeout triggers retryable error (target keeps running; retry deduplicates). |
| `on_target_unavailable` | `retry` | `retry` (queue until target runs) or `error` (non-retryable). |
| `data_type_check` | `error` | Deploy-time check of writer outbound vs reader inbound type: `error`, `warn`, `off`. |
| `propagate` | `maps, metadata, blobs` | Blobs are linked without copying when same key policy applies; `flowMap` arrives as read-only `sourceMap.parent_flow_map` (≤ 64 KiB JSON); metadata arrives as `sourceMap.parent_metadata` (not auto-filled into target columns). |
| `copy_source_map` | `[]` | Keys passed as `sourceMap.parent_source`. |
| `idempotency_key` | `<flow_id>:<message_id>:<connector_id>` | Stable across retries; templates supported (e.g. `${metadata.order_id}`). |
| `threads` | `1` | Queue workers (ordering preserved only at `1`). |

### 7.3 Exactly-Once Handoff, Loops & Authorization

- **Lazy handle lookup & idempotency:** writers resolve the target's current `FlowHandle` at send time. Target T1 inserts the idempotency key in `ingest_keys` (30-day default retention); retries after a crash return `ErrDuplicate` and record `SENT` without creating duplicates.
- **Correlation:** `correlation_id` (ULID) is created at the first hop and propagated across all hops (`GET /api/v1/flows/{id}/messages/{mid}/related`).
- **Loop protection:** deploy-time static cycle detection checks `flow_links` (self-links count as cycles) unless `allow_cycles: true` (admin only; `max_hops` still applies).
- **Two-sided authorization:** creating a link requires `flow:write` on **both** the source and target flows (neither side can unilaterally push into a flow it does not control). Both flows enforce their own storage, retention, encryption, and RBAC rules.
- **Lua access:** scripts in `script-reader` / `script-writer` or destination scripts can call `flow.send(target, payload[, opts])` and `flow.call(target, payload[, opts])` with `flow` grants (`send|call`) when `accept_from` lists `lua:<this flow>`.

---

## 8. GitOps Flow YAML Format

Flows import/export as YAML via the API or `joy-connect-engine flow import|export|list`:

```yaml
apiVersion: joy-connect/v1
kind: Flow
metadata:
  name: adt-flow
  tags: [adt, prod]
spec:
  initial_state: started
  storage:
    preset: production
    retention_days: 30
    payload_trigram_stages: [raw]
    metadata_columns:
      - { name: patient_mrn, type: string, indexed: true }
      - { name: ward,        type: string, indexed: true, case_insensitive: true }
      - { name: order_id,    type: string, indexed: true }
  grants:
    - { profile: hisdb, modes: [read] }
  nodes:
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

  edges:
    - { from: adt-mllp-in, to: to-ehr,       name: EHR,     priority: 1, enabled: true }
    - { from: adt-mllp-in, to: hl7-to-xml,   name: Archive, priority: 2, wait_for_previous: true, error_action: continue, enabled: true }
    - { from: hl7-to-xml,  to: archive-sftp, enabled: true }
```

- Each node supports optional `inbound_properties` / `outbound_properties` JSON objects (exposed via `GET /api/v1/datatypes`).
- `file://` script references resolve strictly inside the directory containing the flow YAML; the engine stores resolved script text and its `"sha256:"` source hash.
- Changing `metadata_columns` on import follows the same schema-evolution rules as the GUI (incompatible type changes are rejected).
