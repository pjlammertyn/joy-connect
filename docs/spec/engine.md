# Package spec: `internal/engine` (with `internal/message` and the live-store parts of `internal/store/sqlite`)

Parent: `SPEC.md` §3 (pipeline), §3.2 (ACK policy), §3.5 (ordering), §3.7 (delivery), §8.2–8.3, §8.11–8.12 (SQLite, live store, queues, recovery).
Siblings: `mllp.md`, `file.md` (connectors), `script.md` (scripts), `hl7v2.md`, `msglog.md` (archive/flush).
Status: Draft v0.1. Behavioural contract; the deterministic-simulation suite (§15.1) is the main acceptance criterion.

---

## 1. Scope and guarantees

In scope: flow lifecycle (deploy/start/stop/pause/undeploy), the message pipeline from `Dispatch` to final status, the transactional protocol with the live store, destination queues/retry/leases, ACK-policy synchronization, backpressure, statistics, operator actions, startup recovery, shutdown draining.

Out of scope: connector wire protocols, script internals, Parquet archival (the engine only declares messages *flush-eligible*; `msglog` flushes them), REST handlers.

Guarantees (each is tested in §15):

| # | Guarantee |
|---|---|
| G1 | **Durability before ACK:** with `ON_RECEIPT_STORED`, a message is acknowledged only after its RAW content and connector-0 row are committed (per `durability`, SPEC §8.2). |
| G2 | **No loss:** every committed message eventually reaches a terminal state (`SENT`/`FILTERED`/`ERROR`) or remains recoverable, across crashes at any point. |
| G3 | **At-least-once delivery** to destinations; never delivered before the transformed/encoded content is committed. |
| G4 | **Exactly-once ingest** when an idempotency key is supplied (`file.md` §5.6): duplicates create no message. |
| G5 | **Atomic fan-out:** the source's result and **all** destination rows are created in one transaction; recovery never sees a half-routed message. |
| G6 | **Ordering:** with source `max_concurrent = 1` and destination `threads = 1`, destination delivery order equals ingest order per flow (including across restarts). With more threads, no ordering is promised (SPEC §3.5). |
| G7 | **Bounded memory:** in-memory queues and buffers are bounded; overload becomes backpressure on sources, never unbounded growth. |
| G8 | **Isolation:** a failing/slow flow (scripts, destination, DB share) cannot stop other flows, except through the global resource limits in §11. |
| G9 | **State machine legality:** only transitions in §6.1 are possible; violations are rejected (and fail tests). |

---

## 2. Components

```
engine.Engine                      (process-wide)
 ├─ DeployManager                  flow definitions -> runtimes (+ revisions)
 ├─ Scheduler                      timers, cron (poll schedules, retention triggers); injectable Clock
 ├─ Writer                         SQLite single-writer goroutine with group commit and per-flow fairness (§11.2)
 ├─ Stats                          per-flow counters (in-memory + persisted via the writer)
 └─ FlowRuntime (one per deployed Flow; may hold 1..N disconnected subgraphs)
     ├─ Graph         (validated DAG: topological execution plan per input node; acyclic, no same-input diamond)
     ├─ Inputs        []InputRuntime { node_id, connector.InputConnector, Dispatcher, IngestGate }
     ├─ Internals     map[node_id]InternalRuntime { connector.InternalConnector, filter, transformer, template }
     ├─ Processor     (worker pool per input: preprocess, parse, inline DAG traversal from input -> internals -> output prep)
     ├─ Outputs       map[node_id]OutputRuntime { connector.OutputConnector, queue, workers(threads), lease mgr }
     ├─ Completion    (per-message completion notifier: ACK policy waiters, post-processing, file completions)
     └─ ScriptPools   (script.Pool per node script)
```

Everything that mutates durable state goes through the **Writer** as a *unit of work*:

```go
type Tx func(tx *sql.Tx) error          // executed inside the writer's transaction
type Unit struct{ Flow string; Prio Prio; Fn Tx; Done chan error }
func (w *Writer) Submit(ctx context.Context, u Unit) error // blocks until committed (or fails)
```

The writer groups units from the same flush window into one SQLite transaction (≤ 2 ms or ≤ 256 units); if a unit's `Fn` fails, **only that unit is rolled back** (savepoints) and the rest of the group commits. Units never block on anything external while executing (no network, no scripts).

---

## 3. Flow lifecycle

### 3.1 States and transitions

| From | Operation | To | Notes |
|---|---|---|---|
| `UNDEPLOYED` | deploy | `DEPLOYING` → `STOPPED` or `STARTED` | Validate, compile scripts, create runtime, run `on_deploy`, persist deployment revision in `flow_deployments`, recover (§12); auto-starts when `initial_state` is `started` (default), stays `STOPPED` when `stopped` |
| `STOPPED` | start | `STARTED` | start destinations' workers first, then the source |
| `STARTED` | pause | `PAUSED` | source stops accepting (listener closed / polling stopped); processing and queues **continue** until drained |
| `PAUSED` | resume | `STARTED` | |
| `STARTED`/`PAUSED` | stop | `STOPPED` | graceful drain (§3.3) |
| `STOPPED` | undeploy | `UNDEPLOYED` | `on_undeploy`, close pools; queued messages remain in the live store |
| any | fatal error | `ERROR` | e.g., source cannot bind port, script pool broken; only `stop`/`undeploy` valid; auto-restart policy §3.4 |
| `STARTED` | redeploy (new revision) | `STOPPED` → `STARTED` | `redeploy` = stop + deploy + start, preserving queues |

Operations are serialized per flow (a mutex + operation queue); a new operation while one is in progress waits or fails with `ErrBusy` (API returns 409) — configurable `operation_timeout` 60 s.

### 3.2 Deploy steps (in order; failure aborts and rolls back to the previous state)

1. Load flow definition (revision *R*); snapshot `configMap`, lookup tables, code libraries via `publishedLibraries` (merging embedded `std.*` packs, legacy `livestore` published libraries, and published `library_versions` where newest version wins — **consistent snapshot used by this deployment**, also reused by `DryRunScript`, `StartDebugSession`, and `StartLibraryDebugSession`; later GUI edits apply to the next deploy, except lookup hot-swap per `script.md` §10.9).
2. Validate connectors (`Validate`), multi-step ordered edge `filters` / `transformers` / `response_transformers` (each arrow executes its own ordered pipeline and logs per-branch outcomes), outbound templates (`${message.toString()}` with no legacy `${message.encoded}` alias), and metadata schema (`flow_schema_fields` ↔ declared columns, `msglog.md` §3.3).
3. Compile all scripts (`script.Compile`); any syntax error → deploy fails with the list of errors.
4. Create script pools, connectors, queues; allocate the message-ID counter (§4).
5. Run `on_deploy`; error → deploy fails (pools closed).
6. Recovery (§12) is performed here so queues are ready before the source starts.
7. Persist `(flow_id, revision, deployed_at_ns)` in `flow_deployments` so engine restarts restore the deployed revision (un-deployed draft revisions are not promoted; only `UndeployFlow` or flow deletion removes the row).
8. State → `STARTED` when `initial_state` is `started` (default) or `STOPPED` when `initial_state` is `stopped` (undeployed flows remain hidden from Viewer via `GET /flows?deployed=true`).

### 3.3 Graceful stop / drain

```
stop(ctx, mode):
  mode = "drain" (default) | "force"
  1. Stop source (no new Dispatch); wait for in-flight Dispatch calls to return (bounded by stop_grace, default 30 s).
  2. drain: let Processor finish messages already stored (bounded by processing_grace 30 s);
     destinations: stop picking new items from queues; wait for in-flight sends (≤ send_grace 30 s, then cancel contexts).
  3. force: cancel all contexts immediately.
  4. Items not finished stay in the live store (READY / lease released) — recovery picks them up at next start.
  5. Close connectors, pools.
```

Nothing is lost by `force`; at worst an in-flight send is repeated after restart (G3).

### 3.4 Auto-restart

If a source fails at runtime (e.g., listener closed unexpectedly), the runtime goes `ERROR` and retries `start` with backoff `5 s → 5 min` (`auto_restart: true` default); alert `flow_error` after 3 failed attempts. Script-level errors never put a flow into `ERROR` (they ERROR the *message*).

### 3.5 Redeploy semantics for queued messages

Queued destination items store **ENCODED** content and the destination's `connector_id`/`name` (stable ids across revisions: a destination keeps its id as long as its `name` is unchanged). After redeploy:

- Destination still exists: queued items continue with the **new** connector properties (e.g., changed host), but their content is not re-transformed.
- Destination renamed (new id) or removed: its queued items cannot be delivered → they are marked `ERROR` with `error_text = "destination removed or renamed in revision R"`; visible and `resolved`-able; reprocess creates new messages through the new configuration.

---

## 4. Identifiers, clocks

- `message_id`: per-flow monotonically increasing `INT64`, allocated in blocks (default 1,000) from `flow_counters(flow_id, next_id)` — one writer unit reserves a block; the runtime hands out IDs from memory. A crash can leave gaps (documented), never reuse. IDs encode **ingest order** (used for G6).
- `connector_id`: 0 = source; destinations 1..N, stable per destination name (§3.5).
- Timestamps: `ts_ns` (received) = wall clock at `Dispatch` entry, **forced monotonic non-decreasing per flow** (if the wall clock steps back, the previous value is reused + 1 ns). `Clock` is an interface (`Now()`, `Timer`, `Ticker`) injected everywhere; tests use a fake clock.
- `server_id` from config, stored per message.

---

## 5. Ingest: `Dispatch`

```go
type InboundMessage struct {
    Raw            []byte
    SourceMap      map[string]any
    IdempotencyKey []byte      // optional (files)
    Charset        string
    Reply          ReplyMode   // what the connector can use: ACKBytes | None
    Blobs          []blob.Ref  // attachments created by the connector (attachments.md); linked in T1
}
type Response struct { Payload []byte; Code string /* AA/AE/AR etc., for metrics */ }
var ErrDuplicate, ErrBusy, ErrStopping error

func (d *dispatcher) Dispatch(ctx context.Context, in InboundMessage) (Response, error)
```

### 5.1 Admission and backpressure

1. If the flow is not accepting (`PAUSED`/`STOPPED`/stopping) → `ErrStopping`.
2. **IngestGate:** acquire one token (capacity `source.queue_capacity`, default 1,000 messages, also bounded by `source.queue_bytes`, default 256 MiB). Blocks until a token is free or `ctx` is cancelled (→ connector-level behaviour: MLLP stops reading; file poller waits). The token is released when source processing for that message completes (§6) or when it is abandoned.
3. `max_message_size` already enforced by the connector; the engine rejects `len(Raw) > flow.max_message_size` with `ErrTooLarge` (connector answers NAK).

### 5.2 Transaction T1 (store RAW)

One writer unit:

```
allocate message_id (from the in-memory block)
INSERT live_messages(flow_id, message_id, received_ts_ns, server_id, state='RECEIVED')
INSERT live_connector_messages(connector_id=0, status='RECEIVED', ...)
INSERT live_content(stage='RAW', content=in.Raw, data_type=inbound_type)   // plus charset in maps
INSERT live_maps(connector_id=0, sourceMap JSON)
IF idempotency key: INSERT file_seen(...) — duplicate key -> abort unit with ErrDuplicate
UPDATE flow_stats SET received = received + 1
```

On `ErrDuplicate` the gate token is released and the connector is told (`file.md` §5.6). T1 commit satisfies G1: with `ON_RECEIPT_STORED` the dispatcher now builds the ACK (via `hl7v2.BuildACK`, `mllp.md` §4.3) and returns while processing continues asynchronously.

### 5.3 Handing off to processing

After T1 the message ID is pushed to the Processor's in-memory queue (bounded by the gate). Delivery order into the queue = commit order of T1 per source thread; with `max_concurrent=1` for the source and a single Processor worker the processing order equals ingest order (G6). The Processor may also pull from the DB (after recovery or if the memory queue was bypassed) in ascending `message_id` order.

### 5.4 ACK waiting (policies)

The dispatcher registers a **completion waiter** for the message before returning from T1 when the policy needs one:

| `ack_policy` | Dispatch returns when |
|---|---|
| `ON_RECEIPT_STORED` | right after T1 (no waiter) |
| `AFTER_SOURCE_PROCESSING` | source processing outcome is known: `OK` (source filter/transformer done, routed or filtered) → `AA`; script/parse error → `AE` |
| `AFTER_ALL_DESTINATIONS` | source processing outcome **and** the outcome of every *synchronous attempt* is known (§9) |

`ack_timeout` (default 30 s): if the waiter has not completed, Dispatch answers `AE` ("processing timeout"); processing continues; the later outcome only updates stats. A cancelled `ctx` (connection closed) removes the waiter; processing continues regardless.

`Reply` content: for `AFTER_ALL_DESTINATIONS` with `response_from` set (§9.3) the answer may be a destination's response.

---

### 5.5 Atomic batch ingest (`DispatchBatch`)

```go
type Checkpoint struct { Key string; StateJSON []byte; ExpectVersion int64 }   // connector_state(flow_id, connector, state_json, version)
func (d *dispatcher) DispatchBatch(ctx context.Context, items []InboundMessage, cp *Checkpoint) ([]DispatchResult, error)
```

One writer unit **T1-batch** stores all items exactly as T1 (RAW, connector-0 rows, blob links, `ingest_keys`) **and** advances the checkpoint with optimistic concurrency (`ExpectVersion` mismatch → `ErrCheckpointConflict`, nothing stored). Items whose idempotency key already exists are skipped (`DispatchResult.Duplicate=true`) without failing the batch. Gate tokens are acquired for the whole batch before the unit (blocking = back-pressure); `ack_policy` does not apply (no remote sender). `ingest_keys(flow_id, key, seen_at)` generalizes `file_seen` (the file connector keeps its own key derivation; retention default 30 days). Used by the script connector, HTTP/FHIR pollers, FHIR bundle splitting and bulk export (`connector-script.md` §3.3).

## 6. Flow DAG processing (Processor)

Each `input` connector owns a pool of `input.processing_threads` workers (default 1; >1 breaks ordering, documented) that takes message IDs. Disconnected subgraphs inside the same Flow run independently on their respective input worker pools.

### 6.1 Node-message state machine (authoritative)

```mermaid
flowchart LR
  subgraph Input["Input connector (node_seq = 0)"]
    I_REC["RECEIVED"]
    I_TRF["TRANSFORMED (done)"]
    I_FLT["FILTERED (done)"]
    I_ERR["ERROR (done)"]
    I_REC --> I_TRF
    I_REC --> I_FLT
    I_REC --> I_ERR
  end

  subgraph Internal["Internal connector (inline DAG hop)"]
    N_PND["PENDING"]
    N_TRF["TRANSFORMED (done; forwards to children)"]
    N_FLT["FILTERED (done; branch stops)"]
    N_ERR["ERROR (done; branch stops)"]
    N_PND --> N_TRF
    N_PND --> N_FLT
    N_PND --> N_ERR
  end

  subgraph Output["Output connector (durable queue)"]
    O_PND["PENDING"]
    O_FLT["FILTERED (done)"]
    O_PERR["ERROR (processing/transform; done)"]
    O_TRF["TRANSFORMED"]
    O_QUE["QUEUED"]
    O_SNT["SENT (done)"]
    O_ERR["ERROR (done, resolvable)"]
    O_PND --> O_FLT
    O_PND --> O_PERR
    O_PND --> O_TRF --> O_QUE
    O_QUE --> O_SNT
    O_QUE -- "retry (attempts++, next_attempt_at)" --> O_QUE
    O_QUE --> O_ERR
  end
```

Allowed transitions (anything else is rejected by the store layer's transition guard):

| Node kind | From | To | Written by |
|---|---|---|---|
| `input` | RECEIVED | TRANSFORMED, FILTERED, ERROR | Processor (T2) |
| `internal` | PENDING | TRANSFORMED, FILTERED, ERROR | Processor (T2, inline) |
| `output` | PENDING | FILTERED, ERROR, TRANSFORMED | Processor (T2); for `queue_mode=never`/first synchronous attempt also SENT/ERROR (T2′) |
| `output` | TRANSFORMED | QUEUED, SENT, ERROR | Processor / Worker |
| `output` | QUEUED | SENT, ERROR, QUEUED (retry) | Worker / operator |
| `output` | ERROR | QUEUED (operator "retry/resend"), resolved flag | operator |
| any | SENT, FILTERED | — | terminal |

`PENDING` (and `TRANSFORMED` for `output` nodes) exist only transiently inside T2; persisted statuses for `output` nodes are `QUEUED`, `SENT`, `FILTERED`, `ERROR`, and for `input`/`internal` nodes are `TRANSFORMED`, `FILTERED`, `ERROR`.

### 6.2 Processing steps (per message, DAG traversal)

Deploy-time validation guarantees the Flow graph is acyclic and the subgraph reachable from any single `input` node is a tree (no same-input diamond), so every visited node has a unique `(message_id, node_id)` and deterministic topological visit order (`node_seq = 0..K`).

```
load RAW (from memory if present, else live_content)
1. preprocess(raw, ctx)                -> PROCESSED_RAW (kept in memory; stored in T2 if flow stores it)
2. parse as input.inbound_type (with input.inbound_properties) -> doc_0 (failure => input node ERROR; stop)
3. input.filter(doc_0, ctx)            -> false => input FILTERED (stop; no downstream nodes visited)
4. input.transformer(doc_0, ctx)       -> out_0 (+ metadata, maps) => input TRANSFORMED
5. Traverse enabled outgoing edges from this input node in topological order, stably sorted by ascending `edge.priority` (cloning Document on fan-out):
     Resolve scripts from the incoming edge (`edge.filters` / `edge.transformers` when present, else legacy `edge.filter` / `edge.transformer`), falling back to legacy node-level scripts (`node.filter`, `node.transformer`) only when the edge defines none. Multiple filter steps evaluate left-to-right with `AND` (default) / `OR` short-circuiting, skipping disabled steps; multiple transformer steps run sequentially, threading the mutated document, maps, and metadata between steps.
     If node is kind=internal:
       5a. edge/node filter(doc, ctx_n) -> false => node row FILTERED (skip descendants; sibling branches continue)
       5b. node.Process(doc, ctx_n) + optional edge/node transformer/template -> doc_n (+ metadata, maps) => node TRANSFORMED
           error => node row ERROR (if `edge.error_action == "fail_message"`, abort remaining sibling branches and fail message; otherwise sibling branches continue)
     If node is kind=output:
       5c. edge/node filter(doc, ctx_n) -> false => node row FILTERED
       5d. edge/node transformer(...)   -> serialize via node.outbound_type (with node.outbound_properties) => ENCODED
       5e. render template ($node.template) -> payload bytes (stored as ENCODED stage content)
           errors in 5c-5e => node row ERROR (if `edge.error_action == "fail_message"`, abort remaining sibling branches and fail message; otherwise sibling outputs continue)
6. T2: ONE writer unit persisting all visited node rows (input + internals + outputs) atomically (see 6.3)
7. synchronous attempts (§9) for reachable output nodes whose queue_mode requires them, in priority/topological order (if `edge.wait_for_previous` is true, wait up to 10s for the preceding sibling output node to finish before dispatching)
8. postprocess(ctx)                    -> failures logged + appended to error_trace of input node; status unaffected
9. release IngestGate token; notify Completion (ACK waiters, file completions, flush eligibility)
```

Runtime connector dispatch (in `internal/engine/manager.go` & `pipeline.go`):
- **Inputs started when configured:** `mllp` (TCP/TLS/mTLS with timeouts, connection limits, and ACK policy), `file` (local/SFTP/SMB poller), `db-reader` (SQL poller when `sql` is set), `http-listener` and `soap-listener` (bind HTTP/HTTPS listeners only when `port > 0`; `port == 0` stays virtual/`SubmitMessage`-driven).
- **Outputs dispatched:** `mllp`, `file`, `db-writer`, `smtp-sender`, `document-writer`, `http-sender` (with headers, query params, timeout, idempotency header, proxy, secret-ref auth, and status code overrides), `soap-sender` (SOAP 1.1/1.2 with WS-Security/WS-Addressing/envelope templates), `fhir-sender` (with `prefer`), `dicom-sender` (with `max_pdu` and `remote_host`/`remote_port` fallback), `dicom-worklist`, `dicom-commit`, `dicom-mpps`, `dicomweb-sender`, `flow-writer`, and `script-dest`.
- **Response transformers:** remain attached to `output` nodes and execute on the destination response payload before recording final `SENT` / `QUEUED` / `ERROR` status.

Script timeouts/limits apply (`script.md` §8). `script.Busy` (no free VM) is retried with a short backoff up to `processing_retry` (default 3 × 100 ms) then ERROR.

### 6.3 Transaction T2 (the atomic fan-out)

One unit containing:

```
UPDATE source connector row: status (TRANSFORMED | FILTERED | ERROR), error fields
INSERT live_content: PROCESSED_RAW (if stored), TRANSFORMED (source, if stored)
UPSERT live_maps(connector 0), live_metadata(connector 0)               -- values set by source scripts
FOR each destination row:
   INSERT live_connector_messages(connector_id=d, status = FILTERED | ERROR | 'QUEUED', queue_state='READY' (if QUEUED),
                                  next_attempt_at=now, send_attempts=0, ordering_key, ...)
   INSERT live_content: ENCODED (+ TRANSFORMED if stored)
   INSERT live_maps(d), live_metadata(d) = inherited source metadata overlaid with the destination's own values   (§6.4)
UPDATE flow_stats (filtered/errored/queued counters)
```

Because T2 is one transaction (G5): after a crash, either the message is still `RECEIVED` at source level (reprocessed from RAW) or fully routed. **Processing side effects of scripts** (e.g., `globalMap` writes) may therefore run twice for a message interrupted before T2 — documented at-least-once for script execution; scripts should be idempotent.

For `queue_mode = never` destinations (synchronous), the row is inserted as `QUEUED` with `queue_state='SENDING'` and a lease held by the Processor (so a crash returns it to READY, §8.3), and the attempt happens in step 7.

### 6.4 Metadata inheritance (DAG propagation)

Searchable metadata (SPEC §3.6) lives per node row. Rule: **values set by any upstream node (`input` or `internal`) are inherited by all downstream nodes along its branch** during DAG traversal at T2 time; a downstream node overwrites same-named values for itself and its descendants only (sibling branches do not see each other's overrides). This makes every archived node row of a message searchable by upstream-derived fields (e.g., `patient_mrn`), which the message browser relies on (`msglog.md` §8).

### 6.5 Error semantics

| Failure | Result |
|---|---|
| Preprocessor/parse/source filter/source transformer error | source row `ERROR` (error_text, stack); **no** destination rows are created; message stays in the live store until `error_hold`/resolve; ACK `AE` under policies that wait |
| Destination filter/transformer error | that destination row `ERROR`; other destinations proceed |
| Postprocessor error | warning only (§6.2 step 8) |
| `Writer.Submit` failure for T2 (e.g., disk full) | retry with backoff up to `db_retry` (default 5 × exponential 100 ms → 5 s); if still failing, flow enters **degraded**: new ingest paused (gate closed), alert `storage_critical`; the message stays `RECEIVED` and is retried by the Processor when storage recovers |
| Panic in a worker | recovered; the message is marked `ERROR` ("internal error" + stack hash) in a separate unit; worker continues |

---

## 7. Destinations: queue, workers, leases

### 7.1 Per-destination settings (SPEC §8.11)

`queue_mode: queue_always | queue_on_failure | never`, `threads` (default 1), `max_attempts` (0 = ∞), `initial_delay` 5 s, `backoff` fixed|exponential, `max_delay` 5 min, `jitter` 20 %, `rotate` false, `send_timeout` (connector-defined), `lease` = `send_timeout + 30 s` (default 90 s), `queue_max_depth` (0 = unlimited; alert only), `ordering_key` (expression; v1.1).

### 7.2 Queue index

The DB (`live_connector_messages`) is authoritative. Each destination keeps an **in-memory index** of READY items for fast dispatch: a min-heap ordered by `(next_attempt_at, message_id)`; with `threads = 1` and `rotate = false` the head-of-line rule applies (§7.3). The index is rebuilt from the DB at start (§12) and updated by the units that change rows; if the index and DB disagree (detected by lease/version mismatch), the DB wins and the index is refreshed. Memory is bounded: only the first `queue_window` (default 10,000) READY items are indexed; the rest are loaded lazily as the window drains.

### 7.3 Worker loop

```
for each worker (threads):
  item := queue.Next(ctx)                       // honours next_attempt_at via clock timer; head-of-line for threads=1
  claim: unit { UPDATE ... SET queue_state='SENDING', lease_until=now+lease, send_attempts=send_attempts+1
                WHERE flow_id=? AND message_id=? AND connector_id=? AND queue_state='READY'   -- optimistic
                [rows affected must be 1] }
  load ENCODED content
  resp, err := connector.Send(ctx_with_timeout, OutboundMessage{...})
  if response transformer configured and err == nil: run transform_response -> maybe override status
  record outcome unit:
     SENT      : status='SENT', queue_state=NULL, store SENT/RESPONSE/RESPONSE_TRANSFORMED content (per preset), stats.sent++
     retryable : attempts < max_attempts (or unlimited): queue_state='READY', next_attempt_at = now + delay(attempts), error_text updated
     otherwise : status='ERROR' (non-retryable or attempts exhausted), queue_state=NULL, stats.errored++, updated_at_ns=now
  notify Completion
```

- **Delay:** `delay(n) = min(max_delay, initial_delay × 2^(n−1))` for `exponential` (`n` = attempts so far), `initial_delay` for `fixed`; × `(1 ± jitter)` uniformly.
- **Head-of-line (threads=1, rotate=false):** if the head item is waiting for `next_attempt_at`, **no later item is sent** (order preserved). Operators can "skip" an item by marking it `ERROR` (resolve) or enabling `rotate`.
- **Rotate = true:** a failed item is re-queued with its `next_attempt_at`; later READY items are eligible meanwhile (order not preserved).
- **threads > 1:** up to `threads` items in flight; items for the same `ordering_key` (when configured) are never in flight concurrently and are sent in `message_id` order.
- **Response transformer errors** → treated as `ERROR` for that attempt with `retryable=false` (script bugs must not loop forever).
- **Connector returned `SendError{Retryable:false}`** → ERROR immediately.
- **Max attempts exhausted** → ERROR with `error_text = last error`.
- **Context cancelled by stop(force)** → the attempt is *not* counted as a failure: lease released, `send_attempts` decremented, row stays READY.

### 7.4 Leases

`SENDING` rows have `lease_until`. A **lease reaper** (per flow, every 10 s and at start) sets expired leases back to `READY` (`send_attempts` unchanged, error_text = "lease expired (worker crash or timeout)"). A worker whose lease expired while still sending must not write its outcome if the row was meanwhile re-READY'd and re-claimed (the outcome unit checks `lease_token`; mismatch → discard outcome, log `late_outcome_discarded`). This gives at-least-once with at most one *active* claim per item.

### 7.5 Queue modes

| Mode | Behaviour |
|---|---|
| `queue_always` | T2 inserts `QUEUED/READY`; the worker sends (no synchronous attempt) |
| `queue_on_failure` | T2 inserts `QUEUED/SENDING` (Processor-held lease); Processor attempts the send inline (§9); success → `SENT`; retryable failure → `READY` with delay; non-retryable → `ERROR` |
| `never` | like `queue_on_failure` but **any** failure (including retryable) → `ERROR`, never queued |

---

## 8. Operator actions (semantics; API in SPEC §9.1)

| Action | Effect |
|---|---|
| Pause/resume source | §3.1 |
| Pause/resume destination queue | workers stop claiming; in-flight sends finish; state persisted in `flow_runtime_state` so it survives restart |
| Retry now (queue or item) | set `next_attempt_at = now` for READY items; for ERROR item: status → `QUEUED/READY`, `send_attempts = 0`, `resolved = 0` (logged in audit) |
| Resend (item in message log) | creates a **new** message (`original_message_id`) with the stored ENCODED content routed **only** to the chosen destination (no source processing) |
| Reprocess message | new message from RAW (or PROCESSED_RAW) through the **current** deployed revision (full pipeline); optionally restricted to named destinations |
| Resolve | `resolved = 1` on an ERROR row → flush-eligible immediately (`msglog.md` §4.1) |
| Remove from queue | marks `ERROR`, `resolved = 1`, `error_text = "removed by operator <user>"` (never silently deletes) |
| Tombstone (erase) | `msglog` tombstone; for live rows the rows are deleted in the same unit (audited) |

All actions are idempotent and write an audit entry.

---

## 9. Synchronous attempts and ACK outcomes

### 9.1 Inline attempts (Processor step 7)

For each destination with `queue_on_failure`/`never`, the Processor sends **sequentially in declared order** (so a later destination can rely on an earlier one having succeeded, e.g., when it reads `ctx.responseMap`). Each attempt follows §7.3 steps (outcome unit, response transformer). A destination that fails with a retryable error under `queue_on_failure` does **not** block later destinations.

`ctx.response_map` is populated with each destination's response text as attempts complete, visible to later destinations' transformers *only if those transformers run after the attempt*; since destination transformers run **before** step 7 (§6.2, step 5), response data is available to **response transformers and the postprocessor** only. (Documented difference from Mirth's per-destination ordering; a "chain destinations" feature is out of scope.)

### 9.2 Outcome aggregation for `AFTER_ALL_DESTINATIONS`

The waiter completes with an `Outcome{Code, Text, Response}`:

| Situation | Code |
|---|---|
| source `FILTERED` | `AA` (message deliberately dropped is not an error) |
| source `ERROR` | `AE` (or `AR` if the error kind is a parse error and `nak_on_error=AR`) |
| every inline attempt `SENT`, or destination `QUEUED` after retryable failure (with `ack_on_queued: AA`, default) | `AA` |
| any inline attempt `ERROR` (non-retryable) | `AE` |
| a queued destination counted as failure (`ack_on_queued: AE`) | `AE` |
| processing timeout | `AE` |

### 9.3 `response_from`

`response_from: none | <destination name> | auto`. When set and that destination produced a response (e.g., an HL7 ACK from the downstream), the source ACK payload **is** that response with `MSA-2` rewritten to the original `MSH-10` and `MSH-10` regenerated (`auto` = first destination with an HL7 ACK response). If no response is available → the generated ACK per §9.2.

---

## 10. Statistics and completion

### 10.1 Counters (maintained strictly in memory, updated after committed transitions)

`received` (T1), `filtered` (source or destination rows → FILTERED), `transformed`, `sent` (rows → SENT), `errored` (rows → ERROR), `queued` (gauge, rows in `QUEUED`, clamped to `>= 0`). Both **live** counters (`stats`, reset on every deploy) and **lifetime** counters (`lifetime_stats`, preserved across deploys and engine restarts), plus a rolling **60-second** per-second throughput ring buffer (`history`), live strictly in memory inside `livestore.Store` (protected by `RWMutex`) and are never read from SQLite or Parquet when serving `GET /flows/status`, `GET /flows/{id}/status`, or `flow.status` SSE events. Lifetime counters are seeded once from `flow_stats` on startup and flushed asynchronously on the 10s housekeeping ticker and on flow stop/undeploy/shutdown. `flow.status` SSE events omit `history` to keep frames compact while delivering both live and lifetime counters. Per-node health is read in memory from active listeners/senders. `mllp.Sender.Health()` reads a dedicated `healthMu`-protected snapshot updated on connection/outcome transitions so status polling and `flow.status` SSE publishing never block on in-flight `Send()` network I/O (preventing circular deadlocks in loopback MLLP flows).

### 10.2 Message completion

A message is **complete** when its source row is final and every destination row is final or `QUEUED` (queued rows do not block "processing complete") — this fires the Completion hooks (ACK waiters were already resolved by §9; here: file `processed`-completions for rows that are final, postprocessor already ran). A message is **final** (all rows terminal) → `msglog` flush eligibility rules apply (`SENT/FILTERED` immediately; `ERROR` after hold or resolve).

---

## 11. Concurrency, fairness, limits

### 11.1 Goroutines per flow

| Role | Count | Bounded by |
|---|---|---|
| Source connector | connector-defined | connector limits |
| Processor workers | `source.processing_threads` (1) | gate capacity |
| Destination workers | `Σ threads` | |
| Lease reaper, queue refresher | 1 each | |
| Script VMs | `Pool.Size` per script | |

### 11.2 Writer fairness and priorities

The writer takes units from per-flow FIFO queues round-robin (weighted by `flow.weight`, default 1), with priorities: `HIGH` = T1 (ACK latency), `NORMAL` = T2 and outcomes, `LOW` = stats/maintenance. A flow with a deep queue cannot starve others. Unit execution time is bounded: units over `unit_slow_ms` (default 200 ms) are logged with the flow.

### 11.3 Global limits

`engine.max_inflight_bytes` (default 1 GiB): sum of RAW/ENCODED bytes held in memory across flows; exceeding it blocks `IngestGate` globally. `live_max_bytes` (SPEC §8.12/msglog §12): when the live store exceeds it, all gates close and `storage_critical` fires.

### 11.4 Deadlock avoidance rules

1. Never hold the writer while waiting on a gate, script, connector or waiter.
2. Gate tokens are acquired **before** T1 and released only by the Processor (or on `ErrDuplicate`/error paths) — no cycles with the writer.
3. ACK waiters never hold gate tokens beyond processing.
4. The Processor never waits for a destination queue to drain (queues are unbounded in memory-index terms only up to `queue_window`; overflow stays in the DB).

---

## 12. Startup recovery (engine restart + per flow, before sources start)

On engine startup (`RestoreDeployedFlows`), every row in `flow_deployments` is reloaded at its persisted `revision` (preserving `deployed_at_ns`; `Shutdown` does **not** undeploy flows). Flows are compiled first (isolating per-flow errors so one broken flow never blocks others; `UndeployFlow` can still remove a failed persisted deployment). Non-poller flows are started before poller flows so local listeners bind first: flows with effective `initial_state = started` (the default) auto-start to `STARTED`, while `initial_state = stopped` flows remain deployed in `STOPPED` state.

Per flow during deploy, executed in a single pass over `live_*` tables for the flow, ascending `message_id`:

| Found | Action |
|---|---|
| source row `RECEIVED` (T2 not committed) | enqueue for source processing (reprocess from RAW) in order |
| source row final, destination rows `QUEUED/READY` | add to destination queue index |
| destination rows `QUEUED/SENDING` with `lease_until < now` | → `READY` (`late` flag) and index; with `lease_until ≥ now` (clock jump) treat as expired on startup (no worker from the previous process survives) |
| ERROR rows | untouched (hold until resolve/`error_hold`) |
| messages whose rows are all terminal and flush-eligible | left for `msglog` flusher |
| rows violating the transition guard (corruption) | quarantined: status set to `ERROR` with `error_text = "inconsistent state on recovery"`, alert |

Order: recovery enqueues in `message_id` order to preserve G6. The source is started only after recovery has enqueued everything; processing of the backlog proceeds concurrently with new ingest (new messages have higher IDs, hence later in order). The number of recovered-but-unprocessed messages may exceed gate capacity (the gate counts only new admissions after recovery; recovery items are tracked by a separate semaphore to keep memory bounded: recovered items are loaded lazily in batches of `queue_window`).

---

## 13. Observability

Metrics (in-repo exposition; labels `flow`, `connector`): `joyconnect_engine_messages_received_total`, `_processed_total{result}`, `_processing_seconds`, `_script_seconds{script}`, `_destination_sent_total{result}`, `_send_seconds`, `_queue_depth{state="ready|sending|error"}`, `_queue_oldest_age_seconds`, `_retries_total`, `_lease_expired_total`, `_late_outcome_discarded_total`, `_ack_wait_seconds`, `_ack_timeouts_total`, `_gate_wait_seconds`, `_gate_in_use`, `_writer_queue_depth`, `_writer_unit_seconds`, `_writer_group_size`, `_recovery_items_total`, `_flow_state{state}`.

Alerts (defaults): `flow_error`, `queue_depth` (> N or oldest age > T), `no_messages` (configurable window), `ack_timeouts` (> 5 / min), `lease_expired` repeated, `storage_critical`, `writer_slow`.

Per-flow log ring buffer (SPEC §13) receives structured events: state changes, script errors (no payloads), retries with attempt number and next time, operator actions.

---

## 14. Configuration summary

`flow.source`: `queue_capacity` (1000), `queue_bytes` (256 MiB), `processing_threads` (1), `ack_policy`, `ack_timeout` (30 s), `ack_on_queued` (AA), `response_from`, `processing_retry`.
`flow.destination[*]`: §7.1.
`engine`: `max_inflight_bytes`, `stop_grace` 30 s, `processing_grace` 30 s, `send_grace` 30 s, `operation_timeout` 60 s, `auto_restart` true, `db_retry`, `unit_slow_ms` 200, `lease_reaper_interval` 10 s, `error_hold` 0 s default (optional hold window; paused ordering keys always stay in SQLite until resolved/retried).

---

## 15. Tests

### 15.1 Deterministic simulation suite (the key gate)

A harness runs a whole flow runtime with: **fake clock**, **in-memory fake connectors** (scriptable: delays, retryable/non-retryable errors, lost responses, crashes), **real SQLite** (temp dir), seeded **fault injection**, and a **crash point** hook between every durable step (T1 commit, gate release, T2 commit, claim, send, outcome unit, lease reaper, flush handoff, stop phases). A scenario generator creates random sequences of: message arrivals (single/bursty, with idempotency keys and duplicates), destination behaviours, operator actions (pause/resume/retry/resolve/redeploy), process crashes + restarts, clock jumps.

Invariants checked after every scenario step and at the end (after draining):

1. **G2/G3/G5:** every committed message reaches a terminal state; every destination row has its delivery attempted ≥ 1 time unless FILTERED/ERROR; no destination attempt precedes the T2 commit; no half-routed messages.
2. **G4:** per idempotency key at most one message.
3. **G6:** for `threads=1`, `processing_threads=1`, `rotate=false`, fake destination receives messages in ascending `message_id` (modulo retries of the head item, which block later ones) — including across restarts.
4. **G9:** every observed state transition is in §6.1 (checked by a transition log + the store guard).
5. **Stats:** counters equal recomputed counts (zero drift).
6. **Bounded memory:** in-memory queue sizes never exceed configured limits; gate tokens balance to zero when idle.
7. **ACK policy matrix:** for each policy × outcome × crash/timeout combination, the ACK code and timing match §5.4/§9 (ACK never before durable T1; never `AA` for a source ERROR under waiting policies).
8. **Leases:** no item has two concurrent active claims; late outcomes discarded; expired leases recovered.
9. **Redeploy:** queued items survive; removed destination rows become ERROR with the specified text.
10. **Equivalence:** the multiset of messages archived by `msglog` after full drain equals the multiset ingested (minus tombstones/duplicates).

CI runs ≥ 2,000 seeded scenarios per commit (≈ 5 min) and ≥ 100,000 nightly; failing seeds are stored as regression fixtures.

### 15.2 Unit and component tests

- State machine and transition guard (table-driven from §6.1).
- Backoff/jitter math (`delay(n)` vectors: exponential 5 s/10 s/20 s…, capped at `max_delay`; fixed).
- Head-of-line vs `rotate` vs `threads>1` behaviours with a fake destination.
- Writer: group commit with partial failures (one failing unit doesn't fail others), fairness (heavy flow cannot starve a light one: latency bound), priority of T1.
- IngestGate: bounded admission, release on all paths (leak test), cancellation.
- Metadata inheritance (§6.4) vectors: source-set + destination-override.
- Script error injection at every script stage → correct row statuses/ACKs.
- Lifecycle: every cell of the §3.1 table incl. invalid transitions (409), concurrent operations, deploy failures at each step rolling back cleanly.
- Operator actions (§8) incl. idempotence and audit entries.
- Recovery table (§12) with hand-crafted live-store states.

### 15.3 End-to-end (with real connectors; CI containers)

MLLP-in → transform → MLLP-out with ACK policies; file-in (SFTP/SMB) → MLLP-out; MLLP-in → file-out (atomic); destination outage and recovery with backlog drain at line speed; kill -9 during sustained load (500 msg/s) → no loss, duplicates only for in-flight sends, ordering preserved for `threads=1`.

### 15.4 Benchmarks (reference machine, SPEC §14)

| Benchmark | Target |
|---|---|
| T1 latency (`ON_RECEIPT_STORED`, `durability=full`, group commit) | p99 < 10 ms under 500 msg/s |
| End-to-end ingest → SENT, one transformer, loopback fake destination | ≥ 500 msg/s sustained, p99 < 50 ms |
| Writer group size under load | ≥ 16 units/commit at 500 msg/s |
| Recovery of 1 M queued items | < 30 s to ready state (lazy window) |
| Memory at 1 M queued items | < 300 MiB RSS (window-bounded) |

CI regression gate > 25 %.

---

## 16. Acceptance criteria

The engine package is done when:

1. The simulation suite (§15.1) passes at the stated volumes with all ten invariants, in CI and nightly, including crash points at every durable step.
2. Unit/component tests (§15.2) pass under `-race`, coverage ≥ 85 %; `go vet`/`staticcheck` clean.
3. End-to-end tests (§15.3) pass with the real MLLP and file connectors.
4. Benchmarks (§15.4) meet targets.
5. The amendments below are applied to SPEC.md and to `msglog.md` where noted, and the three connector specs reference `Dispatch` exactly as in §5.

### Amendments required elsewhere (all applied in SPEC v0.2)

1. SPEC §8.3: `live_connector_messages` gains `lease_until`, `lease_token`, `ordering_key`; `file_seen` gains `status`, `post_state` and a unique key; `flow_counters`, `flow_runtime_state`, `connector_stats` are listed (applied).
2. `msglog.md` §4.1 query uses `resolved`, consistent with §8 "Resolve" here (consistent).
3. `file.md` §5.6 requires `Dispatch(InboundMessage{IdempotencyKey})` → `ErrDuplicate` (defined in §5.1/§5.2 here).
4. `DispatchBatch`, `InboundMessage.Blobs`, `ingest_keys`, `connector_state` (§5.5; applied here, referenced by `connector-script.md`, `connector-webservice.md`, `connector-fhir.md`, `connector-dicom.md`).
