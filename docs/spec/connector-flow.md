# Package spec: `internal/connector/flow` (`flow-reader` / `flow-writer` cross-flow handoff)

Parent: `SPEC.md` §3.1, §6, §7.5; `engine.md` (Dispatch §5, queues §7, ACK policies §5.4/§9, recovery §12); `attachments.md`; `luastd.md` §2 (grants); `api.md` (RBAC for linking).
Note: Intra-flow multi-step processing (e.g., `MLLP In → HL7-to-XML → SFTP Out`) is handled natively by `internal` connectors inside a single Flow DAG (`SPEC.md` §3.1). This package handles **cross-flow** handoff between separate Flows (different RBAC scopes, retention policies, or hospital domains such as *ADT Flow* → *Billing Flow*).
Status: Draft v0.1. Behavioural contract; tests in §11 are the acceptance criteria.

---

## 1. Purpose and scope

Separate Flows often need to be **composed across domain boundaries**: e.g., an *ADT Flow* handing normalized patient updates to a *Billing Flow* with its own RBAC/retention, a synchronous cross-flow sub-flow ("call Flow B and use its answer"), or DICOM `C-MOVE` results handled by a separate Flow.

| Connector | Kind | Role |
|---|---|---|
| `flow-writer` | `output` | hands a message to another Flow's `flow-reader` node in the **same engine process** |
| `flow-reader` | `input` | receives messages from authorized `flow-writer` nodes (and from the Lua `flow` module, §8) |

Properties of the hand-off: **durable** (the receiving flow stores the message before the writer reports success), **exactly-once ingest** (idempotency key), **ordered** (per writer with `threads=1`), **back-pressured** (queues absorb a slow or stopped target), **authorized** (the target declares who may write), **loop-safe** (hop limit + static cycle detection), **attachment-preserving** (blob links, no copies).

Non-goals (v1): cross-process/cross-node hand-off (HA is out of scope), transactional hand-off spanning more than one target, wildcard broadcast to "all flows", dynamic routing tables (use a router flow with several writer destinations and filters).

---

## 2. Reader (source) properties

| Property | Default | Notes |
|---|---|---|
| `accept_from` | `[]` | **required**: list of flow names/ids (or tags `tag:billing`) allowed to write here; empty = no writer is accepted (reader only reachable by the Lua module if listed as `lua:<flow>`); `*` requires admin + `i_understand` |
| `data_type` | flow inbound type | writers must deliver this type (§3.4) |
| `ack_policy` | `AFTER_SOURCE_PROCESSING` | used **only** when a writer asks for `processed` acknowledgement (§4.3); for `stored` it behaves as `ON_RECEIPT_STORED` |
| `response_from` | `none` | `none`, a destination name, or `auto` (engine.md §9.3): what the reader returns to a `processed` writer |
| `max_hops` | 8 | reject messages whose `hop_count` ≥ this (§6) |
| `queue_capacity` | engine default | the flow's ingest gate (engine.md §5.1) applies as usual |
| `propagate_in` | `maps, metadata, blobs` | which parts of the writer's context are accepted into this flow (§5) |

The reader opens no sockets. State `STARTED` accepts; `PAUSED`/`STOPPED`/`UNDEPLOYED` answer `ErrStopping` (writers retry, §4.4).

---

## 3. Writer (destination) properties

| Property | Default | Notes |
|---|---|---|
| `target` | — | flow **name** (resolved to an id at deploy; the id is stored in `flow_links`, so renames are safe) |
| `content` | `encoded` | `encoded` (`${message.toString()}`: the destination's transformed output), `raw`, `source_transformed`, or `template` (`template` property) |
| `ack_mode` | `stored` | `stored`: success when the target has committed the message (T1); `processed`: wait for the target's processing outcome per its reader `ack_policy` (request/reply) |
| `processed_timeout` | 30 s | `ack_mode: processed`; timeout → retryable error (the target keeps processing; the retry is deduplicated, §4.2) |
| `on_target_unavailable` | `retry` | `retry` (queue until the target runs; default), `error` (non-retryable) |
| `data_type_check` | `error` | at deploy: writer outbound type vs reader inbound type: `error`, `warn`, `off`; the connector never converts types (use the destination transformer) |
| `propagate` | `maps, metadata, blobs` | §5 |
| `copy_source_map` | `[]` | keys of this flow's `sourceMap` to pass as `parent_source` (§5) |
| `idempotency_key` | `<flow_id>:<message_id>:<connector_id>` | stable across retries; templates allowed to deduplicate on business keys instead (`${metadata.order_id}`) |
| `threads` | 1 | queue workers (engine.md §7); order preserved only with 1 |

---

## 4. Hand-off protocol

### 4.1 Resolution and registry

At deploy the writer resolves `target` through the engine's `FlowRegistry`:

```go
type FlowHandle interface {
    ID() string
    Accepting() bool                                   // STARTED and reader source present
    AcceptsFrom(srcFlowID string) bool              // reader's accept_from
    DispatchFrom(ctx context.Context, origin Origin, in InboundMessage) (Response, error)
}
type Origin struct { FlowID, FlowName string; MessageID int64; ConnectorID int32; CorrelationID string; Hop int }
```

Resolution is **lazy at send time** (the handle may change when the target is redeployed): the writer looks up the current `FlowHandle` for the stored target id on every send. Unknown id (target deleted) → non-retryable error "target flow removed".

### 4.2 Send algorithm

```
Send(ctx, out):
  h := registry.Lookup(target_id)                       // missing/not accepting -> §4.4
  if !h.AcceptsFrom(self.id): non-retryable ErrNotAuthorized (config error, alert)
  origin := {self, out.message_id, out.connector_id, correlation_id, hop+1} ; if hop+1 > target.max_hops -> non-retryable ErrLoop
  in := InboundMessage{ Raw: content, SourceMap: parent info (§5), IdempotencyKey: key, Blobs: linked refs, Reply: per ack_mode }
  resp, err := h.DispatchFrom(ctx, origin, in)          // T1 commit in the target (engine.md §5.2)
  err == ErrDuplicate            -> success (a previous attempt already stored it)
  err == ErrBusy/ErrStopping     -> retryable
  err == nil                     -> SENT (response stored when ack_mode = processed)
```

**Exactly-once ingest:** the target's T1 inserts the idempotency key in the same transaction as the message (`engine.md` §5.2, `ingest_keys`). If the writer crashes after the target's commit but before recording its own `SENT`, the lease expires, the item is re-sent, and the target answers `ErrDuplicate` → the writer records `SENT`. No duplicate message, no loss. Key retention follows `ingest_key_retention` (30 days); if a message is retried after that window (e.g., a queue paused for a month), duplicates become possible — documented, and an alert fires when a queued writer item is older than the retention window.

### 4.3 `processed` mode (synchronous sub-flow)

The target dispatcher registers an ACK waiter per its reader `ack_policy` (`engine.md` §5.4): `AFTER_SOURCE_PROCESSING` (default) answers after the target's source filter/transformer and routing; `AFTER_ALL_DESTINATIONS` waits for inline destination attempts. The writer maps the outcome:

| Target outcome | Writer outcome |
|---|---|
| `AA` | `SENT`; response payload (from `response_from`, else a small JSON `{"message_id":…,"flow":…,"status":"accepted"}`) stored as RESPONSE |
| source `FILTERED` | `SENT` with response status `filtered` |
| `AE` (processing error) | **non-retryable `ERROR`** by default (`on_target_error: error|retry`), error text from the target (generic) |
| timeout / `ErrBusy` | retryable |

`processed` makes the writer's delivery time depend on the target; use it for request/reply patterns, not for fan-out. The writer's own queue and timeout bound the impact; the target never blocks the writer's *source* flow (the writer is a destination with a queue).

### 4.4 Unavailable target

| Target state | Behaviour (`on_target_unavailable: retry`) |
|---|---|
| `STOPPED`/`PAUSED`/`UNDEPLOYED`/`DEPLOYING` | retryable `ErrStopping`; writer retries with the queue backoff (`max_delay` default 5 min) until the target runs; messages wait durably in the writer's queue |
| ingest gate full (`gate_wait` 30 s) | retryable `ErrBusy` |
| target deleted | non-retryable error; operator can edit the writer and **retry** the queued items |
| target redeploying | brief `ErrStopping`; no loss |

An alert `flow_writer_blocked` fires when the oldest queued writer item exceeds `writer_blocked_alert` (default 15 min).

---

## 5. What travels with the message

| Item | Behaviour |
|---|---|
| Content | per `content` property; **data type** of the target's reader (`data_type`) |
| Blobs | refs of the source message that appear in the forwarded content are **linked** to the target message in the target's T1 (no copy; `attachments.md` §5) when `propagate` includes `blobs` |
| `sourceMap` of the target | `from_flow_id`, `from_flow_name`, `from_message_id`, `from_connector_id`, `correlation_id`, `hop_count`, `parent_source` (selected keys from `copy_source_map`), `received_via="flow"` |
| `flowMap` entries | with `propagate: maps`: the writer's `flowMap` (size ≤ 64 KiB JSON, keys optionally filtered by `propagate_map_keys`) arrives as `sourceMap.parent_flow_map` (read-only) |
| Metadata | with `propagate: metadata`: the writer's typed metadata values arrive as `sourceMap.parent_metadata` (JSON); the target's own metadata columns are **not** auto-filled (declared columns are per flow) — scripts copy what they need with `ctx.metadata:set(...)` |
| Correlation | `correlation_id` (ULID) is created at the first flow hop (or reused from an inbound `sourceMap.correlation_id`) and flows through all hops; the message browser links messages across flows by it (`GET /flows/{id}/messages/{mid}/related`) |
| Errors/status | never propagated; each flow keeps its own statuses and retention |

`propagate_in` on the reader restricts what it accepts (e.g., `blobs` only if the target flow stores encrypted content with the same key policy).

---

## 6. Loops and graph validation

- **Hop count:** each hand-off increments `hop_count`; the reader rejects `hop_count ≥ max_hops` (non-retryable `ErrLoop`; alert). Messages entering via a non-flow source have `hop_count = 0`.
- **Static cycle detection:** `flow_links(src_flow_id, dst_flow_id, mode)` is maintained at deploy. Deploying a writer that would create a cycle in the **link graph** fails with the cycle path unless the flow sets `allow_cycles: true` (admin only; the hop limit still applies).
- **Self-link** (a flow writing to itself) is a cycle.
- Undeploy/delete of a flow that other flows write to shows the dependents (warning; deletion requires `force` or removal of the links).
- The GUI offers a **flow dependency graph** and link editing by drawing edges between flows (nodes = flows with state, edges = links with queue depth and oldest age); behaviour in `gui.md` §6.7 and §7.

---

## 7. Authorization (see `api.md` §4)

- Linking requires `flow:write` on **both** sides in effect: the writer's developer needs `flow:write` on the source flow; the target's `accept_from` entry is written by someone with `flow:write` on the **target** — so neither side can unilaterally open a path into a flow it does not control. Deploy fails with `ErrNotAuthorized` if `accept_from` does not list the writer.
- `accept_from` entries by tag (`tag:billing`) are resolved at deploy and re-evaluated on redeploy of either side; tag changes do not affect running links until redeploy.
- Cross-flow PHI: both flows apply their own storage presets, retention, encryption and role scoping. A principal who can read content in flow A does **not** thereby read the copy in flow B.
- Audit: link creation/removal, `accept_from` changes, loop rejections, and `flow.call` usage (§8) are audited.

---

## 8. Lua `flow` module (grants: `flow: send|call`; profile type `flow` = a named target with its own `accept_from` check)

```lua
flow.send("billing_in", payload[, { idempotency_key = "…", content_type = nil }])   -- async hand-off: returns { message_id, duplicate = bool }
local resp = flow.call("enrich_patient", payload, { timeout = 10 })                 -- processed mode: returns the target's response (string/Document) or raises
```

Availability: **script connector** `send`/`poll` contexts and destination script contexts only (not filters/transformers: hand-offs are side effects). Both functions behave exactly like a writer with `ack_mode` `stored` / `processed`: same authorization (`accept_from` must list `lua:<this flow>`), idempotency (default key `<flow_id>:<message_id>:<connector_id>:<call counter>`), hop/loop rules, blobs, correlation. Counts against the external-call budget; `call` timeout ≤ 60 s and ≤ the script timeout. Errors per `luastd.md` §4 with `kind="flow"` (`code` ∈ `not_authorized`, `unavailable`, `busy`, `loop`, `timeout`, `target_error`; `retryable` per §4.4).

---

## 9. Observability

Metrics (labels `flow`, `target`): `joyconnect_flow_handoff_total{result="stored|duplicate|busy|stopping|error|loop|not_authorized"}`, `_handoff_seconds`, `_processed_wait_seconds`, `_writer_queue_oldest_age_seconds`, `joyconnect_flow_link_cycles_rejected_total`. Logs: structured hand-off events with `correlation_id`, never content. GUI: dependency graph, per-link throughput/lag, "related messages" view.

---

## 10. Configuration examples

```yaml
# producer
destinations:
  - name: to-normalizer
    type: flow-writer
    properties: { target: adt-normalize, ack_mode: stored, content: encoded, propagate: [maps, metadata, blobs] }
    queue: { mode: queue_always, threads: 1 }

# consumer
source:
  type: flow-reader
  properties: { accept_from: [adt-inbound-main, adt-inbound-dr], data_type: hl7v2, max_hops: 4 }
```

---

## 11. Tests and acceptance

1. **Simulation (shared harness, `engine.md` §15.1) with two or three flows:** crash injection at every durable step of both flows (before/after target T1, between target T1 and writer outcome unit, during `processed` waits, during target redeploy): no loss, no duplicate target messages (idempotency), ordering preserved for `threads=1` writer + `processing_threads=1` reader across restarts, writer queue holds messages while the target is stopped and drains in order after start.
2. **Authorization:** `accept_from` matrix (name, id, tag, `*`, Lua), missing authorization at deploy, tag change behaviour, cross-flow RBAC (api.md matrix), `propagate_in` filtering.
3. **Loops:** static cycle rejection (direct, indirect, self), `allow_cycles` with hop limit (message stops at `max_hops`, `ErrLoop`, alert), hop count propagation and reset.
4. **Processed mode:** all outcome mappings (§4.3), timeout then retry deduplicates, `response_from` passthrough, interplay with `AFTER_ALL_DESTINATIONS` in the target.
5. **Attachments:** blobs linked in the target, survive source retention (refcount), erasure of one message unlinks only its own links; encrypted-content policy mismatch rejected.
6. **Back-pressure:** target gate full → writer retries with backoff; source flow unaffected (its own queue grows); memory bounded; alert thresholds.
7. **Lua module:** `send`/`call` semantics, grants, availability restrictions, error kinds, idempotent re-run after crash.
8. **API/GUI:** link graph correctness, related-messages query via `correlation_id`, deletion warnings.
9. **Fuzz/property:** random flow graphs with random failures (model: every accepted message reaches every reachable target exactly once or is accounted for as ERROR/loop-rejected).
10. **Benchmarks:** hand-off throughput ≥ 5,000 msg/s (no durability wait) / ≥ 500 msg/s with `durability=full`, added latency p99 < 10 ms (`stored` mode).
11. **Acceptance:** all green under `-race`; coverage ≥ 85 %; `go vet`/`staticcheck` clean; stdlib + `internal/*` only.

### Amendments elsewhere

1. `engine.md`: `FlowRegistry`/`FlowHandle`/`Origin` (§4.1 here) as an internal engine interface; `InboundMessage` gains optional `Origin`; waiter modes reused for `processed` (applied by reference; implementation detail of §5.4).
2. `api.md`: endpoints for links/graph/related messages (listed there).
3. `SPEC.md` §7.4 lists `flow-reader`/`flow-writer`; §17 R16 is closed by this spec (applied).
