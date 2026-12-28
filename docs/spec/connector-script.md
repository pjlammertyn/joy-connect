# Package spec: `internal/connector/script` (Lua script connector)

Parent: `SPEC.md` §6 (Connector SPI), `script.md` (runtime/sandbox), `luastd.md` (modules, profiles, grants, errors), `engine.md` §5 (Dispatch), §7 (queues).
Status: Draft v0.1. Behavioural contract; tests in §10 are the acceptance criteria.

---

## 1. Purpose and scope

A **script connector** lets a flow developer implement a source or destination in Lua when no built-in connector fits: polling a database table, calling a proprietary API, reading a directory through a profile, writing to a database, orchestrating several calls per message.

It is **not** a general server: there is no long-running listener, no sockets owned by scripts. External access goes exclusively through granted connection profiles (`luastd.md` §2). Anything needing an inbound network listener uses a built-in listener connector (`mllp`, `http-listener`, `dicom-scp`, `fhir-listener`).

| Mode | Entry point | Typical use |
|---|---|---|
| **Source (poller)** | `poll(ctx)` on a schedule | SQL watermark polling, REST pagination, file/blob discovery, synthetic generators |
| **Destination (sender)** | `send(msg, ctx)` per queued message | DB upsert, multi-step API call, custom protocol via profiles, e-mail |

Non-goals (v1): coroutine-based streaming sources, scripts opening raw TCP/UDP, scripts spawning threads, cross-flow calls (use a future flow connector).

---

## 2. Common properties

| Property | Default | Notes |
|---|---|---|
| `script` | — | Lua chunk defining the entry point; edited in the GUI editor with the standard lint/tester; may `require` pinned libraries (`libraries.md`) |
| `limits.timeout` | source 5 min, destination 60 s | wall-clock per invocation (max 1 h); enforced via `SetContext` (`script.md` §8) |
| `limits.max_external_calls` | 1,000 | per invocation (§2.4 `luastd.md`) |
| `limits.max_output_bytes` | 64 MiB | emitted payload bytes per poll / response size per send |
| `grants` | — | declared on the flow (`luastd.md` §2.3); required for any external module |
| `log_level` | `info` | `ctx.log` verbosity |
| `data_type` | flow inbound/outbound | parsing/serialization of emitted/received content |

The script runs in the **standard sandbox** (`script.md` §5) with the **external modules enabled** (subject to grants and the limits above) and two additions: `util.sleep(ms)` (≤ 5 s per call, counts against the timeout) and `retry.run` with real sleeping (`luastd.md` §9.3).

---

## 3. Source (poller)

### 3.1 Properties

| Property | Default | Notes |
|---|---|---|
| `schedule` | `interval: 60s` | `interval`, `cron` (5 fields, engine timezone), or `once` (run at start only) |
| `poll_on_start` | true | |
| `jitter` | 0 | up to N seconds random delay per poll (spreads load across flows) |
| `max_messages_per_poll` | 10,000 | hard stop: exceeding raises `kind="limit"` and the poll's uncommitted buffer is discarded |
| `commit_batch` | 100 | auto-commit after N buffered emits (§3.3) |
| `state_initial` | `{}` | JSON object used when no checkpoint exists |
| `overlap_policy` | `skip` | when a poll is still running at the next tick: `skip` (log once) |
| `on_error` | `backoff` | `backoff` (exponential 5 s → 10 min, resets on success) or `fixed` (use schedule) |
| `trigger_api` | true | allow `POST /flows/{id}/source/poll` (operators/tests) — serialized with scheduled polls |

### 3.2 `poll(ctx)` contract

```lua
function poll(ctx)
  -- ctx.state: table, the last committed checkpoint (read-only snapshot; never nil)
  -- ctx.emit(item) / ctx.commit([new_state]) / ctx.log / ctx.now() / ctx.poll_id / ctx.dry_run
  local last = ctx.state.last_id or 0
  local conn = db.open("hisdb")
  local rows = conn:rows("SELECT TOP 500 id, payload FROM outbox WHERE id > :id ORDER BY id", { id = last })
  for _, r in ipairs(rows) do
    ctx.emit{ raw = r.payload, idempotency_key = "outbox:" .. r.id, source_map = { outbox_id = r.id } }
    last = r.id
  end
  return { last_id = last }          -- new checkpoint; committed after all emits succeed
end
```

**Item forms** accepted by `ctx.emit` and in a returned array:

| Form | Meaning |
|---|---|
| `"text"` | raw content |
| `{ raw = string \| Document, source_map = table?, idempotency_key = string?, blobs = {ref,…}? }` | full form; a Document is serialized with the flow's inbound data type |
| `{ json = table }` | convenience: `json.encode` then raw (inbound type should be `json`) |

Return values: `nil` (no checkpoint change), a **table** (new checkpoint), or an **array of items** followed by a table (`return items, new_state`). Mixing `ctx.emit` calls and a returned array is allowed (emitted first, then returned items).

### 3.3 Atomic ingest with checkpoint

The poller maintains an in-memory **buffer** of emitted items. It is flushed by:

- `ctx.commit([new_state])` (explicit), or auto-commit when the buffer reaches `commit_batch`, and
- end of poll (`new_state` from the return value, or unchanged).

A flush calls the engine's **atomic batch ingest**:

```go
// engine.Dispatcher (new, see §11 amendments)
DispatchBatch(ctx context.Context, items []InboundMessage, cp *Checkpoint) ([]DispatchResult, error)
type Checkpoint struct { Key string /* "source" */; StateJSON []byte; ExpectVersion int64 }
```

Semantics: one writer unit **T1-batch**: all items are stored (RAW, connector-0 rows, `ingest_keys` for items with idempotency keys, blob links) **and** the checkpoint row (`connector_state(flow_id, connector, state_json, version)`) is updated with optimistic `ExpectVersion`. Therefore, after a crash either the whole batch and its checkpoint exist, or neither → no gaps and no duplicates for sources whose state is monotonic. Items whose idempotency key already exists are skipped without failing the batch (`ErrDuplicate` per item reported in results). A failed flush leaves the buffer to retry once (transient writer error), else the poll fails.

If the script errors **after** some commits, those commits stay (their checkpoints advance); uncommitted buffered items are discarded and the checkpoint is not advanced beyond the last commit. Scripts should therefore commit in the same order they advance their cursor.

Ingest keys (`ingest_keys(flow_id, key, seen_at)`) generalize `file_seen`; retention `ingest_key_retention` default 30 days; key length ≤ 256 B. Scripts that cannot guarantee monotonic state should use idempotency keys.

### 3.4 Backpressure and ACK

`ctx.emit` blocks (inside the buffer flush) when the flow's ingest gate is full (`engine.md` §5.1) — a slow downstream slows the poller without unbounded buffering; the poll timeout still applies. There is no remote sender, so ACK policies are irrelevant (the connector uses `ON_RECEIPT_STORED` semantics implicitly).

### 3.5 Scheduling and state

- The scheduler uses the engine clock; polls never overlap (`overlap_policy`).
- **Missed ticks** after downtime are not replayed; one poll runs at start (`poll_on_start`).
- Checkpoint is visible/editable by admins in the GUI (JSON editor with version, "reset" action audited); `ctx.state` is a deep copy.
- `ctx.poll_id` (ULID) and `ctx.attempt` (consecutive failure count) are available.

### 3.6 Source health and errors

Failed poll → `Health.last_error` (structured error from §6), metric, alert after 3 consecutive failures; backoff per `on_error`. Script syntax errors are caught at deploy; runtime errors never change the flow state to `ERROR` (`engine.md` §3.4).

---

## 4. Destination (sender)

### 4.1 Properties

| Property | Default | Notes |
|---|---|---|
| `template` | `${message.toString()}` | rendered payload (for scripts that want text); the **structured** message is always available as `msg` |
| `threads` | 1 | queue workers (`engine.md` §7); scripts must be safe for concurrent runs (no reliance on shared mutable state besides `kv`) |
| `limits.timeout` | 60 s | per send attempt |
| `on_script_error` | `error` | for **uncaught plain-string errors**: `error` (non-retryable) or `retry`; structured errors use their `retryable` flag (§4.3) |

### 4.2 `send(msg, ctx)` contract

```lua
function send(msg, ctx)
  local conn = db.open("billing")
  conn:tx(function(tx)
    tx:exec([[MERGE INTO patient AS t USING (SELECT :mrn AS mrn) AS s ON t.mrn = s.mrn
              WHEN MATCHED THEN UPDATE SET family = :family
              WHEN NOT MATCHED THEN INSERT (mrn, family) VALUES (:mrn, :family);]],
            { mrn = msg:get("PID.3.1"), family = msg:get("PID.5.1") })
  end)
  return result.sent("upserted " .. msg:get("PID.3.1"), { rows = 1 })
end
```

`ctx` fields: `message_id`, `connector_id`, `attempt` (1-based), `max_attempts`, `idempotency_key` (`<flow_id>:<message_id>:<connector_id>`; **stable across retries**), `payload` (rendered template, string), `dry_run`, `now()`, `log`, `attach(ref)`, `source_map`, `flow_map`, `connector_map` (read/write), `metadata`.

### 4.3 Outcomes

| Script result | Connector outcome |
|---|---|
| `return nil` / `return result.sent([response[, map]])` | `SENT`; `response` (string/Document) stored as RESPONSE content; `map` merged into `connectorMap` |
| `return result.retry(message[, delay_seconds])` | retryable failure; `delay_seconds` (≤ 1 h) overrides the queue backoff for the next attempt |
| `return result.error(message[, code])` | non-retryable `ERROR` |
| `return result.filtered(reason)` | message marked `FILTERED` for this destination (rare; allowed for late-decision routing) |
| raised structured error (`luastd.md` §4) | `retryable` flag decides; `message` and `code` stored |
| raised plain string / other | per `on_script_error` |
| timeout (`script.md`) | retryable (the work may or may not have happened — idempotency applies) |
| `kind="grant"`, `kind="limit"` | non-retryable |

At-least-once means `send` may run again for the same message after a crash or timeout; scripts must be **idempotent** (use `MERGE`/upsert, natural keys, `ctx.idempotency_key` in external requests, or `kv.flow:set_if_absent(ctx.idempotency_key, 1, {ttl=…})`).

### 4.4 Response handling

A configured response transformer (`transform_response`) receives `resp` built from the returned `response`. The `RESPONSE` stage is stored per flow storage settings.

---

## 5. Test and dry-run behaviour

- **GUI "Run once" (source):** executes `poll` with `ctx.dry_run=true` against **mock profiles** by default: no emits are ingested (they are returned for display), checkpoint is not written, external write functions refuse (`db:exec`, `file:write`, `mail.send`, …) unless the tester is switched to **live mode** by an admin (explicit per-run confirmation; read-only calls hit real systems; audited).
- **GUI "Send test message" (destination):** same mocking rules; with live mode the call is real.
- Unit tests live in libraries (`libraries.md` §7); connector scripts that want unit tests move logic into a library module and keep `poll`/`send` thin.
- `POST /api/v1/flows/{id}/source/poll?dry_run=true` mirrors the GUI action for CI.

---

## 6. Errors, logging, observability

- Error model: `luastd.md` §4 (`kind`, `code`, `retryable`, …). The connector stores `error_text` (truncated 8 KiB, no secrets, no row data) and `error_stack` with Lua line numbers.
- `ctx.log:*` lines go to the flow log ring buffer (capped 100 lines per invocation); DEBUG content logging requires the flow PHI-debug toggle.
- Metrics (labels `flow`, `connector`): `joyconnect_script_poll_total{result}`, `_poll_seconds`, `_poll_items_total`, `_poll_commits_total`, `_poll_duplicates_total`, `_send_total{result}`, `_send_seconds`, `_external_calls_total{module,result}`, `_timeouts_total`, `_checkpoint_version`.
- Alerts: `script_poll_failing` (3 consecutive failures), `script_poll_stalled` (no successful poll for 3 × schedule), `script_send_error_rate`.

---

## 7. Security

1. **No ambient authority:** only granted profiles; scripts cannot name arbitrary hosts or credentials.
2. **Limits and sandbox** as `script.md`; plus per-invocation caps in §2.
3. **Writes** require a profile with `read_only=false` **and** a `write` grant; reviewers see grants in the flow diff.
4. **Idempotency keys and state** never contain secrets by convention; `ctx.state` is stored as plain JSON (≤ 64 KiB) — the GUI warns against storing PHI in checkpoints.
5. **Operator control:** flow pause stops polling at the next tick (running poll completes or times out); `stop(force)` cancels contexts; uncommitted buffers are dropped (safe by §3.3).
6. Script changes follow normal flow revision/RBAC/audit; deployed scripts and pinned libraries are hash-recorded (`libraries.md` §5.2).

---

## 8. Properties summary (schema source: `script.schema.json`)

Source: `script`, `schedule{interval|cron|once}`, `poll_on_start`, `jitter`, `max_messages_per_poll`, `commit_batch`, `state_initial`, `overlap_policy`, `on_error`, `trigger_api`, `limits.*`, `log_level`.
Destination: `script`, `template`, `threads`, `on_script_error`, `limits.*`, `log_level`.

---

## 9. Examples (shipped as templates in `std.templates`)

1. **SQL outbox poller → HL7 flow** (the example in §3.2, with MSSQL `TOP` / PostgreSQL `LIMIT` variants).
2. **REST paginated poller** (`http.client("crm")`, follows `next` links, checkpoints `updated_since`, emits JSON per record with `idempotency_key = id .. ":" .. version`).
3. **Directory/file profile poller** (`file.open("sftp_in")` lists, reads, emits; moves files only after `ctx.commit()` returned — demonstrates "commit then act" ordering).
4. **DB upsert destination** (example in §4.2).
5. **Multi-call destination**: look up a patient via `fhir.client`, then create an Encounter, using `ctx.idempotency_key` in `If-None-Exist`.
6. **E-mail alert destination** (`mail.send`) with domain allow-list.

---

## 10. Tests and acceptance

1. **Poller semantics (simulation harness with fake clock, mock profiles, real SQLite):** checkpoint/ingest atomicity under crash injection at every point of the batch unit (before/after unit commit); duplicate suppression by idempotency key; commit batching; ordering of emitted items; error after partial commits (state advances only to last commit); overlapping tick skipped; trigger API serialization; backoff schedule; `max_messages_per_poll` enforcement.
2. **Destination semantics:** every outcome mapping of §4.3 including structured errors from db/http mocks, timeout classification, `result.retry` delay override, idempotency across retries (`ctx.idempotency_key` stable), `filtered` result.
3. **Limits/sandbox:** timeouts, external call caps, output caps, grant failures, `util.sleep` only in connector contexts, no `os/io`; hostile script matrix from `script.md` §13.2 re-run with the connector environment.
4. **Engine integration:** `DispatchBatch` unit with checkpoint optimistic-concurrency conflict (two pollers racing after a restart → one fails cleanly), backpressure via the ingest gate, interplay with queues (destination retries), recovery after crash.
5. **GUI/API:** dry-run never ingests/writes (property test with write-capable mocks), live mode gating and audit, checkpoint viewer/reset audit.
6. **Fuzz/property:** random item/emit/commit/error sequences against a model of "stored items = committed items; checkpoint = last commit" (no loss, no duplicates by key).
7. **Benchmarks:** poll emitting 10,000 small items ≤ 3 s end to end (reference machine); `send` overhead (excluding external calls) ≤ 1 ms p99.
8. **Acceptance:** all green under `-race`; coverage ≥ 85 %; `go vet`/`staticcheck` clean; templates in §9 deploy and run in CI against containerized SQL Server/PostgreSQL and a fake HTTP API.

---

## 11. Amendments to apply elsewhere

1. `engine.md` §5.5 now defines `DispatchBatch`, `InboundMessage.Blobs`, `ingest_keys` and `connector_state` (applied).
2. `luastd.md` §10: `ctx.idempotency_key`, `ctx.emit`, `ctx.commit` are connector-only fields (documented there).
3. `SPEC.md` §6/§7: list the `script` connector among built-ins; §9 API gains `source/poll` and checkpoint endpoints; §10 GUI gains a checkpoint viewer.
