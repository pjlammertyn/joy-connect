<!-- SPDX-License-Identifier: MPL-2.0 -->

# Scripting, Standard Library, Connection Profiles & Debugging

This guide covers Joy Connect's sandboxed scripting runtime (Lua 5.1 and JavaScript), `msg` / `ctx` APIs, connection profiles and standing **Flow Grants**, built-in and granted modules, shipped `std.*` packs, custom libraries, static lint rules, and interactive DAG/library debugging.

For Flow DAG execution, see [flows-and-engine.md](flows-and-engine.md). For REST APIs and one-time `security.four_eyes` Approvals, see [api-and-security.md](api-and-security.md).

---

## 1. Runtimes & Sandbox Modes

Joy Connect executes scripts inside three selectable sandbox modes (see [architecture.md](architecture.md) §4):

- **`inprocess`** (default): pooled Lua 5.1 (`gopher-lua`) and JavaScript (`goja`) VMs.
- **`wasm`**: WASI guest isolation via `wazero`.
- **`subprocess`**: isolated `script-worker` process boundary.

### 1.1 Sandbox & Safety

- **Removed globals:** `os`, `io`, `debug`, `dofile`, `loadfile`, binary-chunk `load`, `collectgarbage` (stubbed), and arbitrary `package` / `require` (only engine-provided modules and attached libraries resolve).
- **No ambient authority:** scripts have zero direct network or filesystem access. All external I/O goes through **Connection Profiles** with explicit **Flow Grants** (§4).
- **Resource limits per invocation:** wall-clock timeout (default `5s` via `LState.SetContext`), Lua stack/call-stack caps (`RegistryMaxSize`, `CallStackSize`), size caps on engine bindings (input/output ≤ `16 MiB`, depth ≤ `64`, result tables ≤ `1,000,000` elements), and RE2 regex safety (no backtracking ReDoS).

---

## 2. Script Types & Entry Points

Each script is a Lua 5.1 chunk or JavaScript module defining a well-known entry point. `spec.script_language` sets the flow default (`"lua"` or `"js"`, default `"lua"`), with optional per-step, per-hook, per-response-transformer, and per-script-connector overrides:

| Script role | Entry point | Return value |
| --- | --- | --- |
| Input/output/edge **filter** | `function filter(msg, ctx)` | `true` = accept, `false` = filter out. Error → `ERROR`. |
| Input/output/edge **transformer** | `function transform(msg, ctx)` | Optional Document/string replacing output; `nil` keeps mutated `msg`. |
| **Response transformer** | `function transform_response(resp, ctx)` | Optional status override: `"SENT"`, `"QUEUED"`, `"ERROR"`. |
| **Preprocessor** | `function preprocess(raw, ctx)` | New raw string (`nil` = unchanged). |
| **Postprocessor** | `function postprocess(ctx)` | none |
| **Deploy / Undeploy** | `function on_deploy(ctx)` / `function on_undeploy(ctx)` | none |
| **Source ACK builder** | `function build_ack(msg, ctx, status, err)` | ACK string |
| **Script connector** | `function poll(ctx)` / `function send(msg, ctx)` | See [connectors-and-datatypes.md](connectors-and-datatypes.md) §8 |

Simple GUI rule lists (conditions and field mappings) compile to inspectable Lua or JavaScript matching the selected step language ("convert to script").

---

## 3. `msg` & `ctx` APIs

### 3.1 `msg` (Uniform Document API)

```lua
msg:get(path)            -- string|nil (first match)
msg:get_all(path)        -- table of strings
msg:set(path, value)     -- creates missing nodes
msg:delete(path)
msg:exists(path)         -- bool
msg:count(path)          -- number of matches (e.g. "OBX")
msg:each(path)           -- iterator over matches
msg:clone()
msg:to_string()
msg:type()               -- "hl7v2" | "json" | "xml" | "fhir" | "dicom" | "raw"
```

- **HL7 v2 extras:** `msg:add_segment(str, after?)`, `msg:remove_segment(name, index?)`, `msg:get_raw(path)`, `msg:set_raw(path, value)`, `msg:set_null(path)` / `msg:is_null(path)` (`""`), `msg:ack(code, text)`.
- **JSON extras:** `msg:to_table()`, `msg:from_table(t)`.
- **XML extras:** `msg:set_attr(path, name, value)`, `msg:append(path, xml_string)`.

### 3.2 `ctx`

```lua
ctx.message_id, ctx.connector_id, ctx.flow_id, ctx.flow_name
ctx.connector_name, ctx.received_at       -- RFC 3339 string
ctx.source_map:get(k)                     -- read-only
ctx.flow_map:get(k) / :set(k, v)
ctx.connector_map:get(k) / :set(k, v)
ctx.response_map:get(name)
ctx.metadata:set(column, value)           -- typed; undeclared column or type mismatch errors
ctx.config:get(key)                       -- configMap
ctx.global_flow_map / ctx.global_map      -- :get / :set / :delete
ctx.log:info(...) / :warn(...) / :error(...) / :debug(...)
```

---

## 4. Connection Profiles & Flow Grants (`internal/connections`)

Scripts reach external systems **only** through named **Connection Profiles** (zero credentials or hostnames hard-coded in Lua).

### 4.1 Eight Profile Kinds

| Kind | Configuration Highlights |
| --- | --- |
| `db` | `driver`, `host`, `port`, `database`, `username`, `password_ref`, `read_only`, TLS |
| `http` | `base_url`, TLS, auth provider, egress policy (`allowed_hosts`, `deny_private`), timeouts |
| `fhir` | `base_url`, `version` (`R4`/`R5`), SMART/OAuth settings, `prefer`, `validator_url` |
| `smtp` | relay `host`, `port`, `encryption`, auth secret ref, `from`, `allowed_recipient_domains` |
| `dicom_ae` | remote `ae_title`, `host`, `port`, local `calling_ae`, TLS, `max_pdu`, timeouts |
| `file` | `scheme` (`local | sftp | smb`), `base_dir`, backend auth/host-key/signing options, `read_only` |
| `grpc_descriptors` | uploaded protobuf descriptor set |
| `wsdl` | uploaded WSDL + operation catalog |

Saving validates schema, secret existence (`secret:<name>` / `${secret:<name>}`), host syntax, and egress policy. **Test connection** runs a minimal safe probe (DB `SELECT 1`, HTTP `HEAD/GET`, SMTP `EHLO`, File list base dir, DICOM `C-ECHO`, FHIR `GET /metadata`) returning negotiated security parameters without exposing data.

### 4.2 Standing Runtime Flow Grants

A **Flow Grant** is a **standing runtime permission** authorizing a specific Flow (and its scripts/connectors) to access a named Connection Profile with scoped capabilities until explicitly revoked (with built-in dual control: `approved_by != requested_by`).

```yaml
spec:
  grants:
    - { profile: hisdb,     modes: [read] }
    - { profile: pacs_main, modes: [c_echo, c_find, c_move] }
    - { profile: mailer,    modes: [send], limits: { per_hour: 20 } }
```

- **Capability modes per kind:** `db: read|write`, `http: request`, `smtp: send`, `file: read|write|delete`, `dicom_ae: c_echo|c_find|c_move|c_get|c_store|worklist`, `fhir: read|write|operation`, `grpc/soap: call`, `flow: send|call`.
- `db` `write` mode additionally requires `read_only = false` on the profile.
- Pending unapproved grants block deploy with `ErrGrantPending`.
- Libraries declare `requires` profiles but **never** carry grants — the calling flow's grants apply.
- Static lint rule `L007` flags ungranted literal profile names; runtime enforcement is authoritative.
- **Distinct from Four-Eyes Approvals:** Flow Grants stay active at runtime until revoked (**Connections → Flow Grants**). One-time administrative `security.four_eyes` tickets (**Administration → Approvals**, consumed once via `X-Approval-Id`) are documented in [api-and-security.md](api-and-security.md) §4.6.

### 4.3 Hot-Path vs Connector Call Limits

| Script kind | External call limits |
| --- | --- |
| `filter`, `transformer`, `response_transformer`, `preprocess`, `postprocess` | Allowed only if granted (GUI warns). ≤ `20` external calls/invocation, ≤ `5s` per call, ≤ `4s` total sum inside script timeout. |
| `on_deploy` / `on_undeploy` | `60s` total. |
| `script-poller` / `script-sender` | `5m` poll / `60s` send defaults; ≤ `1,000` external calls. |

---

## 5. Lua Standard Library & Error Model

### 5.1 Error Model

Data/runtime errors return `value|nil, err` where `err` is a structured table (`__tostring` implemented, no secrets or row data leaked):

```lua
{
  kind = "db"|"http"|"soap"|"graphql"|"grpc"|"fhir"|"dicom"|"file"|"mail"|"flow"|"grant"|"limit"|"parse"|"validation"|"kv"|"crypto",
  code = "timeout"|"connection"|"auth"|"not_found"|"conflict"|"constraint"|"syntax"|"circuit_open"|...,
  message = "...",
  retryable = true|false,
  status = 503,       -- HTTP, gRPC, DICOM status when applicable
  detail = { ... }    -- size-capped (e.g. SOAP fault, FHIR OperationOutcome issues)
}
```

Shared conventions: `json.null` sentinel for SQL/JSON nulls; integers outside ±2⁵³ cross as strings; pure functions are deterministic with injectable clock/RNG; `time` objects accept RFC 3339 or HL7 TS.

### 5.2 Built-in Pure Modules

| Module | Contents |
| --- | --- |
| `string`, `table`, `math` | Lua 5.1 standard subset (unsafe functions removed) |
| `json` | `decode`, `encode`, `null` |
| `xml` | `parse`, `serialize`, `xpath` |
| `hl7` | `parse`, `new`, `escape`, `unescape`, `ack`, `datetime` helpers |
| `convert` | `hl7_to_xml`, `xml_to_hl7`, `hl7_to_json`, `xml_to_json`, `json_to_xml` |
| `csv` | Parse/serialize CSV tables |
| `time` | `now`, `format`, `parse`, `add` |
| `utf8`, `text` | UTF-8 string utilities (`len`, `sub`, `upper`, `lower`, `codepoints`, etc.) |
| `base64`, `hex`, `hash`, `uuid` | `sha256`, `sha1`, `md5`, `hmac_sha256`, UUID generation |
| `regexp` | RE2 syntax (`match`, `find`, `gsub` — ReDoS-safe) |
| `lookup` | GUI-managed code-system lookup tables (`lookup.get("table", key, default)`) |
| `template` | `${var}` substitution helper |
| `validate`, `util`, `compress`, `crypto`, `jwt` | Validation helpers, utilities, bounded compression, crypto/JWT |
| `kv`, `metrics`, `alert` | Namespaced KV (`kv.global` requires `kv_global` grant), bounded-cardinality metrics, alerts |
| `retry`, `result`, `errors` | Retry and structured error helpers |

### 5.3 Granted External Modules

Require an approved Flow Grant for the named profile:

- `db` (`db.open(profile)`): parameterized queries, `exec` (requires `write` + `read_only=false`), no multi-statement batches unless `allow_batches=true`.
- `http`, `soap`, `graphql`, `grpc`: outbound web clients respecting egress policy.
- `file` (`file.open(profile)`): `list`, `read`, `read_lines`, `write`, `move`, `delete`, `exists` strictly confined to profile `base_dir`.
- `mail` (`mail.send(profile, msg)`): ≤ 20 recipients, `allowed_recipient_domains` allow-list, CR/LF header injection blocked, attachments ≤ 10 MiB, `per_hour` rate limit, bodies never logged.
- `fhir`, `dicom`: protocol helpers matching connector specs.
- `blob`: content-addressed large-attachment access.
- `flow`: `flow.send` / `flow.call` (script connectors & destination scripts only; requires `accept_from` `lua:<flow>`).

### 5.4 Shipped Read-Only `std.*` Packs

Versioned with the engine (users may fork into custom libraries):

| Pack | Purpose |
| --- | --- |
| `std.hl7util` | `get_patient`, `normalize_phone`, `parse_xpn/xad/cx`, `build_adt/oru`, segment helpers, `ack_error` |
| `std.v2tofhir` | Starter HL7 v2 → FHIR mappings (`PID→Patient`, `PV1→Encounter`, `OBX→Observation`, `ORC/OBR`, `MSH`) |
| `std.datefmt` | `hl7_to_iso`, `iso_to_hl7`, `age_at`, `business_days` |
| `std.codes` | `lookup`-backed code translation and common lab unit conversion |
| `std.dicomutil` | `patient_name_to_hl7`, `uid_from_oid`, `study_description_clean`, de-ID presets |
| `std.sqlutil` | `upsert_sql`, `batch_insert`, paging helpers |

Every native function ships LuaLS doc annotations (`---@param`, `---@return`, etc.) powering CodeMirror autocomplete and hover help.

---

## 6. Static Lint Rules (`POST /api/v1/scripts/lint`)

| Code | Severity | Rule |
| --- | --- | --- |
| `L001` | error | Syntax error (blocks save) |
| `L002` | warning | Assignment to undeclared global other than entry point (missing `local`) |
| `L003` | warning | Entry point missing or wrong parameter count |
| `L004` | warning | `ctx.metadata:set` using an undeclared literal column name |
| `L005` | warning | Removed/forbidden global (`os`, `io`, `load`, `print`, …; blocks save if `strict_lint`) |
| `L006` | info | Unreachable code after `return` |
| `L007` | warning | External module call referencing a literal profile name without a matching Flow Grant |

---

## 7. Custom Libraries (`internal/library`)

- Named Lua or JavaScript modules (`require("lib.name")`) stored in `library_versions` with a `language` column (`"lua"` or `"js"`, default `"lua"`, added in migration `0015_library_language.sql`), immutable **published** versions, and mutable **draft** versions (409 on attempting to overwrite a published version).
- JavaScript libraries support CommonJS (`exports.*` / `module.exports`) or `return { ... }` exports; offline unit tests expose `assert` and `mocks`, and GitOps export/import uses `modules/init.lua` / `tests/lib_test.lua` for Lua and `modules/init.js` / `tests/lib_test.js` for JavaScript.
- Loaded once per VM with allowed globals (no `msg`/`ctx`); must not hold per-message state.
- **API endpoints:**
  - `GET/POST /api/v1/library-versions` (list `std.*` + custom; save draft)
  - `POST /api/v1/library-versions/{name}/{version}/publish`
  - `POST /api/v1/library-versions/{name}/{version}/test` (offline unit tests with mocks)
  - `GET /api/v1/library-versions/{name}/where-used`
  - `DELETE /api/v1/library-versions/{name}[/{version}]` (forbids `std.*`)
  - `POST /api/v1/debug/library-sessions` (Designer BFF only — live simulation & module debugger)
- Deployed flows, dry-runs, and interactive debuggers resolve `require(...)` from embedded `std.*` packs and published `library_versions` (newest published wins), automatically filtering attached libraries to match the script's language so Lua `std.*` packs remain isolated from JavaScript runtimes and vice versa.

---

## 8. Interactive Debugging & DAG Simulation

Available exclusively through `joy-connect-designer` (blocked in Viewer BFF):

- **Zero production overhead:** pooled production VMs never install a debug hook. Debugging spins up an isolated, non-pooled `gopher-lua` `LState` or `goja` JavaScript runtime (in-process or WASM) with dry-run mocks.
- **Breakpoint targeting (`BreakpointTarget`):** `Scope` (`"flow" | "node" | "library"`), `NodeID`, `Role` (`filter`, `transformer`, `response_transformer`, `preprocess`, `postprocess`, `build_ack`, `source`, `dest`, or library name), 1-based `Line`, optional `Condition` (in the target's language, Lua or JavaScript), and `Enabled`. Mutate live via `PUT /api/v1/debug/sessions/{sid}/breakpoints`.
- **Stepping commands:** `continue`, `step_over`, `step_into` (steps into helpers and `require("lib.*")`), `step_out`, `stop`.
- **Inspection & caps:** captures active target, traversed DAG path, call stack frames, locals + upvalues (max depth `6`, max `256` values), `ctx.flowMap`, `ctx.nodeMap`, `ctx.metadata`, logs, and `msg` snapshot.
- **Watch evaluation** (`POST /api/v1/debug/sessions/{sid}/eval`) runs in a read-only proxy with a `100ms` timeout. Sessions auto-expire after `5m` idle and are capped at `4` concurrent debug sessions per engine (configurable).
