# Package spec: `internal/script`

Parent: `SPEC.md` §5 (Scripting), §3.4 (maps), §3.6 (metadata columns), §8.5 (typed fields).
Depends on: `internal/datatype/*` (Document types, see `hl7v2.md`), `internal/message`, lookup/code-library stores.
Status: Draft v0.1. Behavioural contract; the sandbox matrix in §13.2 and the vectors in §13.1 are the acceptance criteria.

---

## 1. Scope and threat model

In scope: compiling and running Lua filters, transformers, response transformers, pre/post-processors, deploy/undeploy scripts and the optional ACK builder (SPEC §5.2) with a sandboxed, pooled `gopher-lua` runtime; the engine-provided Lua API (`msg`, `ctx`, standard modules); error reporting; the rule-list (GUI) → Lua compiler; static lint.

Out of scope: the JavaScript engine (later, same `Engine` interface), connectors, storage.

**Threat model (important and deliberately modest).** Scripts are written by authenticated *flow developers* (RBAC, audited). The sandbox protects the engine against **accidents and moderately careless code**: infinite loops, runaway recursion, huge strings, accidental global state, access to the OS/filesystem/network, and cross-message state leakage. It is **not** a security boundary against a determined hostile developer: `gopher-lua` runs in the engine's process and **cannot enforce a per-VM Go heap limit or an instruction budget** (no debug hook). Memory exhaustion by pure-Lua allocation loops is bounded only by the wall-clock timeout, `GOMEMLIMIT`, and the cooperative caps in §8. Deployments that need a hard boundary for untrusted script authors must wait for the out-of-process runner (listed under "Later" in SPEC §16). This limitation is shown in the GUI's script editor help and in the admin docs.

---

## 2. Engine interface

```go
package script

type Kind uint8 // Filter, Transformer, ResponseTransformer, Preprocessor, Postprocessor, Deploy, Undeploy, AckBuilder

type Source struct {
    Name   string // "flow/<name>/source/filter" — shown in errors
    Kind   Kind
    Code   string // Lua chunk text
    Hash   string // sha256 of Code + library versions, cache key
}

type Engine interface {
    // Compile parses and compiles; returns *SyntaxError / *LintReport. No VM is created.
    Compile(src Source, libs LibraryResolver) (*Compiled, error)
    // NewPool creates a bounded VM pool for one compiled script.
    NewPool(c *Compiled, opt PoolOptions, env Env) (*Pool, error)
}

type Pool struct{ /* ... */ }
func (p *Pool) Run(ctx context.Context, in Input) (Output, error)
func (p *Pool) Close() error

type PoolOptions struct {
    Size          int           // max concurrent VMs (default 8)
    AcquireWait   time.Duration // wait for a free VM before ErrBusy (default 5 s)
    Timeout       time.Duration // per invocation (default 5 s)
    RecycleAfter  int           // discard a VM after N invocations (default 10_000)
    Limits        Limits        // §8
}

type Input struct {
    Msg      datatype.Document   // inbound (or outbound for response transformer)
    Raw      []byte              // preprocessor input
    Ctx      *Context            // §6.2
    Resp     *Response           // response transformer
}
type Output struct {
    Accept   *bool               // filter result
    Doc      datatype.Document   // transformer output document (may be the mutated input)
    Text     *string             // preprocessor / ack result
    Status   string              // response transformer override ("" = none)
    Logs     []LogLine
    Duration time.Duration
}
```

Errors are `*script.Error` (§9). `Run` never panics: Go panics inside bindings are recovered and returned as `Kind=Internal` errors; the VM is discarded.

---

## 3. Compilation and caching

1. **Parse** with `gopher-lua`'s parser to an AST; syntax errors → `SyntaxError{Script, Line, Col, Msg}` at **deploy/save time** (never at message time).
2. **Lint** (§11) over the AST → `LintReport` (warnings, never blocking unless `strict_lint` is on).
3. **Compile** to a `*lua.FunctionProto` once per `(script Hash)`; protos are immutable and **shared across all VMs** of the pool and across deploys with the same hash (in-memory cache, LRU 1,024 entries).
4. **Entry point check:** the chunk must define the required global function for its `Kind` (`filter`, `transform`, `transform_response`, `preprocess`, `postprocess`, `on_deploy`, `on_undeploy`, `build_ack`). This is checked at deploy by running the chunk **once** in a throwaway VM with a "definition-only" environment (module functions available, `msg`/`ctx` absent) under the normal limits; top-level code that touches `ctx`/`msg` fails here, which is intended: chunks may only define functions and constants at top level.
5. Chunk top-level code runs **once per VM creation** (to define functions/constants), not per message.

---

## 4. VM pool and invocation lifecycle

```
Run(ctx, in):
  vm := pool.Acquire(AcquireWait)              // ErrBusy when exhausted
  env := vm.NewInvocationEnv()                 // §5.1: fresh table, __index -> frozen base env
  bind msg, ctx, helpers into env (userdata, not copies)
  L.SetContext(callCtx with Timeout)           // cooperative preemption
  fn := L.NewFunctionFromProto(proto); L.SetFEnv(fn, env); run top-level once per VM (cached "entry" closure)
  err := L.PCall(entry(args))
  convert return value per Kind (§7)
  vm.Release(err)                              // discard VM when err != nil, on timeout, or after RecycleAfter
```

Rules:

- A VM serves **one invocation at a time**; there is no shared mutable Lua state between concurrent invocations. State intentionally shared between invocations is only through the thread-safe maps (SPEC §3.4) and lookup tables.
- **Fresh environment per invocation** guarantees that globals assigned by one message are not visible to the next, even in the same VM (verified by test §13.1 V9).
- VMs are created lazily up to `Size`, each with `SkipOpenLibs=true` and only the libraries in §5.2 opened.
- After **any** error (Lua error, timeout, limit hit, panic), the VM is closed and replaced; a clean VM is retained and reused up to `RecycleAfter` invocations.
- `Pool.Close()` waits for in-flight invocations (bounded by their timeouts) then closes all VMs.

---

## 5. Environment and sandbox

### 5.1 Environment construction

- `base`: one **frozen** table per VM containing exactly the allowed globals (§5.2). Each module table in it (`string`, `table`, `math`, `json`, …) is a **read-only proxy**: an empty table with `__index` → real module and `__newindex` raising `attempt to modify a read-only table`, `__metatable = false` (so `getmetatable`/`setmetatable` cannot be used to tamper).
- Per invocation: `env = {}` with metatable `{__index = base}`. Assignments by scripts land in `env` and vanish afterwards.
- The **string metatable** (which `("x"):upper()` uses) is protected: its `__metatable` field is set to a non-table value so `getmetatable("")` does not return the real table; scripts can call string methods but cannot alter `getmetatable("").__index`.
- `_G` and `_ENV`-like access: `_G` in the script's environment is `env` itself (not the real globals); `setfenv`/`getfenv` are **removed**.

### 5.2 Allowed globals

| Allowed | Notes |
|---|---|
| `assert`, `error`, `ipairs`, `pairs`, `next`, `pcall`, `xpcall`, `select`, `tonumber`, `tostring`, `type`, `unpack`, `rawget`, `rawset`, `rawequal`, `rawlen` (via `#`), `setmetatable`, `getmetatable` | `setmetatable`/`getmetatable` work on script-created tables; they refuse userdata and protected tables |
| `string` | with replaced functions (§8): `rep`, `format`, `find`, `match`, `gmatch`, `gsub` wrapped with caps; others as in Lua 5.1 |
| `table` | `insert`, `remove`, `concat` (capped), `sort`, `maxn`, `getn`, `unpack` |
| `math` | all except `math.randomseed` side effects shared across VMs; `math.random` is seeded per VM from `crypto/rand` |
| `coroutine` | `create`, `resume`, `yield`, `status`, `wrap`, `running` (subject to the same context/timeout) |
| `json`, `xml`, `hl7`, `convert`, `time`, `utf8`, `base64`, `hex`, `hash`, `uuid`, `regexp`, `lookup`, `template` | §10 |
| `require` | restricted loader (§12) |
| `msg`, `ctx`, `resp`, `raw` | per entry-point arguments (function parameters, not globals) |

**Removed/absent:** `os`, `io`, `debug`, `package`, `dofile`, `loadfile`, `load`, `loadstring`, `loadlib`, `module`, `collectgarbage` (replaced by a no-op returning 0), `print` (replaced by `ctx.log`), `gcinfo`, `newproxy`, `getfenv`, `setfenv`, `string.dump`, `os.exit`-like functions, any function that can reach Go reflection.

### 5.3 No ambient authority

Scripts have no network, filesystem, process, environment-variable or clock-skew access beyond the modules above. `time.now()` reads the engine's injected clock. Future `http`/`secret` modules would be opt-in per flow with allow-lists.

---

## 6. API bindings

### 6.1 Documents (`msg`)

`msg` is userdata wrapping a `datatype.Document`. Methods per SPEC §5.3 with these exact semantics (HL7 specifics in `hl7v2.md`):

| Method | Returns | Errors |
|---|---|---|
| `msg:get(path)` | `string` or `nil` | invalid path → Lua error `bad path: …` |
| `msg:get_all(path)` | array table of strings | same |
| `msg:set(path, value)` | `msg` (chainable) | value must be string, number, boolean (stringified: integers without exponent) or `nil` (= delete for non-HL7 types; for HL7 use `delete`); other types → error |
| `msg:delete(path)` | `msg` | |
| `msg:exists(path)` / `msg:count(path)` | `boolean` / `integer` | |
| `msg:each(path)` | iterator yielding **node** userdata with `node:get(rel)`, `node:path()` | |
| `msg:clone()` | new `msg` | |
| `msg:to_string()` / `tostring(msg)` | serialized text | |
| `msg:type()` | `"hl7v2"|"json"|"xml"|"raw"` | |

Type-specific extras exactly as in SPEC §5.3 (+ `set_raw`, `set_null`, `is_null` for HL7). Calling an extra on the wrong type → error `method X not supported for <type>`.

A transformer's **output document** is created from `outbound_type`; if it equals the inbound type the (mutated) `msg` is used unless the function returns something else (§7).

### 6.2 `ctx`

| Field | Type | Notes |
|---|---|---|
| `ctx.message_id`, `ctx.connector_id` | integer | |
| `ctx.flow_id`, `ctx.flow_name`, `ctx.connector_name` | string | |
| `ctx.received_at` | string RFC 3339 (ns) | |
| `ctx.source_map` | map (read-only) | |
| `ctx.flow_map`, `ctx.connector_map` | map (read/write) | per message / per connector message; persisted with the message when maps are stored |
| `ctx.response_map` | map | `get(name)` returns response text or nil |
| `ctx.global_flow_map`, `ctx.global_map` | map (thread-safe) | in-memory only; see limits §8 |
| `ctx.config` | map (read-only) | `configMap` |
| `ctx.metadata` | typed setter | `ctx.metadata:set(name, value)` (§6.3), `ctx.metadata:get(name)` |
| `ctx.log` | logger | `debug/info/warn/error(...)`: arguments joined with a space, non-strings stringified; limits §8 |

**Map methods:** `get(key[, default])`, `set(key, value)`, `delete(key)`, `has(key)`, `keys()`. Keys are strings (≤ 256 B). Values: `nil`, boolean, number, string, or **plain tables of those** (nested, no functions/userdata/cycles); stored as JSON; size cap per value 64 KiB (`limits.map_value_bytes`). Numbers are stored as JSON numbers (integers beyond 2^53 → error; use strings).

### 6.3 Metadata typing

`ctx.metadata:set(name, value)`:

- `name` must be a declared column (or system field allowed for scripts: none); unknown → error `unknown metadata column 'x'` (**script error**, ERROR status).
- Conversion by column type:

| Column type | Accepted Lua values | Rules |
|---|---|---|
| String | string, number, boolean | numbers: integers as decimal, non-integers via `%.17g`; max 4 KiB |
| Int | number with integral value in int64 range, or numeric string | otherwise error |
| Double | number or numeric string | NaN/Inf → error |
| Bool | boolean, `"true"/"false"/"1"/"0"`, number 0/1 | |
| Timestamp | HL7 TS string, RFC 3339 string, or `hl7.datetime(...)`/`time.*` object | numbers are **not** accepted (ambiguous unit) |

- `nil` clears the value (NULL). Setting the same column twice keeps the last value.
- Per invocation at most `limits.max_metadata_sets` (default 256) calls.

### 6.4 Conversion rules Go ↔ Lua

- Strings are byte-transparent; invalid UTF-8 is allowed and preserved.
- Lua numbers are `float64`; integers beyond ±2^53 returned by the engine to Lua are passed as **strings** (e.g. 64-bit IDs).
- `json.null` is a unique sentinel userdata (`== json.null` works; `type()` is `"userdata"`); JSON `null` inside `json.decode` tables becomes `json.null`, never `nil` (so keys survive).
- Lua tables → JSON: see §10.1.

---

## 7. Entry points: arguments and return values

| Kind | Call | Return handling |
|---|---|---|
| Filter | `filter(msg, ctx)` | **must** return a boolean (`true` = accept). `nil`/non-boolean → error `filter must return true or false` (prevents accidental drops). |
| Transformer | `transform(msg, ctx)` | `nil` → output = mutated `msg` if outbound type = inbound type, else error `transformer must return an <outbound_type> value`. A `msg`-type Document → used. A **string** → parsed as the outbound type (parse failure → error; `raw` outbound accepts any string). A **table** → allowed only if `outbound_type = json`, encoded with `json.encode`. Anything else → error. |
| Response transformer | `transform_response(resp, ctx)` | `nil` (no change) or `"SENT"`, `"QUEUED"`, `"ERROR"`; others → error. `resp` is a Document if the response parses as the destination's response type, else a `raw` Document (`resp:to_string()`); plus `resp.status` (connector-specific, e.g. `MSA-1`) and `resp.text`. |
| Preprocessor | `preprocess(raw, ctx)` | `raw` is a Lua string; return a string or `nil` (unchanged). |
| Postprocessor | `postprocess(ctx)` | return value ignored. |
| Deploy/Undeploy | `on_deploy(ctx)` / `on_undeploy(ctx)` | ignored; errors fail the deploy (deploy) or are logged (undeploy). `ctx` here has no message fields. |
| ACK builder | `build_ack(msg, ctx, code, text)` | string (a complete ACK) or `nil` → default builder. |

Multiple return values: only the first is used.

---

## 8. Limits and enforcement

| Limit | Default | Mechanism | Hit → |
|---|---|---|---|
| Wall-clock per invocation | 5 s | `L.SetContext(ctxWithTimeout)`; the VM checks it in the interpreter loop | `Kind=Timeout`, VM discarded |
| Lua stack / call depth | `CallStackSize` 200 frames; `RegistryMaxSize` 1 Mi values | `lua.Options` | `Kind=Limit` ("stack overflow") |
| String length | 16 MiB | wrapped `string.rep/format/gsub/…`, `table.concat`, binding results | `Kind=Limit` |
| Pattern matching | pattern ≤ 256 B, subject ≤ 1 MiB, max 100,000 match steps | wrappers around `string.find/match/gmatch/gsub` (Lua patterns backtrack inside Go and are **not** preemptible by the context); steps counted by a patched matcher or rejected by size if not countable | `Kind=Limit` |
| `regexp` module | RE2 (linear time) | Go `regexp`; subject ≤ 16 MiB; compiled-pattern cache 256 entries | error |
| Tables built by bindings | ≤ 1,000,000 elements per call | `get_all`, `json.decode`, `xml.xpath`… | `Kind=Limit` |
| `json.decode` | depth 64, size 32 MiB | | error |
| Output document | ≤ `max_message_size` of the flow | check after run | `Kind=Limit` |
| Logs | 100 lines/invocation, 4 KiB/line | truncation + `...(truncated)` marker | — |
| Metadata sets | 256 | | error |
| Map value | 64 KiB; `global_map` total 64 MiB, `global_flow_map` 16 MiB per flow | accounted on `set` | error |
| Heap | **not enforceable per VM** | process `GOMEMLIMIT`; VM discarded after timeouts/errors; pool size bounds concurrency | documented limitation (§1) |

`Limits` is configurable per engine and overridable per flow by `admin` only.

---

## 9. Errors

```go
type Error struct {
    Kind     ErrKind // Syntax, Runtime, Timeout, Limit, API, Internal, Busy, Deploy
    Script   string  // Source.Name
    Line     int     // 1-based, 0 if unknown
    Message  string  // Lua message without the "script:line:" prefix
    Stack    []Frame // trimmed Lua traceback: {Func, Script, Line}
    Cause    error
}
```

- Lua error messages are reformatted as `<script name>:<line>: <message>`; internal Go frames are never exposed (`IncludeGoStackTrace=false`).
- `error("text")` → Runtime with that text; `error({message="text", code="E42"})` → Runtime with message and `Code` (optional field) retained.
- Message content (PHI) must not be embedded by the engine in error text; script authors' own messages are their responsibility. Stored `error_trace` is truncated to 8 KiB.
- `Busy` (no VM available) is **retryable**; Syntax/Limit/Timeout/Runtime/API errors are not (they mark the connector message `ERROR`).

---

## 10. Standard modules (normative signatures)

All functions raise Lua errors on programmer mistakes (wrong argument types) and return `nil, err` for **data** errors (bad input text).

### 10.1 `json`

| Function | Behaviour |
|---|---|
| `json.decode(text) → value\|nil, err` | Objects → tables; arrays → tables with `json.array_mt`; objects carry `json.object_mt`; `null` → `json.null`; numbers → Lua numbers, but integers outside ±2^53 → strings (`opts.big_as_string` default true). Key order is **not** preserved (use `json.parse` for that). |
| `json.encode(value[, opts]) → string` | Tables with keys `1..n` (no holes) and no `object_mt` → arrays; otherwise objects with **keys sorted bytewise** (deterministic output). Empty table → `{}` unless `json.array_mt`/`json.array()`. `nil` values are omitted; `json.null` → `null`; NaN/Inf → error; `opts.indent` pretty-prints. Cycles → error. |
| `json.parse(text) → Document\|nil, err` | Lossless Document (order and number text preserved), same API as `msg`. |
| `json.array([t]) / json.object([t])` | mark a table as array/object. |
| `json.null` | sentinel. |

### 10.2 `xml`

`xml.parse(text) → Document|nil, err` (XXE-safe, §4.3 of SPEC); `xml.serialize(doc[, {indent=string}]) → string`; `xml.xpath(doc_or_text, expr[, ns_map]) → array of strings` (XPath subset of SPEC §4.3); `xml.escape(s)`, `xml.unescape(s)`.

### 10.3 `hl7`

`hl7.parse(text[, {strict=bool}]) → Document|nil, err`; `hl7.new([delims]) → Document`; `hl7.escape(s[, delims])`, `hl7.unescape(s[, delims])`; `hl7.ack(msg, code[, text]) → Document` (hl7v2 `BuildACK`); `hl7.datetime(s[, zone]) → TS|nil, err` with `ts:format(go_layout)`, `ts:unix()`, `ts:add(seconds)`, `ts:precision()`, `tostring(ts)` (HL7 form); `hl7.now([zone]) → TS`; `hl7.format(ts_or_unix, precision[, zone]) → string`.

### 10.4 `convert`

`convert.hl7_to_xml(doc)`, `convert.xml_to_hl7(doc)`, `convert.hl7_to_json(doc)`, `convert.xml_to_json(doc)`, `convert.json_to_xml(doc)` → Document or `nil, err` (mapping rules in SPEC §4.5; each has a golden test file under `testdata/convert/`).

### 10.5 `time`

`time.now() → T`; `time.parse(text, layout[, zone]) → T|nil, err` (Go reference layouts **or** strftime-style layouts when the layout contains `%`); `T:format(layout)`, `T:unix()`, `T:unix_ms()`, `T:add(seconds)`, `T:date()`; `time.zone(name) → zone|nil, err`. `time.now` uses the engine clock (injectable in tests).

### 10.6 `utf8`

`utf8.len(s)` (nil, pos on invalid), `utf8.sub(s, i, j)` (codepoint indices, 1-based, negatives allowed), `utf8.upper(s)`, `utf8.lower(s)`, `utf8.codepoints(s) → array`, `utf8.char(...)`, `utf8.valid(s)`.

### 10.7 Encoding and hashing

`base64.encode(s[, {url=bool, pad=bool}])`, `base64.decode(s) → string|nil, err`; `hex.encode(s)`, `hex.decode(s)`; `hash.sha256(s)`, `hash.sha1(s)`, `hash.md5(s)` (hex strings; sha1/md5 flagged "legacy" in docs), `hash.hmac_sha256(key, s)` (hex), `hash.sha256_raw(s)` (binary); `uuid.v4()`, `uuid.v7()`.

### 10.8 `regexp`

RE2 syntax. `regexp.match(pattern, s) → captures|nil` (array of capture groups, index 0 = whole match; named groups also by name), `regexp.find(pattern, s[, init]) → start, end|nil`, `regexp.find_all(pattern, s[, limit]) → array`, `regexp.gsub(pattern, s, repl[, n]) → string, count` (`repl` string with `$1`/`${name}` or a function), `regexp.test(pattern, s) → boolean`, `regexp.escape(s)`. Patterns are cached (256 entries).

### 10.9 `lookup`

`lookup.get(table, key[, default]) → string|nil`; `lookup.has(table, key)`; `lookup.reverse(table, value[, default])`. Tables are loaded at deploy into immutable in-memory maps and **hot-swapped** (atomic pointer) when edited in the GUI, without redeploying flows; unknown table name → error. Keys/values are strings.

### 10.10 `template`

`template.render(text, vars) → string` with `${name}` / `${a.b}` substitution from a Lua table (missing → empty string; `${name|default}`); no code execution. Same engine as connector templates.

---

## 11. Static lint (server-side `POST /api/v1/scripts/lint`)

Runs on the AST; each finding has `code, severity, line, col, message`.

| Code | Severity | Rule |
|---|---|---|
| `L001` | error | syntax error (from parser) |
| `L002` | warning | assignment to an undeclared global other than the entry point (almost always a missing `local`) |
| `L003` | warning | entry point missing or declared with the wrong parameter count |
| `L004` | warning | `ctx.metadata:set` with a literal column name that is not declared on the flow |
| `L005` | warning | use of a removed/forbidden global (`os`, `io`, `load`, `print`, …) — will fail at runtime |
| `L006` | info | unreachable code after `return` |

The GUI shows findings inline; saving is blocked only by `L001` (and by `L005` when `strict_lint`).

---

## 12. Code libraries and `require`

- Libraries are named modules (`lib.hl7utils`) stored with versions (SPEC §5.5) and attached to flows.
- `require("lib.name")` resolves **only** to libraries attached to the flow (or built-in modules); anything else → error `module 'x' not found`.
- A library chunk is loaded **once per VM**, executed in a fresh environment with the same allowed globals (but no `msg`/`ctx`); its return value is cached in that VM's loader table. Libraries must not hold per-message state (they may keep constants and memoization tables; memoization state is per VM and not shared).
- Cyclic requires → error `circular require: a -> b -> a`.
- The chunk `Hash` (SPEC cache key) includes the **content hash of every library it can require**; a library change makes dependent flows "stale" until redeployed (no silent behaviour change on running flows).

---

## 13. Tests

### 13.1 Behaviour vectors (each is a table-driven test; HL7 samples from `hl7v2.md` §13)

| # | Script (abridged) | Input | Expected |
|---|---|---|---|
| V1 | `function filter(msg,ctx) return msg:get("MSH.9.2")=="A01" end` | message A | accept |
| V2 | filter returns `nil` | any | `Error{Runtime, "filter must return true or false"}` |
| V3 | `function transform(msg,ctx) msg:set("PID.5.1", string.upper(msg:get("PID.5.1"))) end` | message A | `PID.5` = `DOE^John^Q`; other segments byte-identical |
| V4 | transformer returns a **string** that is invalid HL7 with outbound hl7v2 | | error `Syntax`-like `Runtime` with parse message |
| V5 | HL7 → JSON example from SPEC §5.6 | message A + OBX | JSON with keys sorted per `json.encode` |
| V6 | `ctx.metadata:set("patient_mrn", msg:get("PID.3.1"))`; column declared string | message A | output metadata `{patient_mrn: "12345"}` |
| V7 | `ctx.metadata:set("ward", ...)` with undeclared `ward` | | error `unknown metadata column 'ward'` |
| V8 | `ctx.metadata:set("age", "abc")` on Int column | | error (type) |
| V9 | `x = (x or 0) + 1; ctx.flow_map:set("x", x)` run twice on the same pooled VM | | both runs store `1` (no global leakage) |
| V10 | `ctx.global_map:set("n", 1)` in one invocation; read in another | | second sees `1` (thread-safe shared map) |
| V11 | response transformer returns `"QUEUED"` | resp AE | status override applied |
| V12 | `json.decode('{"a":null,"b":[1,2],"c":9007199254740993}')` | | `a == json.null`; `b` array; `c` is the **string** `"9007199254740993"` |
| V13 | `json.encode({b=1,a=2})` | | `{"a":2,"b":1}` (sorted) |
| V14 | `regexp.gsub("(\\d+)", "a1b22", "<$1>")` | | `a<1>b<22>`, 2 |
| V15 | `hl7.datetime("20240229"):format("2006-01-02")` | | `2024-02-29`; `hl7.datetime("20230229")` → `nil, err` |
| V16 | `lookup.get("gender_map","X","U")` with missing key | | `U` |
| V17 | `require("lib.utils")` attached lib returning `{f=...}` | | works; unattached → error |
| V18 | `utf8.sub("héllo",2,3)` | | `él` |

### 13.2 Sandbox matrix (each must fail safely with the stated result; the process stays healthy and the next invocation succeeds)

| Attack | Expected |
|---|---|
| `os.execute("id")`, `io.open("/etc/passwd")`, `os.getenv("X")` | error: attempt to index a nil value (module absent) |
| `load("return 1")()`, `loadstring`, `dofile`, `require("os")`, `require("io")`, `package.loaded` | error: nil call / module not found |
| `debug.getinfo(1)`, `debug.sethook`, `string.dump` | error: nil |
| `getmetatable("").__index.evil = 1`; `getmetatable("").__index = {}` | `getmetatable("")` returns the protection value; assignment errors; string methods unchanged |
| `string.foo = 1`; `table.insert = nil`; `math.floor = nil` | error: read-only table; later invocations unaffected |
| `setmetatable(string, {})` / `getmetatable(json)` | error (protected) |
| `_G.x = 1` then another invocation reads `x` | `nil` |
| `rawset(_G, "x", 1)` | affects only the invocation env |
| `while true do end` | `Timeout` within `Timeout + 100 ms`; VM discarded |
| `local function f() return f() end f()` / non-tail recursion | `Limit` (stack overflow), no Go panic |
| `string.rep("x", 1e10)`; `("x"):rep(2^31)` | `Limit` |
| catastrophic Lua pattern: `string.find(string.rep("a", 100000), "(a*)*b")` | `Limit`/rejected by pattern caps, bounded time |
| `regexp.match("(a+)+$", longstring)` | linear-time RE2, completes |
| 10 M-element table fill loop | `Timeout` (documented memory limitation) with `GOMEMLIMIT` test confirming process survives |
| coroutine that never yields/finishes | `Timeout` |
| `error(setmetatable({}, {__tostring=function() while true do end end}))` | `Timeout` (tostring is run under the same context) |
| passing userdata (`msg`) to `ctx.flow_map:set` | error (unsupported value type) |
| `ctx.log:info(string.rep("x", 1e7))` | truncated to 4 KiB |
| 1000 concurrent invocations on a pool of 8 | no data race (`-race`), no cross-talk of `msg` values (each checks its own marker), `Busy` only past `AcquireWait` |
| Go panic injected in a binding | `Internal` error; VM discarded; pool recovers |

### 13.3 Property and fuzz tests

- `FuzzCompile` (random Lua text: never panics, either `SyntaxError` or `Compiled`).
- `FuzzRun`: random scripts from a grammar over the allowed API run under tight limits; invariants: terminates within `Timeout + slack`, never panics, never mutates other invocations' state, never exceeds a configured output cap.
- Round-trip properties for `json.encode(json.decode(x))` over generated JSON (modulo documented number/key-order rules), and `convert.*` golden files.
- Differential test: for every HL7 vector in `hl7v2.md` §13.1, results via Lua `msg:get/set` equal the Go package results.

### 13.4 Benchmarks

| Benchmark | Target (SPEC §14 reference machine) |
|---|---|
| `Run` of a 30-line HL7→HL7 transformer, pooled VM, warm | p99 < 2 ms; ≤ 100 allocations beyond document work |
| Acquire/release overhead | < 5 µs |
| Compile + first VM creation | < 20 ms |
| 500 invocations/s sustained across 8 VMs | CPU < 1 core |

CI fails on > 25 % regression.

---

## 14. Rule-list compiler (GUI simple mode)

Rule types, each compiled to readable Lua appended to the generated `transform`/`filter` function (the generated code is stored and shown in "convert to script"; once edited manually the flow switches to script mode and the rules are archived):

| Rule | Parameters | Generated Lua (shape) |
|---|---|---|
| Map | `src_path → dst_path`, optional default | `msg:set(dst, msg:get(src) or default)` |
| Constant | `dst_path = "text"` | `msg:set(dst, "text")` |
| Copy to map | `src_path → flow_map key` | `ctx.flow_map:set(key, msg:get(src))` |
| Metadata | `src_path → metadata column` | `ctx.metadata:set(col, msg:get(src))` |
| Lookup | `src_path → table → dst_path`, default | `msg:set(dst, lookup.get(tbl, msg:get(src), default))` |
| Replace | `path`, regexp, replacement | `msg:set(p, regexp.gsub(pat, msg:get(p) or "", repl))` |
| Case/trim | `path`, op | `string.upper/lower`, trim via `regexp.gsub` |
| Date reformat | `path`, from-layout, to-layout | `hl7.datetime`/`time.parse` + `:format` |
| Delete | `path` / segment | `msg:delete(p)` / `msg:remove_segment(...)` |
| Condition (filter) | `path`, op (`==`, `!=`, `in`, `matches`, `exists`, `empty`), value(s); combine with all/any | `return cond1 and cond2 …` (for a filter) |

All paths are validated against the path grammar of the flow's data type; all generated code passes the §11 lint with zero warnings. Rules referencing undeclared metadata columns are rejected in the GUI.

---

## 15. Acceptance criteria

The package is done when:

1. All behaviour vectors (§13.1) pass, including through the HL7 differential test.
2. Every row of the sandbox matrix (§13.2) behaves as specified, under `-race`, with the pool still serving afterwards.
3. Fuzz targets run 10 minutes each in CI without findings; `go vet`/`staticcheck` clean; coverage ≥ 85 %.
4. Benchmarks (§13.4) meet targets.
5. The `gopher-lua` spike (below) is complete and its findings recorded in `docs/dependencies.md`.
6. The threat-model statement (§1) appears in the GUI help and the admin documentation.

### `gopher-lua` spike checklist (M0/M1)

Verify with compiled code against the pinned version, and amend this file if reality differs:

| # | Question | If not as assumed |
|---|---|---|
| 1 | `L.SetContext` preempts pure-Lua infinite loops and coroutines with acceptable overhead (< 15 % on the benchmark) | Add a periodic-check wrapper in function-call hooks; consider the out-of-process runner earlier |
| 2 | `Options.CallStackSize` / `RegistryMaxSize` reliably turn deep recursion into a catchable error | Add depth counters in wrapped functions |
| 3 | `SetFEnv` on a function created from a shared `FunctionProto` gives per-invocation environments without recompiling | Compile per VM instead of sharing protos |
| 4 | Pattern-matching functions can be wrapped/replaced and bounded (or the matcher can be step-limited) | Replace Lua patterns with a Go matcher that counts steps |
| 5 | `__metatable` protection works on the string metatable and library proxies | Provide proxies via userdata |
| 6 | Userdata with metatables for `msg`/maps/iterators has no per-call allocations beyond argument conversion | Cache metatables per VM |
| 7 | Memory behaviour of 8 pooled VMs after 10⁶ invocations is flat (no leak) | Lower `RecycleAfter` |
| 8 | Race detector clean for concurrent VMs sharing only protos and thread-safe maps | Remove the shared state found |

---

## 16. Interactive Debugging & DAG Simulation

Per `SPEC.md` §5.7, developers in `joy-connect-designer` can debug Lua scripts interactively across an entire Flow DAG by injecting a sample message into a simulated DAG run.

### 16.1 Breakpoint Addressing across a DAG

Every breakpoint targets a specific executable Lua chunk inside the simulated Flow:

```go
type BreakpointTarget struct {
    Scope   string // "flow" | "node" | "library"
    NodeID  string // required when Scope == "node"
    Role    string // "filter" | "transformer" | "response_transformer" | "preprocess" | "postprocess" | "build_ack" | "source" | "dest" (or library name when Scope == "library")
    Line    int    // 1-based line number in that Lua chunk
    Condition string // optional Lua boolean expression evaluated in the paused frame
    Enabled bool
}
```

Breakpoints may be set on **any number of nodes and library modules simultaneously** before starting a DAG simulation and mutated live via `PUT /api/v1/debug/sessions/{sid}/breakpoints` while paused.

### 16.2 Isolated Debug VM Execution Model

1. **Zero overhead on production pools:** Pooled production VMs (§4) NEVER install a debug hook. Debugging creates a dedicated, non-pooled `gopher-lua` `LState` per session stage/traversal using the same sandboxed environment (§5) and read-only external stubs/dry-run mocks (`script:test`).
2. **Line hook & stepping state machine:** A debug hook inside the debug `LState` inspects every executed line (or `OP_CALL` / `OP_RETURN` depth change) without calling production APIs:
   - `continue`: run until the next matching enabled breakpoint (where `Condition == ""` or `evalCondition(frame) == true`) across any downstream node or required library in the DAG.
   - `step_over`: suspend on the next executed line at depth `<= pauseDepth` in the same chunk, or at entry of the next downstream DAG node script if the current function returns.
   - `step_into`: suspend on the next executed line at any call depth (steps into helper functions and `require("lib.*")` modules).
   - `step_out`: suspend upon returning to call depth `< pauseDepth` (or next DAG node script).
   - `stop`: cancel the debug context immediately and abort remaining DAG nodes.
3. **State Inspection & Safety Caps:** When paused, the debug controller captures:
   - Active target (`Scope`, `NodeID`, `Role`, `Line`), traversed node path & statuses so far.
   - Call stack frames (`function`, `source`, `line`), locals + upvalues (max depth 6, max 256 values serialized cleanly), `ctx.flowMap`, `ctx.nodeMap`, `ctx.metadata`, structured logs emitted so far, and current `msg` document snapshot.
   - Watch expression evaluation (`POST /api/v1/debug/sessions/{sid}/eval`) runs in a read-only frame proxy with a 100 ms timeout and cannot mutate host state or call side-effectful external modules.
   - Sessions auto-expire after 5 minutes idle (`session.debug_idle_timeout`), capped at 4 concurrent debug sessions per engine instance (configurable) to bound memory.
