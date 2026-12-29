# Package spec: `internal/script/modules` and `internal/connections`

Parent: `SPEC.md` §5.3 (Lua API), `script.md` (runtime, sandbox, limits, error model).
Consumers: all script kinds; `connector-script.md`, `connector-webservice.md`, `connector-fhir.md`, `connector-dicom.md`.
Status: Draft v0.1. Behavioural contract; vectors in §12 and the sandbox/grant tests in §13 are the acceptance criteria.

---

## 1. Scope and structure

This file specifies **prebuilt Lua functions** that ship with the engine:

1. **Connection profiles and grants** (§2): the only way scripts reach databases, HTTP services, SMTP, files and DICOM peers. No credentials or hostnames live in scripts.
2. **Native modules** (Go, in-repo), grouped as:
   - *Pure* (no I/O): `convert` (extended), `csv`, `text`, `validate`, `util`, `compress`, `crypto`, `jwt`, `blob` (local), `result`, `errors` (§3–§5, §10).
   - *External* (need a granted profile): `db`, `http`, `soap`, `graphql`, `grpc`, `file`, `mail`, `fhir`, `dicom` (§6–§9; `fhir`/`dicom` details in their connector specs).
   - *State/ops*: `kv`, `metrics`, `alert` (§11).
3. **Lua packs** (shipped libraries written in Lua, §14): e.g., `std.hl7util`, `std.v2tofhir`, `std.datefmt`. They use the native modules and obey the same grants.

Principles:

1. **Capability by grant:** external modules fail with `kind="grant"` unless the flow was granted the profile (§2.3).
2. **Typed, structured errors** (§4): scripts can distinguish retryable from permanent failures.
3. **Bounded:** every function has size/time/count limits (§3.5, per module).
4. **No secrets in scripts, logs or errors.**
5. **Testable:** every external module has a mock (§13) so snippet libraries can be tested offline.
6. **Dependency discipline:** pure modules are stdlib/in-repo only; each external driver is an **optional build tag** with its own recorded dependency (§2.5; SPEC §2.2).

---

## 2. Connection profiles and grants

### 2.1 Profile model

```go
type Profile struct {
    Name       string            // [a-z][a-z0-9_-]{0,62}; unique
    Type       string            // db | http | smtp | file | dicom_ae | fhir | grpc_descriptors | wsdl
    Props      map[string]any    // type-specific, validated by JSON Schema
    SecretRefs map[string]string // property -> secret name (never inline secrets)
    Limits     ProfileLimits     // optional overrides of module defaults (never above admin ceilings)
    Tags       []string
    Revision   int
    UpdatedBy  string
}
```

Stored in SQLite (`connection_profiles`, `connection_profile_revisions`), managed by role `admin` (GUI: **Connections**; API `/api/v1/connections`; YAML export `kind: Connection` with `${secret:name}` placeholders). Secrets live in `internal/secrets`; profile reads in scripts never reveal them.

| Type | Key properties (abridged) |
|---|---|
| `db` | `driver` (`mssql|postgres|mysql|oracle|sqlite`), `host`, `port`, `database`, `username`, `password_ref`, TLS (`encrypt` default true, `verify` default true, `ca_ref`), `pool{max_open=5,max_idle=2,max_lifetime=30m}`, `timezone`, `read_only` (default **true**), `application_name`, driver-specific `options` allow-list |
| `http` | `base_url`, `auth{type, …}` (`none|basic|bearer|api_key|oauth2_client|oauth2_jwt|mtls`), `tls{…}`, `headers`, `timeouts`, `proxy`, `egress{allowed_hosts, deny_private=true}`, `max_response_bytes`, `retry` defaults — **shared with the webservice connector** (`connector-webservice.md` §2: transport, TLS, egress, auth providers) |
| `smtp` | `host`, `port`, `security` (`starttls|implicit|none`), `username`, `password_ref`, `from`, `allowed_recipient_domains`, `rate_limit` |
| `file` | `scheme` (`local|sftp|smb`), connection props exactly as `file.md` §6/§7, `base_dir`, `read_only` |
| `dicom_ae` | remote `ae_title`, `host`, `port`, local `calling_ae`, TLS, `max_pdu`, `user_identity_ref`, timeouts — `connector-dicom.md` §3 |
| `fhir` | `base_url`, `version`, SMART/OAuth settings, `prefer`, `validator_url` — `connector-fhir.md` §3 |
| `grpc_descriptors` / `wsdl` | uploaded descriptor set / WSDL + operation catalog — `connector-webservice.md` §7, §6 |

### 2.2 Validation and test

`Validate` on save (schema, secrets exist, host syntax, egress policy). **Test connection** (GUI/API) performs the minimal safe probe per type (db: `SELECT 1` or driver ping; http: HEAD/GET `test_path`; smtp: EHLO (+STARTTLS), no mail; file: list base dir; dicom: C-ECHO; fhir: `GET /metadata`), returns negotiated security parameters, never data.

### 2.3 Grants

A **Flow Grant** is a standing runtime permission authorizing a specific flow (and its Lua scripts or connectors) to access a named Connection Profile with scoped capabilities until explicitly revoked (with built-in dual control: `approved_by != requested_by`). A flow declares and an admin approves **grants**:

```yaml
spec:
  grants:
    - { profile: hisdb,     modes: [read] }           # db: read | write
    - { profile: pacs_main, modes: [c_echo, c_find, c_move] }   # dicom_ae
    - { profile: mailer,    modes: [send], limits: { per_hour: 20 } }
```

- Modes per type: `db: read|write|ddl(never in v1)`, `http: request` (+ optional method list), `smtp: send`, `file: read|write|delete`, `dicom_ae: c_echo|c_find|c_move|c_get|c_store|worklist`, `fhir: read|write|operation`, `grpc/soap: call`.
- A grant request in a flow definition without admin approval makes deploy fail (`ErrGrantPending`) — shown in the GUI with an **Approve** action (admin only; audited).
- **Static check:** lint rule `L007` flags literal profile names not granted (`db.open("hisdb")`); runtime enforcement is authoritative.
- `db` `write` mode additionally requires the profile's `read_only=false`.
- Libraries declare required profiles (`requires`, `libraries.md` §6) but **never** carry grants: the flow's grants apply.
- Grants are listed per profile in the GUI ("used by flows") for impact analysis.
- Flow Grants are distinct from one-time administrative `security.four_eyes` approval tickets (`docs/spec/api.md` §4.4, §4.6; managed under **Administration → Approvals**), which are short-lived and consumed once via `X-Approval-Id` rather than remaining active for a running flow.

### 2.4 Hot-path vs connector contexts

| Script kind | External calls | Default limits |
|---|---|---|
| filter, transformer, response transformer, pre/postprocessor | allowed **only if granted**; discouraged (GUI warning) | ≤ 20 external calls/invocation, ≤ 5 s per call, ≤ 4 s total sum counted inside the script `Timeout` |
| deploy/undeploy | allowed | 60 s total |
| script connector (`connector-script.md`) | allowed | per-connector timeouts (default 60 s send / 5 min poll), ≤ 1,000 calls |

Engine ceilings (`script.external.*`) cap profile and flow overrides.

### 2.5 Build tags and dependencies

| Feature | Build tag | Dependency (recorded in `docs/dependencies.md`, counted in the **extension budget**) |
|---|---|---|
| SQLite profiles | (core) | `modernc.org/sqlite` (already core) |
| SQL Server | `db_mssql` | `github.com/microsoft/go-mssqldb` (pure Go) |
| PostgreSQL | `db_postgres` | `github.com/jackc/pgx/v5` (`stdlib`) |
| MySQL/MariaDB | `db_mysql` | `github.com/go-sql-driver/mysql` |
| Oracle | `db_oracle` | `github.com/sijms/go-ora/v2` (pure Go) |
| gRPC, SOAP, GraphQL, FHIR, DICOM, SMTP, HTTP | (core, in-repo, stdlib only) | none |
| Extra DICOM charsets (GB18030, ISO 2022, …) | `dicom_charsets` | `golang.org/x/text` |

Release variants: **`joy-connect`** (default tags: `db_mssql db_postgres db_mysql`) and **`joy-connect-slim`** (no external drivers). Each driver module's transitive tree is measured and gated in CI; the **core budget** (SPEC §2.2: ≤ 12 direct modules) is unaffected by extension tags, which have their own recorded budget (≤ 3 direct modules per driver, ≤ 20 transitive). A profile whose driver is not compiled in fails validation with `driver not available in this build`.

---

## 3. Conventions shared by all modules

### 3.1 Calling style

Functions are `module.fn(...)`; objects use `obj:method(...)`. Options are a trailing table. All functions that parse or convert **data** return `value|nil, err` (data error: `err` is a structured error, §4); programmer errors (wrong types) raise.

### 3.2 Types

- Strings are byte strings; text functions assume UTF-8 and say so.
- Numbers: Lua doubles; any integer outside ±2^53 crosses the boundary as a **string**.
- `null`: the `json.null` sentinel (`script.md` §10.1). Query rows and parsed JSON use it for SQL/JSON null; options allow omitting keys instead (`nulls="omit"`).
- Date/time: values returned as `time` objects (`script.md` §10.5); accepted as `time`, RFC 3339 string, or HL7 TS `hl7.datetime`.
- Documents (`msg`-type): `Document` userdata; functions taking a "doc or text" accept both.

### 3.3 Ordered vs unordered data

Lua tables do not preserve key order. Conversion functions operate on **Documents** (ordered, lossless) and also accept/return Lua tables (unordered, **keys sorted** on output for determinism). Where order matters (XML), use Documents.

### 3.4 Determinism

Pure functions are deterministic given inputs and options. Anything reading time/randomness takes the engine's injectable clock/RNG (tests are reproducible).

### 3.5 Global limits (per call unless stated)

Input ≤ 16 MiB; output ≤ 16 MiB; recursion/depth ≤ 64; result tables ≤ 1,000,000 elements; regex/pattern limits as `script.md` §8; external call counts/timeouts per §2.4.

---

## 4. Error model (all modules)

Errors are **tables** (with `__tostring`) so scripts can inspect them after `pcall`:

```lua
{ kind = "db"|"http"|"soap"|"graphql"|"grpc"|"fhir"|"dicom"|"file"|"mail"|"grant"|"limit"|"parse"|"validation"|"kv"|"crypto",
  code = "timeout"|"connection"|"auth"|"not_found"|"conflict"|"constraint"|"syntax"|"circuit_open"|...,
  message = "…" ,            -- no secrets, no row data
  retryable = true|false,    -- the module's best judgement
  status = 503,              -- protocol status when applicable (HTTP status, gRPC code, DICOM status…)
  detail = { … } }           -- module-specific, size-capped (e.g., SOAP fault, OperationOutcome issues)
```

Helpers (`errors` module): `errors.is(e, kind[, code])`, `errors.retryable(e)`, `errors.new{kind=,code=,message=,retryable=}` (script-defined errors), `errors.wrap(e, "context: ")`. Script connectors/destinations map `retryable` to queue behaviour (`connector-script.md` §4.3); in filters/transformers any uncaught error ERRORs the message.

`result` module (for connector scripts; also usable elsewhere): `result.sent([response_text[, map]])`, `result.retry(message[, delay_seconds])`, `result.error(message[, code])`, `result.filtered(reason)` — each returns a result table the connector understands.

---

## 5. Conversion functions (`convert`, `csv`)

### 5.1 `convert` (extends `script.md` §10.4)

| Function | Notes |
|---|---|
| `convert.xml_to_json(doc_or_text[, opts]) → Document|nil, err` | rules §5.2 |
| `convert.json_to_xml(doc_or_text[, opts]) → Document|nil, err` | rules §5.3 |
| `convert.hl7_to_xml / xml_to_hl7 / hl7_to_json` | as SPEC §4.5; `hl7_to_json(doc, {style="segments"|"named"})`: `segments` = `{"MSH":[{…}], "PID":[…]}` with numeric field keys; `named` uses HL7 2.5 field names for known segments |
| `convert.json_to_hl7(doc, {template=Document|text})` | fills a template message from a flat map of path → value (`{"PID.5.1":"Doe"}`) |
| `convert.csv_to_json(text, opts) / convert.json_to_csv(doc, opts)` | via `csv` (§5.4) |
| `convert.auto(value, from, to)` | dispatch by type names `hl7v2|hl7xml|json|xml|csv|fhir|dicom_json` |
| `convert.table_to_doc(t, "json"|"xml")`, `convert.doc_to_table(doc)` | explicit bridges (key order lost on the table side) |
| `convert.fhir_to_xml / xml_to_fhir` | **not in v1** (FHIR XML/JSON round-trip rules need the element-type tables; see `connector-fhir.md` §13) |

### 5.2 XML → JSON rules (`opts` with defaults)

| Option | Default | Meaning |
|---|---|---|
| `attr_prefix` | `"@"` | attribute key prefix |
| `text_key` | `"#text"` | text of elements that also have attributes/children |
| `always_array` | `false` | every child element becomes an array |
| `force_array` | `{}` | names (local) always arrays |
| `empty` | `"string"` | `<a/>` → `""` (`"null"` → `null`) |
| `ns` | `"strip"` | `strip` (local names; **error `name collision`** if two names collapse), `keep` (`prefix:local`, plus `@xmlns:*` attributes), `uri` (`{uri}local`) |
| `infer_types` | `false` | `true`: element/attribute text matching the JSON number grammar (no leading `+`/leading zeros, ≤ 15 significant digits) → number; `true`/`false` → boolean |
| `drop_root` | `false` | return the root's value without the root key |
| `unescape_names` | `true` | decode `_xHHHH_` back to characters (§5.3) |
| `trim` | `true` | trim text of elements that have child elements; text-only leaf values are kept verbatim |
| `max_depth` | 64 | |

Rules: comments and PIs dropped; CDATA = text; repeated sibling names → array in document order; `xsi:nil="true"` → `null`; mixed content: text segments are concatenated into `#text` (order with children is **not** preserved; documented); output key order = first appearance.

### 5.3 JSON → XML rules

| Option | Default | Meaning |
|---|---|---|
| `root` | `"root"` | wrapper name when the top level is not an object with exactly one key whose value is not an array (i.e., ≠ 1 key, a single array-valued key, an array, or a scalar) |
| `attr_prefix`, `text_key` | `"@"`, `"#text"` | as above |
| `array_item` | `"item"` | element name for items of **nested** arrays |
| `null` | `"empty"` | `null` → `<k/>` (`"nil"` → `<k xsi:nil="true"/>` + `xmlns:xsi` declared on the root) |
| `namespaces` | `{}` | `prefix → uri` for qualified keys (`ns:name`) |
| `declaration` | `false` | emit `<?xml version="1.0" encoding="UTF-8"?>` |
| `indent` | `""` | pretty-print indent |
| `escape_names` | `true` | invalid XML names escaped (below) |

Rules: object members → child elements in order; `@k` → attribute; `#text` → text; array member `k: [a, b]` → repeated `<k>`; booleans/numbers → their JSON text (Documents preserve number text; Lua numbers use shortest round-trip form); invalid names: each character not allowed in an XML `NCName` → `_xHHHH_` (uppercase hex of the code point, ≥ 4 digits), a leading digit/`-`/`.` gets a `_` prefix; qualified keys `p:name` require `p` in `namespaces` (or an `@xmlns:p` attribute in scope) else error `undeclared prefix`.

### 5.4 `csv`

`csv.parse(text[, opts]) → rows|nil, err` — RFC 4180: `delimiter=","`, `quote='"'`, `header=true` (array of tables keyed by header; duplicate header names get `_2` suffix; `false` → array of arrays), `columns` (explicit names), `trim=false`, `comment=nil`, `skip_empty=true`, `max_rows=1_000_000`, `bom` stripped, `eol` auto (`\r\n`, `\n`, `\r`), `lazy_quotes=false`, `types={col="number"|"bool"|"string"}` optional coercion. Invalid quoting → error with line/column.
`csv.encode(rows[, opts]) → string` — `columns` (order; default sorted keys of the first row), `header=true`, `delimiter`, `quote_all=false`, `eol="\n"` (`"\r\n"` for RFC), formula-injection guard `sanitize=false` (when true prefixes cells starting with `= + - @` with `'`).
`csv.iter(text[, opts])` — streaming iterator (rows one at a time; constant memory for large input).

---

## 6. `db` module

### 6.1 API

```lua
local conn = db.open("hisdb")                 -- handle to the engine-owned pool; never closed by scripts
local res  = conn:query(sql, params, opts)    -- { rows=..., columns={{name=,type=}}, count=n, truncated=false }
local rows = conn:rows(sql, params, opts)     -- rows only
local row  = conn:one(sql, params, opts)      -- nil if none; error {kind="db",code="multiple_rows"} if > 1 (opts.first=true to take the first)
local val  = conn:scalar(sql, params, opts)   -- first column of first row, or nil
local r    = conn:exec(sql, params, opts)     -- { affected=n, last_id=… }   (requires write grant)
local res  = conn:call("proc_name", params, opts)  -- stored procedure, input params only; result sets in res.sets[1..n]
conn:tx(function(tx) tx:exec(...); tx:query(...) end, { isolation="read_committed" })  -- commit on return, rollback on error
conn:query_cached(ttl_seconds, sql, params, opts)  -- LRU+TTL cache keyed by (profile, sql, params); read-only, ≤ 10,000 entries/engine
db.ident("Table Name")                        -- driver-correct identifier quoting (never use for values)
db.like_escape("50%_x", "\\")                 -- escapes % _ and the escape char
```

`opts`: `timeout` (seconds), `max_rows`, `max_bytes`, `nulls = "sentinel"|"omit"`, `decimal = "string"|"number"`, `time = "object"|"string"`, `strict_limit` (error instead of `truncated=true`).

### 6.2 Parameters

- **Only parameters carry values.** `params` is an array (positional `?`) or a map (named `:name`). Concatenating values into SQL is flagged by lint `L008` (string concatenation or `..` involving `msg:get`/variables inside the SQL argument of `db` calls — heuristic warning).
- The engine **rewrites placeholders** to the driver's native style with a small SQL lexer: mssql `@p1…`, postgres `$1…`, mysql/sqlite `?`/`:name` per driver. Lexer rules (normative): skip single-quoted strings (with `''` escapes), double-quoted identifiers, bracketed identifiers `[...]` (mssql), backtick identifiers (mysql), line comments `-- …`, block comments `/* … */` (nesting for pg), dollar-quoted strings `$tag$…$tag$` (pg), `::type` casts (pg), `E'...'` strings with backslash escapes (pg); inside code, `:name` (name = `[A-Za-z_][A-Za-z0-9_]*`, not preceded by `:` or a word char) and `?` are placeholders. A named parameter used twice binds twice; missing parameters or unused extras → error `code="param"`.
- Parameter values: string, number, boolean, `json.null`, `time` object (bound as timestamp), Lua string with `opts.bind_as="bytes"` hint for binary (`db.bytes(s)` wrapper), arrays only via `db.list(...)` expanding `IN (:ids)` into `(?,?,?)` (≤ 1,000 elements; empty list → error to avoid accidental full scans).

### 6.3 Type mapping (driver → Lua)

| SQL type family | Lua value |
|---|---|
| smallint/int/tinyint | number |
| bigint | number if |v| ≤ 2^53 else string |
| decimal/numeric/money | **string** (exact; `decimal="number"` → number) |
| real/float/double | number (NaN/Inf → `json.null`, warning) |
| bit/boolean | boolean |
| char/varchar/nchar/nvarchar/text/clob | string (UTF-8; invalid → replaced with U+FFFD and warning counter) |
| date/time/datetime/datetime2/smalldatetime/timestamp | `time` object; zone-less types are interpreted in the profile `timezone` (default: engine timezone) |
| datetimeoffset/timestamptz | `time` object with its offset |
| uniqueidentifier/uuid | lowercase string |
| binary/varbinary/bytea/blob | string (bytes), ≤ `max_bytes` |
| xml/json/jsonb | string (use `json.parse`/`xml.parse` on it) |
| NULL | `json.null` (or key omitted with `nulls="omit"`) |

### 6.4 Limits and safety

| Limit | Default |
|---|---|
| `max_rows` | 10,000 (hot path 1,000) |
| `max_bytes` (result) | 16 MiB (hot path 4 MiB) |
| `timeout` | 30 s (hot path 5 s); applied as driver context deadline **and** `SET LOCK_TIMEOUT`/statement timeout where supported |
| SQL text | ≤ 64 KiB |
| Pool | per profile (§2.1); calls beyond `max_open` wait ≤ `pool_wait` (5 s) then `kind="db",code="pool_exhausted",retryable=true` |
| Circuit breaker | after 5 consecutive connection-class failures calls fail fast (`code="circuit_open"`, retryable) for 30 s, then probe |

**Read-only enforcement (defence in depth, not the primary control):** profiles with `read_only=true` use driver-level read-only settings where available (pg `default_transaction_read_only`, MySQL `START TRANSACTION READ ONLY`, SQLite `query_only`, mssql `ApplicationIntent=ReadOnly` — routing only) **and** a statement classifier: after stripping comments/whitespace the first keyword must be `SELECT`, `WITH`, `VALUES`, `SHOW`, `DESCRIBE`, `EXPLAIN` (or `EXEC`/`CALL` only for procedures on the profile's `callable_procedures` allow-list), no `;` outside literals/comments, no `INTO` after `SELECT` (mssql/pg), no `FOR UPDATE`. The **primary control is a least-privilege database account**; the GUI says so on the profile form.
Multi-statement batches are rejected on all profiles unless `allow_batches=true` (admin) and write grant.

### 6.5 Driver notes

- **mssql:** `encrypt=true`, `TrustServerCertificate=false` by default; named instances via `host\instance` resolved with SQL Browser **not** supported (use ports); `datetimeoffset`, `uniqueidentifier` mapped as above; `TOP`/`OFFSET FETCH` are the script's responsibility; `app name` = `joy-connect/<flow>`; Windows integrated auth and Azure AD: later.
- **postgres:** `sslmode=verify-full` default; `timestamptz` → offset-aware; arrays → Lua arrays (one-dimensional; others → JSON string); `jsonb` → string.
- **mysql:** `parseTime=true`, `loc` from profile `timezone`, `tls=true` default; `tinyint(1)` → number (booleans only for `BOOLEAN` declared columns when the driver reports it).
- **oracle:** `:name` binds native; `NUMBER` → string unless integral ≤ 2^53; `DATE` includes time; no ref cursors in v1.
- **sqlite:** read/write files only under the profile's directory (path confinement as `file.md` §3.2).

### 6.6 Observability

Metrics: `joyconnect_db_queries_total{profile,result}`, `_query_seconds`, `_rows_returned`, `_pool_in_use`, `_circuit_open`. Slow-query log (> 1 s): **SQL text with placeholders only**; parameter values logged only at DEBUG with the flow's PHI-debug toggle. Rows are never logged.

---

## 7. `http`, `soap`, `graphql`, `grpc` (client modules)

These are thin Lua faces over the **same client implementations** as the webservice connector (`connector-webservice.md`), so authentication, TLS, egress policy, proxy and retry semantics are identical.

```lua
local c = http.client("crm")                      -- http profile (grant: http/request)
local r = c:request{ method="POST", path="/v2/patients", query={a="1"}, headers={["X-Req"]="…"},
                     json=tbl, -- or body=string | xml=Document | form={k="v"}
                     timeout=10, accept="application/json", raise_for_status=false }
-- r = { status=201, ok=true, headers={…lowercase keys, multi-values joined by ", "}, body=string,
--       json=function() / xml=function() / text=function() }   -- decoders on demand, errors as {kind="parse"}
c:get(path[, opts]) c:post(path, body_or_json[, opts]) c:put(...) c:patch(...) c:delete(...) c:head(...)
```

- `raise_for_status=true` raises `{kind="http", status=…, retryable=<by status>}` for non-2xx.
- Redirects, compression, `Retry-After`, auth refresh: per profile (`connector-webservice.md` §2); **no automatic retries** in scripts (use `retry.run`, §9.3) unless `opts.retries` set (idempotent methods only unless `opts.retry_unsafe`).
- Response size ≤ `max_response_bytes` (profile; default 16 MiB; hot path 4 MiB); request body ≤ 16 MiB.
- `soap.client("billing_ws")`: `c:call("OperationName", body, {headers=…, action=…})` → `body_doc, headers_doc` or raises `{kind="soap", detail={fault={code=,string=,actor=,detail=Document}}}`; `c:operations()` lists the WSDL catalog; `body` is a Document/table/XML text of the **body child** (the engine builds the Envelope, WS-Addressing/WS-Security per profile).
- `graphql.client("gql")`: `c:query(text, variables[, {operation=,timeout=}])` → `data, errors, extensions` (errors table is non-nil when the server returned `errors`; `data` may be partial); `c:mutate` alias; `errors_policy` per profile.
- `grpc.client("svc")`: `c:unary("pkg.Service/Method", request_table_or_json[, {metadata={}, timeout=}])` → `response_table, trailers`; status ≠ OK raises `{kind="grpc", status=<code>, retryable=…}`.

---

## 8. Other external modules

### 8.1 `file`

`local f = file.open("sftp_out")` (profile `file`, grant `read|write|delete`): `f:list(dir[, {recursive=false, pattern="*.csv"}]) → array of {name,path,size,mtime,is_dir}`, `f:read(path[, {max_bytes=16MiB}]) → string`, `f:read_lines(path, fn)` (streaming), `f:write(path, data[, {atomic=true, mode="create"|"overwrite"}])`, `f:move(from, to)`, `f:delete(path)`, `f:exists(path)`. Semantics, confinement and errors are those of `file.md` (§2–§4, §6–§7); all paths are relative to the profile's `base_dir`; `..` and absolute paths raise `kind="file",code="invalid_path"`.

### 8.2 `mail`

`mail.send("mailer", { to={…}, cc={}, bcc={}, subject="…", text="…", html="…", attachments={{name=,data=,type=}}, reply_to="…", headers={…} })` → message id. Validations: recipients ≤ 20; recipient domain must match the profile's `allowed_recipient_domains` (default: **empty = all rejected** — admin must list domains); header values with CR/LF rejected (injection); attachments ≤ 10 MiB total; rate limit per profile and grant (`per_hour`); `From` forced to the profile's `from`. PHI warning in the GUI when sending from filters/transformers. Sent message bodies are not logged.

### 8.3 `fhir`, `dicom`

Specified in `connector-fhir.md` §10 and `connector-dicom.md` §9 (profile types `fhir`, `dicom_ae`), same grant/error model.

### 8.4 `blob`

`blob.put(data[, {type="application/pdf"}]) → ref_string` (pending until `ctx.attach(ref)` or the script returns it in a message); `blob.get(ref[, {max_bytes}]) → string` (≤ 16 MiB in scripts; larger via connectors only); `blob.size(ref)`, `blob.exists(ref)`. See `attachments.md`.

---

## 9. Pure utility modules

### 9.1 `text` (UTF-8)

`trim`, `ltrim`, `rtrim`, `split(s, sep[, {plain=true, limit=n}])`, `join(t, sep)`, `starts_with`, `ends_with`, `contains`, `pad_left/right(s, n[, ch])`, `truncate(s, n[, ellipsis])`, `title_case`, `snake_case`, `camel_case`, `wrap(s, width)`, `strip_diacritics(s)` (in-repo table covering Latin-1 Supplement and Latin Extended-A/B; other scripts unchanged), `slug(s)`, `normalize_ws(s)`, `levenshtein(a,b)`, `jaro_winkler(a,b)`, `soundex(s)`, `fmt(template, vars)` (alias of `template.render`), `escape_html`, `unescape_html`, `escape_csv_cell`. Names: `text.parse_name("Doe, John Q.") → {family,given,middle,suffix}` (heuristic; documented as such).

### 9.2 `validate`

All return `ok:boolean[, normalized_or_reason]`.

| Function | Rule |
|---|---|
| `validate.luhn(s)` | Luhn mod-10 over digits (spaces/dashes ignored) |
| `validate.iban(s)` | structure per country length table + mod 97 |
| `validate.mod11(s, weights)` | generic weighted checksum |
| `validate.email(s)` | pragmatic syntax check (no DNS) |
| `validate.uuid(s)` | RFC 4122 text form |
| `validate.date(s, layout)` | strict calendar validity |
| `validate.national_id(country, s)` | `NL` (BSN 11-proef), `BE` (rijksregisternummer/INSZ), `GB` (NHS number mod 11), `DE` (KVNR check letter) — country packs are table-driven; additional countries via libraries |
| `validate.hl7_ts(s)` | HL7 TS syntax + calendar validity |
| `validate.oid(s)` / `validate.dicom_uid(s)` | `[0-9.]`, no empty/leading-zero arcs, DICOM ≤ 64 chars |

### 9.3 `util`

Tables: `map`, `filter`, `reduce`, `find`, `keys`, `values`, `sort_by(t, key|fn[, desc])`, `group_by`, `chunk(t, n)`, `flatten`, `merge(a, b[, deep])`, `deep_copy`, `deep_equal`, `pick`, `omit`, `unique`, `range(a, b[, step])`, `is_array`, `len`. Control: `util.sleep(ms)` (**script connector contexts only**, ≤ 5 s, counts against the timeout), `util.try(fn, ...) → ok, err` (pcall with structured errors), `retry.run(fn, {attempts=3, delay=0.2, backoff=2, jitter=0.2, retry_if=function(err) return errors.retryable(err) end})` (sleeps only in connector contexts; in hot paths `attempts` forced to 1).

### 9.4 `compress`

`compress.gzip(s[, level])`, `compress.gunzip(s[, {max_bytes=64MiB}])` (ratio guard ≤ 100:1 and absolute cap → `kind="limit"`), `compress.zip(entries)` where `entries = {{name=, data=}, …}`, `compress.unzip(data[, {max_entries=1000, max_bytes=64MiB}]) → entries` (zip-slip names rejected: absolute paths, `..`), `compress.deflate/inflate`.

### 9.5 `crypto`, `jwt`

`crypto.random_bytes(n ≤ 1 MiB)`, `crypto.hmac(alg, key, data)` (`sha256|sha384|sha512`), `crypto.aes_gcm_encrypt(key32, plaintext[, aad]) → blob` (output = `nonce(12) ‖ ct ‖ tag(16)`), `crypto.aes_gcm_decrypt`, `crypto.pbkdf2(pw, salt, iter, len)`, `crypto.constant_time_eq(a, b)`, `crypto.sign(profile_key, alg, data)` and `crypto.verify(pubkey_pem, alg, data, sig)` for RS256/PS256/ES256/EdDSA — **private keys only via named secrets** (`crypto.key("secret_name")`; never as literals or returned to scripts). `jwt.sign(claims, {key="secret_name", alg="RS256", kid=…, ttl=300})`, `jwt.decode(token)` (unverified; flagged), `jwt.verify(token, {key=pem_or_jwks_profile, alg={"RS256"}, iss=…, aud=…, leeway=60})` (rejects `alg=none`, enforces allow-list). MD5/SHA-1 remain in `hash` (legacy) only.

### 9.6 Pre-existing modules extended

`time`: `time.diff(a, b, unit)`, `time.start_of(t, "day"|"week"|"month")`, `time.is_business_day(t[, calendar])` (calendar tables via lookup), `time.iso_week(t)`. `hl7`: `hl7.build_oru{…}`/`hl7.build_adt{…}` skeleton builders (fill MSH, EVN, PID, PV1 from tables) in the `std.hl7util` pack, not native.

---

## 10. `retry`, `result`, `errors`, `ctx` helpers (summary)

Defined where used: `result` (§4), `errors` (§4), `retry.run` (§9.3), `ctx.attach(ref)`, `ctx.idempotency_key` (connector contexts, `connector-script.md`), `ctx.dry_run` (true in GUI test runs; external write modules refuse writes unless the tester is in **live mode**, §13).

---

## 11. State and operations modules

### 11.1 `kv`

Persistent key/value store in SQLite (`script_kv(scope, key, value_json, expires_at, version)`):

```lua
kv.flow:get(k[, default]) / :set(k, v[, {ttl=seconds}]) / :delete(k) / :incr(k[, n=1[, {ttl}]]) → new number
kv.flow:cas(k, expected, new[, {ttl}]) → bool         -- compare-and-set on the JSON-equal value
kv.flow:set_if_absent(k, v[, {ttl}]) → bool           -- dedupe primitive
kv.flow:list(prefix[, {limit=100}]) → array of {key,value}
kv.global                                                 -- same API; requires admin grant "kv_global"
```

Keys ≤ 256 B, values ≤ 64 KiB JSON, per-flow quota 64 MiB / 1,000,000 keys; TTL sweeper every minute. Each operation is its own transaction through the engine writer (**not** atomic with message processing; use `ctx.state` checkpoints in connectors for exactly-once ingest, `connector-script.md` §3). Latency target < 1 ms p99 for reads (in-memory LRU read cache, invalidated on write), < 5 ms for writes (group commit).

### 11.2 `metrics`, `alert`

`metrics.counter(name[, labels]):inc([n])`, `metrics.gauge(name):set(v)`, `metrics.histogram(name, {buckets}):observe(v)`: names `[a-z][a-z0-9_]{0,40}`, exposed as `joyconnect_script_<name>{flow=…,…}`; ≤ 100 series per flow (excess dropped + counter). `alert.raise(code, text[, {severity="warning", key=…}])` creates/updates an alert (dedup by `key`/`code` per flow; rate-limited to 10/min/flow; text must not contain message content by convention — lint `L009` flags passing `msg:get` results directly).

---

## 12. Test vectors (normative; each is a table-driven test)

### 12.1 `convert`

| # | Call | Expected |
|---|---|---|
| C1 | `xml_to_json('<a><b>1</b><b>2</b><c x="y">t</c></a>')` | `{"a":{"b":["1","2"],"c":{"@x":"y","#text":"t"}}}` |
| C2 | `xml_to_json('<a/>')` ; with `empty="null"` | `{"a":""}` ; `{"a":null}` |
| C3 | `xml_to_json('<a xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>')` | `{"a":null}` |
| C4 | `xml_to_json('<n:a xmlns:n="u"><n:b>1</n:b></n:a>')` with `ns="strip"` ; `ns="keep"` | `{"a":{"b":"1"}}` ; `{"n:a":{"@xmlns:n":"u","n:b":"1"}}` |
| C5 | `xml_to_json('<a><b>1</b><x:b xmlns:x="u">2</x:b></a>')` default | error `name collision` |
| C6 | `xml_to_json('<a><n>007</n><m>12</m><t>true</t></a>', {infer_types=true})` | `{"a":{"n":"007","m":12,"t":true}}` |
| C7 | `json_to_xml('{"order":{"@id":"7","item":[{"sku":"A"},{"sku":"B"}],"note":null}}')` | `<order id="7"><item><sku>A</sku></item><item><sku>B</sku></item><note/></order>` |
| C8 | `json_to_xml('{"x":1,"y":2}')` (two keys, no `root`) | `<root><x>1</x><y>2</y></root>` |
| C9 | `json_to_xml('{"first name":"A"}')` ; then `xml_to_json` of the result | `<first_x0020_name>A</first_x0020_name>` (single key → it is the root) ; round trip back → `{"first name":"A"}` |
| C10 | `json_to_xml('{"a":[[1,2],[3]]}')` | `<root><a><item>1</item><item>2</item></a><a><item>3</item></a></root>` (the single key's value is an array → would yield several roots → `root` wrapper is added) |
| C11 | `json_to_xml('{"a":null}', {null="nil"})` | `<a xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:nil="true"/>` |
| C12 | `json_to_xml('{"p:a":"1"}', {namespaces={p="u"}})` | `<p:a xmlns:p="u">1</p:a>` |

### 12.2 `csv`, `text`, `validate`

- `csv.parse('a,b\r\n1,"x,y"\r\n')` → `{{a="1", b="x,y"}}`; `"he said ""hi"""` → `he said "hi"`; embedded newline in quotes preserved; unterminated quote → error with line.
- `csv.encode({{a=1,b="x,y"}}, {columns={"a","b"}})` → `a,b\n1,"x,y"\n`; `sanitize=true` with `=1+1` → `'=1+1`.
- `validate.luhn("79927398713")` true; `("79927398710")` false.
- `validate.iban("GB82 WEST 1234 5698 7654 32")` true; `("BE68 5390 0754 7034")` true; `("BE68 5390 0754 7035")` false.
- `validate.national_id("NL","111222333")` true; `("NL","123456782")` true; `("NL","123456789")` false (11-proef weights 9..2,−1).
- `validate.national_id("BE","85073003328")` true (born 1985: check = 97 − (850730033 mod 97) = 28); `("BE","00012511148")` true (born 2000+: check computed over `2`‖9 digits = 48); `("BE","85073003329")` false. Accepts separators (`85.07.30-033.28`).
- `text.levenshtein("kitten","sitting")` = 3; `text.soundex("Robert")` = `R163`; `text.strip_diacritics("Zoë Åström")` = `Zoe Astrom`.
- `uuid` v5 helper used by FHIR (`fhir.id_from_identifier`): UUIDv5(NAMESPACE_URL, `http://example.org/mrn|12345`) = `42e3dede-4d83-512a-a35e-4f1c0c08205d`.

### 12.3 `db` placeholder lexer

| Input SQL | Driver | Output |
|---|---|---|
| `SELECT * FROM t WHERE a = :a AND b = :b AND a2 = :a` | mssql | `… a = @p1 AND b = @p2 AND a2 = @p3` (params bound `a, b, a`) |
| same | postgres | `… a = $1 AND b = $2 AND a2 = $3` |
| `SELECT ':a', "x:y", [c:d], $$ :a $$, 'it''s :a' -- :a` | any | unchanged (no placeholders) |
| `SELECT x::int, :v` | postgres | `SELECT x::int, $1` |
| `WHERE id IN (:ids)` with `db.list{1,2,3}` | mysql | `WHERE id IN (?,?,?)` |
| `WHERE id IN (:ids)` with `db.list{}` | any | error `code="param"` |
| `SELECT 1; DROP TABLE t` | read-only profile | rejected (`multiple statements`) |
| `/* c */ select * from t for update` | read-only | rejected |

### 12.4 Limits

Row/byte truncation flags; timeouts raise `{code="timeout", retryable=true}`; 21st external call in a transformer raises `{kind="limit", code="calls"}`; 1000-element `IN` list OK, 1001 → error.

---

## 13. Tests

1. **Unit/golden:** all vectors in §12; conversion property tests (`xml→json→xml` stability for the documented lossless subset; `json→xml→json` round trip for objects without arrays-of-arrays/nulls-as-empty ambiguity; name-escape round trip over random Unicode keys); CSV round trip with random content including quotes/newlines/BOM; checksum validators against published test vectors.
2. **Database integration (containers, CI):** SQL Server, PostgreSQL, MariaDB, SQLite, (Oracle optional nightly): type-mapping matrix (every type in §6.3 including NULL, bigint beyond 2^53, decimals, datetimeoffset, uniqueidentifier, binary, unicode), parameter binding (named/positional/list), timeouts (cancel long `WAITFOR DELAY`/`pg_sleep`), read-only enforcement (writes rejected both by classifier and driver where applicable), pool exhaustion, circuit breaker, TLS enforcement (plaintext server refused), transaction rollback on error, stored procedure call with result sets.
3. **HTTP/SOAP/GraphQL/gRPC modules:** against in-process fake servers (shared with `connector-webservice.md` tests): auth flows, redirects, size caps, fault mapping, errors-table semantics, gRPC status mapping.
4. **Grants and sandbox:** every external module without grant → `kind="grant"`; grant pending blocks deploy; hot-path limits enforced; no secret appears in errors/logs/`tostring(profile)` (canary test); `file` confinement vectors; `compress` bombs; `mail` header injection and domain allow-list; `kv` quotas and TTL; metrics cardinality cap.
5. **Mocks:** `mock.db`, `mock.http`, `mock.soap`, `mock.file`, `mock.mail`, `mock.dicom`, `mock.fhir` replace profiles in tests (§14.3); the mocks implement the **same type mapping** as real modules (tested by running the same assertions against both).
6. **Fuzz:** `FuzzXMLToJSON`, `FuzzJSONToXML`, `FuzzCSV`, `FuzzSQLLexer` (never panics; idempotent for placeholder-free SQL; bound count equals placeholder count), `FuzzUnzip`.
7. **Benchmarks:** xml_to_json 100 KB ≤ 1 ms; csv.parse 10 MB ≤ 150 ms; lexer 4 KB SQL ≤ 20 µs; `kv` read ≤ 5 µs cached.
8. **Acceptance:** all above green under `-race`; coverage ≥ 85 %; every module has doc annotations (§14.2) feeding editor autocompletion; the dependency budget (core and extension) holds; `go vet`/`staticcheck` clean.

---

## 14. Packs, documentation annotations, mocks

### 14.1 Shipped Lua packs (read-only libraries, `std.*`, `libraries.md` §3)

| Pack | Contents (examples) |
|---|---|
| `std.hl7util` | `get_patient(msg)` (PID → table), `normalize_phone`, `parse_xpn/xad/cx`, `build_adt/oru` skeletons, `copy_segment`, `ensure_segment`, `repeat_field_iter`, MSH field helpers, `ack_error(msg, text)` |
| `std.v2tofhir` | starter mappings PID→Patient, PV1→Encounter, OBX→Observation, ORC/OBR→ServiceRequest/DiagnosticReport, MSH→MessageHeader/Provenance per the HL7 v2-to-FHIR IG (subset; documented coverage table; extensible with user overrides) |
| `std.datefmt` | `hl7_to_iso`, `iso_to_hl7`, `age_at(dob, ref)`, `business_days` |
| `std.codes` | `lookup`-backed code-system translation with fallbacks (`translate(system_from, system_to, code)`), unit conversion for common lab units |
| `std.dicomutil` | `patient_name_to_hl7`, `uid_from_oid`, `study_description_clean`, de-identification profile presets |
| `std.sqlutil` | `upsert_sql(driver, table, keys, cols)` generators, `batch_insert`, paging helpers |

Packs are versioned with the engine; users may fork them into their own libraries (copy-on-write).

### 14.2 Doc annotations

Every native function carries LuaLS-style annotations in the engine's embedded stub files (`---@param`, `---@return`, `---@class`, `---@field`), generated from Go registration metadata; the editor (CodeMirror) uses them for completion/hover/signature help (`libraries.md` §8). Stubs are tested against the registry (a function without annotations fails CI).

### 14.3 Mocks

`mock` module (tests only; unavailable at runtime): `mock.db("profile"):expect("SELECT … WHERE id = :id", {id=1}):returns(rows[, columns])`, `:fails(err)`; `mock.http("profile"):route("GET", "/x"):returns{status=200, json={…}}`; `mock.clock(t)`; every mock records calls for assertions (`mock.calls("profile")`); unexpected calls fail the test.
