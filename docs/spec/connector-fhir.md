# Package spec: `internal/datatype/fhir`, `internal/fhir`, `internal/connector/fhir`

Parent: `SPEC.md` §4 (data types), §7 (connectors), `connector-webservice.md` (HTTP client/listener, auth, egress — **reused verbatim**), `luastd.md` §2/§10 (profiles, Lua modules), `script.md`, `engine.md`, `attachments.md`.
Dependencies: stdlib only. In-repo: JSON document model (shared with `json`), FHIRPath subset evaluator, generated element-type tables, JOSE (shared with webservice).
Status: Draft v0.1. Behavioural contract; tests in §15 are the acceptance criteria.

---

## 1. Scope

| Component | Role |
|---|---|
| `fhir` data type | Lossless JSON document model for FHIR resources and Bundles, path access, FHIRPath (read), structural validation |
| `fhir-sender` | destination: create/update/upsert/conditional ops/patch/delete/transaction/batch/operation |
| `fhir-listener` | source: FHIR-style REST **write** endpoint (create, update, Bundle, `$process-message`, operations, subscription notifications) + generated `CapabilityStatement` |
| `fhir-poller` | source: incremental `search` by `_lastUpdated` (+ optional deletes via history) |
| `fhir-bulk` (phase 2) | source: Bulk Data `$export` client |
| Lua `fhir` module | clients, builders, converters, search helper (§10) |

**Versions:** R4 (4.0.1) is the default and the baseline of all tests; R4B (4.3.0) and R5 (5.0.0) are selectable per profile/flow (`version`), with element tables built behind tags (§13). Formats: **JSON only in v1** (`application/fhir+json`; plain `application/json` accepted). XML is a later item (§13).

Non-goals (v1): a FHIR **server** that stores/serves resources (the listener is write-only; reads return `405` + OperationOutcome), terminology service, profile/IG validation with FHIRPath invariants (delegated to a remote validator, §8), CDS Hooks, SMART App Launch (EHR/standalone flows; only **Backend Services** is supported), FHIR Mapping Language/StructureMap execution (mappings are written in Lua; the `std.v2tofhir` pack provides starters), Consent/Provenance enforcement.

---

## 2. `fhir` data type

### 2.1 Document model

- A `fhir` Document wraps an ordered, **lossless** JSON tree (shared implementation with `json`): key order and **number text preserved** (essential: `1.0`, `1.50`, `0.10` must stay byte-identical because FHIR decimals carry precision; integers > 2^53 preserved).
- Root must be an object with `resourceType` (string) — otherwise `ErrNotAResource`. Bundles are ordinary resources (`resourceType: "Bundle"`).
- `Parse` options: `max_size` 32 MiB, `max_depth` 64, duplicate keys → error `duplicate key`, NaN/Infinity rejected.
- Primitive extensions (`_birthDate`) are ordinary keys.

### 2.2 Paths (`Get/Set/Delete/Count/Each`)

JSON paths as in the `json` type (`name[0].family`, `$.entry[*].resource.id`) — this is the **write** path language. Reads additionally have:

```lua
msg:fhirpath("Patient.name.where(use='official').family")  -- array of strings/tables (FHIR values)
msg:fhirpath("Observation.value.ofType(Quantity).value", {resource=obs_doc})
```

`Get(path)` is the JSON path form only (predictable, symmetric with `Set`). `fhirpath` results: primitives as Lua strings/numbers/booleans (decimals as **strings** to keep precision unless `opts.decimal="number"`), complex values as Documents (fragments).

### 2.3 FHIRPath subset (normative list)

| Group | Supported |
|---|---|
| Literals | strings, booleans, integers, decimals, dates/times (`@2024-01-01`, `@2024-01-01T10:00:00Z`, `@T10:00`), quantities with UCUM unit strings (`5 'mg'`, comparison only for equal units), `{}` |
| Navigation | `.name`, `[n]`, `$this`, `$index`, `%resource`, `%context`, `%ucum`; **choice types** (`value` matches `valueQuantity`, `valueString`, … via element tables) |
| Filtering/projection | `where`, `select`, `repeat` (depth ≤ 20), `ofType`, `first`, `last`, `tail`, `skip`, `take`, `single`, `distinct`, `union`/`\|`, `combine`, `exclude`, `intersect` |
| Existence | `exists([crit])`, `empty`, `count`, `all`, `allTrue`, `anyTrue`, `allFalse`, `anyFalse`, `hasValue`, `not` |
| Logic/comparison/math | `and or xor implies`, `= != ~ !~ < > <= >=`, `+ - * / div mod`, `&` (string concat), `iif`, `in`, `contains`, `is`, `as` |
| Strings | `startsWith endsWith contains matches replace replaceMatches length upper lower substring indexOf split join trim toChars` |
| Conversion | `toString toInteger toDecimal toBoolean toDate toDateTime toQuantity convertsToX` |
| FHIR-specific | `extension(url)`, `hasValue`, `resolve()` (**only** within the same Bundle via `fullUrl`/relative reference; otherwise empty), `memberOf()` **not** supported (needs terminology) |
| Dates | `now()`, `today()`, `timeOfDay()` (engine clock) |

Anything else raises `kind="parse", code="unsupported_fhirpath"` naming the function (never a silent empty result). Expressions ≤ 4 KiB; evaluation limits: 100,000 steps, depth 64, result ≤ 100,000 items. Evaluation is **pure** (no I/O).

### 2.4 Metadata for search

Default suggested metadata columns for FHIR flows: `resource_type`, `resource_id`, `version_id`, `identifier` (first identifier `system|value` token), `patient_ref`, `last_updated` (timestamp). The listener/poller fill `sourceMap` fields (below); scripts copy to `ctx.metadata`.

---

## 3. Connection profile `fhir`

Extends the `http` profile (`luastd.md` §2.1; all HTTP/TLS/egress/proxy settings apply).

| Property | Default | Notes |
|---|---|---|
| `base_url` | — | e.g. `https://fhir.example.org/r4` (no trailing slash) |
| `version` | `4.0.1` | `4.0.1`, `4.3.0`, `5.0.0` — selects element tables, `Accept` `fhirVersion` parameter, subscription handling |
| `prefer` | `return=minimal` | `minimal`, `representation`, `OperationOutcome`; per-op override |
| `auth` | none | any `connector-webservice.md` §2.4 type, plus **`smart_backend`** (below) |
| `capability_check` | `warn` | on start/test: `GET [base]/metadata`; verify `fhirVersion` major.minor equals the profile version; for each configured op verify interaction support (create/update/search-type/…); `warn` logs + alert, `strict` fails start, `off` skips |
| `validator_url` | none | optional remote validator (§8) — an HTTP profile or URL under the egress policy |
| `max_rps` | 0 (unlimited) | token bucket to protect fragile servers |
| `request_id_header` | `X-Request-Id` | |
| `default_headers` | `{}` | |
| `meta_source` | none | template for `meta.source` stamped on outgoing resources (e.g., `urn:joy-connect:${flow.name}`) |

**`smart_backend` auth (SMART Backend Services, client-credentials with asymmetric JWT):**

| Property | Notes |
|---|---|
| `client_id` | |
| `key_ref` | private key secret (RSA ≥ 2048 or EC P-384/P-256) |
| `alg` | `RS384` (default), `ES384`, `RS256`, `ES256` |
| `kid` | key id published in the client's JWKS registered at the server |
| `token_url` | explicit, or **discovered** from `[base]/.well-known/smart-configuration` (`token_endpoint`; cached 1 h; egress-checked) |
| `scope` | e.g. `system/Patient.rs system/Observation.cud` (SMART v2) or `system/*.read` (v1); least privilege is validated against the configured operations (`fhir.scope_check`: warn if a needed interaction isn't covered) |
| `assertion_ttl` | 300 s (≤ 5 min) |
| `publish_jwks` | when true the engine serves the **public** JWKS at `/.well-known/jwks/<client_id>.json` (admin-enabled, unauthenticated by design) so servers can fetch via `jku`/registration |

Assertion JWT: header `{alg, typ:"JWT", kid}`; claims `{iss: client_id, sub: client_id, aud: token_url, jti: <random 128-bit>, exp: now+ttl}` (+ `nbf`/`iat` optional). Token request (`application/x-www-form-urlencoded`): `grant_type=client_credentials`, `scope`, `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`, `client_assertion=<jwt>`. Token cache/refresh as `connector-webservice.md` §2.4.

---

## 4. `fhir-sender` (destination)

### 4.1 Properties

| Property | Default | Notes |
|---|---|---|
| `profile` | — | `fhir` profile |
| `operation` | `create` | `create`, `update`, `upsert` (conditional update), `upsert_by_id`, `conditional_create`, `patch`, `delete`, `conditional_delete`, `transaction`, `batch`, `operation`, `search`, `read` |
| `resource_type` | from content | required for `operation`/`search`/`read` templates |
| `id` | `${fhirpath:id}` | template for `update`/`delete`/`read`/`patch`; for `upsert_by_id` see below |
| `search` | none | template query string for conditional ops (`identifier=${...}`) |
| `identifier_for_upsert` | first identifier | `{system, value}` selector (FHIRPath) used to build the default conditional search `identifier=system\|value` and for `upsert_by_id` |
| `if_match` | `none` | `none`, `etag` (use `${connectorMap.etag}`), `read` (GET current, send `If-Match: W/"version"`) |
| `prefer` | profile | override |
| `validate` | `structural` | `none`, `structural`, `remote`, `both` (§8) |
| `strict_refs` | `true` for transaction/batch | check Bundle internal references |
| `max_bundle_entries` | 1000 | |
| `store_response` | `outcome_only` | `none`, `outcome_only` (OperationOutcome/Location/ETag), `full` |
| `threads` | 1 | many servers prefer low concurrency; ordering per `engine.md` §7 |

### 4.2 Request construction

| Operation | HTTP |
|---|---|
| `create` | `POST [base]/{type}` |
| `update` | `PUT [base]/{type}/{id}` (resource `id` must equal URL id → else `ErrIdMismatch`, non-retryable) |
| `upsert` | `PUT [base]/{type}?{search}` (conditional update; resource `id` removed or must match) |
| `upsert_by_id` | id = `fhir.id_from_identifier(system, value[, type])` (§7.1) set in the resource and URL: `PUT [base]/{type}/{id}` (idempotent, no search load; requires server support for client-assigned ids) |
| `conditional_create` | `POST [base]/{type}` + `If-None-Exist: {search}` |
| `patch` | `PATCH [base]/{type}/{id}`; body JSON Patch (`application/json-patch+json`) or FHIRPath Patch (`Parameters`, `application/fhir+json`); message content is the patch document |
| `delete` / `conditional_delete` | `DELETE [base]/{type}/{id}` / `DELETE [base]/{type}?{search}` |
| `transaction` / `batch` | `POST [base]` with the Bundle (type must match, entries ≤ `max_bundle_entries`, each entry has `request`) |
| `operation` | `POST [base][/{type}[/{id}]]/$name` with `Parameters` (or `GET` for idempotent read-only ops when configured) |
| `search` / `read` | `GET`; the response becomes RESPONSE content (for enrichment flows) |

Headers: `Accept: application/fhir+json; fhirVersion=<major.minor>`, `Content-Type: application/fhir+json; charset=utf-8`, `Prefer`, `If-Match`/`If-None-Exist`/`If-None-Match` as applicable, `X-Request-Id`, idempotency header optional. `meta.source` stamping and `meta.tag` additions per config (`add_meta_tags`). Resource `meta.versionId`/`lastUpdated` are **removed** before create/update (servers assign them) unless `keep_meta: true`.

### 4.3 Outcome mapping

HTTP status first, then OperationOutcome refinement:

| Status | Outcome |
|---|---|
| 200, 201, 204 | `SENT`; `connectorMap`: `fhir_status`, `fhir_location`, `fhir_id`, `fhir_version_id` (from `Location` `/_history/{v}` or `ETag W/"v"`), `fhir_etag`, `fhir_last_modified` |
| 400, 405, 406, 415, 422 | non-retryable `ERROR` (issues summarized: severity/code/`expression`/`diagnostics` ≤ 2 KiB; text may echo data → stored only if `store_error_body`) |
| 401 | one token refresh + retry; then non-retryable |
| 403 | non-retryable (alert: scope/permission) |
| 404 | `update`/`delete` per config `on_not_found: error|success` (default `error`); `read`/`search` → `ERROR` non-retryable |
| 409 | version conflict: with `if_match=read` → re-read and retry (retryable, max 3 per message); else non-retryable |
| 410 | `delete` → success; others non-retryable |
| 412 | `upsert`/`conditional_*` with multiple matches → non-retryable (`code="multiple_matches"`); with `If-Match` → treated like 409 |
| 413 | non-retryable |
| 429 | retryable (`Retry-After`) |
| 5xx, network | retryable |

**OperationOutcome refinement:** if the body is an OperationOutcome and any `issue.code` ∈ {`timeout`, `transient`, `lock-error`, `no-store`, `exception`, `throttled`} the failure is **retryable** regardless of 4xx status; issue codes ∈ {`invalid`, `structure`, `required`, `value`, `invariant`, `security`, `login`, `unknown`, `expired`, `forbidden`, `suppressed`, `processing`, `not-supported`, `duplicate`, `multiple-matches`, `not-found`, `deleted`, `incomplete`, `business-rule`} keep 4xx non-retryable. 5xx stays retryable.

**Bundles:**

- `transaction`: HTTP 200 with a `transaction-response` Bundle → `SENT`; per-entry `response.status` ≥ 400 should not occur (server rolls back and returns an OperationOutcome with 4xx/5xx) — if it does, the message is `ERROR` listing entry indexes. Entry `response.location`/`etag` saved as a compact `fhir_entries` map in `connectorMap` (≤ 100 entries; larger summarized).
- `batch`: 200 with `batch-response`; entries ≥ 500 or `transient` issues → retryable **only if** `batch_retry: whole` (default `error`: the batch is not atomic, retrying the whole bundle may duplicate non-idempotent entries; conditional/`PUT` entries are safe → configurable); any failed entry → `ERROR` with entry list.
- Bundle/entry validation failures before sending (missing `request`, dangling references with `strict_refs`) → non-retryable `ERROR` (`code="bundle_invalid"`).

### 4.4 Rate and size handling

`max_rps` token bucket; request body ≤ `max_request_bytes` (profile; 16 MiB default); `Binary`/`Attachment.data` > `offload_attachment_over` (default off) may be replaced by blob refs on ingest and re-inlined here (`${blob}` rule, `attachments.md` §2).

---

## 5. `fhir-listener` (source)

Built on the HTTP listener (`connector-webservice.md` §4): TLS, auth providers, rate limits, routes, timeouts all apply.

### 5.1 Properties

| Property | Default | Notes |
|---|---|---|
| `base_path` | `/fhir` | |
| `version` | `4.0.1` | for `CapabilityStatement`, validation, `Accept` parsing |
| `accepted_types` | all | list of resource types; others → `422`/`OperationOutcome` `not-supported` |
| `interactions` | `create, update, transaction, batch` | also `delete`, `patch`, `operation`, `process-message`, `notification` |
| `allowed_operations` | `[]` | e.g. `$process-message`, `$my-op`, type-level `Patient/$x` |
| `validate` | `structural` | `none|structural` with `errors_only` (unknown elements = warning) or `strict` |
| `bundle_mode` | `whole` | `whole` or `split_entries` |
| `accept_as` | `202` | status for accepted writes: `202`, `201`, `200` (see §5.3) |
| `prefer_default` | `minimal` | response body policy |
| `max_body` | 16 MiB | |
| `auth` | required | route-level auth (`connector-webservice.md` §4.3); `none` needs explicit `i_understand` |

### 5.2 Endpoints

| Method + path | Behaviour |
|---|---|
| `GET [base]/metadata` | generated `CapabilityStatement` (R4: `kind: instance`, `fhirVersion`, `format: ["json"]`, `rest[0].mode=server`, `resource[]` for `accepted_types` with the configured write interactions, `operation[]`, `implementation.description`, `software.name = "joy-connect"`, version); also `?mode=terminology` → 400 |
| `POST [base]/{type}` | create → message (`sourceMap.fhir_interaction=create`) |
| `PUT [base]/{type}/{id}` | update (`id` must match body id or body id absent → set; mismatch → 400) |
| `PUT [base]/{type}?{search}` | conditional update → message with `fhir_search` (listener does not evaluate matches) |
| `PATCH`, `DELETE` | only if enabled: message with `fhir_interaction=patch|delete`, content = patch/empty |
| `POST [base]` | Bundle (`transaction`, `batch`, `message`, `collection`, `document`): handled per `bundle_mode` (§5.4) |
| `POST [base]/$process-message` | FHIR messaging: body is a `Bundle` of type `message`; response is a `message` Bundle with `MessageHeader.response{identifier, code}` (§5.3) |
| `POST [base]/{type}[/{id}]/$op` | operation if allowed: `Parameters` body → message |
| `POST [base]/subscription-notify/{name}` | subscription notification (§11) |
| anything else (reads, searches, history, `_search`) | `405`/`501` + OperationOutcome `not-supported` (the listener stores nothing it could serve) |

`Content-Type`: `application/fhir+json`, `application/json`; XML → `415` (OperationOutcome). `Accept`/`_format`: JSON only; XML → `406`.

### 5.3 Responses (per ACK policy, `engine.md` §5.4/§9)

- `accept_as: 202` is the **honest default** (the engine accepted the resource for processing; it is not retrievable from this endpoint). `201`/`200` are available for clients that insist on those codes; with `201` a `Location: [base]/{type}/{id}` header is generated (`id` = body id, else the **message id**-derived UUIDv5) — documented that this resource is **not** retrievable here.
- Body per `Prefer`: `minimal` → empty; `OperationOutcome` → `{issue:[{severity:"information", code:"informational", diagnostics:"Accepted for processing (id …)"}]}`; `representation` → echoes the request body.
- `AFTER_SOURCE_PROCESSING`/`AFTER_ALL_DESTINATIONS`: source/destination errors → OperationOutcome: parse/validation → `400`/`422` (`code: invalid|structure|required|value`), processing failure → `500` (`code: exception`), busy → `503` (`code: transient`, `Retry-After`), timeout → `504`. Messages are generic unless `error_detail: true`.
- `$process-message`: response Bundle (`type: message`) with `MessageHeader` (`response.identifier` = request header id, `response.code` = `ok` | `transient-error` | `fatal-error` per outcome; `response.details` → OperationOutcome reference) — required by the FHIR messaging spec.
- Bundle (`transaction`/`batch`) response with `bundle_mode: split_entries`: `transaction-response`/`batch-response` Bundle with, per entry, `response.status` = configured `entry_status` (default `"202 Accepted"`; `"201 Created"`/`"200 OK"` allowed) and `response.outcome` where applicable; failures produce a single OperationOutcome with the HTTP error status for **transactions** (all-or-nothing) and per-entry error statuses for **batches**.

### 5.4 Bundle handling

- `whole`: the Bundle is one message (`sourceMap.fhir_bundle_type`, `fhir_bundle_id`, `fhir_entry_count`).
- `split_entries`: each `entry.resource` (skipping the `SubscriptionStatus` entry when `skip_status_entry`) becomes one message through **`DispatchBatch`** (all entries or none): `sourceMap`: `fhir_bundle_id`, `fhir_bundle_type`, `fhir_entry_index`, `fhir_entry_full_url`, `fhir_entry_request_method`, `fhir_entry_request_url`, `fhir_type`, `fhir_id`; idempotency key `bundle:{bundle_id or sha256(body)}:{index}`. Entries without a resource (e.g., `DELETE`) produce a message with empty content and `fhir_interaction=delete`. References inside entries are left untouched (scripts may resolve with `msg:fhirpath("…resolve()")` only on the **whole** bundle; with `split_entries` an `entry_context` Document with the original Bundle is available via `ctx.source_map.fhir_bundle_blob` when `keep_bundle: true` (blob ref)).
- Limits: entries ≤ 10,000, nesting of Bundles ≤ 3.

### 5.5 Validation on receipt

`structural` (§8) before ingest: failure → `400`/`422` OperationOutcome with up to 20 issues (`expression` paths, no values echoed unless `error_detail`); nothing is ingested. `none` skips.

### 5.6 `sourceMap` (single-resource messages)

`fhir_interaction` (`create|update|conditional_update|patch|delete|transaction|batch|operation|message|notification`), `fhir_type`, `fhir_id`, `fhir_version` (profile), `fhir_search`, `fhir_if_none_exist`, `fhir_if_match`, `fhir_prefer`, `fhir_operation`, plus the HTTP fields of `connector-webservice.md` §4.2.

---

## 6. `fhir-poller` (source)

Compiles to the atomic ingest of `connector-script.md` §3.3.

### 6.1 Properties

| Property | Default | Notes |
|---|---|---|
| `profile` | — | |
| `resource_types` | — | list; each type has its own checkpoint |
| `search` | `{}` | extra parameters per type or common (e.g., `status=final`, `_include=Observation:patient`) |
| `schedule` | `interval: 60s` | |
| `initial_since` | `1970-01-01T00:00:00Z` | first run lower bound (`now-24h` expressions allowed) |
| `overlap` | `5m` | re-read window below the checkpoint to survive commit lag on the server |
| `page_size` | 100 | `_count` |
| `max_pages` | 100 | per type per poll |
| `max_items_per_poll` | 10,000 | |
| `emit` | `resource` | `resource` (one message per entry, `search.mode=match`), `bundle` (one per page) |
| `emit_includes` | `false` | emit `_include`d resources as messages (`sourceMap.fhir_search_mode=include`) |
| `include_deletes` | `false` | also poll `[base]/{type}/_history?_since=…` and emit deletions |
| `idempotency_key` | `${type}/${id}/${meta.versionId \|\| meta.lastUpdated}` | |

### 6.2 Algorithm (per type)

```
since := checkpoint[type] - overlap   (or initial_since)
GET [base]/{type}?_lastUpdated=ge{since}&_sort=_lastUpdated&_count=N&{search}
for each page (≤ max_pages):
    for entry in bundle.entry where search.mode in (match [, include]):
        emit(resource) with idempotency key
        track maxLastUpdated = max(meta.lastUpdated)  (entries lacking meta.lastUpdated: warning counter; if ALL lack it → poll fails: "server does not provide lastUpdated")
    commit(batch of the page, checkpoint[type] = maxLastUpdated)      -- atomic (DispatchBatch)
    next := bundle.link[relation=next].url
    if next absent: break
    validate next: scheme+host+port == base_url origin (else error `ErrEgressDenied`); follow it
```

- Duplicates from the overlap window are dropped by idempotency keys (`ErrDuplicate` is expected and counted).
- The checkpoint only moves **forward**; clock skew between server and engine never matters (only server-provided `lastUpdated`).
- **Deletes** (`include_deletes`): `GET [base]/{type}/_history?_since={since}&_count=N` → entries with `request.method == "DELETE"` emit a message: empty content, `sourceMap.fhir_interaction=delete`, `fhir_type`, `fhir_id`, `fhir_deleted_at` (`response.lastModified`), key `delete:{type}/{id}/{lastModified}`.
- Errors: HTTP/OperationOutcome mapping as §4.3; a failing type does not block the other types in the same poll (their commits stand); poll health reports per-type errors.

---

## 7. References, ids, bundles

### 7.1 Deterministic ids

`fhir.id_from_identifier(system, value[, resource_type])` = **UUID v5** with namespace `NAMESPACE_URL` over the UTF-8 string `system .. "|" .. value`, or `resource_type .. ":" .. system .. "|" .. value` when a type is given; lower-case canonical text. Normative vector: `("http://example.org/mrn", "12345")` → `42e3dede-4d83-512a-a35e-4f1c0c08205d`. Empty `value` → error. Used by `upsert_by_id` so that retries and re-deliveries address the same resource without search queries.

### 7.2 Bundle builder (Lua, §10)

```lua
local b = fhir.bundle_builder("transaction")
local pat = b:put(patient_res, { key = "pat", url = "Patient?identifier=" .. fhir.token("http://example.org/mrn", "12345") })
local enc = b:post(encounter_res, { key = "enc" })
encounter_res.subject = pat:ref()            -- reference to urn:uuid:<generated> fullUrl, rewritten at build
obs.encounter = enc:ref()
return b:build()                             -- Bundle with fullUrl (urn:uuid:…) for entries lacking one, request{method,url,ifNoneExist}
```

Rules: `fullUrl` generated as `urn:uuid:<random v4>` unless `id` strategy `deterministic` (UUIDv5 from key); references to builder keys are rewritten to `fullUrl`; `build()` validates: unique fullUrl, `request` present per entry, references resolvable (`strict_refs`), entry count ≤ limit.

### 7.3 References

`Reference` normalization helpers: `fhir.ref_parse("Patient/123")`, `fhir.ref("Patient", "123")`, absolute URL vs relative vs `urn:uuid` vs contained (`#id`) classification; `contained` resources validated for unique ids and **use**.

---

## 8. Validation

| Level | What | Where |
|---|---|---|
| `none` | JSON is well-formed with `resourceType` | — |
| `structural` | **In-repo, offline:** `resourceType` known for the version; unknown elements (error or warning per mode); primitive datatype syntax per the version's regexes (`id`, `date`, `dateTime`, `instant`, `time`, `decimal`, `integer`, `positiveInt`, `unsignedInt`, `base64Binary`, `code`, `oid`, `uuid`, `uri`/`url`/`canonical` no whitespace, `string` non-empty and ≤ 1 MiB) **plus calendar validity** (`2024-02-30` fails); cardinality (`min`/`max`) from element tables; choice-type exclusivity (only one `value[x]`); array-vs-scalar shape; `contained`/`id` uniqueness; `Reference` syntax; extension shape (`url` required); `meta.profile` syntax; **not** checked: terminology bindings, profiles, invariants, slicing | `internal/fhir/validate` |
| `remote` | `POST [validator_url]/{type}/$validate` (R4 `Parameters` with `resource` or body = resource) → OperationOutcome; severity `error|fatal` → failure; `warning|information` recorded | any server supporting `$validate` (HAPI, Firely, Azure FHIR, …) or a HAPI validator service |
| `both` | structural first, then remote |

Failure outputs a bounded list of issues (`severity`, `code`, `expression`, `text` ≤ 200 chars; values never echoed). Validation results optionally stored in `connectorMap.fhir_validation` (issue counts + first 5).

---

## 9. Search parameter helper

`fhir.search_query{ type = "Observation", params = { ... }, count = 50, sort = "-date", include = {...} }` → query string (no leading `?`). Rules:

- Each param value may be a string (used as-is after escaping), a table `{ prefix = "ge", value = "…" }`, `{ system = "…", value = "…" }` for tokens (`system|value`), or `{ any = { … } }` (OR → comma-joined), `{ all = { … } }` (AND → parameter repeated); modifiers via key suffix `"name:exact"`, `"name:missing"`, `"name:not"`, `"name:contains"`, `"name:above"`, `"name:below"`, `"name:in"`, `"name:of-type"`.
- **Escaping** (applies to each *value* before joining): backslash-escape `\`, `$`, `,`, `|`; the structural `|` between system and value and the `,` between OR alternatives are **not** escaped. After composing, the whole parameter value is percent-encoded (RFC 3986; `+` in time zones becomes `%2B`).
- Prefixes `eq ne gt lt ge le sa eb ap` validated for date/number/quantity use; dates validated per FHIR date syntax.
- `_count`, `_sort`, `_include`, `_revinclude`, `_elements`, `_summary`, `_total`, `_lastUpdated` supported as top-level fields.

Vectors (normative):

| Input | Output |
|---|---|
| `params={ identifier={ system="urn:oid:1.2", value="a,b\|c" } }` (value literally `a,b\|c`: a comma and a pipe) | `identifier=urn%3Aoid%3A1.2%7Ca%5C%2Cb%5C%7Cc` |
| `params={ _lastUpdated={ prefix="ge", value="2024-01-02T03:04:05+01:00" } }` | `_lastUpdated=ge2024-01-02T03%3A04%3A05%2B01%3A00` |
| `params={ code={ any={ "a", "b" } } }` | `code=a%2Cb` |
| `params={ date={ all={ {prefix="ge",value="2024-01-01"}, {prefix="lt",value="2024-02-01"} } } }` | `date=ge2024-01-01&date=lt2024-02-01` |
| `params={ ["name:exact"]="O'Brien" }` | `name%3Aexact=O%27Brien` |
| `count=50, sort="-date"` | `_count=50&_sort=-date` |

---

## 10. Lua `fhir` module (profile type `fhir`, grants `read|write|operation`; errors per `luastd.md` §4 with `detail.issues`)

```lua
-- documents and builders (pure)
fhir.parse(text) / fhir.new("Patient", tbl) / fhir.type(doc) / fhir.is_resource(v)
fhir.coding(system, code[, display[, version]])            fhir.codeable({codings...}[, text]) / fhir.codeable(coding, text)
fhir.identifier(system, value[, {use=, type=, period=, assigner=}])
fhir.reference(res | "Type/id" | {type=,id=}[, display])  fhir.human_name{family=, given={…}, prefix=, suffix=, use=}
fhir.quantity("5.40", "mg", "http://unitsofmeasure.org", "mg")   -- value as STRING preserves precision
fhir.period(start, end)  fhir.address{…}  fhir.contact_point(system, value[, use])
fhir.date(x[, "year"|"month"|"day"])  fhir.datetime(x[, {precision=, zone=}])  fhir.instant(x)  fhir.time(x)
   -- x: HL7 TS string (hl7.datetime object), `time` object, ISO string. Rules: partial precision allowed for date/dateTime
   -- (year, year-month, date); a time part REQUIRES seconds and a timezone offset (default: flow/engine zone);
   -- instant requires full precision + offset; invalid calendar values → nil, err
fhir.id_from_identifier(system, value[, resource_type])   fhir.token(system, value)   fhir.uuid_urn()
fhir.params{ name = value, … } / fhir.p.string("n", v) / fhir.p.resource("n", doc) / fhir.p.coding(...)   -- Parameters builders
fhir.bundle_builder(type) (§7.2)   fhir.chunk_bundle(bundle, n)   -- batch bundles only; transaction → error
fhir.outcome(doc_or_error) → { ok=bool, issues={{severity=,code=,text=,expression={…}}…} }
fhir.search_query{…} (§9)
fhir.validate(doc[, {level="structural"}]) → ok, issues

-- remote (granted profile)
local c = fhir.client("ehr_fhir")
c:read(type, id[, {if_none_match=etag}])      c:vread(type, id, vid)       c:search(type, params[, {max_pages=1}]) → Bundle Document (all pages merged up to max_pages? no: first page; use search_iter)
c:search_iter(type, params[, {page_size=100, max_items=10000}])  -- iterator over entry resources following same-origin next links
c:create(res[, {prefer=}])  c:update(res[, {if_match=}])  c:upsert(type, search, res)  c:upsert_by_id(res, {system=, value=})
c:patch(type, id, patch)  c:delete(type, id)  c:transaction(bundle)  c:batch(bundle)
c:operation("$name", params[, {type=, id=, method="POST"}])  c:capabilities()  c:history(type[, id], {since=, count=})
c:translate{...}  c:validate_code{...}  c:lookup{...}  c:expand{...}     -- terminology convenience wrappers over operations (optional {cache_ttl=seconds})
-- each call returns (Document|nil, meta) with meta = {status=, location=, etag=, version_id=, headers=…}
```

Counts against the script's external-call budget; `search_iter` counts one call per page. `msg:fhirpath` is available on `fhir` Documents.

---

## 11. Subscription notifications

| FHIR version | Handling in `fhir-listener` |
|---|---|
| R4 (`rest-hook`) | endpoint `[base]/subscription-notify/{name}`: **empty-body** POST (ping) → message with `fhir_interaction=notification`, empty content (script fetches the resource via the `fhir` client); payload variants (`application/fhir+json` resource) → message = resource; header secret check via route auth (e.g., `X-Subscription-Secret` static or bearer) |
| R4B/R5 (topic-based) | `Bundle` type `subscription-notification` with first entry `SubscriptionStatus`: `handshake`/`heartbeat` → answered `200` and **not** ingested (`emit_heartbeats: false`); `event-notification`/`query-status` → ingested per `bundle_mode` (status entry kept in `sourceMap.subscription_status` JSON: `status`, `type`, `eventsSinceSubscriptionStart`, `topic`, `subscription`) |

The engine does **not** create or manage `Subscription` resources on the remote server in v1 (done by an admin or a deploy-script with the `fhir` client); `fhir.subscription_template{…}` builds R4/R5 Subscription resources for convenience.

---

## 12. Bulk Data export (`fhir-bulk`, phase 2)

Asynchronous kickoff and download per the FHIR Bulk Data Access IG:

1. Kickoff: `GET [base]/$export` | `Group/{id}/$export` | `Patient/$export` with `_type`, `_since` (from checkpoint `transactionTime`), `_typeFilter`, `_outputFormat=application/fhir+ndjson`; headers `Accept: application/fhir+json`, `Prefer: respond-async`. Expect `202` + `Content-Location` (status URL; same-origin or allow-listed).
2. Poll status URL honoring `Retry-After`/`X-Progress` (min 5 s, max 10 min, overall `max_duration` default 6 h); `202` → continue; `200` → manifest; `4xx/5xx` with OperationOutcome → fail (`retryable` per status).
3. Manifest `{transactionTime, request, requiresAccessToken, output[{type,url,count}], deleted[], error[]}`: output file URLs fetched through the egress policy (hosts must be in `allowed_hosts` — manifests often point to storage hosts; **no implicit trust**); bearer token sent only if `requiresAccessToken` is true **and** the host equals the base host or is explicitly `token_hosts`-listed.
4. Each NDJSON file is **streamed** (constant memory): one message per line (`sourceMap.fhir_type`, `fhir_file`, `fhir_line`), idempotency key from `type/id/versionId`; commits every `commit_batch` lines (atomic with a file-progress checkpoint `{file, line}` so restarts resume mid-file).
5. `deleted[]` files → delete messages; `error[]` files → OperationOutcome NDJSON surfaced as alerts (not messages).
6. On completion checkpoint `transactionTime` (used as the next `_since`); `DELETE` the status URL to release server resources; cancel on flow stop.

---

## 13. Versions, element tables, FHIR XML (later)

- **Element-type tables** are generated at build time (`go generate`) from the official FHIR definitions (`profiles-resources.json`, `profiles-types.json`; CC0): per resource/datatype the element tree with `min`, `max`, primitive/complex type(s), choice-type expansion, `contentReference`, fixed `resourceType` list. Stored as compact binary/Go tables (≈ 1–2 MB per version). R4 is compiled in by default; **R4B** (`fhir_r4b`) and **R5** (`fhir_r5`) are build tags. A profile selecting a version absent from the build fails validation.
- Differences handled per version: subscription model (§11), `Accept` `fhirVersion` parameter, R5-only resource types, `Bundle` search `link` variations, `Parameters` shapes; everything else is version-agnostic JSON handling.
- **FHIR XML** (and XML ↔ JSON conversion with primitive `value` attributes, extension forms, `xhtml` narrative) is **not in v1**; the Document model and element tables make it implementable later (`convert.fhir_to_xml/xml_to_fhir`, listener/sender XML content types).

---

## 14. Observability and security

Metrics (labels `flow`, `connector`, `resource_type`): `joyconnect_fhir_requests_total{interaction,status_class}`, `_request_seconds`, `_validation_total{level,result}`, `_operation_outcome_issues_total{severity,code}`, `_bundle_entries_total{status}`, `_poll_resources_total`, `_poll_lag_seconds` (now − checkpoint), `_duplicates_total`, `_token_requests_total{result}`, `_capability_mismatch_total`, `_bulk_files_total`, `_bulk_lines_total`.
Security: PHI never in logs/metrics/errors (OperationOutcome `diagnostics`/text excerpts only when `store_error_body`); least-privilege SMART scopes with a deploy-time scope check; private keys only as secrets; JWKS endpoint serves public keys only; egress policy on every hop including `next` links, `Location`, manifests and token endpoints; `Authorization` never forwarded cross-origin; listener auth required by default; resource ids/identifiers in metadata columns are PHI.

---

## 15. Tests

1. **Document/paths:** lossless round trip (golden corpus: official FHIR R4 examples — the full `examples-json` set in CI — must `Parse→Serialize` byte-identically except for whitespace normalization option); decimal vectors (`1.0`, `1.50`, `100`, `1e2`, `0.000000000000000001`, negative zero); duplicate keys; deep/oversized inputs.
2. **FHIRPath:** subset conformance against the official `tests-fhir-r4` cases for every supported function (generated test table; unsupported ones assert `unsupported_fhirpath`), choice-type navigation, `resolve()` inside Bundles, precision/timezone comparison rules for dates, quantity equality, evaluation limits.
3. **Structural validation:** every primitive type with valid/invalid/boundary vectors (leap days, `2024-02-30`, `24:00:00`, missing time zone with time, leading zeros in integers, huge decimals), cardinality and choice-type errors, unknown elements (strict/lenient), `contained` rules, shape errors (array vs object), valid official examples all pass; comparison run against the HAPI validator for a corpus (differences reviewed, not required equal, since profiles/terminology are out of scope).
4. **Sender:** outcome table (status × OperationOutcome codes), conditional ops (200/201/412 multiple matches), `upsert_by_id` idempotence across retries, `If-Match` read-modify-write conflict loop, transaction/batch response handling (partial failures, per-entry statuses), `Prefer` variants, Location/ETag parsing (`W/"3"`, `/_history/3`), `meta` stripping, `meta.source` stamping, rate limiting, 401 refresh once, SMART assertion vectors (header/claims/`jti` uniqueness/exp ≤ 5 min), token request form fields, capability-check modes.
5. **Listener:** endpoint matrix incl. 405 for reads, content negotiation (JSON/XML), `accept_as` variants and `Location` generation, Prefer handling, `$process-message` response structure, Bundle `whole` vs `split_entries` atomicity (crash injection mid-`DispatchBatch`), `transaction-response` content, CapabilityStatement generation validated by the HAPI validator, subscription notifications (R4 ping, R4B/R5 handshake/heartbeat/event), auth failures.
6. **Poller/bulk:** paging with same-origin enforcement (malicious `next` to another host refused), overlap + dedupe, checkpoint monotonicity under out-of-order `lastUpdated`, resources lacking `lastUpdated`, delete detection via `_history`, bulk flow with manifest on another host (allow-list), mid-file restart resume, constant memory on a 2 GB NDJSON.
7. **Lua module:** every builder with vectors (datetime precision/time zone rules, `quantity` string precision, `identifier`, `codeable`), `id_from_identifier` vector (§7.1), search-query vectors (§9), bundle builder reference rewriting and `strict_refs` errors, `search_iter` limits, `fhir.outcome` parsing, mocks (`mock.fhir`).
8. **Interop (CI containers):** HAPI FHIR JPA server (R4; also R5 image nightly): create/update/conditional ops, transactions, search paging, `_history`, `$validate`, `$export` (bulk), subscriptions (rest-hook), SMART backend auth via a test authorization server (e.g., a small in-repo fake implementing the JWT-assertion flow); optional Azure/Google/Epic sandboxes are manual.
9. **Fuzz:** `FuzzFHIRJSON` (parser), `FuzzFHIRPath`, `FuzzSearchQuery`, `FuzzReference`, `FuzzBundleBuilder`, `FuzzPrimitiveRegex`.
10. **Benchmarks:** parse+structural-validate a 10 KB Patient ≤ 120 µs; FHIRPath simple expression ≤ 20 µs; Bundle of 1,000 Observations (2 MB) parse+split ≤ 40 ms; sender ≥ 500 resources/s to a local fake (keep-alive).
11. **Acceptance:** all green under `-race`; coverage ≥ 85 %; no third-party imports (stdlib + in-repo only); official examples round-trip; dependency budget holds; `go vet`/`staticcheck` clean.

---

## 16. Spikes (M3–M4; record in `docs/dependencies.md`)

| # | Question | If not as assumed |
|---|---|---|
| 1 | Generated element tables for R4 fit ≤ 2 MB and generate deterministically from the official bundles; licence/attribution notes recorded | store as embedded compressed asset loaded lazily |
| 2 | FHIRPath subset covers the expressions used by the v2-to-FHIR IG mappings and typical `where(...)` selectors | extend the list (measure with a corpus) |
| 3 | HAPI/other servers' behaviour for `upsert_by_id` (client-assigned UUID ids) and conditional update without `id` in the body | document per server; make `upsert` the default for non-HAPI |
| 4 | RS384/ES384 JWT assertions accepted by target servers; `jku` vs registered JWKS expectations | make `alg` configurable (already); document per server |
| 5 | R4B vs R5 subscription notification payload differences | version-specific parsers behind the same `Notification` model |

---

## 17. Amendments elsewhere

1. `SPEC.md` §4: add `fhir` to supported data types (JSON only); §6/§7: built-ins `fhir-sender`, `fhir-listener`, `fhir-poller`, `fhir-bulk`; §16 milestones (see the milestone amendment).
2. `connector-webservice.md` §2.4: `smart_backend` is implemented as a preset of `oauth2_jwt` (shared code).
3. `luastd.md` §5.1: `convert.fhir_to_xml/xml_to_fhir` remain "not in v1" (consistent with §13 here).
