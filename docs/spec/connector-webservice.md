# Package spec: `internal/connector/http` (web service connectors: REST, SOAP, GraphQL, gRPC)

Parent: `SPEC.md` §6, §7 (connectors), §11.3 (transport security), `mllp.md` §6 (TLS configuration shared), `luastd.md` §2 (profiles), §7 (Lua client modules), `engine.md` §5/§9 (Dispatch, ACK policies), `attachments.md`.
Consumers: `connector-fhir.md` builds on this package (HTTP client, auth, egress, listener).
Dependencies: **stdlib only** (`net/http`, `crypto/tls`, `encoding/xml|json`, `compress/gzip`, `mime`, `net/netip`). In-repo: JOSE/JWT, OAuth2, SOAP, GraphQL envelope, gRPC framing + protobuf wire codec, WSDL subset parser.
Status: Draft v0.1. Behavioural contract; tests in §13 are the acceptance criteria.

---

## 1. Scope

| Connector | Direction | Protocol profiles |
|---|---|---|
| `http-listener` | source | `rest` (generic), `soap` (1.1/1.2 endpoint), `grpc` (unary server), `webhook` (REST with signature verification) |
| `http-sender` | destination | `rest`, `soap`, `graphql`, `grpc` (unary), plus templated styles (`jsonrpc`, OData as REST templates) |
| `http-poller` | source | `rest` (paginated GET/POST polling), `graphql` — thin declarative layer over the shared client; anything more complex uses the script connector |

Non-goals (v1): WebSocket, Server-Sent Events, gRPC streaming (client/server/bidi), GraphQL subscriptions and GraphQL *server*, SOAP attachments (MTOM/SwA), WS-Security signature/encryption (UsernameToken + Timestamp only), WS-ReliableMessaging, HTTP/3.

---

## 2. Shared HTTP client (`internal/httpx`)

Used by `http-sender`, `http-poller`, Lua modules (`luastd.md` §7), FHIR, DICOMweb.

### 2.1 Transport

- `net/http.Transport` per **profile** (connection pooling): `MaxIdleConns` 100, `MaxIdleConnsPerHost` 10, `MaxConnsPerHost` (default 20), `IdleConnTimeout` 90 s, `TLSHandshakeTimeout` 10 s, `ResponseHeaderTimeout` 30 s, `ExpectContinueTimeout` 1 s, `ForceAttemptHTTP2` true for TLS (`http1_only` option), keep-alives on.
- **Timeouts:** `connect_timeout` 10 s (dialer), `request_timeout` 60 s total (context deadline; per-operation overrides ≤ 1 h), `read_idle_timeout` 60 s for response bodies (progress-based).
- **Redirects:** `follow_redirects: none | same_host | all` (default `same_host`), max 5; `Authorization`/cookies stripped on cross-host redirects; method rules per RFC 9110 (303 → GET; 307/308 preserve method and body only if the body is replayable); redirect to a host failing the egress policy is refused.
- **Compression:** response `gzip`/`deflate`/`br`(no, Go stdlib lacks brotli) → `gzip, deflate` accepted and decoded with the `max_response_bytes` cap applied to **decoded** bytes and a ratio guard (≤ 100:1). Request compression `request_gzip: true` for bodies ≥ 1 KiB.
- **Proxy:** `proxy_url` (HTTP/HTTPS/SOCKS5h), `no_proxy` list; proxy credentials from secrets; env proxies are **not** read unless `use_env_proxy: true`.
- **Cookies:** no cookie jar by default (`cookie_jar: false`; `true` = in-memory jar scoped to the profile, cleared on redeploy).
- **HTTP version:** HTTP/2 over TLS negotiated via ALPN; plaintext `http://` is HTTP/1.1 and requires `allow_plaintext: true` on non-loopback hosts (default **false**; the GUI warns).

### 2.2 TLS (client)

Same property set as `mllp.md` §6.2 (`ca_ref`, `server_name`, `client_cert_ref/client_key_ref`, `min_version` default 1.2, `cipher_suites`, `pin_sha256`, `insecure_skip_verify` + `i_understand`).

### 2.3 Egress policy (SSRF protection; applies to every outgoing request, redirect, WSDL import, JWKS fetch, FHIR `next` link, OAuth token endpoint)

1. `allowed_hosts`: list of host patterns (`example.org`, `*.example.org`, CIDR for literal IPs). **Empty list = only the profile's own `base_url` host** (never "any").
2. `deny_private: true` (default): after DNS resolution, connections to loopback, link-local, RFC 1918/ULA, multicast, metadata endpoints (`169.254.169.254`, `fd00:ec2::254`) and unspecified addresses are refused **unless** the profile sets `internal: true` (admin only) or the address is in `allowed_hosts` as an explicit CIDR.
3. **DNS rebinding defence:** the dialer resolves the name, validates **each resolved IP** against the policy, and connects to the validated IP (TLS `ServerName` stays the original host). Re-resolution on every new connection.
4. Ports: `allowed_ports` default `[80, 443]` plus the port in `base_url`.
5. URL schemes: `http`, `https` only; userinfo in URLs rejected; hostnames IDNA-normalized; maximum URL length 8 KiB.
6. Policy violations → `ErrEgressDenied` (non-retryable, alert-worthy).

### 2.4 Authentication providers (shared with the listener's validators in §4.3)

| Type | Properties | Behaviour |
|---|---|---|
| `none` | | |
| `basic` | `username`, `password_ref` | `Authorization: Basic …` |
| `bearer` | `token_ref` | static token |
| `api_key` | `name`, `in: header|query`, `value_ref` | |
| `oauth2_client` | `token_url`, `client_id`, `client_secret_ref`, `scope`, `audience`, `auth_style: basic|body` | client-credentials grant |
| `oauth2_jwt` | `token_url`, `client_id`, `key_ref` (private key secret), `alg` (RS256/RS384/ES256/ES384/EdDSA), `kid`, `scope`, `assertion_ttl` 300 s | `private_key_jwt` / JWT-bearer assertion (SMART Backend Services style) |
| `oauth2_refresh` | `token_url`, `client_id`, `client_secret_ref?`, `refresh_token_ref` | refresh-token grant; rotated refresh tokens persisted in the secret store (writer unit) |
| `mtls` | via TLS client certificate | |
| `hmac` | `key_ref`, `algorithm: sha256`, `header`, `signed_parts` (body, timestamp, method+path), `timestamp_header` | request signing for webhook-style APIs |
| `custom_headers` | static header map from secrets | |

**Token management:** one token cache per profile (`singleflight` on refresh), refresh at `expires_in − 30 s`, never logged; on `401` with a `WWW-Authenticate` challenge the client refreshes **once** and retries the request once (idempotent or `retry_after_401: true`). Token endpoint requests obey the egress policy and TLS settings.

### 2.5 Request/response handling

- `max_request_bytes` (default 16 MiB), `max_response_bytes` (default 16 MiB; larger responses can be streamed to the blob store with `response_to_blob: true`, then the RESPONSE stage holds a blob ref, `attachments.md`).
- Headers: names canonicalized; `Host`, `Content-Length`, `Transfer-Encoding`, `Connection` are managed (templates cannot set them); header values with CR/LF rejected (injection).
- **Redaction:** `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, and any header listed in `redact_headers` are masked in logs and stored `sourceMap`/`connectorMap`.
- **Idempotency:** option `idempotency_header: "Idempotency-Key"` sends the stable key `<flow>:<message_id>:<connector_id>` (same on retries).
- **Retry-After:** honoured for 429/503 up to `max_retry_after` (default 5 min) as the next-attempt delay (queue backoff takes the larger).

---

## 3. HTTP sender (destination)

### 3.1 Properties (REST profile)

| Property | Default | Notes |
|---|---|---|
| `profile` | — | `http` connection profile (`luastd.md` §2.1) **or** inline connection props (admin-restricted; inline credentials must be `*_ref`) |
| `method` | `POST` | any of `GET POST PUT PATCH DELETE HEAD OPTIONS`; templates allowed |
| `url` / `path` | — | template relative to `base_url` (or absolute within egress policy); query params map with template values (URL-encoded automatically) |
| `headers` | `{}` | templates (`${message.id}`, `${sourceMap.k}`, `${metadata.col}`, `${secret:name}` limited to header values) |
| `content_type` | by outbound type | `application/json`, `application/xml`, `application/hl7-v2`, `text/plain`, `application/octet-stream`, …; `application/x-www-form-urlencoded` supported with `form` template |
| `body` | `${message.toString()}` | template; `${blob:<ref>}` streams a blob as body (no buffering) |
| `success_codes` | `2xx` | list/ranges (`200-299, 304`) |
| `retry_on` | `408, 425, 429, 500, 502, 503, 504` | statuses retryable; network errors always retryable |
| `no_retry_on` | `400, 401(after refresh), 403, 404, 405, 409, 410, 413, 415, 422` | explicit non-retryable (others: 4xx non-retryable, 5xx retryable) |
| `response_type` | auto | `json|xml|text|binary` for RESPONSE storage and `resp:json()` |
| `store_response_headers` | `false` | adds `connectorMap.http_response_headers` (redacted) |
| `threads` | 1 | |

### 3.2 Outcome mapping

| Result | Outcome |
|---|---|
| status in `success_codes` | `SENT`; body stored as RESPONSE; `connectorMap`: `http_status`, `http_location` (if `Location`), `http_etag`, `http_request_id`, `http_duration_ms`, `http_attempt` |
| status in `retry_on` | retryable; `Retry-After` delay applied |
| status in `no_retry_on` or other 4xx | non-retryable `ERROR` with a **bounded** body excerpt (≤ 2 KiB, PHI risk: excerpt storage disabled by `store_error_body: false` default) |
| 3xx not followed | non-retryable `ERROR` (`unexpected redirect`) |
| connection reset/refused/timeouts/DNS | retryable |
| TLS verification failure | retryable + alert (certificate rotation windows are common) |
| egress denied, URL/header invalid, body too large | non-retryable |
| response body > `max_response_bytes` | non-retryable (`ErrTooLarge`) unless `response_to_blob` |

The **response transformer** (`script.md` §7) receives `resp` with `status`, `headers` (lower-case), `body` (string) and decoder helpers; it may override the outcome (`"SENT"|"QUEUED"|"ERROR"`).

### 3.3 Methods and bodies

`GET/HEAD/DELETE` send no body unless explicitly templated (`body_on_get: true`). Large bodies stream when `body` is a single `${blob:…}`/`${message.raw}` reference (no copy). `Expect: 100-continue` is used for bodies ≥ 1 MiB when `expect_continue: true`.

---

## 4. HTTP listener (source)

### 4.1 Properties

| Property | Default | Notes |
|---|---|---|
| `listen_address`, `port` | `0.0.0.0`, — | |
| `tls.*` | off | as `mllp.md` §6.1 (min 1.2, client auth modes, peer allow-list, **hot reload**); HTTP/2 enabled when TLS is on |
| `base_path` | `/` | all routes are under it |
| `routes` | one catch-all | list: `{ name, methods, path (pattern), auth, max_body, content_types, rate_limit, ack_policy?, response }` |
| `max_header_bytes` | 64 KiB | |
| `read_header_timeout` | 10 s | slow-loris defence |
| `read_timeout` | 60 s (body) | progress-based |
| `write_timeout` | 60 s | |
| `idle_timeout` | 120 s | |
| `max_connections` | 1,000 | |
| `max_body` | 16 MiB | per route override ≤ 1 GiB with `body_to_blob: true` |
| `allowed_cidrs` | all | checked before TLS handshake |
| `trust_forwarded` | `false` | when behind a reverse proxy: list of trusted proxy CIDRs from which `X-Forwarded-For/Proto` are honoured for `remote_addr` (rightmost-untrusted algorithm) |
| `cors` | disabled | `allowed_origins`, `methods`, `headers`, `max_age`; never `*` with credentials |
| `request_id_header` | `X-Request-Id` | generated if missing (ULID); echoed in the response |
| `health_path` | none | optional unauthenticated `GET` returning 200 `ok` when the flow is accepting (no content) |

**Route patterns:** `/patients/{id}`, `/orders/{order_id}/lines/{n}`, `/files/{path...}` (trailing wildcard), matched by `net/http.ServeMux` rules (Go ≥ 1.22) plus method; unmatched → 404 `application/problem+json`; wrong method → 405 with `Allow`.

### 4.2 Request → message mapping

- Body bytes → `Raw` (decompressed if `Content-Encoding: gzip|deflate`, decoded size ≤ `max_body`, ratio ≤ 100:1). Empty body allowed for GET/DELETE routes (`Raw` = empty) when `allow_empty: true`.
- **Content-type negotiation:** the route's `content_types` (default per flow data type: hl7v2 → `x-application/hl7-v2+er7`, `application/hl7-v2`, `text/plain`; json → `application/json`, `+json`; xml → `application/xml`, `text/xml`, `+xml`) must match the request `Content-Type` (parameters ignored; charset parameter selects decoding) else `415`. Missing `Content-Type` with a body → 415 unless the route sets `default_content_type`.
- `sourceMap`: `http_method`, `http_path` (raw), `http_route` (route name), `http_path_params` (map), `http_query` (map of arrays), `http_headers` (lower-case map **excluding** redacted headers), `http_content_type`, `remote_addr`, `remote_port`, `request_id`, `auth_principal` (see §4.3), `tls_*` (as `mllp.md` §4.4), `received_ns`.
- `multipart/*` bodies are not parsed in v1: allowed only with `raw` data type (the whole body is the message) or rejected with 415.

### 4.3 Authentication and authorization (per route; first failure wins; evaluated **before** reading the full body when possible)

| `auth.type` | Behaviour |
|---|---|
| `none` | allowed only with `allowed_cidrs` or TLS client-cert allow-list set; otherwise the GUI/validator requires an explicit `i_understand` |
| `basic` | users `{name, password_hash}` (argon2id, stored in the flow's secrets) — constant-time comparison; rate-limited failures (5/min/IP → 429) |
| `bearer_static` | tokens stored **hashed** (SHA-256 + pepper); optional per-token scopes/names |
| `api_key` | header/query name, hashed values |
| `jwt` | `issuer`, `audience`, `jwks_url` (fetched through the egress policy, cache 10 min, refresh on unknown `kid` at most once/min) **or** `key_ref`/`secret_ref`; `algorithms` allow-list (default `RS256, ES256, PS256, EdDSA`; `HS256` only with `secret_ref`); `alg: none` always rejected; `exp`/`nbf`/`iat` with `leeway` 60 s; `required_claims`, `scope_claim`/`required_scopes`; `typ` check optional; principal = `sub` |
| `mtls` | client cert verified at TLS layer + `allow_peers` (CN/SAN/SHA-256) ; principal = subject |
| `hmac` (webhook) | header `signature_header` (e.g. `X-Hub-Signature-256: sha256=<hex>`), algorithm sha256, secret from `secret_ref` (multiple secrets for rotation), **constant-time compare**, `timestamp_header` + `tolerance` (default 5 min) to stop replays, optional `nonce` dedupe via `kv` (`webhook_replay_window`) |
| `any_of` / `all_of` | combine providers |

Failures: 401 (`WWW-Authenticate` per scheme) for missing/invalid credentials; 403 for authenticated-but-forbidden (scope/peer); bodies are `application/problem+json` (RFC 9457) with generic text (no oracle for token validity details). Authentication failures are metered and audit-logged (without credentials).

**Rate limiting:** token bucket per client key (`ip` | `principal` | `api_key`), `rps` + `burst`; exceeding → 429 + `Retry-After`. **Concurrency limit** per route (`max_in_flight`, default 100) → 503 + `Retry-After`.

### 4.4 Response mapping (ACK policies, `engine.md` §5.4/§9)

| `ack_policy` | HTTP behaviour |
|---|---|
| `ON_RECEIPT_STORED` | after T1: `accept_status` (default **202**; 200/201/204 allowed) with `response.body` template (default `{"id":"${message.id}"}` for JSON, empty for 204) |
| `AFTER_SOURCE_PROCESSING` | `200`/`201` on `AA`; source `ERROR` → `422` (parse/validation) or `500` per error kind (configurable map); body template with `${message.id}`, `${error.text}` (generic by default) |
| `AFTER_ALL_DESTINATIONS` | as above; `response_from: <destination>` passes through that destination's `http_status`-class result: status, selected headers (allow-list), and body (**proxy mode**); if the destination produced no HTTP response, falls back to the generated outcome |

Engine busy/stopping (`ErrBusy`/`ErrStopping`) → `503` + `Retry-After`. `ack_timeout` → `504`. Response headers: `X-Request-Id`, `Content-Type` per template, security headers (`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`). Responses never echo request bodies or internal error text unless `error_detail: true`.

### 4.5 Graceful stop

Stop accepting (listener closed), finish in-flight requests (their Dispatch completes) within `stop_grace`, then close; `Connection: close` set on responses during drain.

---

## 5. HTTP poller (source)

Declarative polling for the common case; compiles to the same atomic ingest as the script connector (`connector-script.md` §3.3).

| Property | Default | Notes |
|---|---|---|
| `profile`, `method`, `path`, `query`, `headers`, `body` | | templates may use `${state.cursor}`, `${state.since}`, `${poll.now}` |
| `schedule` | `interval: 60s` | as script source |
| `pagination` | `none` | `link_header` (RFC 8288 `rel="next"`), `json_next` (JSON pointer to next URL/cursor), `offset` (`param`, `page_size`), `cursor` (`param` ← JSON pointer) ; max pages per poll (default 100) |
| `items_path` | whole body | JSON pointer or XPath selecting the array/elements; each item becomes a message (`split`), else the whole response is one message |
| `idempotency_key` | `${item./id}:${item./version}` | template over the item (JSON pointer) |
| `checkpoint` | none | `{ field: "/updatedAt", param: "since", initial: "1970-01-01T00:00:00Z", overlap: "5m" }` — max seen value is saved atomically with the batch; the `overlap` window re-reads recent items (dedupe by idempotency key) |
| `max_items_per_poll` | 10,000 | |
| `stop_on_status` | `4xx` (non-429) | fail the poll |

For anything beyond this (multi-request flows, data joins), use the script connector with the `http` module.

---

## 6. SOAP profile

### 6.1 Client (sender)

| Property | Default | Notes |
|---|---|---|
| `soap_version` | `1.1` | `1.1` or `1.2` |
| `wsdl_profile` | — | optional `wsdl` profile (§6.3) giving the operation catalog and endpoint |
| `operation` | — | operation name from the catalog or `action` string |
| `action` | from WSDL | `SOAPAction` header (1.1) / `action=` content-type parameter (1.2) |
| `endpoint` | from profile/WSDL | |
| `headers` | `[]` | extra SOAP header blocks (XML templates) |
| `ws_security` | none | `username_token` {`username`, `password_ref`, `password_type: text|digest`, `nonce`, `created`}, `timestamp` {`ttl` 300 s}; `digest` per OASIS UsernameToken Profile 1.0 (Base64(SHA1(nonce + created + password))) — legacy-mandated by the standard; plaintext password only over TLS (validator refuses otherwise) |
| `ws_addressing` | off | adds `wsa:To`, `wsa:Action`, `wsa:MessageID`, `wsa:ReplyTo` (anonymous) |
| `body` | `${message.toString()}` | the **body child element** XML (the connector wraps it in the Envelope); a full Envelope may be sent with `envelope_mode: full` |

Behaviour:

- Content types: 1.1 → `text/xml; charset=utf-8`; 1.2 → `application/soap+xml; charset=utf-8; action="…"`.
- Response: HTTP 200 → body child parsed; stored as RESPONSE (envelope-stripped by default, `store_envelope: true` to keep). HTTP 500 with a Fault, or 200 with a Fault body → parse `Fault`:

| Fault | Outcome |
|---|---|
| 1.1 `faultcode` `Client` (and sub-codes) / 1.2 `Sender` | non-retryable `ERROR` (`code="soap_client_fault"`) |
| 1.1 `Server` / 1.2 `Receiver` | retryable |
| `VersionMismatch`, `MustUnderstand`, `DataEncodingUnknown` | non-retryable |
| unknown/missing | per HTTP status classes |

`detail` (faultstring, faultactor, detail XML ≤ 8 KiB) is stored in `error_text`/`connectorMap.soap_fault` (PHI note: fault details may echo request data; `store_error_body` governs).
- XML hardening: DTD/external entities disabled; max element depth 64; max size per `max_response_bytes`.
- **Not in v1:** MTOM/XOP attachments, WS-Security signatures/encryption, SAML tokens (returned as `ErrUnsupported` at validation).

### 6.2 Listener (SOAP endpoint)

Dedicated connector type `soap-listener` (`kind: input`, default `inbound_type: xml`) as well as HTTP routes with `protocol: soap`: validates envelope structure and version by namespace; extracts `SOAPAction`/action; message `Raw` = the **body child** XML (or full envelope with `envelope_mode: full`); `sourceMap.soap_action`, `soap_operation` (QName of the body child), `soap_version`, `soap_headers` (serialized XML of header blocks, redacted for `Security`). Optional `ws_security` validation: `username_token` against configured users (secret-ref password via `ws_password_ref`, digest enforced when `ws_require_digest` is true), `timestamp` freshness (±5 min). Responses: success → envelope with the template body; errors → SOAP Fault (`Client` for parse/validation, `Server` for processing errors, versions per request) with HTTP 500. `GET ?wsdl` serves the configured WSDL when `wsdl_document` is set.

### 6.2.1 Dedicated Designer connector catalog split

In the connector catalog (`GET /api/v1/connectors`), HTTP/REST and SOAP are exposed as separate connectors with Mirth-style grouped properties:
- **`http-listener`** (`input`, default `inbound_type: json`): `listen_address`, `port` (`0` = virtual/`SubmitMessage`), `base_path`, `allowed_methods`, `receive_timeout_ms`, `max_body_bytes`, `auth_type` (`none | basic | bearer | hmac` with `*_ref` secrets), `response_content_type`, `response_status_code`, `response_headers`, and TLS-on-by-default (`tls.enabled` radio with plaintext security warning + optional mTLS).
- **`http-sender`** (`output`): `url`, `method` radio (`POST | GET | PUT | DELETE | PATCH`), `content_type`, `send_timeout_ms`, `idempotency_header`, `success_codes`, `retry_on_codes`, `query_params`, `headers`, `use_proxy` / `proxy_url`, and `auth_type` (`none | basic | bearer | api_key` with `*_ref` secrets).
- **`soap-listener`** (`input`, default `inbound_type: xml`): `listen_address`, `port` (`0` = virtual), `base_path`, `max_body_bytes`, `wsdl_document`, WS-Security (`ws_security_enabled`, `ws_username`, `ws_password_ref`, `ws_require_digest`), and TLS-on-by-default with plaintext warning + optional mTLS.
- **`soap-sender`** (`output`, default `outbound_type: xml`): `wsdl_url`, `url`, `soap_version` radio (`1.1 | 1.2`), `operation`, `soap_action`, `invocation_type` (`two_way | one_way`), `envelope_mode` (`body | full`), `send_timeout_ms`, `envelope_template`, `headers`, `auth_type` (`none | basic | ws_security`), `username`, `password_ref`, `ws_password_type` (`digest | text`), `ws_timestamp_ttl_s`, and `ws_addressing`.

### 6.3 WSDL profile (`wsdl` connection profile)

Upload/URL import (egress policy applies; `joy-connect wsdl import <url|file>`): parses WSDL 1.1 (and 2.0 subset): services/ports/bindings (SOAP 1.1/1.2 document/literal and rpc/literal), operations, messages, `types` with XSD **subset** (elements, complexType sequence/choice/all, attributes, simpleType restrictions, imports resolved via the same import mechanism, no substitution groups/extension edge cases beyond `extension base`). Output: **operation catalog** `{name, soap_action, style, input_element QName, output_element QName, endpoint}` and a generated **skeleton XML request** per operation (with `<!-- minOccurs/maxOccurs -->` hints). Validation of outgoing/incoming bodies against the XSD is **optional and subset-limited** (`validate: none|structure`; structure checks element names/order/required elements, not facets). Unsupported constructs are reported at import (warnings), never silently ignored.

---

## 7. GraphQL and gRPC profiles

### 7.1 GraphQL (sender; poller)

| Property | Default | Notes |
|---|---|---|
| `endpoint` | profile base | single URL |
| `query` | — | template; `operation_name` optional; `variables` template (JSON) |
| `method` | `POST` | `GET` allowed for queries (query string, URL-encoded) |
| `errors_policy` | `fail` | `fail`: any `errors[]` → `ERROR` (non-retryable unless `extensions.code` ∈ retryable set); `partial_ok`: `data` present with `errors` → `SENT` and errors stored |
| `retryable_codes` | `TIMEOUT, SERVICE_UNAVAILABLE, RATE_LIMITED` | matched against `errors[].extensions.code` |
| `persisted_queries` | off | Apollo-style automatic persisted queries (sha256 hash; fallback to full query on `PersistedQueryNotFound`) |

Outcomes: HTTP 5xx/429/network as REST; HTTP 200 handled by `errors_policy`; HTTP 4xx non-retryable. The RESPONSE content is the full JSON (`data`, `errors`, `extensions`). Introspection: `joy-connect graphql introspect <profile>` (admin) stores the schema for editor autocompletion; **disabled at runtime**. Max query size 64 KiB; variables ≤ 4 MiB.

### 7.2 gRPC (unary) — in-repo implementation over HTTP/2

**Rationale:** no `grpc-go` dependency (SPEC §2.2): unary gRPC is HTTP/2 + 5-byte message framing + trailers; messages are protobuf.

Descriptors: a `grpc_descriptors` profile holds a `FileDescriptorSet` (binary, produced by `protoc --descriptor_set_out=… --include_imports`; uploaded in the GUI or `joy-connect grpc import`). The in-repo **protobuf wire codec** converts **proto3 JSON** ↔ wire using descriptors: scalars, enums (names or numbers), nested messages, `repeated` (packed/unpacked), `map<,>`, `oneof`, `optional`, well-known types (`Timestamp`, `Duration`, wrappers, `Struct/Value/ListValue`, `Any` when the type is in the set, `FieldMask`, `Empty`); unknown fields on decode are dropped with a counter (strict mode errors). proto2 groups unsupported.

Client (`grpc` sender): properties `target` (`host:port` via profile), `method` (`pkg.Service/Method`, validated against descriptors; **only unary** methods), `request` (template → JSON), `metadata` (templates; keys lower-case; `-bin` keys base64), `timeout` (sent as `grpc-timeout`), `compression: none|gzip`, TLS required by default (`allow_plaintext` → h2c, available only if the stdlib build supports unencrypted HTTP/2 — spike §14), `max_message_bytes` 4 MiB (both directions; configurable ≤ 64 MiB), authority override, per-RPC credentials via the profile auth providers (`authorization: Bearer …` metadata).

Status → outcome:

| gRPC status | Outcome |
|---|---|
| `OK` | `SENT`; response JSON stored |
| `UNAVAILABLE`, `DEADLINE_EXCEEDED`, `RESOURCE_EXHAUSTED`, `ABORTED` | retryable (honour `grpc-retry-pushback-ms` trailer) |
| `INTERNAL`, `UNKNOWN`, `DATA_LOSS` | retryable up to `max_attempts` (configurable `retry_internal: true` default) |
| `UNAUTHENTICATED` | one credential refresh, then non-retryable |
| `INVALID_ARGUMENT`, `NOT_FOUND`, `ALREADY_EXISTS`, `PERMISSION_DENIED`, `FAILED_PRECONDITION`, `OUT_OF_RANGE`, `UNIMPLEMENTED`, `CANCELLED` | non-retryable |

Error details (`grpc-status-details-bin`: `google.rpc.Status` with `ErrorInfo`, `RetryInfo`, `BadRequest`) decoded when descriptors allow and stored (size-capped). Trailers-only responses and HTTP-level errors (e.g., 502 from a proxy) handled per the gRPC HTTP status mapping.

Server (`http-listener` route `protocol: grpc`): serves unary methods listed in the route's `methods` from the descriptor set over HTTP/2 (TLS required unless h2c supported); request message → JSON → `Raw`; the response message is generated from a `response` template (JSON → wire) or from the destination response (`response_from`); status mapping from ACK outcomes (`AA` → OK, source parse error → `INVALID_ARGUMENT`, busy → `UNAVAILABLE`, timeout → `DEADLINE_EXCEEDED`, internal → `INTERNAL`); metadata → `sourceMap.grpc_metadata`; `grpc.health.v1` and reflection services **not** provided in v1 (health via `health_path` HTTP route if desired).

---

## 8. Other styles via templates

- **JSON-RPC 2.0** (REST sender): body template `{"jsonrpc":"2.0","id":"${message.id}","method":"…","params":${message.toString()}}`; response transformer checks `error` field (`resp:json().error`) → `result.error`.
- **OData**, generic **webhooks**, **AWS-style signed requests** (SigV4) are expressed via REST templates + `hmac` auth; SigV4 is **not** built in (listed as a later auth type).

---

## 9. Lua client modules

`http`, `soap`, `graphql`, `grpc` (`luastd.md` §7) use these clients verbatim (same transport, egress, auth, limits), each call counted against the script's external-call budget; errors follow `luastd.md` §4 with `status` set (HTTP status / gRPC code).

---

## 10. Metrics and logging

Metrics (labels `flow`, `connector`, `route|operation`): `joyconnect_http_requests_total{method,status_class}` (listener) / `joyconnect_http_client_requests_total{result}` (sender), `_request_seconds`, `_request_bytes`, `_response_bytes`, `_auth_failures_total{type}`, `_rate_limited_total`, `_inflight`, `_egress_denied_total`, `_token_refresh_total{result}`, `_tls_handshake_seconds`, `_retry_after_seconds`, `joyconnect_soap_faults_total{code}`, `joyconnect_grpc_status_total{code}`, `joyconnect_graphql_errors_total`.
Logging: request line **without query string values** at INFO (`path template` + status + duration), full URLs and bodies never; headers redacted per §2.5. DEBUG body logging only with the flow PHI-debug toggle (audited).

---

## 11. Configuration validation

On save: URL/host syntax and egress policy dry-check; TLS material parse/expiry; auth provider completeness (secrets exist); route pattern conflicts; `ack_policy` ↔ response config coherence; JSON/XML templates parse with sample values; SOAP: operation exists in the catalog; gRPC: method exists and is unary, JSON template validates against the request message schema (best effort); GraphQL: query parses (in-repo parser, syntax only); `allow_plaintext`/`insecure_skip_verify`/`auth.none` require `i_understand` and are audited. **Test connection:** HEAD/GET `test_path` (sender), or a TLS-only probe, per §2 of `luastd.md`; gRPC `grpc.health.v1.Health/Check` if the server supports it (descriptor built in).

---

## 12. Security checklist (normative)

1. Egress policy on every outbound hop (including redirects, JWKS, token endpoints, WSDL imports).
2. Auth secrets only via `*_ref`; constant-time comparisons; hashed token storage; rate-limited auth failures.
3. No request/response body, token, or sensitive header in logs/metrics/errors by default.
4. Hardened parsers (XML entity-safe, JSON depth/size limits, protobuf recursion limit 100, decompression bomb guards).
5. Listener timeouts/limits (slow-loris, header/body caps, connection caps).
6. TLS ≥ 1.2, hot-reloadable certs, expiry alerts, `insecure_*` options gated and audited.
7. `Authorization` never forwarded across hosts; redirects confined.
8. Webhook replay protection (timestamp + optional nonce).

---

## 13. Tests

1. **Client (against an in-process fake server matrix):** status→outcome table (all rows of §3.2), `Retry-After`, redirects (same-host/cross-host/auth stripping/egress-denied), gzip bomb, large streamed body (`${blob}`), proxy, TLS matrix as `mllp.md` §11.5, HTTP/2 vs HTTP/1.1, idle connection reuse, timeouts, header injection, redaction (canary).
2. **Egress/SSRF vectors:** `127.0.0.1`, `[::1]`, `169.254.169.254`, `10.0.0.1`, decimal/octal/hex IP encodings, IPv4-mapped IPv6, DNS name resolving to private IP, **rebinding** (resolver returns public IP first then private on reconnect), redirect to private IP, URL with userinfo, port outside allow-list, `file://`/`gopher://` schemes — all refused with `ErrEgressDenied`.
3. **Auth:** each provider (valid/invalid/expired/wrong audience/`alg=none`/algorithm confusion RS↔HS/unknown `kid`/JWKS rotation), token refresh single-flight under concurrency (100 goroutines → 1 token request), 401-refresh-retry once, HMAC webhook (tolerance, replay, rotation secrets), brute-force rate limit.
4. **Listener:** route matching, 404/405/415/413/429/503/504 behaviours, ACK-policy matrix (`ON_RECEIPT_STORED`/`AFTER_*`/`response_from` proxy mode), content-type decode (charset), gzip request bodies, `trust_forwarded` vectors (spoofed XFF), CORS vectors, slow-loris, graceful stop with in-flight requests, hot reload of TLS.
5. **SOAP:** envelope build/parse for 1.1 and 1.2, fault mapping table, UsernameToken digest vector (OASIS example values), timestamp freshness, WSDL import corpus (document/literal, rpc/literal, imports, unsupported constructs reported), XXE/DTD rejection, listener fault generation.
6. **GraphQL:** errors policies, APQ fallback, GET vs POST, partial data, size limits.
7. **gRPC:** codec golden vectors against `protoc`-generated wire bytes (all scalar types, packed/unpacked repeated, maps, oneof, nested, enums, Timestamp/Duration/Struct/Any), unknown field handling, framing (compressed flag, max size), trailers/status mapping, `grpc-timeout`, interop with a reference server and client (e.g., `grpcurl`/a Go reference server in CI containers), HTTP/2 flow control with 4 MiB messages, h2c capability probe.
8. **Poller:** pagination styles, checkpoint atomicity/crash tests (via the shared harness of `connector-script.md` §10), overlap/dedupe, `items_path` splitting vectors.
9. **Fuzz:** `FuzzSOAPEnvelope`, `FuzzWSDL`, `FuzzProtoCodec` (JSON↔wire), `FuzzJWT`, `FuzzRoutePattern`, `FuzzEgressURL`, `FuzzGraphQLQuery`.
10. **Benchmarks (reference machine):** sender ≥ 2,000 req/s to a local fake (keep-alive, 2 KB bodies); listener ≥ 5,000 req/s at `ON_RECEIPT_STORED` (excluding SQLite durability, ≥ 500/s with `durability=full`); gRPC unary ≥ 3,000 RPC/s; JWT verify ≥ 20,000/s (RS256 cached key).
11. **Acceptance:** all green under `-race`; coverage ≥ 85 %; no third-party imports; interop suites pass; dependency budget holds; `go vet`/`staticcheck` clean.

---

## 14. Spikes (M2–M3; record in `docs/dependencies.md`, amend this spec if reality differs)

| # | Question | If not as assumed |
|---|---|---|
| 1 | Stdlib HTTP/2 client/server handle gRPC trailers correctly (including trailers-only responses, `grpc-status` in trailers, large messages, flow control) | add `golang.org/x/net/http2` as an extension dependency, or mark gRPC "later" |
| 2 | Unencrypted HTTP/2 (h2c) available in the supported Go version without `x/net` | document TLS-only gRPC |
| 3 | `net/http` dialer hook (`DialContext`) can validate resolved IPs and connect to the validated IP while keeping TLS `ServerName` | custom `DialTLSContext` |
| 4 | ServeMux patterns (method + wildcard) sufficient for route matching incl. trailing wildcards | in-repo matcher |
| 5 | WSDL corpus from real-world services imports with acceptable fidelity | restrict supported subset further; document |
| 6 | Protobuf JSON mapping edge cases (int64 as string, enum aliases, `Any` resolution, NaN/Infinity strings, unknown enum values) match `protojson` behaviour | adjust codec; compare against protoc-generated reference outputs |

---

## 15. Amendments elsewhere

1. `luastd.md` §7 references this spec for client semantics (already).
2. `SPEC.md` §6/§7: add `http-listener`, `http-sender`, `http-poller` to the built-in connector list; §2.2: note that gRPC/SOAP/GraphQL are in-repo (no extra modules).
3. `engine.md` §9.3: `response_from` proxy-mode requires the destination `Response` to carry `Status`, `Headers`, `Body` (HTTP sender fills them in `connectorMap` + `Response`).
