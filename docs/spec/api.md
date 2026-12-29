# Package spec: `internal/api`, `internal/auth`, `internal/audit`

Parent: `SPEC.md` §9 (API), §10 (GUI), §11 (security). This file is **normative** for the HTTP API surface, authentication, authorization and audit; SPEC.md §9/§11 are summaries.
Siblings: `engine.md` (operations), `msglog.md` (search), `luastd.md` §2 (connections/grants), `libraries.md` §11, `attachments.md` §6, `connector-flow.md` §7.
Dependencies: stdlib (`net/http`, `crypto/*`, `encoding/json`); `golang.org/x/crypto` (`argon2`) and `github.com/pquerna/otp` (RFC 6238 TOTP) adopted; planned M5 auth modules: `github.com/coreos/go-oidc/v3` + `golang.org/x/oauth2` (OIDC/PKCE) and `github.com/go-ldap/ldap/v3` (LDAPv3), recorded in `docs/dependencies.md` under SPEC §2.2. In-repo: OpenAPI generator.
Status: Draft v0.1. Behavioural contract; tests in §14 are the acceptance criteria.

---

## 1. Scope and principles

In scope: REST resources under `/api/v1`, SSE event stream, async operations, authentication (1. local users with optional TOTP, 2. OIDC with role/group claims, 3. LDAP with groups as roles; plus sessions and API tokens), authorization (RBAC with scoping), audit logging, API-level security controls, OpenAPI generation.

Principles:

1. **Deny by default:** every route declares a required permission; the router refuses to start if any route lacks metadata (§12).
2. **One API for GUI and automation:** the GUI uses the same endpoints as scripts/CI.
3. **No secrets out:** secrets and key material are write-only everywhere.
4. **PHI is a separate duty:** metadata access and content access are different permissions; every content access is audited (optionally with a stated reason).
5. **Explicit contracts:** typed request/response DTOs (no mass assignment), strict JSON, RFC 9457 errors, generated OpenAPI that CI diffs.
6. **Operational safety:** destructive/long actions are idempotent, audited, and asynchronous when slow.

---

## 2. Conventions

### 2.1 Transport and media types

- HTTPS only by default (`server.http.tls`); an explicit `server.http.allow_plaintext_loopback` allows plain HTTP on `127.0.0.1` only (dev). HTTP/2 over TLS. HSTS (`max-age=31536000; includeSubDomains`). Slowloris & header limits enforced on Engine and BFF servers: `ReadHeaderTimeout = 10s`, `IdleTimeout = 120s`, `MaxHeaderBytes = 64 KiB` (configurable).
- Requests/responses `application/json; charset=utf-8` except: file uploads (`multipart/form-data`, `application/octet-stream`), exports (`application/x-ndjson`, `application/zip`), SSE (`text/event-stream`), metrics (`text/plain; version=0.0.4`), blobs (stored media type, always `Content-Disposition: attachment` unless an allow-listed image type).
- Request JSON is **strict**: unknown fields → `400` (`DisallowUnknownFields`), duplicate keys → `400`, depth ≤ 64, body ≤ 10 MiB (uploads ≤ 64 MiB; library archives ≤ 2 MiB; certificate/key bodies ≤ 1 MiB). `Content-Type` must match or `415`.
- Compression: `Accept-Encoding: gzip` honoured for responses ≥ 1 KiB; request `Content-Encoding: gzip` accepted for JSON bodies with a ratio/size guard (≤ 100:1, ≤ 64 MiB decoded).

### 2.2 Identifiers, times, numbers

Flow ids and other resources: UUID (lowercase) or the documented key (library name, profile name, user id ULID). Message ids: int64 (JSON number ≤ 2^53; **rendered as strings** when > 2^53). Timestamps: RFC 3339 UTC with nanosecond precision (`2026-12-06T10:15:30.123456789Z`); query parameters accept RFC 3339 or relative (`-24h`, `now`). Durations: Go syntax (`30s`) in config resources, integer seconds in API parameters named `*_seconds`.

### 2.3 Errors (RFC 9457 `application/problem+json`)

```json
{ "type": "https://joy-connect.invalid/problems/validation", "title": "Validation failed", "status": 422,
  "detail": "…safe text…", "instance": "/api/v1/flows/…", "request_id": "01J…",
  "errors": [ { "pointer": "/spec/source/properties/port", "code": "out_of_range", "message": "…" } ] }
```

| `type` suffix | Status | Meaning |
|---|---|---|
| `bad_request` | 400 | malformed JSON, unknown field, bad parameter |
| `unauthenticated` | 401 | missing/invalid/expired credentials (`WWW-Authenticate` set) |
| `forbidden` | 403 | authenticated, resource visible, permission missing |
| `not_found` | 404 | absent **or not visible** to the principal |
| `conflict` | 409 | state conflict (e.g., flow is deployed), duplicate name |
| `precondition_failed` | 412 | `If-Match` ETag mismatch |
| `precondition_required` | 428 | write to a versioned resource without `If-Match` |
| `payload_too_large` | 413 | body limit |
| `unsupported_media_type` | 415 | |
| `validation` | 422 | semantically invalid (field errors in `errors[]`) |
| `rate_limited` | 429 | `Retry-After` |
| `grant_pending` | 409 | deploy blocked by unapproved grants (`luastd.md` §2.3) |
| `busy` | 503 | operation in progress/engine overloaded (`Retry-After`) |
| `internal` | 500 | no internals leaked; `request_id` for support |

`detail` never contains stack traces, SQL, file paths, secrets or message content. Every response carries `X-Request-Id` (client-supplied value accepted if ≤ 64 safe chars, else generated).

### 2.4 Pagination, filtering, sorting

List endpoints: `limit` (default 50, max 1000), `cursor` (opaque), response `{ "items": […], "next_cursor": "…"|null, "total": n? }` (`total` only where cheap). Filters are explicit query parameters per endpoint (documented in OpenAPI); sorting via `sort=name,-updated_at` for allow-listed fields. Cursors are signed (HMAC) and bound to the endpoint+filter hash; tampering → `400`.

### 2.5 Concurrency control and idempotency

- **ETag/If-Match:** versioned resources (flows, connections, libraries drafts, lookup tables, config map, users, roles, settings) return `ETag: "<revision>"`; `PUT`/`PATCH`/`DELETE` require `If-Match` (`428` if absent, `412` on mismatch).
- **Idempotency-Key** header (≤ 64 chars) on `POST` actions with side effects (deploy, reprocess, tombstone, test message injection, token creation, operations): the first result is stored for 24 h per `(principal, key, route)`; replays return the stored response with `Idempotent-Replay: true`; a different body with the same key → `422`.

### 2.6 Rate limiting

Token bucket per principal (user/token) and per source IP: defaults 600 req/min/principal, burst 100; `POST /auth/login`: 5/min/IP and 10/min/username (global across IPs, to resist distributed guessing), `POST /auth/oidc/*`: 30/min/IP; expensive routes (search with payload predicate, export, storage actions) have lower per-route budgets and `search.max_concurrent` (`msglog.md` §12). `429` with `Retry-After`; limits configurable; counters in metrics.

### 2.7 CORS and browser hardening

GUI is same-origin; CORS **disabled by default**. When enabled (`api.cors.allowed_origins`, no wildcard with credentials), only listed origins/methods/headers; preflight cached ≤ 10 min. Response headers: `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on all authenticated API responses, `Cross-Origin-Opener-Policy: same-origin`, `Permissions-Policy` minimal.

---

## 3. Authentication

### 3.1 Principals

`user` (interactive: `local`, `oidc`, or `ldap`), `service` (non-interactive; API tokens only; no password, no session), `system` (internal jobs; never an API principal). Each has a stable id, `auth_source`, status (`active|disabled|locked`), created/last-login timestamps.

### 3.2 Local users

- Passwords: **argon2id**, default `m=64 MiB, t=3, p=1`, 16-byte random salt, 32-byte hash; parameters stored per hash and upgraded on next login when policy changes (`needs_rehash`). Policy: length ≥ 12 (≤ 128), not equal to username, not in a built-in common-passwords list (top 10k, compressed), optional HIBP-style offline list import; no composition rules; no forced periodic rotation (NIST 800-63B), but `must_change_password` flag for admin-set temporary passwords.
- Login `POST /auth/login {username, password, otp?}`: constant-time handling — unknown users go through a dummy argon2id verification; identical responses/timing class for unknown user, wrong password, disabled user (generic `401` "invalid credentials"; specific causes only in audit). Lockout: after 5 consecutive failures per account → exponential delay (30 s, 1 m, 2 m … max 15 min) applied on **verification**, not by disclosing lock state; admin can unlock. Per-IP and per-username rate limits (§2.6).
- First-run bootstrap: `joy-connect user create --admin` or, when no admin exists, a **one-time setup token** printed to the server log at startup (valid 15 min, 256-bit, usable once at `POST /auth/bootstrap` to create the first admin); thereafter disabled.
- No password reset by e-mail in v1: admins set a temporary password (`must_change_password`); users change their own via `POST /me/password` (requires current password).

### 3.3 Sessions (GUI)

- Cookie `__Host-joy-connect_session` (`Secure; HttpOnly; SameSite=Strict; Path=/`), value = 256-bit random id; server-side session record (SQLite `sessions`): user, **`app` (`designer` | `viewer`)**, created, last_seen, expires, ip, user-agent summary, auth method, MFA satisfied flag. **Idle timeout** 30 min (sliding), **absolute** 12 h (configurable); concurrent session cap per user (default 10; oldest revoked).
- **BFF ↔ Engine mTLS trust & GUI module RBAC enforcement:** `joy-connect-designer` and `joy-connect-viewer` authenticate to `joy-connect-engine` over **mTLS** using distinct client certificates (`CN=joy-connect-designer` / `CN=joy-connect-viewer`, verified by the Engine's `trusted_bff_certs` policy). The Engine derives `app = designer | viewer` from the verified BFF client certificate — never from an untrusted client header or query parameter. Client IP for audit/rate limits honours `X-Forwarded-For` **only** from `server.http.trusted_proxies` CIDRs / mTLS-verified BFFs. After verifying user credentials (local + TOTP, OIDC claims via `oidc.role_map`, or LDAP/AD groups via `ldap.group_map`), the Engine checks `gui:designer` or `gui:viewer`; missing permission → `403` (audited, no session created). Sessions are bound to `app`: a `viewer` session is rejected (`403`) on Designer-only routes and vice versa.
- **Offboarding & immediate revocation:** `POST /users/{id}/revoke-all` and CLI `joy-connect-engine user revoke-all <user>` immediately revoke all active sessions and API tokens for a user (audited). Optional `auth.ldap.recheck_interval` (e.g., `15m`) re-verifies LDAP account enabled status and group memberships for active sessions; OIDC back-channel logout is prioritized after M5.
- **Rotation:** new session id on login, on MFA completion, on privilege/role change, and on password change (other sessions revoked).
- **CSRF:** for cookie-authenticated unsafe methods (`POST/PUT/PATCH/DELETE`) require header `X-CSRF-Token` equal to the session's token (returned by `GET /auth/me` and login; stored in memory by the SPA, not in a cookie) **and** same-origin `Origin`/`Sec-Fetch-Site` check (`same-origin`); bearer-token requests are exempt (no ambient credentials).
- Endpoints: `GET /me/sessions`, `DELETE /me/sessions/{id}`, `POST /auth/logout`; admins: `GET/DELETE /users/{id}/sessions`.

### 3.4 API tokens

- Format `lmn_<id:12 base32>_<secret:43 base64url>` (256-bit secret). Stored as `(id, sha256(secret), name, principal, scopes, expires_at, ip_allow, last_used_at, created_by)`; shown **once** at creation; lookup by `id`, constant-time compare of hashes.
- Scopes: subset of permissions (`flow:read`, `message:read_meta`, …) — **effective permissions = principal's role permissions ∩ token scopes**; tokens can never exceed their owner. **`gui:designer` and `gui:viewer` scopes are forbidden on API tokens** (GUI access requires interactive sessions). Optional `ip_allow` CIDRs, `expires_at` (default 90 days; `never` requires admin + mandatory audit entry and periodic review alert), per-token rate limit.
- Usage: `Authorization: Bearer lmn_…`; invalid → `401` with `WWW-Authenticate: Bearer error="invalid_token"`. `last_used_at` updated at most once/min. Revocation immediate (cache TTL ≤ 5 s).
- Management: `GET/POST /me/tokens`, `DELETE /me/tokens/{id}`; admins with `token:any` manage others'. Service accounts are created by admins with tokens only.

### 3.5 Multi-factor (TOTP)

RFC 6238 (SHA-1/6 digits/30 s default for authenticator-app compatibility; SHA-256 option), ±1 step window, replay protection (used step recorded), 10 single-use recovery codes (argon2id-hashed). Enrollment `POST /me/mfa/totp` (returns otpauth URI + secret **once**) then confirm with a valid code. Policy `security.mfa`: `off | optional | required_for_roles: [admin, …] | required`. Unenrolled users under `required` get a **restricted session** that can only enroll. Applies to both **local** and **LDAP** users. MFA is not applied to API tokens (use IP allow-lists and scopes); OIDC users inherit the IdP's MFA (`acr`/`amr` claims can be required: `oidc.required_acr`). WebAuthn: later.

### 3.6 OIDC with role/group claims (optional)

Authorization Code + **PKCE (S256)**, `state` and `nonce` (bound to a short-lived signed cookie), discovery via `/.well-known/openid-configuration` (egress-checked, cached 1 h, refreshed on JWKS miss ≤ 1/min), ID token validation (signature via JWKS with `alg` allow-list `RS256/ES256/PS256/EdDSA`, `iss`, `aud`, `exp`, `iat`, `nonce`, `azp`, optional `acr`), no implicit/hybrid flows, no access to the IdP's userinfo except for claims missing from the ID token. User mapping: `sub` + `iss` → local user record (`auth_source = "oidc"`, JIT creation optional `oidc.jit: true`, default role from `oidc.default_roles`), **role/group claim → role bindings**: `oidc.role_claim` (default `roles`, also supports dotted paths such as `realm_access.roles` or `groups`) mapped via `oidc.role_map` (`{"joy-connect-admins": [admin], "joy-connect-ops": [operator]}`), re-evaluated at each login (removed claims immediately drop the corresponding roles). Local `password` login can be disabled (`auth.local: false`) except for a break-glass admin (`auth.breakglass_admin`, requires MFA, audited, alert on use). Logout: local session end + optional RP-initiated logout. Back-channel logout: later.

### 3.7 LDAP with groups as roles (optional)

Directory authentication (Active Directory, OpenLDAP, FreeIPA) over **LDAPS** (`ldaps://`, TLS ≥ 1.2) or LDAP with **mandatory StartTLS** (`ldap://` + `start_tls: true`, default). Plaintext LDAP without TLS is rejected unless `insecure_allow_plaintext: true` and `i_understand: true` are both set (logs persistent `WARN`, audited). Custom `ca_file`/`ca_ref` supported; connections follow the egress policy (§10 #10) and `timeout` (default 10 s).

Login flow (`POST /auth/login {username, password, otp?}`):
1. **Empty-password guard:** reject empty passwords before any LDAP bind (prevents anonymous/unauthenticated bind bypass).
2. **User lookup:** bind with the service account (`bind_dn`, `bind_password_ref` from secret store) and search under `user_base_dn` using `user_filter` (e.g., `(&(objectClass=person)(sAMAccountName=%s))` or `(uid=%s)`) with **RFC 4515 filter escaping** on `username` (prevents LDAP injection). Require **exactly one** matching entry; 0 or > 1 → generic `401` (same error shape/timing class as local login).
3. **User bind:** bind to the directory as the resolved user DN with the supplied password; failure → generic `401` (counts toward lockout/rate limits §2.6).
4. **Group resolution:** read group memberships from the user entry's `memberOf` attribute (configurable `group_attr`), or run a group search under `group_base_dn` with `group_filter` (e.g., `(member=%s)` with RFC 4515 DN escaping; supports Active Directory nested groups via `LDAP_MATCHING_RULE_IN_CHAIN` `1.2.840.113556.1.4.1941` when `nested_groups: true`).
5. **Groups → Roles mapping:** `ldap.group_map` maps LDAP group DNs or CNs (e.g., `{"CN=JoyConnect-Admins,OU=Groups,DC=hosp,DC=local": ["admin"], "CN=JoyConnect-Ops,OU=Groups,DC=hosp,DC=local": ["operator"]}`) to Joy Connect RBAC roles (built-in or custom). Re-evaluated on **every login** (removed LDAP groups immediately drop the corresponding roles; users with zero mapped roles and empty `default_roles` are denied `403`).
6. **Provisioning and TOTP:** with `ldap.jit: true`, first login creates a user record bound to `(auth_source = "ldap", external_id = entryUUID/objectGUID or DN)`; **no password hash is stored locally**. LDAP users obey `security.mfa` (optional/required TOTP in Joy Connect, §3.5). When both local and LDAP are enabled, `auth_source` determines verification (or configurable precedence: `local` break-glass first, then `ldap`). Admins can test connectivity via `POST /api/v1/system/auth/ldap/test` (`system:admin`).

### 3.8 Credential hygiene

Secrets/keys: constant-time comparisons everywhere; no credentials in URLs, logs, errors, metrics or audit detail; `Authorization`, `Cookie`, `Set-Cookie`, `X-CSRF-Token` redacted in all logs; failed-auth responses identical in shape.

---

## 4. Authorization (RBAC)

### 4.1 Permissions (complete list)

| Group | Permissions |
|---|---|
| flows | `flow:read`, `flow:write` (create/edit/clone/import Flow DAG definitions, request grants, edit `accept_from`), `flow:delete`, `flow:deploy` (deploy/undeploy/redeploy/rollback), `flow:operate` (start/stop/pause/resume, output queue pause/retry/skip, input poll trigger, test-message injection) |
| messages | `message:read_meta` (search/list/stats, **no payload**), `message:read_content` (payload stages, maps, errors with text, blobs, related messages' content), `message:reprocess`, `message:resolve`, `message:export`, `message:erase` (tombstone/purge) |
| scripts/libraries | `script:test`, `script:live` (live mode in tester), `library:read`, `library:write`, `library:publish`, `library:approve`, `library:delete` |
| connections | `connection:read` (metadata only), `connection:write`, `connection:test`, `grant:approve` |
| configuration | `config:read`, `config:write` (lookup tables, config map, code-system tables), `alert:read`, `alert:write` |
| gui | `gui:designer` (access to `joy-connect-designer` DAG & script authoring GUI), `gui:viewer` (access to `joy-connect-viewer` read-only DAG, messages & statistics GUI) |
| security/admin | `user:read`, `user:write`, `role:write`, `token:own`, `token:any`, `session:revoke_any`, `audit:read`, `audit:export`, `secret:write`, `cert:write`, `system:read`, `system:admin` (settings), `storage:admin` (compact/verify/purge/reindex/rescan), `metrics:read`, `operation:read_any` |

`operation:read_own` is implicit for the creator of an operation.

### 4.2 Built-in roles

| Role | Permissions |
|---|---|
| `viewer` | `gui:viewer`, `flow:read`, `message:read_meta`, `alert:read`, `system:read` (read-only DAGs, message metadata, statistics) |
| `operator` | `viewer` + `flow:operate`, `flow:deploy`, `message:reprocess`, `message:resolve`, `operation:read_any` |
| `phi-reader` | `gui:viewer`, `message:read_content`, `message:export` (additive; **not** implied by other roles except `admin` unless separated, §4.4) |
| `flow-developer` | `gui:designer`, `flow:read`, `flow:write`, `script:test`, `library:read`, `library:write`, `library:publish`, `connection:read`, `connection:test`, `config:read`, `config:write` (no `gui:viewer` or live PHI message access by default) |
| `auditor` | `gui:viewer`, `audit:read`, `audit:export`, `flow:read`, `message:read_meta`, `user:read`, `connection:read`, `library:read`, `config:read`, `alert:read`, `system:read` |
| `admin` | all permissions including `gui:designer` and `gui:viewer` (subject to §4.4) |

Custom roles: admin-defined sets of permissions (validated against the list; `*` wildcards are **not** allowed). Built-in roles are immutable; copy to customize.

### 4.3 Role bindings and scope

A **binding** = `(principal, role, scope)`; scope ∈ `global`, `flows: [ids]`, `tag: <tag>` (flows carrying the tag, evaluated at request time), `group: <flow group>`. Scoped permissions apply to flow-owned resources (the flow, its messages, queues, grants, links, revisions); **global-only permissions** (`user:*`, `role:write`, `system:*`, `storage:admin`, `connection:write`, `secret:write`, `cert:write`, `library:*` on global libraries, `config:*`, `audit:*`, `token:any`, `grant:approve`, `metrics:read`) can only be bound with scope `global`. A user may have many bindings; the effective permission set for a resource is the union over bindings whose scope covers it.

### 4.4 Separation of duties and policies (`security:` config)

| Setting | Default | Effect |
|---|---|---|
| `separate_phi_duty` | `false` | when `true`, `admin` does **not** include `message:read_content`/`message:export`; a separate binding (`phi-reader`) is needed |
| `require_access_reason` | `false` | content-reading endpoints require header `X-Access-Reason: <text ≤ 200 chars>` (or `reason` param); stored in the audit entry; missing → `403` with `type=reason_required` |
| `four_eyes` | `[]` | actions requiring a **second approver** (a different principal with the matching permission): `library:publish`, `grant:approve`, `role_binding`, `message:erase`, `connection:write`; creates a pending `approval` resource (`POST /approvals/{id}/approve|reject`), executed on approval; requester cannot approve own request |
| `mfa` | `optional` | §3.5 |
| `session.idle_minutes`, `session.absolute_hours` | 30, 12 | §3.3 |
| `token.max_days` | 365 | upper bound on token lifetime |
| `export.max_rows` | 1,000,000 | export cap per request |

### 4.5 Evaluation and visibility rules

`Authorize(principal, permission, resource)`; the router calls it before any handler logic using the route's declared permission and (for flow-scoped routes) the flow id from the path. Resolution order: authenticated? → token scope? → binding scope covers resource and role grants permission? Else:
- principal lacks **any** read permission for the resource kind → `404` (do not disclose existence);
- principal can read the resource but lacks the specific permission → `403`.
List endpoints filter results to scope; counts never include invisible items. **Message-level** access follows the flow; `message:read_content` is checked per request (search results strip payload columns, payload predicates and `payload` projections are rejected `403` without it, `msglog.md` §8.8).

### 4.6 Flow Grants vs. Four-Eyes Approvals (and Flow Links)

Although both mechanisms enforce dual control (`approver != requester`), they govern different things:

| Aspect | Flow Grants (`/api/v1/grants`) | Four-Eyes Approvals (`/api/v1/approvals`) |
|---|---|---|
| **Purpose** | Standing runtime permissions authorizing a **Flow** (and its Lua scripts or connectors) to access a named **Connection Profile** with scoped capabilities | One-time dual-control gate for sensitive administrative or operational API actions listed in `security.four_eyes` |
| **Scope / Target** | `(flow_id, profile_name, capabilities)` | `(action, target / payload SHA-256)` |
| **Lifetime** | Persistent at runtime until explicitly revoked (`DELETE /api/v1/grants/{id}`) | Short-lived (24 h default TTL) and consumed once via the `X-Approval-Id` header |
| **Dual-control check** | Built-in `approved_by != requested_by` on `POST /api/v1/grants/{id}/approve` (requiring `grant:approve`) | `decided_by != requested_by` on `POST /api/v1/approvals/{id}/approve` before replaying the gated request with `X-Approval-Id` |
| **Designer UI** | **Connections → Flow Grants** | **Administration → Approvals** |

Flow grants for connection profiles (`luastd.md` §2.3) are **requested** with `flow:write` and **approved** with `grant:approve` (global) — never self-approved by the requester when `four_eyes` includes `grant:approve`. Flow links (`connector-flow.md` §7) need `flow:write` on both flows.

---

## 5. Resources and endpoints

`P` = required permission (scope = the flow for flow routes; otherwise global). All routes are under `/api/v1`. "Async" = returns `202` + operation (§6).

### 5.1 Auth and self-service

| Method + path | P | Notes |
|---|---|---|
| `POST /auth/bootstrap` | none (one-time token) | first admin |
| `POST /auth/login`, `POST /auth/logout` | none / session | §3.2; response includes `csrf_token`, `must_change_password`, `mfa_required` |
| `GET /auth/oidc/login`, `GET /auth/oidc/callback` | none | §3.6 |
| `GET /auth/me` | authenticated | principal, effective permissions summary, bindings, csrf token, `local_auth_enabled`, `oidc_enabled`, `ldap_enabled` |
| `POST /me/password` | authenticated | requires current password |
| `GET/POST/DELETE /me/tokens[/{id}]`, `GET/DELETE /me/sessions[/{id}]` | `token:own` / authenticated | |
| `GET /me/session-history` | authenticated | current user's authentication and session lifecycle history (newest first, `limit` up to 500) |
| `POST /me/mfa/totp`, `POST /me/mfa/totp/confirm`, `DELETE /me/mfa/totp`, `POST /me/mfa/recovery-codes` | authenticated | |

### 5.2 Users, roles, tokens, approvals

| Method + path | P |
|---|---|
| `GET/POST /users`, `GET/PUT/DELETE /users/{id}`, `POST /users/{id}/disable|enable|unlock|reset-password|revoke-sessions` | `user:read` / `user:write` / `session:revoke_any` |
| `GET /sessions`, `GET /sessions/history`, `DELETE /sessions/{id}` | `user:read` / `session:revoke_any` (Designer BFF only for `DELETE`) |
| `GET/POST /roles`, `GET/PUT/DELETE /roles/{name}` | `user:read` / `role:write` |
| `GET/PUT /users/{id}/bindings` | `user:read` / `role:write` (+ `four_eyes`) |
| `GET /tokens`, `DELETE /tokens/{id}` | `token:any` |
| `GET /approvals`, `POST /approvals/{id}/approve|reject` | per approval kind permission |

### 5.3 Flows

| Method + path | P | Notes |
|---|---|---|
| `GET /flows` | `flow:read` | filter `state`, `tag`, `q`, `deployed=true` (Viewer hides undeployed flows); scoped |
| `POST /flows`, `PUT/PATCH /flows/{id}`, `DELETE /flows/{id}` | `flow:write` / `flow:delete` | validates DAG (acyclic, no same-input diamond); ETag/If-Match; no-op saves do not create duplicate revisions; supports `initial_state` (`started` \| `stopped`, default `started`) and multi-step edge `filters`/`transformers`/`response_transformers`; delete requires undeployed and no link dependents (or `force`) |
| `POST /flows/demos` | `flow:write` | installs built-in HL7 MLLP demo flows (Sync No-Queue and Queued Dummy-ACK) |
| `GET /flows/{id}/revisions[/{rev}]`, `POST /flows/{id}/rollback` | `flow:read` / `flow:deploy` | rollback creates a new revision |
| `POST /flows/{id}/deploy|undeploy|redeploy` | `flow:deploy` | async; `grant_pending` blocks |
| `POST /flows/{id}/start|stop|pause|resume` | `flow:operate` | `stop?mode=drain|force` |
| `GET /flows/status`, `GET /flows/{id}/status`, `GET /flows/{id}/stats` | `flow:read` | in-memory per-flow and per-node counters returning `stats` (live since deploy), `lifetime_stats` (persisted asynchronously across deploys/restarts), and rolling 60s `history` buckets (`GET /flows/status` is bulk RBAC-scoped with zero SQLite/Parquet reads; session `last_seen_ns` updates are cached in memory and flushed asynchronously) |
| `GET/PUT /flows/{id}/schema`, `POST /flows/{id}/reindex` | `flow:read` / `flow:write`; reindex `storage:admin` | async (metadata field or payload trigram stage) |
| `GET/POST /grants` (`?flow_id=&profile_name=`), `POST /grants/{id}/approve`, `DELETE /grants/{id}` | `connection:read` / `connection:write` / `grant:approve` | flow connection grants with four-eyes approval (`approver != requested_by`); see §5.5 |
| `GET /flows/{id}/links`, `GET /flow-graph` | `flow:read` | cross-flow links filtered by scope |
| `GET/PUT /flows/{id}/nodes/{node_id}/checkpoint`, `POST /flows/{id}/nodes/{node_id}/poll` | `flow:read` / `flow:operate` | for `input` pollers; `dry_run` |
| `POST /flows/{id}/queues/{node_id}/pause|resume|retry` | `flow:operate` | for `output` connector queues |
| `POST /import/flow`, `GET /export/flow/{id}` | `flow:write` / `flow:read` | YAML (`kind: Flow`); secrets as `${secret:name}` placeholders; blocked in Viewer BFF along with `/flows/{id}/export*` |

### 5.4 Messages (see `msglog.md` §8 for search semantics)

| Method + path | P | Notes |
|---|---|---|
| `GET /flows/{id}/messages` (simple query) and `POST /flows/{id}/search` / `POST /flows/{id}/messages/search` | `message:read_meta` | supports `group_by_message: true` for whole-message cursor pagination (`skip_count: true` enables SQLite streaming + Parquet watermark early-stop and omits `total_messages`; omitting `skip_count` computes exact `total_messages` for on-demand `Count`), global server-side sorting via `sort_by` (`ts_ns`, `message_id`, `connector`, `message_type`, `status`, or `meta:<key>`) + `direction` (`asc` | `desc`) with SQL/watermark push-down for `ts_ns` and `message_id` and typed numeric ordering for numeric metadata columns, `connector` allow-list, numeric ranges (`min_message_id`/`max_message_id`, `min_original_message_id`/`max_original_message_id`, `min_send_attempts`/`max_send_attempts`), boolean flags (`has_error`, `has_attachment` via `blob_refs`), `pred_logic: "and" | "or"` for multi-predicate metadata filtering (including SQL-pushed `EXISTS`/`NOT EXISTS` predicates, virtual field `"message_type"`, and per-predicate `ignore_case: true`, which skips case-sensitive stat/Bloom pruning), `metadata_keys` listing distinct live + schema metadata keys via index skip-scan, operator aliases (`exists` → `not_null`, `gte` → `ge`, `lte` → `le`), and flexible `msglog.Value` JSON decoding (structured object or scalar string/number/bool/null); `payload` and multi-stage `payloads[]` (ANDed; `stage: "all"` searches across all 7 content stages, pruning Parquet only when every stage's trigram Bloom rejects the needle) require `message:read_content`, access reason, step-up, and synchronous PHI audit; hits return hop-level `send_attempts`, `error_text`, `ack_code`, and `has_attachment`; budgets and truncation per `msglog.md` §8.6 |
| `GET /flows/{id}/messages/{mid}` | `message:read_meta` | live store first with automatic Parquet archive fallback by `message_id` range (`Searcher.GetMessageDetail`, decrypting `JCEMSG02:` text columns and payloads); content stages/maps/errors only with `message:read_content`, access reason, step-up, and synchronous PHI audit |
| `GET /flows/{id}/messages/{mid}/related` | `message:read_meta` | by `correlation_id` across flows the principal can see |
| `POST /flows/{id}/messages` | `flow:operate` | inject test message; idempotency key |
| `POST /flows/{id}/messages/{mid}/reprocess`, `POST /flows/{id}/messages/reprocess` | `message:reprocess` | bulk by search body; async |
| `POST /flows/{id}/messages/{mid}/resolve` | `message:resolve` | |
| `POST /flows/{id}/messages/export`, `GET /operations/{id}/result` | `message:export` | async, streamed NDJSON/ZIP, `export.max_rows` |
| `DELETE /flows/{id}/messages` (tombstone by search body), `POST /storage/purge` | `message:erase` (+ `four_eyes`) | audited with count |
| `GET /blobs/{sha256}` | `message:read_content` | audited; `Range` supported |

### 5.5 Scripts, libraries, connections, configuration

| Method + path | P |
|---|---|
| `POST /scripts/test`, `POST /scripts/lint` | `script:test` (live mode: `script:live`) |
| `POST /flows/{id}/debug/sessions`, `POST /debug/library-sessions`, `GET/DELETE /debug/sessions/{sid}` | `script:test` (Designer BFF only; blocked in Viewer) |
| `POST /debug/sessions/{sid}/command`, `PUT /debug/sessions/{sid}/breakpoints`, `POST /debug/sessions/{sid}/eval` | `script:test` (Designer BFF only) |
| `/libraries…`, `GET /snippets`, `GET /library-index` | `library:*` (`libraries.md` §11.2) |
| `GET/POST /library-versions`, `POST /library-versions/{name}/{version}/publish\|test`, `GET /library-versions/{name}/where-used`, `DELETE /library-versions/{name}/{version}`, `DELETE /library-versions/{name}` | `library:*` / `script:test` (`libraries.md` §11.2; `DELETE /library-versions/{name}` uses operationId `deleteLibraryAllVersions`, distinct from legacy `deleteLibrary` on `/libraries/{id}`) |
| `GET /connections[/{name}]`, `GET /connections/{name}/used-by` | `connection:read` |
| `POST/PUT/DELETE /connections[/{name}]` | `connection:write` (+ `four_eyes`) |
| `POST /connections/{name}/test` | `connection:test` |
| `GET/POST /grants` (`?flow_id=&profile_name=`), `POST /grants/{id}/approve`, `DELETE /grants/{id}` | `connection:read` / `connection:write` / `grant:approve` (four-eyes approval: `approver != requested_by`) |
| `GET/PUT /lookup-tables[/{name}]`, `GET/PUT /config-map` | `config:read` / `config:write` |
| `GET/POST/PUT/DELETE /secrets[/{name}]` | `secret:write` (values write-only; `GET` returns names and metadata) |
| `GET/POST/PUT/DELETE /certificates[/{id}]` | `cert:write` (read metadata: `system:read`) |
| `GET/POST/PUT/DELETE /alerts[/{id}]`, `GET /alert-events` | `alert:read` / `alert:write` |

### 5.6 System

| Method + path | P | Notes |
|---|---|---|
| `GET /system/info` | `system:read` | version, build tags, uptime, features |
| `GET /system/health` | `system:read` | detailed; `GET /livez`, `/readyz` are unauthenticated minimal (`ok` only) |
| `GET/PUT /system/settings` | `system:read` / `system:admin` | validated, ETag; security settings changes audited with diff |
| `GET /system/storage`, `POST /system/storage/compact|verify|rescan|purge` | `system:read` / `storage:admin` | async for actions |
| `GET /audit`, `POST /audit/export`, `POST /audit/verify` | `audit:read` / `audit:export` | §9 |
| `GET /operations`, `GET/DELETE /operations/{id}` | own / `operation:read_any` | §6 |
| `GET /events` | authenticated | SSE (§7) |
| `GET /metrics` | `metrics:read` (token) | Prometheus text; optional separate listener `metrics.listen` |
| `GET /openapi.json` | authenticated | generated spec |

---

### 5.7 GUI support endpoints (from `gui.md` §9)

| Method + path | P | Notes |
|---|---|---|
| `POST /flows/validate` | `flow:read` | validates a draft Flow DAG without persisting: acyclic/no-same-input-diamond check, schema, script lint, grants, ports, links, metadata columns → problems with JSON Pointers |
| `GET /connectors`, `GET /connectors/{type}/schema` | authenticated | connector registry metadata (`kind: input|internal|output`) and JSON Schemas (palette, forms) |
| `GET/POST/PUT/DELETE /workspaces[/{id}]` | `flow:read` (read); own workspaces: authenticated; shared: `config:write` | layouts (positions, groups, notes, viewport, filters); nodes for flows outside the viewer's scope are omitted |
| `POST /flow-links` | `flow:write` on **both** flows (+ `four_eyes` → approval) | one transaction: `flow-writer` output node in the source flow + `accept_from` (and `flow-reader` input node if needed) in the target flow; returns both new revisions; audited |
| `DELETE /flow-links/{id}` | `flow:write` on both | removes the `flow-writer` output node and the `accept_from` entry if unused; `id` = `<src_flow_id>:<writer_node_id>` |
| `PUT /flows/{id}/ui` | `flow:write` | layout-only update (`ui` section); ETag on `ui_revision`; does **not** bump the flow revision or require redeploy |
| `POST /client-errors` | authenticated | GUI error reports (rate-limited, ≤ 8 KiB, no PHI) |

## 6. Asynchronous operations

Long actions return `202 Accepted`, `Location: /api/v1/operations/{id}` and body `{ "id": "01J…", "kind": "flow.deploy", "state": "pending" }`.

```json
{ "id": "01J…", "kind": "storage.compact", "state": "running", "progress": { "done": 12, "total": 40, "unit": "files" },
  "created_by": "user:01H…", "created_at": "…", "started_at": "…", "finished_at": null,
  "result": null, "error": null, "cancel_requested": false, "links": { "result": null } }
```

States: `pending → running → succeeded | failed | cancelled`. `DELETE /operations/{id}` requests cancellation (best effort; running steps stop at safe points). Results are kept 7 days (`operations.retention`), large results (exports) are streamed from `GET /operations/{id}/result` once, then removed or kept per `export.keep_hours` (default 24 h). Operations survive restarts (state `running` becomes `failed: interrupted` on recovery; resumable ones — reindex, compaction — restart safely by design). Idempotency keys apply. Concurrency limits: one `deploy|redeploy|undeploy|rollback` per flow; one storage maintenance operation per kind. SSE topic `operations` publishes state changes.

---

## 7. Server-Sent Events `GET /events`

- Authentication: session cookie (GUI) or bearer token via fetch-based SSE (header); **no tokens in query strings**. Same-origin/CSRF rules as GET (no unsafe side effects).
- Subscription: `?topics=flow.status,operations,alerts,flow.log:{id},messages:{id}` (comma list; each topic checked against permissions at subscribe time **and** per event: events for flows outside the principal's scope are never sent; `messages:{id}` events carry metadata only unless `message:read_content`).
- Event format: `id: <monotonic>`, `event: <topic>`, `data: <JSON>`; comment heartbeat `:` every 15 s; `retry: 3000`.
- **Resume:** `Last-Event-ID` replays from a server ring buffer (default 10,000 events or 5 min); beyond that a `resync` event tells the client to refetch state.
- Back-pressure: per-connection buffer 1,000 events; overflow → connection closed (client reconnects/resyncs). Limits: 5 connections per principal, 500 total (configurable); idle connections of revoked sessions/tokens are closed within 10 s.
- Event types (data shapes in OpenAPI): `flow.status {flow_id,state,counters,ts}` (throttled ≤ 1/s/flow), `flow.log {flow_id,level,ts,msg}`, `message.processed {flow_id,message_id,ts_ns,source_node_id,message_type,status,nodes:[{node_id,node_kind,node_seq,status,metadata}]}` (metadata-only on topic `messages`, gated by `message:read_meta`, zero payload bytes), `operations {id,state,progress}`, `alerts {id,state,severity,text}`, `debug.{sid} {sid,state,node_id,role,line,frames,locals,msg,maps,logs}`, `system {kind,…}` (storage warnings), `resync {}`.

---

## 8. Settings and configuration endpoints

`/system/settings` exposes a **typed subset** of `joy-connect.toml` that is safe to change at runtime (log level, retention defaults, search budgets, rate limits, security policy §4.4, session timeouts, CORS, OIDC mapping, alert defaults, script limits within ceilings). Settings requiring restart (listen addresses, TLS files, data dir, build-time features) are read-only with `requires_restart: true`. Writes are validated (`422` with field errors), versioned (ETag), applied atomically, audited with before/after (secrets redacted), and broadcast on `system` events.

---

## 9. Audit

### 9.1 What is recorded

Authentication (success, failure with reason class, lockout, MFA, token use first/last, OIDC login), authorization denials (`403`), session/token/user/role/binding changes, flow lifecycle and definition changes (hash of definition + diff summary), grants/links, connection/secret/certificate changes (names only), library publish/delete/approve, settings changes (diff), storage actions, **every PHI access**: message content view, blob download, search with payload predicate/projection, export (count, query hash), reprocess/resolve/erase (counts and ids), access reasons (§4.4), and audit exports/verification.

Not recorded: request bodies, payloads, secrets, passwords, tokens (only token id), full query values for PHI predicates (hash + field names only).

### 9.2 Record format and integrity

```
audit(id INTEGER PK, ts_ns, actor_type, actor_id, actor_name, ip, user_agent_class, request_id, action, target_type,
      target_id, flow_id, outcome ("success"|"denied"|"error"), reason TEXT, detail_json, prev_hash BLOB, hash BLOB)
hash = SHA-256( prev_hash ‖ canonical_json(record without hash) )
```

- Stored in a **separate SQLite file** (`audit.db`, own writer goroutine, WAL); append-only enforced by triggers (no `UPDATE`/`DELETE`) except the retention job, which deletes **whole day-segments** from the head and writes a signed **checkpoint record** (`hash` of the last deleted record) so the chain remains verifiable from the checkpoint.
- Security-relevant events are written **synchronously before the response** (login, privilege changes, PHI reads, erasures); high-volume low-risk events (list reads) are not audited; if the audit store is unavailable, PHI reads and privileged actions **fail closed** (`503`), others degrade with an alert.
- `POST /audit/verify` / `joy-connect audit verify [--from id]` recomputes the chain and reports the first inconsistency. Optional **external anchoring**: daily chain head forwarded to syslog/webhook (and optionally signed with an engine key) so truncation of the whole file is detectable.
- Retention default 2,555 days (7 years), configurable; export `GET`/`POST /audit/export` (NDJSON/CSV, filtered, itself audited); forwarding to syslog (RFC 5424 with structured data) or CEF.

---

## 10. Security requirements (normative checklist)

1. TLS ≥ 1.2, hot-reloadable certs, HSTS; cookies per §3.3; `Cache-Control: no-store`.
2. CSRF protection for cookie auth (§3.3) incl. `Sec-Fetch-Site`/`Origin` validation; bearer routes exempt.
3. Strict input handling (§2.1); typed DTOs; no mass assignment (server-set fields like `id`, `revision`, `created_by` ignored/forbidden); size/depth limits; parameter allow-lists for sorting/filtering.
4. AuthN timing/enumeration safeguards (§3.2); rate limiting and lockout (§2.6).
5. Authorization before any data access; 404 vs 403 policy (§4.5); filtered lists; tests generated from the route registry (§14).
6. Secrets write-only; redaction in logs/errors/audit; no secret material in OpenAPI examples.
7. Error hygiene (§2.3); request ids; panic recovery returning `500` problem+json.
8. Debug/profiling endpoints (`pprof`) only on a separate loopback listener with a token, off by default.
9. Uploads (certs, libraries, WSDL, descriptor sets): size caps, content sniffing, parsed in sandboxed code paths, never executed; temporary files `0600`.
10. SSRF-capable features (connection tests, OIDC discovery/JWKS, WSDL import) obey the egress policy (`connector-webservice.md` §2.3).
11. Downloads (`blobs`, exports): `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, no inline rendering except allow-listed images with `Content-Security-Policy: sandbox`.
12. Admin-impacting changes can be gated by `four_eyes`; PHI duties can be separated (§4.4).
13. Dependency/supply-chain constraints per SPEC §2.2 (stdlib + `x/crypto/argon2`).

---

## 11. Versioning and compatibility

`/api/v1` is stable within the major version: additive changes only (new optional fields, new endpoints, new enum values documented as "extensible"); removals/renames require `/api/v2`. Deprecations announce via `Deprecation`/`Sunset` headers and OpenAPI `deprecated: true`, honoured for ≥ 2 minor releases. Clients must ignore unknown response fields. CI runs an **OpenAPI diff** against the previous release and fails on breaking changes in v1 unless allow-listed with justification. The engine reports `X-JoyConnect-Version`.

---

## 12. Route registry and OpenAPI generation

All routes are registered through one registry:

```go
type Route struct {
    Method, Pattern string
    ID           string               // operationId
    Permission   Perm                 // required; Public for the few unauthenticated routes
    Scope        ScopeKind            // None | Flow(pathParam) | Global
    Request      reflect.Type         // DTO or nil
    Responses    map[int]reflect.Type // incl. problem types
    Audit        AuditPolicy          // None | Always | PHIAccess
    Idempotent   bool                 // honours Idempotency-Key
    Versioned    bool                 // requires If-Match
    Async        bool
    RateClass    string
    Handler      http.Handler
}
```

- The server **refuses to start** if a route lacks `Permission` (public routes must be on the allow-list: `GET /livez`, `GET /readyz`, `POST /auth/login`, `POST /auth/bootstrap`, `GET /auth/oidc/*`).
- The OpenAPI 3.1 document is generated from the registry (schemas from DTO types with validation tags); the TypeScript API types for the GUI are generated from it by an in-repo tool; a committed copy is diffed in CI.
- Handlers receive an `Authz` context (principal, effective permissions, scope) and cannot bypass the check; list handlers get a **scope filter** object they must apply (enforced by a lint rule in the repo, and by tests that add out-of-scope fixtures).

---

## 13. Configuration (`joy-connect.toml` excerpt)

Configuration is loaded from TOML files (preferred) with optional `JOY_CONNECT_*` environment variable overrides.

```toml
[api]
max_body = "10MiB"
idempotency_ttl = "24h"

[api.rate_limit]
per_principal_per_min = 600
burst = 100
login_per_ip_per_min = 5
login_per_user_per_min = 10

[api.cors]
allowed_origins = []

[api.sse]
max_per_principal = 5
max_total = 500
buffer_events = 1000
ring_events = 10000
ring_age = "5m"

[operations]
retention = "168h"

[auth]
local = true
mfa = "optional"
breakglass_admin = ""

[auth.password]
min_length = 12

[auth.password.argon2]
memory_kib = 65536
iterations = 3
parallelism = 1

[auth.lockout]
threshold = 5
max_delay = "15m"

[auth.session]
idle = "30m"
absolute = "12h"
max_per_user = 10

[auth.token]
default_days = 90
max_days = 365

[auth.oidc]
enabled = false
issuer = ""
client_id = ""
client_secret_ref = ""
role_claim = "roles"
jit = false
default_roles = ["viewer"]
required_acr = ""

[auth.oidc.role_map]
# "joy-connect-admins" = ["admin"]
# "joy-connect-devs"   = ["flow-developer"]
# "joy-connect-ops"    = ["operator"]

[auth.ldap]
enabled = false
url = "ldaps://ldap.example.org:636"
start_tls = true
ca_file = ""
timeout = "10s"
bind_dn = ""
bind_password_ref = ""
user_base_dn = ""
user_filter = "(&(objectClass=person)(sAMAccountName=%s))"
group_base_dn = ""
group_filter = "(member=%s)"
group_attr = "memberOf"
nested_groups = false
jit = false
default_roles = []

[auth.ldap.group_map]
# "CN=JoyConnect-Admins,OU=Groups,DC=hosp,DC=local" = ["admin"]
# "CN=JoyConnect-Devs,OU=Groups,DC=hosp,DC=local"   = ["flow-developer"]
# "CN=JoyConnect-Ops,OU=Groups,DC=hosp,DC=local"    = ["operator"]

[security]
separate_phi_duty = false
require_access_reason = false
four_eyes = []

[audit]
db = "${data_dir}/audit.db"
retention_days = 2555

[audit.anchor]
syslog = ""
daily = true

[metrics]
listen = ""
```

---

## 14. Tests

1. **Authorization matrix (generated):** from the route registry × built-in roles × scopes (global, flow list, tag, group) × token scopes → expected `2xx/403/404`; every route is exercised; a route without a matrix entry fails CI. Includes visibility rules (404 vs 403), list filtering/count leakage, message content stripping, SSE per-event filtering, cross-flow link authorization.
2. **Authentication:** argon2 parameters/rehash, dummy-hash timing equalization (statistical test: response-time distributions for unknown vs known-wrong users indistinguishable within tolerance), lockout/backoff math, rate limits (per IP/per username across IPs), bootstrap token (single use/expiry), session lifecycle (idle/absolute/rotation/revocation/caps), CSRF (missing/mismatched token, cross-site `Origin`, `Sec-Fetch-Site`), bearer tokens (hash lookup, scopes ∩ roles, expiry, IP allow-list, revocation latency), TOTP (RFC 6238 vectors, window, replay, recovery codes), MFA-required restricted session.
3. **OIDC (mock IdP):** happy path with PKCE; wrong `state`/`nonce`/`aud`/`iss`/`azp`; expired/not-yet-valid; `alg: none` and algorithm confusion (HS256 with public key as secret); JWKS rotation and unknown `kid` throttling; role/group claim (flat and dotted paths) → role mapping changes between logins; JIT on/off; break-glass admin with MFA and alert.
3b. **LDAP (mock / OpenLDAP container):** LDAPS and StartTLS (plaintext rejected without explicit override); RFC 4515 filter-injection vectors (`*`, `)(`, `\0`); empty-password anonymous-bind rejection; 0 and > 1 DN match rejected with generic `401`; `memberOf` and group-search (`nested_groups`) → role mapping re-evaluated on every login; zero-mapped-roles denial; JIT on/off; Joy Connect TOTP MFA enforced for LDAP users; `POST /system/auth/ldap/test`.
4. **Audit:** every audited action emits exactly one record with required fields; PHI-read matrix (view/download/search with payload/export) audited with reasons when required; fail-closed behaviour when `audit.db` is unwritable; hash-chain verification detects modification, deletion, reordering, truncation (with anchors); retention checkpoint keeps the chain valid; no PHI/secret in records (canary).
5. **API contracts:** strict JSON (unknown fields, duplicates, depth, size), problem+json shape for every error class, ETag/If-Match flows (428/412), Idempotency-Key replay and mismatch, pagination cursor tampering/stability under concurrent writes, async operations (state machine, cancel, interruption on restart, one-per-flow locks), SSE (resume with `Last-Event-ID`, ring overflow → `resync`, slow consumer disconnect, permission filtering, heartbeats, revoked token disconnect).
6. **OpenAPI conformance:** every response (success and error) of an integration test run validates against the generated schema; the committed OpenAPI file equals the generated one; breaking-change diff gate tested with fixtures.
7. **Security scans:** OWASP ZAP baseline and API scan in CI against a seeded instance (no high findings), header checks, TLS configuration check, `govulncheck`, secret scanning.
8. **Fuzz:** `FuzzJSONBody` (all DTOs, with a generated corpus), `FuzzQueryParams`, `FuzzCursor`, `FuzzAuthHeader`, `FuzzSSELastEventID`, `FuzzMultipart`.
9. **Benchmarks (reference machine):** `GET /flows` (100 flows) p95 < 20 ms; authz check p99 < 50 µs; login argon2id 100–300 ms by design (not a regression gate); SSE fan-out to 200 subscribers at 1,000 events/s without loss or ring overflow; message search routing overhead (excluding search) < 5 ms.
10. **Acceptance:** all green under `-race`; coverage ≥ 85 % for `internal/api`, `internal/auth`, `internal/audit`; no unauthenticated route outside the allow-list; ZAP clean; OpenAPI committed and in sync; `go vet`/`staticcheck` clean.

---

## 15. Amendments elsewhere

1. `SPEC.md` §9: replaced by a pointer to this file (resource list kept as overview); §9.2 SSE details here; §11.1/§11.5 reference §3–§4/§9; §10.2 GUI gains *Approvals*, *Sessions & tokens*, *Flow graph*, *Operations* views.
2. `msglog.md` §8.8: `AllowPayload` derives from `message:read_content`; access reasons passed to audit.
3. `libraries.md` §3: RBAC names map to §4.1 (`library:*`); `connector-flow.md` §7 linking rules per §4.6.
