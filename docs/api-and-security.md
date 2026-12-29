<!-- SPDX-License-Identifier: MPL-2.0 -->

# REST/SSE API, RBAC, Security & Audit

This guide documents Joy Connect's REST/SSE API conventions, authentication and session model, RBAC permission matrix, **Flow Grants vs. Four-Eyes Approvals**, secrets/transport/PHI hardening, and tamper-evident audit logging.

For exact machine-generated endpoints, parameters, and JSON schemas, see [openapi.json](openapi.json). For deployment topology and key rotation procedures, see [operations.md](operations.md).

---

## 1. API Conventions (`/api/v1`)

- **Strict JSON decoding:** rejects unknown fields, duplicate keys, and nesting depth > `64`.
- **Errors:** RFC 9457 `application/problem+json` responses with stable machine `type` / `code` identifiers and field pointers.
- **Concurrency & idempotency:** `ETag` / `If-Match` optimistic concurrency, `Idempotency-Key` support (SQLite table, 24h TTL), signed pagination cursors, and token-bucket rate limiting per route class.
- **Asynchronous operations:** long-running jobs return `202 Accepted` with an operation resource (`/api/v1/operations/{id}`).
- **OpenAPI generation:** routes are registered declaratively in `internal/api` with required permission, scope, DTO types, and audit policy; `docs/openapi.json` and TypeScript client types are generated directly from the registry.

---

## 2. Authentication & Sessions

- **Local accounts:** Argon2id password hashing (parameters stored per hash), password policy with embedded common-password list, dummy-hash timing protection for unknown users, lockout/backoff, and bootstrap setup token (256-bit, 15m TTL, single use).
- **MFA & passkeys:** RFC 6238 TOTP (replay protection + recovery codes) and WebAuthn/Passkeys with step-up verification for sensitive operations (`message:read_content`, `secret:write`, approvals).
- **Enterprise SSO:** LDAP/LDAPS (`StartTLS` by default, RFC 4515-escaped search, `ldap.group_map`, optional nested AD groups and JIT provisioning) works through `POST /api/v1/auth/login` (including Designer/Viewer login forms). OIDC (PKCE `S256`, optional `required_acr`, `oidc.role_map`, JIT provisioning) is exposed via `GET /api/v1/auth/oidc/login` and `GET /api/v1/auth/oidc/callback` (returning `501` when `auth.oidc.enabled = false`; not yet wired to a login-screen SSO button in the Web GUI, and the callback returns JSON `LoginResponse`).
- **Sessions:** `__Host-` `HttpOnly` `SameSite=Strict` cookies rotated on login/privilege change, idle and absolute timeouts, CSRF token + `Origin`/`Sec-Fetch-Site` enforcement, and app binding (`designer` vs `viewer`).
- **API tokens:** format `lmn_<id>_<secret>`, SHA-256 hashed at rest, explicit scopes intersected with user roles, optional expiry and IP allow-list.
- **BFF isolation:**
  - `joy-connect-designer` blocks `/api/v1/blobs/*` and `/api/v1/flows/*/messages*` (no PHI payload access from Designer).
  - `joy-connect-viewer` blocks `/api/v1/debug*`, `/api/v1/flows/*/export*`, `/api/v1/export/flow/*` (no YAML config snapshot leaks), `/api/v1/audit*`, `/api/v1/users*`, `/api/v1/roles*`, `/api/v1/sessions*`, and all non-operational mutations.

---

## 3. Authorization (RBAC)

### 3.1 Permissions

| Group | Permissions |
| --- | --- |
| flows | `flow:read`, `flow:write`, `flow:delete`, `flow:deploy`, `flow:operate` |
| messages | `message:read_meta`, `message:read_content`, `message:reprocess`, `message:resolve`, `message:export`, `message:erase` |
| scripts / libraries | `script:test`, `script:live`, `library:read`, `library:write`, `library:publish`, `library:approve`, `library:delete` |
| connections | `connection:read`, `connection:write`, `connection:test`, `grant:approve` |
| configuration | `config:read`, `config:write`, `alert:read`, `alert:write` |
| gui | `gui:designer`, `gui:viewer` |
| security / admin | `user:read`, `user:write`, `role:write`, `token:own`, `token:any`, `session:revoke_any`, `audit:read`, `audit:export`, `secret:write`, `cert:write`, `system:read`, `system:admin`, `storage:admin`, `metrics:read`, `operation:read_any` |

`operation:read_own` is implicit for the creator of an operation.

### 3.2 Built-in Roles (Immutable)

| Role | Permissions |
| --- | --- |
| `viewer` | `gui:viewer`, `flow:read`, `message:read_meta`, `alert:read`, `system:read` |
| `operator` | `viewer` + `flow:operate`, `flow:deploy`, `message:reprocess`, `message:resolve`, `operation:read_any` |
| `phi-reader` | `gui:viewer`, `message:read_content`, `message:export` (additive) |
| `flow-developer` | `gui:designer`, `flow:read`, `flow:write`, `script:test`, `library:read`, `library:write`, `library:publish`, `connection:read`, `connection:test`, `config:read`, `config:write` |
| `auditor` | `gui:viewer`, `audit:read`, `audit:export`, `flow:read`, `message:read_meta`, `user:read`, `connection:read`, `library:read`, `config:read`, `alert:read`, `system:read` (audit inspection UI/API is served on Designer) |
| `admin` | All permissions including `gui:designer` and `gui:viewer` (subject to `separate_phi_duty`) |

Custom roles accept explicit subsets of the registry above (wildcards `*` are disallowed).

### 3.3 Role Bindings, Scopes & Evaluation

Bindings pair `(principal, role, scope)` where `scope` is `global`, `flows: [ids]`, `tag: <tag>`, or `group: <flow group>`. Global-only permissions (`user:*`, `role:write`, `system:*`, `storage:admin`, `connection:write`, `secret:write`, `cert:write`, global `library:*`, `config:*`, `audit:*`, `token:any`, `grant:approve`, `metrics:read`) require `global` scope.

`Authorize(principal, permission, resource)` runs before handler logic:
- No read visibility for the resource kind → **`404`** (avoids leaking existence).
- Visible resource but missing specific permission → **`403`**.
- List endpoints and counts exclude invisible resources.

### 3.4 Separation of Duties & Policy Controls (`[security]`)

| Setting | Default | Effect |
| --- | --- | --- |
| `separate_phi_duty` | `false` | Strips `message:read_content` and `message:export` from `admin`; requires explicit `phi-reader` binding. |
| `require_access_reason` | `false` | Content-reading endpoints require `X-Access-Reason` (≤ 200 chars); recorded in audit; missing → `403 reason_required`. |
| `four_eyes` | `[]` | Actions requiring a second approver ticket (`decided_by != requested_by`), e.g. `grant:approve`, `library:publish`, `message:erase`, `role:write`, `secret:write`, `flow:deploy`. |
| `session.idle_minutes`, `session.absolute_hours` | `30`, `12` | Session expiry windows. |
| `token.max_days` | `365` | Maximum API token lifetime. |
| `export.max_rows` | `1,000,000` | Per-request export row cap. |

---

## 4. Flow Grants vs. Four-Eyes Approvals

Although both mechanisms enforce dual control (`approver != requester`), they serve distinct purposes:

| Aspect | Flow Grants (`/api/v1/grants`) | Four-Eyes Approvals (`/api/v1/approvals`) |
| --- | --- | --- |
| **Purpose** | **Standing runtime permissions** authorizing a Flow (and its Lua scripts or connectors) to access a named Connection Profile with scoped capabilities | **One-time dual-control tickets** gating sensitive administrative or operational API actions listed in `security.four_eyes` |
| **Scope / Target** | `(flow_id, profile_name, capabilities)` | `(action, target / payload SHA-256)` |
| **Lifetime** | Persistent at runtime until explicitly revoked (`DELETE /api/v1/grants/{id}`) | Short-lived (24h default TTL) and consumed once via the `X-Approval-Id` header |
| **Dual-control check** | Built-in `approved_by != requested_by` on `POST /api/v1/grants/{id}/approve` (requires `grant:approve`) | `decided_by != requested_by` on `POST /api/v1/approvals/{id}/approve` before replaying the gated request with `X-Approval-Id` |
| **Designer UI** | **Connections → Flow Grants** | **Administration → Approvals** |

Flow grants are requested with `flow:write` and approved with `grant:approve` (see [scripting-and-libraries.md](scripting-and-libraries.md) §4.2). Cross-flow links (`POST /api/v1/flow-links`) require `flow:write` on both flows.

---

## 5. Server-Sent Events (`GET /api/v1/events`)

Real-time updates power Viewer dashboards and the Live Message Browser without redundant HTTP polling:

- Supports automatic reconnection with `Last-Event-ID` replay from an in-memory ring buffer (emitting `resync` when a client falls behind).
- Periodic heartbeat frames keep connections healthy behind reverse proxies.
- Every event is filtered per subscriber's permissions:
  - `flow.status`: live and lifetime counters (omits `history` ring buffer to keep frames compact).
  - `message.processed`: **metadata-only** live-tail notifications gated by `message:read_meta` (never carries PHI payloads).

---

## 6. Secrets, Transport & PHI Hardening

- **Secrets:** AES-256-GCM envelope-encrypted with a master key stored outside `storage.data_dir` (Unix `0600` / strict Windows NTFS ACL / `env`). Write-only in API and GUI; referenced as `${secret:name}` in configs/GitOps exports; rotated via `joy-connect-engine secrets rekey`.
- **Transport:** HTTPS (TLS ≥ 1.2) everywhere except explicit loopback dev mode; mTLS between BFFs and engine (`trusted_bff_certs`); strict CSP, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, and `frame-ancestors 'none'`.
- **PHI handling:** message payloads are never logged at `INFO` or above; content access is audited; optional GUI masking rules hide sensitive fields for unauthorized roles; core dumps are disabled (`RLIMIT_CORE=0`, `GOTRACEBACK=none`); temp files stay inside `<data_dir>/tmp` (`0700`); cross-flow `globalMap` is disabled by default (`engine.allow_global_map = false`).

---

## 7. Tamper-Evident Audit Log (`internal/audit`)

- Append-only SHA-256 hash-chained records stored in `audit.db` (or PostgreSQL), verifiable via API or `joy-connect-engine audit verify`.
- **Designer-only isolation:** `/api/v1/audit*` is blocked at the Viewer BFF and served exclusively on Designer (gated by `audit:read` / `audit:export`).
- **Query & pagination:** server-side pagination (`limit`, `offset`, `total`), descending timestamp ordering by default, free-text search (`q`), filtering by `action` and `flow_id`, and column sorting (`sort_by`, `sort_dir`). Shared by Audit Log and Security Session History.
- **Redacted API parameters:** captures bounded sanitized `query` and JSON `params` (up to `64 KiB`), `FlowID`, and `TargetID`, while scrubbing passwords, tokens, `secret.put` values, TOTP codes, DSNs, PEM keys, `setup_token`, `pin_sha256`, `keytab`, and sensitive headers.
- **Auth event deduplication:** `/api/v1/auth/login`, `/api/v1/auth/bootstrap`, and `/api/v1/auth/webauthn/login/finish` skip generic anonymous middleware auditing so each login/bootstrap emits only the real user-attributed event (plus explicit failure events).
- **Exports:** NDJSON and CSV export (`audit:export`), optional syslog forwarding.
