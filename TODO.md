# Security Remediation TODO — Joy Connect

Generated from the full-repository security analysis of `github.com/pjlammertyn/joy-connect` (date: `2026-12-26`).

- **Scope:** ~81k LOC Go backend (`cmd/`, `internal/`), TypeScript SPAs (`web/`), deployment/container/CI configs (`Containerfile`, `.devcontainer/`, `deploy/`, `configs/`, `.github/`).
- **Automated Scans:**
  - `govulncheck ./...`: **2 advisories** in `golang.org/x/net@v0.63.0` (fixed in `v0.64.0`) — `GO-2026-7052` (symbol-reachable) and `GO-2026-7051` (imported package).
  - `npm audit` (`web/`): **0 vulnerabilities**.
  - `gosec ./...`: 135 raw hits (triaged; high-signal hits incorporated into findings below).
- **Findings Summary:** **5 Critical**, **32 High**, **21 Medium**, plus Low / Defense-in-Depth items.

---

## Dependencies

- [ ] **DEP-1 — Upgrade `golang.org/x/net` from `v0.63.0` to `>= v0.64.0`**
  - **Advisories:**
    - `GO-2026-7052` (symbol-reachable): Excessive CPU usage in `ReverseProxy` when forwarding many trailers in `net/http/httputil` (example trace: `internal/audit/store.go:683`).
    - `GO-2026-7051` (imported package): Excessive CPU consumption in IDNA processing in `net/http`.
  - **Remediation:** Run `go get golang.org/x/net@v0.64.0 && go mod tidy` and re-run `govulncheck ./...`.

---

## Critical Severity (P0)

- [ ] **C-1 — PHI Payload Authorization, Access-Reason, Step-Up & Audit Bypass in Unified Search** (`CWE-863`)
  - **Locations:** `internal/api/handlers_search_ops.go:130-196`, `internal/api/handlers_search_ops.go:759-770` (`projectsAnyPayload`), `internal/search/searcher.go:994-1003` (`requestedStages`), `internal/search/searcher.go:1005-1011` (`normalizeStage`).
  - **Root Cause:** `POST /api/v1/flows/{id}/search` requires only `message:read_meta` and sets `needsContent := q.Payload != nil || projectsAnyPayload(q.Project)`. Empty/whitespace strings (`""`) return `false` from `projectsAnyPayload`, skipping `PermMessageReadContent`, `SeparatePHIDuty`, `X-Access-Reason`, WebAuthn step-up, and `Audit.RecordSync("message.read_content")`. `Searcher.Search` then calls `requestedStages(q.Project)` → `normalizeStage("")`, which silently defaults `""` to `"raw"`, decrypting and returning full raw PHI payloads.
  - **Impact:** Any metadata-only user (`viewer`, `operator`, `auditor`, or PHI-separated `admin`) can bulk-exfiltrate decrypted raw clinical PHI with zero PHI-content audit trail.
  - **Remediation:**
    - Remove the `if s == "" { return "raw" }` fallback in `normalizeStage` (or reject empty stage strings in validation).
    - Share one canonical stage parser between API authorization and `Searcher.Search`.
    - Defensively clear `q.Payload = nil; q.Project = nil` whenever content access is not authorized.

- [ ] **C-2 — Scoped API Token Privilege Escalation to Full Interactive Sessions & MFA Account Takeover** (`CWE-269`, `CWE-200`, `CWE-384`)
  - **Locations:** `internal/api/middleware.go:514-521` (`wrapAuthorization`), `internal/api/handlers_auth.go:333-498`, `internal/api/handlers_auth.go:670-677`, `internal/api/handlers_auth.go:855-862`, `internal/api/handlers_webauthn.go:154-243`, `internal/auth/service.go:845-889`, `internal/auth/service.go:955-975`.
  - **Root Cause:**
    1. `wrapAuthorization` skips all permission and token-scope checks for `AuthenticatedOnly` routes (`/api/v1/me/*`), and none verify `ac.AuthMethod == "session"`.
    2. `GET /api/v1/me/sessions` returns `SessionView.ID = s.ID` — the raw `__Host-joy-connect_session` cookie secret (also exposed in `LoginResponse.SessionID`, defeating `HttpOnly`). A bearer token scoped only to `flow:read` can read active session IDs, hijack the interactive session (+ CSRF token from `/api/v1/auth/me`), and wield all user roles and active `StepUpAt`.
    3. Even without active sessions, any minimally-scoped API token can call `DELETE /api/v1/me/mfa/totp` (no password/TOTP re-auth), `POST /api/v1/me/mfa/recovery-codes`, `POST /api/v1/me/mfa/totp` (immediately overwriting active `mfa_secret_enc`), or register an attacker-controlled WebAuthn passkey via `/api/v1/me/webauthn/register/*`.
  - **Impact:** Complete defeat of API token least-privilege scoping, `HttpOnly` session protection, and MFA; full account/admin takeover from any single leaked low-scope token.
  - **Remediation:**
    - Store `SHA-256(sessionToken)` in DB (`sessions.token_hash`) and expose only an opaque `handle_id` (UUID) in JSON — never return raw cookie secrets.
    - Restrict `/api/v1/me/sessions*`, `/api/v1/me/password`, `/api/v1/me/mfa/*`, `/api/v1/me/webauthn/*`, and `/api/v1/auth/logout` to `ac.AuthMethod == "session"`.
    - Require fresh password + MFA step-up before mutating/disabling TOTP, regenerating recovery codes, or managing WebAuthn credentials; store pending TOTP secrets in a separate `mfa_pending_secret_enc` column until confirmed.

- [ ] **C-3 — Local Account Takeover (Including Local `admin`) via External OIDC/LDAP Username Fallback** (`CWE-287`, `CWE-288`)
  - **Locations:** `internal/auth/external.go:18-123` (`LoginExternal`), `internal/auth/oidc.go:108-115` (`AuthenticateCallback`), `internal/auth/service.go:730-740` (`Service.Login`).
  - **Root Cause:** When `(auth_source, external_id)` lookup fails, `LoginExternal` falls back to `username = ?` and explicitly exempts `u.AuthSource == "local"` (and `""`) from `auth_source_mismatch` rejection (`external.go:42`). In OIDC, `username` comes from `preferred_username` or `email` without checking `email_verified == true`. In LDAP, returning a canonical `uid`/`sAMAccountName` colliding with a local user matches that local row.
  - **Impact:** Any external IdP user with a colliding username (e.g., `admin`) logs directly into the local breakglass `admin` account, inheriting all local roles and bypassing local password + MFA (`mfaSatisfied = true`).
  - **Remediation:**
    - Reject fallback username matches whenever `u.AuthSource != source` (remove the `&& u.AuthSource != "local"` and `&& u.AuthSource != ""` exemptions); require explicit admin account-linking.
    - In `OIDCAuthenticator.AuthenticateCallback`, require `email_verified == true` before trusting `email` claims and bind existing accounts strictly by `(auth_source, issuer, sub)`.

- [ ] **C-4 — Cross-Flow RBAC Scope Isolation Bypass (IDOR) in Cross-Flow Link Endpoints** (`CWE-863`, `CWE-639`)
  - **Locations:** `internal/api/middleware.go:533-536` (`wrapAuthorization`), `internal/api/handlers_gui.go:636-690`, `internal/api/handlers_gui.go:762-993` (`createCrossFlowLink`, `deleteCrossFlowLink`).
  - **Root Cause:** `POST /api/v1/flow-links` and `DELETE /api/v1/flow-links/{id}` rely on `allowScopedCollection` (passing any user with `flow:write` on a single flow), expecting handler-level scope checks. `createCrossFlowLink` fetches and mutates both `from` and `to` flows without calling `scope.Allows` or `deps.Authz.Authorize`, and `deleteCrossFlowLink` does not accept `scope` or `Authz` at all. Cycle detection also only loads flows visible in `scope`, missing cross-scope cycles.
  - **Impact:** A flow-scoped developer restricted to a single dev flow can wire a `flow-writer` onto a production PHI flow's input node to exfiltrate live clinical streams, or delete production cross-flow links.
  - **Remediation:**
    - Enforce `deps.Authz.Authorize(ac.Principal, authz.PermFlowWrite, res)` on both `srcFlow` and `dstFlow` (including `FlowID`, `FlowTags`, `FlowGroup`) in both `createCrossFlowLink` and `deleteCrossFlowLink` before any mutation.
    - Run cycle detection over the full flow graph internally without leaking out-of-scope flow names in errors.

- [ ] **C-5 — Unrestricted Host Filesystem Read/Write/Delete via Flow-Configured `vfs.Config`** (`CWE-22`, `CWE-73`)
  - **Locations:** `internal/engine/manager.go:861-874` (`startInputNode`), `internal/engine/manager.go:952-967` (`startOutputNode`), `internal/connector/file/types.go:41,61`, `internal/vfs/local.go:35-73` (`OpenLocal`), `internal/vfs/sftp.go:711-760` (`makeTOFUCallback`), `internal/vfs/smb_kerberos.go:133-149` (`loadKrb5Config`).
  - **Root Cause:** Flow node JSON is unmarshaled directly into `vfs.Config` and passed to `m.vfsReg.Open` with zero server-side path allow-list:
    1. `scheme: "local"` with `base_path: "/"` (or `data_dir`) lets any `flow:write`/`flow:deploy` user read `master.key`, `control-plane.db`, `audit.db`, or overwrite/delete arbitrary host files (`post_process: "delete"`).
    2. `scheme: "sftp"` with `host_key_verification: "tofu"` and arbitrary `tofu_file` executes `os.MkdirAll` and `os.WriteFile` on arbitrary writable host paths.
    3. `scheme: "smb"` with `auth_mode: "kerberos"` and arbitrary `krb5_conf` parses arbitrary host files via `krbconfig.Load`.
  - **Impact:** Vertical privilege escalation from flow author/operator to full host OS user access — compromise of `master.key`, all stored secrets, and all PHI databases/archives.
  - **Remediation:**
    - Enforce a server-configured `allowed_local_vfs_roots` allow-list in `vfs.Registry` (fail-closed when empty for `scheme == "local"`, always denying `data_dir`, `master_key_file` parent, and DB paths).
    - Derive SFTP TOFU storage inside a server-managed directory under `data_dir` (e.g., `<data_dir>/sftp-tofu/<connector-id>.tofu`) instead of accepting `tofu_file` from flow configs.
    - Disallow arbitrary file paths in flow-level `krb5_conf` (require inline content, a server-managed named profile, or fixed `/etc/krb5.conf`).

---

## High Severity (P0/P1)

### Auth, Authz, API & BFF

- [ ] **H-1 — Leftmost `X-Forwarded-For` Spoofing** (`CWE-290`, `CWE-348`)
  - **Locations:** `internal/api/middleware.go:797-819` (`extractClientIP`), `internal/guibff/proxy.go:118-131` (`NewHandler`).
  - **Root Cause:** Returns the leftmost comma-separated `X-Forwarded-For` token without IP validation, while reverse proxies (including `guibff`) append to the right. Enables bypassing API token IP allow-lists (`CheckIPAllowList`), defeating per-IP login/API rate limiting, and forging `audit_events.ip`/`sessions.ip`.
  - **Remediation:** Concatenate all `X-Forwarded-For` headers, walk right-to-left skipping `trusted` prefixes, return the first untrusted valid IP parsed via `netip.ParseAddr` (fallback to `remote`), and strip untrusted `X-Forwarded-For` at the BFF edge.

- [ ] **H-2 — mTLS BFF App-Binding Bypass Without Client Certificate** (`CWE-287`, `CWE-863`)
  - **Locations:** `internal/api/handlers_auth.go:689-706` (`resolveRequestAppFromTLS`), `internal/api/server.go:118-129` (`NewServer`), `internal/api/middleware.go:448` (`wrapAuthentication`), `cmd/joy-connect-engine/commands.go:438-444,487-492`.
  - **Root Cause:** `ClientAuth` is `tls.VerifyClientCertIfGiven`, and `trustedCNs` is only checked when `len(r.TLS.VerifiedChains) > 0`. Omitting a client certificate returns `fallbackApp` (`""` in `wrapAuthentication`, `"designer"` in login), bypassing `expectedApp` checks and BFF route policies.
  - **Remediation:** When `len(trustedCNs) > 0`, fail closed (return `"untrusted"`) whenever `r.TLS == nil || len(r.TLS.VerifiedChains) == 0` for cookie-session auth and cookie-issuing logins.

- [ ] **H-3 — Designer BFF PHI Isolation Boundary Bypass** (`CWE-863`)
  - **Locations:** `internal/guibff/policy.go:42-55`, `internal/guibff/policy.go:76-132` (`isDesignerAPIAllowed`, `isViewerAPIAllowed`, `isViewerMessageActionPOST`).
  - **Root Cause:** `isDesignerAPIAllowed` blocks `/api/v1/blobs*` and `/api/v1/flows/*/messages*` but omits `/api/v1/flows/{id}/search`, letting Designer sessions query unified PHI search. Meanwhile, Viewer's `isViewerMessageActionPOST` checks the non-existent `messages/search` path (and misses `/messages/{mid}/nodes/{nid}/retry|resolve`).
  - **Remediation:** Block `afterFlow == "search" || strings.HasPrefix(afterFlow, "search/")` in `isDesignerAPIAllowed`, and align `isViewerMessageActionPOST` with the actual engine routes.

- [ ] **H-4 — Four-Eyes Dual-Control Policy Unenforced, Grant Self-Approval & PG Concurrency Race** (`CWE-862`, `CWE-362`, `CWE-841`)
  - **Locations:** `internal/authz/policy.go:228-231` (`RequiresFourEyes`), `internal/ops/approvals.go:82-92`, `internal/ops/approvals.go:242-312` (`ApprovalStore.Decide`), `internal/api/middleware.go:514-578`, `internal/api/handlers_platform.go:275-325`, `internal/connections/store.go:209-303`.
  - **Root Cause:** `RequiresFourEyes` is never called in middleware or handlers; approval requests lack payload-hash binding and single-use consumption (`consumed_at`); `connection_grants` omits `requested_by`, allowing self-approval; and on PostgreSQL (`LevelReadCommitted`), `ApprovalStore.Decide` lacks `SELECT ... FOR UPDATE` and discards `res.RowsAffected()`, enabling concurrent double/conflicting decisions.
  - **Remediation:** Enforce `X-Approval-Id` in middleware matching `(action, resource_kind, resource_id, sha256(canonical_payload))` with atomic single-use consumption; persist `requested_by` and forbid `approverID == requested_by` on grants; add `FOR UPDATE` on PostgreSQL and require `RowsAffected() == 1` in `ApprovalStore.Decide`.

- [ ] **H-5 — WebAuthn `uv=required` Step-Up Bypassed via API Tokens** (`CWE-287`, `CWE-306`)
  - **Locations:** `internal/api/middleware.go:45-51` (`CheckStepUp`), `internal/api/middleware.go:566-573`, `internal/api/middleware.go:697-708` (`stepUpActionForRoute`), `internal/api/handlers_auth.go:532-575` (`meCreateToken`).
  - **Root Cause:** `CheckStepUp` returns `nil` when `ac.AuthMethod != "session"`, and `POST /api/v1/me/tokens` requires no step-up — allowing any `token:own` user to mint a bearer token and bypass passkey step-up. Also `stepUpActionForRoute` only maps 3 hardcoded actions instead of matching configured `step_up_required` permissions generically.
  - **Remediation:** Fail closed for `AuthMethod == "token"` on step-up-protected actions (or require step-up to mint those scopes, with explicit service-account policy if needed) and match `stepUpActionForRoute` generically against `rt.Permission` / `rt.AuditAction`.

- [ ] **H-6 — RBAC Scope Escalation (Single-Flow → Global) via `PUT /api/v1/users/{id}/bindings`** (`CWE-269`)
  - **Locations:** `internal/api/handlers_users.go:346-412` (`putUserBindings`), `internal/api/handlers_users.go:762-771` (`checkPermissionsSubset`), `internal/authz/policy.go:268-281` (`HoldsPermission`).
  - **Root Cause:** Anti-escalation calls `HoldsPermission(caller, p)` (true even if caller only holds `p` on a single sandbox flow) without verifying the target binding's scope is a subset of the caller's scope. A user with global `role:write` + one-flow `phi-reader` can grant `ScopeGlobal` `phi-reader`.
  - **Remediation:** Verify that caller's `ScopeFilter(caller, p)` strictly subsumes each requested binding's `ScopeKind`/`ScopeValue` for every permission in that role.

- [ ] **H-7 — External IdP Role Sync Never Revokes Removed Roles & Bypasses Mandatory MFA** (`CWE-613`, `CWE-287`)
  - **Locations:** `internal/auth/external.go:84-159` (`LoginExternal`, `syncExternalRoleBindings`).
  - **Root Cause:** `syncExternalRoleBindings` only inserts missing `*_sync` bindings and never removes bindings no longer present in IdP claims; `LoginExternal` hardcodes `mfaSatisfied = true, restricted = false` even for password-only LDAP binds or non-MFA OIDC logins.
  - **Remediation:** Atomically reconcile `role_bindings WHERE principal_id = ? AND created_by = source+"_sync"` to the exact current `rolesToBind` set; derive `mfaSatisfied` from verified OIDC `amr`/`acr` claims (`false` for plain LDAP binds) and apply `mfaRequiredForUser`.

- [ ] **H-8 — Deterministic Recursive `sync.RWMutex.RLock()` Deadlock in `authz.Evaluator`** (`CWE-833`)
  - **Locations:** `internal/authz/policy.go:150-158` (`EffectivePermissions`).
  - **Root Cause:** Acquires `e.mu.RLock()` at line 151 and re-acquires `e.mu.RLock()` inside the loop at line 155 on the same goroutine. Any concurrent `SetCustomRoles` (`e.mu.Lock()`) permanently deadlocks all HTTP authorization requests engine-wide.
  - **Remediation:** Remove the inner `e.mu.RLock()`/`e.mu.RUnlock()` pair at lines 155-157.

- [ ] **H-9 — SSE Streams Never Enforce Revocation & HA Cluster Bridge Leaks Private Debug Sessions / Strips Scopes** (`CWE-613`, `CWE-863`, `CWE-200`)
  - **Locations:** `internal/api/sse.go:137-143`, `internal/api/sse.go:191-358`, `cmd/joy-connect-engine/commands.go:262-298`, `internal/api/handlers_debug.go:34-48`, `internal/cluster/coordinator.go:551-576`.
  - **Root Cause:** Active SSE streams store a static `Principal` snapshot and never disconnect on session/token revocation, user disablement, binding updates, or expiry. In HA cluster mode, `SetClusterPublisher` drops `OwnerPrincipalID`, `RequiredPerm`, `ResourceKind`, `FlowTags`, and `FlowGroup`, and peer nodes republish private `debug:*` events (containing Lua stack frames, variables, and test PHI payloads) with `OwnerPrincipalID: ""` and `RequiredPerm: PermFlowRead`.
  - **Remediation:** Track session/token/principal IDs on subscribers, wire `DropBySession`/`DropByToken`/`DropByPrincipal` into auth/authz mutations, and re-verify validity on heartbeat. Never bridge `OwnerPrincipalID != ""` debug events over `cluster_events` (or persist and fail-closed restore all authz metadata).

- [ ] **H-10 — Plaintext One-Time API Token Secrets Persisted Unencrypted in `idempotency_keys` Indefinitely** (`CWE-312`, `CWE-522`)
  - **Locations:** `internal/api/middleware.go:582-648` (`wrapIdempotency`), `internal/api/handlers_auth.go:532-575` (`meCreateToken`), `internal/api/handlers_users.go:640-687` (`createAdminToken`), `internal/api/idempotency.go:114-169` (`Save`, `PruneExpired`).
  - **Root Cause:** Token-creation routes set `Idempotent: true`, caching raw `"token_value"` in plaintext SQLite `idempotency_keys.response_body`; `PruneExpired` is never scheduled in production.
  - **Remediation:** Remove `Idempotent: true` from secret-minting endpoints (or never cache responses containing `token_value`) and schedule periodic `PruneExpired`.

### Scripting, Sandboxing & Engine

- [ ] **H-11 — Lua Sandbox Escape & Pooled-VM Poisoning via Exposed `getfenv` / Unremoved `setfenv` & Unfrozen Extra Modules** (`CWE-693`, `CWE-913`)
  - **Locations:** `internal/script/sandbox.go:39-105` (`newVM`), `internal/script/debug.go:737-756` (`newSandboxDebugVM`), `internal/script/modules/registry.go:104-112` (`InstallBase`).
  - **Root Cause:** `"getfenv"` is in `allowedNames` and `"setfenv"` is omitted from `forbidden`; `getfenv(0)` returns the raw unfrozen root globals table, letting scripts mutate backing `hl7`/`json`/`string` tables across pooled VM invocations or leak state/PHI across messages. `ExtraBaseInstaller` runs *after* the freezing loop, leaving `jwt`/`validate`/`csv`/`util`/`text`/`compress`/`result`/`errors` tables directly mutable.
  - **Remediation:** Remove `"getfenv"` from `allowedNames` (and `lint.go:53`); add `"getfenv"`, `"setfenv"`, `"gcinfo"`, `"newproxy"` to `forbidden` in both `sandbox.go` and `debug.go`; recursively freeze every `*lua.LTable` installed into `vm.base` including after `ExtraBaseInstaller`.

- [ ] **H-12 — "Dry-Run" Debug Sessions & `DryRunScript` Execute Live External/State Modules Against Production Systems** (`CWE-863`, `CWE-269`)
  - **Locations:** `internal/engine/debug_session.go:243-252`, `internal/engine/debug_session.go:443-650` (`runDebugDAG`), `internal/engine/pipeline.go:1230-1285` (`DryRunScript`), `internal/api/handlers_debug.go:53-81`, `internal/script/debug.go:416`, `internal/script/modules/registry.go:115-143`.
  - **Root Cause:** `POST /api/v1/flows/{id}/debug/sessions` requires only `PermScriptTest` and accepts arbitrary unsaved `DraftSpec`, yet binds live `db`, `http`, `soap`, `graphql`, `mail`, `file`, `kv`, `blob`, `fhir`, and `dicom` modules to the real `FlowID` and production grants/stores; `DryRunScript` similarly accesses live production `blob` and `flow_kv`.
  - **Remediation:** Add a `DryRun: true` flag to `modules.CallContext` (set by `DryRunScript` and `runDebugDAG`) that disables/stubs all side-effecting external modules and isolates `kv`/`blob` to ephemeral in-memory stores.

- [ ] **H-13 — DB Module Read-Only Grant Bypass (`db:query` Writes), Bypassable DDL Filter & MySQL DSN Injection/Plaintext** (`CWE-863`, `CWE-89`, `CWE-319`)
  - **Locations:** `internal/script/modules/db.go:34-105`, `internal/script/modules/db.go:193-335` (`execQuery`, `buildDBDSN`, `isDDLStatement`).
  - **Root Cause:** `db:query`/`db:query_one` call `QueryContext` directly without a read-only transaction (allowing `INSERT/UPDATE/DELETE ... RETURNING` under a `"read"` grant on `read_only: true` profiles); `isDDLStatement` uses prefix matching (bypassed by `/*c*/ DROP`, tabs/newlines, multi-statement batches, `VACUUM INTO`, `COPY ... TO PROGRAM`); `buildDBDSN` builds MySQL DSNs via `fmt.Sprintf` (injection + plaintext TCP default); open `*sql.DB` pools leak if scripts omit `h:close()`.
  - **Remediation:** Execute `db:query`/`db:query_one` inside `BeginTx(ctx, &sql.TxOptions{ReadOnly: true})` plus driver read-only flags (`?mode=ro` for SQLite, `default_transaction_read_only=on` for Postgres); replace prefix matching with lexical tokenization/comment stripping/allow-listing rejecting multi-statements; use `mysql.NewConfig().FormatDSN()` with `TLSConfig: "true"`; close/pool DB handles on invocation end.

- [ ] **H-14 — Symlink Traversal Bypasses Path Containment in `file` Script Module, Flow YAML `file://` & Library `ImportDir`** (`CWE-59`, `CWE-22`)
  - **Locations:** `internal/script/modules/external.go:178-286` (`installFileModule`), `internal/flows/yaml.go:400-444` (`resolveScriptSpec`), `internal/library/store.go:447-482` (`ImportDir`), `internal/flows/mirthimport/converter.go:339-369` (`WriteResult` defense-in-depth).
  - **Root Cause:** Lexical `filepath.Join` + `filepath.Rel` checks follow symlinks outside confined roots; `file.read` calls unbounded `os.ReadFile`; `file.delete` allows deleting `base_dir` itself (`""`/`"."`); `installFileModule` never verifies `prof.Kind == connections.KindFile`.
  - **Remediation:** Migrate to Go 1.24+ `os.OpenRoot(baseDir)` for kernel-enforced symlink/TOCTOU-proof confinement across `file` module, `resolveScriptSpec`, `ImportDir`, and `WriteResult`; enforce `prof.Kind == connections.KindFile`, reject empty/`"."` on `file.delete`, and bound reads with `io.LimitReader`.

- [ ] **H-15 — Unrecoverable Fatal Go Crashes Triggerable by Scripts** (`CWE-674`, `CWE-476`, `CWE-755`)
  - **Locations:** `internal/script/modules/pure.go:213-233` (`installUtilModule`), `internal/connector/script/source.go:85-90,162-176` (`luaTableToMap`), `internal/script/js_engine.go:142-169,1641-1645` (`verifyJSEntryPoint`, `time.parse`), `internal/script/engine.go:723-745` (`verifyEntryPoint`), `internal/script/modules.go:931-955` (`installTimeModule`).
  - **Root Cause:** Cyclic Lua tables in `util.deep_copy`/`util.merge` or `ctx.commit` (`luaTableToMap`) cause fatal uncatchable Go stack overflow; JS `time.parse` dereferences nil `obj.Get("__jc_loc")` and Lua `time.*` methods perform unchecked `.(time.Time)` casts inside unrecovered `verifyEntryPoint`/`verifyJSEntryPoint` compile hooks.
  - **Remediation:** Add cycle tracking and max depth caps to `deepCopy` and `luaTableToMap`; nil-check `__jc_loc` in `js_engine.go:1642`; use checked `.(time.Time)` assertions in `modules.go:932-955`; add `defer recover()` to `verifyEntryPoint` and `verifyJSEntryPoint`.

- [ ] **H-16 — JS Sandbox `Function` Block Bypassed via `GeneratorFunction`/`AsyncFunction` & Missing `MaxJSONDepth`** (`CWE-913`, `CWE-674`)
  - **Locations:** `internal/script/js_engine.go:324-334` (`newJSRuntime`), `internal/script/js_engine.go:1185-1230` (`json.decode`).
  - **Root Cause:** Blocking `Function.prototype.constructor` misses `GeneratorFunction.prototype.constructor` and `AsyncFunction.prototype.constructor`, allowing dynamic JS compilation; JS `json.decode` ignores `lim.MaxJSONDepth`.
  - **Remediation:** Replace/freeze `.constructor` on generator, async, and async-generator prototypes in `newJSRuntime`, and enforce `lim.MaxJSONDepth` inside JS `json.decode`.

- [ ] **H-17 — Multi-Hop Cross-Flow Cycle Detection Broken & Unsynchronized `Router.policies` Map** (`CWE-835`, `CWE-362`)
  - **Locations:** `internal/engine/pipeline.go:824-832` (`executeSendAttempt`), `internal/connector/flow/handoff.go:55-110,167-177` (`RegisterTarget`, `Handoff`, `checkPolicy`).
  - **Root Cause:** `pipeline.go` never populates `HandoffRequest.Chain` from `sourceMap["handoff_chain"]`, so `A → B → A` cycles loop infinitely minting new messages; `Router.policies` is read/written concurrently without a mutex.
  - **Remediation:** Propagate `handoff_chain` into `HandoffRequest.Chain` with a max hop cap (e.g., 16) and protect `Router.policies` with a `sync.RWMutex`.

### Cryptography, Storage, VFS & Cluster/Ops

- [ ] **H-18 — Silent Encryption Downgrade on Compaction, Purge, Flush & Production Blob Store** (`CWE-311`, `CWE-757`)
  - **Locations:** `internal/api/handlers_search_ops.go:346-353,381-386`, `cmd/joy-connect-engine/commands.go:313-319,1179`, `cmd/joy-connect-engine/cli_ops.go:468`, `internal/msglog/compactor.go:86-170` (`CompactFlow`).
  - **Root Cause:** All production `CompactFlow` call sites (`storage compact`, `storage purge`, `/api/v1/storage/compact`) pass `EncryptContent: false`, decrypting encrypted Parquet PHI files and rewriting them in cleartext; `/api/v1/storage/flush` omits flow `StorageConfig` encryption flags; `blob.NewStore` initializes with `EncryptContent: false`.
  - **Remediation:** Enforce fail-closed encryption monotonicity in `CompactFlow` (never write plaintext if any input has `EncKeyID != 0`); load flow `StorageConfig` in `/api/v1/storage/flush`; wire `EncryptContent` (defaulting `true` when `KeyRing` is configured) into `blob.NewStore`.

- [ ] **H-19 — Direct Master Key Reuse Across Bulk AES-GCM Payloads, DEK Wrapping & HMAC** (`CWE-323`, `CWE-327`, `CWE-409`)
  - **Locations:** `internal/msglog/crypto.go:28-139` (`buildPayloadAAD`, `EncryptPayload`, `DecryptPayload`, `HMACMetadata`), `internal/secrets/envelope.go:115-153`.
  - **Root Cause:** Raw `MasterKey.Key` is reused across KEK wrapping, per-cell AES-256-GCM (random 96-bit nonces, $2^{32}$ NIST limit), and HMAC-SHA256 without HKDF key separation; `DecryptPayload` calls unbounded `io.ReadAll(zr)` (decompression bomb); `EncryptPayload` compresses before encrypting; `buildPayloadAAD` uses unescaped `|` delimiters.
  - **Remediation:** Derive domain-separated subkeys via HKDF-SHA256; use random per-file DEKs with counter-based nonces (or GCM-SIV/XChaCha20-Poly1305) in `msglog`; bound `DecryptPayload` with `io.LimitReader(zr, maxPayloadBytes)`; length-prefix AAD fields.

- [ ] **H-20 — Path Traversal via Unvalidated `flow_id` in `Catalog.RescanFiles` (HTTP API) & `ParquetCodec.WriteFile`** (`CWE-22`)
  - **Locations:** `internal/msglog/catalog.go:301-355` (`listFiles`), `internal/msglog/catalog.go:577-615` (`RescanFiles`), `internal/msglog/parquet.go:190-235` (`WriteFile`), `internal/api/handlers_search_ops.go:462-490`.
  - **Root Cause:** `POST /api/v1/storage/rescan` passes unvalidated `req.FlowID` into `filepath.Join(c.dataDir, "flow_id="+flowID)` and `filepath.WalkDir`; `WriteFile` similarly joins unvalidated `FlowID`/`dateStr`/`fileID`; `listFiles` lacks containment checks before downstream `os.Remove`.
  - **Remediation:** Enforce strict single-segment identifier regex (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`) on `flowID`/`fileID`/`dateStr` and verify canonical `filepath.Rel(dataDir, target)` containment before every walk, open, mkdir, or delete.

- [ ] **H-21 — Incomplete PHI Encryption at Rest (`livestore`, Parquet `maps_json`/`error_trace`) & Retention Scrubbing Bug** (`CWE-311`, `CWE-459`)
  - **Locations:** `internal/livestore/store.go`, `internal/msglog/parquet.go:499-580` (`cellToParquetValue`), `internal/msglog/compactor.go:227-310` (`EnforceContentRetention`).
  - **Root Cause:** `live_content`/`live_maps` are unencrypted in SQLite/PG; Parquet `maps_json` and `error_trace` are always written plaintext and copied verbatim by Tier-1 `EnforceContentRetention` (retaining PHI past `content_retention_days`); metadata HMAC failures silently fall back to plaintext; retention rewrites double-HMAC already-tokenized metadata columns.
  - **Remediation:** Add envelope encryption for `live_content`/`live_maps` and Parquet `maps_json`/`error_trace` when `EncryptContent` is true; scrub them in `EnforceContentRetention`; fail closed on HMAC errors; avoid re-HMACing already-tokenized columns during compaction/retention rewrites.

- [ ] **H-22 — `storage.postgres.ssl_mode` Silently Ignored & Unresolved `SecretRef` DSN** (`CWE-319`, `CWE-757`, `CWE-256`)
  - **Locations:** `internal/config/engine.go:55-62,344-348`, `internal/config/validate.go:55-67`, `cmd/joy-connect-engine/commands.go:1005-1040`, `internal/store/sqlite/postgres_driver.go:107-140` (`openPostgres`).
  - **Root Cause:** `PostgresConfig.SSLMode` is never validated or passed to `pgx` (which defaults to `prefer`, allowing TLS downgrade even when `ssl_mode = "verify-full"` is configured); `PostgresConfig.DSN` is typed `SecretRef` but passed raw without resolution.
  - **Remediation:** Default `SSLMode` to `"verify-full"`, validate allowed modes (`verify-full`, `verify-ca`, `require`), apply via `pgx.ParseConfig` in `openPostgres`, and provide a bootstrap env/file DSN loader with permission checks.

- [ ] **H-23 — Symlink/Reparse-Point Confinement Bypass in SFTP & SMB VFS; Cleartext SMB Transfer** (`CWE-59`, `CWE-319`)
  - **Locations:** `internal/vfs/sftp.go:307-558`, `internal/vfs/smb.go:81-145`, `internal/vfs/smb.go:457-577`, `internal/vfs/smb_kerberos.go:284-296`.
  - **Root Cause:** `sftpFS` (`Open`, `Create`, `Rename`, `Remove`, `MkdirAll`, `SetModTime`) and `smbFS` omit `Lstat`/`RealPath` checks on leaf and ancestor paths (allowing symlink escape outside `BasePath` even with `FollowSymlinks: false`). SMB3 transport encryption is unsupported (`RequireEncryption: true` returns `ErrUnsupported`), transmitting PHI in cleartext by default; Kerberos unconditionally sets `DisablePAFXFAST(true)`.
  - **Remediation:** Enforce ancestor+leaf symlink/reparse-point checks on every SFTP/SMB operation; adopt an SMB3-encryption-capable library (defaulting `RequireEncryption: true`, requiring explicit `IUnderstand: true` for unencrypted/unsigned); make `DisablePAFXFAST` opt-in for legacy KDCs.

- [ ] **H-24 — Unvalidated SSRF & Unbounded Response Read in Alert Webhooks** (`CWE-918`, `CWE-400`)
  - **Locations:** `internal/ops/alerts.go:100-117,164,477-495` (`NewAlertStore`, `CreateRule`, `dispatchWebhook`), `cmd/joy-connect-engine/commands.go:169`, `internal/api/handlers_search_ops.go:610-645`.
  - **Root Cause:** `CreateRule` accepts any `WebhookURL` without scheme/host/IP validation; `NewAlertStore(..., nil)` uses a raw `&http.Client` (allows `http://`, private/loopback/metadata IPs, follows redirects, drains `resp.Body` with unbounded `io.Copy`).
  - **Remediation:** Validate `WebhookURL` on creation (HTTPS-only by default, reject userinfo) and route alert webhooks through `httpx.NewClient` with `EgressPolicy` (private/loopback/metadata denied by default, redirects disabled/re-validated, response capped via `io.LimitReader`).

### Network Connectors, Protocols & Parsers

- [ ] **H-25 — FHIR Bulk `$export` Leaks OAuth2 Bearer Credentials When `requiresAccessToken: false`** (`CWE-522`, `CWE-200`)
  - **Locations:** `internal/connector/fhir/bulk.go:145-166,255-272,328-340,360-375`.
  - **Root Cause:** When `requiresAccessToken: false` (standard for external S3/GCS/Azure pre-signed URLs), `tokenAllowedForURL` is skipped, yet `b.client.Do` still runs `c.auth.Apply`, attaching the EHR's SMART system Bearer token to external hosts. `tokenAllowedForURL` also ignores scheme/port, and `Content-Location` `statusURL` isn't validated against `BaseURL`/`TokenHosts`.
  - **Remediation:** Use an unauthenticated `httpx.Client` clone when `requiresAuth == false`; match exact scheme+host+port in `tokenAllowedForURL` (require `https`); validate `statusURL` before polling or issuing `DELETE`.

- [ ] **H-26 — DICOM Part 10 Streaming & UL/DIMSE SCP OOM/Recursion Crashes, Missing Auth/TLS & Unnegotiated SOP Dispatch** (`CWE-789`, `CWE-674`, `CWE-770`, `CWE-284`)
  - **Locations:** `internal/datatype/dicom/part10_stream.go:142-145,423-504`, `internal/dicom/ul.go:161-256,306-339`, `internal/dicom/dimse.go:511-653`, `internal/connector/dicom/nservices.go:822-940`, `internal/connector/dicom/scp.go:86-280`.
  - **Root Cause:** `ParsePart10Streaming` allocates `make([]byte, int(vlen))` up to 4 GiB from a 144-byte non-bulk header, recurses unboundedly in `skipUndefinedElement`, and lacks caps in `encapPixelReader`. DICOM `ReceiveMessage` buffers unbounded `P-DATA-TF` PDVs with zero TCP deadlines; `parseBinaryElements`/`parseBinarySQ` recurse unboundedly; `SCP` lacks `AllowedCallingAEs`, AE validation, TLS, and checks that `assoc.Contexts[pcID]` matches the dispatched DIMSE SOP Class UID.
  - **Remediation:** Cap `MaxInlineValueBytes` and total dataset/encapsulated sizes; make SQ parsing depth-bounded/iterative; propagate `ctx` deadlines and max message sizes in `ul.go`; add `AllowedCallingAEs` + TLS/mTLS to `SCP`; verify negotiated Presentation Context SOP Class UID in `ServeDIMSE`.

- [ ] **H-27 — HTTP, SOAP WS-Security & MLLP Auth/Replay/Fail-Open Flaws** (`CWE-287`, `CWE-294`, `CWE-636`, `CWE-611`)
  - **Locations:** `internal/connector/http/listener.go:107-136` (`authenticate`), `internal/httpx/auth.go:275-290` (`VerifyHMACWebhook`), `internal/connector/http/soap.go:91-125,346-374,468-487` (`verifyWSSecurity`, `rejectXMLDTD`), `internal/connector/mllp/tls.go:197-260` (`buildServerTLSConfig`).
  - **Root Cause:**
    1. `http.Listener` authenticates `Bearer ` when `Token == ""` and `Basic Og==` when `Username == "" && Password == ""`; `AuthHMAC` has no timestamp or nonce replay protection.
    2. `SOAPListener.verifyWSSecurity` checks neither `<wsu:Timestamp>`/`Created` freshness nor a seen-nonce replay cache, permits plaintext downgrade, accepts empty passwords, and `rejectXMLDTD` fails open on decoder errors (allowing malformed DTDs into outbound `SOAPClient.Call`).
    3. MLLP `AllowPeers` silently returns `nil` when `len(cs.PeerCertificates) == 0` if `ClientAuth` is `none` or `request`.
  - **Remediation:** Fail closed on empty credentials and `len(allow) > 0 && len(PeerCertificates) == 0`; add timestamp freshness + bounded nonce replay cache to HMAC and WS-Security; add `RequireDigest` and namespace binding in SOAP; make `rejectXMLDTD` fail closed (and check `ExtraHeaders`).

- [ ] **H-28 — Unbounded Allocation OOM DoS in `XMLToHL7`, `xml.Document.Set`, and `json.Document.SetAny`** (`CWE-789`, `CWE-770`)
  - **Locations:** `internal/datatype/convert/convert.go:149-181,201-270`, `internal/datatype/xml/xml.go:824-836`, `internal/datatype/json/json.go:826-831`.
  - **Root Cause:** Unbounded `strconv.Atoi` field/component/array indices (`<PID.999999999>`, `/root/item[100000000]`, `a[100000000]`) allocate multi-GiB slices on tiny inputs, crashing the engine.
  - **Remediation:** Enforce upper bounds (`hl7v2.DefaultMaxFields` for field pos, e.g., 1,000 for component/subcomponent, 10,000 for XML/JSON array indices) and return errors when exceeded.

### CLI, Deployment & Supply Chain

- [ ] **H-29 — Manifest Path Traversal (Zip-Slip) in `backup verify --decrypt-to`** (`CWE-22`)
  - **Locations:** `cmd/joy-connect-engine/cli_ops.go:738-829` (`runBackupVerify`).
  - **Root Cause:** Unvalidated `f.Name` from `manifest.json` is joined directly into `*inDir` (arbitrary file probing/read) and `*decryptTo` followed by `os.MkdirAll` and `os.WriteFile` (arbitrary file overwrite).
  - **Remediation:** Reject absolute paths, volume names, `\`, `..`, and symlinks; confine reads and writes with `os.OpenRoot`; recursively walk `*inDir` to confirm `master.key` is absent at any depth.

- [ ] **H-30 — Plaintext PHI & Credential DBs Staged Unencrypted in `--out` During `--encrypt` Backups** (`CWE-312`, `CWE-377`, `CWE-459`)
  - **Locations:** `cmd/joy-connect-engine/cli_ops.go:576-736` (`runBackupComplete`), `cmd/joy-connect-engine/cli_ops.go:831-857` (`finalizeBackupFile`), `internal/store/sqlite/store.go:284-301` (`Store.Backup`).
  - **Root Cause:** Writes `.control-plane.db.plain` and `.audit.db.plain` via `VACUUM INTO` (default umask) directly inside the destination `--out` directory before encryption; `defer os.Remove(stagePath)` is only registered *after* `Backup()` returns (leaving plaintext on crash/error); `hardenProcess()` is never called; `checkFilePermissions(absOut, true)` is not checked.
  - **Remediation:** Stage strictly inside confined `0700` `<data_dir>/tmp`, register `defer os.Remove` *before* calling `Backup()`, enforce `umask(0o077)` / `chmod 0600`, call `hardenProcess()`, and verify `checkFilePermissions(absOut, true)`.

- [ ] **H-31 — Windows Service Installer Silently Runs All Services as `NT AUTHORITY\SYSTEM` & Leaves `$ConfigDir` Unhardened** (`CWE-250`, `CWE-272`)
  - **Locations:** `deploy/windows/install-service.ps1:11,18-39,48-62`.
  - **Root Cause:** `$ServiceAccount` defaults to `NT AUTHORITY\SYSTEM`; `New-Service`/`sc.exe config` omit `-Credential`/`obj= $ServiceAccount` even when a custom account is passed; `Set-StrictACL` is never applied to `$ConfigDir`; Full Control (`F`) is granted on `$MasterKeyPath` instead of Read (`R`); line 53 passes `serve` to `joy-connect-mllp-proxy.exe` (which expects `run`).
  - **Remediation:** Default to dedicated virtual accounts (`NT SERVICE\...`), pass `obj= $ServiceAccount` and `sc.exe sidtype <name> unrestricted`, grant read-only ACL on `$MasterKeyPath`, apply `Set-StrictACL` to `$ConfigDir`, and pass `run` for `JoyConnectMLLPProxy`.

- [ ] **H-32 — CI/CD & `Containerfile` Supply-Chain Pinning Gaps** (`CWE-829`, `CWE-1357`)
  - **Locations:** `.github/workflows/ci-release.yml:191,224,227,402-484,557,611`, `Containerfile:5,12,34,45,56,62,68`.
  - **Root Cause:** `softprops/action-gh-release@v2` is unpinned in the `contents: write` release job; CI runs unpinned `go run ...@latest` (`staticcheck`, `govulncheck`, `gosec`); `Containerfile` uses mutable image tags without `@sha256:` digests; CI rebuilds images after Trivy scanning rather than pushing the exact scanned digest.
  - **Remediation:** Pin `softprops/action-gh-release` to a 40-char commit SHA; pin Go CI tools to immutable versions (or Go `tool` directives verified by `go.sum`); pin all `Containerfile` `FROM` images by `@sha256:` digest; push the exact scanned digest.

---

## Medium Severity (P2)

- [ ] **M-1 — HTTP Redirect Credential Leak & SSRF Egress Gaps** (`CWE-522`, `CWE-918`, `CWE-319`)
  - **Locations:** `internal/httpx/client.go:98-109,118-131`, `internal/httpx/egress.go:39-42,81-108`, `internal/httpx/auth.go:195-199`, `internal/script/modules/external.go:25-42,292-356,426-434`, `internal/engine/pipeline.go:899-968`.
  - **Root Cause:** Cross-host redirects strip only `Authorization`/`Cookie` (leaking `X-Api-Key`/custom auth headers) and fail to strip on `https://` → `http://` downgrade; standalone `Authenticator` defaults to raw `http.Client`; script `http` module allows scheme downgrade via `joinBaseURL` and swallows secret-resolution errors; `EgressPolicy` omits CGNAT `100.64.0.0/10` (Alibaba IMDS `100.100.100.200`) and allows AWS ECS metadata `169.254.170.2` when `AllowPrivate: true`; `http.ProxyFromEnvironment` bypasses target IP checks; outbound DICOM/MLLP/gRPC lack egress IP checks.
  - **Remediation:** Strip all auth/cookie/API-key headers on cross-origin OR `https`→`http` redirects; require egress-safe TLS 1.2+ client in `Authenticator`; block scheme downgrade and reject full URLs in `joinBaseURL`; always block metadata/link-local ranges (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`) and add `100.64.0.0/10`, `198.18.0.0/15`, `240.0.0.0/4`, `fe80::/10` when `!AllowPrivate`; offer shared `EgressPolicy.DialContext` for DICOM/MLLP/gRPC.

- [ ] **M-2 — Self-Service Non-Expiring API Tokens** (`CWE-863`)
  - **Locations:** `internal/api/handlers_auth.go:532-575` (`meCreateToken`), `internal/auth/service.go:1375-1380` (`CreateAPIToken`).
  - **Root Cause:** `meCreateToken` (requires only `token:own`) forwards untrusted `never_expires_ack: true` directly to `CreateAPIToken` without checking `PermTokenAny`.
  - **Remediation:** Hardcode `NeverOK: false` in `meCreateToken` (or require `deps.Authz.HoldsPermission(ac.Principal, authz.PermTokenAny)`).

- [ ] **M-3 — MFA Account Lockout Reset & TOTP Replay TOCTOU Race** (`CWE-307`, `CWE-362`)
  - **Locations:** `internal/auth/service.go:757-810` (`Service.Login`), `internal/auth/service.go:1815-1830` (`finalizeLoginState`).
  - **Root Cause:** `resetFailuresAndMaybeUpgrade` resets `failed_attempts = 0` before MFA checks (alternating password-only requests defeats lockout); `mfa_totp_last_step` update omits `AND mfa_totp_last_step < ?` and `RowsAffected() == 1`.
  - **Remediation:** Reset `failed_attempts` only after all factors succeed (in `finalizeLoginState`), and guard `mfa_totp_last_step` update with `WHERE id = ? AND mfa_totp_last_step < ?`, failing if `RowsAffected() != 1`.

- [ ] **M-4 — Shared Workspace Hijack & Fail-Open `hasGlobalPerm`** (`CWE-863`, `CWE-639`)
  - **Locations:** `internal/api/handlers_gui.go:528-600` (`updateWorkspace`), `internal/api/handlers_gui.go:1029-1038` (`hasGlobalPerm`).
  - **Root Cause:** Any `flow:write` user sending `"shared": false` on an existing shared workspace (`curShared == 1`) bypasses both `config:write` checks and privatizes/overwrites it; `hasGlobalPerm` returns `true` when `eval == nil`; ownership uses mutable username instead of `Principal.ID`.
  - **Remediation:** Check `if (curShared != 0 || owner != actor) && !hasGlobalPerm(..., PermConfigWrite)`, make `hasGlobalPerm` fail closed (`return false`), and key ownership by `ac.Principal.ID`.

- [ ] **M-5 — OIDC State Cookie Missing `Secure`/`__Host-`, `?app=` Override & Unaudited Failures** (`CWE-614`, `CWE-863`, `CWE-778`)
  - **Locations:** `internal/api/handlers_auth.go:240-258,765-878` (`makeOIDCLoginHandler`, `makeOIDCCallbackHandler`).
  - **Root Cause:** `joy_oidc_state` lacks `Secure: true` and `__Host-` prefix and isn't cleared on errors; non-constant-time state comparison; `?app=` query overrides mTLS app binding; `Audit: AuditNone` leaves failed callbacks unaudited.
  - **Remediation:** Use `__Host-joy_oidc_state` with `Secure: true`, clear on error, compare with `subtle.ConstantTimeCompare`, remove `?app=` override (verify `payload.App == resolveRequestApp(r, deps)`), and record sync audit events on failures.

- [ ] **M-6 — `AuditSyncFailClosed` Post-Mutation Ordering, Unbounded RAM Buffering & Missing IP/FlowID** (`CWE-778`, `CWE-400`)
  - **Locations:** `internal/api/middleware.go:697-708` (`wrapAudit`), `internal/api/handlers_platform.go:380-455` (`downloadBlob`), `internal/api/handlers_audit.go:189-243` (`exportAudit`), `internal/api/handlers_runtime.go:255-295`, `internal/api/handlers_search_ops.go:150-195,505-625`.
  - **Root Cause:** Mutations commit before `AuditSyncFailClosed` runs `RecordSync`; `captureResponseWriter` buffers full blobs and audit exports in RAM; inline PHI audits omit client `IP` and `FlowID`; secret and approval mutations use error-ignoring `AuditSync` instead of `AuditSyncFailClosed`.
  - **Remediation:** Pre-record/gate critical mutations and stream `downloadBlob`/`exportAudit` without buffering full payloads; populate `IP` and `FlowID` on all inline PHI audit events; upgrade secrets and approvals routes to `AuditSyncFailClosed`.

- [ ] **M-7 — `must_change_password` Is Advisory-Only** (`CWE-287`, `CWE-306`)
  - **Locations:** `internal/auth/service.go:700-842,1110-1180` (`Login`, `AuthenticateSession`), `internal/api/handlers_auth.go:667`.
  - **Root Cause:** `AuthenticateSession` and `wrapAuthentication` never enforce `u.MustChangePassword`, allowing indefinite full access with an admin-known temporary password.
  - **Remediation:** Treat `u.MustChangePassword == true` as a restricted session allowing only `/api/v1/auth/me`, `/api/v1/auth/logout`, and `/api/v1/me/password` until rotated.

- [ ] **M-8 — BFF Reverse Proxy Header & Origin Bugs** (`CWE-346`, `CWE-436`)
  - **Locations:** `internal/guibff/proxy.go:118-149` (`NewHandler`), `internal/guibff/policy.go:134-149` (`hasUnsafePath`).
  - **Root Cause:** `X-Forwarded-Proto` is discarded when `req.TLS != nil` and trusted from clients when plaintext; `Origin` is matched against incoming `Host` (allowing `http://` on TLS) then rewritten to upstream target; `hasUnsafePath` misses `.%2e`/`%2e.`/`..%2f` and skips decoded path when `RawPath != ""`; duplicate security headers on proxied API responses.
  - **Remediation:** Set `X-Forwarded-Proto` unconditionally from `req.TLS != nil`; validate `Origin` against configured external BFF origin + scheme; validate both `Path` and `RawPath` in `hasUnsafePath` and forward normalized `cleanPath`; set BFF headers in `proxy.ModifyResponse`.

- [ ] **M-9 — Audit Chain Integrity, Concurrency Race & Misattributed Actor IDs** (`CWE-354`, `CWE-362`, `CWE-778`)
  - **Locations:** `internal/audit/store.go:338-367,470-664`, `internal/audit/migrations/0001_audit.sql`, `internal/audit/migrations_pg/0001_audit.sql`, `internal/api/handlers_audit.go:180`, `internal/auth/service.go:519,543`.
  - **Root Cause:** `POST /api/v1/audit/verify` passes `nil` external anchor and `AnchorDailyHead` is unscheduled; `audit_checkpoints` lacks append-only triggers; `s.needsSync` races across goroutines; `SetUserStatus`/`UnlockUser` record the target `userID` as `ActorID` (`ActorType: "system"`) instead of the acting admin.
  - **Remediation:** Schedule `AnchorDailyHead` to an immutable external sink and verify against persisted anchors; add append-only triggers on `audit_checkpoints`; guard `s.needsSync`/`headID`/`headHash` with a mutex; pass acting admin principal ID, username, IP, and request ID into `auth.Service` admin methods.

- [ ] **M-10 — Multi-Node Custom Role Staleness & Scope Gaps in `updateFlow`/`getRelatedMessages`** (`CWE-863`)
  - **Locations:** `internal/api/handlers_users.go:801-810` (`reloadCustomRoles`), `internal/api/handlers_flows.go:255-305` (`updateFlow`), `internal/api/handlers_gui.go:714-755,995-1025` (`getRelatedMessages`).
  - **Root Cause:** Custom role edits update only the local node's in-memory `Evaluator`; `updateFlow` skips `Authorize` on new `req.Group`/`req.Tags`; `getRelatedMessages` omits `ScopeResolver` and per-flow filtering on returned cross-flow rows.
  - **Remediation:** Broadcast role-change invalidation over the HA cluster bridge (or reload periodically); validate `Authorize(PermFlowWrite)` on new `{Group, Tags}` in `updateFlow`; attach `ScopeResolver` and filter `loadRelatedMessages` with `ac.ScopeFilter`.

- [ ] **M-11 — SMTP CRLF Header Injection, Domain Check Bypass & Plaintext Default** (`CWE-93`, `CWE-319`)
  - **Locations:** `internal/script/modules/external.go:123-174,358-424` (`installMailModule`, `sendSMTP`, `validateRecipientDomains`).
  - **Root Cause:** Raw `fmt.Fprintf` into SMTP headers allows CRLF injection; `LastIndexByte('@')` weakens recipient allow-lists; defaults to unencrypted `smtp.Dial` ignoring `ctx`.
  - **Remediation:** Reject `\r`, `\n`, NUL in `from`/`to`/`subject`; validate addresses with `net/mail.ParseAddress` and match exact domain; default `security` to `"starttls"` and dial with `DialContext`.

- [ ] **M-12 — Subprocess Sandbox Ignores `MaxMemoryMB` & Script Connectors/Library Tests Bypass Sandbox Mode** (`CWE-770`, `CWE-693`)
  - **Locations:** `internal/script/subprocess.go:34-43,288-341,436-462`, `internal/script/wasm_sandbox.go:336-394`, `internal/connector/script/source.go:53`, `internal/connector/script/dest.go:34`, `internal/library/runner.go:53`.
  - **Root Cause:** `spawnWorker` never applies `MaxMemoryMB` (`GOMEMLIMIT`/rlimits); `readSubprocFrame` has no size cap; `RunDebug` skips pool semaphores; `newWasmInvocation` populates `inv.global` even when `DisableGlobalMap == true`; script connectors and `RunLibraryTests` run in-process regardless of `engine.script_sandbox`.
  - **Remediation:** Pass `GOMEMLIMIT=<MaxMemoryMB>MiB` (+ OS rlimits) to `script-worker`, cap `readSubprocFrame` with `io.LimitReader`, bound `RunDebug` concurrency, refuse `Scope == "global"` hostcalls when `DisableGlobalMap` is true, and propagate `SandboxMode`/`Limits` into script connectors and `RunLibraryTests`.

- [ ] **M-13 — External Script Modules Ignore Timeouts, Ineffective Lua ReDoS Guard & Cross-Flow `blob.get`** (`CWE-400`, `CWE-1333`, `CWE-639`)
  - **Locations:** `internal/script/modules/registry.go:123-125`, `internal/connector/fhir/lua_module.go:81,105`, `internal/connector/dicom/lua_module.go:70,86,161,182,235`, `internal/script/sandbox.go:217-270`, `internal/script/modules/pure.go:31-124,411-462`, `internal/script/modules/state.go:18-99`.
  - **Root Cause:** External calls use `context.Background()` instead of `L.Context()` (bypassing 5s script timeout); `hasNestedLuaQuantifier` matches PCRE syntax rather than Lua adjacent quantifiers and `MaxPatternSteps` is unenforced; `blob.get` does not verify flow ownership; `text.*`/`csv.*`/`kv.set` lack size/quota caps.
  - **Remediation:** Propagate `L.Context()` across `InstallInvocation`, `fhir`, and `dicom` Lua modules; enforce `MaxPatternSteps` / reject repeated adjacent Lua quantifiers; enforce flow ownership in `blob.get`; add length/value/quota caps to `text.*`, `csv.*`, and `kv.set`.

- [ ] **M-14 — DICOMweb URL/Path Traversal, MPPS Cross-Modality Tampering & Unauthenticated Ingestion Listeners** (`CWE-22`, `CWE-639`, `CWE-306`, `CWE-770`)
  - **Locations:** `internal/connector/dicom/dicomweb.go:83-179,276-353,407-416`, `internal/connector/dicom/nservices.go:454-562`, `internal/connector/dicom/scp.go:196-231`, `internal/connector/fhir/listener.go:50-125`, `internal/connector/http/grpc.go:63-97`.
  - **Root Cause:** Unvalidated `QIDO` `level`, `..` UIDs surviving `url.PathEscape`, and unvalidated `transferSyntax` MIME param; MPPS `N-SET` omits `calling_ae` ownership check; reverse Storage Commitment spawns unbounded `context.Background()` goroutines; `STOWListener` allows up to 640 GiB/request; `fhir.Listener`, `STOWListener`, and `NewGRPCServer` have no built-in auth config.
  - **Remediation:** Validate DICOM UIDs (`^[0-9]+(\.[0-9]+)*$`, max 64 chars) and allowlist `QIDO` `level`; enforce `calling_ae` ownership and immutable attributes in MPPS `N-SET`; use bounded worker pool + timeout for reverse `N-EVENT-REPORT`; add `MaxTotalRequestBytes` + streaming to `STOWListener`; add `AuthConfig` to `fhir.Listener`, `STOWListener`, and `NewGRPCServer`.

- [ ] **M-15 — MLLP Zero Default Timeouts/Per-IP Caps, XPath/JSONPath Exponential DoS & XML Injection** (`CWE-400`, `CWE-770`, `CWE-91`)
  - **Locations:** `internal/connector/mllp/listener.go:161-214,296`, `internal/connector/mllp/framing.go:220-338`, `internal/mllpproxy/proxy.go:467-534,619-652`, `internal/engine/manager.go:925-934`, `internal/datatype/xml/xml.go:255-315,582-659,780-845`, `internal/datatype/json/json.go:598-647`, `internal/datatype/fhir/xml.go:52-93`, `internal/datatype/convert/convert.go:310-334`.
  - **Root Cause:** Zero default `IdleTimeout`/`ReceiveTimeout`/`MaxConnsPerIP` on MLLP listener (and `manager.go` doesn't wire TLS/timeouts); unbounded garbage-byte loop + sliding deadline; `pipeTCP` lacks timeouts/CIDR/per-IP limits when `AllowNonLoopback: true`; undeduplicated `//`/`..` steps cause $O(N^k)$ XPath/JSONPath DoS; unvalidated element/attribute names allow XML injection in `fhir.ToXML`, `convert.JSONToXML`, and `xml.Document`.
  - **Remediation:** Set safe non-zero MLLP defaults, cap garbage bytes, enforce absolute per-frame deadline, fail closed when `addr == nil` with `cidrs`, and add `AllowedCIDRs`/timeouts to `mllpproxy`; deduplicate XPath/JSONPath intermediate sets and cap steps/matches; validate XML NCNames and comment/PI delimiters.

- [ ] **M-16 — Key Zeroization Bug, Rotation Race, VFS Local/SFTP TOCTOU & `blob.Store` Edge Cases** (`CWE-226`, `CWE-362`, `CWE-367`, `CWE-22`, `CWE-327`)
  - **Locations:** `internal/secrets/envelope.go:88-109`, `internal/msglog/crypto.go:50,94,125`, `internal/secrets/store.go:168-221`, `internal/secrets/provider.go:34-64`, `internal/vfs/local.go:79-390`, `internal/vfs/sftp.go:390-435,711-760`, `internal/blob/store.go:201-355,584`.
  - **Root Cause:** `KeyRing.Zero()` zeros loop value copies instead of heap map entries; `msglog/crypto.go` omits `defer Zero()`; `SetActive` silently overwrites existing key IDs; `Store.Rekey` commits DB before updating `KeyRing`; `FileProvider.Load` has `os.Stat`→`ReadFile` TOCTOU; `localFS` has path-based symlink TOCTOU; SFTP `tofu_file` rewrite is unlocked/non-atomic and `Create` chmods after write; `blob.Store.GC` passes unvalidated `sha` to `blobPath` (`hexHash[0:2]` panic/traversal), `Put`/`GC` dedupe race risks data loss, `Open` trusts `"JCBENC01"` magic bytes alone, and plaintext SHA-256 enables confirmation oracles.
  - **Remediation:** Store `*MasterKey` pointers in `KeyRing.keys`, zero copies in `msglog/crypto.go`, reject conflicting `SetActive` IDs; register new key before DB commit in `Rekey`; open `FileProvider` with `O_NOFOLLOW` + `f.Stat()`; migrate `localFS` to `os.Root`; lock + atomically replace `tofu_file`; validate 64-hex `sha` in `blobPath`, coordinate `Put`/`GC`, check `enc_key_id`/`s.encryptContent` in `Open`, and consider keyed HMAC addressing when encrypted.

- [ ] **M-17 — Logging `RedactingHandler` Bypasses & OTLP `http://` TLS Downgrade** (`CWE-532`, `CWE-319`, `CWE-400`)
  - **Locations:** `internal/logging/redact.go:14-25,50-102`, `cmd/joy-connect-mllp-proxy/main.go:52-69`, `internal/telemetry/provider.go:293-300,488-555`, `internal/telemetry/tracecontext.go:121-133`, `internal/telemetry/otlp_proto.go:167,180,349`.
  - **Root Cause:** `redactAttr` skips `a.Value.Resolve()` (bypassed by `slog.LogValuer`), ignores maps/structs/DSN values/`r.Message`/group names, and misses tokens (`keytab`, `dsn`, `jwt`, `totp`, `dek`, `kek`, PHI keys); `mllp-proxy` skips `RedactingHandler`; OTLP silently switches gRPC to insecure on `http://` endpoints and sends exporter headers in cleartext; `ExtractHTTP` copies unbounded `tracestate`; OTLP metric labels and `SetStatus` bypass allow-listing.
  - **Remediation:** Call `Resolve()` before inspecting `Kind()`, scrub `KindAny` maps/headers and regex-scrub DSN/Bearer/PEM values + `r.Message`, expand token list, and wrap `mllp-proxy` logger with `logging.NewRedactingHandler`; fail closed on `http://` OTLP endpoints when `cfg.Insecure == false`; cap `tracestate` at 512 bytes; allow-list OTLP metric labels and sanitize `SetStatus`.

- [ ] **M-18 — Cluster Wall-Clock Lease Split-Brain & Discarded Fencing Token** (`CWE-362`, `CWE-662`)
  - **Locations:** `internal/cluster/coordinator.go:165-346`, `internal/engine/manager.go:895`.
  - **Root Cause:** Lease expiry compares local node wall clocks instead of PostgreSQL server clock (NTP skew allows dual ownership), and `Manager.startInputNode` discards the monotonic `fencing_token` (`_ int64`).
  - **Remediation:** Use PostgreSQL `clock_timestamp()` for lease timestamps/expiry and propagate `fencing_token` into `Poller` / T1 ingest transactions to fence stale holders.

- [ ] **M-19 — Incomplete Process Hardening & Permissive Windows NTFS SID Allowlist** (`CWE-528`, `CWE-732`)
  - **Locations:** `cmd/joy-connect-engine/hardening_unix.go:17-25`, `cmd/joy-connect-engine/hardening_windows.go:51-56,120-131,172-185`, `cmd/joy-connect-engine/main.go:67-72`, `cmd/joy-connect-engine/commands.go:813-873`, `cmd/joy-connect-designer/main.go:72-118`, `cmd/joy-connect-viewer/main.go:72-118`, `cmd/joy-connect-mllp-proxy/main.go:88-137`, `internal/api/server.go:29-48`.
  - **Root Cause:** Unix `hardenProcess()` omits `PR_SET_DUMPABLE=0` (Linux piped `core_pattern` ignores `RLIMIT_CORE=0`) and `umask(0o077)`; `hardenProcess()` is never called in Designer, Viewer, MLLP Proxy, `script-worker`, `backup`, or `secrets`; `api.NewCertReloader` and `mllp-proxy run` don't enforce key permissions; Windows `isAllowedWindowsSID` unconditionally allows `LOCAL SERVICE`, `NETWORK SERVICE`, and `CREATOR OWNER` SIDs on `master.key`/`data_dir` and skips non-`0` ACE types (e.g., callback allow ACE type `9`).
  - **Remediation:** Extract a shared `internal/hardening` package invoked by all 4 binaries and sensitive subcommands; add `PR_SET_DUMPABLE=0` + `umask(0o077)` on Unix and `WerSetFlags`/`SetErrorMode` on Windows; tighten `isAllowedWindowsSID` and fail closed on non-deny ACEs; enforce private key permissions on startup across all binaries.

- [ ] **M-20 — Insecure Defaults, Unexpanded `"${data_dir}/audit.db"`, WebAuthn Origin Prefix Bypass & Plaintext `--password` CLI Flag** (`CWE-1188`, `CWE-20`, `CWE-214`, `CWE-276`)
  - **Locations:** `internal/config/engine.go:321-454` (`DefaultEngineConfig`), `internal/config/validate.go:250-298,346-375`, `cmd/joy-connect-engine/commands.go:612-623,706-715,989-995,1031-1053`.
  - **Root Cause:** `DefaultEngineConfig()` defaults `SeparatePHIDuty: false`, `RequireAccessReason: false`, `FourEyes: nil`, `ScriptSandbox: "inprocess"`, `Auth.MFA: "optional"`, and literal `Audit.DB: "${data_dir}/audit.db"` (never expanded by `resolvedAuditPath()`, placing `audit.db` outside confined `data_dir`); `validateWebAuthnConfig` prefix check allows `http://localhost.attacker.example`; `ValidateProxy` allows `InsecureSkipVerify` without `i_understand = true` and skips `validateTLSFiles`; `user create`/`reset` only accept `--password` via process argv.
  - **Remediation:** Default `SeparatePHIDuty: true`, `RequireAccessReason: true`, sensible `FourEyes`, and expand `${data_dir}` (or set `Audit.DB: ""`); parse WebAuthn origins with `url.Parse` for exact host checks; require `i_understand = true` and call `validateTLSFiles` in `ValidateProxy`; add `--password-stdin`/interactive masked prompt to `user create`/`reset`.

- [ ] **M-21 — Web Dev Server Path Traversal, Unbounded Search Memory & World-Readable SQLite Backup** (`CWE-22`, `CWE-400`, `CWE-276`)
  - **Locations:** `web/scripts/dev.mjs:41-77`, `internal/search/searcher.go:138-150,269-379`, `internal/store/sqlite/store.go:284-305`, `internal/library/store.go:291-332,362-401`.
  - **Root Cause:** `dev.mjs` joins `/assets/` without containment or `Host`/`Origin` validation (enabling local file read and DNS rebinding); `Searcher.queryLive` loads all live rows without SQL pushdown/`LIMIT` and ignores `Budget.MaxPayloadBytes` (also only checked between Parquet files); `sqlite.Store.Backup` omits `chmod 0600` after `VACUUM INTO`; `library/store.go` doesn't escape `%`/`_` in `LIKE`.
  - **Remediation:** Resolve and verify `tmpOut + path.sep` prefix + validate loopback `Host` in `dev.mjs`; push filters/`LIMIT` into `queryLive` and check `Budget.MaxPayloadBytes`/`ctx.Err()` per row; `os.Chmod(dstPath, 0o600)` after `VACUUM INTO`; escape `%`/`_`/`\` with `ESCAPE '\'` in `LIKE` queries.

---

## Low / Defense-in-Depth (P3)

- [ ] **L-1 — Audit CSV Formula Injection & Incomplete Secret/PHI Redaction** (`CWE-1236`)
  - **Locations:** `internal/audit/store.go:697-721` (`Export`), `internal/audit/event.go:265-282` (`sanitizeMap`, `isForbiddenAuditKey`).
  - **Remediation:** Prefix CSV cells starting with `=`, `+`, `-`, `@`, `\t`, `\r` with `'`; recurse into slices in `sanitizeMap`; expand forbidden key list (`credential`, `api_key`, `passphrase`, `ssn`, `mrn`, `patient`).

- [ ] **L-2 — Idempotency Request Hash Omits Query String (`r.URL.RawQuery`)** (`CWE-345`)
  - **Locations:** `internal/api/middleware.go:602`, `internal/api/idempotency.go:57-66` (`HashIdempotentRequest`).
  - **Remediation:** Include canonicalized `r.URL.RawQuery` in `HashIdempotentRequest` so differing query params (`?mode=upsert`, `?dry_run=true`) don't replay stale responses.

- [ ] **L-3 — WebAuthn Edge Cases: `UV=0` Sets `mfaSatisfied=true`, Uncapped Challenge Map, Username Enumeration** (`CWE-287`, `CWE-400`, `CWE-204`)
  - **Locations:** `internal/auth/webauthn.go:154-164,349-360,411-418`.
  - **Remediation:** Set `mfaSatisfied = true` only when `userVerified == true`; bound `challenges` map size with eviction; consider discoverable-only login or uniform responses.

- [ ] **L-4 — Connection Profile Plaintext Secret Denylist, Missing Response Redaction & Mirth JDBC URL Credentials** (`CWE-522`, `CWE-200`)
  - **Locations:** `internal/connections/types.go:29-38,155-182`, `internal/api/handlers_platform.go:79-101,135-156`, `internal/flows/mirthimport/converter.go:551-553`.
  - **Remediation:** Reject URL userinfo and broader secret-like key names in `checkNoPlaintextSecrets` (unless `secret:`/`${secret:`), apply defensive response-side redaction on `GET /api/v1/connections`, and strip credentials/query secrets from `p.URL` in Mirth migration reports. (When implementing `deps.Prober` in future, enforce `httpx.EgressPolicy`.)

- [ ] **L-5 — Frontend Clipboard Secret Scrubbing, Logout/401 Cleanup & Public `/dev/gallery`** (`CWE-200`, `CWE-613`)
  - **Locations:** `web/packages/core/src/flows/jc-flow-core.ts:684-716`, `web/packages/core/src/components/jc-workspace-canvas.ts:44-63`, `web/packages/core/src/shell/jc-app-shell.ts:270-276`, `web/packages/core/src/context/app-context.ts:36-46`, `web/packages/core/src/views/auth/jc-login-view.ts:89-130`, `web/designer/src/app.ts:24`, `web/viewer/src/app.ts:25`.
  - **Remediation:** Align `SECRET_KEY_RE` with `internal/config/redact.go` (`dsn`, `passphrase`, `authorization`, `cookie`, `credential`, `headers.*`, URL userinfo); call `events.disconnect()` and clear `flows` store on logout/`onUnauthorized`; clear password/TOTP fields in `finally`; gate `/dev/gallery` behind dev builds or authentication.

- [ ] **L-6 — OIDC Redirect URL Derivation, `Containerfile` Port/Healthcheck Mismatches & Devcontainer Pipe-to-Shell** (`CWE-295`, `CWE-494`)
  - **Locations:** `cmd/joy-connect-engine/commands.go:138`, `Containerfile:38-41,49-52,58,64,71`, `.devcontainer/Containerfile:17,63-67,72-86`.
  - **Remediation:** Add explicit `auth.oidc.redirect_url` (`https://`); align `Containerfile` exposed ports and fix `mllp-proxy` `CMD` (`run` instead of `serve`); pin/verify checksums for devcontainer installers.

- [ ] **L-7 — `mllpproxy.AdminHandler` Unauthenticated Local Disclosure & Missing Server Timeouts** (`CWE-200`, `CWE-400`)
  - **Locations:** `internal/mllpproxy/proxy.go:300,366-391`.
  - **Remediation:** Add optional bearer-token auth, sanitize `LastError` in `/healthz`, set `ReadTimeout`/`WriteTimeout`/`IdleTimeout` on `adminSrv`, and prefer literal loopback IPs.

- [ ] **L-8 — 32-Bit Integer Overflow / Infinite Loop in DICOM Binary Decoders & Undefined-Length SQ Truncation** (`CWE-190`, `CWE-835`)
  - **Locations:** `internal/dicom/dimse.go:138-150` (`DecodeCommand`), `internal/connector/dicom/nservices.go:863-868,899,916,922-938`.
  - **Remediation:** Check `vlen > uint32(len(raw)-pos)` using unsigned arithmetic before casting/slicing; return consumed offset from `parseBinaryElements` so undefined-length SQ items don't drop subsequent items.

- [ ] **L-9 — Internal Error Reflection & Pre-Auth Body Buffering on HTTP/FHIR/SOAP Listeners** (`CWE-209`, `CWE-400`)
  - **Locations:** `internal/connector/http/listener.go:60-72,92-95`, `internal/connector/fhir/listener.go:107-111`, `internal/connector/http/soap.go:253,351`.
  - **Remediation:** Authenticate `AuthBearer`/`AuthBasic` before buffering `r.Body`; return generic errors externally while logging details internally; set `Content-Type` in `writeSOAPFault`.

- [ ] **L-10 — gRPC Insecure Override, FHIR Poller `link[next]` Token Exposure & Per-Attempt `httpx.Client` Allocation** (`CWE-319`, `CWE-200`, `CWE-400`)
  - **Locations:** `internal/connector/http/grpc.go:111-125`, `internal/connector/fhir/poller.go:50-124`, `internal/engine/pipeline.go:777,802,878`.
  - **Remediation:** Do not force `insecure.NewCredentials()` in `NewGRPCClient` when `opts.Dialer != nil`; restrict `Poller` `nextURL` to same scheme+host+port as `cfg.BaseURL`; cache/pool `httpx.Client` per output node.

- [ ] **L-11 — Silent Fail-Open / Error-Swallowing & Path Hygiene Edge Cases** (`CWE-755`, `CWE-22`)
  - **Locations:** `internal/connector/mllp/tls.go:349-363`, `internal/dicom/dimse.go:542-549`, `internal/connector/file/dest.go:100-104`, `internal/connector/file/types.go:180-198`, `internal/connector/fhir/lua_module.go:56-73,81,102`.
  - **Remediation:** Fail validation on invalid `PinSHA256` entries instead of dropping them; return `StatusProcessingFailure` when `h.Blobs.Put` fails in `ServeDIMSE`; reject path separators/`..` in `AtomicTempSuffix`; propagate `L.Context()` and secret-resolution errors in `fhir/lua_module.go`.

---

## Strong Security Controls Verified

- **Frontend XSS & CSP Hygiene:** Zero `innerHTML`, `outerHTML`, `unsafeHTML`, `unsafeSVG`, `document.write`, `eval`, `new Function`, `insertAdjacentHTML`, or `postMessage` usage in `web/` (enforced by `web/scripts/lint.mjs` and `web/scripts/verify-bundle.mjs`); strict CSP, HSTS, COOP `same-origin`, `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff` in `guibff`; no auth tokens in `localStorage`/`sessionStorage`; CSRF held in memory only; `sanitizeReturnURL` blocks open redirects; `npm audit` = 0 vulnerabilities.
- **Zero SQL Injection:** All SQL queries across `sqlite`, `livestore`, `msglog`, `search`, `blob`, `secrets`, `cluster`, `ops`, and `audit` use parameterized queries with hardcoded identifiers.
- **Crypto & RNG Baselines:** `crypto/rand` used consistently across production code (`rnd.Crypto()`); AES-256-GCM with domain-bound AAD and per-item DEKs in `secrets/` and `blob/`; constant-time comparisons via `crypto/subtle`; `GET /api/v1/secrets` returns metadata only.
- **Parser, Transport & Sandbox Defaults:** Core `datatype/{xml,fhir,json,hl7v2}` disable XXE/DTDs and bound nesting/sizes; MLLP enforces TLS 1.2+ AEAD-only ciphers and blocks frame-smuggling bytes; `guibff` and `api` fail closed on non-loopback plaintext HTTP; `wazero` WASM sandbox enforces page memory limits and context preemption with zero WASI filesystem/network capabilities; `subprocess` strips `cmd.Env = []string{}`.
- **Fail-Closed Connection Authorization & Flow YAML Hygiene:** `connections.Store.Authorize` denies by default without an admin-approved matching grant; Flow YAML uses `KnownFields(true)` and rejects `file://` references over HTTP; library names enforce strict regex preventing path separators/`..`.
- **Container & CI/CD Baseline:** Static `CGO_ENABLED=0` `-mod=readonly -trimpath` builds on distroless nonroot; CI runs `govulncheck`, `gosec`, `npm audit --omit=dev`, `go mod verify`, Trivy, CycloneDX SBOMs, SLSA provenance, and keyless Cosign signing.
