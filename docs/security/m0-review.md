# Joy Connect M0 / G0 Security Architecture & Threat-Model Review

Status: Baseline M0 review (`docs/plan/m0-g0.md` §9.1 item 3)

## 1. Security Boundaries and Trust Zones
1. **Headless Engine (`joy-connect-engine`)**: Holds control-plane SQLite (`control.db`), hash-chained audit SQLite (`audit.db`), and encrypted secrets. Embeds no GUI assets or browser routes.
2. **Designer BFF (`joy-connect-designer`, `CN=joy-connect-designer`)**: Authenticates users to the engine over mTLS (`app=designer`), serves the Designer Lit SPA (`web/designer/dist`), and compiles/ships no message browser or audit-table code.
3. **Viewer BFF (`joy-connect-viewer`, `CN=joy-connect-viewer`)**: Authenticates users over mTLS (`app=viewer`), serves the read-only Viewer Lit SPA (`web/viewer/dist`), and enforces a hard read-only allow-list blocking authoring mutations (`POST/PUT/PATCH/DELETE` on `/flows`, `/flow-links`, `/libraries`, `/scripts`, `/connections`, `/secrets`, `/users`, `/roles`) before upstream forwarding.
4. **MLLP Proxy (`joy-connect-mllp-proxy`)**: Standalone client TLS/MLLP tunnel CLI without shared control-plane state.

## 2. Mitigated Threats & Controls Verified in M0/G0
| Threat | Control | Verification |
|---|---|---|
| CWE-89 SQL Injection | Parameterized queries across `internal/auth`, `internal/authz`, `internal/flows`, `internal/audit`; forward-only SQL migrations (`goose`) | Package unit tests + SQLite store tests |
| CWE-287 / CWE-307 Credential stuffing & timing side-channels | Argon2id password hashing, dummy hash equalization on unknown/locked accounts, account lockout, IP/principal rate limiters (`internal/auth`) | Timing/rate-limit/lockout tests in `internal/auth` |
| CWE-639 / IDOR / Privilege escalation | `authz.Evaluator` checks `Perm` + resource scope (`global`, `flows`, `tag`, `group`), returns `404` when principal lacks any read visibility; rejects `gui:*` on API tokens; `four_eyes` & `separate_phi_duty` enforced server-side | Matrix & escalation tests (`internal/authz`, `91.9%`), E2E scoping checks (`walking_skeleton_test.go`) |
| CWE-352 CSRF / Session Replay | `HttpOnly` + `SameSite=Lax` + `Secure` session cookie bound to `app` via verified mTLS peer CN (`resolveRequestAppFromTLS`); double-submit `X-CSRF-Token` on cookie-authenticated mutations | `api` middleware & BFF cross-app replay tests (`internal/guibff`, `89.3%`) |
| CWE-79 / CSP & DOM XSS | Strict `default-src 'self'` CSP, zero `innerHTML`/`unsafeHTML`, zero inline scripts/styles, `web/scripts/lint.mjs` static gate, open-redirect validation (`sanitizeReturnURL`) | `web/scripts/lint.mjs`, `redirect.test.ts`, BFF CSP header tests |
| CWE-311 / Secret disclosure | Envelope encryption for TOTP & secret store (`internal/secrets`), `${secret:name}` placeholders preserved in GitOps YAML export (`internal/flows`) | `internal/secrets` + `FuzzImportYAML` + flow tests |
| CWE-778 Log tampering | Append-only SHA-256 hash-chained `audit.db` (`internal/audit`) with `POST /api/v1/audit/verify` and fail-closed synchronous audit on critical security events | `internal/audit` + `audit-view.ts` verify flow |

## 3. Residual Risks & Deferred Items (M1+)
- **WPG0.7 / WPG0.8 Live Browser Matrix**: Full Playwright + `axe-core` cross-browser E2E runs (`web/` + live binaries) require Chromium download/CI execution and remain gated for CI Playwright setup.
- **M5 Enterprise Auth**: OIDC (`coreos/go-oidc/v3` + `x/oauth2`) and LDAP (`go-ldap/ldap/v3`) endpoints currently return `501 Not Implemented` placeholders until M5.
- **M6 Key Rotation / KMS**: OS keystore and hardware KMS master-key sealing providers follow M0 local/env/prompt key-ring support.
