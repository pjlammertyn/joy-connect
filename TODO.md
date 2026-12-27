# Security Remediation TODO — Joy Connect

Generated from the full-repository security analysis of `github.com/pjlammertyn/joy-connect` (updated: `2026-12-27`).

- **Automated Scans:**
  - `govulncheck ./...`: **0 vulnerabilities**.
  - `npm --prefix web audit --omit=dev --audit-level=high`: **0 vulnerabilities**.
- **Remaining Findings Summary:** **0 Critical**, **1 High (partial / upstream-blocked)**, **2 Medium (partial / deferred)**, **1 Low (partial)**.
- All other findings from the initial security audit (`DEP-1`, `C-1`–`C-5`, `H-1`–`H-22`, `H-24`–`H-32`, `M-1`–`M-15`, `M-17`–`M-19`, `M-21`, `L-1`–`L-5`, `L-7`–`L-11`) have been remediated and verified with regression tests.

---

## High Severity (Remaining / Partial)

- [ ] **H-23 (Remaining: SMB3 Wire Encryption)** (`CWE-319`)
  - **Location:** `internal/vfs/smb.go`.
  - **Completed:** SFTP and SMB ancestor/leaf symlink & reparse-point confinement (`verifyRemotePath`, `verifySMBNoReparse`), SMB `MinDialect` defaulted to `"3.0.2"`, `IUnderstand: true` required when disabling signing, and opt-in `DisablePAFXFAST` for Kerberos.
  - **Remaining:** `github.com/cloudsoda/go-smb2 v1.1.0` does not support SMB3 transport encryption (`Negotiator` only exposes `RequireMessageSigning`, `ClientGuid`, `SpecifiedDialect`), so `RequireEncryption: true` continues to fail closed with `ErrUnsupported`. Resolving this requires replacing or upgrading the SMB client dependency to one supporting SMB3 wire encryption.

---

## Medium Severity (Remaining / Partial)

- [ ] **M-16 (Remaining: Keyed HMAC Blob Addressing)** (`CWE-327`)
  - **Location:** `internal/blob/store.go`.
  - **Completed:** Heap-pointer `KeyRing.Zero()`, `msglog/crypto.go` key zeroization, `SetActive`/`AddKey` key-ID conflict rejection, `Rekey` race fix, `O_NOFOLLOW` + `f.Stat()` in `FileProvider`, `os.OpenRoot` in `localFS`, locked atomic SFTP TOFU updates, strict 64-hex `blobPath` validation, `Put`/`GC` mutex coordination, and `JCBENC01`/catalog consistency verification in `Open`.
  - **Remaining:** Optional keyed HMAC content addressing for encrypted blobs (mitigating confirmation oracles on identical encrypted blobs) was deferred to preserve backward compatibility of the content-addressed `blob.Ref` API.

- [ ] **M-20 (Remaining: Stricter Production-Default Profile)** (`CWE-1188`)
  - **Location:** `internal/config/engine.go` (`DefaultEngineConfig`).
  - **Completed:** `Audit.DB` default set to `""` with `${data_dir}` expansion in `resolvedAuditPath()`, `Postgres.SSLMode` defaulted to `"verify-full"` and validated, WebAuthn origin prefix bypass fixed with `url.Parse`, `ValidateProxy` enforces `validateTLSFiles` and requires `i_understand = true` for `insecure_skip_verify`, and `--password-stdin` added to `user create`/`user reset` with argv deprecation warning.
  - **Remaining:** `SeparatePHIDuty`, `RequireAccessReason`, default `FourEyes`, `ScriptSandbox`, and `Auth.MFA` defaults remain backward-compatible in `DefaultEngineConfig()` so existing non-strict test/dev configs keep working. Consider introducing an explicit strict production profile or flipping these defaults in a breaking major release.

---

## Low / Defense-in-Depth (Remaining / Partial)

- [ ] **L-6 (Remaining: Devcontainer Pipe-to-Shell Installer Checksums)** (`CWE-494`)
  - **Location:** `.devcontainer/Containerfile`.
  - **Completed:** Added explicit `auth.oidc.redirect_url`, pinned `Containerfile` base images by `@sha256:` digest, aligned exposed ports/healthcheck, fixed `mllp-proxy` `CMD` (`run`), and pinned `gosec@v2.31.0`, `staticcheck@v0.8.2`, and `govulncheck@v1.11.0` in `.devcontainer/Containerfile`.
  - **Remaining:** Verify checksums or switch to pinned release downloads for the `curl | sh` installers (`rtk`, `gortex`, `varlock`) and NodeSource repository setup script in `.devcontainer/Containerfile`.
