<!-- SPDX-License-Identifier: MPL-2.0 -->

# Joy Connect Operations, Security & Hardening Guide (v1.0)

This guide summarizes deployment, security hardening, disaster recovery, and verification procedures for running Joy Connect in production (`CGO_ENABLED=0`).

---

## 1. Deployment Topology

Joy Connect deploys as three pure-Go static binaries plus optional edge proxies:

1. **`joy-connect-engine`** *(or `-tags slim` SQLite-only **`joy-connect-engine-slim`**)*: Headless integration engine (MLLP, HTTP/FHIR/DICOM/File listeners, Lua runtime, SQLite control plane + live store, Parquet message archives, and authenticated mTLS/Bearer API). The slim build omits external SQL database drivers (`mysql`, `pgx`, `go-mssqldb`) unless opted in via `-tags "slim db_postgres db_mysql db_mssql"`; inspect active variant and drivers via `joy-connect-engine version --json`. Distroless containers include a `HEALTHCHECK` calling `joy-connect-engine healthcheck --url https://127.0.0.1:8442/readyz --insecure-skip-verify`.
2. **`joy-connect-designer`**: BFF & Lit web UI serving flow authoring, script testing, connection/grant administration, audit log inspection, security/user management, and admin workflows (`/admin`).
3. **`joy-connect-viewer`**: Separate least-privilege BFF & Lit web UI for operations support, message search, and PHI-gated payload viewing (Audit Log and Security are Designer-only).
4. **`joy-connect-mllp-proxy`** *(optional)*: Forward/reverse MLLP TLS proxy at clinic/site boundaries.
5. **`joy-connect-allinone`** *(evaluation / single-box quick start)*: Lightweight supervisor image (`ghcr.io/pjlammertyn/joy-connect-all-in-one`) that bootstraps internal mTLS + isolated `master.key` and runs Engine, Designer, and Viewer together in one distroless container (see [docs/podman-quadlet.md](podman-quadlet.md) §1).

Isolation recommendations:
- Keep `joy-connect-engine` APIs bound to private management VLANs with mutual TLS (`trusted_bff_certs`) between Designer/Viewer BFFs and Engine.
- Separate `joy-connect-designer` and `joy-connect-viewer` origins on distinct hostnames/ports so RBAC, CSP, and session cookies remain isolated.

---

## 2. Cryptographic Key Custody & Secrets

- **Master Key (`master.key`) & Host Hardening**:
  - Store outside `storage.data_dir` (for example `/etc/joy-connect/master.key` with mode `0600`, or strict Windows NTFS DACL restricted to the service SID, LocalSystem, and Administrators, or environment variable `provider = "env"`).
  - Never include `master.key` inside database backup directories (`joy-connect-engine backup` enforces separation and exits `2` on co-location; encrypted backups also reject reusing `master.key` as the backup key).
  - Startup sets `TMPDIR`/`TEMP`/`TMP` to a mode-`0700` confined `<data_dir>/tmp` directory and keeps cross-flow `ctx.global_map` disabled by default (`engine.allow_global_map = false`, prefer `ctx.global_flow_map`).
- **Secret Rekeying**:
  - Rotate the master key cleanly with zero plaintext exposure (provide a keyring JSON with an incremented `active` key ID retaining previous keys so historical encrypted archives and blobs remain decryptable, e.g. `{"active": 2, "keys": {"1": "<old-hex>", "2": "<new-hex>"}}`; replacing an existing key ID with different key material is rejected):
    ```sh
    joy-connect-engine secrets rekey --config /etc/joy-connect/joy-connect.toml --new-key-file /etc/joy-connect/master.key.next
    ```
- **Transport Security (TLS & mTLS)**:
  - Non-loopback listeners require `cert_file` and `key_file` (TLS >= 1.2). Hot reload TLS certificates on Linux via `SIGHUP` (`systemctl reload joy-connect-engine`).
  - For OIDC, set issuer, client ID, secret reference (`secret:...`), PKCE `S256`, and optional `required_acr`.
  - For LDAP, require `ldaps://` or `ldap://` + `start_tls = true` (custom root CA via `ca_file`); plaintext LDAP requires explicit opt-in (`insecure_allow_plaintext = true` + `i_understand = true`).

---

## 3. Backup, Restore, GitOps Flows & Storage Maintenance

- **Encrypted Complete Backups & Offline Verification**:
  ```sh
  joy-connect-engine backup \
    --config /etc/joy-connect/joy-connect.toml \
    --out /var/backups/joy-connect/$(date -u +%Y%m%dT%H%M%SZ) \
    --encrypt --backup-key-file /etc/joy-connect/backup.key --include-data
  joy-connect-engine backup verify \
    --in /var/backups/joy-connect/<ts> \
    --backup-key-file /etc/joy-connect/backup.key [--decrypt-to /var/tmp/restore]
  ```
  Produces SQLite online backups (`control-plane.db`, `audit.db`), immutable `<data_dir>/parquet` and `<data_dir>/blobs/sha256` copies (`--include-data`), AES-256-GCM encryption (`--encrypt` using a backup key separate from `master.key`), and a SHA-256 `manifest.json` verifiable offline with `backup verify`.
- **GitOps Flow CLI (`file://` Script Resolution)**:
  ```sh
  joy-connect-engine flow import --config /etc/joy-connect/joy-connect.toml --file ./flows/adt-route.yaml [--update]
  joy-connect-engine flow export --config /etc/joy-connect/joy-connect.toml --flow adt-route --out ./flows/adt-route.yaml
  joy-connect-engine flow list --config /etc/joy-connect/joy-connect.toml --json
  ```
  `flow import` resolves `file://` script references strictly within the directory containing the flow YAML and records `"sha256:"` source hashes.
- **Parquet Archive & Catalog Maintenance**:
  - Catalog-consistent integrity check (detects corrupt/missing/orphan Parquet files & row-count mismatches): `joy-connect-engine storage verify --config ...`
  - Rebuild catalog index from disk: `joy-connect-engine storage rescan --config ...`
  - Re-index & re-compact trigram indexes: `joy-connect-engine storage reindex --config ... [--flow <id>]`
  - Tombstone + audit + rewrite Parquet/trigrams for physical erasure: `joy-connect-engine storage purge --config ... --flow <id> --ids <id1,id2>`
  - Compact files and purge tombstones: `joy-connect-engine storage compact --config ... [--flow <id>]`
- **Hash-Chained Audit Log**:
  - Verify unbroken cryptographic audit chain: `joy-connect-engine audit verify --config ...`

---

## 4. Service Installation & Edge MLLP Proxy Release Packages

- Linux systemd units live under `deploy/systemd/` (including `joy-connect-mllp-proxy.service`) with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=true`, `UMask=0077`, and dedicated service account `joy-connect`.
- **Podman Quadlet** containerized `systemd` units (`deploy/quadlet/*.container`, `*.network`, `*.volume`) pair multi-stage distroless builds (`Containerfile`) with `ReadOnly=true`, `DropCapability=ALL`, `NoNewPrivileges=true`, and Podman secrets for `master.key`; see [docs/podman-quadlet.md](podman-quadlet.md).
- Windows service setup script lives at `deploy/windows/install-service.ps1` (supports `-DataDir`, `-MasterKeyPath`, `-ServiceAccount`, `-IncludeMLLPProxy`, applying strict `icacls` NTFS ACLs enforced at startup on Windows).

### Ready-to-Run `joy-connect-mllp-proxy` Packages

Every tagged release publishes a self-contained `.zip` for **Linux (`amd64`, `arm64`)**, **Windows (`amd64`)**, and **macOS (`amd64`, `arm64`)**, signed via `checksums-<os>-<arch>.txt.sigstore.json` and accompanied by a CycloneDX SBOM (`sbom-mllp-proxy-<os>-<arch>.cdx.json`). Each archive contains:
- `joy-connect-mllp-proxy` (`0755` on Unix) or `joy-connect-mllp-proxy.exe` (Windows)
- `mllp-proxy.toml` (copied from `configs/mllp-proxy.example.toml` — picked up automatically when `--config` is omitted)
- `README.txt` (OS-specific quick start and service install steps)
- `LICENSE`
- `joy-connect-mllp-proxy.service` (Linux) or `install-service.ps1` (Windows)

```sh
# 1. Verify release checksum signature (optional, recommended)
cosign verify-blob --bundle checksums-linux-amd64.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/pjlammertyn/joy-connect/\.github/workflows/ci-release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums-linux-amd64.txt
sha256sum -c --ignore-missing checksums-linux-amd64.txt

# 2. Unzip, edit mllp-proxy.toml, verify TLS, and start
unzip joy-connect-mllp-proxy-v*-linux-amd64.zip
cd joy-connect-mllp-proxy-v*-linux-amd64
chmod 600 /path/to/mllp-client.key   # if using mTLS
./joy-connect-mllp-proxy check --test-tls
./joy-connect-mllp-proxy run
```

To build a local zip for your current OS/arch from source, run `make package-mllp-proxy`.

---

## 5. Production Security, Accessibility & Localization Checklist

- **Supply Chain & Build**: Pure Go (`CGO_ENABLED=0`), reproducible `Makefile` targets (`check-deps`, `test`, `test-slim`, `build`, `build-slim`, `sbom`, `verify-release`), `go mod verify`, `checkdeps` enforcing the module allow-list + OSI licence policy against `docs/dependencies.md`, `govulncheck`, CycloneDX 1.5 JSON SBOMs (`internal/tools/sbom`), and Cosign checksum signatures (`cosign verify-blob --bundle checksums-<os>-<arch>.txt.sigstore.json --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp '^https://github\.com/pjlammertyn/joy-connect/\.github/workflows/ci-release\.yml@' checksums-<os>-<arch>.txt`).
- **RBAC & Dual Control**: Fine-grained `flow:*`, `message:read_meta` vs `message:read_content` (PHI gating with reason prompt & audit logging), `message:erase` tombstones, `secret:write`, `storage:admin`, **Flow Grants** (standing runtime permissions controlling which Connection Profiles a flow may reach until revoked, managed in **Connections → Flow Grants** with `approved_by != requested_by`), and **Four-Eyes Approvals** (one-time, short-lived dual-control sign-off tickets for `security.four_eyes` administrative/operational API actions, consumed once via `X-Approval-Id`, managed in **Administration → Approvals** with `decider != requester`).
- **Accessibility & Localization**: All UI controls use native semantic interactive elements with keyboard shortcuts, focus management, logical RTL/LTR CSS properties, and verified 100% key parity across `en` and `nl` locales (`findMissingKeys() == []`).
