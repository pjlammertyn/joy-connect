<!-- SPDX-License-Identifier: MPL-2.0 -->

# Joy Connect

[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Support%20Joy%20Connect-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=000000)](https://buymeacoffee.com/pjlammerty5)

Joy Connect is a pure-Go (`CGO_ENABLED=0`), static-binary healthcare integration engine for HL7 v2 (MLLP), FHIR R4/R5, DICOM (DIMSE and DICOMweb), File (local, SFTP, SMB with Kerberos), and HTTP/SOAP/GraphQL/gRPC workflows.

## Key Highlights

- **Isolated Multi-Binary Topology**:
  - `joy-connect-engine` (or SQLite-only `-tags slim` build `joy-connect-engine-slim`): headless integration engine, connectors, Flow DAG runtime, script sandbox, storage, auth/RBAC, audit log, and API server.
  - `joy-connect-designer`: standalone Backend-for-Frontend (BFF) and Lit 3 web UI for Flow DAG authoring, Lua/JS script editing, connection/grant management, and admin workflows—hard-isolated from live PHI message payloads and blobs.
  - `joy-connect-viewer`: separate least-privilege BFF and Lit 3 web UI for operations dashboards, message search, and PHI-gated payload inspection—hard-isolated from script debugging, flow mutations, audit logs, and security administration.
  - `joy-connect-mllp-proxy` *(optional)*: edge MLLP/TCP TLS/mTLS tunnel proxy with optional SHA-256 certificate pinning.
- **Flow DAG & Sandboxed Scripting**:
  - Multi-stage Flow DAG execution (Preprocess → Filter → Transform → Route) with pooled Lua 5.1 (`gopher-lua`) and JavaScript (`goja`) runtimes.
  - Three script sandbox modes: `inprocess` (pooled VMs), `wasm` (`wazero` WASI guests), and `subprocess` (isolated `script-worker` process).
- **Storage, Search & Retention**:
  - Embedded SQLite (WAL) control plane and live store by default, or PostgreSQL with active-active HA cluster coordination (`[cluster]`).
  - Zstd-compressed Parquet message archives with per-field Bloom filters and stage trigram indexes for fast pruned search, plus an AES-256-GCM content-addressed blob store.
  - Tamper-evident hash-chained audit database (`audit.db` or PostgreSQL) and encrypted complete backups with offline manifest verification.
- **Healthcare Security & Governance**:
  - Local Argon2id authentication + TOTP MFA + WebAuthn/Passkeys (with step-up auth), OIDC (PKCE HTTP endpoints), and LDAP/LDAPS (`StartTLS`).
  - Fine-grained RBAC with six immutable built-in roles (`viewer`, `operator`, `phi-reader`, `flow-developer`, `auditor`, `admin`), `separate_phi_duty`, `require_access_reason`, and `four_eyes` dual-control approvals.

## Binaries & Default Ports

| Binary | Role | Default Listen / Dev Port | Config Env Prefix |
| --- | --- | --- | --- |
| `joy-connect-engine` | Headless integration engine & CLI | `:8443` (`server.http.listen`) | `JOY_CONNECT_` |
| `joy-connect-designer` | Authoring BFF & Lit SPA (no PHI access) | `:8444` (dev UI `:5173`) | `JOY_CONNECT_DESIGNER_` |
| `joy-connect-viewer` | Ops & message viewer BFF & Lit SPA | `:8445` (dev UI `:5174`) | `JOY_CONNECT_VIEWER_` |
| `joy-connect-mllp-proxy` | Edge MLLP/TCP TLS tunnel proxy | Per `[[tunnels]]` config | `JOY_CONNECT_PROXY_` |
| `joy-connect-allinone` | All-in-one container supervisor (Engine + Designer + Viewer) | `:8444` (Designer), `:8445` (Viewer), `127.0.0.1:8443` (Engine) | `JOY_CONNECT_*` |
| `joy-connect-bench` | Scale, latency & bounded-memory benchmarks | CLI | — |

## Quick Start

### Option 1: All-in-One Container (Fastest)

Run `joy-connect-engine`, `joy-connect-designer`, and `joy-connect-viewer` together in a single non-root distroless image with zero manual config files:

```sh
# Docker
docker run -d --name joy-connect \
  -p 8444:8444 -p 8445:8445 -p 6661:6661 \
  -e JOY_CONNECT_INSTALL_DEMOS=true \
  -v joy-connect-data:/var/lib/joy-connect \
  ghcr.io/pjlammertyn/joy-connect-all-in-one:latest

# Or Podman
podman run -d --name joy-connect \
  -p 8444:8444 -p 8445:8445 -p 6661:6661 \
  -e JOY_CONNECT_INSTALL_DEMOS=true \
  -v joy-connect-data:/var/lib/joy-connect:Z \
  ghcr.io/pjlammertyn/joy-connect-all-in-one:latest
```

On first start the supervisor creates an isolated `master.key` (outside `data/`), an internal mTLS CA, and valid configs inside `/var/lib/joy-connect`. Open **Designer** at `https://localhost:8444` to create the initial admin user (accept the self-signed certificate warning once), and **Viewer** at `https://localhost:8445`. Supply custom TLS certs via `JOY_CONNECT_DESIGNER_TLS_{CERT,KEY}` / `JOY_CONNECT_VIEWER_TLS_{CERT,KEY}` or extra SANs via `JOY_CONNECT_TLS_HOSTS`.

> For production deployments, prefer the split-container [Podman Quadlet](docs/podman-quadlet.md) topology so Designer, Viewer, and Engine remain isolated across separate origins and hosts.

### Option 2: Edge MLLP Proxy (Download, Unzip & Run)

Ready-to-run `.zip` bundles for `joy-connect-mllp-proxy` are published on every GitHub Release for **Linux (`amd64`, `arm64`)**, **Windows (`amd64`)**, and **macOS (`amd64`, `arm64`)**. Each archive includes the binary, a ready-to-edit `mllp-proxy.toml`, `README.txt`, `LICENSE`, and the OS service helper (`joy-connect-mllp-proxy.service` on Linux, `install-service.ps1` on Windows):

```sh
unzip joy-connect-mllp-proxy-v*-linux-amd64.zip
cd joy-connect-mllp-proxy-v*-linux-amd64
# Edit mllp-proxy.toml (listen, target, TLS certs/CA)
./joy-connect-mllp-proxy check --test-tls
./joy-connect-mllp-proxy run   # reads ./mllp-proxy.toml by default
```

### Option 3: Build from Source

Requires **Go 1.26+** and **Node.js 22+** (for building the embedded Lit web assets).

```sh
# 1. Install and build the Designer & Viewer frontend assets (embedded into Go BFFs)
npm --prefix web ci --ignore-scripts
npm --prefix web run build

# 2. Build embedded WASI script guests, verify dependencies, run static checks, tests, and build static binaries (CGO_ENABLED=0)
#    (make vet/test/build automatically run `make build-wasm-guests` to generate the gitignored *.wasm guests)
make check-deps vet test build

# 3. Validate an engine configuration and inspect effective redacted settings
./dist/joy-connect-engine check --config configs/joy-connect.example.toml
```

For step-by-step local development (loopback mode, Windows/Linux data-directory permissions, VS Code launch configurations, and hot-reload web dev servers), see the [Development Guide](docs/development.md).

## Documentation

- [Architecture Guide](docs/architecture.md) — system topology, message & storage lifecycle, BFF/RBAC security model, script sandboxing, HA clustering, and codebase map (with Mermaid diagrams).
- [Configuration Reference](docs/configuration.md) — complete parameter-by-parameter reference for `joy-connect.toml`, `designer.toml`, `viewer.toml`, and `mllp-proxy.toml`, including env overrides, validation rules, and [TOML example templates](configs/).
- [Development Guide](docs/development.md) — prerequisites, local setup, build tags (`slim`, `interop`, `wasip1`), frontend workflow, VS Code setup, and CI gates.
- [Operations, Security & Hardening Guide](docs/operations.md) — production topology, key custody/rekeying, encrypted backups, GitOps flows, and service installation.
- [Podman Quadlet Deployment Guide](docs/podman-quadlet.md) — rootful/rootless distroless container deployment with `systemd` and Podman secrets.
- [Testing, Benchmarks & Container Interop](docs/testing-and-benchmarks.md) — `joy-connect-bench` scale targets, microbenchmarks, and `deploy/interop/compose.yml`.
- [Dependency Allow-List & Policy](docs/dependencies.md) — vetted Go and npm dependencies enforced by `checkdeps` and CycloneDX SBOM generation.
- [Architecture Decision Records](docs/adr/) — project ADRs (`0001`–`0008`).
- [Flows, Engine & Cross-Flow Links](docs/flows-and-engine.md) — Flow DAG model, message lifecycle, stages, maps, metadata columns, cross-flow links, and GitOps YAML format.
- [Connectors & Data Types](docs/connectors-and-datatypes.md) — HL7 v2/JSON/XML/FHIR/DICOM data types, cross-type conversion, MLLP/Proxy, File/VFS, DB, SMTP, Document Writer, Web Services, FHIR, DICOM, and Script connectors.
- [Scripting, Standard Library & Debugging](docs/scripting-and-libraries.md) — Lua/JS sandboxing, `msg`/`ctx` APIs, connection profiles and standing Flow Grants, modules, `std.*` packs, custom libraries, lint rules, and interactive debugging.
- [Storage, Parquet Archives & Search](docs/storage-and-search.md) — SQLite/PostgreSQL live store, Zstd Parquet archives, content-addressed encrypted blobs, fast pruned search, retention, and erasure.
- [REST/SSE API, RBAC, Security & Audit](docs/api-and-security.md) — API conventions, authentication, RBAC permission matrix, **Flow Grants vs. Four-Eyes Approvals**, SSE events, hardening, tamper-evident audit log, and [OpenAPI schema](docs/openapi.json).
- [Web GUI Reference](docs/gui.md) — split-origin Designer & Viewer architecture, views, `<jc-data-table>`, HL7 viewer, accessibility, and localization.

## Support

Joy Connect is open-source (MPL-2.0) and built independently. If it saves your team time or infrastructure cost, consider buying a coffee:

[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-buymeacoffee.com%2Fpjlammerty5-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=000000)](https://buymeacoffee.com/pjlammerty5)
