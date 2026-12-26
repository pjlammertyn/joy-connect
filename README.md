<!-- SPDX-License-Identifier: MPL-2.0 -->

# Joy Connect

Joy Connect is a pure-Go (`CGO_ENABLED=0`), static-binary healthcare integration engine for HL7 v2 (MLLP), FHIR R4/R5, DICOM (DIMSE and DICOMweb), File (local, SFTP, SMB with Kerberos), and HTTP/SOAP/GraphQL/gRPC workflows.

## Key Highlights

- **Isolated Multi-Binary Topology**:
  - `joy-connect-engine` (or SQLite-only `-tags slim` build `joy-connect-engine-slim`): headless integration engine, connectors, Flow DAG runtime, script sandbox, storage, auth/RBAC, audit log, and API server.
  - `joy-connect-designer`: standalone Backend-for-Frontend (BFF) and Lit 3 web UI for Flow DAG authoring, Lua/JS script editing, connection/grant management, and admin workflows—hard-isolated from live PHI message payloads and blobs.
  - `joy-connect-viewer`: separate least-privilege BFF and Lit 3 web UI for operations dashboards, message search, audit verification, and PHI-gated payload inspection—hard-isolated from script debugging and flow mutations.
  - `joy-connect-mllp-proxy` *(optional)*: edge MLLP/TCP TLS/mTLS tunnel proxy with optional SHA-256 certificate pinning.
- **Flow DAG & Sandboxed Scripting**:
  - Multi-stage Flow DAG execution (Preprocess → Filter → Transform → Route) with pooled Lua 5.1 (`gopher-lua`) and JavaScript (`goja`) runtimes.
  - Three script sandbox modes: `inprocess` (pooled VMs), `wasm` (`wazero` WASI guests), and `subprocess` (isolated `script-worker` process).
- **Storage, Search & Retention**:
  - Embedded SQLite (WAL) control plane and live store by default, or PostgreSQL with active-active HA cluster coordination (`[cluster]`).
  - Zstd-compressed Parquet message archives with per-field Bloom filters and stage trigram indexes for fast pruned search, plus an AES-256-GCM content-addressed blob store.
  - Tamper-evident hash-chained audit database (`audit.db` or PostgreSQL) and encrypted complete backups with offline manifest verification.
- **Healthcare Security & Governance**:
  - Local Argon2id authentication + TOTP MFA + WebAuthn/Passkeys (with step-up auth), OIDC (PKCE), and LDAP/LDAPS (`StartTLS`).
  - Fine-grained RBAC with six immutable built-in roles (`viewer`, `operator`, `phi-reader`, `flow-developer`, `auditor`, `admin`), `separate_phi_duty`, `require_access_reason`, and `four_eyes` dual-control approvals.

## Binaries & Default Ports

| Binary | Role | Default Listen / Dev Port | Config Env Prefix |
| --- | --- | --- | --- |
| `joy-connect-engine` | Headless integration engine & CLI | `:8443` (`server.http.listen`) | `JOY_CONNECT_` |
| `joy-connect-designer` | Authoring BFF & Lit SPA (no PHI access) | `:8444` (dev UI `:5173`) | `JOY_CONNECT_DESIGNER_` |
| `joy-connect-viewer` | Ops & message viewer BFF & Lit SPA | `:8445` (dev UI `:5174`) | `JOY_CONNECT_VIEWER_` |
| `joy-connect-mllp-proxy` | Edge MLLP/TCP TLS tunnel proxy | Per `[[tunnels]]` config | `JOY_CONNECT_PROXY_` |
| `joy-connect-bench` | Scale, latency & bounded-memory benchmarks | CLI | — |

## Quick Start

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
- [Specifications](SPEC.md) & [Subsystem Specs](docs/spec/) — normative specifications across API, engine, connectors, data types, scripting, and GUI.
