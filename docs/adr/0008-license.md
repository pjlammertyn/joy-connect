# ADR 0008 — Repository License

Status: accepted
Date: 2026-12-11
Deciders: Project owner

## Context

`docs/plan/m0-g0.md` §11 (Decision D3) and `SPEC.md` §17 (R8) require choosing a license before initial code commits.

## Decision

- License the repository under **Mozilla Public License Version 2.0 (`MPL-2.0`)**.
- Store the full license text in `/LICENSE` and include `// SPDX-License-Identifier: MPL-2.0` at the top of Go source files.

## Consequences

- File-level copyleft applies to modifications of Joy Connect source files while permitting static linking and clear third-party compatibility.
- Compatible with stdlib (BSD-3-Clause), `BurntSushi/toml` (MIT), `modernc.org/sqlite` (BSD-3-Clause), `golang.org/x/crypto` (BSD-3-Clause), and Lit (BSD-3-Clause).

## Evidence

- Confirmed via project owner decision.
