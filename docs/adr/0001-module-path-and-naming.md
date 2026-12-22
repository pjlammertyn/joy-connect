# ADR 0001 — Module Path and Product Naming

Status: accepted
Date: 2026-12-11
Deciders: Project owner

## Context

SPEC.md §1.1, §12.3, and `docs/plan/m0-g0.md` §11 (Decision D1) require locking down the Go module path and binary naming before WP0.1.

## Decision

- Go module path: `github.com/pjlammertyn/joy-connect`
- Product name: `joy-connect`
- Release binaries (`SPEC.md` §2.4, §12.3):
  - `joy-connect-engine` (`cmd/joy-connect-engine`)
  - `joy-connect-designer` (`cmd/joy-connect-designer`)
  - `joy-connect-viewer` (`cmd/joy-connect-viewer`)
  - `joy-connect-mllp-proxy` (`cmd/joy-connect-mllp-proxy`)

## Consequences

- All internal packages import under `github.com/pjlammertyn/joy-connect/internal/...`.
- Zero dependency budget impact.

## Evidence

- Confirmed via project owner decision for M0 Wave 1–2.
