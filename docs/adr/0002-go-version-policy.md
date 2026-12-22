# ADR 0002 — Minimum Go Version Policy

Status: accepted
Date: 2026-12-11
Deciders: Project owner

## Context

`SPEC.md` §2.3 specifies Go ≥ 1.23 (`slog`, generics, `iter`, `net/http` `ServeMux` method/pattern routing). `docs/plan/m0-g0.md` S0.6 also notes `http.Protocols` (h2c) availability and `CGO_ENABLED=0` cross-compilation.

## Decision

- Set `go 1.26.0` in `go.mod` (satisfies ≥ 1.23 and the minimum toolchain required by `modernc.org/sqlite v1.64.0`, and provides `http.Protocols` and `testing/synctest` / `os.Root` stdlib enhancements).
- All release and CI builds use `CGO_ENABLED=0` (`SPEC.md` §2.2).

## Consequences

- Allows stdlib HTTP/2 cleartext configuration and modern stdlib crypto/testing helpers without third-party dependencies.
- Requires Go 1.26+ toolchain in CI and contributor environments (verified locally on `go1.27.3 windows/amd64`).

## Evidence

- Local toolchain: `go1.27.3 windows/amd64`.
