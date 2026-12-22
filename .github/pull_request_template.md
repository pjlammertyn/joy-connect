## Summary
<!-- What does this PR change and which work package / spec section does it implement? -->

## Spec & Architecture
- [ ] Spec files updated in the same PR if behaviour changed (`SPEC.md`, `docs/spec/*.md`)
- [ ] ADR added under `docs/adr/` if this affects multiple packages or dependencies
- [ ] `docs/dependencies.md` updated if any module was added/upgraded

## Security Note (required for security-critical paths in `CODEOWNERS`)
<!-- Threat list, assumptions, and mitigations -->
- Not applicable / Threat note:

## Definition of Done (`docs/plan/m0-g0.md` §2.8)
- [ ] Acceptance criteria met
- [ ] Tests written and green under `-race`
- [ ] Statement coverage meets package threshold (§8.1)
- [ ] `go vet`, `staticcheck`, `govulncheck`, and `make check-deps` clean
- [ ] Package `doc.go` and docs updated
- [ ] Metrics and structured logging added where specified (no secrets/PHI logged)
- [ ] No TODOs without a linked issue
