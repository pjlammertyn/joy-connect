# Package spec: `internal/library` (code libraries, snippets, templates)

Parent: `SPEC.md` §5.5 (Code Template Libraries), §10.2 (GUI), `script.md` §12 (`require`), `luastd.md` §14 (shipped packs, annotations, mocks).
Status: Draft v0.1. This spec **replaces and extends** SPEC §5.5. Behavioural contract; tests in §11 are the acceptance criteria.

---

## 1. Scope and goals

Users build up a reusable body of Lua: helper functions, whole modules, editor snippets, and flow/rule skeletons. The library system provides **authoring, versioning, testing, sharing and safe deployment** of that material.

Goals:

1. **Reuse without surprises:** a deployed flow never changes behaviour because someone edited a library (versions are immutable once published; flows pin them).
2. **First-class tests:** libraries ship with Lua tests runnable in the GUI, the CLI and CI, against mocks (no live systems).
3. **GitOps-friendly:** libraries are plain files in a directory layout; import/export/sync with Git is a file copy.
4. **Discoverable:** documentation, search, "where used", editor autocompletion from annotations.
5. **Least privilege preserved:** libraries inherit the calling flow's grants; they cannot widen the sandbox (`luastd.md` §2.3).
6. **Small and dependency-free:** stdlib + in-repo only (zip, YAML via the existing YAML dependency).

Non-goals (v1): a public marketplace, binary/native extensions, per-user private forks with merge workflows (copy-and-diff only), cross-instance synchronization service.

---

## 2. Concepts

| Term | Meaning |
|---|---|
| **Library** | A named, versioned package of material (`acme.hl7`, `team.billing`). Namespaced `[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*`. Prefix `std.` is reserved for shipped packs. |
| **Module** | A Lua file inside a library, loadable with `require("<library>.<module>")`. |
| **Snippet** | An editor insertion template (not executed by the engine) with tab stops. |
| **Template** | A larger skeleton: a *rule template* (list of rules, `script.md` §14) or a *flow template* (flow YAML with parameters). |
| **Test** | A Lua file executed by the test runner against mocks. |
| **Version** | Semantic version `MAJOR.MINOR.PATCH` (+ optional `-prerelease`). Published versions are **immutable**; a **draft** is the mutable working copy. |
| **Pin** | A flow's reference to a library version (or range). |
| **Scope** | `global` (visible to all flows users may edit) or `flow` (private to one flow, not shareable; stored inside the flow definition revision). |

---

## 3. Library kinds and ownership

| Kind | Source | Editable | Notes |
|---|---|---|---|
| `std.*` | embedded in the binary (`luastd.md` §14.1) | no (read-only) | versioned with the engine; users fork via **Copy as…** |
| user library (global) | created in GUI/API/files | per RBAC | has drafts and published versions |
| flow-private | flow editor "Local code" | with the flow | no versioning of its own (it is part of the flow revision); cannot be required by other flows |

RBAC (extends SPEC §11.1): `library:read` (all developers), `library:write` (create/edit drafts: `flow-developer`), `library:publish` (publish a version: `flow-developer` for their own libraries, `admin` for any), `library:delete` (admin), `library:approve` (optional **review gate**: when `library.require_review=true`, publishing requires approval by a different user with `library:approve`). Every publish/delete/approve is audited with the content hash.

---

## 4. Directory and file format (on disk, in import/export, in Git)

```
libraries/
  acme.hl7/
    library.yaml                 # manifest
    modules/
      patient.lua                # require("acme.hl7.patient")
      util/dates.lua             # require("acme.hl7.util.dates")
    snippets/
      get-patient.lua            # editor snippet (front matter in a leading Lua comment block)
    templates/
      adt-normalize.rules.yaml   # rule template
      adt-to-json.flow.yaml   # flow template
    tests/
      patient_test.lua
      fixtures/adt_a01.hl7
    docs/
      README.md
```

### 4.1 `library.yaml`

```yaml
name: acme.hl7
version: 1.4.0                  # of the draft being exported / the published version
title: ACME HL7 helpers
description: Patient and date helpers used by ADT flows
license: Proprietary            # free text / SPDX
authors: [ "integration-team" ]
tags: [hl7, adt]
engine: ">=1.0 <2.0"            # engine version range this library supports
requires:                       # capability declarations (informational + checked at deploy, §6.3)
  profiles:
    - { type: db,   modes: [read], purpose: "patient lookup (module acme.hl7.patient)" }
  modules: [json, hl7, lookup]  # native modules used (checked against the build)
depends:                        # other libraries
  - { name: std.hl7util, range: "^1.0" }
  - { name: acme.common, range: ">=2.1 <3" }
exports:                        # optional: public API listing for docs/lint; default = everything returned by require
  - acme.hl7.patient
deprecated: false
```

### 4.2 Module files

A module is a Lua chunk that **returns a table** (or function). Top-level code may only define locals, functions and constants; top-level calls to `ctx`, `msg`, external modules or `os`-like functions are rejected by lint `L010` and fail at load (modules load in a definition-only environment, `script.md` §3 step 4 / §12). Doc annotations (§8) precede public functions.

### 4.3 Snippet files

```lua
--[[ joy-connect-snippet
name: Get patient fields
prefix: pidget
description: Read common PID fields into a table
scope: transformer,filter        # script kinds where it is offered
tags: [hl7, pid]
]]
local ${1:p} = {
  mrn    = msg:get("PID.3.1"),
  family = msg:get("PID.5.1"),
  given  = msg:get("PID.5.2"),
}
${0}
```

Placeholders use LSP snippet syntax (`${1:default}`, `${2|a,b,c|}`, `$0` final cursor). Snippets are text only and never executed by the engine.

### 4.4 Tests and fixtures

`tests/*_test.lua` (§7). Fixtures are arbitrary files under `tests/fixtures/` (≤ 5 MiB per library, synthetic data only — the GUI shows a PHI reminder on upload).

### 4.5 Limits

Library ≤ 2 MiB total source; module ≤ 512 KiB; ≤ 500 files; ≤ 100 versions retained per library (older unpinned versions may be pruned by `admin`, pinned ones never).

---

## 5. Versioning and lifecycle

### 5.1 States

```mermaid
stateDiagram-v2
  DRAFT: DRAFT (mutable, one per library per editor branch)
  PUBLISHED: PUBLISHED x.y.z (immutable)
  DEPRECATED: DEPRECATED (usable, warns)
  YANKED: YANKED (not selectable for new pins, existing pins keep working)

  DRAFT --> PUBLISHED: publish
  PUBLISHED --> DEPRECATED: deprecate
  PUBLISHED --> YANKED: yank
```

- **Publish** requires: manifest valid, all modules compile and pass lint with no errors, tests pass (unless `--skip-tests` by admin, recorded), dependency ranges resolvable, version greater than all existing versions (semver order), and (if enabled) review approval. The published artifact is stored as an archive with a **SHA-256 content hash** over a canonical form (sorted file list, normalized `\n` line endings, manifest without volatile fields); the hash is recorded in the audit log and shown in the GUI.
- **Semver guidance (enforced partially):** removing/renaming a function from `exports`/the returned table of a module, or changing a documented parameter list, is detected by an **API diff** (§8.3) and requires a MAJOR bump (publish rejected otherwise unless forced by admin).
- **Drafts** may be saved with failing tests; they are never usable by deployed flows (only by the editor's "run with draft" test mode, §9).
- **Yanking** hides a version from pickers and raises an alert on flows pinned to it (they keep running).

### 5.2 Pins and resolution

A flow lists libraries it uses:

```yaml
spec:
  libraries:
    - { name: acme.hl7,  version: 1.4.2 }       # exact pin (default when adding via GUI)
    - { name: std.hl7util, range: "^1.0" }     # range: resolved to the highest matching published version at DEPLOY time, then frozen in the deployment record
```

- Resolution happens at **deploy**; the resolved set (name → version + content hash, including transitive `depends`) is stored with the deployment and shown in the GUI. Running flows **never** change when a new version is published.
- Transitive dependencies: a single version per library per flow (no diamond duplication); conflicts (two incompatible ranges) fail the deploy with a clear message listing the paths.
- `require("acme.hl7.patient")` resolves **only** to modules in libraries in the flow's resolved set (plus native modules). Anything else → `module 'x' not found`.
- Stale detection: when a newer compatible version exists for a pinned library, the flow list shows "update available" with a diff view (§8.3); updating is an explicit edit that bumps the flow revision.

### 5.3 Deprecation

`deprecated: true` in a published version (set by a *patch* publish or by an admin flag without new content). Using a deprecated library logs a lint warning `L011` at save and an INFO event at deploy.

---

## 6. Runtime behaviour

### 6.1 Loading

Per `script.md` §12: libraries are loaded **once per VM**, modules executed in a fresh definition-only environment with the same allowed globals as the caller (no `msg`/`ctx`), return values cached per VM. Module chunk text and compiled protos are cached by **content hash** (shared across VMs and flows using the same version).

### 6.2 Inheritance of limits and grants

Library code runs inside the caller's invocation: same wall-clock `Timeout`, same limits, same grants (`luastd.md` §2.3–2.4), same error model. A library cannot raise its own limits or grant itself profiles.

### 6.3 Capability declarations (`requires`)

At deploy, the engine compares each resolved library's `requires.profiles` with the flow's grants:

- Missing grant → **deploy warning** (not failure) by default, because a library may use a profile only in rarely taken branches; `library.strict_requires=true` makes it a **failure**.
- Declarations feed the GUI ("this library needs db read access to a profile") and the approval UI for grants.
- `requires.modules` must exist in the build (e.g., `db` driver availability), else deploy fails.

### 6.4 Isolation between libraries

Modules share nothing except what they return and the thread-safe maps/`kv` (explicit). A module must not mutate tables returned by other modules (not enforced; documented; lint `L012` flags assignments to fields of `require`d tables).

---

## 7. Test runner

### 7.1 Test file format

```lua
local patient = require("acme.hl7.patient")
local t = test            -- injected in test runs only

t.case("extracts MRN and name", function()
  local msg = hl7.parse(t.fixture("adt_a01.hl7"))
  local p = patient.get(msg)
  t.eq(p.mrn, "12345")
  t.eq(p.family, "Doe")
end)

t.case("looks up the ward name", function()
  mock.db("hisdb"):expect("SELECT name FROM ward WHERE code = :c", {c = "W1"}):returns({{name = "Cardiology"}})
  t.eq(patient.ward_name("W1"), "Cardiology")
end)

t.case("rejects bad input", function()
  t.error(function() patient.get(nil) end, "message expected")   -- substring match
end)
```

Assertions: `t.eq(a, b)` (deep equal, shows diff), `t.neq`, `t.ok(v)`, `t.fail(msg)`, `t.error(fn[, pattern])`, `t.matches(s, regexp)`, `t.close(a, b, eps)`, `t.contains(tbl_or_str, x)`; helpers `t.fixture(name)` (file under `tests/fixtures/`), `t.parametrize(cases, fn)`, `t.skip(reason)`, `t.before_each(fn)`, `t.after_each(fn)`.

### 7.2 Execution environment

- Same sandbox/limits as production, **plus** the `test` and `mock` modules (not available otherwise).
- All external modules are replaced by mocks: any call without a registered expectation **fails the test** (no accidental live calls). `time.now()` returns a fixed clock (`mock.clock(...)` to change). `uuid`/random sources are seeded per test.
- Each `t.case` runs in a **fresh VM** and environment; cases run in file order, files in lexical order; per-case timeout 5 s (configurable ≤ 60 s); per-library 5 min.
- Results: `{library, version|draft, file, case, status: pass|fail|error|skip, duration_ms, message, line, diff}`; JUnit XML and JSON outputs from the CLI.
- **Coverage:** line coverage per module through the compiler's line info (interpreter hook is unavailable in `gopher-lua`; implemented by **instrumenting the AST** at load in test mode: statement-level counters). Reported in GUI/CLI; optional threshold in `library.yaml` (`min_coverage: 70`) enforced at publish.

### 7.3 CLI and CI

```
joy-connect lib test    <dir|name> [--draft] [--junit out.xml] [--coverage] [--filter pattern]
joy-connect lib lint    <dir|name>
joy-connect lib pack    <dir> -o acme.hl7-1.4.0.joy-connectlib        # canonical archive + hash
joy-connect lib publish <file.joy-connectlib | dir> [--server URL --token T]
joy-connect lib diff    <nameA@verA> <nameB@verB>
joy-connect lib import  <dir|file>      joy-connect lib export <name>[@ver] -o dir
```

The CLI runs fully offline (no server) for `test`, `lint`, `pack`, `diff`, enabling Git-based CI.

---

## 8. Documentation, annotations, editor integration

### 8.1 Annotations

LuaLS-compatible comments:

```lua
---Returns the patient's identifying fields.
---@param msg Document HL7 message (ADT/ORU)
---@return {mrn: string, family: string, given: string} patient
function M.get(msg) ... end
```

Supported tags: `---@param`, `---@return`, `---@class`, `---@field`, `---@alias`, `---@deprecated`, `---@see`, `---@example` (rendered in docs and used by a **doctest** option: `---@example` blocks marked `--> expected` are executed in the test runner when `doctest: true`).

### 8.2 Editor features (GUI)

- Autocomplete and hover for native modules (embedded stubs), shipped packs, and the flow's resolved libraries; signature help; go-to-definition into library modules (read-only view for published, editable for drafts).
- Snippet insertion by `prefix` with tab stops; snippets filtered by `scope` (script kind).
- **"Extract to library"**: select code in a flow script → create/extend a module (the selection becomes a function with detected free variables turned into parameters; user confirms).
- **"Where used"**: flows (and versions) referencing a library/function (static scan of `require("lib.mod")` and `mod.fn` use; best effort for functions).
- Inline lint (§10) and test results for the open module (run-on-save for drafts).
- Docs viewer: rendered `README.md`, generated API reference (from annotations), changelog (from published versions' `notes`).

### 8.3 Diff and API diff

`diff` shows file-level and line-level changes between two versions or draft vs published. **API diff** computes: added/removed/renamed (heuristic by signature similarity) public functions, parameter-list changes, `exports` changes; used for the semver check (§5.1) and the "update available" view.

---

## 9. Draft testing in flows ("run with draft")

In the script tester (`script.md` §13 / SPEC §10.5) the user may select **draft versions** of libraries for a one-off run (test mode only; external modules mocked unless **live mode** is enabled by an admin per profile for that user session with a warning, audited). Deployed flows cannot reference drafts.

---

## 10. Lint rules (library-specific, in addition to `script.md` §11)

| Code | Severity | Rule |
|---|---|---|
| `L010` | error | top-level side effects in a module (calls other than constant-safe builtins, use of `msg`/`ctx`, external modules) |
| `L011` | warning | use of a deprecated library/function |
| `L012` | warning | mutation of a table obtained from `require` |
| `L013` | warning | public function without annotations |
| `L014` | warning | global variable assignment (shared with `L002`, error in modules) |
| `L015` | error | `require` of a library not in `depends` |
| `L016` | warning | `requires.profiles` missing for a literal profile name used in code |
| `L017` | info | module exceeds 800 lines / function exceeds 120 lines |

---

## 11. Storage, API and security

### 11.1 Tables (control-plane SQLite)

```sql
CREATE TABLE libraries (name TEXT PRIMARY KEY, title TEXT, description TEXT, tags TEXT, owner TEXT,
                        deprecated INTEGER DEFAULT 0, created_at INTEGER, updated_at INTEGER);
CREATE TABLE library_versions (name TEXT NOT NULL, version TEXT NOT NULL, state TEXT NOT NULL, -- published|yanked|deprecated
                        content_hash BLOB NOT NULL, archive BLOB NOT NULL, manifest_json TEXT NOT NULL, notes TEXT,
                        published_by TEXT, published_at INTEGER, approved_by TEXT,
                        PRIMARY KEY (name, version));
CREATE TABLE library_drafts (name TEXT NOT NULL, branch TEXT NOT NULL DEFAULT 'main', files_json TEXT NOT NULL,
                        base_version TEXT, updated_by TEXT, updated_at INTEGER, PRIMARY KEY (name, branch));
CREATE TABLE library_pins (flow_id TEXT NOT NULL, revision INTEGER NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
                        content_hash BLOB NOT NULL, spec TEXT NOT NULL, PRIMARY KEY (flow_id, revision, name));
CREATE TABLE library_test_runs (id INTEGER PRIMARY KEY, name TEXT, version TEXT, started_at INTEGER, summary_json TEXT);
```

Archives are the canonical `.joy-connectlib` (deterministic zip: sorted entries, fixed timestamps, `\n` endings), ≤ 2 MiB.

### 11.2 API (`/api/v1/libraries`, `/api/v1/library-versions`, `/api/v1/debug/library-sessions`, OpenAPI from the route registry)

```
GET/POST /libraries                         GET /libraries/{name}                 DELETE (admin)
GET/PUT  /libraries/{name}/draft            (files as JSON map or multipart zip)
POST     /libraries/{name}/draft/lint       POST /libraries/{name}/draft/test     GET .../test-runs/{id}
POST     /libraries/{name}/publish          (body: version, notes)                POST .../versions/{v}/yank | /deprecate | /approve
GET      /libraries/{name}/versions[/{v}]   GET .../versions/{v}/archive          GET .../diff?from=&to=
GET      /libraries/{name}/used-by          POST /libraries/import | GET /libraries/{name}/export?version=
GET      /snippets?scope=&q=                (flattened search over snippets of libraries visible to the user)
GET      /library-index                     (names, versions, tags, docs excerpts for the GUI picker)

# Active versioned library authoring & simulation endpoints:
GET/POST /library-versions                                     (list std.* + custom; save draft; 409 on published version)
POST     /library-versions/{name}/{version}/publish            (transition draft to immutable published)
POST     /library-versions/{name}/{version}/test               (run offline Lua unit tests with optional mocks)
GET      /library-versions/{name}/where-used                   (find referencing flows and peer libraries)
DELETE   /library-versions/{name}/{version}                    (delete single version; forbids std.*)
DELETE   /library-versions/{name}                              (delete all versions of a custom library; forbids std.*)
POST     /debug/library-sessions                               (live simulation & interactive Lua debugger; Designer BFF only)
```

Deployed flows, `DryRunScript`, and interactive debug sessions resolve `require(...)` via `engine.Manager.publishedLibraries`, merging embedded `std.*` packs, legacy `livestore` published libraries, and published `library_versions` (newest published version wins).

### 11.3 Security

- Library code is **reviewed code**: RBAC and optional approval gate (`library.require_review`); published content hash recorded; deploys record the hashes actually running.
- No library function can read the source of other libraries at runtime; no dynamic code loading (`load` absent).
- Imports: archives are untrusted input — path traversal in zip entries rejected, size/entry limits enforced, executed only after lint+compile in the sandbox; an imported library is created as **draft** until published by a permitted user.
- Optional **signature verification**: `library.trusted_keys` (ed25519 public keys); archives with a detached signature (`.sig`) are marked "verified by <key id>"; with `library.require_signed_imports=true` unsigned imports are rejected.
- PHI: fixtures must be synthetic; the GUI warns on upload; `fixtures` are excluded from search indexing and from `GET /library-index`.
- Audit: create/edit draft (hash only), publish, yank, delete, approve, import/export, pin changes.

---

## 12. GUI summary

**Libraries & Packs** view: two-column layout with a searchable **Custom Libraries** sidebar (`+ New` popup dialog, version/status badges, delete-library confirmation, collapsible read-only `std.*` built-in packs) and four full-height tabs: **Module Code** (Lua highlighting, line numbers, reference panel, clickable breakpoint gutter), **Unit Tests** (auto-saves dirty drafts before running), **Simulate & Debug** (exported function picker, Lua call harness + live-synced module editors with breakpoint gutters, VS Code-style debug controls, locals, call stack, watch evaluation, logs, and return value), and **Versions** (selected library version list + full-height colored side-by-side diff viewer with `Module Code | Unit Tests` and `All lines | Changes only` toggles, Load into Draft and Delete confirmations). Published versions are immutable and expose **Edit as New Version** (pre-filled with the next patch semver).

---

## 13. Tests and acceptance

1. **Manifest/archive:** parsing, validation errors, canonical hash stability (same files, different order/timestamps → same hash), zip-slip/oversize/bomb vectors rejected.
2. **Resolution:** semver range vectors (`^1.2`, `~1.2.3`, `>=1 <3`, prerelease handling), transitive resolution, conflict detection with readable path output, deterministic result, frozen at deploy, unaffected by later publishes.
3. **Lifecycle:** draft → publish (tests/lint gates), immutability (any attempt to modify a published version fails), yank/deprecate effects, review gate, API-diff semver enforcement vectors.
4. **Runtime:** `require` confinement (not in set → not found), module cache per VM and by content hash, definition-only load (side-effect modules rejected), grant inheritance (library calling `db.open` without grant → `kind="grant"`), identical limits as caller.
5. **Test runner:** every assertion type, fresh VM per case, mock enforcement (unexpected external call fails), fixed clock, timeouts, JUnit output, coverage instrumentation correctness (known coverage fixtures), doctest examples.
6. **Editor/API:** autocomplete data generation from annotations (golden JSON), snippet parsing (tab stops, choices, escapes), where-used scanner vectors, "extract to library" transformation vectors (free-variable detection).
7. **Security:** RBAC matrix, signature verification (valid/invalid/unknown key), import of hostile archives, audit entries present, no PHI/secret leakage in test output (canary test).
8. **Shipped packs:** every `std.*` pack has its own tests run in CI with ≥ 85 % coverage, API stability check against the previous engine release (no removals without major bump).
9. **Fuzz:** `FuzzManifest`, `FuzzSemverRange`, `FuzzSnippet`, `FuzzArchive`.
10. **Acceptance:** all green under `-race`; `joy-connect lib test|lint|pack|diff` work offline; a sample library (`examples/libraries/acme.hl7`) with modules, snippet, template and tests passes CI and is used by the end-to-end test (deploy flow pinned to it, deploy-time resolution recorded, new version published afterwards does not alter the running flow).

### Amendments elsewhere

1. `script.md` §12: add pins/resolution (§5.2) and content-hash caching (§6.1); lint codes `L007`–`L017` registry shared.
2. `SPEC.md` §5.5: now refers to this file; §10.2 list *Code libraries* → **Libraries**; §9 API list gets `/libraries`, `/snippets`.
