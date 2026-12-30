<!-- SPDX-License-Identifier: MPL-2.0 -->

# Web GUI Reference (Designer & Viewer)

Joy Connect ships two separate Lit 3 web applications embedded into dedicated pure-Go BFF binaries (`joy-connect-designer` and `joy-connect-viewer`). Separate origins keep RBAC, CSP, session cookies, and attack surfaces isolated.

For backend BFF route policies and RBAC permissions, see [api-and-security.md](api-and-security.md). For frontend build and test commands, see [development.md](development.md) §6.

---

## 1. Split-Origin Architecture & Stack

- **Stack:** Lit 3, TypeScript, esbuild, zero runtime CSS frameworks, strict CSP (no inline scripts/styles, no `innerHTML` / `unsafeHTML` / `eval`), and automated bundle-isolation checks (`web/scripts/build.mjs`).
- **Bundle isolation:**
  - `joy-connect-viewer` excludes `audit-view`, `jc-security-view`, script editors, and debuggers.
  - `joy-connect-designer` excludes live PHI message browsers and blob viewers.
- **Uniform framing:** every top-level view renders its `<h1>` heading outside `.panel` containers with consistent full-height layouts.
- **Shared Account view (`/account`):** accessed from the top-right user icon (Profile summary, TOTP MFA with disable confirmation, Change Password for local accounts, Personal API Tokens with revoke confirmation).
- **Reusable `<jc-data-table>`:** paged, sortable (server- or client-side), drag-to-reorder, resizable columns with per-view/per-flow `localStorage` persistence and expandable detail rows.

![Joy Connect Shell](images/gui-shell.svg)

---

## 2. Designer Views (`joy-connect-designer`)

Requires `gui:designer`. Navigation keeps **Workspace Map** ahead of **Flows**.

![Workspace Map](images/gui-workspace.svg)

1. **Workspace Map:** interactive multi-workspace canvas (popup dialog to add workspaces). Drag flows to arrange them, save layout, double-click a flow to open it, and draw cross-flow arrows exclusively between `flow-writer` and `flow-reader` nodes (`POST /api/v1/flow-links`).
2. **Flows & Flow Builder:**
   - DAG canvas of `input`, `internal`, and `output` connectors plus per-edge filter/transformer scripts.
   - Adaptive lifecycle buttons (`Start` / `Pause` / `Stop` based on current status), `Deploy` / `Undeploy`, `initial_state` (`started` | `stopped`), editable flow settings (including **Default Script Language**: `Lua` / `JavaScript`) and storage presets on existing flows, and disabled `DAG Valid` state when already valid.
   - Per-step, per-hook, response-transformer, and script-connector language selectors (`Inherit` / `Lua` / `JavaScript`), CodeMirror syntax highlighting/completions/reference snippets for both Lua and JavaScript, and a Visual Rule Builder that compiles to Lua or JavaScript.
   - YAML revision history with full-height colored side-by-side diff, no-op save skipping (no duplicate revisions when unchanged), and confirmation dialog on rollback.
   - **Test & Debug & DAG Debugger (Lua & JavaScript):** read-only input type matching the selected connector, Raw / HL7 Tree toggle after the input selector, smart sample payloads, input-matched preselected script, clickable breakpoints across flow/node/edge/library scripts, VS Code-style controls (`Continue`, `Step Over`, `Step Into`, `Step Out`, `Stop`), paused node highlighting, stack frames, locals/upvalues, maps, metadata, logs, and watch evaluation.

![Flow Builder](images/gui-flow-builder.svg)

3. **Libraries & Packs:** two-column **Custom Libraries** sidebar (add/edit/publish/delete with confirmations, `Lua` / `JavaScript` language selector and badges, `Edit as New Version` for immutable published versions, collapsible read-only `std.*` packs) and four full-height tabs with language-aware editors, stubs, and export extraction: **Module Code** (breakpoint gutter), **Unit Tests**, **Simulate & Debug** (`POST /api/v1/debug/library-sessions`), and **Versions** (colored side-by-side diff).
4. **Connections & Grants:**
   - **Connection Profiles:** structured 8-kind editor (`http`, `fhir`, `db`, `smtp`, `dicom_ae`, `file`, `grpc_descriptors`, `wsdl`), conditional field groups, secret-ref validation (`<datalist>` autocomplete), preserved unknown keys, copyable Lua usage snippet, inline probe results with negotiated `details`, clickable **Used By** grant counts, and delete confirmation.
   - **Flow Grants:** **standing runtime permissions** authorizing a Flow's scripts or connectors to reach a Connection Profile until explicitly revoked. Includes an explanatory banner contrasting them with one-time **Administration → Approvals**, readable flow names, capability chips, `All | Pending | Approved` filter, **Request Grant** dialog, self-approval warning, and **Approve** / **Revoke** confirmations.
5. **Administration:**
   - **Secrets:** write-only AES-256-GCM store (`secret:write` gated) with explanatory banner and delete confirmation.
   - **Storage:** Parquet archive segments table showing `Rows` and `Bytes`.
   - **Approvals:** **one-time administrative sign-off tickets** for `security.four_eyes` actions (`grant:approve` gated, consumed once via `X-Approval-Id`) with an explanatory banner contrasting them with standing **Connections → Flow Grants**.
   - **Alerts:** alert rules and alert events.
   - **DICOM Conformance:** engine DICOM conformance summary.
6. **Audit Log (Designer-only, admin/audit-gated):** tamper-evident hash-chain verification, NDJSON/CSV export, filters (`action`, `flow_id`, search), server-side descending timestamp ordering and paging via `<jc-data-table>`, and expandable **Structured / Raw JSON** event detail inspector (including redacted API query/body parameters).
7. **Security (Designer-only, admin-gated):** **Active Sessions** (`All Users` / `My Sessions`, revoke with confirmation), **Session History** (paged/sortable/searchable `<jc-data-table>`), and **Users** (identity provider status banner, dedicated **Roles** column, secondary button row actions including `Edit Roles`, and Local DB user add/disable/unlock/revoke/delete when `local_auth_enabled` is true).

---

## 3. Viewer Views (`joy-connect-viewer`)

Requires `gui:viewer`. **Audit Log**, **Security**, script debugging, flow editing, and YAML config snapshots are excluded from Viewer.

![Joy Connect Viewer](images/gui-viewer.svg)

1. **Dashboard:** OPNsense-inspired real-time monitoring with system health cards, 60-second multi-series SVG **Message Throughput** chart (scopeable per flow), **Delivery Breakdown** donut chart with legend, **Live / Lifetime** counter toggle (live resets on deploy; lifetime persists across restarts), and Mirth-style per-flow stats table with inline **Activity** sparklines. Driven **SSE-first** (`flow.status` push, automatic 5s fallback polling when disconnected, coalesced refreshes). Undeployed flows are hidden (`?deployed=true`). Double-clicking a flow opens its canvas or messages.
2. **Workspace Map & Flows (Read-Only):** flow topology, live/lifetime counts, and inline **Activity** mini-graphs (no YAML snapshot leaks).
3. **Live Message Browser (Full-Height):**
   - Protocol-agnostic top search bar (**Start Time / End Time** with `All day`, **Status**, quick **Payload contains** with **`Slow`** badge, `Search`, `Advanced Search` toggle).
   - Collapsible **Advanced Search:** connector checkboxes, ID / Original ID / Attempts ranges, Has Error / Has Attachment, **Metadata Filters** dropdown (including `message_type`) with `AND` / `OR` logic, typed operators, ignore-case toggle, and multi-stage **Content Search** (defaulting to `all`).
   - Removable **"Current Search"** chips, `Search took …` timing badge, `skip_count` fast paging with on-demand **Count** button, and SSE-first live tail (`Auto-update: On / Paused`, `+{N} new` counter from metadata-only `message.processed` events).
   - Full-height `<jc-data-table>` with one parent row per message, `+` / `−` toggle for ordered hop-specific connector sub-rows (`from → to`, duration ms, attempts, status, error/ACK summary, modified-only metadata), server-side column sorting, drag-reorder/resize, and per-flow `localStorage` persistence.
   - Clicking a row or pressing arrow keys updates the side-by-side detail pane: syntax-highlighted **Content** (HL7/JSON/XML with Text / Tree toggle) on the left and structured key-value **Metadata** & **Maps** lists on the right.
   - **Erase** and **Reprocess** require confirmation dialogs (with a reprocess reason field).
4. **Operations & Storage (Read-Only):** alert events, configured alert rules, and Parquet archive segments table (`Flow`, `Path`, `Rows`, `Bytes`).

---

## 4. Visual HL7 Viewer, Accessibility & Localization

- **Visual HL7 viewer (`<jc-hl7-viewer>`):** expandable segments/fields/components; hover shows HL7 path (`PID.5.1`), click copies or inserts into the editor, with optional bundled HL7 2.5 tooltips.
- **Accessibility & keyboard navigation:** semantic interactive controls, keyboard shortcuts, focus management, logical RTL/LTR CSS properties, and arrow-key message navigation.
- **Localization:** full key parity across `en` and `nl` locales (`findMissingKeys() == []`).
