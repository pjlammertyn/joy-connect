# Package spec: `web/` (Lit GUIs) — `joy-connect-designer` & `joy-connect-viewer`

Parent: `SPEC.md` §1.1, §2, §10 (GUI), §2.2 item 7 (frontend supply chain), `api.md` (API, SSE, RBAC: `gui:designer` / `gui:viewer`), `connector-flow.md` (links between flows), `libraries.md` (templates), `luastd.md` §2 (profiles/grants), `engine.md` (states, queues), `msglog.md` §8 (message search).
Status: Draft v0.1. Behavioural contract; the tests in §13 are the acceptance criteria.

For security isolation, the headless **`joy-connect-engine`** embeds **no GUI**. Two separate standalone GUI binaries are built from shared Lit packages (`web/packages/core`, including `jc-flow`), each with its own BFF reverse-proxy to the engine and its own RBAC gate (mapped from OIDC claims, LDAP/AD groups, or local roles):

| Binary | Bundle | RBAC gate | Capabilities & hard boundaries |
|---|---|---|---|
| **`joy-connect-designer`** (`cmd/joy-connect-designer`) | `web/designer/dist` | `gui:designer` | Author & edit Flow DAGs (`Input`/`Internal`/`Output` connectors, disconnected subgraphs), Lua scripts, rule lists, libraries, templates, lookup tables, script tester, validation, deploy/revisions, cross-flow links, admin settings. **Ships no live message browser / PHI payload viewer.** |
| **`joy-connect-viewer`** (`cmd/joy-connect-viewer`) | `web/viewer/dist` | `gui:viewer` | **Read-only** Flow DAG & Workspace map (`jc-flow` in read-only mode; no palette, no edit/save/script-editor code compiled in), **all messages & search** (metadata + trigram full-text; payloads gated by `message:read_content`), **dashboard & statistics** (live SSE counters, sparklines, queue depth, storage/Bloom stats, alerts, audit). Its BFF rejects mutating DAG/script routes (`PUT/POST/DELETE` on `/flows`, `/libraries`, `/scripts`). |

The centerpiece in both apps is the **node-graph component in Lit** (`jc-flow`) with the look and interaction model of **Svelte Flow / React Flow (xyflow)**: pan/zoom canvas, custom nodes with handles, edges, minimap, controls, background, selection, drag-and-drop (editable in Designer; strictly read-only with live SSE overlay in Viewer). It is used at two levels:

1. **Flow DAG view / builder** — view (Viewer) or build (Designer) a Flow DAG (e.g., *ADT Flow*, *Labo Flow*) of **Input**, **Internal**, and **Output** connectors, including multiple disconnected subgraphs.
2. **Workspace ("Map")** — an overview canvas of multiple Flows and their cross-flow links (`flow-writer` → `flow-reader`).

---

## 1. Goals and non-goals

Goals:

1. Visual, drag-and-drop construction of Flow DAGs (Input → Internal → Output connectors, including disconnected subgraphs within one Flow) and cross-flow links, with the **Flow definition remaining the single source of truth** (the canvas is a view; no hidden state).
2. Svelte-Flow-class interaction quality (smooth pan/zoom, snapping, multi-select, undo/redo, keyboard operation, minimap) as **Lit web components with zero third-party runtime dependencies** (SPEC §2.2): no `@xyflow/*`, no d3.
3. Live operational overlay (state, throughput, queue depth, errors) on the same canvas via SSE.
4. Fully usable **without a mouse** and without the canvas (outline/list view) — WCAG 2.2 AA, including the dragging-alternative requirement (2.5.7).
5. Permission-aware (read-only when the user lacks `flow:write`), i18n (`en`, `nl`), light/dark themes.

Non-goals (v1): real-time multi-user co-editing (soft "being edited by" presence only, later), free-form diagram annotation (sticky notes are allowed only in workspaces, §8.6), cyclic graphs or same-input diamonds inside a Flow (`SPEC.md` §3.1).

---

## 2. Technology and build

| Aspect | Decision |
|---|---|
| Components | Lit 3 (`lit`), TypeScript, Shadow DOM with adopted constructable stylesheets; custom element prefix `jc-` |
| State | reactive stores built on `@lit-labs/signals` (`SignalWatcher`, `signal`, `computed`) and `@lit/context` (adopted under SPEC §2.2); no global mutable singletons |
| Routing | in-repo History API router (~150 lines), lazy route modules |
| Build | single esbuild invocation (bundle, minify, content-hashed files, code splitting for lazy routes and CodeMirror); embedded via `//go:embed`; dev server = esbuild serve + proxy to the engine |
| Types | API types generated from the route registry (`api.md` §12); strict `tsc --noEmit` in CI only |
| Icons | in-repo SVG sprite (inline `<symbol>`), ≈ 200 icons, license-clean; no icon font |
| Charts (dashboard sparklines) | in-repo minimal SVG/canvas sparkline component (no chart library) |
| Browser support | current and previous major of Chrome, Edge, Firefox, Safari (desktop); tablets for read/operate (touch supported in the flow library); phones: dashboard/operate views only |
| Bundle budget | core shell ≤ 400 KiB gzip; `jc-flow` + flow builder chunk ≤ 120 KiB gzip; CodeMirror chunk lazy |
| CSP | `default-src 'self'` (no inline script/style attributes; styles via adopted stylesheets; SVG inline allowed) |

---

## 3. App architecture

### 3.1 Shell and navigation

![App shell and navigation wireframe](images/gui-shell.svg)

```
┌────────────────────────────────────────────────────────────────────────────────────────────────┐
│ ☰ Joy Connect   ⌕ Search / Ctrl+K            [● Production-1]  ⚠ 2 alerts   ⟳ SSE ●   👤 P-J ▾ │  top bar
├────────┬───────────────────────────────────────────────────────────────────────────────────────┤
│ ▣ Dash │                                                                                       │
│ ⛓ Map  │                     active view (router outlet)                                       │
│ ☰ Flows│                                                                                       │
│ ✉ Msgs │                                                                                       │
│ ƒ Libs │                                                                                       │
│ ⚿ Conn │                                                                                       │
│ ⚙ Sys  │                                                                                       │
└────────┴───────────────────────────────────────────────────────────────────────────────────────┘
```

Routes per module (all lazy; deep links stable via URL hash `#node=hl7-to-xml&tab=transformer`):
- **`joy-connect-designer`** (requires `gui:designer`): `/flows` list · `/flows/{id}` editable Flow DAG builder (`?view=canvas|outline`) · `/workspaces[/{workspace}]` editable cross-flow link map · `/libraries/**` · `/connections/**` · `/admin/users|roles|tokens|approvals|settings` · `/login`, `/setup`. *(No message browser or PHI payload routes.)*
- **`joy-connect-viewer`** (requires `gui:viewer`): `/` dashboard & statistics · `/workspaces[/{workspace}]` read-only flow map (live SSE overlay) · `/flows` list · `/flows/{id}` **read-only** Flow DAG view (live SSE overlay, node/edge inspection; **no palette, no editing, no script editor**) · `/flows/{id}/messages[/{mid}]` message browser & full-text search · `/operations` · `/alerts` · `/storage` · `/audit` · `/login`. *(Viewer BFF hard-blocks `POST/PUT/PATCH/DELETE` on `/flows`, `/flow-links`, `/libraries`, `/scripts`, `/connections`, `/secrets`, `/users`, `/roles`.)*

### 3.2 Core services

| Service | Responsibility |
|---|---|
| `ApiClient` | typed fetch wrapper: base path, CSRF header, `Idempotency-Key`, ETag tracking (`If-Match`), problem+json → `ApiError`, 401 → login redirect (return URL), retry of idempotent GETs, abort controllers per view |
| `EventStream` | one SSE connection (`api.md` §7) multiplexed to topics; reconnect with `Last-Event-ID`; on `resync` refetches affected stores; exposes connection state to the top bar |
| `Session` | principal, effective permissions, CSRF token; `can(permission, resource?)` used by components (`<jc-can permission="flow:write" flow="…">` slot helper) |
| `Stores` | `flows`, `flowStatus` (SSE-fed), `connections`, `libraries`, `alerts`, `operations`, `workspaces`; each with `loading/error/stale` states and TTL |
| `Toasts/Dialogs` | accessible notifications (`role="status"`/`alert`), modal dialog manager (focus trap, ESC), confirm/destructive dialogs with typed confirmation for dangerous actions |
| `CommandPalette` | Ctrl/Cmd+K: navigate, open flow, run actions (deploy, start/stop), insert snippet, search messages |
| `Shortcuts` | central registry with conflict detection; shortcut help (`?`) |
| `Telemetry` | none external; local error boundary reporting to `POST /api/v1/client-errors` (rate-limited, no PHI) |

Permission-aware UI: controls the user cannot use are **hidden** when they never apply to the role (e.g., user admin) and **disabled with an explanatory tooltip** when the user could plausibly gain the right (e.g., deploy). The server remains authoritative.

### 3.3 Forms from JSON Schema

Connector/profile forms are rendered from the JSON Schemas published by the connector registry (`SPEC.md` §6): types `string|integer|number|boolean|enum|array|object|oneOf`, formats `duration|bytes|uri|host|port|secret-ref|file-ref|template|script|cidr|regex`, `x-joy-connect` extensions (`widget`, `group`, `advanced`, `visibleWhen`, `secret`, `profile-type`, `help`, `deprecated`). Custom widgets: secret picker (name list from `GET /secrets`, never values), profile picker (filtered by type + grant status), template editor (variable autocomplete), script field (opens CodeMirror editor), CIDR list, key-value map. Validation: client-side from the schema + server-side `POST /flows/validate` results mapped to JSON Pointers.

### 3.4 Error and loading behavior

Skeleton loaders (no spinners longer than 150 ms without skeleton), optimistic UI only for local layout edits (never for server state), stale-while-revalidate for lists, conflict dialogs on `412`, offline/connection-lost banner with automatic recovery, unsaved-changes guard on navigation and tab close.

---

## 4. Design system

- **Tokens** (CSS custom properties on `:root`, redefined for dark): color roles (`--jc-bg`, `--jc-surface`, `--jc-surface-2`, `--jc-border`, `--jc-text`, `--jc-text-muted`, `--jc-accent`, status colors `--jc-ok/--jc-warn/--jc-err/--jc-info`, category colors `--jc-cat-source/--jc-cat-dest/--jc-cat-flow/--jc-cat-system`), spacing (4 px scale), radii (3/6/10), elevation, typography (system UI stack, 12/13/14/16/20/24; monospace for code), motion durations (respect `prefers-reduced-motion`), z-index scale.
- **Components** (all `jc-*`, documented in an in-repo gallery served at `/dev/gallery` in dev builds): button, icon-button, input, select, combobox, multi-select, checkbox/switch, radio, textarea, tabs, table (virtualized), tree, tooltip, popover, menu, dialog, drawer, toast, badge, chip, LED status, progress, skeleton, splitter, breadcrumbs, code view, diff view, key-value editor, schema-form, empty state, `jc-can`.
- **Status semantics** use **color + shape/icon + text** (never color alone): running ▶ green, paused ⏸ amber, stopped ■ grey, error ✖ red, deploying ⟳ blue, undeployed ○ outline.
- **Density**: comfortable (default) and compact; persisted per user.
- **i18n**: `@lit/localize`-compatible message catalog implemented in-repo (ICU subset: plurals, select, number/date formats via `Intl`); locales `en`, `nl`; pseudo-locale for layout tests; no concatenated sentences; right-to-left layout supported structurally (logical CSS properties) though no RTL locale ships in v1.

---

## 5. The flow library `jc-flow`

### 5.1 Feature parity with Svelte Flow (xyflow) — required set

| Capability | Requirement |
|---|---|
| Viewport | pan (drag on background / middle mouse / Space+drag / trackpad two-finger), zoom (wheel with Ctrl/Cmd, trackpad pinch, touch pinch, double-click to zoom, buttons), `minZoom` 0.1, `maxZoom` 2, translate extent, **zoom around cursor/pinch center**, `fitView({padding, nodes, duration})`, viewport persistence/restore, `panOnScroll` option |
| Nodes | custom node types (Lit components), absolute positioning, size measured via `ResizeObserver`, draggable/selectable/connectable/deletable flags, drag with threshold (3 px), snap-to-grid (default 10 px, toggle), `extent` constraints, z-index, hidden, `parentId` sub-flows/group nodes (children move with parent), node resizer (8 handles, min/max), floating **node toolbar**, dragging multiple selected nodes |
| Handles | `source`/`target` handles on any side (left/right/top/bottom) with ids, multiple handles per node, `connectable` flags, `connectionLimit`, visible size 10 px with 24 px hit target, highlight valid/invalid targets while connecting |
| Edges | types `bezier` (default, curvature 0.25), `smoothstep` (radius 6, offset 20), `step`, `straight`, custom edge components; labels (HTML) with background, `animated` (dashed flow animation), markers (`arrow`, `arrowclosed`), selectable, hit area 20 px, **reconnectable** (drag an endpoint to another handle), deletable, z-order, per-edge style/classes |
| Connecting | drag from handle with a **connection line** following the pointer (same path type as edges), snap radius 20 px to valid handles, `isValidConnection(conn)` callback, **click-to-connect** (click source handle, click target handle), drop on empty canvas → `connectend` event with position (used for the quick-add menu, §6.5) |
| Selection | click, Shift/Ctrl/Cmd-click multi-select, **box select** (Shift+drag or Selection tool), select all (Ctrl/Cmd+A), selection rectangle with group drag, deselect on background click |
| Editing | Delete/Backspace removes selection (with `onBeforeDelete` veto), copy/paste/duplicate (Ctrl/Cmd+C/V/D) through a serializer hook, **undo/redo** (Ctrl/Cmd+Z, Shift+Ctrl/Cmd+Z / Ctrl+Y) |
| Panels | `<jc-flow-controls>` (zoom in/out/fit/lock-interactivity + extra buttons), `<jc-flow-minimap>` (pannable, zoomable, node colors via callback, mask), `<jc-flow-background>` (dots/lines/cross, gap, size, color), `<jc-flow-panel position="top-left|…">` slot containers, `<jc-flow-toolbar>` |
| Layout | in-repo layered auto-layout (§5.8), `align/distribute` for selections, grid snapping |
| Rendering | virtualization of off-screen nodes/edges (`onlyRenderVisibleElements`), level-of-detail at low zoom (§5.6) |
| Interaction modes | pan (default), select (box select by default drag), read-only (no editing), lock (no pan/zoom), touch gestures |
| Events | `nodeschange`, `edgeschange`, `connect`, `connectstart`, `connectend`, `reconnect`, `nodedragstart/drag/dragstop`, `selectionchange`, `viewportchange(+end)`, `nodeclick`, `nodedblclick`, `nodecontextmenu`, `edgeclick`, `paneclick`, `panecontextmenu`, `delete`, `error` |
| Theming | CSS custom properties `--jc-flow-*` (§5.9); light/dark; high contrast |
| Accessibility | keyboard operation, ARIA, live announcements, reduced motion (§5.7) |
| Export | `toSvg()` / `toPng({scale})` of the visible or full graph (names only; no PHI), `toJSON()` / `fromJSON()` |

### 5.2 Data model (TypeScript, public API)

```ts
export interface XY { x: number; y: number }
export interface Viewport extends XY { zoom: number }

export interface FlowNode<D = unknown> {
  id: string; type: string; position: XY; data: D;
  width?: number; height?: number;           // controlled or measured
  parentId?: string; extent?: 'parent' | [[number, number], [number, number]];
  draggable?: boolean; selectable?: boolean; connectable?: boolean; deletable?: boolean; focusable?: boolean;
  selected?: boolean; hidden?: boolean; zIndex?: number; className?: string; ariaLabel?: string;
  handles?: HandleDef[];                      // optional static declaration (otherwise discovered from <jc-flow-handle>)
}
export interface HandleDef { id?: string; type: 'source' | 'target'; position: 'left'|'right'|'top'|'bottom'; connectionLimit?: number; connectable?: boolean }

export interface FlowEdge<D = unknown> {
  id: string; source: string; sourceHandle?: string; target: string; targetHandle?: string;
  type?: 'bezier'|'smoothstep'|'step'|'straight'|string; label?: string; animated?: boolean;
  marker?: 'arrow'|'arrowclosed'|null; selectable?: boolean; deletable?: boolean; reconnectable?: boolean | 'source' | 'target';
  hidden?: boolean; className?: string; data?: D; ariaLabel?: string; selected?: boolean;
}
export interface Connection { source: string; sourceHandle?: string; target: string; targetHandle?: string }

export type NodeChange = { type: 'position'; id: string; position: XY; dragging: boolean } | { type: 'dimensions'; id: string; width: number; height: number }
  | { type: 'select'; id: string; selected: boolean } | { type: 'add'; node: FlowNode } | { type: 'remove'; id: string } | { type: 'replace'; node: FlowNode };
export type EdgeChange = { type: 'select'; id: string; selected: boolean } | { type: 'add'; edge: FlowEdge } | { type: 'remove'; id: string } | { type: 'replace'; edge: FlowEdge };
```

`<jc-flow>` is **controlled by default**: it receives `nodes`/`edges` properties and emits `nodeschange`/`edgeschange` (arrays of changes); the host applies them (`applyNodeChanges(nodes, changes)` helpers exported) — this lets the flow builder translate changes into **definition patches** (§6.3). An **uncontrolled mode** (`defaultNodes`) is available for simple uses (gallery, tests). Imperative API: `fitView`, `zoomTo`, `zoomIn/Out`, `setViewport`, `getViewport`, `screenToFlow(pt)`, `flowToScreen(pt)`, `getNodesBounds`, `getIntersectingNodes`, `focusNode(id)`, `toSvg`, `toPng`, `undo`, `redo`, `canUndo/canRedo`, `batch(fn)` (history coalescing).

### 5.3 Custom nodes, handles, edges

```ts
defineFlowNode('jc-flow-input-node', JcFlowInputNode);   // registers type → element
```

A node element receives `.node` (readonly data), `.selected`, `.dragging`, `.zoom`, `.readonly`; it renders `<jc-flow-handle type="source" position="right" id="out">` children (handles register themselves with the parent flow via a context); the flow measures handle centers relative to the node box (cached; invalidated by ResizeObserver) so edges attach correctly even when node content changes size. Custom edge components receive `{sourceX, sourceY, sourcePosition, targetX, targetY, targetPosition, path, label…}` and may render arbitrary SVG/HTML labels. Registries are per flow instance (no globals).

### 5.4 Rendering architecture

```
<jc-flow>                                   (host, position:relative, overflow:hidden, touch-action:none)
 ├─ <jc-flow-background>                    (SVG pattern or <canvas>; transforms with viewport)
 ├─ .viewport  [transform: translate(x,y) scale(z); transform-origin:0 0; will-change: transform]
 │    ├─ <svg class="edges"> <g>…<path/> … (edges, markers, hit paths, edge labels via <foreignObject> or HTML overlay)
 │    ├─ .nodes  (absolutely positioned node elements: transform: translate(px,py))
 │    └─ .connection-line (SVG)  .selection-rect
 ├─ <jc-flow-minimap> (canvas)  <jc-flow-controls>  <jc-flow-panel slot=…>
 └─ .live-region (aria-live) , .keyboard-focus-ring
```

- **Single transform** on the viewport layer (no per-node screen math during pan/zoom); node positions change only on drag/layout.
- **Pointer handling** on the host with Pointer Events + `setPointerCapture`; a gesture state machine (idle → panning | dragging-nodes | box-selecting | connecting | reconnecting | resizing | pinching); `wheel` listener `{passive:false}`; `touch-action: none`; pointer-type aware thresholds.
- **Update scheduling:** all drag/pan updates batched in `requestAnimationFrame`; edge paths recomputed only for edges touching moved nodes; path strings cached by endpoints/type; `ResizeObserver` callbacks coalesced.
- **Z-order:** edges below nodes by default; selected edges/nodes raised; `elevateOnSelect`.
- **Coordinates:** `screen = flow * zoom + translate`; zoom-at-point keeps the flow point under the cursor fixed; zoom clamped; pixel-snapping at integer zoom to avoid blurry text (`transform: translate3d` + `backface-visibility` caution documented).

### 5.5 Interaction specifications (normative)

**Pan/zoom:** wheel (without Ctrl) scrolls/pans when `panOnScroll`, otherwise zooms with Ctrl/Cmd (pinch on trackpads sends ctrl+wheel); zoom step factor `2^(−deltaY·0.002)` clamped per event; double-click background zooms in ×2 (Shift: out); `+`/`-`/`0`/`1` keys zoom in/out/fit/100 %; Space+drag pans while hovering; momentum off. Minimap click/drag pans; minimap wheel zooms.

**Dragging nodes:** pointer down on node body (not on handles/controls/inputs) starts a candidate; after 3 px movement drag begins; all selected nodes move together; snapping to grid when enabled (hold Alt to disable temporarily); alignment guides (helper lines) when within 6 px of other nodes' edges/centers (toggle); edge auto-pan when near the viewport border (speed proportional to proximity); `Esc` during a drag cancels and restores positions; drop emits `nodedragstop` with final positions; a click without movement is a click.

**Connecting:** pointer down on a `source` (or `target`) handle starts a connection line from the handle center; while dragging, handles are classed `valid`/`invalid` via `isValidConnection` (evaluated lazily for handles within 80 px, cached per frame); within 20 px of a valid handle the line snaps to it; release over a valid handle → `connect`; release elsewhere → `connectend {connection:null, position}`. Click-to-connect: click a handle → "connecting" mode (line follows pointer, Esc cancels), click a valid handle completes. Handles with `connectionLimit` stop accepting when full. Reconnect: pointer down on an edge's endpoint knob (visible when selected) → same state machine; release on empty space cancels (edge unchanged) unless `deleteOnDropOutside`.

**Selecting:** click selects (replaces); Shift/Ctrl/Cmd toggles; box select with Shift+drag (or Selection mode); box includes nodes by intersection when `selectionMode='partial'` else full containment; selected set drags together; `Esc` clears.

**Keyboard** (when the flow has focus): `Tab`/`Shift+Tab` move focus across nodes in **reading order** (top→bottom, left→right; custom `tabOrder` hook supported), arrows move **the focused node** by one grid step (Shift: 10×) — only when `keyboardMove` is on and the node is draggable; `Enter`/`F2` open the node (inspector) via `nodeactivate` event; `Delete` removes; `C` starts **keyboard connect** from the focused node's primary source handle: arrows/`Tab` cycle valid target handles (the line previews), `Enter` connects, `Esc` cancels; `Ctrl/Cmd+A` select all; `Ctrl/Cmd+Z/Y` undo/redo; `F` fit view; `M` toggles minimap; `?` shows keyboard help. Focus indicator ≥ 3:1 contrast, 2 px.

**Undo/redo:** the store records **commands** (apply/revert pairs), coalescing: continuous drags/zoom-free pans (viewport is not in history), property edits per field within 1 s, `batch()`; stack limit 200; host-level commands (definition patches) integrate through `history.push({undo, redo, label})`; labels shown in the Edit menu/tooltips ("Undo: Move 3 nodes").

**Touch:** one-finger pan on background, long-press (400 ms) on a node opens its context menu, two-finger pinch zoom/pan, drag handles with a larger hit area (32 px) when `pointerType==='touch'`, no hover-only affordances.

### 5.6 Performance and level of detail

| Metric | Target (reference laptop, 1080p) |
|---|---|
| Pan/zoom | 60 fps with 300 nodes / 600 edges; ≥ 30 fps with 1,000 / 2,000 |
| Node drag | 60 fps with 100 selected nodes; edge updates ≤ 4 ms/frame |
| Initial render | 300 nodes ≤ 250 ms; auto-layout of 300 nodes ≤ 150 ms |
| Memory | ≤ 150 MB for 1,000 nodes |

Techniques: virtualization by viewport bounding box (+ margin) for nodes and edges (`onlyRenderVisibleElements` default on above 150 nodes); **LOD**: below zoom 0.45 nodes render a simplified template (title + status only; `data-lod="low"`), below 0.2 only colored rectangles; `content-visibility:auto` for node bodies; edge paths simplified (`straight`) when zoom < 0.3 and edges > 1,500; optional canvas renderer for edges above 3,000 (spike §14). Hit-testing for edges uses invisible wide SVG paths (no manual math) except in the canvas renderer.

### 5.7 Accessibility

- Container `role="application"` with `aria-roledescription="flow diagram"`, `aria-label`; nodes `role="group"` + `aria-label` (name, type, state) + `aria-describedby` (summary text); edges are **not** focusable individually but exposed via each node's description ("connected to: Destination ‘to-ehr’, Destination ‘archive’") and through the **outline view**; handles are `role="button"` with labels ("output of Source", "input of Destination to-ehr") for click-to-connect.
- Live announcements (`aria-live=polite`): "Node added", "Connected Source to to-ehr", "Moved node to x 120, y 80", "Deleted 2 items", "Undo: …".
- Every drag operation has a **non-dragging alternative**: palette item + `Enter`/"Add to canvas" button; keyboard connect (`C`); context menu "Connect to…" (list of valid targets); "Move" via arrow keys; reorder via buttons.
- **Outline view** (`view=outline`): the same model as a structured, keyboard-first editor (tree of Source → Destinations with inline actions; for workspaces a table of flows with link editors). Switching views preserves selection and unsaved edits.
- Color is never the sole carrier; motion (edge animation, minimap transitions) disabled under `prefers-reduced-motion`; forced-colors mode supported with system colors; minimum target size 24×24 CSS px (WCAG 2.2 2.5.8) — handles use invisible 24 px hit areas.

### 5.8 Auto-layout

In-repo layered layout (`layoutLayered(nodes, edges, opts)`): (1) break cycles by DFS back-edge reversal; (2) rank by longest path; (3) order within ranks by barycenter sweeps (4 iterations, deterministic tie-break by id); (4) coordinate assignment with fixed rank spacing and node spacing (default 80 / 40) and simple compaction; direction `LR` (default) or `TB`; supports node sizes and group containers (children laid out inside, group resized). Deterministic output for identical input; unit-tested on crossing-minimization fixtures. Flow builder uses the **pipeline layout** (§6.2), workspace uses the layered layout. "Tidy" aligns/distributes a selection. Layout never changes graph semantics.

### 5.9 Theming tokens (`--jc-flow-*`), default look "inspired by Svelte Flow"

```css
:host {
  --jc-flow-bg:            var(--jc-bg);
  --jc-flow-dot-color:     color-mix(in srgb, var(--jc-text) 18%, transparent);   /* dots, gap 20, size 1.5 */
  --jc-flow-node-bg:       var(--jc-surface);       --jc-flow-node-border: 1px solid var(--jc-border);
  --jc-flow-node-radius:   6px;                     --jc-flow-node-shadow: 0 1px 2px rgb(0 0 0 / .08);
  --jc-flow-node-selected: 0 0 0 2px var(--jc-accent);
  --jc-flow-handle-size:   10px;                    --jc-flow-handle-color: var(--jc-text-muted);
  --jc-flow-handle-valid:  var(--jc-ok);            --jc-flow-handle-invalid: var(--jc-err);
  --jc-flow-edge-color:    color-mix(in srgb, var(--jc-text) 45%, transparent);  --jc-flow-edge-width: 1.5px;
  --jc-flow-edge-selected: var(--jc-accent);        --jc-flow-edge-animated-dash: 5 5;
  --jc-flow-minimap-bg:    var(--jc-surface);       --jc-flow-minimap-mask: rgb(0 0 0 / .08);
  --jc-flow-controls-bg:   var(--jc-surface);       --jc-flow-controls-border: 1px solid var(--jc-border);
}
```

Defaults reproduce the familiar look: dotted background, thin bezier edges, small round handles on node sides, controls bottom-left (vertical button stack), minimap bottom-right (200×150), selected node ring, pannable canvas.

---

## 6. Flow builder (DAG canvas)

### 6.1 Layout of the screens (Designer vs Viewer)

**Designer (`joy-connect-designer`, requires `gui:designer`)** — editable Flow DAG canvas, Input/Internal/Output palette, script/template inspector, no PHI message browser:

![Designer Flow builder wireframe](images/gui-flow-builder.svg)

**Viewer (`joy-connect-viewer`, requires `gui:viewer`)** — strictly read-only Flow DAG + live SSE overlay, message browser with Bloom/trigram search, statistics, no palette or edit controls:

![Viewer read-only DAG and messages wireframe](images/gui-viewer.svg)

```
┌ toolbar: ‹ Flows / adt-flow   ● STARTED   [Save ⌘S] [Validate] [Deploy ▾] [▶ Start] [Auto-layout]   ↶ ↷   ⊞ Canvas | ☰ Outline 🔍 ┤
├───────────────┬────────────────────────────────────────────────────────────────────────┬─────────────────────────┤
│ CONNECTORS    │  SUBGRAPH 1 · Live MLLP ADT                                            │ INSPECTOR               │
│ ⌕ filter…     │  ┌──────────────────┐                      ┌───────────────────────┐   │ ‹ Internal:hl7-to-xml › │
│ ▾ Input       │  │ ⛁ MLLP Listener  │●────────────────────►│ ⇢ MLLP Sender (to-ehr)│   │ Settings│Filter│Transf. │
│  ⛁ MLLP       │  │ :6661 · TLS ✓    ││                     └───────────────────────┘   │ Template│Advanced       │
│  ⛁ File       │  │ Filter · Transf. ││  ┌──────────────┐   ┌───────────────────────┐   │ …schema form…           │
│  ⛁ HTTP/FHIR  │  └──────────────────┘└─►│ ⇄ hl7-to-xml │──►│ ⇢ File Writer (SFTP)  │   │                         │
│  ⛁ Flow Reader│                         └──────────────┘   └───────────────────────┘   │                         │
│ ▾ Internal    │  ── ── ── ── ── ── ── ── ── ── ── ── ── ── ── ── ── ── ── ── ── ── ──  │                         │
│  ⇄ HL7 → XML  │  SUBGRAPH 2 · Disconnected SMB Batch (same ADT Flow)                   │                         │
│  ⇄ HL7 → JSON │  ┌──────────────────┐                      ┌───────────────────────┐   │                         │
│  ⇄ Lua Script │  │ ⛁ File Reader SMB│●────────────────────►│ ⇢ File Writer (SMB)   │   │                         │
│  ⇄ Lookup/Val │  └──────────────────┘                      └───────────────────────┘   │                         │
│ ▾ Output      │  ⊕ ⊖ ⛶ 🔒                                                   ▣ minimap  ├─────────────────────────┤
│  ⇢ MLLP/File  │                                                                        │ PROBLEMS (0)  ▴         │
│  ⇢ Flow Writer│                                                                        │ ✓ DAG valid (2 graphs)  │
└───────────────┴────────────────────────────────────────────────────────────────────────┴─────────────────────────┘
```

Panels are resizable/collapsible (splitters, remembered per user); on narrow screens the palette and inspector become drawers.

### 6.2 Canvas semantics — a *view* over the Flow DAG definition

The canvas is a **projection** of the draft Flow definition (`SPEC.md` §3.1, §12.2): `project(draft, status) → {nodes, edges}` and `apply(draft, change) → draft'` (pure functions on JSON documents; edits produce **JSON Patch** operations, which also drive undo/redo and the diff shown at Save). Canvas-only state (`positions`, viewport, collapsed flags) is stored under `draft.ui` and **does not** affect deploy, hashing or revision numbers (`ui` changes bump only `ui_revision`).

The palette groups connectors into **Input**, **Internal**, and **Output** (plus cross-flow **Flows** and **Templates**). A single Flow canvas may hold **multiple disconnected subgraphs** (e.g., live MLLP ingest and SMB batch ingest side by side in *ADT Flow*).

| Definition element | Node / edge | Rules |
|---|---|---|
| `spec.nodes[i]` (`kind: input`) | **Input node** `node:<id>` (output handle on right only) | 1..N per Flow; each starts a subgraph; shows inbound type, port/scheme, `ack_policy` footer |
| `spec.nodes[i]` (`kind: internal`) | **Internal node** `node:<id>` (input handle on left, output handle on right) | 0..N per Flow (e.g., `hl7-to-xml`, `script`, `lookup-enricher`, `validator`); runs inline in DAG order |
| `spec.nodes[i]` (`kind: output`) | **Output node** `node:<id>` (input handle on left only) | 0..N per Flow; shows outbound type, queue footer (`queue_always · threads 1`) |
| `spec.edges[j]` (`from → to`) | **Directed edge** `from → to` | `isValidConnection` enforces DAG rules in real time: rejects cycles (red line + cycle path), rejects edges into `input` or out of `output`, and rejects same-input diamonds (two different `input` nodes *may* converge on a shared `internal`/`output` node); toggling `enabled: false` dims/dashes the edge |
| `output` type `flow-writer` | node shows a **target pill** `↪ billing-flow`; optional ghost node of the target Flow when "Show linked flows" is on | see §6.7 |
| filter / transformer / template / response transformer | **stage rows inside** any connector node card (Filter, Transformer, Template; Response for outputs) with script/rule indicator and error badge; click opens the inspector at that tab | supported on all 3 connector kinds |
| flow-level scripts (`on_deploy`, `on_undeploy`, `preprocess`, `postprocess`) | toolbar/inspector **Flow Scripts** button + indicator chip | |
| grants/profiles | **profile chips** on nodes that reference connection profiles, with grant status (✓ approved, ⏳ pending, ✖ missing) | |
| `response_from`, `ack_policy` | input node footer text; optional dashed **response edge** output → input (`response_from`) | edge style `smoothstep` dashed, label "response" |

**Layout:** defaults to free canvas positioning with one-click **Auto-layout** (`layoutLayered`, LR direction, §5.8) that cleanly stacks disconnected subgraphs vertically and arranges each subgraph left-to-right from `input` → `internal` → `output`.

### 6.3 Drag and drop

**Palette → canvas** (pointer-based custom drag for mouse and touch; plus keyboard "Add"):

1. Pointer down on any palette connector (`Input`, `Internal`, `Output`) starts a drag after 3 px; a **ghost node** (real node preview) follows the pointer anywhere onto the canvas (multiple `input` nodes and disconnected subgraphs are first-class).
2. Drop creates the node at the snapped pointer position, generates a unique `id` (`hl7-to-xml-1`), applies **connector defaults from the schema**, selects the node, and opens the inspector on the first required field. Dropping an `internal` node directly onto an existing edge **splices** it into that edge (`A → B` becomes `A → N → B`).
3. **Templates** (palette section from library flow/rule templates, `libraries.md` §4): dropping a flow template onto an empty canvas instantiates its nodes + edges + scripts; onto a non-empty canvas it inserts it as a new disconnected subgraph. Rule templates drop onto any node's Filter/Transformer rows.
4. **Existing Flows** (palette tab "Flows"): dropping onto empty space creates a `flow-writer` output node targeting that Flow (§6.7); dropping onto an existing `flow-writer` node's target pill retargets it.
5. **Keyboard/AT alternative:** focus a palette item → `Enter` (or "Add") places it at the next free spot and moves focus to the new node.

**Canvas interactions specific to Flows**

- Drag from any `input` or `internal` **output handle** (right side) to an `internal` or `output` **input handle** (left side) → creates an edge (`isValidConnection` blocks cycles and same-input diamonds in real time with a red line + reason). Drag to **empty space** → quick-add popup (§6.5).
- Clicking an edge toggles `enabled` or deletes it; right-click on an edge offers "Insert internal connector…".
- Context menu on nodes: Open settings, Duplicate, Disable/Enable, Delete, Copy, Convert type… (change connector type within the same kind, keeping compatible fields), Show in message browser, Pause queue (live, `output` nodes), Copy as YAML.
- Copy/paste: selected subgraph (nodes + internal edges) serializes to `application/x-joy-connect-flow-fragment+json` (secrets as `${secret:name}` refs; grants flagged); paste into another Flow validates compatibility and renames colliding node IDs.

### 6.4 Connector, Data Type, and Arrow Dialogs (Designer)

The Designer maximizes the DAG canvas (no permanent right-side inspector drawer) and uses focused modal dialogs:
- **Connector Settings dialog** (double-click a connector; `size="xl"`):
  - Persistent compact header bar with connector `kind · type` badge, **Name**, and **Connector Enabled** switch.
  - Dynamic `<jc-tabs>` pages splitting connector configuration into:
    - **Settings**: core transport/listener/sender schema fields (`jc-schema-form` supporting `string`, `integer`, `boolean`, `enum`, `radio`, `text`, `code`, `secret-ref`, nested dot-paths, `group` headings, `visible_when` conditions, and `warning_when`/`warning_message` `role="alert"` banners).
    - **Security** (shown when a connector defines TLS, authentication, WS-Security, or encryption fields; appends `⚠` when an insecure setting triggers a warning).
    - **ACK & Response** / **Response** (shown when a connector has ACK/response settings, HL7 v2 **Response Generation** properties on input nodes, or on any output node): edits ACK/response fields plus the output **Response Transformer** Lua editor.
    - **Queue & Retries** (output nodes): edits `node.queue` (`mode`, `threads`, `retry.*`, `ordering_key_column`, `ordering_key_expr`, `poison_policy`).
    - **Outbound Template** (output nodes): connector-specific template fields (`envelope_template`, `body_template`, `html_template`) plus the off-by-default **Wrap Outbound Payload with Template** toggle for `node.template` (`${message.toString()}`).
    - **Data Type**: Inbound/Outbound **Data Type** selector and its Serialization/Batch/Validation/Privacy properties backed by `GET /api/v1/datatypes`, with **Restore Defaults**.
  - Every editable `<jc-code-editor>` script block includes a toggleable **Reference & Available Variables** sidebar supporting category filtering, search, drag-and-drop insertion at the caret (with line indentation preserved), and click-to-insert for context-aware variables and Joy Connect Lua utility snippets.
- **Connection (Arrow) dialog** (double-click an arrow; `size="full"`):
  - **Settings** tab: `name`, `description`, `priority` (ascending fan-out order), `wait_for_previous` ("Wait for Previous Sibling Destination"), `error_action` (`continue` | `fail_message`), and `enabled` switch.
  - **Filter** and **Transformer** tabs: ordered multi-step master-detail editor (add, rename, reorder up/down, enable/disable, `AND`/`OR` operator on filter steps after `#1`, delete with confirmation) with full-height Lua script editor or visual Rule Builder (filters and transformers live on the arrows so multiplexed destinations do not collide on shared target scripts).
  - **Delete Arrow**, **Delete Step**, and **Delete Connector** always prompt a confirmation dialog.
- **Canvas arrow indicators**: arrows display optional route `name` labels and compact midpoint pills with Filter (funnel, showing `×N` when > 1 active), Transformer (arrows, showing `×N` when > 1 active), `W` (`wait_for_previous`), and `P<n>` (`priority`) badges. Output nodes with a Response Transformer show a badge indicator.
- **Flow-wide Set Data Types dialog**: Mirth-style single/bulk edit dialog across all connectors in the flow with **Restore Defaults** per connector or in bulk.
- **Config & Hooks tabs**: the **Config** tab displays a read-only GitOps YAML view (no raw JSON manual-edit tab); the **Hooks** tab holds flow-level lifecycle scripts (`preprocess`, `postprocess`, `on_deploy`, `on_undeploy`).
- **Draft actions**: edits apply to the draft immediately with undo/redo and a **Discard Changes** button; connector IDs are hidden from canvas node labels. **Problems panel** (bottom): merges client DAG/schema validation and server `POST /flows/validate` results.

### 6.5 Quick-add popup

Dragging from an output handle and releasing on empty canvas (or pressing `Tab` while connecting by keyboard) opens a menu at the drop point listing **compatible downstream connectors** (`Internal` and `Output` connectors, with search; recent and favorites first). Choosing one creates it at that point, connected. Right-click on the canvas opens the same menu ("Add Input…", "Add Internal…", "Add Output…").

### 6.6 Live overlay and status

When the Flow is deployed, nodes show: state LED + text, per-node counters (received / filtered / transformed / sent / error / queued) updated from `flow.status` SSE (throttled ≤ 1/s), `output` **queue depth bar** and oldest-age text, **animated edges** (flow animation speed proportional to throughput; static when idle or under reduced motion), error badges (click → message browser filtered to errors for that `node_id`), health warnings (`connector.Health()`: certificate expiring, peer unreachable). Overlay data never changes the draft. Toggle "Live" (default on for deployed Flows). A **diff-to-deployed** indicator marks nodes/edges whose draft differs from the deployed revision.

### 6.7 Linking to other Flows from the builder

- A `flow-writer` output node shows `↪ target-flow`. "Show linked flows" renders collapsed **ghost nodes** (read-only cards with name, state, reader info) connected by `flow-link` edges; clicking opens that Flow in a new tab/stack (breadcrumb back).
- Creating a cross-flow link here (drop from "Flows" palette, or inspector target picker) is a **two-flow change**: the `flow-writer` output node in this Flow **and** an `accept_from` entry (plus a `flow-reader` input node if the target has none) in the target Flow. The Save dialog lists both Flows with diffs; the write goes through `POST /api/v1/flow-links` (§9) as one server-side transaction; users lacking `flow:write` on the target get the target's change as a pending approval when `four_eyes` is on, otherwise the save is blocked with an explanation.
- Cycles: the builder surfaces the server's cross-flow cycle error with the path; self-links are prevented in the picker.

### 6.8 Save, validate, deploy

- **Save** (Ctrl/Cmd+S): `PUT /flows/{id}` with `If-Match`; on `412` a **conflict dialog** shows a 3-way structural diff (base, theirs, yours) with per-hunk choices; unsaved-changes guard on navigation; autosave of the **local draft** to IndexedDB (per Flow; contains no secrets since secrets are refs) so a browser crash can be recovered ("Restore unsaved changes?").
- **Validate**: `POST /flows/validate` (draft, no save) → problems.
- **Deploy** dialog: shows definition diff vs deployed, **pending grants** (link to approval), downstream Flows affected (cross-flow links), estimated impact (output queue items retained), and options (`deploy`, `deploy & start`, `redeploy`); respects `grant_pending` errors with direct action buttons.
- **Start/Stop/Pause/Resume** with `stop mode` choice; destructive actions require confirmation.
- Read-only mode (no `flow:write`): canvas pannable/zoomable, nodes selectable, inspector read-only, palette hidden, tooltip explains.

### 6.9 Outline view

`view=outline`: tree grouped by connected subgraph ("Subgraph 1: Input → Internal → Output", "Subgraph 2: …") with inline add/remove/connect buttons, enable switches, and the same inspector. All canvas DAG operations are possible here (accessibility parity, large Flows, mobile).

---

## 7. Workspace canvas ("Map")

### 7.1 Purpose and layout

A workspace shows **many Flows at once** (e.g., *ADT Flow*, *Labo Flow*, *Billing Flow*, *Archive Flow*) and how they link across domain boundaries. Left panel: Flow palette (search, tags, state filters, recent) and templates; center: canvas; right: inspector (Flow summary, quick actions, cross-flow links); top: workspace selector (`All flows` default, saved workspaces), layout/filter controls, "Live" toggle.

![Workspace canvas wireframe](images/gui-workspace.svg)

```
 ┌ FLOWS ────┐  ┌ canvas ────────────────────────────────────────────────────────────────────────┐
 │ ⌕ filter… │  │  ┌─ group: Clinical Core ──────────────┐        ┌─────────────────────────┐   │
 │ ▤ ADT Flow│  │  │ ┌──────────────┐     ┌────────────┐ │        │ ▶ Billing Flow          │   │
 │ ▤ Labo Fl.│  │  │ │▶ ADT Flow   ●├────►│▶ Labo Flow ├─┼───────►│ flow-reader · 12/s      │   │
 │ ▤ Billing │  │  │ │ 2 subgraphs  │     │ 2in·2int   │ │        └─────────────────────────┘   │
 │ ▤ Archive │  │  │ └──────────────┘     └─────┬──────┘ │        ┌─────────────────────────┐   │
 │ + New Flow│  │  └────────────────────────────┼────────┘        │ ■ Archive Flow ✖ 3 err  │   │
 └───────────┘  │                               └────────────────►│ flow-reader · SFTP      │   │
                └────────────────────────────────────────────────────────────────────────────────┘
```

### 7.2 Node and edge types

| Element | Representation |
|---|---|
| **Flow node** `flow:<id>` | card 240×(auto): header (state LED + name + tags), body (subgraph count, Input/Internal/Output node counts, listener ports), footer counters (received/sent/errors) and queue badge; **input handle** (left) = "receives from Flows" (enabled if the Flow has or can add a `flow-reader` input node), **output handle** (right) = "writes to Flows"; collapsed (default) or **expanded** (peek: read-only mini-DAG preview; double-click opens the Flow builder) |
| **Group node** | container for Flow nodes (domain groups/tags): resizable, labeled, collapse/expand, children move with it; groups are **workspace-level organization** and map to Flow tags/groups only if the user opts to "apply as tag" |
| **Link edge** `link:<src>-><dst>` | derived from a `flow-writer` output node (source Flow) → `flow-reader` input node (target Flow); label = writer node name + mode (`stored`/`processed`), width/animation = throughput, color = health (queue depth/oldest age thresholds), dashed when the writer is disabled; multiple parallel writers between two Flows render as one edge with a count badge (expand to list) |
| **System node** (optional layer "External systems") | read-only nodes derived from connector properties (e.g., output `host:port`, FHIR base URL, DB profile host) grouped by host; edges from Flow → system (outbound) and system → Flow for input listeners (labelled by port) — documentation aid, not editable |
| **Note** | free text sticky note (workspace-only, not part of any Flow) |

### 7.3 Creating and removing links (the multi-flow "wiring")

- **Draw a link:** drag from flow A's **output handle** to flow B's **input handle** (or click-to-connect, or keyboard `C`). `isValidConnection` rules: no self-link, B's source must be `flow-reader` (otherwise the input handle is shown **disabled with a tooltip**: "billing-in receives data from MLLP. Replace its source with a Flow Reader…" and a context action "Make B flow-fed" which opens a confirmation that **replaces B's source** — destructive; lists what will be lost), no duplicate identical link (a second link is allowed only via "Add another writer"), cycle prevention (server-validated; the UI pre-checks the local graph and marks the line red with "would create a cycle: A → B → C → A").
- On release, a **Link dialog** opens (can be skipped with Alt-drop for defaults): writer name (`to-<B>`), `ack_mode` (stored/processed), content (`encoded`/`raw`), propagate options, queue settings, preview of the **two diffs** (A: new destination; B: `accept_from += A`, source ensure). Confirm → `POST /api/v1/flow-links` (§9; one transaction, creates a revision on both flows, audited). Both flows remain **undeployed-diff** until deployed (the node shows a "pending changes" badge; the **Deploy** action offers "Deploy A and B in dependency order": target first, then writer).
- **Delete a link:** select edge → Delete → confirm dialog showing both diffs (removes the writer destination from A and the `accept_from` entry from B if unused) → `DELETE /flow-links/{id}`. Retargeting: drag the edge's endpoint to another flow (reconnect) = delete + create in one transaction.
- Permissions: need `flow:write` on both flows; otherwise the dialog shows what is missing; with `four_eyes` the operation becomes an **approval request** (badge "pending approval").
- Every link operation is also available in the **table view** (workspace outline): table of flows with "Receives from / Sends to" editors.

### 7.4 Building flows from the workspace

- **New flow:** drag "New flow" (or a template) onto the canvas → name dialog (+ template selection) → creates a draft flow (`POST /flows`, undeployed) at that position; double-click opens the builder.
- **Existing flows:** drag from the palette onto the canvas (adds the node to this workspace layout only).
- **Zoom-in navigation:** double-click (or Enter) on a flow node → flow builder (breadcrumb `Flows › workspace › flow`); browser back returns with the same viewport.
- **Multi-select actions:** deploy/start/stop/pause (ordered by dependency: targets first for start/deploy; sources first for stop), tag, add to group, align/distribute/tidy, delete links.

### 7.5 Live overlay

Flow nodes show state, per-second rates, error counts and queue depth; link edges animate with throughput, turn amber/red on writer queue age/depth thresholds (`connector-flow.md` alerts); hover cards show details; click on an error badge opens the filtered message browser; a **flow trace** action (select message → "Show path") highlights the chain of flows the message passed via `correlation_id` (`GET /flows/{id}/messages/{mid}/related`).

### 7.6 Persistence and sharing

Workspaces are server-side (`/workspaces`, §9): `{id, name, owner, shared, layout: {nodes: {id: {x,y,collapsed,group}}, groups, notes, viewport, filters, layers}}`. **Workspace Map** appears before **Flows** in the primary navigation. `All flows` (`"all"`) is generated automatically (layered layout on first open; draggable flow node positions then saved per workspace). New workspaces are created via a popup dialog. Port-to-port flow link drawing is gated strictly to `flow-writer` output → `flow-reader` input connectors; double-clicking a flow opens it directly. **DICOM Conformance** summary resides under **Administration** rather than Workspace Map. Personal by default; **shared** workspaces are editable by users with `config:write` and read by anyone who can see the flows (nodes for flows outside a viewer's scope are **omitted** — the edge to an invisible flow shows as a stub "(restricted)" without name). Exports: SVG/PNG of the canvas (names, no counters unless chosen), and **YAML** of the selected flows + links (GitOps).

---

## 8. Other views (requirements summary; details follow `SPEC.md` §10.2 and the API specs)

1. **Dashboard (Viewer):** OPNsense-inspired real-time monitoring dashboard featuring system health cards, a 60-second multi-series SVG **Message Throughput** area/line chart (scopeable to any selected flow), a **Delivery Breakdown** radial donut chart with an accessible `<dl>` legend, a **Live / Lifetime** scope toggle (live resets on deploy; lifetime persists across deploys and restarts), and a Mirth-style per-flow statistics table with an inline **Activity** mini-graph column (`Received`, `Filtered`, `Sent`, `Queued`, `Errored`, `Activity`, `Connection`). The Viewer Read-Only Flows list also shows **Live / Lifetime** counts and an inline **Activity** mini-graph column. Dashboard stats are **SSE-first** (`flow.status` push with zero redundant 5s HTTP polling while SSE is connected, automatic 5s fallback polling when disconnected, and rehydration on `resync`/reconnect); overlapping `/api/v1/flows/status` refreshes coalesce in flight (no self-abort errors). Undeployed flows are hidden in Viewer (`GET /flows?deployed=true`), and YAML config snapshots are never exposed through the Viewer BFF. Double-clicking a flow opens its canvas or message browser.
2. **Message browser (Viewer):** protocol-agnostic top search bar (**Start Time / End Time** with `All day` option, **Status**, quick **Payload contains** with a **`Slow`** badge, `Search`, `Advanced Search` toggle; `Message Type` lives inside Metadata Filters rather than the top bar) plus a collapsible **Advanced Search** panel with: **Connectors** checkboxes (`Select All` / `Deselect All`), **Message ID / Original ID / Send Attempts** min–max ranges, **Has Error / Has Attachment** checkboxes, a **Metadata Filters** builder with a **Metadata Key** dropdown (always including `message_type` alongside API `metadata_keys`, declared schema columns, and loaded rows), operator selector (`eq`, `contains`, `prefix`, `in`, `gt`, `ge`, `lt`, `le`, `not_null`, `is_null`), per-row **Ignore case** checkbox, and **`AND` / `OR`** (`pred_logic`) toggle, and a **Content Search** section (quick search stage selector defaulting to `all` plus multi-stage `payloads[]` ANDed rows with `Ignore case`). Active filters appear as removable **"Current Search"** summary chips above the table. Toolbar displays a prominent **`Search took …`** duration indicator, search stats, an on-demand **`Count`** button in the pager, and an SSE-first live tail (`Auto-update: On` / `Auto-update: Paused` with `+{N} new` counter powered by metadata-only `message.processed` events gated by `message:read_meta`; updates page 1 in place without HTTP polling or payload exposure). The **paged, grouped datatable** keeps parent rows as the message summary (`group_by_message: true`, `ID`, `Timestamp`, `Connector`, `Type`, `Status`; `Tier` and `Inspect` columns removed) with server-side global sorting across live SQLite and Parquet archives (clicking any column header sends `sort_by` + `direction` and resets to page 1) and a `+` / `−` expand toggle revealing ordered hop-specific connector sub-rows (`from → to` arrow + role badge + error summary pill or ACK/NACK/HTTP code badge, hop duration `ms`, send attempts, node status, and metadata cells left `—` unless that connector modified the value relative to the parent row). Clicking a row or navigating with **ArrowUp/ArrowDown/ArrowLeft/ArrowRight/Home/End** immediately updates the bottom detail pane (**Content** left, defaulting to syntax-highlighted text for HL7 v2, JSON, XML/CDA/SOAP, YAML, EDI/X12, CSV, and HTTP with active search-term highlighting and a **Tree View** toggle, and structured key-value **Metadata** & per-scope **Maps** lists right — displayed side-by-side without raw JSON or tab switching, with errors, attempts, related messages, attachments, and reprocess/resolve/export/erase actions — **Reprocess** and **Erase (Tombstone)** each require confirmation in a native `<jc-dialog>` modal with a reason textbox (Reprocess reason is forwarded as `X-Access-Reason` for audit logging); selecting a sub-row filters the detail pane to that connector). Users can show/hide, **drag-reorder**, **resize** (pointer or keyboard), and add/remove custom or declared **metadata columns**, with layout and page-size preferences persisted **per flow in `localStorage`**. PHI masking rules applied; **no content cached beyond the view** (memory only, cleared on navigation).
3. **Flow editor, canvas, script/rule editor & DAG debugger (Designer):** drag-and-drop connectors only (click-add removed), internal connector IDs hidden, enabled/disabled connector indicators, port-to-port arrow drawing with pointer preview and hover highlight, grid toggle, full-viewport tabbed connector settings dialogs (5% margin) covering settings, security/TLS/mTLS, outbound template (`${message.toString()}`), ACK template, and configurable data types (`hl7v2`, `xml`, `json`, `fhir`, `dicom`, `raw`); arrow dialogs supporting multiple ordered **Filters**, **Transformers**, and **Response Transformers** with indicator badges on arrows; **Flow Settings** dialog (name, description, enabled, group, tags, storage preset with live descriptions for `production`/`development`/`metadata-only`/`disabled`, and **Initial State** `started`/`stopped`); **Hooks** tab with full-height CodeMirror 6 Lua editor (syntax highlighting, line numbers, drag-and-drop reference snippets); read-only syntax-highlighted YAML **Config** tab with line numbers; **Revisions** tab with full-height colored side-by-side diff viewer (`All lines | Changes only`, hunk navigation, confirm before rollback, no-op save deduplication); Deploy/Undeploy + adaptive Start/Pause/Stop + validated-DAG button state + **Discard Changes**; **Test & Debug** tab with read-only input type, Raw/HL7 Tree toggle, smart sample payloads, input-matched preselected script, clickable breakpoint gutter, VS Code-style debug icons (`Continue`, `Step Over`, `Step Into`, `Step Out`, `Stop`), paused node highlight on `<jc-flow-canvas>`, live stack/locals/watches/`msg`/`ctx` inspector. Built-in **Install Demo Flows** button is hidden once both HL7 MLLP demo flows are installed.
4. **Libraries & Packs:** two-column layout with searchable custom libraries sidebar (**New Library** dialog, Draft/Published badges, delete library confirmation, collapsible read-only `std.*` packs) and four full-height tabs: **Module Code** (Lua editor with breakpoint gutter and reference panel), **Unit Tests** (auto-saves dirty draft before running), **Simulate & Debug** (exported function picker, Lua call harness + synced module editors with breakpoint gutters, VS Code-style debug controls, live locals/call stack/watch evaluation/return value), and **Versions** (selected library history + full-height colored side-by-side diff viewer with `Module Code | Unit Tests` and `All lines | Changes only` toggles, Load into Draft and Delete confirmations).
5. **Connections & grants:** uniform full-height two-tab view (**Connection Profiles** & **Flow Grants**) with searchable/filterable tables. **Connection Profiles** replaces raw JSON editing with a compact two-column structured editor covering all 8 backend kinds (`http`, `fhir`, `db`, `smtp`, `dicom_ae`, `file`, `grpc_descriptors`, `wsdl`), conditional field groups (`Endpoint`, `Auth & Security`, `Options`), `secret:<name>` / `${secret:<name>}` validation with `<datalist>` autocomplete, preserved unknown config keys, read-only Lua usage snippet preview (`Copy`), inline connection probe results (status, latency, negotiated `details`), **Used By** grant counts linking straight to filtered grants, and delete confirmation. **Flow Grants** manage *standing runtime permissions* authorizing a flow's scripts or connectors to reach a Connection Profile with scoped capabilities until explicitly revoked, with an explanatory info banner contrasting them with one-time **Administration → Approvals**, readable flow names, profile kind badges, capability chips, `All | Pending | Approved` filtering, **Request Grant** dialog with per-kind capability modes, four-eyes self-approval warning, and confirmation dialogs for **Approve** and **Revoke** actions.
6. **Administration:** Secrets (write-only fields with "replace" semantics and an explanatory info banner), Storage, Approvals (*one-time, short-lived four-eyes sign-off tickets* for `security.four_eyes` administrative/operational API actions, bound to action/payload and consumed once via `X-Approval-Id`, with an explanatory info banner contrasting them with standing **Connections → Flow Grants**), Alerts, and **DICOM Conformance** summary.
7. **Split Account & Security views:** **Account** (`/account`) is accessed solely from the top-right user icon (Profile summary, TOTP MFA with disable confirmation, Change Password for local accounts, Personal API Tokens with revoke confirmation). **Security** (`/security`) sits in the left navigation sidebar in both Designer and Viewer with **Active Sessions** (`All Users` / `My Sessions`, revoke with confirmation), **Session History** (searchable chronological auth/session lifecycle events), and **Users** (identity provider status banner; local DB add/disable/unlock/revoke/delete in Designer when `local_auth_enabled` is true, read-only in Viewer or when externally managed). All top-level views share uniform page framing (`<h1>` outside `.panel`).
8. **Login/Setup:** local + OIDC buttons, MFA step, bootstrap token page; restricted-session enrollment flow; session-expiry warning dialog 2 minutes before idle timeout (with "stay signed in").

---

## 9. API additions required by the GUI (aligned with `api.md` §5.7)

| Method + path | P | Purpose |
|---|---|---|
| `POST /flows/validate` | `flow:read` | validate a draft Flow DAG (no persistence): acyclic & no-same-input-diamond check, schema, scripts lint, grants, ports, links, metadata columns → list of problems with JSON Pointers |
| `GET /connectors` , `GET /connectors/{type}/schema` | authenticated | connector registry metadata (`kind: input|internal|output`) and JSON Schemas for forms and the palette |
| `GET /datatypes` | `flow:read` | canonical data type descriptors (`hl7v2`, `xml`, `json`, `fhir`, `dicom`, `raw`) and configurable inbound/outbound property schemas |
| `GET/POST/PUT/DELETE /workspaces[/{id}]` | `flow:read` (read), authenticated (own), `config:write` (shared) | workspace layouts (§7.6) |
| `POST /flow-links` | `flow:write` on both (+ `four_eyes`) | transactional creation of a cross-flow link (`flow-writer` output node + `accept_from` + optional `flow-reader` input node in target), returns both new revisions; body `{from, to, writer: {…}, ensure_target_reader: bool}` |
| `DELETE /flow-links/{id}` | `flow:write` on both | removes `flow-writer` node + `accept_from` entry (if unused) |
| `PUT /flows/{id}/ui` | `flow:write` | update `ui` layout only (no revision bump; ETag on `ui_revision`) |
| `POST /client-errors` | authenticated | GUI error reports (rate-limited, size-capped, no PHI) |
| `GET /flows/{id}/messages/{mid}/related` | `message:read_meta` | already in `api.md` (correlation view) |
| `POST /flows/demos` | `flow:write` | install built-in HL7 MLLP demo flows (Sync No-Queue and Queued Dummy-ACK) |
| `POST /flows/{id}/debug/sessions` | `script:test` | start interactive DAG Lua simulation with message injection and cross-DAG breakpoints |
| `POST /debug/library-sessions` | `script:test` | start live Lua library simulation and interactive debug session (Designer BFF only) |
| `GET/DELETE /debug/sessions/{sid}` | `script:test` | fetch current paused/completed DAG/library debug state or terminate debug session |
| `PUT /debug/sessions/{sid}/breakpoints` | `script:test` | replace/toggle breakpoints across any flow/node/edge/library Lua script in the active session |
| `POST /debug/sessions/{sid}/command` | `script:test` | step control: `continue`, `step_over`, `step_into`, `step_out`, `pause`, `stop` |
| `POST /debug/sessions/{sid}/eval` | `script:test` | evaluate a bounded watch expression in the paused Lua stack frame |
| `DELETE /library-versions/{name}` | `library:delete` | delete all stored versions of a custom library (forbids `std.*`) |
| `GET /me/session-history` | authenticated | list authentication and session lifecycle history for current user |
| `GET /sessions` | `user:read` | list active non-expired GUI sessions across all users (opaque handle IDs) |
| `GET /sessions/history` | `user:read` | list authentication and session lifecycle history across all users |
| `DELETE /sessions/{id}` | `session:revoke_any` | revoke an active GUI session by handle ID (Designer BFF only) |

`flow_links` ids are `<src_flow_id>:<writer_node_id>`. SSE `flow.status` events carry per-node counters and per-output queue depth/oldest age needed by the overlays (extension of `engine.md` §13 metrics into the event payload).

---

## 10. State, data flow, real time

```mermaid
flowchart LR
  API["API (REST)"]
  Stores["Stores"]
  Views["Views (Lit controllers)"]
  SSE["SSE (EventStream)"]
  StatusStore["flowStatus store"]
  Overlay["Nodes live overlay (throttled, rAF-batched)"]
  Draft["Flow DAG draft (client)"]
  Edits["Canvas / inspector edits (JSON Patch)"]
  Undo["Undo / redo history"]

  API -- "load" --> Stores --> Views
  SSE -- "patch" --> StatusStore --> Overlay
  Draft --> Stores
  Edits --> Draft
  Edits --> Undo
  Undo -- "Save (PUT, If-Match)" --> API
```

Rules: server data are **immutable snapshots**; the Flow DAG draft is a separate editable copy with a base ETag; live status never mutates drafts; stale SSE gaps trigger `resync` (refetch status); status overlays degrade gracefully (grey "unknown" LEDs when disconnected, banner shown).

---

## 11. Security and privacy in the GUI

- No secrets in the DOM or state: secret fields are write-only (placeholder `••••` + "Replace"); profile pickers show names only.
- No PHI in the flow views (names, counters, hosts, ports only); message content lives only in the message viewer, memory-only, cleared on route change and idle lock; copy/export of content is permission-gated and audited server-side.
- Strict CSP; no `innerHTML` with untrusted strings (Lit templates only; `unsafeHTML` banned by lint); SVG export sanitizes text; clipboard payloads contain no secrets.
- CSRF token and session handling per `api.md` §3.3; idle-lock overlay after `session.idle` minus 2 min with a re-auth prompt (content views are cleared).
- Local drafts in IndexedDB contain flow definitions without secrets; cleared on logout.

---

## 12. Performance, accessibility and i18n requirements (summary)

- Budgets: §2 and §5.6; route-level lazy loading; TTI ≤ 1.5 s on a mid-range laptop for the dashboard; builder open ≤ 400 ms for a 10-destination flow; workspace with 300 flows renders in ≤ 600 ms with LOD.
- Accessibility: WCAG 2.2 AA across all views; axe-core clean in CI; keyboard-only completion of every task (create flow, add source/destinations, connect, edit scripts, link flows, deploy); screen-reader smoke tests (NVDA/VoiceOver scripts in the release checklist).
- i18n: all strings externalized; `nl` and `en` complete; date/number formats via `Intl`; no text embedded in SVG paths except labels via `<text>` with translation.

---

## 13. Tests

1. **Flow library unit tests (web-test-runner):** coordinate math (screen↔flow, zoom-at-point invariants), gesture state machine (table-driven pointer sequences), snapping/guides, edge path generators (golden SVG path strings for bezier/smoothstep/step/straight in all handle-position combinations), connection validation and snapping, selection (box modes), virtualization (visible set computation), LOD thresholds, history (apply/revert inverse property, coalescing), auto-layout (determinism, crossing counts on fixtures, cycle handling, groups), `toSvg` golden outputs, keyboard maps.
2. **Property/fuzz:** random operation sequences (add/move/delete/connect/reconnect/undo/redo) preserve invariants — edges reference existing nodes, no duplicate ids, `undo∘do = id`, serialization round trip (`toJSON/fromJSON`); `FuzzProjection` for the flow projection (random flow definitions ↔ nodes/edges ↔ patches round trip: `apply(project(d), noop) == d`, patches minimal and reversible).
3. **Component tests:** custom nodes/handles/edges render, handle measurement after content resize, theming tokens, high-contrast/forced-colors snapshots, reduced-motion behavior, RTL logical properties smoke.
4. **E2E (Playwright, real engine with seeded data):**
   - *Flow builder:* drag MLLP Listener (`input`), `hl7-to-xml` (`internal`), and MLLP Sender + File/SFTP Writer (`output`) onto the canvas; wire `MLLP → MLLP Sender` and `MLLP → hl7-to-xml → SFTP`; add a second disconnected subgraph (`File Reader SMB → File Writer SMB`) in the same Flow; splice an `internal` node onto an existing edge; verify cycle and same-input-diamond rejection; toggle edge enabled/disabled; quick-add via drag-to-empty; edit settings/filter/transformer/template; validate; save; conflict dialog path (second session edits first); deploy with pending grants; live overlay with injected traffic (per-node counters/animation/queue depth); undo/redo through all of the above.
   - *Workspace:* drag Flows from the palette, draw cross-flow links A→B→C, validity feedback (cycle rejection), link dialog diffs, transactional creation (both revisions), delete/retarget links, dependency-ordered deploy, group/ungroup, auto-layout, restricted-flow stubs for a limited-scope user, shared workspace permissions.
   - *Input modalities:* each scenario above in **mouse**, **touch** (Playwright touch emulation: pan/pinch/drag/handle drag), and **keyboard-only** variants.
   - *Read-only user* sees non-editable canvas; permission-hidden controls.
5. **Visual regression:** screenshot tests per node/edge state (selected, error, disabled, live), light/dark, `en`/`nl`/pseudo-locale, zoom LODs; diff threshold ≤ 0.1 % pixels.
6. **Accessibility:** axe-core on every route/state, focus order and focus-visible tests, live-region announcements asserted, target-size checks, keyboard traps absent, outline-view parity test (every canvas operation exists in outline).
7. **Performance (CI, headless Chromium with CPU throttling 4×):** synthetic graphs (100/300/1,000 nodes) — frame time percentiles during pan/zoom/drag recorded via `requestAnimationFrame` sampling; budgets in §5.6 (relaxed ×2 under throttling) gate merges; bundle-size gate (§2).
8. **Security:** CSP violations fail tests; no `innerHTML` usage lint; secret-leak canary (sentinel secret never present in DOM/state/exports); XSS vectors in node names/labels/tags (`<img onerror>`, SVG payloads) rendered inert in canvas, minimap, SVG/PNG export, clipboard.
9. **i18n:** missing-key detector, pseudo-locale overflow checks on nodes and toolbars.
10. **Acceptance:** all green; Lighthouse accessibility ≥ 95 on main routes; no third-party runtime dependency besides Lit (+ CodeMirror lazy); bundle budgets met; the gallery documents every `jc-flow*` component and token.

---

## 14. Spikes (M0–M2)

| # | Question | Decision rule |
|---|---|---|
| 1 | In-repo `jc-flow` vs adopting the framework-agnostic `@xyflow/system` (MIT) core: size, dependency tree (it pulls `d3-zoom/drag/selection`), maintenance | Prefer in-repo to honor SPEC §2.2; adopt only if the dependency count and bundle impact are acceptable and the code is vendored; record decision |
| 2 | Pointer-based custom drag-and-drop vs HTML5 DnD (touch, shadow DOM, cross-frame), with drag ghost rendering | custom Pointer Events controller (spec default); keep HTML5 DnD only for external files |
| 3 | SVG edges vs canvas renderer at 1,000+ edges; hit testing cost; text label rendering | SVG default; canvas fallback only if the perf gate fails |
| 4 | Shadow DOM + `ResizeObserver` + `pointer capture` + CodeMirror inside the inspector | confirm CodeMirror in shadow root (focus, IME, selection); fallback: light-DOM host for the editor |
| 5 | LOD thresholds and `content-visibility` behavior across browsers (Safari) | tune; feature-detect |
| 6 | Auto-layout quality vs cost for 300 flows with groups | accept simple barycenter; defer advanced routing |
| 7 | Browser memory with IndexedDB drafts and large flow definitions | cap draft size; compress |

---

## 15. Milestones (GUI) and amendments

| GUI milestone | Scope | Aligns with |
|---|---|---|
| **G0** | Shell, auth/session UI, API client, SSE client, design tokens + core components, router, i18n scaffolding, permission helpers | M0 |
| **G1** | Dashboard, Flow list, **outline-view Flow DAG editor** (forms from schema), message browser (basic), script editor/tester | M1–M2 |
| **G2** | **`jc-flow` library** (all §5 features) + gallery; **Flow DAG builder canvas** (Input / Internal / Output palette, disconnected subgraphs, edge splicing, live cycle/diamond validation, layered auto-layout, inspector, undo/redo, save/deploy, live overlay) | M2–M3 (library), M5 (live overlay) |
| **G3** | **Workspace canvas**: Flow nodes, cross-flow links (`flow-writer` → `flow-reader`), groups, transactional link creation, layered layout, dependency-ordered deploy, shared workspaces | M7 |
| **G4** | Libraries, connections/grants, storage, operations, admin views, approvals, audit; external-systems layer; flow trace | M5–M7 |
| **G5** | Hardening: perf budgets, a11y audit with assistive-tech testing, visual regression suite, `nl` review, docs | M6 |

Amendments elsewhere:

1. `SPEC.md` §10: replaced by a pointer to this file (overview kept); §16 milestones reference G0–G5.
2. `api.md`: add the endpoints in §9 (applied by reference; implementation includes them in the route registry).
3. `connector-flow.md` §6: the GUI's graph/links behaviour is specified here (§6.7, §7).
4. `libraries.md` §4: template kinds `*.flow.yaml` and `*.rules.yaml` are the palette's "Templates" section.
