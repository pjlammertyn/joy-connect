// SPDX-License-Identifier: MPL-2.0
// Full G2 jc-flow DAG canvas component (docs/spec/gui.md §5 & §6):
// Pan/zoom, snap-to-grid, real-time DAG validation (cycles & same-input diamonds),
// edge style switcher, live SSE overlay, minimap, keyboard operation, aria-live announcements, SVG export.

import { LitElement, css, html, svg } from "lit";
import type { Definition } from "../api/generated.js";
import {
  computeCanvasLayout,
  type CanvasNodeLayout,
  type NodePosition,
} from "../flows/canvas-layout.js";
import {
  clampZoom,
  computeEdgePath,
  exportFlowSvg,
  isValidDagConnection,
  layoutLayered,
  snapToGrid,
  type EdgePathKind,
} from "../flows/jc-flow-core.js";
import "./jc-flow-minimap.js";

export interface NodeLiveStats {
  state?: "running" | "paused" | "stopped" | "error" | "deploying" | "undeployed";
  received?: number;
  sent?: number;
  errors?: number;
  queued?: number;
}

export class JcFlowCanvas extends LitElement {
  static properties = {
    definition: { attribute: false },
    positions: { attribute: false },
    liveStats: { attribute: false },
    selectedNodeId: { type: String },
    readonly: { type: Boolean },
    liveOverlay: { type: Boolean },
    debugPausedNodeId: { type: String },
    debugVisitedNodes: { attribute: false },
    zoom: { type: Number, state: true },
    snapGrid: { type: Boolean, state: true },
    locked: { type: Boolean, state: true },
    showMinimap: { type: Boolean, state: true },
    edgeKind: { type: String, state: true },
    connectFrom: { type: String, state: true },
    connectError: { type: String, state: true },
    announcement: { type: String, state: true },
  };

  declare definition: Definition;
  declare positions: Record<string, NodePosition>;
  declare liveStats: Record<string, NodeLiveStats>;
  declare selectedNodeId: string;
  declare readonly: boolean;
  declare liveOverlay: boolean;
  declare debugPausedNodeId: string;
  declare debugVisitedNodes: Record<string, string>;
  declare zoom: number;
  declare snapGrid: boolean;
  declare locked: boolean;
  declare showMinimap: boolean;
  declare edgeKind: EdgePathKind;
  declare connectFrom: string;
  declare connectError: string;
  declare announcement: string;

  private dragState: {
    nodeId: string;
    startClientX: number;
    startClientY: number;
    origX: number;
    origY: number;
    moved: boolean;
  } | null = null;

  private livePositions: Record<string, NodePosition> = {};

  static styles = css`
    :host {
      display: grid;
      gap: 8px;
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 6px 10px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      font-size: var(--jc-text-xs, 12px);
    }
    .toolbar-group {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
    }
    .canvas-shell {
      position: relative;
    }
    .canvas-wrap {
      position: relative;
      overflow: auto;
      min-block-size: 400px;
      max-block-size: 620px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      background-image: radial-gradient(var(--jc-border) 1px, transparent 1px);
      background-size: 20px 20px;
      outline: none;
    }
    .canvas-wrap:focus-visible {
      box-shadow: 0 0 0 2px var(--jc-accent, #2563eb);
    }
    .minimap-dock {
      position: absolute;
      inset-inline-end: 12px;
      inset-block-end: 12px;
      z-index: 4;
    }
    .connect-err {
      padding: 6px 10px;
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-err, #dc2626);
      background: var(--jc-surface);
      color: var(--jc-err, #dc2626);
      font-size: var(--jc-text-xs, 12px);
      font-weight: 600;
    }
    .sr-only {
      position: absolute;
      inline-size: 1px;
      block-size: 1px;
      overflow: hidden;
      clip-path: inset(50%);
      white-space: nowrap;
    }
    svg.dag {
      display: block;
      user-select: none;
    }
    path.edge {
      fill: none;
      stroke: var(--jc-text-muted, #64748b);
      stroke-width: 2;
      cursor: pointer;
    }
    path.edge.disabled {
      stroke-dasharray: 4 4;
      opacity: 0.45;
    }
    path.edge.animated {
      stroke-dasharray: 6 4;
      animation: jc-edge-flow 1s linear infinite;
    }
    @keyframes jc-edge-flow {
      from { stroke-dashoffset: 20; }
      to { stroke-dashoffset: 0; }
    }
    @media (prefers-reduced-motion: reduce) {
      path.edge.animated { animation: none; }
    }
    path.edge:hover {
      stroke: var(--jc-accent, #2563eb);
      stroke-width: 2.5;
    }
    g.node-group { cursor: grab; }
    g.node-group.readonly { cursor: pointer; }
    g.node-group:active { cursor: grabbing; }
    rect.node-card {
      rx: 8;
      ry: 8;
      fill: var(--jc-surface);
      stroke: var(--jc-border);
      stroke-width: 1.5;
    }
    g.node-group.kind-input rect.node-bar { fill: var(--jc-ok, #16a34a); }
    g.node-group.kind-internal rect.node-bar { fill: var(--jc-accent, #2563eb); }
    g.node-group.kind-output rect.node-bar { fill: var(--jc-warn, #d97706); }
    g.node-group.selected rect.node-card {
      stroke: var(--jc-accent, #2563eb);
      stroke-width: 2.5;
    }
    g.node-group.connect-src rect.node-card {
      stroke: var(--jc-ok, #16a34a);
      stroke-dasharray: 5 3;
      stroke-width: 2.5;
    }
    g.node-group.connect-invalid rect.node-card {
      stroke: var(--jc-err, #dc2626);
      stroke-dasharray: 3 3;
    }
    g.node-group.debug-visited rect.node-card {
      stroke: var(--jc-ok, #11693d);
      stroke-width: 2;
    }
    g.node-group.debug-paused rect.node-card {
      stroke: var(--jc-warn, #8f4f00);
      stroke-width: 3;
    }
    text.debug-badge {
      fill: var(--jc-warn, #8f4f00);
      font-size: 9.5px;
      font-weight: 700;
      font-family: var(--jc-font-mono, monospace);
    }
    text.node-title {
      fill: var(--jc-text, #0f172a);
      font-size: 13px;
      font-weight: 600;
      font-family: var(--jc-font-sans, system-ui, sans-serif);
    }
    text.node-sub {
      fill: var(--jc-text-muted, #64748b);
      font-size: 11px;
      font-family: var(--jc-font-mono, monospace);
    }
    text.node-stats {
      fill: var(--jc-text-muted, #64748b);
      font-size: 10px;
      font-family: var(--jc-font-mono, monospace);
    }
    circle.port {
      fill: var(--jc-surface);
      stroke: var(--jc-text-muted, #64748b);
      stroke-width: 1.5;
    }
    circle.status-dot.running { fill: var(--jc-ok, #16a34a); }
    circle.status-dot.error { fill: var(--jc-err, #dc2626); }
    circle.status-dot.paused { fill: var(--jc-warn, #d97706); }
    circle.status-dot.stopped { fill: var(--jc-text-muted, #64748b); }
    .hint { color: var(--jc-text-muted, #64748b); }
  `;

  constructor() {
    super();
    this.definition = { storage: { preset: "production" }, nodes: [], edges: [] };
    this.positions = {};
    this.liveStats = {};
    this.selectedNodeId = "";
    this.readonly = false;
    this.liveOverlay = true;
    this.debugPausedNodeId = "";
    this.debugVisitedNodes = {};
    this.zoom = 1;
    this.snapGrid = true;
    this.locked = false;
    this.showMinimap = true;
    this.edgeKind = "bezier";
    this.connectFrom = "";
    this.connectError = "";
    this.announcement = "";
  }

  private get effectivePositions(): Record<string, NodePosition> {
    return { ...this.positions, ...this.livePositions };
  }

  private announce(msg: string) {
    this.announcement = msg;
  }

  private onNodePointerDown(e: PointerEvent, item: CanvasNodeLayout) {
    if (e.button !== 0) return;
    this.connectError = "";

    if (this.connectFrom) {
      if (this.connectFrom !== item.node.id) {
        const check = isValidDagConnection(this.definition, this.connectFrom, item.node.id);
        if (!check.valid) {
          this.connectError = check.reason ?? "Invalid connection";
          this.announce(this.connectError);
          this.connectFrom = "";
          return;
        }
        this.announce(`Connected ${this.connectFrom} to ${item.node.id}`);
        this.dispatchEvent(
          new CustomEvent("jc-edge-create", {
            detail: { from: this.connectFrom, to: item.node.id },
            bubbles: true,
            composed: true,
          }),
        );
      }
      this.connectFrom = "";
      return;
    }

    this.selectedNodeId = item.node.id;
    this.dispatchEvent(
      new CustomEvent("jc-node-select", {
        detail: { nodeId: item.node.id },
        bubbles: true,
        composed: true,
      }),
    );

    if (this.readonly || this.locked) return;

    this.dragState = {
      nodeId: item.node.id,
      startClientX: e.clientX,
      startClientY: e.clientY,
      origX: item.x,
      origY: item.y,
      moved: false,
    };
    (e.currentTarget as Element).setPointerCapture(e.pointerId);
  }

  private onNodePointerMove(e: PointerEvent) {
    if (!this.dragState) return;
    const dx = (e.clientX - this.dragState.startClientX) / this.zoom;
    const dy = (e.clientY - this.dragState.startClientY) / this.zoom;
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) {
      this.dragState.moved = true;
    }
    const raw = {
      x: Math.max(12, this.dragState.origX + dx),
      y: Math.max(12, this.dragState.origY + dy),
    };
    const snapped = snapToGrid(raw, 10, this.snapGrid && !e.altKey);
    this.livePositions = { ...this.livePositions, [this.dragState.nodeId]: snapped };
    this.requestUpdate();
  }

  private onNodePointerUp(e: PointerEvent) {
    if (!this.dragState) return;
    const st = this.dragState;
    this.dragState = null;
    try {
      (e.currentTarget as Element).releasePointerCapture(e.pointerId);
    } catch {
      // ignore if capture already ended
    }
    const pos = this.livePositions[st.nodeId];
    if (st.moved && pos) {
      this.announce(`Moved ${st.nodeId} to ${pos.x}, ${pos.y}`);
      this.dispatchEvent(
        new CustomEvent("jc-node-move", {
          detail: { nodeId: st.nodeId, x: pos.x, y: pos.y },
          bubbles: true,
          composed: true,
        }),
      );
    }
  }

  private onCanvasWheel(e: WheelEvent) {
    if (!e.ctrlKey && !e.metaKey) return;
    e.preventDefault();
    const factor = Math.pow(2, -e.deltaY * 0.002);
    this.zoom = clampZoom(this.zoom * factor, 0.25, 2.0);
  }

  private onCanvasKeyDown(e: KeyboardEvent) {
    const nodes = this.definition.nodes ?? [];
    if (e.key === "Escape") {
      this.connectFrom = "";
      this.connectError = "";
      return;
    }
    if (e.key === "f" || e.key === "F") {
      this.zoom = 1;
      return;
    }
    if (e.key === "m" || e.key === "M") {
      this.showMinimap = !this.showMinimap;
      return;
    }
    if (this.readonly || !this.selectedNodeId) return;

    if (e.key === "c" || e.key === "C") {
      this.startConnectMode();
      return;
    }
    if (e.key === "Delete" || e.key === "Backspace") {
      this.dispatchEvent(
        new CustomEvent("jc-node-delete", {
          detail: { nodeId: this.selectedNodeId },
          bubbles: true,
          composed: true,
        }),
      );
      this.announce(`Deleted ${this.selectedNodeId}`);
      return;
    }
    if (["ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight"].includes(e.key) && !this.locked) {
      e.preventDefault();
      const step = e.shiftKey ? 50 : 10;
      const cur = this.effectivePositions[this.selectedNodeId] ?? { x: 48, y: 48 };
      const next = {
        x: Math.max(12, cur.x + (e.key === "ArrowRight" ? step : e.key === "ArrowLeft" ? -step : 0)),
        y: Math.max(12, cur.y + (e.key === "ArrowDown" ? step : e.key === "ArrowUp" ? -step : 0)),
      };
      this.livePositions = { ...this.livePositions, [this.selectedNodeId]: next };
      this.dispatchEvent(
        new CustomEvent("jc-node-move", {
          detail: { nodeId: this.selectedNodeId, x: next.x, y: next.y },
          bubbles: true,
          composed: true,
        }),
      );
      return;
    }
    if (e.key === "Tab" && nodes.length > 0) {
      const idx = nodes.findIndex((n) => n.id === this.selectedNodeId);
      const nextIdx = (idx + (e.shiftKey ? -1 : 1) + nodes.length) % nodes.length;
      const nextNode = nodes[nextIdx];
      if (nextNode) {
        this.selectedNodeId = nextNode.id;
        this.dispatchEvent(
          new CustomEvent("jc-node-select", {
            detail: { nodeId: nextNode.id },
            bubbles: true,
            composed: true,
          }),
        );
      }
    }
  }

  private startConnectMode() {
    if (!this.selectedNodeId || this.readonly) return;
    this.connectError = "";
    this.connectFrom = this.connectFrom === this.selectedNodeId ? "" : this.selectedNodeId;
  }

  private applyAutoLayout() {
    if (this.readonly) return;
    const nodes = (this.definition.nodes ?? []).map((n) => ({ id: n.id }));
    const edges = (this.definition.edges ?? []).map((e) => ({ from: e.from, to: e.to }));
    const next = layoutLayered(nodes, edges, { direction: "LR" });
    this.livePositions = next;
    this.announce("Auto-layout applied");
    this.dispatchEvent(
      new CustomEvent("jc-auto-layout", {
        detail: { positions: next },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private triggerSvgExport() {
    const layout = computeCanvasLayout(this.definition, this.effectivePositions);
    const svgText = exportFlowSvg(
      "Joy Connect Flow DAG",
      layout.nodes.map((item) => ({
        id: item.node.id,
        label: item.node.name || item.node.id,
        sublabel: `${item.node.kind} · ${item.node.type}`,
        kind: item.node.kind,
        x: item.x,
        y: item.y,
        width: item.width,
        height: item.height,
      })),
      (this.definition.edges ?? []).map((e) => ({ from: e.from, to: e.to })),
      this.edgeKind,
    );
    this.dispatchEvent(
      new CustomEvent("jc-export-svg", {
        detail: { svg: svgText },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private onEdgeClick(from: string, to: string) {
    if (this.readonly) return;
    this.dispatchEvent(
      new CustomEvent("jc-edge-click", {
        detail: { from, to },
        bubbles: true,
        composed: true,
      }),
    );
  }

  render() {
    const layout = computeCanvasLayout(this.definition, this.effectivePositions);
    const scaledW = Math.round(layout.width * this.zoom);
    const scaledH = Math.round(layout.height * this.zoom);
    const edgePaths = layout.edges.map((e) => ({
      ...e,
      d: computeEdgePath(
        this.edgeKind,
        { x: e.from.x + e.from.width, y: e.from.y + e.from.height / 2 },
        { x: e.to.x, y: e.to.y + e.to.height / 2 },
      ),
    }));

    return html`
      <div class="toolbar">
        <div class="toolbar-group">
          <jc-button size="sm" variant="ghost" @click=${() => (this.zoom = clampZoom(this.zoom - 0.1, 0.25, 2.0))}>−</jc-button>
          <span>${Math.round(this.zoom * 100)}%</span>
          <jc-button size="sm" variant="ghost" @click=${() => (this.zoom = clampZoom(this.zoom + 0.1, 0.25, 2.0))}>+</jc-button>
          <jc-button size="sm" variant="ghost" @click=${() => (this.zoom = 1)}>Fit</jc-button>
          <jc-button size="sm" variant="ghost" @click=${() => (this.showMinimap = !this.showMinimap)}>
            ${this.showMinimap ? "Hide Map" : "Minimap"}
          </jc-button>
          <jc-button size="sm" variant="ghost" @click=${this.triggerSvgExport}>Export SVG</jc-button>
          ${!this.readonly
            ? html`
                <jc-button size="sm" variant="ghost" @click=${() => (this.snapGrid = !this.snapGrid)}>
                  Grid: ${this.snapGrid ? "ON" : "OFF"}
                </jc-button>
                <jc-button size="sm" variant="ghost" @click=${() => (this.locked = !this.locked)}>
                  ${this.locked ? "Unlock" : "Lock"}
                </jc-button>
                <jc-button size="sm" variant="ghost" @click=${this.applyAutoLayout}>Auto-layout</jc-button>
                <jc-button
                  size="sm"
                  variant=${this.connectFrom ? "primary" : "secondary"}
                  ?disabled=${!this.selectedNodeId}
                  @click=${this.startConnectMode}
                >
                  ${this.connectFrom ? `Click target for ${this.connectFrom}...` : "Connect →"}
                </jc-button>
              `
            : html`<span class="hint">Read-only DAG view</span>`}
        </div>
        <div class="toolbar-group">
          <jc-select
            aria-label="Edge routing style"
            .value=${this.edgeKind}
            .options=${[
              { value: "bezier", label: "Bezier" },
              { value: "smoothstep", label: "Smoothstep" },
              { value: "step", label: "Step" },
              { value: "straight", label: "Straight" },
            ]}
            @jc-change=${(e: CustomEvent<{ value: string }>) => (this.edgeKind = e.detail.value as EdgePathKind)}
          ></jc-select>
          <span class="hint">${layout.nodes.length} nodes · ${layout.edges.length} edges</span>
        </div>
      </div>

      ${this.connectError ? html`<div class="connect-err" role="alert">${this.connectError}</div>` : null}
      <div class="sr-only" aria-live="polite">${this.announcement}</div>

      <div class="canvas-shell">
        <div
          class="canvas-wrap"
          role="application"
          aria-roledescription="flow diagram"
          aria-label="Flow DAG Canvas"
          tabindex="0"
          @wheel=${this.onCanvasWheel}
          @keydown=${this.onCanvasKeyDown}
        >
          <svg
            class="dag"
            width=${scaledW}
            height=${scaledH}
            viewBox=${`0 0 ${layout.width} ${layout.height}`}
          >
            <defs>
              <marker
                id="jc-arrow"
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="currentColor"></path>
              </marker>
            </defs>

            ${edgePaths.map((e) => {
              const disabled = e.edge.enabled === false;
              const srcStats = this.liveStats[e.edge.from];
              const animated = this.liveOverlay && !disabled && (srcStats?.sent ?? srcStats?.received ?? 0) > 0;
              const cls = ["edge", disabled ? "disabled" : "", animated ? "animated" : ""].filter(Boolean).join(" ");
              return svg`
                <path
                  class=${cls}
                  d=${e.d}
                  marker-end="url(#jc-arrow)"
                  @click=${() => this.onEdgeClick(e.edge.from, e.edge.to)}
                >
                  <title>${e.edge.from} → ${e.edge.to}${disabled ? " (disabled)" : ""}</title>
                </path>
              `;
            })}

            ${layout.nodes.map((item) => {
              const kindClass =
                item.node.kind === "input"
                  ? "kind-input"
                  : item.node.kind === "output"
                    ? "kind-output"
                    : "kind-internal";
              const invalidTarget =
                Boolean(this.connectFrom) &&
                this.connectFrom !== item.node.id &&
                !isValidDagConnection(this.definition, this.connectFrom, item.node.id).valid;
              const isDebugPaused = this.debugPausedNodeId === item.node.id;
              const isDebugVisited = !isDebugPaused && Boolean(this.debugVisitedNodes?.[item.node.id]);
              const cls = [
                "node-group",
                kindClass,
                this.readonly ? "readonly" : "",
                this.selectedNodeId === item.node.id ? "selected" : "",
                this.connectFrom === item.node.id ? "connect-src" : "",
                invalidTarget ? "connect-invalid" : "",
                isDebugVisited ? "debug-visited" : "",
                isDebugPaused ? "debug-paused" : "",
              ]
                .filter(Boolean)
                .join(" ");
              const label = (item.node.name || item.node.id).slice(0, 22);
              const sub = `${item.node.kind} · ${item.node.type}`.slice(0, 28);
              const st = this.liveStats[item.node.id];
              const statsLine =
                this.liveOverlay && st
                  ? `rx:${st.received ?? 0} tx:${st.sent ?? 0} err:${st.errors ?? 0}${st.queued ? ` q:${st.queued}` : ""}`
                  : "";
              const dotState = st?.state ?? "stopped";
              return svg`
                <g
                  class=${cls}
                  role="group"
                  aria-label=${`${label} (${item.node.kind} ${item.node.type})`}
                  transform=${`translate(${item.x}, ${item.y})`}
                  @pointerdown=${(ev: PointerEvent) => this.onNodePointerDown(ev, item)}
                  @pointermove=${this.onNodePointerMove}
                  @pointerup=${this.onNodePointerUp}
                >
                  <rect class="node-card" x="0" y="0" width=${item.width} height=${item.height}></rect>
                  <rect class="node-bar" x="0" y="0" width="6" height=${item.height} rx="3"></rect>
                  ${this.liveOverlay ? svg`<circle class=${`status-dot ${dotState}`} cx=${item.width - 14} cy="16" r="4.5"></circle>` : svg``}
                  <text class="node-title" x="16" y="26">${label}</text>
                  <text class="node-sub" x="16" y="45">${sub}</text>
                  ${isDebugPaused ? svg`<text class="debug-badge" x=${item.width - 56} y="16">PAUSED</text>` : svg``}
                  ${statsLine ? svg`<text class="node-stats" x="16" y="63">${statsLine}</text>` : svg``}
                  ${item.node.kind !== "input"
                    ? svg`<circle class="port" cx="0" cy=${item.height / 2} r="5"></circle>`
                    : svg``}
                  ${item.node.kind !== "output"
                    ? svg`<circle class="port" cx=${item.width} cy=${item.height / 2} r="5"></circle>`
                    : svg``}
                </g>
              `;
            })}
          </svg>
        </div>

        ${this.showMinimap
          ? html`
              <div class="minimap-dock">
                <jc-flow-minimap
                  .graphWidth=${layout.width}
                  .graphHeight=${layout.height}
                  .nodes=${layout.nodes.map((n) => ({
                    id: n.node.id,
                    x: n.x,
                    y: n.y,
                    width: n.width,
                    height: n.height,
                    kind: n.node.kind,
                    selected: n.node.id === this.selectedNodeId,
                  }))}
                ></jc-flow-minimap>
              </div>
            `
          : null}
      </div>
    `;
  }
}

if (!customElements.get("jc-flow-canvas")) {
  customElements.define("jc-flow-canvas", JcFlowCanvas);
}
