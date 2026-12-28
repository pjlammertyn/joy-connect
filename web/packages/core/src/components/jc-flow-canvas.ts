// SPDX-License-Identifier: MPL-2.0
// Full G2 jc-flow DAG canvas component (docs/spec/gui.md §5 & §6):
// Pan/zoom, snap-to-grid, real-time DAG validation (cycles & same-input diamonds),
// edge style switcher, live SSE overlay, minimap, keyboard operation, aria-live announcements, SVG export.

import { LitElement, css, html, svg } from "lit";
import type { Definition } from "../api/generated.js";
import {
  computeCanvasLayout,
  NODE_HEIGHT,
  NODE_WIDTH,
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
    connectCursor: { attribute: false, state: true },
    connectHoverTarget: { type: String, state: true },
    connectHoverInvalid: { type: String, state: true },
    dragOver: { type: Boolean, state: true },
    viewportW: { type: Number, state: true },
    viewportH: { type: Number, state: true },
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
  declare connectCursor: NodePosition | null;
  declare connectHoverTarget: string;
  declare connectHoverInvalid: string;
  declare dragOver: boolean;
  declare viewportW: number;
  declare viewportH: number;
  declare announcement: string;

  private connectDragStarted = false;
  private resizeObserver: ResizeObserver | null = null;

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
      display: flex;
      flex-direction: column;
      gap: 8px;
      flex: 1 1 auto;
      min-block-size: 0;
      block-size: 100%;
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
      flex: 1 1 auto;
      display: flex;
      min-block-size: 0;
    }
    .canvas-wrap {
      position: relative;
      flex: 1 1 auto;
      inline-size: 100%;
      block-size: 100%;
      overflow: auto;
      min-block-size: 240px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      outline: none;
    }
    .canvas-wrap.show-grid {
      background-image: radial-gradient(var(--jc-border) 1px, transparent 1px);
      background-size: 20px 20px;
    }
    .canvas-wrap.drop-active {
      border-color: var(--jc-accent, #2563eb);
      box-shadow: inset 0 0 0 2px color-mix(in srgb, var(--jc-accent, #2563eb) 35%, transparent);
    }
    .canvas-wrap.connecting {
      cursor: crosshair;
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
      -webkit-user-select: none;
      user-select: none;
    }
    path.edge-hit {
      fill: none;
      stroke: transparent;
      stroke-width: 14;
      cursor: pointer;
    }
    path.edge {
      fill: none;
      stroke: var(--jc-text-muted, #64748b);
      stroke-width: 2;
      cursor: pointer;
    }
    path.edge.has-scripts {
      stroke: var(--jc-accent, #2563eb);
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
    g.edge-group:hover path.edge,
    path.edge:hover {
      stroke: var(--jc-accent, #2563eb);
      stroke-width: 2.5;
    }
    g.edge-badge-group {
      cursor: pointer;
    }
    rect.edge-pill {
      fill: var(--jc-surface);
      stroke: var(--jc-border);
      stroke-width: 1.5;
      transition: stroke 120ms ease, stroke-width 120ms ease;
    }
    g.edge-badge-group:hover rect.edge-pill,
    g.edge-group:hover rect.edge-pill {
      stroke: var(--jc-accent, #2563eb);
      stroke-width: 2;
    }
    text.edge-label {
      fill: var(--jc-fg-muted, #475569);
      font-size: 10px;
      font-weight: 600;
      text-anchor: middle;
      pointer-events: none;
    }
    text.edge-meta-txt {
      fill: var(--jc-accent, #2563eb);
      font-size: 9px;
      font-weight: 700;
      text-anchor: middle;
      dominant-baseline: central;
    }
    text.edge-count-txt {
      fill: var(--jc-fg, #0f172a);
      font-size: 8.5px;
      font-weight: 700;
      dominant-baseline: central;
    }
    g.edge-icon-filter path {
      fill: color-mix(in srgb, var(--jc-warn, #d97706) 22%, transparent);
      stroke: var(--jc-warn, #d97706);
      stroke-width: 1.4;
      stroke-linejoin: round;
    }
    g.edge-icon-transformer path {
      fill: none;
      stroke: var(--jc-accent, #2563eb);
      stroke-width: 1.5;
      stroke-linecap: round;
      stroke-linejoin: round;
    }
    rect.node-resp-pill {
      fill: color-mix(in srgb, var(--jc-ok, #16a34a) 14%, var(--jc-surface));
      stroke: var(--jc-ok, #16a34a);
      stroke-width: 1.2;
    }
    g.node-resp-badge path {
      fill: none;
      stroke: var(--jc-ok, #16a34a);
      stroke-width: 1.5;
      stroke-linecap: round;
      stroke-linejoin: round;
    }
    path.edge-preview {
      fill: none;
      stroke: var(--jc-accent, #2563eb);
      stroke-width: 2.5;
      stroke-dasharray: 6 4;
      pointer-events: none;
    }
    path.edge-preview.ready {
      stroke: var(--jc-ok, #16a34a);
      stroke-width: 3;
      stroke-dasharray: none;
    }
    path.edge-preview.invalid {
      stroke: var(--jc-err, #dc2626);
      stroke-width: 2.5;
      stroke-dasharray: 4 4;
    }
    @keyframes jc-connect-flash {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.2; }
    }
    @media (prefers-reduced-motion: no-preference) {
      path.edge-preview.ready {
        animation: jc-connect-flash 0.8s ease-in-out infinite;
      }
      g.node-group.connect-target-hover circle.port-in {
        animation: jc-connect-flash 0.8s ease-in-out infinite;
      }
    }
    g.node-group { cursor: grab; touch-action: none; }
    g.node-group.readonly { cursor: pointer; }
    g.node-group:active { cursor: grabbing; }
    g.node-group.connect-target-hover rect.node-card {
      stroke: var(--jc-ok, #16a34a);
      stroke-width: 3;
    }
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
    g.node-group.disabled rect.node-card {
      fill: var(--jc-surface-2, #f1f5f9);
      stroke: var(--jc-text-muted, #94a3b8);
      stroke-dasharray: 5 3;
    }
    g.node-group.disabled.selected rect.node-card {
      stroke: var(--jc-accent, #2563eb);
      stroke-width: 2.5;
    }
    g.node-group.disabled rect.node-bar {
      fill: var(--jc-text-muted, #94a3b8);
      opacity: 0.55;
    }
    g.node-group.disabled text.node-title {
      fill: var(--jc-text-muted, #64748b);
      text-decoration: line-through;
    }
    g.node-group.disabled text.node-sub,
    g.node-group.disabled text.node-stats {
      opacity: 0.7;
    }
    g.node-state-badge rect.state-pill {
      stroke-width: 1;
    }
    g.node-state-badge.enabled rect.state-pill {
      fill: color-mix(in srgb, var(--jc-ok, #16a34a) 14%, var(--jc-surface));
      stroke: var(--jc-ok, #16a34a);
    }
    g.node-state-badge.enabled circle.state-dot {
      fill: var(--jc-ok, #16a34a);
    }
    g.node-state-badge.enabled text.state-txt {
      fill: var(--jc-ok, #16a34a);
      font-size: 8.5px;
      font-weight: 700;
      font-family: var(--jc-font-mono, monospace);
      letter-spacing: 0.03em;
    }
    g.node-state-badge.disabled rect.state-pill {
      fill: var(--jc-surface);
      stroke: var(--jc-text-muted, #94a3b8);
      stroke-dasharray: 2 2;
    }
    g.node-state-badge.disabled text.state-txt {
      fill: var(--jc-text-muted, #64748b);
      font-size: 8px;
      font-weight: 700;
      font-family: var(--jc-font-mono, monospace);
      text-anchor: middle;
      letter-spacing: 0.03em;
    }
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
      transition: stroke 120ms ease, stroke-width 120ms ease, fill 120ms ease;
    }
    circle.port-hit {
      fill: transparent;
      stroke: none;
    }
    g.port-out-group {
      cursor: crosshair;
      touch-action: none;
    }
    g.port-out-group:hover circle.port-out,
    circle.port-out.active {
      stroke: var(--jc-accent, #2563eb);
      stroke-width: 2.5;
      fill: var(--jc-surface);
    }
    circle.port-out.active {
      stroke: var(--jc-ok, #16a34a);
    }
    circle.port-in.target-ready {
      stroke: var(--jc-accent, #2563eb);
      stroke-width: 2;
    }
    circle.port-in.target-hover {
      stroke: var(--jc-ok, #16a34a);
      fill: var(--jc-ok, #16a34a);
      stroke-width: 2.5;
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
    this.connectCursor = null;
    this.connectHoverTarget = "";
    this.connectHoverInvalid = "";
    this.dragOver = false;
    this.viewportW = 0;
    this.viewportH = 0;
    this.announcement = "";
  }

  override willUpdate(changed: Map<string, unknown>) {
    super.willUpdate(changed);
    if (changed.has("positions") && !this.dragState) {
      this.livePositions = {};
    }
  }

  override firstUpdated() {
    const wrap = this.renderRoot.querySelector(".canvas-wrap");
    if (wrap && typeof ResizeObserver === "function") {
      this.resizeObserver = new ResizeObserver((entries) => {
        const entry = entries[0];
        if (!entry) return;
        const w = Math.floor(entry.contentRect.width);
        const h = Math.floor(entry.contentRect.height);
        if (w !== this.viewportW || h !== this.viewportH) {
          this.viewportW = w;
          this.viewportH = h;
        }
      });
      this.resizeObserver.observe(wrap);
    }
  }

  override disconnectedCallback() {
    super.disconnectedCallback();
    this.resizeObserver?.disconnect();
    this.resizeObserver = null;
  }

  private get effectivePositions(): Record<string, NodePosition> {
    return { ...this.positions, ...this.livePositions };
  }

  private announce(msg: string) {
    this.announcement = msg;
  }

  private nodeLabel(id: string): string {
    const n = (this.definition.nodes ?? []).find((x) => x.id === id);
    return n?.name || n?.type || "connector";
  }

  private clientToWorld(clientX: number, clientY: number): NodePosition {
    const svgEl = this.renderRoot.querySelector("svg.dag");
    if (svgEl) {
      const rect = svgEl.getBoundingClientRect();
      return {
        x: (clientX - rect.left) / this.zoom,
        y: (clientY - rect.top) / this.zoom,
      };
    }
    const wrap = this.renderRoot.querySelector(".canvas-wrap") as HTMLElement | null;
    if (wrap) {
      const rect = wrap.getBoundingClientRect();
      return {
        x: (clientX - rect.left + wrap.scrollLeft) / this.zoom,
        y: (clientY - rect.top + wrap.scrollTop) / this.zoom,
      };
    }
    return { x: clientX / this.zoom, y: clientY / this.zoom };
  }

  private cancelConnect() {
    this.connectFrom = "";
    this.connectCursor = null;
    this.connectHoverTarget = "";
    this.connectHoverInvalid = "";
    this.connectDragStarted = false;
  }

  private commitConnect(targetNodeId: string) {
    const from = this.connectFrom;
    if (!from) return;
    if (from === targetNodeId) {
      this.cancelConnect();
      return;
    }
    const check = isValidDagConnection(this.definition, from, targetNodeId);
    if (!check.valid) {
      this.connectError = check.reason ?? "Invalid connection";
      this.announce(this.connectError);
      this.cancelConnect();
      return;
    }
    this.announce(`Connected ${this.nodeLabel(from)} to ${this.nodeLabel(targetNodeId)}`);
    this.dispatchEvent(
      new CustomEvent("jc-edge-create", {
        detail: { from, to: targetNodeId },
        bubbles: true,
        composed: true,
      }),
    );
    this.cancelConnect();
  }

  private updateConnectHover(pt: NodePosition, nodes: CanvasNodeLayout[]) {
    const hit = nodes.find(
      (n) =>
        n.node.id !== this.connectFrom &&
        pt.x >= n.x - 10 &&
        pt.x <= n.x + n.width + 6 &&
        pt.y >= n.y - 4 &&
        pt.y <= n.y + n.height + 4,
    );
    if (!hit) {
      this.connectHoverTarget = "";
      this.connectHoverInvalid = "";
      return;
    }
    const check = isValidDagConnection(this.definition, this.connectFrom, hit.node.id);
    if (check.valid) {
      this.connectHoverTarget = hit.node.id;
      this.connectHoverInvalid = "";
    } else {
      this.connectHoverTarget = "";
      this.connectHoverInvalid = hit.node.id;
    }
  }

  private onOutputPortPointerDown(e: PointerEvent, item: CanvasNodeLayout) {
    if (e.button !== 0 || this.readonly) return;
    e.stopPropagation();
    e.preventDefault();
    if (this.connectFrom === item.node.id) {
      this.cancelConnect();
      return;
    }
    this.connectError = "";
    this.connectFrom = item.node.id;
    this.selectedNodeId = item.node.id;
    this.connectHoverTarget = "";
    this.connectHoverInvalid = "";
    this.connectDragStarted = true;
    this.connectCursor = { x: item.x + item.width, y: item.y + item.height / 2 };
    this.dispatchEvent(
      new CustomEvent("jc-node-select", {
        detail: { nodeId: item.node.id },
        bubbles: true,
        composed: true,
      }),
    );
    const label = item.node.name || item.node.type;
    this.announce(`Connecting from ${label}. Hover a destination connector and click to confirm, or press Escape to cancel.`);
  }

  private onCanvasPointerMove(e: PointerEvent) {
    if (!this.connectFrom) return;
    const pt = this.clientToWorld(e.clientX, e.clientY);
    this.connectCursor = pt;
    const layout = computeCanvasLayout(this.definition, this.effectivePositions);
    this.updateConnectHover(pt, layout.nodes);
  }

  private onCanvasPointerUp(_e: PointerEvent) {
    if (!this.connectFrom || !this.connectDragStarted) return;
    this.connectDragStarted = false;
    if (this.connectHoverTarget) {
      this.commitConnect(this.connectHoverTarget);
    }
  }

  private onCanvasBackgroundPointerDown(e: PointerEvent) {
    if (!this.connectFrom) return;
    if ((e.target as Element | null)?.closest?.("g.node-group")) return;
    this.cancelConnect();
  }

  private onCanvasDragOver(e: DragEvent) {
    if (this.readonly) return;
    e.preventDefault();
    if (e.dataTransfer) {
      e.dataTransfer.dropEffect = "copy";
    }
    this.dragOver = true;
  }

  private onCanvasDragLeave(e: DragEvent) {
    const cur = e.currentTarget as Element;
    if (!cur.contains(e.relatedTarget as Node | null)) {
      this.dragOver = false;
    }
  }

  private onCanvasDrop(e: DragEvent) {
    if (this.readonly) return;
    e.preventDefault();
    this.dragOver = false;
    let payload: { type: string; kind?: string } = { type: "" };
    const rawJson = e.dataTransfer?.getData("application/x-jc-connector") ?? "";
    if (rawJson) {
      try {
        const parsed = JSON.parse(rawJson) as { type?: string; kind?: string };
        payload = { type: parsed.type ?? "", kind: parsed.kind };
      } catch {
        payload = { type: "" };
      }
    }
    if (!payload.type) {
      const plain = e.dataTransfer?.getData("text/plain") ?? "";
      if (plain) {
        payload = { type: plain };
      }
    }
    if (!payload.type) return;
    const pt = this.clientToWorld(e.clientX, e.clientY);
    const raw = {
      x: Math.max(12, pt.x - NODE_WIDTH / 2),
      y: Math.max(12, pt.y - NODE_HEIGHT / 2),
    };
    const pos = snapToGrid(raw, 10, this.snapGrid && !e.altKey);
    this.dispatchEvent(
      new CustomEvent("jc-connector-drop", {
        detail: { type: payload.type, kind: payload.kind, x: pos.x, y: pos.y },
        bubbles: true,
        composed: true,
      }),
    );
    this.announce("Dropped connector onto canvas");
  }

  private onNodePointerDown(e: PointerEvent, item: CanvasNodeLayout) {
    if (e.button !== 0) return;
    this.connectError = "";

    if (this.connectFrom) {
      e.stopPropagation();
      if (this.connectFrom !== item.node.id) {
        this.commitConnect(item.node.id);
      } else {
        this.cancelConnect();
      }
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
      this.announce(`Moved ${this.nodeLabel(st.nodeId)} to ${pos.x}, ${pos.y}`);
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
      this.cancelConnect();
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
    if (this.connectFrom === this.selectedNodeId) {
      this.cancelConnect();
      return;
    }
    const sel = (this.definition.nodes ?? []).find((n) => n.id === this.selectedNodeId);
    if (sel?.kind === "output") {
      this.connectError = "Output nodes cannot have outgoing edges";
      this.announce(this.connectError);
      return;
    }
    this.connectError = "";
    this.connectFrom = this.selectedNodeId;
    this.connectHoverTarget = "";
    this.connectHoverInvalid = "";
    this.connectDragStarted = false;
    const layout = computeCanvasLayout(this.definition, this.effectivePositions);
    const src = layout.nodes.find((n) => n.node.id === this.selectedNodeId);
    this.connectCursor = src ? { x: src.x + src.width, y: src.y + src.height / 2 } : null;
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
        label: item.node.name || item.node.type,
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

  private onNodeDoubleClick(e: MouseEvent, item: CanvasNodeLayout) {
    if ((e.target as Element | null)?.closest?.("g.port-out-group")) return;
    e.stopPropagation();
    this.dragState = null;
    this.selectedNodeId = item.node.id;
    this.dispatchEvent(
      new CustomEvent("jc-node-edit", {
        detail: { nodeId: item.node.id },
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

  private onEdgeDoubleClick(e: MouseEvent, from: string, to: string) {
    e.stopPropagation();
    this.dispatchEvent(
      new CustomEvent("jc-edge-edit", {
        detail: { from, to },
        bubbles: true,
        composed: true,
      }),
    );
  }

  render() {
    const layout = computeCanvasLayout(this.definition, this.effectivePositions);
    const worldW = Math.max(layout.width, this.viewportW > 0 ? Math.floor(Math.max(0, this.viewportW - 2) / this.zoom) : 0);
    const worldH = Math.max(layout.height, this.viewportH > 0 ? Math.floor(Math.max(0, this.viewportH - 2) / this.zoom) : 0);
    const scaledW = Math.round(worldW * this.zoom);
    const scaledH = Math.round(worldH * this.zoom);
    const edgePaths = layout.edges.map((e) => {
      const fromPt = { x: e.from.x + e.from.width, y: e.from.y + e.from.height / 2 };
      const toPt = { x: e.to.x, y: e.to.y + e.to.height / 2 };
      const filterCount =
        e.edge.filters && e.edge.filters.length > 0
          ? e.edge.filters.filter((s) => s.enabled !== false && Boolean(s.script?.trim())).length
          : e.edge.filter?.script?.trim() || e.to.node.filter?.script?.trim()
            ? 1
            : 0;
      const transformerCount =
        e.edge.transformers && e.edge.transformers.length > 0
          ? e.edge.transformers.filter((s) => s.enabled !== false && Boolean(s.script?.trim())).length
          : e.edge.transformer?.script?.trim() || e.to.node.transformer?.script?.trim()
            ? 1
            : 0;
      return {
        ...e,
        fromPt,
        toPt,
        midX: Math.round((fromPt.x + toPt.x) / 2),
        midY: Math.round((fromPt.y + toPt.y) / 2),
        filterCount,
        transformerCount,
        hasFilter: filterCount > 0,
        hasTransformer: transformerCount > 0,
        d: computeEdgePath(this.edgeKind, fromPt, toPt),
      };
    });

    const srcLayout = this.connectFrom
      ? layout.nodes.find((n) => n.node.id === this.connectFrom)
      : undefined;
    const hoverLayout = this.connectHoverTarget
      ? layout.nodes.find((n) => n.node.id === this.connectHoverTarget)
      : undefined;
    const wrapClass = [
      "canvas-wrap",
      this.snapGrid ? "show-grid" : "",
      this.dragOver ? "drop-active" : "",
      this.connectFrom ? "connecting" : "",
    ]
      .filter(Boolean)
      .join(" ");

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
                <jc-button
                  size="sm"
                  variant=${this.snapGrid ? "secondary" : "ghost"}
                  @click=${() => {
                    this.snapGrid = !this.snapGrid;
                    this.announce(this.snapGrid ? "Grid enabled" : "Grid disabled");
                  }}
                >
                  Grid: ${this.snapGrid ? "ON" : "OFF"}
                </jc-button>
                <jc-button size="sm" variant="ghost" @click=${() => (this.locked = !this.locked)}>
                  ${this.locked ? "Unlock" : "Lock"}
                </jc-button>
                <jc-button size="sm" variant="ghost" @click=${this.applyAutoLayout}>Auto-layout</jc-button>
                <slot name="toolbar-actions"></slot>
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
          class=${wrapClass}
          role="application"
          aria-roledescription="flow diagram"
          aria-label="Flow DAG Canvas"
          tabindex="0"
          @wheel=${this.onCanvasWheel}
          @keydown=${this.onCanvasKeyDown}
          @pointermove=${this.onCanvasPointerMove}
          @pointerup=${this.onCanvasPointerUp}
          @pointerdown=${this.onCanvasBackgroundPointerDown}
          @dragover=${this.onCanvasDragOver}
          @dragleave=${this.onCanvasDragLeave}
          @drop=${this.onCanvasDrop}
        >
          <svg
            class="dag"
            width=${scaledW}
            height=${scaledH}
            viewBox=${`0 0 ${worldW} ${worldH}`}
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
              <marker
                id="jc-arrow-preview"
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--jc-accent, #2563eb)"></path>
              </marker>
              <marker
                id="jc-arrow-preview-ready"
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--jc-ok, #16a34a)"></path>
              </marker>
              <marker
                id="jc-arrow-preview-invalid"
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="7"
                markerHeight="7"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" fill="var(--jc-err, #dc2626)"></path>
              </marker>
            </defs>

            ${edgePaths.map((e) => {
              const edgeDisabled = e.edge.enabled === false;
              const endpointDisabled = e.from.node.enabled === false || e.to.node.enabled === false;
              const disabled = edgeDisabled || endpointDisabled;
              const srcStats = this.liveStats[e.edge.from];
              const animated = this.liveOverlay && !disabled && (srcStats?.sent ?? srcStats?.received ?? 0) > 0;
              const hasScripts = e.hasFilter || e.hasTransformer;
              const cls = [
                "edge",
                disabled ? "disabled" : "",
                animated ? "animated" : "",
                hasScripts ? "has-scripts" : "",
              ]
                .filter(Boolean)
                .join(" ");
              const parts: string[] = [];
              if (e.filterCount === 1) parts.push("Filter");
              else if (e.filterCount > 1) parts.push(`${e.filterCount} Filters`);
              if (e.transformerCount === 1) parts.push("Transformer");
              else if (e.transformerCount > 1) parts.push(`${e.transformerCount} Transformers`);
              if (e.edge.wait_for_previous) parts.push("Wait Prev");
              if (e.edge.priority) parts.push(`P${e.edge.priority}`);
              const fromLabel = e.from.node.name || e.from.node.type;
              const toLabel = e.to.node.name || e.to.node.type;
              const routeName = (e.edge.name ?? "").trim();
              const stateNote = edgeDisabled
                ? " (disabled)"
                : endpointDisabled
                  ? " (inactive — connector disabled)"
                  : "";
              const edgeTitle = `${routeName ? `${routeName}: ` : ""}${fromLabel} → ${toLabel}${stateNote}${parts.length > 0 ? ` [${parts.join(" & ")}]` : ""} — double-click to edit`;
              const icons: Array<{ kind: "filter" | "transformer" | "wait" | "prio"; count?: number; width: number }> = [];
              if (e.hasFilter) icons.push({ kind: "filter", count: e.filterCount, width: e.filterCount > 1 ? 30 : 20 });
              if (e.hasTransformer) icons.push({ kind: "transformer", count: e.transformerCount, width: e.transformerCount > 1 ? 30 : 20 });
              if (e.edge.wait_for_previous) icons.push({ kind: "wait", width: 20 });
              if (e.edge.priority) icons.push({ kind: "prio", width: 20 });
              const pillW = icons.reduce((sum, ic) => sum + ic.width, 0) + 6;
              const hasBadge = icons.length > 0;
              const badgeTitle = `${parts.join(" & ")} — double-click to edit`;
              let cursorX = -pillW / 2 + 3;
              const positionedIcons = icons.map((ic) => {
                const centerX = cursorX + ic.width / 2;
                cursorX += ic.width;
                return { ...ic, x: centerX };
              });
              return svg`
                <g class="edge-group">
                  <path
                    class="edge-hit"
                    d=${e.d}
                    @click=${() => this.onEdgeClick(e.edge.from, e.edge.to)}
                    @dblclick=${(ev: MouseEvent) => this.onEdgeDoubleClick(ev, e.edge.from, e.edge.to)}
                  >
                    <title>${edgeTitle}</title>
                  </path>
                  <path
                    class=${cls}
                    d=${e.d}
                    marker-end="url(#jc-arrow)"
                    @click=${() => this.onEdgeClick(e.edge.from, e.edge.to)}
                    @dblclick=${(ev: MouseEvent) => this.onEdgeDoubleClick(ev, e.edge.from, e.edge.to)}
                  >
                    <title>${edgeTitle}</title>
                  </path>
                  ${routeName
                    ? svg`<text class="edge-label" x=${e.midX} y=${hasBadge ? e.midY - 16 : e.midY - 6}>${routeName}</text>`
                    : svg``}
                  ${hasBadge
                    ? svg`
                        <g
                          class="edge-badge-group"
                          transform=${`translate(${e.midX}, ${e.midY})`}
                          role="button"
                          aria-label=${badgeTitle}
                          @dblclick=${(ev: MouseEvent) => this.onEdgeDoubleClick(ev, e.edge.from, e.edge.to)}
                        >
                          <title>${badgeTitle}</title>
                          <rect class="edge-pill" x=${-pillW / 2} y="-11" width=${pillW} height="22" rx="11"></rect>
                          ${positionedIcons.map(({ kind, count, x }) => {
                            if (kind === "filter") {
                              const multi = (count ?? 0) > 1;
                              return svg`
                                <g class="edge-icon edge-icon-filter" transform=${`translate(${multi ? x - 5 : x}, 0)`}>
                                  <path d="M -5 -4.5 H 5 L 1.5 0 V 4.5 L -1.5 3 V 0 Z"></path>
                                </g>
                                ${multi ? svg`<text class="edge-count-txt" x=${x + 2} y="0.5">×${count}</text>` : svg``}
                              `;
                            }
                            if (kind === "wait") {
                              return svg`<text class="edge-meta-txt" x=${x} y="0">W</text>`;
                            }
                            if (kind === "prio") {
                              return svg`<text class="edge-meta-txt" x=${x} y="0">P${e.edge.priority}</text>`;
                            }
                            const multi = (count ?? 0) > 1;
                            return svg`
                              <g class="edge-icon edge-icon-transformer" transform=${`translate(${multi ? x - 5 : x}, 0)`}>
                                <path d="M -4.5 -2 L 0 -5.5 L 4.5 -2 M -4.5 2 L 0 5.5 L 4.5 2 M -4.5 0 H 4.5"></path>
                              </g>
                              ${multi ? svg`<text class="edge-count-txt" x=${x + 2} y="0.5">×${count}</text>` : svg``}
                            `;
                          })}
                        </g>
                      `
                    : svg``}
                </g>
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
              const isHoverTarget = this.connectHoverTarget === item.node.id;
              const isDebugPaused = this.debugPausedNodeId === item.node.id;
              const isDebugVisited = !isDebugPaused && Boolean(this.debugVisitedNodes?.[item.node.id]);
              const nodeDisabled = item.node.enabled === false;
              const hasRespBadge =
                item.node.kind === "output" && Boolean(item.node.response_transformer?.script?.trim());
              const pillW = nodeDisabled ? 54 : 36;
              const pillX = item.width - (hasRespBadge ? 32 : 8) - pillW;
              const pillY = item.height - 23;
              const cls = [
                "node-group",
                kindClass,
                nodeDisabled ? "disabled" : "",
                this.readonly ? "readonly" : "",
                this.selectedNodeId === item.node.id ? "selected" : "",
                this.connectFrom === item.node.id ? "connect-src" : "",
                invalidTarget ? "connect-invalid" : "",
                isHoverTarget ? "connect-target-hover" : "",
                isDebugVisited ? "debug-visited" : "",
                isDebugPaused ? "debug-paused" : "",
              ]
                .filter(Boolean)
                .join(" ");
              const portInClass = [
                "port",
                "port-in",
                Boolean(this.connectFrom) && this.connectFrom !== item.node.id && !invalidTarget ? "target-ready" : "",
                isHoverTarget ? "target-hover" : "",
              ]
                .filter(Boolean)
                .join(" ");
              const portOutClass = [
                "port",
                "port-out",
                this.connectFrom === item.node.id ? "active" : "",
              ]
                .filter(Boolean)
                .join(" ");
              const label = (item.node.name || item.node.type).slice(0, 22);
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
                  aria-label=${`${label} (${item.node.kind} ${item.node.type}${nodeDisabled ? ", disabled" : ""})`}
                  transform=${`translate(${item.x}, ${item.y})`}
                  @pointerdown=${(ev: PointerEvent) => this.onNodePointerDown(ev, item)}
                  @pointermove=${this.onNodePointerMove}
                  @pointerup=${this.onNodePointerUp}
                  @dblclick=${(ev: MouseEvent) => this.onNodeDoubleClick(ev, item)}
                >
                  <rect class="node-card" x="0" y="0" width=${item.width} height=${item.height}></rect>
                  <rect class="node-bar" x="0" y="0" width="6" height=${item.height} rx="3"></rect>
                  ${this.liveOverlay && !nodeDisabled ? svg`<circle class=${`status-dot ${dotState}`} cx=${item.width - 14} cy="16" r="4.5"></circle>` : svg``}
                  <text class="node-title" x="16" y="26">${label}</text>
                  <text class="node-sub" x="16" y="45">${sub}</text>
                  ${isDebugPaused ? svg`<text class="debug-badge" x=${item.width - 56} y="16">PAUSED</text>` : svg``}
                  ${statsLine ? svg`<text class="node-stats" x="16" y="63">${statsLine}</text>` : svg``}
                  ${nodeDisabled
                    ? svg`
                        <g class="node-state-badge disabled" transform=${`translate(${pillX}, ${pillY})`}>
                          <title>Connector disabled</title>
                          <rect class="state-pill" x="0" y="0" width=${pillW} height="16" rx="8"></rect>
                          <text class="state-txt" x=${pillW / 2} y="11">DISABLED</text>
                        </g>
                      `
                    : svg`
                        <g class="node-state-badge enabled" transform=${`translate(${pillX}, ${pillY})`}>
                          <title>Connector enabled</title>
                          <rect class="state-pill" x="0" y="0" width=${pillW} height="16" rx="8"></rect>
                          <circle class="state-dot" cx="8" cy="8" r="3"></circle>
                          <text class="state-txt" x="15" y="11">ON</text>
                        </g>
                      `}
                  ${hasRespBadge
                    ? svg`
                        <g
                          class="node-resp-badge"
                          transform=${`translate(${item.width - 18}, ${item.height - 15})`}
                          aria-label="Response Transformer configured"
                        >
                          <title>Response Transformer configured</title>
                          <rect class="node-resp-pill" x="-10" y="-9" width="20" height="18" rx="9"></rect>
                          <path d="M 4 3.5 V 0.5 C 4 -1 3 -2 1.5 -2 H -3.5 M -1 -4.5 L -3.5 -2 L -1 0.5"></path>
                        </g>
                      `
                    : svg``}
                  ${item.node.kind !== "input"
                    ? svg`<circle class=${portInClass} cx="0" cy=${item.height / 2} r="5.5"></circle>`
                    : svg``}
                  ${item.node.kind !== "output"
                    ? svg`
                        <g
                          class="port-out-group"
                          role="button"
                          aria-label=${`Connect from ${label}`}
                          @pointerdown=${(ev: PointerEvent) => this.onOutputPortPointerDown(ev, item)}
                        >
                          <circle class=${portOutClass} cx=${item.width} cy=${item.height / 2} r="5.5">
                            <title>Click or drag to connect from ${label}</title>
                          </circle>
                          <circle class="port-hit" cx=${item.width} cy=${item.height / 2} r="11"></circle>
                        </g>
                      `
                    : svg``}
                </g>
              `;
            })}

            ${srcLayout
              ? (() => {
                  const fromPt = { x: srcLayout.x + srcLayout.width, y: srcLayout.y + srcLayout.height / 2 };
                  const toPt = hoverLayout
                    ? { x: hoverLayout.x, y: hoverLayout.y + hoverLayout.height / 2 }
                    : (this.connectCursor ?? { x: fromPt.x + 24, y: fromPt.y });
                  const previewCls = this.connectHoverTarget
                    ? "edge-preview ready"
                    : this.connectHoverInvalid
                      ? "edge-preview invalid"
                      : "edge-preview";
                  const previewMarker = this.connectHoverTarget
                    ? "url(#jc-arrow-preview-ready)"
                    : this.connectHoverInvalid
                      ? "url(#jc-arrow-preview-invalid)"
                      : "url(#jc-arrow-preview)";
                  return svg`
                    <path
                      class=${previewCls}
                      d=${computeEdgePath(this.edgeKind, fromPt, toPt)}
                      marker-end=${previewMarker}
                    ></path>
                  `;
                })()
              : svg``}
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
                    disabled: n.node.enabled === false,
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
