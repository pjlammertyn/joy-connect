// SPDX-License-Identifier: MPL-2.0
// G3 Workspace Map canvas component shared by Designer (editable) and Viewer (strictly read-only).

import { LitElement, css, html, nothing, svg } from "lit";
import type { Flow } from "../api/generated.js";
import type { NodePosition } from "../flows/canvas-layout.js";
import { computeEdgePath, exportFlowSvg } from "../flows/jc-flow-core.js";
import "./jc-flow-minimap.js";

const FLOW_W = 220;
const FLOW_H = 80;
const GRID_STEP = 20;

export interface CrossFlowLink {
  id: string;
  from: string;
  to: string;
  writerNodeId: string;
  label: string;
}

export interface ExternalSystemNode {
  id: string;
  label: string;
  flowId: string;
  direction: "inbound" | "outbound";
}

export function extractWorkspaceFlowIds(layout?: Record<string, unknown> | null): string[] | null {
  if (!layout || typeof layout !== "object") return null;
  if (!Array.isArray(layout.flow_ids)) return null;
  return layout.flow_ids.filter((id): id is string => typeof id === "string" && id.length > 0);
}

export function filterFlowsForWorkspace(
  allFlows: Flow[],
  workspace?: { id?: string; layout?: unknown } | null,
): Flow[] {
  if (!workspace || workspace.id === "all") return allFlows;
  const ids = extractWorkspaceFlowIds(
    workspace.layout && typeof workspace.layout === "object"
      ? (workspace.layout as Record<string, unknown>)
      : null,
  );
  if (ids === null) return allFlows;
  const allowed = new Set(ids);
  return allFlows.filter((f) => allowed.has(f.id));
}

export function extractCrossFlowLinks(flows: Flow[]): CrossFlowLink[] {
  const links: CrossFlowLink[] = [];
  for (const f of flows) {
    for (const n of f.spec?.nodes ?? []) {
      if (n.kind === "output" && (n.type === "flow-writer" || n.type === "flow")) {
        const props = (n.properties ?? {}) as Record<string, unknown>;
        const target = typeof props.target_flow_id === "string" ? props.target_flow_id : "";
        if (target) {
          links.push({
            id: `${f.id}:${n.id}`,
            from: f.id,
            to: target,
            writerNodeId: n.id,
            label: n.name || n.id,
          });
        }
      }
    }
  }
  return links;
}

export function flowHasWriter(f: Flow): boolean {
  return (f.spec?.nodes ?? []).some(
    (n) => n.kind === "output" && (n.type === "flow-writer" || n.type === "flow") && n.enabled !== false,
  );
}

export function flowHasReader(f: Flow): boolean {
  return (f.spec?.nodes ?? []).some(
    (n) => n.kind === "input" && (n.type === "flow-reader" || n.type === "flow") && n.enabled !== false,
  );
}

function snapGrid(val: number): number {
  return Math.round(val / GRID_STEP) * GRID_STEP;
}

export function computeWorkspaceAutoLayout(
  flows: Flow[],
  links: CrossFlowLink[] = extractCrossFlowLinks(flows),
): Record<string, NodePosition> {
  const PAD_X = 40;
  const PAD_Y = 40;
  const STEP_X = 320; // FLOW_W (220) + 100
  const STEP_Y = 120; // FLOW_H (80) + 40
  const SECTION_GAP = 60;

  const positions: Record<string, NodePosition> = {};
  if (flows.length === 0) return positions;

  const flowById = new Map<string, Flow>();
  for (const f of flows) flowById.set(f.id, f);

  const validLinks = links.filter((l) => l.from !== l.to && flowById.has(l.from) && flowById.has(l.to));
  const linkedIds = new Set<string>();
  const outAdj = new Map<string, Set<string>>();
  const inAdj = new Map<string, Set<string>>();
  const undirAdj = new Map<string, Set<string>>();

  for (const l of validLinks) {
    linkedIds.add(l.from);
    linkedIds.add(l.to);
    if (!outAdj.has(l.from)) outAdj.set(l.from, new Set());
    outAdj.get(l.from)!.add(l.to);
    if (!inAdj.has(l.to)) inAdj.set(l.to, new Set());
    inAdj.get(l.to)!.add(l.from);
    if (!undirAdj.has(l.from)) undirAdj.set(l.from, new Set());
    undirAdj.get(l.from)!.add(l.to);
    if (!undirAdj.has(l.to)) undirAdj.set(l.to, new Set());
    undirAdj.get(l.to)!.add(l.from);
  }

  const byName = (a: Flow, b: Flow) =>
    a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || a.id.localeCompare(b.id);

  // Split linked flows into weakly connected components.
  const visited = new Set<string>();
  const components: Flow[][] = [];
  for (const f of flows) {
    if (!linkedIds.has(f.id) || visited.has(f.id)) continue;
    const comp: Flow[] = [];
    const queue = [f.id];
    visited.add(f.id);
    while (queue.length > 0) {
      const cur = queue.shift()!;
      comp.push(flowById.get(cur)!);
      for (const nxt of undirAdj.get(cur) ?? []) {
        if (!visited.has(nxt)) {
          visited.add(nxt);
          queue.push(nxt);
        }
      }
    }
    comp.sort(byName);
    components.push(comp);
  }
  components.sort((a, b) => b.length - a.length || byName(a[0]!, b[0]!));

  let cursorY = PAD_Y;
  for (const comp of components) {
    const rank = new Map<string, number>();
    for (const f of comp) rank.set(f.id, 0);
    const maxIter = Math.max(0, comp.length - 1);
    for (let iter = 0; iter < maxIter; iter++) {
      let changed = false;
      for (const f of comp) {
        const curRank = rank.get(f.id)!;
        for (const nxt of outAdj.get(f.id) ?? []) {
          if (rank.has(nxt) && rank.get(nxt)! < curRank + 1 && curRank + 1 <= maxIter) {
            rank.set(nxt, curRank + 1);
            changed = true;
          }
        }
      }
      if (!changed) break;
    }

    const columns = new Map<number, Flow[]>();
    let maxRank = 0;
    for (const f of comp) {
      const r = rank.get(f.id)!;
      maxRank = Math.max(maxRank, r);
      if (!columns.has(r)) columns.set(r, []);
      columns.get(r)!.push(f);
    }

    const rowIndex = new Map<string, number>();
    const rank0 = columns.get(0) ?? [];
    rank0.sort(byName);
    rank0.forEach((f, idx) => rowIndex.set(f.id, idx));

    for (let r = 1; r <= maxRank; r++) {
      const col = columns.get(r);
      if (!col) continue;
      const bary = (f: Flow) => {
        const preds = Array.from(inAdj.get(f.id) ?? []).filter((id) => rowIndex.has(id));
        if (preds.length === 0) return Number.MAX_SAFE_INTEGER;
        return preds.reduce((sum, id) => sum + rowIndex.get(id)!, 0) / preds.length;
      };
      col.sort((a, b) => bary(a) - bary(b) || byName(a, b));
      col.forEach((f, idx) => rowIndex.set(f.id, idx));
    }

    let maxRows = 1;
    for (const col of columns.values()) {
      maxRows = Math.max(maxRows, col.length);
    }
    const compHeight = maxRows * STEP_Y - (STEP_Y - FLOW_H);

    for (let r = 0; r <= maxRank; r++) {
      const col = columns.get(r);
      if (!col) continue;
      const colHeight = col.length * STEP_Y - (STEP_Y - FLOW_H);
      const offsetY = snapGrid((compHeight - colHeight) / 2);
      col.forEach((f, idx) => {
        positions[f.id] = {
          x: PAD_X + r * STEP_X,
          y: cursorY + offsetY + idx * STEP_Y,
        };
      });
    }
    cursorY = snapGrid(cursorY + compHeight + SECTION_GAP);
  }

  const standalone = flows
    .filter((f) => !linkedIds.has(f.id))
    .sort((a, b) => {
      const ga = a.group || "\uffff";
      const gb = b.group || "\uffff";
      return ga.localeCompare(gb) || byName(a, b);
    });

  if (standalone.length > 0) {
    const standaloneY = components.length > 0 ? cursorY : PAD_Y;
    const cols = standalone.length <= 1 ? 1 : standalone.length <= 4 ? 2 : standalone.length <= 9 ? 3 : 4;
    standalone.forEach((f, i) => {
      positions[f.id] = {
        x: PAD_X + (i % cols) * STEP_X,
        y: standaloneY + Math.floor(i / cols) * STEP_Y,
      };
    });
  }

  return positions;
}

export function extractExternalSystems(flows: Flow[]): ExternalSystemNode[] {
  const out: ExternalSystemNode[] = [];
  for (const f of flows) {
    for (const n of f.spec?.nodes ?? []) {
      const props = (n.properties ?? {}) as Record<string, unknown>;
      const endpoint =
        (typeof props.base_url === "string" && props.base_url) ||
        (typeof props.url === "string" && props.url) ||
        (typeof props.host === "string" && props.host ? `${props.host}:${props.port ?? ""}` : "") ||
        (typeof props.addr === "string" && props.addr) ||
        "";
      if (!endpoint) continue;
      const sanitized = endpoint.replace(/([a-z][a-z0-9+.-]*:\/\/)[^/@\s]+@/gi, "$1***@");
      out.push({
        id: `sys:${f.id}:${n.id}`,
        label: sanitized.slice(0, 26),
        flowId: f.id,
        direction: n.kind === "input" ? "inbound" : "outbound",
      });
    }
  }
  return out;
}

interface DragState {
  flowId: string;
  startX: number;
  startY: number;
  origX: number;
  origY: number;
  moved: boolean;
  captured: boolean;
}

export class JcWorkspaceCanvas extends LitElement {
  static properties = {
    workspaceId: { type: String },
    flows: { attribute: false },
    positions: { attribute: false },
    readonly: { type: Boolean },
    showSystems: { type: Boolean, state: true },
    snapGrid: { type: Boolean, state: true },
    selectedFlowId: { type: String, state: true },
    connectFromFlow: { type: String, state: true },
    connectPointer: { attribute: false },
    hoverTargetFlowId: { type: String, state: true },
    dragPos: { attribute: false },
  };

  declare workspaceId: string;
  declare flows: Flow[];
  declare positions: Record<string, NodePosition>;
  declare readonly: boolean;
  declare showSystems: boolean;
  declare snapGrid: boolean;
  declare selectedFlowId: string;
  declare connectFromFlow: string;
  declare connectPointer: NodePosition | null;
  declare hoverTargetFlowId: string;
  declare dragPos: Record<string, NodePosition>;

  private dragState: DragState | null = null;
  private suppressClickOnce = false;

  static styles = css`
    :host { display: grid; gap: 10px; }
    .bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 8px 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
    }
    .grp { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
    .map-wrap {
      overflow: auto;
      position: relative;
      min-block-size: 380px;
      max-block-size: 640px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
    }
    .map-wrap.grid-on {
      background-image: radial-gradient(var(--jc-border) 1px, transparent 1px);
      background-size: 20px 20px;
    }
    .empty-overlay {
      display: grid;
      place-items: center;
      min-block-size: 320px;
      padding: 24px;
      text-align: center;
      color: var(--jc-text-muted);
      font-size: var(--jc-text-sm, 13px);
    }
    svg.ws-svg { display: block; user-select: none; touch-action: none; }
    svg.ws-svg.connecting { cursor: crosshair; }
    rect.flow-card {
      rx: 8;
      ry: 8;
      fill: var(--jc-surface);
      stroke: var(--jc-border);
      stroke-width: 1.5;
      transition: stroke 120ms ease, stroke-width 120ms ease;
    }
    g.flow-node { cursor: grab; }
    g.flow-node.readonly { cursor: pointer; }
    g.flow-node.dragging { cursor: grabbing; }
    g.flow-node.selected rect.flow-card { stroke: var(--jc-accent, #2563eb); stroke-width: 2.5; }
    g.flow-node.connect-src rect.flow-card { stroke: var(--jc-ok, #16a34a); stroke-dasharray: 5 3; stroke-width: 2.5; }
    g.flow-node.connect-target rect.flow-card { stroke: var(--jc-ok, #16a34a); stroke-width: 2.8; }
    g.flow-node.connect-invalid { opacity: 0.45; cursor: not-allowed; }
    rect.sys-card {
      rx: 6;
      ry: 6;
      fill: var(--jc-surface-2);
      stroke: var(--jc-text-muted, #64748b);
      stroke-dasharray: 4 3;
    }
    path.link-edge { fill: none; stroke: var(--jc-accent, #2563eb); stroke-width: 2.2; cursor: pointer; }
    path.link-edge:hover { stroke: var(--jc-err, #dc2626); stroke-width: 2.8; }
    path.link-preview {
      fill: none;
      stroke: var(--jc-accent, #2563eb);
      stroke-width: 2.4;
      stroke-dasharray: 6 4;
      pointer-events: none;
    }
    path.link-preview.flashing {
      stroke: var(--jc-ok, #16a34a);
      stroke-width: 3;
      animation: ws-arrow-flash 0.65s ease-in-out infinite;
    }
    @keyframes ws-arrow-flash {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.25; }
    }
    path.sys-edge { fill: none; stroke: var(--jc-text-muted, #64748b); stroke-width: 1.4; stroke-dasharray: 4 4; }
    circle.port {
      fill: var(--jc-surface);
      stroke: var(--jc-text-muted, #64748b);
      stroke-width: 1.5;
      transition: stroke 120ms ease, stroke-width 120ms ease, fill 120ms ease;
    }
    circle.port-hit { fill: transparent; stroke: none; }
    g.port-out-group { cursor: crosshair; touch-action: none; }
    g.port-out-group:hover circle.port-out,
    circle.port-out.active {
      stroke: var(--jc-accent, #2563eb);
      stroke-width: 2.5;
      fill: var(--jc-surface);
    }
    circle.port-out.active { stroke: var(--jc-ok, #16a34a); }
    circle.port-in.target-ready { stroke: var(--jc-accent, #2563eb); stroke-width: 2; }
    circle.port-in.target-hover { stroke: var(--jc-ok, #16a34a); fill: var(--jc-ok, #16a34a); stroke-width: 2.5; }
    text.title { fill: var(--jc-text, #0f172a); font-size: 13px; font-weight: 600; font-family: var(--jc-font-sans, system-ui); }
    text.sub { fill: var(--jc-text-muted, #64748b); font-size: 11px; font-family: var(--jc-font-mono, monospace); }
    .hint { font-size: var(--jc-text-xs, 12px); color: var(--jc-text-muted); }
    .hint.is-active { color: var(--jc-ok, #16a34a); font-weight: 600; }
  `;

  constructor() {
    super();
    this.workspaceId = "";
    this.flows = [];
    this.positions = {};
    this.readonly = false;
    this.showSystems = false;
    this.snapGrid = true;
    this.selectedFlowId = "";
    this.connectFromFlow = "";
    this.connectPointer = null;
    this.hoverTargetFlowId = "";
    this.dragPos = {};
  }

  updated(changed: Map<string, unknown>) {
    if (changed.has("workspaceId") || changed.has("positions")) {
      this.dragPos = {};
      this.dragState = null;
      this.connectFromFlow = "";
      this.connectPointer = null;
      this.hoverTargetFlowId = "";
    }
    if (changed.has("workspaceId")) {
      this.selectedFlowId = "";
    }
  }

  private getAutoPositions(): Record<string, NodePosition> {
    const links = extractCrossFlowLinks(this.flows);
    return computeWorkspaceAutoLayout(this.flows, links);
  }

  private computePositions(): Record<string, NodePosition> {
    const auto = this.getAutoPositions();
    return { ...auto, ...(this.positions ?? {}), ...(this.dragPos ?? {}) };
  }

  private toSvgCoords(e: PointerEvent | MouseEvent): NodePosition {
    const svgEl = this.shadowRoot?.querySelector("svg.ws-svg") as SVGSVGElement | null;
    if (!svgEl) return { x: e.clientX, y: e.clientY };
    const rect = svgEl.getBoundingClientRect();
    const vb = svgEl.viewBox?.baseVal;
    const scaleX = rect.width > 0 && vb && vb.width > 0 ? vb.width / rect.width : 1;
    const scaleY = rect.height > 0 && vb && vb.height > 0 ? vb.height / rect.height : 1;
    return {
      x: (e.clientX - rect.left) * scaleX,
      y: (e.clientY - rect.top) * scaleY,
    };
  }

  private snap(val: number): number {
    const rounded = this.snapGrid ? Math.round(val / GRID_STEP) * GRID_STEP : Math.round(val);
    return Math.max(20, rounded);
  }

  private cancelConnect() {
    this.connectFromFlow = "";
    this.connectPointer = null;
    this.hoverTargetFlowId = "";
  }

  private onKeyDown(e: KeyboardEvent) {
    if (e.key === "Escape" && this.connectFromFlow) {
      e.preventDefault();
      this.cancelConnect();
    }
  }

  private onPortOutClick(e: Event, flowId: string) {
    e.stopPropagation();
    if (this.readonly) return;
    const fl = this.flows.find((x) => x.id === flowId);
    if (!fl || !flowHasWriter(fl)) return;
    if (this.connectFromFlow === flowId) {
      this.cancelConnect();
      return;
    }
    const pos = this.computePositions()[flowId] ?? { x: 40, y: 40 };
    this.connectFromFlow = flowId;
    this.selectedFlowId = flowId;
    this.hoverTargetFlowId = "";
    this.connectPointer = { x: pos.x + FLOW_W + 40, y: pos.y + FLOW_H / 2 };
  }

  private onNodePointerDown(e: PointerEvent, fl: Flow) {
    if (e.button !== 0) return;
    if ((e.target as Element | null)?.closest?.("g.port-out-group")) return;
    if (this.readonly || this.connectFromFlow) return;
    const p = this.computePositions()[fl.id] ?? { x: 40, y: 40 };
    const pt = this.toSvgCoords(e);
    this.dragState = {
      flowId: fl.id,
      startX: pt.x,
      startY: pt.y,
      origX: p.x,
      origY: p.y,
      moved: false,
      captured: false,
    };
  }

  private onSvgPointerMove(e: PointerEvent) {
    if (this.dragState) {
      const pt = this.toSvgCoords(e);
      const dx = pt.x - this.dragState.startX;
      const dy = pt.y - this.dragState.startY;
      if (!this.dragState.moved) {
        if (Math.hypot(dx, dy) < 5) return;
        this.dragState.moved = true;
        const svgEl = this.shadowRoot?.querySelector("svg.ws-svg") as SVGSVGElement | null;
        try {
          svgEl?.setPointerCapture(e.pointerId);
          this.dragState.captured = true;
        } catch {
          // Synthetic pointer events in tests may not support capture
        }
      }
      const nx = this.snap(this.dragState.origX + dx);
      const ny = this.snap(this.dragState.origY + dy);
      this.dragPos = { ...this.dragPos, [this.dragState.flowId]: { x: nx, y: ny } };
      return;
    }
    if (this.connectFromFlow) {
      this.connectPointer = this.toSvgCoords(e);
    }
  }

  private onSvgPointerUp(e: PointerEvent) {
    const ds = this.dragState;
    if (!ds) return;
    if (ds.captured) {
      const svgEl = this.shadowRoot?.querySelector("svg.ws-svg") as SVGSVGElement | null;
      try {
        if (svgEl?.hasPointerCapture(e.pointerId)) {
          svgEl.releasePointerCapture(e.pointerId);
        }
      } catch {
        // Ignore synthetic events
      }
    }
    this.dragState = null;
    if (ds.moved) {
      const finalPos = this.dragPos[ds.flowId];
      if (finalPos) {
        this.dispatchEvent(
          new CustomEvent("jc-workspace-flow-move", {
            detail: { flowId: ds.flowId, x: finalPos.x, y: finalPos.y },
            bubbles: true,
            composed: true,
          }),
        );
      }
      this.suppressClickOnce = true;
    }
  }

  private onSvgBackgroundClick(e: MouseEvent) {
    if (e.target === e.currentTarget && this.connectFromFlow) {
      this.cancelConnect();
    }
  }

  private onFlowClick(e: MouseEvent, fl: Flow) {
    e.stopPropagation();
    if (this.suppressClickOnce) {
      this.suppressClickOnce = false;
      return;
    }
    if (!this.readonly && this.connectFromFlow) {
      if (this.connectFromFlow === fl.id) {
        this.cancelConnect();
        return;
      }
      if (!flowHasReader(fl)) {
        return;
      }
      this.dispatchEvent(
        new CustomEvent("jc-workspace-link-create", {
          detail: { from: this.connectFromFlow, to: fl.id },
          bubbles: true,
          composed: true,
        }),
      );
      this.cancelConnect();
      return;
    }
    this.selectedFlowId = fl.id;
    this.dispatchEvent(
      new CustomEvent("jc-workspace-flow-select", {
        detail: { flowId: fl.id },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private onFlowDblClick(e: MouseEvent, fl: Flow) {
    if ((e.target as Element | null)?.closest?.("g.port-out-group")) return;
    e.stopPropagation();
    this.cancelConnect();
    this.dispatchEvent(
      new CustomEvent("jc-workspace-flow-open", {
        detail: { flowId: fl.id },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private applyAutoLayout() {
    const auto = this.getAutoPositions();
    this.dragPos = {};
    this.dispatchEvent(
      new CustomEvent("jc-workspace-auto-layout", {
        detail: { positions: auto },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private exportSvg() {
    const pos = this.computePositions();
    const links = extractCrossFlowLinks(this.flows);
    const svgText = exportFlowSvg(
      "Joy Connect Workspace Map",
      this.flows.map((f) => ({
        id: f.id,
        label: f.name,
        sublabel: `${(f.spec?.nodes ?? []).length} nodes · rev ${f.revision}`,
        kind: "internal",
        x: pos[f.id]?.x ?? 40,
        y: pos[f.id]?.y ?? 40,
        width: FLOW_W,
        height: FLOW_H,
      })),
      links.map((l) => ({ from: l.from, to: l.to, label: l.label })),
    );
    this.dispatchEvent(new CustomEvent("jc-export-svg", { detail: { svg: svgText }, bubbles: true, composed: true }));
  }

  render() {
    const links = extractCrossFlowLinks(this.flows);
    const systems = this.showSystems ? extractExternalSystems(this.flows) : [];
    const pos = this.computePositions();

    let maxX = 720;
    let maxY = 400;
    for (const f of this.flows) {
      const p = pos[f.id] ?? { x: 40, y: 40 };
      maxX = Math.max(maxX, p.x + FLOW_W + 60);
      maxY = Math.max(maxY, p.y + FLOW_H + 80);
    }
    if (this.connectPointer) {
      maxX = Math.max(maxX, this.connectPointer.x + 40);
      maxY = Math.max(maxY, this.connectPointer.y + 40);
    }
    if (systems.length > 0) {
      maxX += 260;
    }

    const previewPath = (() => {
      if (!this.connectFromFlow) return "";
      const src = pos[this.connectFromFlow];
      if (!src) return "";
      const targetPos = this.hoverTargetFlowId ? pos[this.hoverTargetFlowId] : null;
      const toPt = targetPos
        ? { x: targetPos.x, y: targetPos.y + FLOW_H / 2 }
        : this.connectPointer ?? { x: src.x + FLOW_W + 40, y: src.y + FLOW_H / 2 };
      return computeEdgePath("bezier", { x: src.x + FLOW_W, y: src.y + FLOW_H / 2 }, toPt);
    })();

    return html`
      <div class="bar">
        <div class="grp">
          <jc-button
            size="sm"
            variant=${this.showSystems ? "secondary" : "ghost"}
            @click=${() => (this.showSystems = !this.showSystems)}
          >
            ${this.showSystems ? "Hide External Systems" : "Show External Systems"}
          </jc-button>
          <jc-button size="sm" variant="ghost" @click=${this.exportSvg}>Export SVG</jc-button>
          ${!this.readonly
            ? html`
                <jc-button
                  size="sm"
                  variant=${this.snapGrid ? "secondary" : "ghost"}
                  @click=${() => (this.snapGrid = !this.snapGrid)}
                >
                  Grid: ${this.snapGrid ? "ON" : "OFF"}
                </jc-button>
                <jc-button size="sm" variant="ghost" @click=${this.applyAutoLayout}>Auto-layout</jc-button>
              `
            : html`<span class="hint">Read-only Workspace Map</span>`}
          ${this.connectFromFlow
            ? html`
                <span class="hint is-active">Click a target flow with a Flow Reader to link (Esc to cancel)</span>
                <jc-button size="sm" variant="ghost" @click=${() => this.cancelConnect()}>Cancel</jc-button>
              `
            : nothing}
        </div>
        <span class="hint">${this.flows.length} flows · ${links.length} cross-flow links</span>
      </div>

      <div
        class=${this.snapGrid ? "map-wrap grid-on" : "map-wrap"}
        role="application"
        aria-roledescription="workspace map"
        aria-label="Cross-Flow Workspace Canvas"
        tabindex="0"
        @keydown=${this.onKeyDown}
      >
        ${this.flows.length === 0
          ? html`
              <div class="empty-overlay">
                No flows in this workspace yet. Toggle flows above to add them to this workspace.
              </div>
            `
          : html`
              <svg
                class=${this.connectFromFlow ? "ws-svg connecting" : "ws-svg"}
                width=${maxX}
                height=${maxY}
                viewBox=${`0 0 ${maxX} ${maxY}`}
                @pointermove=${this.onSvgPointerMove}
                @pointerup=${this.onSvgPointerUp}
                @pointercancel=${this.onSvgPointerUp}
                @click=${this.onSvgBackgroundClick}
              >
                <defs>
                  <marker id="ws-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="currentColor"></path>
                  </marker>
                  <marker id="ws-arrow-preview" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="currentColor"></path>
                  </marker>
                </defs>

                ${links.map((l) => {
                  const a = pos[l.from];
                  const b = pos[l.to];
                  if (!a || !b) return svg``;
                  const d = computeEdgePath("bezier", { x: a.x + FLOW_W, y: a.y + FLOW_H / 2 }, { x: b.x, y: b.y + FLOW_H / 2 });
                  return svg`
                    <path
                      class="link-edge"
                      d=${d}
                      marker-end="url(#ws-arrow)"
                      @click=${(e: Event) => {
                        e.stopPropagation();
                        if (!this.readonly) {
                          this.dispatchEvent(
                            new CustomEvent("jc-workspace-link-delete", {
                              detail: { link: l },
                              bubbles: true,
                              composed: true,
                            }),
                          );
                        }
                      }}
                    >
                      <title>${l.from} → ${l.to} (${l.label})${this.readonly ? "" : " · Click to remove"}</title>
                    </path>
                  `;
                })}

                ${previewPath
                  ? svg`
                      <path
                        class=${this.hoverTargetFlowId ? "link-preview flashing" : "link-preview"}
                        d=${previewPath}
                        marker-end="url(#ws-arrow-preview)"
                      ></path>
                    `
                  : svg``}

                ${this.flows.map((f) => {
                  const p = pos[f.id] ?? { x: 40, y: 40 };
                  const hasWriter = flowHasWriter(f);
                  const hasReader = flowHasReader(f);
                  const isConnectingOther = Boolean(this.connectFromFlow && this.connectFromFlow !== f.id);
                  const isValidTarget = isConnectingOther && hasReader;
                  const isInvalidTarget = isConnectingOther && !hasReader;
                  const isHoveredTarget = isValidTarget && this.hoverTargetFlowId === f.id;
                  const cls = [
                    "flow-node",
                    this.readonly ? "readonly" : "",
                    this.dragState?.flowId === f.id ? "dragging" : "",
                    this.selectedFlowId === f.id ? "selected" : "",
                    this.connectFromFlow === f.id ? "connect-src" : "",
                    isHoveredTarget ? "connect-target" : "",
                    isInvalidTarget ? "connect-invalid" : "",
                  ]
                    .filter(Boolean)
                    .join(" ");
                  const inPortCls = [
                    "port",
                    "port-in",
                    isHoveredTarget ? "target-hover" : isValidTarget ? "target-ready" : "",
                  ]
                    .filter(Boolean)
                    .join(" ");
                  const outPortCls = [
                    "port",
                    "port-out",
                    this.connectFromFlow === f.id ? "active" : "",
                  ]
                    .filter(Boolean)
                    .join(" ");
                  const inCnt = (f.spec?.nodes ?? []).filter((n) => n.kind === "input").length;
                  const intCnt = (f.spec?.nodes ?? []).filter((n) => n.kind === "internal").length;
                  const outCnt = (f.spec?.nodes ?? []).filter((n) => n.kind === "output").length;
                  return svg`
                    <g
                      class=${cls}
                      data-flow-id=${f.id}
                      transform=${`translate(${p.x}, ${p.y})`}
                      @pointerdown=${(e: PointerEvent) => this.onNodePointerDown(e, f)}
                      @pointerenter=${() => {
                        if (isValidTarget) this.hoverTargetFlowId = f.id;
                      }}
                      @pointerleave=${() => {
                        if (this.hoverTargetFlowId === f.id) this.hoverTargetFlowId = "";
                      }}
                      @click=${(e: MouseEvent) => this.onFlowClick(e, f)}
                      @dblclick=${(e: MouseEvent) => this.onFlowDblClick(e, f)}
                    >
                      <rect class="flow-card" x="0" y="0" width=${FLOW_W} height=${FLOW_H}></rect>
                      <text class="title" x="14" y="28">${f.name.slice(0, 24)}</text>
                      <text class="sub" x="14" y="48">${inCnt}in · ${intCnt}int · ${outCnt}out · rev ${f.revision}</text>
                      <text class="sub" x="14" y="66">${f.enabled ? "● ENABLED" : "○ DISABLED"}${f.group ? ` · ${f.group}` : ""}</text>
                      ${hasReader
                        ? svg`
                            <circle class=${inPortCls} cx="0" cy=${FLOW_H / 2} r="6">
                              <title>Flow Reader — accepts cross-flow links</title>
                            </circle>
                          `
                        : svg``}
                      ${!this.readonly && hasWriter
                        ? svg`
                            <g
                              class="port-out-group"
                              @pointerdown=${(e: Event) => e.stopPropagation()}
                              @click=${(e: Event) => this.onPortOutClick(e, f.id)}
                            >
                              <title>Flow Writer — click to connect to a Flow Reader</title>
                              <circle class="port-hit" cx=${FLOW_W} cy=${FLOW_H / 2} r="14"></circle>
                              <circle class=${outPortCls} cx=${FLOW_W} cy=${FLOW_H / 2} r="6"></circle>
                            </g>
                          `
                        : svg``}
                    </g>
                  `;
                })}

                ${systems.map((sys, idx) => {
                  const fp = pos[sys.flowId] ?? { x: 40, y: 40 };
                  const sx = maxX - 230;
                  const sy = 40 + idx * 68;
                  const d = computeEdgePath("straight", { x: fp.x + FLOW_W, y: fp.y + FLOW_H / 2 }, { x: sx, y: sy + 24 });
                  return svg`
                    <path class="sys-edge" d=${d}></path>
                    <g transform=${`translate(${sx}, ${sy})`}>
                      <rect class="sys-card" x="0" y="0" width="200" height="48"></rect>
                      <text class="sub" x="10" y="20">EXTERNAL (${sys.direction})</text>
                      <text class="sub" x="10" y="38">${sys.label}</text>
                    </g>
                  `;
                })}
              </svg>
            `}
      </div>
    `;
  }
}

if (!customElements.get("jc-workspace-canvas")) {
  customElements.define("jc-workspace-canvas", JcWorkspaceCanvas);
}
