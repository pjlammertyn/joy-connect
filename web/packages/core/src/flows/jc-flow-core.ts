// SPDX-License-Identifier: MPL-2.0
// Pure, framework-agnostic jc-flow core engine (docs/spec/gui.md §5, §6, §7, §13):
// viewport/coordinate transforms, edge path generators, DAG validation (cycles & same-input diamonds),
// edge splicing, layered auto-layout with disconnected subgraphs, dependency-ordered deploy,
// coalescing undo/redo history, virtualization & LOD, XSS-safe SVG export, and secret-safe fragments.

import type { Definition, Edge, FlowsNode } from "../api/generated.js";
import type { NodePosition } from "./canvas-layout.js";

export interface XY {
  x: number;
  y: number;
}

export interface Viewport extends XY {
  zoom: number;
}

export interface Rect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export type EdgePathKind = "bezier" | "smoothstep" | "step" | "straight";
export type LODLevel = "full" | "low" | "minimal";

export const MIN_ZOOM = 0.1;
export const MAX_ZOOM = 2.0;
export const DEFAULT_GRID_STEP = 10;

export function clampZoom(z: number, min = MIN_ZOOM, max = MAX_ZOOM): number {
  if (!Number.isFinite(z)) return 1;
  return Math.min(max, Math.max(min, Number(z.toFixed(4))));
}

export function screenToFlow(pt: XY, vp: Viewport): XY {
  const z = vp.zoom || 1;
  return {
    x: (pt.x - vp.x) / z,
    y: (pt.y - vp.y) / z,
  };
}

export function flowToScreen(pt: XY, vp: Viewport): XY {
  return {
    x: pt.x * vp.zoom + vp.x,
    y: pt.y * vp.zoom + vp.y,
  };
}

/**
 * Zooms around a fixed screen point `anchor`, keeping the flow-space coordinate
 * beneath `anchor` invariant.
 */
export function zoomAtPoint(vp: Viewport, anchor: XY, nextZoom: number): Viewport {
  const z = clampZoom(nextZoom);
  const flowPt = screenToFlow(anchor, vp);
  return {
    zoom: z,
    x: anchor.x - flowPt.x * z,
    y: anchor.y - flowPt.y * z,
  };
}

export function snapToGrid(pt: XY, grid = DEFAULT_GRID_STEP, enabled = true): XY {
  if (!enabled || grid <= 1) {
    return { x: Math.round(pt.x), y: Math.round(pt.y) };
  }
  return {
    x: Math.round(pt.x / grid) * grid,
    y: Math.round(pt.y / grid) * grid,
  };
}

export function computeFitView(
  boxes: Rect[],
  containerW: number,
  containerH: number,
  padding = 32,
): Viewport {
  if (boxes.length === 0 || containerW <= 0 || containerH <= 0) {
    return { x: 0, y: 0, zoom: 1 };
  }
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (const b of boxes) {
    if (b.x < minX) minX = b.x;
    if (b.y < minY) minY = b.y;
    if (b.x + b.width > maxX) maxX = b.x + b.width;
    if (b.y + b.height > maxY) maxY = b.y + b.height;
  }
  const contentW = Math.max(1, maxX - minX);
  const contentH = Math.max(1, maxY - minY);
  const availW = Math.max(1, containerW - padding * 2);
  const availH = Math.max(1, containerH - padding * 2);
  const zoom = clampZoom(Math.min(availW / contentW, availH / contentH, 1.2));
  const x = padding + (availW - contentW * zoom) / 2 - minX * zoom;
  const y = padding + (availH - contentH * zoom) / 2 - minY * zoom;
  return { x: Math.round(x), y: Math.round(y), zoom };
}

export function getLOD(zoom: number): LODLevel {
  if (zoom < 0.2) return "minimal";
  if (zoom < 0.45) return "low";
  return "full";
}

export function getVisibleRect(vp: Viewport, containerW: number, containerH: number, margin = 120): Rect {
  const tl = screenToFlow({ x: -margin, y: -margin }, vp);
  const br = screenToFlow({ x: containerW + margin, y: containerH + margin }, vp);
  return {
    x: tl.x,
    y: tl.y,
    width: Math.max(0, br.x - tl.x),
    height: Math.max(0, br.y - tl.y),
  };
}

export function rectsIntersect(a: Rect, b: Rect): boolean {
  return a.x <= b.x + b.width && a.x + a.width >= b.x && a.y <= b.y + b.height && a.y + a.height >= b.y;
}

export function filterVisibleNodes<T extends Rect>(nodes: T[], visible: Rect, onlyVirtualizeAbove = 150): T[] {
  if (nodes.length <= onlyVirtualizeAbove) return nodes;
  return nodes.filter((n) => rectsIntersect(n, visible));
}

export function computeEdgePath(
  kind: EdgePathKind,
  from: XY,
  to: XY,
  curvature = 0.25,
): string {
  const x1 = Math.round(from.x);
  const y1 = Math.round(from.y);
  const x2 = Math.round(to.x);
  const y2 = Math.round(to.y);

  switch (kind) {
    case "straight":
      return `M ${x1} ${y1} L ${x2} ${y2}`;
    case "step": {
      const midX = Math.round((x1 + x2) / 2);
      return `M ${x1} ${y1} L ${midX} ${y1} L ${midX} ${y2} L ${x2} ${y2}`;
    }
    case "smoothstep": {
      const midX = Math.round((x1 + x2) / 2);
      const dy = y2 - y1;
      const r = Math.min(8, Math.abs(dy) / 2, Math.abs(midX - x1), Math.abs(x2 - midX));
      if (r < 1) {
        return `M ${x1} ${y1} L ${x2} ${y2}`;
      }
      const sy = dy >= 0 ? 1 : -1;
      const sx1 = midX >= x1 ? 1 : -1;
      const sx2 = x2 >= midX ? 1 : -1;
      return [
        `M ${x1} ${y1}`,
        `L ${midX - sx1 * r} ${y1}`,
        `Q ${midX} ${y1}, ${midX} ${y1 + sy * r}`,
        `L ${midX} ${y2 - sy * r}`,
        `Q ${midX} ${y2}, ${midX + sx2 * r} ${y2}`,
        `L ${x2} ${y2}`,
      ].join(" ");
    }
    case "bezier":
    default: {
      const dx = Math.max(40, Math.round(Math.abs(x2 - x1) * Math.max(0.25, curvature * 1.8)));
      return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
    }
  }
}

export interface ConnectionValidation {
  valid: boolean;
  reason?: string;
  cyclePath?: string[];
}

/**
 * Enforces SPEC §3.1 & gui.md §6.2 Flow DAG connection rules in real time:
 * - No self-loops, no duplicate edges
 * - Cannot connect into an `input` node or out of an `output` node
 * - No cycles (returns exact cycle path when rejected)
 * - No same-input diamonds (two different inputs MAY converge on a shared internal/output node)
 */
export function isValidDagConnection(def: Definition, from: string, to: string): ConnectionValidation {
  if (!from || !to) return { valid: false, reason: "missing endpoints" };
  if (from === to) return { valid: false, reason: "self-loop is not allowed" };

  const nodes = def.nodes ?? [];
  const edges = def.edges ?? [];
  const byId = new Map<string, FlowsNode>();
  for (const n of nodes) byId.set(n.id, n);

  const src = byId.get(from);
  const dst = byId.get(to);
  if (!src || !dst) return { valid: false, reason: "unknown node" };
  if (src.kind === "output") return { valid: false, reason: "output nodes cannot have outgoing edges" };
  if (dst.kind === "input") return { valid: false, reason: "input nodes cannot have incoming edges" };
  if (edges.some((e) => e.from === from && e.to === to)) {
    return { valid: false, reason: "edge already exists" };
  }

  // Build adjacency including proposed edge.
  const adj = new Map<string, string[]>();
  for (const n of nodes) adj.set(n.id, []);
  for (const e of edges) {
    adj.get(e.from)?.push(e.to);
  }
  adj.get(from)?.push(to);

  // Cycle check via DFS from `to` looking for `from`.
  const stack: Array<{ id: string; path: string[] }> = [{ id: to, path: [from, to] }];
  const seen = new Set<string>();
  while (stack.length > 0) {
    const cur = stack.pop()!;
    if (cur.id === from) {
      return { valid: false, reason: `cycle detected: ${cur.path.join(" -> ")}`, cyclePath: cur.path };
    }
    if (seen.has(cur.id)) continue;
    seen.add(cur.id);
    for (const next of adj.get(cur.id) ?? []) {
      stack.push({ id: next, path: [...cur.path, next] });
    }
  }

  // Same-input diamond check: for every input node, verify no node is reachable along 2 distinct paths.
  for (const inp of nodes) {
    if (inp.kind !== "input") continue;
    const visitCounts = new Map<string, number>();
    const dfs = (cur: string): string | null => {
      const c = (visitCounts.get(cur) ?? 0) + 1;
      visitCounts.set(cur, c);
      if (c > 1) return cur;
      for (const nxt of adj.get(cur) ?? []) {
        const dup = dfs(nxt);
        if (dup) return dup;
      }
      return null;
    };
    const diamondTarget = dfs(inp.id);
    if (diamondTarget) {
      return {
        valid: false,
        reason: `same-input diamond forbidden: input "${inp.id}" reaches "${diamondTarget}" via multiple paths`,
      };
    }
  }

  return { valid: true };
}

/**
 * Splices an `internal` node into an existing edge `A -> B`, yielding `A -> N -> B` (gui.md §6.3).
 */
export function spliceInternalNodeOnEdge(
  def: Definition,
  edgeFrom: string,
  edgeTo: string,
  internalNode: FlowsNode,
): Definition {
  const nodes = [...(def.nodes ?? [])];
  if (!nodes.some((n) => n.id === internalNode.id)) {
    nodes.push({ ...internalNode, kind: "internal" });
  }
  const edges: Edge[] = [];
  let spliced = false;
  for (const e of def.edges ?? []) {
    if (e.from === edgeFrom && e.to === edgeTo && !spliced) {
      spliced = true;
      edges.push({ from: edgeFrom, to: internalNode.id, enabled: e.enabled ?? true });
      edges.push({ from: internalNode.id, to: edgeTo, enabled: e.enabled ?? true });
    } else {
      edges.push(e);
    }
  }
  return { ...def, nodes, edges };
}

export interface LayeredNodeInput {
  id: string;
  width?: number;
  height?: number;
  group?: string;
}

export interface LayeredEdgeInput {
  from: string;
  to: string;
}

export interface LayeredLayoutOptions {
  direction?: "LR" | "TB";
  rankGap?: number;
  nodeGap?: number;
  subgraphGap?: number;
  nodeWidth?: number;
  nodeHeight?: number;
  padX?: number;
  padY?: number;
}

/**
 * Deterministic in-repo layered auto-layout (gui.md §5.8):
 * 1. Partitions disconnected subgraphs so each stacks cleanly
 * 2. Breaks cycles by DFS back-edge reversal
 * 3. Ranks nodes by longest path
 * 4. Runs 4 barycenter sweeps with deterministic id tie-breaks
 */
export function layoutLayered(
  nodes: LayeredNodeInput[],
  edges: LayeredEdgeInput[],
  opts: LayeredLayoutOptions = {},
): Record<string, NodePosition> {
  const dir = opts.direction ?? "LR";
  const rankGap = opts.rankGap ?? 80;
  const nodeGap = opts.nodeGap ?? 40;
  const subgraphGap = opts.subgraphGap ?? 64;
  const defW = opts.nodeWidth ?? 196;
  const defH = opts.nodeHeight ?? 76;
  const padX = opts.padX ?? 40;
  const padY = opts.padY ?? 40;

  const byId = new Map<string, LayeredNodeInput>();
  for (const n of nodes) byId.set(n.id, n);

  // Undirected adjacency for connected components (disconnected subgraphs).
  const undir = new Map<string, Set<string>>();
  for (const n of nodes) undir.set(n.id, new Set());
  for (const e of edges) {
    if (!byId.has(e.from) || !byId.has(e.to) || e.from === e.to) continue;
    undir.get(e.from)!.add(e.to);
    undir.get(e.to)!.add(e.from);
  }

  const visitedComp = new Set<string>();
  const components: string[][] = [];
  const sortedIds = [...byId.keys()].sort();
  for (const id of sortedIds) {
    if (visitedComp.has(id)) continue;
    const comp: string[] = [];
    const q = [id];
    visitedComp.add(id);
    while (q.length > 0) {
      const cur = q.shift()!;
      comp.push(cur);
      for (const nb of [...(undir.get(cur) ?? [])].sort()) {
        if (!visitedComp.has(nb)) {
          visitedComp.add(nb);
          q.push(nb);
        }
      }
    }
    comp.sort();
    components.push(comp);
  }

  const positions: Record<string, NodePosition> = {};
  let cursorSecondary = dir === "LR" ? padY : padX;

  for (const comp of components) {
    const compSet = new Set(comp);
    const dirAdj = new Map<string, string[]>();
    for (const id of comp) dirAdj.set(id, []);
    for (const e of edges) {
      if (compSet.has(e.from) && compSet.has(e.to) && e.from !== e.to) {
        dirAdj.get(e.from)!.push(e.to);
      }
    }

    // Break cycles via DFS back-edge removal.
    const state = new Map<string, number>(); // 0 unvisited, 1 active, 2 done
    const dagEdges: LayeredEdgeInput[] = [];
    const dfsBreak = (u: string) => {
      state.set(u, 1);
      for (const v of dirAdj.get(u) ?? []) {
        const st = state.get(v) ?? 0;
        if (st === 1) continue; // drop back-edge
        dagEdges.push({ from: u, to: v });
        if (st === 0) dfsBreak(v);
      }
      state.set(u, 2);
    };
    for (const id of comp) {
      if ((state.get(id) ?? 0) === 0) dfsBreak(id);
    }

    // Longest-path ranking on DAG.
    const outAdj = new Map<string, string[]>();
    const inAdj = new Map<string, string[]>();
    const inDeg = new Map<string, number>();
    for (const id of comp) {
      outAdj.set(id, []);
      inAdj.set(id, []);
      inDeg.set(id, 0);
    }
    for (const e of dagEdges) {
      outAdj.get(e.from)!.push(e.to);
      inAdj.get(e.to)!.push(e.from);
      inDeg.set(e.to, (inDeg.get(e.to) ?? 0) + 1);
    }
    const rank = new Map<string, number>();
    const q: string[] = [];
    for (const id of comp) {
      if ((inDeg.get(id) ?? 0) === 0) {
        rank.set(id, 0);
        q.push(id);
      }
    }
    while (q.length > 0) {
      const u = q.shift()!;
      const ru = rank.get(u) ?? 0;
      for (const v of outAdj.get(u) ?? []) {
        rank.set(v, Math.max(rank.get(v) ?? 0, ru + 1));
        const rem = (inDeg.get(v) ?? 1) - 1;
        inDeg.set(v, rem);
        if (rem === 0) q.push(v);
      }
    }

    const maxRank = Math.max(0, ...rank.values());
    const layers: string[][] = Array.from({ length: maxRank + 1 }, () => []);
    for (const id of comp) {
      layers[rank.get(id) ?? 0]!.push(id);
    }
    for (const layer of layers) layer.sort();

    // 4 barycenter sweeps (forward + backward) with deterministic id tie-breaks.
    const orderIdx = new Map<string, number>();
    const refreshOrder = () => {
      for (const layer of layers) {
        layer.forEach((id, idx) => orderIdx.set(id, idx));
      }
    };
    refreshOrder();
    for (let sweep = 0; sweep < 4; sweep++) {
      const forward = sweep % 2 === 0;
      const start = forward ? 1 : layers.length - 2;
      const end = forward ? layers.length : -1;
      const step = forward ? 1 : -1;
      for (let r = start; r !== end; r += step) {
        const layer = layers[r]!;
        layer.sort((a, b) => {
          const neighborsA = forward ? inAdj.get(a) ?? [] : outAdj.get(a) ?? [];
          const neighborsB = forward ? inAdj.get(b) ?? [] : outAdj.get(b) ?? [];
          const avgA =
            neighborsA.length > 0
              ? neighborsA.reduce((acc, nid) => acc + (orderIdx.get(nid) ?? 0), 0) / neighborsA.length
              : orderIdx.get(a) ?? 0;
          const avgB =
            neighborsB.length > 0
              ? neighborsB.reduce((acc, nid) => acc + (orderIdx.get(nid) ?? 0), 0) / neighborsB.length
              : orderIdx.get(b) ?? 0;
          if (Math.abs(avgA - avgB) > 1e-6) return avgA - avgB;
          return a.localeCompare(b);
        });
        refreshOrder();
      }
    }

    let maxSpanSecondary = 0;
    layers.forEach((layer, rIdx) => {
      let secondary = cursorSecondary;
      for (const id of layer) {
        const n = byId.get(id)!;
        const w = n.width ?? defW;
        const h = n.height ?? defH;
        if (dir === "LR") {
          positions[id] = { x: padX + rIdx * (defW + rankGap), y: secondary };
          secondary += h + nodeGap;
          maxSpanSecondary = Math.max(maxSpanSecondary, secondary - cursorSecondary);
        } else {
          positions[id] = { x: secondary, y: padY + rIdx * (defH + rankGap) };
          secondary += w + nodeGap;
          maxSpanSecondary = Math.max(maxSpanSecondary, secondary - cursorSecondary);
        }
      }
    });
    cursorSecondary += Math.max(defH, maxSpanSecondary) + subgraphGap;
  }

  return positions;
}

/**
 * Computes dependency-ordered deployment/stop sequence across linked flows (gui.md §7.4):
 * - For `deploy`/`start`: targets (downstream readers) first, then upstream writers.
 * - For `stop`: sources (upstream writers) first, then downstream targets.
 */
export function topologicalDeployOrder(
  flowIds: string[],
  links: Array<{ from: string; to: string }>,
  mode: "deploy" | "stop" = "deploy",
): string[] {
  const set = new Set(flowIds);
  const adj = new Map<string, string[]>();
  const inDeg = new Map<string, number>();
  for (const id of flowIds) {
    adj.set(id, []);
    inDeg.set(id, 0);
  }
  for (const l of links) {
    if (!set.has(l.from) || !set.has(l.to) || l.from === l.to) continue;
    // Edge from -> to means `from` writes to `to`.
    adj.get(l.from)!.push(l.to);
    inDeg.set(l.to, (inDeg.get(l.to) ?? 0) + 1);
  }

  // Topological sort: upstream sources first.
  const q = [...flowIds].filter((id) => (inDeg.get(id) ?? 0) === 0).sort();
  const sourcesFirst: string[] = [];
  while (q.length > 0) {
    const cur = q.shift()!;
    sourcesFirst.push(cur);
    for (const nxt of (adj.get(cur) ?? []).sort()) {
      const rem = (inDeg.get(nxt) ?? 1) - 1;
      inDeg.set(nxt, rem);
      if (rem === 0) q.push(nxt);
    }
  }
  // Append any remaining nodes (cycle fallback).
  for (const id of [...flowIds].sort()) {
    if (!sourcesFirst.includes(id)) sourcesFirst.push(id);
  }
  return mode === "stop" ? sourcesFirst : [...sourcesFirst].reverse();
}

export interface HistoryEntry<T> {
  label: string;
  key?: string;
  timestamp: number;
  before: T;
  after: T;
}

/**
 * Coalescing Undo/Redo command stack (gui.md §5.5, max 200 entries).
 */
export class UndoHistory<T> {
  private readonly stack: HistoryEntry<T>[] = [];
  private cursor = -1;
  private readonly limit: number;
  private readonly coalesceMs: number;

  constructor(limit = 200, coalesceMs = 1000) {
    this.limit = limit;
    this.coalesceMs = coalesceMs;
  }

  push(entry: Omit<HistoryEntry<T>, "timestamp">, now = Date.now()): void {
    // Discard redo tail.
    if (this.cursor < this.stack.length - 1) {
      this.stack.splice(this.cursor + 1);
    }
    const top = this.stack[this.cursor];
    if (
      top &&
      entry.key &&
      top.key === entry.key &&
      now - top.timestamp <= this.coalesceMs
    ) {
      top.after = entry.after;
      top.label = entry.label;
      top.timestamp = now;
      return;
    }
    this.stack.push({ ...entry, timestamp: now });
    if (this.stack.length > this.limit) {
      this.stack.shift();
    }
    this.cursor = this.stack.length - 1;
  }

  canUndo(): boolean {
    return this.cursor >= 0;
  }

  canRedo(): boolean {
    return this.cursor < this.stack.length - 1;
  }

  undoLabel(): string {
    return this.canUndo() ? this.stack[this.cursor]!.label : "";
  }

  redoLabel(): string {
    return this.canRedo() ? this.stack[this.cursor + 1]!.label : "";
  }

  undo(): T | undefined {
    if (!this.canUndo()) return undefined;
    const item = this.stack[this.cursor]!;
    this.cursor--;
    return item.before;
  }

  redo(): T | undefined {
    if (!this.canRedo()) return undefined;
    this.cursor++;
    return this.stack[this.cursor]!.after;
  }

  clear(): void {
    this.stack.length = 0;
    this.cursor = -1;
  }
}

function escapeXmlText(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/**
 * Generates a standalone, XSS-safe SVG diagram of nodes & edges (names/types only, zero PHI/secrets).
 */
export function exportFlowSvg(
  title: string,
  nodes: Array<{ id: string; label: string; sublabel?: string; kind?: string; x: number; y: number; width: number; height: number }>,
  edges: Array<{ from: string; to: string; label?: string }>,
  edgeKind: EdgePathKind = "bezier",
): string {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  let maxX = 400;
  let maxY = 240;
  for (const n of nodes) {
    maxX = Math.max(maxX, n.x + n.width + 40);
    maxY = Math.max(maxY, n.y + n.height + 40);
  }
  const edgePaths = edges
    .map((e) => {
      const a = byId.get(e.from);
      const b = byId.get(e.to);
      if (!a || !b) return "";
      const d = computeEdgePath(edgeKind, { x: a.x + a.width, y: a.y + a.height / 2 }, { x: b.x, y: b.y + b.height / 2 });
      return `<path d="${d}" fill="none" stroke="#64748b" stroke-width="2" marker-end="url(#arrow)" />`;
    })
    .filter(Boolean)
    .join("\n  ");

  const nodeRects = nodes
    .map((n) => {
      const barColor = n.kind === "input" ? "#16a34a" : n.kind === "output" ? "#d97706" : "#2563eb";
      return [
        `<g transform="translate(${Math.round(n.x)},${Math.round(n.y)})">`,
        `<rect width="${n.width}" height="${n.height}" rx="8" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5" />`,
        `<rect width="6" height="${n.height}" rx="3" fill="${barColor}" />`,
        `<text x="14" y="28" font-family="system-ui,sans-serif" font-size="13" font-weight="600" fill="#0f172a">${escapeXmlText(n.label)}</text>`,
        n.sublabel
          ? `<text x="14" y="48" font-family="monospace" font-size="11" fill="#475569">${escapeXmlText(n.sublabel)}</text>`
          : "",
        `</g>`,
      ]
        .filter(Boolean)
        .join("");
    })
    .join("\n  ");

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${Math.round(maxX)}" height="${Math.round(maxY)}" viewBox="0 0 ${Math.round(maxX)} ${Math.round(maxY)}">`,
    `  <title>${escapeXmlText(title)}</title>`,
    `  <defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/></marker></defs>`,
    `  <rect width="100%" height="100%" fill="#f8fafc" />`,
    `  ${edgePaths}`,
    `  ${nodeRects}`,
    `</svg>`,
  ].join("\n");
}

export interface FlowFragment {
  mediaType: "application/x-joy-connect-flow-fragment+json";
  nodes: FlowsNode[];
  edges: Edge[];
}

const SECRET_KEY_RE =
  /(password|passwd|passphrase|passcode|secret|token|private_key|api_key|apikey|dsn|authorization|cookie|credential)/i;

function stripURLUserinfo(raw: string): string {
  return raw.replace(/([a-z][a-z0-9+.-]*:\/\/)[^/@\s]+@/gi, "$1***@");
}

function scrubRawSecrets(obj: unknown): unknown {
  if (!obj || typeof obj !== "object") {
    return typeof obj === "string" ? stripURLUserinfo(obj) : obj;
  }
  if (Array.isArray(obj)) return obj.map(scrubRawSecrets);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (k.toLowerCase() === "headers" && v && typeof v === "object" && !Array.isArray(v)) {
      const redactedHeaders: Record<string, unknown> = {};
      for (const [hk, hv] of Object.entries(v as Record<string, unknown>)) {
        redactedHeaders[hk] =
          typeof hv === "string" && !hv.startsWith("${secret:") ? "${secret:REPLACE_ME}" : hv;
      }
      out[k] = redactedHeaders;
    } else if (SECRET_KEY_RE.test(k) && typeof v === "string" && !v.startsWith("${secret:")) {
      out[k] = "${secret:REPLACE_ME}";
    } else {
      out[k] = scrubRawSecrets(v);
    }
  }
  return out;
}

/**
 * Serializes a selected subgraph to a clipboard fragment, redacting any non-ref secret fields (gui.md §6.3, §11).
 */
export function serializeSubgraphFragment(def: Definition, selectedNodeIds: string[]): string {
  const set = new Set(selectedNodeIds);
  const nodes = (def.nodes ?? [])
    .filter((n) => set.has(n.id))
    .map((n) => ({
      ...n,
      properties: n.properties ? (scrubRawSecrets(n.properties) as Record<string, unknown>) : undefined,
    }));
  const edges = (def.edges ?? []).filter((e) => set.has(e.from) && set.has(e.to));
  const frag: FlowFragment = {
    mediaType: "application/x-joy-connect-flow-fragment+json",
    nodes,
    edges,
  };
  return JSON.stringify(frag, null, 2);
}

/**
 * Pastes a serialized fragment into `target`, renaming any colliding node IDs cleanly.
 */
export function pasteSubgraphFragment(target: Definition, rawFragment: string): Definition {
  const parsed = JSON.parse(rawFragment) as Partial<FlowFragment>;
  if (parsed.mediaType !== "application/x-joy-connect-flow-fragment+json" || !Array.isArray(parsed.nodes)) {
    throw new Error("Invalid Joy Connect flow fragment");
  }
  const existingIds = new Set((target.nodes ?? []).map((n) => n.id));
  const idMap = new Map<string, string>();
  const addedNodes: FlowsNode[] = [];

  for (const n of parsed.nodes) {
    let nextId = n.id;
    let suffix = 2;
    while (existingIds.has(nextId)) {
      nextId = `${n.id}-${suffix++}`;
    }
    existingIds.add(nextId);
    idMap.set(n.id, nextId);
    addedNodes.push({ ...n, id: nextId });
  }
  const addedEdges: Edge[] = (parsed.edges ?? [])
    .filter((e) => idMap.has(e.from) && idMap.has(e.to))
    .map((e) => ({ ...e, from: idMap.get(e.from)!, to: idMap.get(e.to)! }));

  return {
    ...target,
    nodes: [...(target.nodes ?? []), ...addedNodes],
    edges: [...(target.edges ?? []), ...addedEdges],
  };
}
