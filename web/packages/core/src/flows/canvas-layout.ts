// SPDX-License-Identifier: MPL-2.0

import type { Definition, Edge, FlowsNode } from "../api/generated.js";

export interface NodePosition {
  x: number;
  y: number;
}

export interface CanvasNodeLayout {
  node: FlowsNode;
  x: number;
  y: number;
  width: number;
  height: number;
  column: number;
}

export interface CanvasEdgeLayout {
  edge: Edge;
  from: CanvasNodeLayout;
  to: CanvasNodeLayout;
  path: string;
}

export interface CanvasLayout {
  nodes: CanvasNodeLayout[];
  edges: CanvasEdgeLayout[];
  width: number;
  height: number;
}

export const NODE_WIDTH = 196;
export const NODE_HEIGHT = 76;
const COL_GAP = 84;
const ROW_GAP = 42;
const PAD_X = 48;
const PAD_Y = 48;

/**
 * Extracts persisted `{ [nodeId]: { x, y } }` coordinates from `flow.ui`.
 */
export function extractSavedPositions(ui?: Record<string, unknown>): Record<string, NodePosition> {
  const out: Record<string, NodePosition> = {};
  if (!ui || typeof ui !== "object") return out;
  const nodesObj = ui.nodes;
  if (!nodesObj || typeof nodesObj !== "object") return out;
  for (const [id, raw] of Object.entries(nodesObj as Record<string, unknown>)) {
    if (!raw || typeof raw !== "object") continue;
    const rec = raw as Record<string, unknown>;
    if (typeof rec.x === "number" && Number.isFinite(rec.x) && typeof rec.y === "number" && Number.isFinite(rec.y)) {
      out[id] = { x: Math.round(rec.x), y: Math.round(rec.y) };
    }
  }
  return out;
}

/**
 * Immutably merges a single node coordinate into a flow's `ui` metadata object.
 */
export function mergeNodePosition(
  ui: Record<string, unknown> | undefined,
  nodeId: string,
  pos: NodePosition,
): Record<string, unknown> {
  const existingNodes =
    ui && typeof ui.nodes === "object" && ui.nodes !== null ? { ...(ui.nodes as Record<string, unknown>) } : {};
  existingNodes[nodeId] = { x: Math.round(pos.x), y: Math.round(pos.y) };
  return {
    ...(ui ?? {}),
    nodes: existingNodes,
  };
}

/**
 * Computes deterministic topological column positions for a Flow DAG, respecting
 * any user-dragged coordinates in `savedPositions`.
 */
export function computeCanvasLayout(
  def: Definition,
  savedPositions: Record<string, NodePosition> = {},
): CanvasLayout {
  const nodes = def.nodes ?? [];
  const edges = def.edges ?? [];
  const byId = new Map<string, FlowsNode>();
  const adj = new Map<string, string[]>();
  const inDegree = new Map<string, number>();

  for (const n of nodes) {
    byId.set(n.id, n);
    adj.set(n.id, []);
    inDegree.set(n.id, 0);
  }
  for (const e of edges) {
    if (!byId.has(e.from) || !byId.has(e.to) || e.from === e.to) continue;
    adj.get(e.from)!.push(e.to);
    inDegree.set(e.to, (inDegree.get(e.to) ?? 0) + 1);
  }

  // Kahn's topological layering with cycle fallback.
  const colById = new Map<string, number>();
  const queue: string[] = [];
  for (const n of nodes) {
    if ((inDegree.get(n.id) ?? 0) === 0) {
      colById.set(n.id, n.kind === "input" ? 0 : 0);
      queue.push(n.id);
    }
  }
  let head = 0;
  while (head < queue.length) {
    const cur = queue[head++]!;
    const curCol = colById.get(cur) ?? 0;
    for (const next of adj.get(cur) ?? []) {
      const nextCol = Math.max(colById.get(next) ?? 0, curCol + 1);
      colById.set(next, nextCol);
      const rem = (inDegree.get(next) ?? 1) - 1;
      inDegree.set(next, rem);
      if (rem === 0) {
        queue.push(next);
      }
    }
  }

  // Fallback for any nodes left in a cycle (broken draft) or disconnected outputs.
  const maxAssigned = Math.max(0, ...colById.values());
  for (const n of nodes) {
    if (!colById.has(n.id)) {
      colById.set(n.id, n.kind === "output" ? Math.max(1, maxAssigned) : maxAssigned + 1);
    }
  }

  // Group into columns to compute row positions cleanly.
  const columns = new Map<number, FlowsNode[]>();
  for (const n of nodes) {
    const col = colById.get(n.id) ?? 0;
    const list = columns.get(col) ?? [];
    list.push(n);
    columns.set(col, list);
  }

  const laidOutById = new Map<string, CanvasNodeLayout>();
  const laidOutNodes: CanvasNodeLayout[] = [];
  let maxX = 640;
  let maxY = 360;

  for (const [col, list] of [...columns.entries()].sort((a, b) => a[0] - b[0])) {
    list.forEach((node, rowIdx) => {
      const saved = savedPositions[node.id];
      const x = saved ? saved.x : PAD_X + col * (NODE_WIDTH + COL_GAP);
      const y = saved ? saved.y : PAD_Y + rowIdx * (NODE_HEIGHT + ROW_GAP);
      const item: CanvasNodeLayout = {
        node,
        x,
        y,
        width: NODE_WIDTH,
        height: NODE_HEIGHT,
        column: col,
      };
      laidOutById.set(node.id, item);
      laidOutNodes.push(item);
      maxX = Math.max(maxX, x + NODE_WIDTH + PAD_X);
      maxY = Math.max(maxY, y + NODE_HEIGHT + PAD_Y);
    });
  }

  const laidOutEdges: CanvasEdgeLayout[] = [];
  for (const edge of edges) {
    const from = laidOutById.get(edge.from);
    const to = laidOutById.get(edge.to);
    if (!from || !to) continue;
    laidOutEdges.push({
      edge,
      from,
      to,
      path: edgeCubicPath(from, to),
    });
  }

  return {
    nodes: laidOutNodes,
    edges: laidOutEdges,
    width: maxX,
    height: maxY,
  };
}

/**
 * Generates a smooth horizontal cubic Bezier SVG path connecting the right center
 * port of `from` to the left center port of `to`.
 */
export function edgeCubicPath(
  from: Pick<CanvasNodeLayout, "x" | "y" | "width" | "height">,
  to: Pick<CanvasNodeLayout, "x" | "y" | "width" | "height">,
): string {
  const x1 = from.x + from.width;
  const y1 = from.y + from.height / 2;
  const x2 = to.x;
  const y2 = to.y + to.height / 2;
  const dx = Math.max(48, Math.abs(x2 - x1) * 0.45);
  return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
}
