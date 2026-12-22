// SPDX-License-Identifier: MPL-2.0

import type { Definition, FlowsNode } from "../api/generated.js";

export interface DiffLine {
  kind: "equal" | "add" | "remove";
  text: string;
}

export function createDefaultDefinition(): Definition {
  return {
    storage: {
      preset: "production",
      retention_days: 30,
    },
    nodes: [
      { id: "in-1", name: "Ingress", kind: "input", type: "mllp", enabled: true },
      { id: "out-1", name: "Destination", kind: "output", type: "file", enabled: true },
    ],
    edges: [{ from: "in-1", to: "out-1", enabled: true }],
  };
}

export function addFlowNode(def: Definition, node: FlowsNode): Definition {
  const nodes = [...(def.nodes ?? []), node];
  return { ...def, nodes };
}

export function removeFlowNode(def: Definition, nodeID: string): Definition {
  return {
    ...def,
    nodes: (def.nodes ?? []).filter((n) => n.id !== nodeID),
    edges: (def.edges ?? []).filter((e) => e.from !== nodeID && e.to !== nodeID),
  };
}

export function removeFlowEdge(def: Definition, from: string, to: string): Definition {
  return {
    ...def,
    edges: (def.edges ?? []).filter((e) => !(e.from === from && e.to === to)),
  };
}

export function addFlowEdge(
  def: Definition,
  from: string,
  to: string,
): { def: Definition; error?: string } {
  if (!from || !to) {
    return { def, error: "Source and target nodes are required." };
  }
  if (from === to) {
    return { def, error: "Self-loop edges are not allowed in a Flow DAG." };
  }
  const nodeIDs = new Set((def.nodes ?? []).map((n) => n.id));
  if (!nodeIDs.has(from) || !nodeIDs.has(to)) {
    return { def, error: "Edge references an unknown node ID." };
  }
  const edges = def.edges ?? [];
  if (edges.some((e) => e.from === from && e.to === to)) {
    return { def, error: `Edge ${from} -> ${to} already exists.` };
  }

  // Check reachability from `to` to `from` to reject cycles.
  const adj = new Map<string, string[]>();
  for (const e of edges) {
    const list = adj.get(e.from) ?? [];
    list.push(e.to);
    adj.set(e.from, list);
  }
  const seen = new Set<string>();
  const stack = [to];
  while (stack.length > 0) {
    const cur = stack.pop()!;
    if (cur === from) {
      return { def, error: `Adding edge ${from} -> ${to} would create a cycle.` };
    }
    if (seen.has(cur)) continue;
    seen.add(cur);
    for (const next of adj.get(cur) ?? []) {
      stack.push(next);
    }
  }

  return {
    def: {
      ...def,
      edges: [...edges, { from, to, enabled: true }],
    },
  };
}

export function computeLineDiff(leftText: string, rightText: string): DiffLine[] {
  const a = leftText.split(/\r?\n/);
  const b = rightText.split(/\r?\n/);
  const m = a.length;
  const n = b.length;

  // Guard pathological inputs: fall back to direct remove/add listing above 400 lines each.
  if (m > 400 || n > 400) {
    return [
      ...a.map((text): DiffLine => ({ kind: "remove", text })),
      ...b.map((text): DiffLine => ({ kind: "add", text })),
    ];
  }

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      dp[i][j] =
        a[i] === b[j] ? 1 + dp[i + 1][j + 1] : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }

  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      out.push({ kind: "equal", text: a[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ kind: "remove", text: a[i] });
      i++;
    } else {
      out.push({ kind: "add", text: b[j] });
      j++;
    }
  }
  while (i < m) out.push({ kind: "remove", text: a[i++] });
  while (j < n) out.push({ kind: "add", text: b[j++] });
  return out;
}
