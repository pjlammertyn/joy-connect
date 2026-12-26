// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "vitest";
import type { Definition } from "../api/generated.js";
import {
  UndoHistory,
  clampZoom,
  computeEdgePath,
  computeFitView,
  exportFlowSvg,
  filterVisibleNodes,
  flowToScreen,
  getLOD,
  getVisibleRect,
  isValidDagConnection,
  layoutLayered,
  pasteSubgraphFragment,
  screenToFlow,
  serializeSubgraphFragment,
  snapToGrid,
  spliceInternalNodeOnEdge,
  topologicalDeployOrder,
  zoomAtPoint,
} from "./jc-flow-core.js";
import { addFlowEdge, addFlowNode, removeFlowEdge } from "./outline.js";

test("viewport transforms, zoomAtPoint invariant, snapToGrid, fitView, LOD, and virtualization", () => {
  expect(clampZoom(5)).toBe(2.0);
  expect(clampZoom(0.01)).toBe(0.1);

  const vp = { x: 120, y: -40, zoom: 1.5 };
  const flowPt = screenToFlow({ x: 300, y: 200 }, vp);
  const back = flowToScreen(flowPt, vp);
  expect(Math.abs(back.x - 300)).toBeLessThan(1e-6);
  expect(Math.abs(back.y - 200)).toBeLessThan(1e-6);

  // Anchor screen point maps to identical flow coordinate after zoomAtPoint.
  const anchor = { x: 250, y: 180 };
  const beforeFlow = screenToFlow(anchor, vp);
  const vp2 = zoomAtPoint(vp, anchor, 0.75);
  const afterFlow = screenToFlow(anchor, vp2);
  expect(Math.abs(beforeFlow.x - afterFlow.x)).toBeLessThan(1e-6);
  expect(Math.abs(beforeFlow.y - afterFlow.y)).toBeLessThan(1e-6);

  expect(snapToGrid({ x: 14, y: 26 }, 10, true)).toEqual({ x: 10, y: 30 });
  expect(snapToGrid({ x: 14.4, y: 26.2 }, 10, false)).toEqual({ x: 14, y: 26 });

  const fit = computeFitView(
    [
      { x: 0, y: 0, width: 200, height: 80 },
      { x: 400, y: 200, width: 200, height: 80 },
    ],
    800,
    600,
  );
  expect(fit.zoom).toBeGreaterThan(0.5);
  expect(fit.zoom).toBeLessThanOrEqual(1.2);
  expect(getLOD(0.15)).toBe("minimal");
  expect(getLOD(0.35)).toBe("low");
  expect(getLOD(1.0)).toBe("full");

  const vis = getVisibleRect({ x: 0, y: 0, zoom: 1 }, 300, 300, 0);
  const many = Array.from({ length: 160 }, (_, i) => ({
    id: `n${i}`,
    x: i * 100,
    y: 0,
    width: 80,
    height: 40,
  }));
  const culled = filterVisibleNodes(many, vis, 150);
  expect(culled.length).toBeGreaterThan(0);
  expect(culled.length).toBeLessThan(many.length);
});

test("computeEdgePath renders valid SVG paths for all 4 edge styles", () => {
  for (const kind of ["bezier", "smoothstep", "step", "straight"] as const) {
    const p = computeEdgePath(kind, { x: 10, y: 20 }, { x: 210, y: 140 });
    expect(p.startsWith("M 10 20 "), `${kind}: ${p}`).toBe(true);
    expect(p.endsWith("210 140"), `${kind}: ${p}`).toBe(true);
  }
});

test("DAG validation enforces cycle paths, directional ports, same-input diamond vs multi-input convergence", () => {
  const def: Definition = {
    storage: { preset: "production" },
    nodes: [
      { id: "in1", name: "In 1", kind: "input", type: "mllp" },
      { id: "in2", name: "In 2", kind: "input", type: "http-listener" },
      { id: "t1", name: "Filter", kind: "internal", type: "script" },
      { id: "t2", name: "Transform", kind: "internal", type: "script" },
      { id: "out1", name: "Out", kind: "output", type: "file" },
    ],
    edges: [
      { from: "in1", to: "t1" },
      { from: "in1", to: "t2" },
      { from: "t1", to: "out1" },
    ],
  };

  expect(isValidDagConnection(def, "t1", "t1").valid).toBe(false);
  expect(isValidDagConnection(def, "in1", "t1").valid).toBe(false);
  expect(isValidDagConnection(def, "out1", "t1").valid).toBe(false);
  expect(isValidDagConnection(def, "t1", "in2").valid).toBe(false);

  // Cycle check returns cyclePath: t1 -> out1 (if out1 were internal); use t1 -> t2 -> t1:
  const cycDef: Definition = {
    storage: { preset: "production" },
    nodes: [
      { id: "in1", kind: "input", type: "mllp" },
      { id: "a", kind: "internal", type: "script" },
      { id: "b", kind: "internal", type: "script" },
    ],
    edges: [
      { from: "in1", to: "a" },
      { from: "a", to: "b" },
    ],
  };
  const cyc = isValidDagConnection(cycDef, "b", "a");
  expect(cyc.valid).toBe(false);
  expect(cyc.cyclePath).toEqual(["b", "a", "b"]);

  // Same-input diamond (in1 -> t2 -> out1 while in1 -> t1 -> out1 already exists) MUST be rejected.
  const diamond = isValidDagConnection(def, "t2", "out1");
  expect(diamond.valid).toBe(false);
  expect(diamond.reason ?? "").toMatch(/diamond/i);

  // Multi-input convergence (in2 -> out1 while in1 -> t1 -> out1 exists) MUST be allowed.
  expect(isValidDagConnection(def, "in2", "out1").valid).toBe(true);

  // Edge splicing: A -> B becomes A -> N -> B.
  const spliced = spliceInternalNodeOnEdge(def, "in1", "t1", {
    id: "mid",
    name: "Middle",
    kind: "internal",
    type: "script",
  });
  expect((spliced.nodes ?? []).some((n) => n.id === "mid")).toBe(true);
  expect((spliced.edges ?? []).some((e) => e.from === "in1" && e.to === "mid")).toBe(true);
  expect((spliced.edges ?? []).some((e) => e.from === "mid" && e.to === "t1")).toBe(true);
  expect((spliced.edges ?? []).some((e) => e.from === "in1" && e.to === "t1")).toBe(false);
});

test("layoutLayered is deterministic, separates disconnected subgraphs, and lays out 300 nodes under 150ms", () => {
  const smallNodes = [{ id: "a" }, { id: "b" }, { id: "c" }, { id: "d" }];
  const smallEdges = [
    { from: "a", to: "b" },
    { from: "c", to: "d" },
  ];
  const p1 = layoutLayered(smallNodes, smallEdges, { direction: "LR" });
  const p2 = layoutLayered(smallNodes, smallEdges, { direction: "LR" });
  expect(p1).toEqual(p2);
  // Disconnected components do not share the same y band.
  expect(p1["a"]!.y).not.toBe(p1["c"]!.y);

  // 300-node DAG benchmark (< 150 ms).
  const nodes300 = Array.from({ length: 300 }, (_, i) => ({ id: `node-${i}` }));
  const edges300 = Array.from({ length: 299 }, (_, i) => ({
    from: `node-${Math.floor(i / 2)}`,
    to: `node-${i + 1}`,
  }));
  const t0 = performance.now();
  const pos300 = layoutLayered(nodes300, edges300, { direction: "LR" });
  const elapsed = performance.now() - t0;
  expect(Object.keys(pos300).length).toBe(300);
  expect(elapsed, `300-node layout took ${elapsed.toFixed(1)} ms (budget 150 ms)`).toBeLessThan(150);
});

test("topologicalDeployOrder deploys targets first and stops sources first", () => {
  const links = [
    { from: "A", to: "B" },
    { from: "B", to: "C" },
  ];
  expect(topologicalDeployOrder(["A", "B", "C"], links, "deploy")).toEqual(["C", "B", "A"]);
  expect(topologicalDeployOrder(["A", "B", "C"], links, "stop")).toEqual(["A", "B", "C"]);
});

test("UndoHistory coalesces keyed edits and truncates redo tail on new push", () => {
  const h = new UndoHistory<number>(200, 1000);
  h.push({ label: "Move", key: "drag:n1", before: 10, after: 20 }, 100);
  h.push({ label: "Move", key: "drag:n1", before: 20, after: 35 }, 500);
  expect(h.undo()).toBe(10);
  expect(h.canUndo()).toBe(false);
  expect(h.canRedo()).toBe(true);
  expect(h.redo()).toBe(35);

  expect(h.undo()).toBe(10);
  h.push({ label: "Branch", before: 10, after: 99 }, 2000);
  expect(h.canRedo()).toBe(false);
  expect(h.undo()).toBe(10);
});

test("200-step randomized DAG property test preserves invariants and undo/redo bijectivity", () => {
  let seed = 0x12345678;
  const rand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0x100000000;
  };

  let def: Definition = {
    storage: { preset: "production" },
    nodes: [
      { id: "in-0", kind: "input", type: "mllp" },
      { id: "out-0", kind: "output", type: "file" },
    ],
    edges: [{ from: "in-0", to: "out-0" }],
  };
  const hist = new UndoHistory<Definition>(200, 0);
  let nextIdx = 1;

  for (let step = 0; step < 200; step++) {
    const r = rand();
    if (r < 0.35) {
      const id = `mid-${nextIdx++}`;
      const next = addFlowNode(def, { id, name: id, kind: "internal", type: "script" });
      hist.push({ label: "add", before: def, after: next }, step * 2000);
      def = next;
    } else if (r < 0.65 && (def.nodes?.length ?? 0) >= 2) {
      const nodes = def.nodes ?? [];
      const a = nodes[Math.floor(rand() * nodes.length)]!;
      const b = nodes[Math.floor(rand() * nodes.length)]!;
      if (isValidDagConnection(def, a.id, b.id).valid) {
        const res = addFlowEdge(def, a.id, b.id);
        if (!res.error) {
          hist.push({ label: "edge", before: def, after: res.def }, step * 2000);
          def = res.def;
        }
      }
    } else if (r < 0.8 && (def.edges?.length ?? 0) > 0) {
      const e = def.edges![Math.floor(rand() * def.edges!.length)]!;
      const next = removeFlowEdge(def, e.from, e.to);
      hist.push({ label: "rmedge", before: def, after: next }, step * 2000);
      def = next;
    } else if (hist.canUndo()) {
      const snap = JSON.stringify(def);
      const prev = hist.undo()!;
      expect(JSON.stringify(hist.redo()!)).toBe(snap);
      def = hist.undo()!;
      expect(JSON.stringify(def)).toBe(JSON.stringify(prev));
    }

    const ids = new Set((def.nodes ?? []).map((n) => n.id));
    expect(ids.size, "unique node IDs").toBe((def.nodes ?? []).length);
    for (const e of def.edges ?? []) {
      expect(ids.has(e.from) && ids.has(e.to), "edge endpoints exist").toBe(true);
    }
  }
});

test("exportFlowSvg escapes XSS vectors and serializeSubgraphFragment scrubs secrets", () => {
  const lt = "<";
  const maliciousTitle = `${lt}img src=x onerror="alert(1)">`;
  const maliciousLabel = `${lt}script>alert("xss")${lt}/script>MLLP`;
  const svgOut = exportFlowSvg(
    maliciousTitle,
    [{ id: "n1", label: maliciousLabel, kind: "input", x: 10, y: 10, width: 180, height: 60 }],
    [],
  );
  expect(svgOut.includes(`${lt}img`)).toBe(false);
  expect(svgOut.includes(`${lt}script`)).toBe(false);
  expect(svgOut).toContain("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
  expect(svgOut).toContain("&lt;script&gt;");

  const def: Definition = {
    storage: { preset: "production" },
    nodes: [
      {
        id: "http1",
        name: "HTTP Out",
        kind: "output",
        type: "http-sender",
        properties: {
          url: "https://api.hospital.local",
          api_key: "super-secret-plaintext",
          token: "${secret:already_ref}",
        },
      },
    ],
    edges: [],
  };
  const fragText = serializeSubgraphFragment(def, ["http1"]);
  expect(fragText).not.toContain("super-secret-plaintext");
  expect(fragText).toContain("${secret:REPLACE_ME}");
  expect(fragText).toContain("${secret:already_ref}");

  const pasted = pasteSubgraphFragment(def, fragText);
  expect(pasted.nodes?.length).toBe(2);
  expect(pasted.nodes?.[1]?.id).toBe("http1-2");
});
