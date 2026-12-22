// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { Definition } from "../api/generated.js";
import {
  computeCanvasLayout,
  edgeCubicPath,
  extractSavedPositions,
  mergeNodePosition,
  NODE_HEIGHT,
  NODE_WIDTH,
} from "./canvas-layout.js";

describe("canvas-layout", () => {
  it("computes topological columns and Bezier paths for a multi-stage DAG", () => {
    const def: Definition = {
      storage: { preset: "production" },
      nodes: [
        { id: "in1", name: "MLLP In", kind: "input", type: "mllp" },
        { id: "tr1", name: "Transform", kind: "internal", type: "script" },
        { id: "out1", name: "EHR Out", kind: "output", type: "mllp" },
        { id: "out2", name: "Archive", kind: "output", type: "file" },
      ],
      edges: [
        { from: "in1", to: "tr1" },
        { from: "tr1", to: "out1" },
        { from: "tr1", to: "out2" },
      ],
    };

    const layout = computeCanvasLayout(def);
    const byId = new Map(layout.nodes.map((n) => [n.node.id, n]));
    assert.equal(byId.get("in1")?.column, 0);
    assert.equal(byId.get("tr1")?.column, 1);
    assert.equal(byId.get("out1")?.column, 2);
    assert.equal(byId.get("out2")?.column, 2);
    assert.ok((byId.get("out2")?.y ?? 0) > (byId.get("out1")?.y ?? 0));
    assert.equal(layout.edges.length, 3);
    assert.ok(layout.edges[0]!.path.startsWith("M "));
    assert.ok(layout.edges[0]!.path.includes(" C "));
  });

  it("preserves persisted UI coordinates and handles cycles safely", () => {
    const def: Definition = {
      storage: { preset: "production" },
      nodes: [
        { id: "a", kind: "input", type: "mllp" },
        { id: "b", kind: "output", type: "mllp" },
      ],
      edges: [
        { from: "a", to: "b" },
        { from: "b", to: "a" },
      ],
    };
    const ui = mergeNodePosition({ theme: "dark" }, "a", { x: 120.4, y: 240.6 });
    const saved = extractSavedPositions(ui);
    assert.deepEqual(saved, { a: { x: 120, y: 241 } });

    const layout = computeCanvasLayout(def, saved);
    const a = layout.nodes.find((n) => n.node.id === "a");
    assert.equal(a?.x, 120);
    assert.equal(a?.y, 241);

    const path = edgeCubicPath(
      { x: 0, y: 0, width: NODE_WIDTH, height: NODE_HEIGHT },
      { x: 300, y: 100, width: NODE_WIDTH, height: NODE_HEIGHT },
    );
    assert.equal(path, "M 196 38 C 244 38, 252 138, 300 138");
  });
});
