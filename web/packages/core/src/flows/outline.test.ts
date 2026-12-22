// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
import {
  addFlowEdge,
  addFlowNode,
  computeLineDiff,
  createDefaultDefinition,
  removeFlowEdge,
  removeFlowNode,
} from "./outline.js";

test("outline DAG helpers add/remove nodes cleanly and prevent self-loops, duplicates, and cycles", () => {
  let def = createDefaultDefinition();
  assert.equal(def.nodes?.length, 2);
  assert.equal(def.edges?.length, 1);

  def = addFlowNode(def, { id: "mid-1", name: "Filter", kind: "internal", type: "script", enabled: true });
  assert.equal(def.nodes?.length, 3);

  // Self-loop rejected
  const selfLoop = addFlowEdge(def, "mid-1", "mid-1");
  assert.ok(selfLoop.error);

  // Duplicate edge rejected
  const dup = addFlowEdge(def, "in-1", "out-1");
  assert.ok(dup.error);

  // Cycle in-1 -> out-1 -> in-1 rejected
  const cycle = addFlowEdge(def, "out-1", "in-1");
  assert.ok(cycle.error);

  // Acyclic insertion works
  const ok1 = addFlowEdge(def, "in-1", "mid-1");
  assert.equal(ok1.error, undefined);
  const ok2 = addFlowEdge(ok1.def, "mid-1", "out-1");
  assert.equal(ok2.error, undefined);

  // Removing mid-1 removes incident edges too
  const cleaned = removeFlowNode(ok2.def, "mid-1");
  assert.equal(cleaned.nodes?.length, 2);
  assert.equal(cleaned.edges?.length, 1);

  const noEdge = removeFlowEdge(cleaned, "in-1", "out-1");
  assert.equal(noEdge.edges?.length, 0);
});

test("computeLineDiff reports added, removed, and equal lines deterministically", () => {
  const diff = computeLineDiff("a\nb\nc", "a\nx\nc\nd");
  assert.deepEqual(diff, [
    { kind: "equal", text: "a" },
    { kind: "remove", text: "b" },
    { kind: "add", text: "x" },
    { kind: "equal", text: "c" },
    { kind: "add", text: "d" },
  ]);
});
