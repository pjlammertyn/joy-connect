// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "vitest";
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
  expect(def.nodes?.length).toBe(2);
  expect(def.edges?.length).toBe(1);

  def = addFlowNode(def, { id: "mid-1", name: "Filter", kind: "internal", type: "script", enabled: true });
  expect(def.nodes?.length).toBe(3);

  // Self-loop rejected
  const selfLoop = addFlowEdge(def, "mid-1", "mid-1");
  expect(selfLoop.error).toBeTruthy();

  // Duplicate edge rejected
  const dup = addFlowEdge(def, "in-1", "out-1");
  expect(dup.error).toBeTruthy();

  // Cycle in-1 -> out-1 -> in-1 rejected
  const cycle = addFlowEdge(def, "out-1", "in-1");
  expect(cycle.error).toBeTruthy();

  // Acyclic insertion works
  const ok1 = addFlowEdge(def, "in-1", "mid-1");
  expect(ok1.error).toBeUndefined();
  const ok2 = addFlowEdge(ok1.def, "mid-1", "out-1");
  expect(ok2.error).toBeUndefined();

  // Removing mid-1 removes incident edges too
  const cleaned = removeFlowNode(ok2.def, "mid-1");
  expect(cleaned.nodes?.length).toBe(2);
  expect(cleaned.edges?.length).toBe(1);

  const noEdge = removeFlowEdge(cleaned, "in-1", "out-1");
  expect(noEdge.edges?.length).toBe(0);
});

test("computeLineDiff reports added, removed, and equal lines deterministically", () => {
  const diff = computeLineDiff("a\nb\nc", "a\nx\nc\nd");
  expect(diff).toEqual([
    { kind: "equal", text: "a" },
    { kind: "remove", text: "b" },
    { kind: "add", text: "x" },
    { kind: "equal", text: "c" },
    { kind: "add", text: "d" },
  ]);
});
