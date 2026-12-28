// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import type { Edge, FlowsNode } from "../../../packages/core/src/index.js";
import {
  addEdgeStep,
  countActiveEdgeSteps,
  extractEdgeSteps,
  moveEdgeStep,
  removeEdgeStep,
  serializeEdgeSteps,
} from "./edge-steps-helper.js";

describe("edge-steps-helper", () => {
  it("extracts from multi-step arrays, legacy edge scripts, and legacy destination node scripts", () => {
    const multiEdge: Edge = {
      from: "a",
      to: "b",
      filter: { language: "lua", script: "legacy-ignored" },
      filters: [
        { id: "f1", name: "First", script: "return true" },
        { id: "f2", operator: "OR", enabled: false, script: "return false" },
      ],
    };
    const fromMulti = extractEdgeSteps(multiEdge, undefined, "filter");
    expect(fromMulti).toHaveLength(2);
    expect(fromMulti[0]).toMatchObject({ id: "f1", name: "First", enabled: true, operator: "AND", script: "return true" });
    expect(fromMulti[1]).toMatchObject({ id: "f2", name: "", enabled: false, operator: "OR", script: "return false" });
    expect(countActiveEdgeSteps(fromMulti)).toBe(1);

    const legacyEdge: Edge = { from: "a", to: "b", transformer: { language: "lua", script: "return msg" } };
    expect(extractEdgeSteps(legacyEdge, undefined, "transformer")).toHaveLength(1);
    expect(extractEdgeSteps(legacyEdge, undefined, "transformer")[0]!.script).toBe("return msg");

    const dstNode: FlowsNode = {
      id: "b",
      kind: "output",
      type: "file",
      filter: { language: "lua", script: "node-flt" },
    };
    expect(extractEdgeSteps({ from: "a", to: "b" }, dstNode, "filter")[0]!.script).toBe("node-flt");
    expect(extractEdgeSteps({ from: "a", to: "b" }, undefined, "filter")).toEqual([]);
  });

  it("serializes 0 steps as empty, 1 simple unnamed enabled step as compact legacy, and multi/named/disabled as list", () => {
    expect(serializeEdgeSteps([{ id: "1", name: "", enabled: true, operator: "AND", language: "lua", script: "   " }], "filter")).toEqual({
      single: undefined,
      list: undefined,
    });

    expect(
      serializeEdgeSteps([{ id: "1", name: "", enabled: true, operator: "AND", language: "lua", script: "return true" }], "filter"),
    ).toEqual({
      single: { language: "lua", script: "return true" },
      list: undefined,
    });

    const namedSingle = serializeEdgeSteps(
      [{ id: "t1", name: "Normalize", enabled: true, operator: "AND", language: "lua", script: "return msg" }],
      "transformer",
    );
    expect(namedSingle.single).toBeUndefined();
    expect(namedSingle.list).toEqual([{ id: "t1", name: "Normalize", language: "lua", script: "return msg" }]);

    const multiFilter = serializeEdgeSteps(
      [
        { id: "f1", name: "A", enabled: true, operator: "OR", language: "lua", script: "s1" },
        { id: "f2", name: "", enabled: false, operator: "OR", language: "lua", script: "s2" },
        { id: "f3", name: "Empty", enabled: true, operator: "AND", language: "lua", script: "  " },
      ],
      "filter",
    );
    expect(multiFilter.single).toBeUndefined();
    expect(multiFilter.list).toEqual([
      { id: "f1", name: "A", language: "lua", script: "s1" },
      { id: "f2", enabled: false, operator: "OR", language: "lua", script: "s2" },
    ]);
  });

  it("adds, reorders, and removes steps with clamped selection", () => {
    const a = addEdgeStep([], "filter", "s1");
    const b = addEdgeStep(a.steps, "filter", "s2");
    expect(b.selectedIdx).toBe(1);

    const moved = moveEdgeStep(b.steps, 1, -1);
    expect(moved.steps.map((s) => s.script)).toEqual(["s2", "s1"]);
    expect(moved.selectedIdx).toBe(0);

    const clamped = moveEdgeStep(moved.steps, 0, -1);
    expect(clamped.steps.map((s) => s.script)).toEqual(["s2", "s1"]);
    expect(clamped.selectedIdx).toBe(0);

    const removed = removeEdgeStep(moved.steps, 1);
    expect(removed.steps.map((s) => s.script)).toEqual(["s2"]);
    expect(removed.selectedIdx).toBe(0);
  });
});
