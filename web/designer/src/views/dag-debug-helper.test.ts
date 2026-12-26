// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import type { Definition, LibraryRecord } from "../../../packages/core/src/index.js";
import {
  applyTargetCodeToDefinition,
  defaultLuaStub,
  flattenBreakpoints,
  listDagScriptTargets,
  parseTargetKey,
  targetKey,
} from "./dag-debug-helper.js";

describe("dag-debug-helper", () => {
  it("builds and parses target keys for node, library, flow, and bare fallbacks", () => {
    expect(targetKey("node", "n1", "transformer")).toBe("node:n1:transformer");
    expect(targetKey("library", "", "std.hl7")).toBe("library:std.hl7");
    expect(targetKey("flow", "", "preprocess")).toBe("flow:preprocess");

    expect(parseTargetKey("node:n1:filter")).toEqual({ scope: "node", nodeId: "n1", role: "filter" });
    expect(parseTargetKey("library:std.hl7")).toEqual({ scope: "library", nodeId: "", role: "std.hl7" });
    expect(parseTargetKey("flow:postprocess")).toEqual({ scope: "flow", nodeId: "", role: "postprocess" });
    expect(parseTargetKey("custom")).toEqual({ scope: "flow", nodeId: "", role: "custom" });
  });

  it("returns expected Lua stubs for every supported role", () => {
    expect(defaultLuaStub("filter")).toContain("function filter(msg, ctx)");
    expect(defaultLuaStub("response_transformer")).toContain("function transform_response(resp, ctx)");
    expect(defaultLuaStub("preprocess")).toContain("function preprocess(raw, ctx)");
    expect(defaultLuaStub("postprocess")).toContain("function postprocess(ctx)");
    expect(defaultLuaStub("on_deploy")).toContain("function on_deploy(ctx)");
    expect(defaultLuaStub("on_undeploy")).toContain("function on_undeploy(ctx)");
    expect(defaultLuaStub("source")).toContain("function poll(ctx)");
    expect(defaultLuaStub("dest")).toContain("function send(msg, ctx)");
    expect(defaultLuaStub("transformer")).toContain("function transform(msg, ctx)");
  });

  it("lists script targets across nodes, script connectors, flow hooks, and readonly libraries", () => {
    const spec: Definition = {
      storage: {},
      nodes: [
        {
          id: "in1",
          name: "Script In",
          kind: "input",
          type: "script-source",
          properties: { code: "return 'hi'" },
          transformer: { language: "lua", script: "t1" },
          filter: { language: "lua", script: "f1" },
        },
        {
          id: "out1",
          kind: "output",
          type: "script-dest",
          properties: { code: "return 'SENT'" },
          response_transformer: { language: "lua", script: "rt1" },
        },
      ],
      scripts: {
        preprocess: { language: "lua", script: "pre" },
      },
    };
    const libs: LibraryRecord[] = [
      { id: "l1", name: "helpers", code: "return {}", draft_version: 1, published_version: 1, updated_at_ns: 0 },
    ];

    const targets = listDagScriptTargets(spec, libs);
    const keys = targets.map((t) => t.key);
    expect(keys).toContain("node:in1:transformer");
    expect(keys).toContain("node:in1:filter");
    expect(keys).toContain("node:in1:source");
    expect(keys).toContain("node:out1:transformer");
    expect(keys).toContain("node:out1:filter");
    expect(keys).toContain("node:out1:response_transformer");
    expect(keys).toContain("node:out1:dest");
    expect(keys).toContain("flow:preprocess");
    expect(keys).toContain("flow:postprocess");
    expect(keys).toContain("flow:on_deploy");
    expect(keys).toContain("flow:on_undeploy");
    expect(keys).toContain("library:helpers");

    const libTarget = targets.find((t) => t.key === "library:helpers")!;
    expect(libTarget.readonly).toBe(true);
    expect(targets.find((t) => t.key === "node:in1:source")!.code).toBe("return 'hi'");
    expect(targets.find((t) => t.key === "node:out1:response_transformer")!.code).toBe("rt1");
  });

  it("applies and clears target code without mutating libraries", () => {
    const base: Definition = {
      storage: {},
      nodes: [
        { id: "in1", kind: "input", type: "script-source", properties: {} },
        { id: "out1", kind: "output", type: "script-dest", properties: {} },
      ],
      scripts: {},
    };

    expect(applyTargetCodeToDefinition(base, "library:helpers", "changed")).toBe(base);

    const withPre = applyTargetCodeToDefinition(base, "flow:preprocess", "return raw");
    expect(withPre.scripts?.preprocess).toEqual({ language: "lua", script: "return raw" });
    const clearedPre = applyTargetCodeToDefinition(withPre, "flow:preprocess", "   ");
    expect(clearedPre.scripts?.preprocess).toBeUndefined();
    expect(applyTargetCodeToDefinition(base, "flow:unknown", "x")).toEqual(base);

    const withFilter = applyTargetCodeToDefinition(base, "node:in1:filter", "return true");
    expect(withFilter.nodes?.[0].filter).toEqual({ language: "lua", script: "return true" });
    const withTrans = applyTargetCodeToDefinition(withFilter, "node:in1:transformer", "return msg");
    expect(withTrans.nodes?.[0].transformer).toEqual({ language: "lua", script: "return msg" });
    const withResp = applyTargetCodeToDefinition(withTrans, "node:out1:response_transformer", "return 'OK'");
    expect(withResp.nodes?.[1].response_transformer).toEqual({ language: "lua", script: "return 'OK'" });
    const withSrc = applyTargetCodeToDefinition(withResp, "node:in1:source", "function poll() end");
    expect((withSrc.nodes?.[0].properties as Record<string, unknown>).code).toBe("function poll() end");
    const withDst = applyTargetCodeToDefinition(withSrc, "node:out1:dest", "function send() end");
    expect((withDst.nodes?.[1].properties as Record<string, unknown>).code).toBe("function send() end");
    expect(applyTargetCodeToDefinition(withDst, "node:in1:unknown", "x")).toEqual(withDst);
  });

  it("flattens only breakpoints with positive line numbers", () => {
    const flat = flattenBreakpoints({
      a: [
        { scope: "node", node_id: "n1", role: "transformer", line: 0, enabled: true },
        { scope: "node", node_id: "n1", role: "transformer", line: 4, enabled: true },
      ],
      b: [
        { scope: "flow", role: "preprocess", line: -1, enabled: true },
        { scope: "flow", role: "preprocess", line: 9, enabled: false },
      ],
    });
    expect(flat.map((b) => b.line)).toEqual([4, 9]);
  });
});
