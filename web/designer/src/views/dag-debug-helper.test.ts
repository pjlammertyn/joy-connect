// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import type { Definition, LibraryRecord } from "../../../packages/core/src/index.js";
import {
  applyTargetCodeToDefinition,
  defaultLuaStub,
  defaultScriptStub,
  flattenBreakpoints,
  listDagScriptTargets,
  parseTargetKey,
  pickDefaultScriptTargetForInput,
  targetKey,
} from "./dag-debug-helper.js";

describe("dag-debug-helper", () => {
  it("builds and parses target keys for node, edge, library, flow, and bare fallbacks", () => {
    expect(targetKey("node", "n1", "transformer")).toBe("node:n1:transformer");
    expect(targetKey("edge", "in1->out1", "filter")).toBe("edge:in1->out1:filter");
    expect(targetKey("library", "", "std.hl7")).toBe("library:std.hl7");
    expect(targetKey("flow", "", "preprocess")).toBe("flow:preprocess");

    expect(parseTargetKey("node:n1:filter")).toEqual({
      scope: "node",
      nodeId: "n1",
      edgeFrom: "",
      edgeTo: "",
      role: "filter",
    });
    expect(parseTargetKey("edge:in1->out1:transformer")).toEqual({
      scope: "edge",
      nodeId: "in1->out1",
      edgeFrom: "in1",
      edgeTo: "out1",
      role: "transformer",
    });
    expect(parseTargetKey("library:std.hl7")).toEqual({
      scope: "library",
      nodeId: "",
      edgeFrom: "",
      edgeTo: "",
      role: "std.hl7",
    });
    expect(parseTargetKey("flow:postprocess")).toEqual({
      scope: "flow",
      nodeId: "",
      edgeFrom: "",
      edgeTo: "",
      role: "postprocess",
    });
    expect(parseTargetKey("custom")).toEqual({
      scope: "flow",
      nodeId: "",
      edgeFrom: "",
      edgeTo: "",
      role: "custom",
    });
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

  it("lists script targets across edges, legacy nodes, script connectors, flow hooks, and readonly libraries", () => {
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
      edges: [
        {
          from: "in1",
          to: "out1",
          filter: { language: "lua", script: "ef1" },
          transformer: { language: "lua", script: "et1" },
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
    expect(keys).toContain("edge:in1->out1:transformer");
    expect(keys).toContain("edge:in1->out1:filter");
    expect(keys).toContain("node:in1:transformer");
    expect(keys).toContain("node:in1:filter");
    expect(keys).toContain("node:in1:source");
    expect(keys).not.toContain("node:out1:transformer");
    expect(keys).not.toContain("node:out1:filter");
    expect(keys).toContain("node:out1:response_transformer");
    expect(keys).toContain("node:out1:dest");
    expect(keys).toContain("flow:preprocess");
    expect(keys).toContain("flow:postprocess");
    expect(keys).toContain("flow:on_deploy");
    expect(keys).toContain("flow:on_undeploy");
    expect(keys).toContain("library:helpers");

    const libTarget = targets.find((t) => t.key === "library:helpers")!;
    expect(libTarget.readonly).toBe(true);
    expect(targets.find((t) => t.key === "edge:in1->out1:filter")!.code).toBe("ef1");
    expect(targets.find((t) => t.key === "edge:in1->out1:transformer")!.code).toBe("et1");
    expect(targets.find((t) => t.key === "node:in1:source")!.code).toBe("return 'hi'");
    expect(targets.find((t) => t.key === "node:out1:response_transformer")!.code).toBe("rt1");
  });

  it("applies and clears target code for edges, nodes, and flow hooks without mutating libraries", () => {
    const base: Definition = {
      storage: {},
      nodes: [
        { id: "in1", kind: "input", type: "script-source", properties: {} },
        { id: "out1", kind: "output", type: "script-dest", properties: {} },
      ],
      edges: [{ from: "in1", to: "out1" }],
      scripts: {},
    };

    expect(applyTargetCodeToDefinition(base, "library:helpers", "changed")).toBe(base);

    const withEdgeFlt = applyTargetCodeToDefinition(base, "edge:in1->out1:filter", "return true");
    expect(withEdgeFlt.edges?.[0].filter).toEqual({ language: "lua", script: "return true" });
    const withEdgeTx = applyTargetCodeToDefinition(withEdgeFlt, "edge:in1->out1:transformer", "return msg");
    expect(withEdgeTx.edges?.[0].transformer).toEqual({ language: "lua", script: "return msg" });
    const clearedEdgeTx = applyTargetCodeToDefinition(withEdgeTx, "edge:in1->out1:transformer", "  ");
    expect(clearedEdgeTx.edges?.[0].transformer).toBeUndefined();
    expect(applyTargetCodeToDefinition(withEdgeFlt, "edge:in1->out1:unknown", "x").edges?.[0].filter).toEqual({
      language: "lua",
      script: "return true",
    });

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

  it("lists and updates multi-step edge filters and transformers independently", () => {
    const spec: Definition = {
      storage: {},
      nodes: [
        { id: "in1", name: "In", kind: "input", type: "mllp" },
        { id: "out1", name: "Out", kind: "output", type: "mllp" },
      ],
      edges: [
        {
          from: "in1",
          to: "out1",
          filters: [
            { id: "f1", name: "Check MSH", script: "f-one" },
            { id: "f2", operator: "OR", enabled: false, script: "f-two" },
          ],
          transformers: [
            { id: "t1", name: "Normalize", script: "t-one" },
            { id: "t2", script: "t-two" },
          ],
        },
      ],
    };

    const targets = listDagScriptTargets(spec);
    const f0 = targets.find((t) => t.key === "edge:in1->out1:filter:0")!;
    const f1 = targets.find((t) => t.key === "edge:in1->out1:filter:1")!;
    const t0 = targets.find((t) => t.key === "edge:in1->out1:transformer:0")!;
    const t1 = targets.find((t) => t.key === "edge:in1->out1:transformer:1")!;
    expect(f0.label).toContain("Filter #1 (Check MSH)");
    expect(f1.label).toContain("Filter #2 [disabled]");
    expect(t0.code).toBe("t-one");
    expect(t1.code).toBe("t-two");

    const updated = applyTargetCodeToDefinition(spec, "edge:in1->out1:transformer:1", "t-two-edited");
    expect(updated.edges?.[0].transformers?.[0].script).toBe("t-one");
    expect(updated.edges?.[0].transformers?.[1].script).toBe("t-two-edited");
    const updatedF = applyTargetCodeToDefinition(updated, "edge:in1->out1:filter:0", "f-one-edited");
    expect(updatedF.edges?.[0].filters?.[0].script).toBe("f-one-edited");
    expect(updatedF.edges?.[0].filters?.[1].script).toBe("f-two");
  });

  it("picks default script target based on the selected input connector pipeline", () => {
    const spec: Definition = {
      storage: { preset: "development" },
      nodes: [
        { id: "gen", name: "Lua HL7 Generator", kind: "input", type: "script-source", properties: { code: "function poll(ctx) end" } },
        { id: "mllp_in", name: "MLLP Receiver", kind: "input", type: "mllp" },
        { id: "mllp_out", name: "MLLP Sender", kind: "output", type: "mllp" },
        { id: "ehr_in", name: "Sim EHR", kind: "input", type: "mllp" },
        { id: "ehr_ack", name: "ACK Script", kind: "output", type: "script-dest", properties: { code: "function send(msg, ctx) return 'AA' end" } },
        { id: "idle_in", name: "Idle Input", kind: "input", type: "mllp" },
        { id: "idle_out", name: "Idle Output", kind: "output", type: "file" },
      ],
      edges: [
        {
          from: "mllp_in",
          to: "mllp_out",
          filters: [
            { id: "f-dis", enabled: false, script: "return false" },
            { id: "f-en", script: "return true" },
          ],
          transformer: { language: "lua", script: "return msg" },
        },
        {
          from: "ehr_in",
          to: "ehr_ack",
        },
        {
          from: "idle_in",
          to: "idle_out",
        },
      ],
      scripts: {
        preprocess: { language: "lua", script: "function preprocess(raw) return raw end" },
      },
    };
    const targets = listDagScriptTargets(spec);

    expect(pickDefaultScriptTargetForInput(spec, targets, "gen")?.key).toBe("node:gen:source");
    expect(pickDefaultScriptTargetForInput(spec, targets, "mllp_in")?.key).toBe("edge:mllp_in->mllp_out:filter:1");
    expect(pickDefaultScriptTargetForInput(spec, targets, "ehr_in")?.key).toBe("node:ehr_ack:dest");
    expect(pickDefaultScriptTargetForInput(spec, targets, "idle_in")?.key).toBe("flow:preprocess");

    // Falls back to transformer when edge filter is empty.
    const noFilterSpec: Definition = {
      ...spec,
      edges: [
        { from: "mllp_in", to: "mllp_out", transformer: { language: "lua", script: "return msg" } },
      ],
    };
    const noFilterTargets = listDagScriptTargets(noFilterSpec);
    expect(pickDefaultScriptTargetForInput(noFilterSpec, noFilterTargets, "mllp_in")?.key).toBe(
      "edge:mllp_in->mllp_out:transformer",
    );

    // Falls back to input branch's own empty target when no flow hooks exist.
    const bareSpec: Definition = {
      storage: { preset: "development" },
      nodes: [
        { id: "idle_in", kind: "input", type: "mllp" },
        { id: "idle_out", kind: "output", type: "file" },
      ],
      edges: [{ from: "idle_in", to: "idle_out" }],
    };
    const bareTargets = listDagScriptTargets(bareSpec);
    expect(pickDefaultScriptTargetForInput(bareSpec, bareTargets, "idle_in")?.key).toBe(
      "edge:idle_in->idle_out:transformer",
    );
    expect(pickDefaultScriptTargetForInput(bareSpec, [], "idle_in")).toBeUndefined();
  });

  it("supports JavaScript default stubs, flow language inheritance, and preserving language overrides", () => {
    expect(defaultScriptStub("filter", "js")).toContain("function filter(msg, ctx) {");
    expect(defaultScriptStub("response_transformer", "js")).toContain("function transform_response(resp, ctx) {");
    expect(defaultScriptStub("preprocess", "js")).toContain("function preprocess(raw, ctx) {");
    expect(defaultScriptStub("postprocess", "js")).toContain("function postprocess(ctx) {");
    expect(defaultScriptStub("on_deploy", "js")).toContain("function on_deploy(ctx) {");
    expect(defaultScriptStub("on_undeploy", "js")).toContain("function on_undeploy(ctx) {");
    expect(defaultScriptStub("source", "js")).toContain("function poll(ctx) {");
    expect(defaultScriptStub("dest", "js")).toContain("function send(msg, ctx) {");
    expect(defaultScriptStub("transformer", "js")).toContain("function transform(msg, ctx) {");

    const jsSpec: Definition = {
      script_language: "js",
      storage: {},
      nodes: [
        { id: "in1", kind: "input", type: "script-source", properties: { code: "function poll(ctx) {}" } },
        { id: "out1", kind: "output", type: "script-dest", properties: { language: "lua", code: "function send() end" } },
      ],
      edges: [
        {
          from: "in1",
          to: "out1",
          filters: [{ id: "f1", script: "return true;" }],
          transformers: [{ id: "t1", language: "lua", script: "return msg" }],
        },
      ],
      scripts: {
        preprocess: { script: "return raw;" },
      },
    };
    const targets = listDagScriptTargets(jsSpec, [
      { id: "l1", name: "acme.jslib", language: "js", code: "exports.x = 1;", draft_version: 0, published_version: 1, updated_at_ns: 0 },
    ]);
    expect(targets.find((t) => t.key === "node:in1:source")?.language).toBe("js");
    expect(targets.find((t) => t.key === "node:out1:dest")?.language).toBe("lua");
    expect(targets.find((t) => t.key === "edge:in1->out1:filter:0")?.language).toBe("js");
    expect(targets.find((t) => t.key === "edge:in1->out1:transformer:0")?.language).toBe("lua");
    expect(targets.find((t) => t.key === "flow:preprocess")?.language).toBe("js");
    expect(targets.find((t) => t.key === "library:acme.jslib")?.language).toBe("js");

    // Preserve inherited/explicit language when applying edits
    const editedPre = applyTargetCodeToDefinition(jsSpec, "flow:preprocess", "return raw.trim();");
    expect(editedPre.scripts?.preprocess).toEqual({ script: "return raw.trim();" });
    const forcedLua = applyTargetCodeToDefinition(jsSpec, "flow:preprocess", "return raw", "lua");
    expect(forcedLua.scripts?.preprocess).toEqual({ language: "lua", script: "return raw" });
    const forcedInherit = applyTargetCodeToDefinition(jsSpec, "flow:preprocess", "return raw", "");
    expect(forcedInherit.scripts?.preprocess).toEqual({ script: "return raw" });

    const editedStep = applyTargetCodeToDefinition(jsSpec, "edge:in1->out1:filter:0", "return false;", "lua");
    expect(editedStep.edges?.[0].filters?.[0].language).toBe("lua");
    const editedXform = applyTargetCodeToDefinition(jsSpec, "edge:in1->out1:transformer:0", "return msg;", "");
    expect(editedXform.edges?.[0].transformers?.[0].language).toBeUndefined();
    const editedDest = applyTargetCodeToDefinition(jsSpec, "node:out1:dest", "function send() { return 'SENT'; }", "js");
    expect((editedDest.nodes?.[1].properties as Record<string, unknown>).language).toBe("js");
  });
});
