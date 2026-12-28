// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "vitest";
import {
  DATA_TYPE_OPTIONS,
  addFlowEdge,
  addFlowNode,
  computeLineDiff,
  createDefaultDefinition,
  defaultNodeDataTypes,
  removeFlowEdge,
  removeFlowNode,
} from "./outline.js";

test("outline DAG helpers add/remove nodes cleanly and prevent self-loops, duplicates, and cycles", () => {
  let def = createDefaultDefinition();
  expect(def.nodes?.length).toBe(2);
  expect(def.edges?.length).toBe(1);
  expect(def.nodes?.[0]?.inbound_type).toBe("hl7v2");
  expect((def.nodes?.[0]?.properties as { tls?: { enabled?: boolean } } | undefined)?.tls?.enabled).toBe(true);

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

test("DATA_TYPE_OPTIONS and defaultNodeDataTypes cover canonical engine types", () => {
  expect(DATA_TYPE_OPTIONS.map((o) => o.value)).toEqual(["hl7v2", "json", "xml", "fhir", "dicom", "raw"]);
  expect(defaultNodeDataTypes("input", "mllp")).toEqual({ inbound_type: "hl7v2" });
  expect(defaultNodeDataTypes("input", "fhir-listener")).toEqual({ inbound_type: "fhir" });
  expect(defaultNodeDataTypes("input", "dicom-scp")).toEqual({ inbound_type: "dicom" });
  expect(defaultNodeDataTypes("input", "http-listener")).toEqual({ inbound_type: "json" });
  expect(defaultNodeDataTypes("input", "db-reader")).toEqual({ inbound_type: "json" });
  expect(defaultNodeDataTypes("input", "soap-listener")).toEqual({ inbound_type: "xml" });
  expect(defaultNodeDataTypes("input", "file")).toEqual({ inbound_type: "raw" });
  expect(defaultNodeDataTypes("input", "file", { default_inbound_type: "xml" })).toEqual({ inbound_type: "xml" });

  expect(defaultNodeDataTypes("output", "mllp")).toEqual({ outbound_type: "hl7v2" });
  expect(defaultNodeDataTypes("output", "db-writer")).toEqual({ outbound_type: "json" });
  expect(defaultNodeDataTypes("output", "soap-sender")).toEqual({ outbound_type: "xml" });
  expect(defaultNodeDataTypes("output", "smtp-sender")).toEqual({ outbound_type: "raw" });
  expect(defaultNodeDataTypes("output", "document-writer")).toEqual({ outbound_type: "raw" });
  expect(defaultNodeDataTypes("internal", "hl7-to-fhir")).toEqual({ outbound_type: "fhir" });
  expect(defaultNodeDataTypes("output", "dicomweb-sender")).toEqual({ outbound_type: "dicom" });
  expect(defaultNodeDataTypes("output", "file")).toEqual({});
  expect(defaultNodeDataTypes("output", "file", { default_outbound_type: "xml" })).toEqual({ outbound_type: "xml" });
});
