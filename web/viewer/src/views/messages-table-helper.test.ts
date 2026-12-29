// SPDX-License-Identifier: MPL-2.0

import { beforeEach, describe, expect, it } from "vitest";
import type { Flow, SearchResultRow } from "../../../packages/core/src/index.js";
import {
  addMetadataColumn,
  buildAllColumns,
  clampColumnWidth,
  defaultTablePrefs,
  extractAckCodeFromNode,
  extractAckCodeFromText,
  extractMetaDisplayValue,
  formatHopDurationMs,
  getSubRowModifiedMetadata,
  groupSearchRowsByMessage,
  loadFlowTablePrefs,
  moveColumnBy,
  removeMetadataColumn,
  reorderColumn,
  resetFlowTablePrefs,
  saveFlowTablePrefs,
  sortGroupedRows,
} from "./messages-table-helper.js";

function makeMemoryStorage() {
  const data = new Map<string, string>();
  return {
    getItem: (k: string) => data.get(k) ?? null,
    setItem: (k: string, v: string) => {
      data.set(k, v);
    },
    removeItem: (k: string) => {
      data.delete(k);
    },
    clear: () => {
      data.clear();
    },
  };
}

const sampleFlow: Flow = {
  id: "f1",
  name: "Fanout Flow",
  enabled: true,
  revision: 1,
  ui_revision: 1,
  definition_hash: "h",
  created_at: "",
  updated_at: "",
  spec: {
    storage: {},
    nodes: [
      { id: "in_mllp", name: "MLLP In", kind: "input", type: "mllp" },
      { id: "xform", name: "Transform HL7", kind: "internal", type: "script" },
      { id: "out1", name: "Out 1", kind: "output", type: "mllp" },
      { id: "out2", name: "Out 2", kind: "output", type: "http" },
      { id: "out3", name: "Out 3", kind: "output", type: "file" },
      { id: "out4", name: "Out 4", kind: "output", type: "smtp" },
      { id: "out5", name: "Out 5", kind: "output", type: "db" },
    ],
    edges: [
      { from: "in_mllp", to: "xform" },
      { from: "xform", to: "out1" },
      { from: "xform", to: "out2" },
      { from: "xform", to: "out3" },
      { from: "xform", to: "out4" },
      { from: "xform", to: "out5" },
    ],
  },
};

describe("messages-table-helper", () => {
  beforeEach(() => {
    Object.defineProperty(globalThis, "localStorage", {
      value: makeMemoryStorage(),
      configurable: true,
      writable: true,
    });
  });

  it("decodes typed msglog.Value objects and scalar metadata values", () => {
    expect(extractMetaDisplayValue({ type: "string", s: "MRN-42" })).toBe("MRN-42");
    expect(extractMetaDisplayValue({ type: "int", i: 123 })).toBe("123");
    expect(extractMetaDisplayValue({ type: "double", f: 88.5 })).toBe("88.5");
    expect(extractMetaDisplayValue({ type: "bool", i: 1 })).toBe("true");
    expect(extractMetaDisplayValue({ type: "bool", i: 0 })).toBe("false");
    expect(extractMetaDisplayValue({ type: "string", null: true })).toBe("");
    expect(extractMetaDisplayValue({ type: "timestamp", i: 1735387200000000000 })).toMatch(/2024-12-28/);
    expect(extractMetaDisplayValue("plain")).toBe("plain");
    expect(extractMetaDisplayValue(7)).toBe("7");
    expect(extractMetaDisplayValue(null)).toBe("");
  });

  it("groups fan-out and chained connectors into one row with ordered sub-rows", () => {
    const baseTs = 1735387200000000000;
    const rows: SearchResultRow[] = [
      { flow_id: "f1", message_id: 10, node_seq: 6, node_id: "out5", node_kind: "output", node_name: "out5", ts_ns: baseTs + 600, status: "SENT", source: "live" },
      { flow_id: "f1", message_id: 10, node_seq: 2, node_id: "out1", node_kind: "output", node_name: "out1", ts_ns: baseTs + 200, status: "SENT", source: "live" },
      { flow_id: "f1", message_id: 10, node_seq: 3, node_id: "out2", node_kind: "output", node_name: "out2", ts_ns: baseTs + 300, status: "QUEUED", source: "live" },
      { flow_id: "f1", message_id: 10, node_seq: 4, node_id: "out3", node_kind: "output", node_name: "out3", ts_ns: baseTs + 400, status: "SENT", source: "live" },
      { flow_id: "f1", message_id: 10, node_seq: 5, node_id: "out4", node_kind: "output", node_name: "out4", ts_ns: baseTs + 500, status: "SENT", source: "live" },
      { flow_id: "f1", message_id: 10, node_seq: 1, node_id: "xform", node_kind: "internal", node_name: "xform", ts_ns: baseTs + 100, status: "TRANSFORMED", source: "live" },
      { flow_id: "f1", message_id: 10, node_seq: 0, node_id: "in_mllp", node_kind: "input", node_name: "in_mllp", ts_ns: baseTs, status: "RECEIVED", message_type: "ADT^A01", source: "live", metadata: { patient_id: { type: "string", s: "P1" } } },
    ];

    const grouped = groupSearchRowsByMessage(rows, sampleFlow);
    expect(grouped.length).toBe(1);
    const parent = grouped[0];
    expect(parent.messageId).toBe(10);
    expect(parent.tsNs).toBe(baseTs);
    expect(parent.status).toBe("QUEUED");
    expect(parent.messageType).toBe("ADT^A01");
    expect(parent.metadata.patient_id).toBe("P1");
    expect(parent.subRows.length).toBe(7);

    // Depth 0: input, Depth 1: chained transform, Depth 2: 5 fanned-out outputs
    expect(parent.subRows[0].depth).toBe(0);
    expect(parent.subRows[0].nodeLabel).toBe("MLLP In");
    expect(parent.subRows[1].depth).toBe(1);
    expect(parent.subRows[1].arrowLabel).toBe("MLLP In → Transform HL7");
    expect(parent.subRows[2].depth).toBe(2);
    expect(parent.subRows[2].arrowLabel).toBe("Transform HL7 → Out 1");
    expect(parent.subRows[6].branchGlyph).toBe("└─");
    expect(parent.connectorSummary).toBe("MLLP In (+6 steps)");
  });

  it("supports column reordering, width clamping, metadata add/remove, sorting, and per-flow localStorage", () => {
    let prefs = defaultTablePrefs();
    expect(prefs.order).toEqual(["message_id", "ts_ns", "connector", "message_type", "status"]);
    expect(clampColumnWidth(10)).toBe(60);
    expect(clampColumnWidth(999)).toBe(600);

    prefs = addMetadataColumn(prefs, "patient_id");
    expect(prefs.metadataColumns).toEqual(["patient_id"]);
    expect(prefs.order).toContain("meta:patient_id");

    prefs.order = reorderColumn(prefs.order, "meta:patient_id", "message_id");
    expect(prefs.order[0]).toBe("meta:patient_id");

    prefs.order = moveColumnBy(prefs.order, "meta:patient_id", 1);
    expect(prefs.order[1]).toBe("meta:patient_id");

    prefs.widths["meta:patient_id"] = 240;
    prefs.pageSize = 50;
    saveFlowTablePrefs("flow-a", prefs);

    const loadedA = loadFlowTablePrefs("flow-a");
    expect(loadedA.metadataColumns).toEqual(["patient_id"]);
    expect(loadedA.order[1]).toBe("meta:patient_id");
    expect(loadedA.widths["meta:patient_id"]).toBe(240);
    expect(loadedA.pageSize).toBe(50);

    // Separate flow gets independent defaults
    const loadedB = loadFlowTablePrefs("flow-b");
    expect(loadedB.metadataColumns).toEqual([]);
    expect(loadedB.pageSize).toBe(25);

    const cols = buildAllColumns(loadedA);
    expect(cols.some((c) => c.id === "meta:patient_id" && c.isMetadata)).toBe(true);

    const removed = removeMetadataColumn(loadedA, "patient_id");
    expect(removed.metadataColumns).toEqual([]);
    expect(removed.order).not.toContain("meta:patient_id");

    const reset = resetFlowTablePrefs("flow-a");
    expect(reset.metadataColumns).toEqual([]);
    expect(loadFlowTablePrefs("flow-a").order[0]).toBe("message_id");

    // Sorting checks
    const sorted = sortGroupedRows(
      [
        { messageId: 2, tsNs: 200, messageType: "ORU^R01", status: "SENT", sourceNodeId: "a", sourceLabel: "a", connectorSummary: "a", metadata: { patient_id: "P10" }, subRows: [] },
        { messageId: 1, tsNs: 100, messageType: "ADT^A01", status: "ERROR", sourceNodeId: "b", sourceLabel: "b", connectorSummary: "b", metadata: { patient_id: "P2" }, subRows: [] },
      ],
      "meta:patient_id",
      "asc",
    );
    expect(sorted.map((r) => r.metadata.patient_id)).toEqual(["P2", "P10"]);
  });

  it("computes hop duration, attempts, error/ACK codes, and diffs sub-row metadata against parent", () => {
    const baseTs = 1735387200000000000;
    const rows: SearchResultRow[] = [
      {
        flow_id: "f1", message_id: 20, node_seq: 0, node_id: "in_mllp", node_kind: "input", node_name: "MLLP In",
        ts_ns: baseTs, completed_ts_ns: baseTs + 12_000_000, status: "TRANSFORMED", message_type: "ADT^A01",
        source: "live", metadata: { patient_id: "MRN-1", route_tag: "orig" },
      },
      {
        flow_id: "f1", message_id: 20, node_seq: 1, node_id: "xform", node_kind: "internal", node_name: "Transform HL7",
        ts_ns: baseTs, completed_ts_ns: baseTs + 20_000_000, status: "TRANSFORMED",
        source: "live", metadata: { patient_id: "MRN-1", route_tag: "enriched" },
      },
      {
        flow_id: "f1", message_id: 20, node_seq: 2, node_id: "out1", node_kind: "output", node_name: "Out 1",
        ts_ns: baseTs, completed_ts_ns: baseTs + 65_000_000, status: "ERROR", send_attempts: 3,
        error_text: "NACK (AE): rejected", source: "live", metadata: { patient_id: "MRN-1" },
      },
    ];
    const [parent] = groupSearchRowsByMessage(rows, sampleFlow);
    expect(parent.subRows.length).toBe(3);
    expect(parent.subRows[0].durationMs).toBeCloseTo(12, 2);
    expect(parent.subRows[1].durationMs).toBeCloseTo(8, 2);
    expect(parent.subRows[2].durationMs).toBeCloseTo(45, 2);
    expect(parent.subRows[2].attempts).toBe(3);
    expect(parent.subRows[2].ackCode).toBe("AE");
    expect(formatHopDurationMs(parent.subRows[2].durationMs)).toBe("45 ms");
    expect(formatHopDurationMs(0.3)).toBe("<1 ms");
    expect(formatHopDurationMs(1420)).toBe("1.42 s");

    expect(extractAckCodeFromText("MSA|AA|MSG1|ok")).toBe("AA");
    expect(extractAckCodeFromNode({ maps: { response: { http_status: 201 } } })).toBe("HTTP 201");
    expect(extractAckCodeFromNode({ content: { RESPONSE: "MSH|...|ACK\rMSA|AR|1|bad" } })).toBe("AR");

    // Unchanged patient_id on sub-row returns modified=false; modified route_tag returns modified=true.
    expect(getSubRowModifiedMetadata(parent.subRows[0], parent, "patient_id")).toEqual({ value: "", modified: false });
    expect(getSubRowModifiedMetadata(parent.subRows[0], parent, "route_tag")).toEqual({ value: "orig", modified: true });
    expect(getSubRowModifiedMetadata(parent.subRows[1], parent, "route_tag")).toEqual({ value: "", modified: false });
  });
});
