// SPDX-License-Identifier: MPL-2.0

import { afterEach, describe, expect, it } from "vitest";
import type { Flow } from "../api/generated.js";
import "./jc-workspace-canvas.js";
import {
  computeWorkspaceAutoLayout,
  filterFlowsForWorkspace,
  flowHasReader,
  flowHasWriter,
  type JcWorkspaceCanvas,
} from "./jc-workspace-canvas.js";

function makeFlow(id: string, name: string, extraNodes: NonNullable<Flow["spec"]["nodes"]> = []): Flow {
  return {
    id,
    name,
    enabled: true,
    revision: 1,
    ui_revision: 1,
    definition_hash: id,
    created_at: "",
    updated_at: "",
    spec: {
      storage: { preset: "development" },
      nodes: [
        { id: "in1", kind: "input", type: "mllp", properties: { host: "127.0.0.1", port: 2575 } },
        ...extraNodes,
      ],
      edges: [],
    },
  };
}

afterEach(() => {
  document.body.replaceChildren();
});

describe("filterFlowsForWorkspace", () => {
  const all = [makeFlow("f1", "One"), makeFlow("f2", "Two"), makeFlow("f3", "Three")];

  it("returns all flows for 'all' or legacy workspaces without flow_ids", () => {
    expect(filterFlowsForWorkspace(all, { id: "all", layout: { flow_ids: ["f1"] } }).map((f) => f.id)).toEqual(["f1", "f2", "f3"]);
    expect(filterFlowsForWorkspace(all, { id: "ws1", layout: { nodes: {} } }).map((f) => f.id)).toEqual(["f1", "f2", "f3"]);
    expect(filterFlowsForWorkspace(all, null).map((f) => f.id)).toEqual(["f1", "f2", "f3"]);
  });

  it("filters to explicit flow_ids including empty list", () => {
    expect(filterFlowsForWorkspace(all, { id: "ws1", layout: { flow_ids: ["f2", "f3"] } }).map((f) => f.id)).toEqual(["f2", "f3"]);
    expect(filterFlowsForWorkspace(all, { id: "ws2", layout: { flow_ids: [] } })).toEqual([]);
  });
});

describe("jc-workspace-canvas", () => {
  it("omits Outline Table and toggles External Systems overlay", async () => {
    const el = document.createElement("jc-workspace-canvas") as JcWorkspaceCanvas;
    el.flows = [makeFlow("f1", "ADT In"), makeFlow("f2", "Lab Out")];
    document.body.appendChild(el);
    await el.updateComplete;

    expect(el.shadowRoot!.textContent).not.toContain("Outline Table");
    expect(el.shadowRoot!.textContent).not.toContain("Link Selected Flow");
    expect(el.shadowRoot!.querySelectorAll("rect.sys-card").length).toBe(0);

    const sysBtn = Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("External Systems"),
    )!;
    sysBtn.click();
    await el.updateComplete;
    expect(el.shadowRoot!.querySelectorAll("rect.sys-card").length).toBe(2);
    expect(sysBtn.textContent).toContain("Hide External Systems");
  });

  it("opens flow on dblclick without capturing pointer on plain click", async () => {
    const el = document.createElement("jc-workspace-canvas") as JcWorkspaceCanvas;
    el.flows = [makeFlow("f1", "ADT In", [{ id: "fw1", kind: "output", type: "flow-writer", properties: {} }])];
    el.positions = { f1: { x: 40, y: 40 } };
    document.body.appendChild(el);
    await el.updateComplete;

    const svgEl = el.shadowRoot!.querySelector("svg.ws-svg") as SVGSVGElement & { setPointerCapture?: (id: number) => void };
    let captureCalls = 0;
    svgEl.setPointerCapture = () => {
      captureCalls++;
    };

    const opened: string[] = [];
    el.addEventListener("jc-workspace-flow-open", (e) => {
      opened.push((e as CustomEvent<{ flowId: string }>).detail.flowId);
    });

    const node = el.shadowRoot!.querySelector('g.flow-node[data-flow-id="f1"]')!;
    const outPort = el.shadowRoot!.querySelector('g.flow-node[data-flow-id="f1"] g.port-out-group')!;

    node.dispatchEvent(new PointerEvent("pointerdown", { clientX: 50, clientY: 50, button: 0, pointerId: 1, bubbles: true }));
    svgEl.dispatchEvent(new PointerEvent("pointerup", { clientX: 50, clientY: 50, pointerId: 1, bubbles: true }));
    expect(captureCalls).toBe(0);

    outPort.dispatchEvent(new MouseEvent("dblclick", { bubbles: true }));
    expect(opened).toEqual([]);

    node.dispatchEvent(new MouseEvent("dblclick", { bubbles: true }));
    expect(opened).toEqual(["f1"]);
  });

  it("emits jc-workspace-flow-move when dragging a flow card", async () => {
    const el = document.createElement("jc-workspace-canvas") as JcWorkspaceCanvas;
    el.flows = [makeFlow("f1", "ADT In")];
    el.positions = { f1: { x: 40, y: 40 } };
    document.body.appendChild(el);
    await el.updateComplete;

    let movedDetail: { flowId: string; x: number; y: number } | null = null;
    el.addEventListener("jc-workspace-flow-move", (e) => {
      movedDetail = (e as CustomEvent<{ flowId: string; x: number; y: number }>).detail;
    });

    const node = el.shadowRoot!.querySelector('g.flow-node[data-flow-id="f1"]')!;
    const svgEl = el.shadowRoot!.querySelector("svg.ws-svg")!;
    node.dispatchEvent(new PointerEvent("pointerdown", { clientX: 50, clientY: 50, button: 0, pointerId: 1, bubbles: true }));
    svgEl.dispatchEvent(new PointerEvent("pointermove", { clientX: 112, clientY: 94, pointerId: 1, bubbles: true }));
    svgEl.dispatchEvent(new PointerEvent("pointerup", { clientX: 112, clientY: 94, pointerId: 1, bubbles: true }));
    await el.updateComplete;

    expect(movedDetail).toEqual({ flowId: "f1", x: 100, y: 80 });
  });

  it("connects two flows via output port with flashing hover preview and cancels with Escape", async () => {
    const el = document.createElement("jc-workspace-canvas") as JcWorkspaceCanvas;
    el.flows = [
      makeFlow("f1", "ADT In", [{ id: "fw1", kind: "output", type: "flow-writer", properties: {} }]),
      makeFlow("f2", "Lab Out", [{ id: "fr1", kind: "input", type: "flow-reader", properties: {} }]),
    ];
    el.positions = { f1: { x: 40, y: 40 }, f2: { x: 340, y: 40 } };
    document.body.appendChild(el);
    await el.updateComplete;

    let createdLink: { from: string; to: string } | null = null;
    el.addEventListener("jc-workspace-link-create", (e) => {
      createdLink = (e as CustomEvent<{ from: string; to: string }>).detail;
    });

    const srcPort = el.shadowRoot!.querySelector('g.flow-node[data-flow-id="f1"] g.port-out-group')!;
    const targetNode = el.shadowRoot!.querySelector('g.flow-node[data-flow-id="f2"]')!;

    // Start connecting, hover target -> flashing preview, press Escape -> cancel
    srcPort.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    await el.updateComplete;
    targetNode.dispatchEvent(new PointerEvent("pointerenter", { bubbles: true }));
    await el.updateComplete;
    expect(el.shadowRoot!.querySelector("path.link-preview.flashing")).toBeTruthy();
    expect(targetNode.classList.contains("connect-target")).toBe(true);

    const wrap = el.shadowRoot!.querySelector(".map-wrap")!;
    wrap.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    await el.updateComplete;
    expect(el.shadowRoot!.querySelector("path.link-preview")).toBeNull();

    // Start connecting again and click target -> emits jc-workspace-link-create
    srcPort.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    await el.updateComplete;
    targetNode.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    await el.updateComplete;
    expect(createdLink).toEqual({ from: "f1", to: "f2" });
  });

  it("restricts ports and arrows strictly to flow-writer -> flow-reader connectors", async () => {
    const fWriter = makeFlow("f1", "ADT In", [{ id: "fw1", kind: "output", type: "flow-writer", properties: {} }]);
    const fNoReader = makeFlow("f2", "No Reader");
    const fReader = makeFlow("f3", "Lab Out", [{ id: "fr1", kind: "input", type: "flow-reader", properties: {} }]);

    expect(flowHasWriter(fWriter)).toBe(true);
    expect(flowHasReader(fWriter)).toBe(false);
    expect(flowHasWriter(fNoReader)).toBe(false);
    expect(flowHasReader(fNoReader)).toBe(false);
    expect(flowHasReader(fReader)).toBe(true);

    const el = document.createElement("jc-workspace-canvas") as JcWorkspaceCanvas;
    el.flows = [fWriter, fNoReader, fReader];
    document.body.appendChild(el);
    await el.updateComplete;

    expect(el.shadowRoot!.querySelector('g.flow-node[data-flow-id="f1"] g.port-out-group')).toBeTruthy();
    expect(el.shadowRoot!.querySelector('g.flow-node[data-flow-id="f1"] circle.port-in')).toBeNull();
    expect(el.shadowRoot!.querySelector('g.flow-node[data-flow-id="f2"] g.port-out-group')).toBeNull();
    expect(el.shadowRoot!.querySelector('g.flow-node[data-flow-id="f2"] circle.port-in')).toBeNull();
    expect(el.shadowRoot!.querySelector('g.flow-node[data-flow-id="f3"] circle.port-in')).toBeTruthy();

    let createdLink: { from: string; to: string } | null = null;
    el.addEventListener("jc-workspace-link-create", (e) => {
      createdLink = (e as CustomEvent<{ from: string; to: string }>).detail;
    });

    const srcPort = el.shadowRoot!.querySelector('g.flow-node[data-flow-id="f1"] g.port-out-group')!;
    const invalidNode = el.shadowRoot!.querySelector('g.flow-node[data-flow-id="f2"]')!;

    srcPort.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    await el.updateComplete;
    expect(invalidNode.classList.contains("connect-invalid")).toBe(true);

    invalidNode.dispatchEvent(new PointerEvent("pointerenter", { bubbles: true }));
    await el.updateComplete;
    expect(el.shadowRoot!.querySelector("path.link-preview.flashing")).toBeNull();

    invalidNode.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    await el.updateComplete;
    expect(createdLink).toBeNull();
    expect(el.connectFromFlow).toBe("f1");
  });

  it("resets transient state when workspaceId changes and shows empty state for empty workspace", async () => {
    const el = document.createElement("jc-workspace-canvas") as JcWorkspaceCanvas;
    el.workspaceId = "all";
    el.flows = [
      makeFlow("f1", "ADT In", [{ id: "fw1", kind: "output", type: "flow-writer", properties: {} }]),
      makeFlow("f2", "Lab Out", [{ id: "fr1", kind: "input", type: "flow-reader", properties: {} }]),
    ];
    document.body.appendChild(el);
    await el.updateComplete;

    const srcPort = el.shadowRoot!.querySelector('g.flow-node[data-flow-id="f1"] g.port-out-group')!;
    srcPort.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    await el.updateComplete;
    expect(el.connectFromFlow).toBe("f1");

    el.workspaceId = "ws-empty";
    el.flows = [];
    await el.updateComplete;
    expect(el.connectFromFlow).toBe("");
    expect(el.shadowRoot!.textContent).toContain("No flows in this workspace yet");
  });
});

describe("computeWorkspaceAutoLayout", () => {
  it("arranges standalone flows in a balanced multi-column grid snapped to 20px", () => {
    const flows = [makeFlow("a", "Alpha"), makeFlow("b", "Beta"), makeFlow("c", "Gamma"), makeFlow("d", "Delta")];
    const pos = computeWorkspaceAutoLayout(flows);
    const xs = new Set(Object.values(pos).map((p) => p.x));
    const ys = new Set(Object.values(pos).map((p) => p.y));
    expect(xs.size).toBe(2);
    expect(ys.size).toBe(2);
    for (const p of Object.values(pos)) {
      expect(p.x % 20).toBe(0);
      expect(p.y % 20).toBe(0);
    }
  });

  it("places linked chains left-to-right above standalone flows", () => {
    const f1 = makeFlow("f1", "Source", [
      { id: "fw1", kind: "output", type: "flow-writer", properties: { target_flow_id: "f2" } },
    ]);
    const f2 = makeFlow("f2", "Target", [{ id: "fr1", kind: "input", type: "flow-reader", properties: {} }]);
    const f3 = makeFlow("f3", "Standalone A");
    const f4 = makeFlow("f4", "Standalone B");
    const pos = computeWorkspaceAutoLayout([f1, f2, f3, f4]);
    expect(pos.f1!.x).toBeLessThan(pos.f2!.x);
    expect(pos.f1!.y).toBeLessThan(pos.f3!.y);
    expect(pos.f2!.y).toBeLessThan(pos.f4!.y);
    expect(pos.f3!.x).not.toBe(pos.f4!.x);
  });
});
