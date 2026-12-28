// SPDX-License-Identifier: MPL-2.0

import { afterEach, describe, expect, it } from "vitest";
import type { Definition } from "../api/generated.js";
import "./jc-button.js";
import "./jc-flow-canvas.js";
import "./jc-select.js";
import type { JcFlowCanvas } from "./jc-flow-canvas.js";

function sampleDef(): Definition {
  return {
    storage: { preset: "production" },
    nodes: [
      { id: "src-1", name: "Source One", kind: "input", type: "mllp", enabled: true },
      { id: "src-2", name: "Source Two", kind: "input", type: "file", enabled: true },
      { id: "dst-1", name: "Dest One", kind: "output", type: "file", enabled: true },
    ],
    edges: [],
  };
}

function makePointerEvent(type: string, init: PointerEventInit = {}): Event {
  if (typeof PointerEvent === "function") {
    return new PointerEvent(type, { bubbles: true, cancelable: true, button: 0, ...init });
  }
  const ev = new MouseEvent(type, { bubbles: true, cancelable: true, button: 0, ...init });
  Object.defineProperty(ev, "pointerId", { value: init.pointerId ?? 1 });
  return ev;
}

function makeDragEvent(type: string, data: Record<string, string>, clientX: number, clientY: number): Event {
  const store = new Map(Object.entries(data));
  const dataTransfer = {
    dropEffect: "none",
    effectAllowed: "all",
    getData: (mime: string) => store.get(mime) ?? "",
    setData: (mime: string, val: string) => {
      store.set(mime, val);
    },
  };
  const ev = new Event(type, { bubbles: true, cancelable: true });
  Object.defineProperty(ev, "clientX", { value: clientX });
  Object.defineProperty(ev, "clientY", { value: clientY });
  Object.defineProperty(ev, "dataTransfer", { value: dataTransfer });
  Object.defineProperty(ev, "altKey", { value: false });
  return ev;
}

async function mountCanvas(def = sampleDef()): Promise<JcFlowCanvas> {
  const el = document.createElement("jc-flow-canvas") as JcFlowCanvas;
  el.definition = def;
  el.positions = {
    "src-1": { x: 40, y: 40 },
    "src-2": { x: 40, y: 180 },
    "dst-1": { x: 320, y: 40 },
  };
  document.body.appendChild(el);
  await el.updateComplete;
  const svg = el.shadowRoot!.querySelector("svg.dag")!;
  svg.getBoundingClientRect = () => ({
    left: 0,
    top: 0,
    right: 800,
    bottom: 600,
    width: 800,
    height: 600,
    x: 0,
    y: 0,
    toJSON: () => ({}),
  });
  return el;
}

afterEach(() => {
  document.body.replaceChildren();
});

describe("jc-flow-canvas", () => {
  it("toggles grid class and button label", async () => {
    const el = await mountCanvas();
    const wrap = el.shadowRoot!.querySelector(".canvas-wrap")!;
    expect(wrap.classList.contains("show-grid")).toBe(true);

    const gridBtn = Array.from(el.shadowRoot!.querySelectorAll("jc-button")).find((b) =>
      b.textContent?.includes("Grid:"),
    )! as HTMLElement;
    expect(gridBtn.textContent?.trim()).toBe("Grid: ON");

    gridBtn.click();
    await el.updateComplete;
    expect(wrap.classList.contains("show-grid")).toBe(false);
    expect(gridBtn.textContent?.trim()).toBe("Grid: OFF");

    gridBtn.click();
    await el.updateComplete;
    expect(wrap.classList.contains("show-grid")).toBe(true);
    expect(gridBtn.textContent?.trim()).toBe("Grid: ON");
  });

  it("handles connector dragover, dragleave, and drop with grid snapping", async () => {
    const el = await mountCanvas();
    const wrap = el.shadowRoot!.querySelector(".canvas-wrap")!;
    const drops: Array<{ type: string; kind?: string; x: number; y: number }> = [];
    el.addEventListener("jc-connector-drop", (e) => {
      drops.push((e as CustomEvent).detail);
    });

    wrap.dispatchEvent(makeDragEvent("dragover", {}, 300, 200));
    await el.updateComplete;
    expect(wrap.classList.contains("drop-active")).toBe(true);

    wrap.dispatchEvent(makeDragEvent("dragleave", {}, 0, 0));
    await el.updateComplete;
    expect(wrap.classList.contains("drop-active")).toBe(false);

    wrap.dispatchEvent(
      makeDragEvent(
        "drop",
        { "application/x-jc-connector": JSON.stringify({ type: "script", kind: "internal" }) },
        304,
        204,
      ),
    );
    await el.updateComplete;
    expect(wrap.classList.contains("drop-active")).toBe(false);
    expect(drops).toHaveLength(1);
    expect(drops[0]).toEqual({ type: "script", kind: "internal", x: 210, y: 170 });

    // Disable grid snapping and drop using text/plain fallback.
    el.snapGrid = false;
    await el.updateComplete;
    wrap.dispatchEvent(makeDragEvent("drop", { "text/plain": "http" }, 304, 204));
    await el.updateComplete;
    expect(drops).toHaveLength(2);
    expect(drops[1]).toEqual({ type: "http", kind: undefined, x: 206, y: 166 });
  });

  it("connects via output port click -> hover flashing preview -> click destination", async () => {
    const el = await mountCanvas();
    const edges: Array<{ from: string; to: string }> = [];
    el.addEventListener("jc-edge-create", (e) => edges.push((e as CustomEvent).detail));

    const wrap = el.shadowRoot!.querySelector(".canvas-wrap")!;
    const outPorts = el.shadowRoot!.querySelectorAll("g.port-out-group");
    expect(outPorts).toHaveLength(2);

    // Click + release on source-1 output port enters click-to-connect mode.
    outPorts[0]!.dispatchEvent(makePointerEvent("pointerdown", { clientX: 236, clientY: 78 }));
    wrap.dispatchEvent(makePointerEvent("pointerup", { clientX: 236, clientY: 78 }));
    await el.updateComplete;
    expect(el.connectFrom).toBe("src-1");
    expect(wrap.classList.contains("connecting")).toBe(true);
    expect(el.shadowRoot!.querySelector("path.edge-preview")).not.toBeNull();

    // Moving over empty space shows dashed preview arrow.
    wrap.dispatchEvent(makePointerEvent("pointermove", { clientX: 280, clientY: 120 }));
    await el.updateComplete;
    let preview = el.shadowRoot!.querySelector("path.edge-preview")!;
    expect(preview.classList.contains("ready")).toBe(false);
    expect(preview.classList.contains("invalid")).toBe(false);

    // Hovering valid destination highlights node and flashes ready preview arrow.
    wrap.dispatchEvent(makePointerEvent("pointermove", { clientX: 350, clientY: 78 }));
    await el.updateComplete;
    preview = el.shadowRoot!.querySelector("path.edge-preview")!;
    expect(preview.classList.contains("ready")).toBe(true);
    const dstNode = el.shadowRoot!.querySelector('g.node-group[aria-label="Dest One (output file)"]')!;
    expect(dstNode.classList.contains("connect-target-hover")).toBe(true);

    // Click destination confirms connection.
    dstNode.dispatchEvent(makePointerEvent("pointerdown", { clientX: 350, clientY: 78 }));
    await el.updateComplete;
    expect(edges).toEqual([{ from: "src-1", to: "dst-1" }]);
    expect(el.connectFrom).toBe("");
    expect(el.shadowRoot!.querySelector("path.edge-preview")).toBeNull();
  });

  it("connects via drag-and-release from output port onto valid destination", async () => {
    const el = await mountCanvas();
    const edges: Array<{ from: string; to: string }> = [];
    el.addEventListener("jc-edge-create", (e) => edges.push((e as CustomEvent).detail));

    const wrap = el.shadowRoot!.querySelector(".canvas-wrap")!;
    const srcOut = el.shadowRoot!.querySelectorAll("g.port-out-group")[0]!;
    srcOut.dispatchEvent(makePointerEvent("pointerdown", { clientX: 236, clientY: 78 }));
    wrap.dispatchEvent(makePointerEvent("pointermove", { clientX: 340, clientY: 78 }));
    await el.updateComplete;
    expect(el.shadowRoot!.querySelector("path.edge-preview.ready")).not.toBeNull();

    wrap.dispatchEvent(makePointerEvent("pointerup", { clientX: 340, clientY: 78 }));
    await el.updateComplete;
    expect(edges).toEqual([{ from: "src-1", to: "dst-1" }]);
    expect(el.connectFrom).toBe("");
  });

  it("marks invalid destination preview and cancels on Escape or background click", async () => {
    const el = await mountCanvas();
    const wrap = el.shadowRoot!.querySelector(".canvas-wrap")!;
    const srcOut = el.shadowRoot!.querySelectorAll("g.port-out-group")[0]!;

    // Start connect from src-1, hover src-2 (input node => invalid).
    srcOut.dispatchEvent(makePointerEvent("pointerdown", { clientX: 236, clientY: 78 }));
    wrap.dispatchEvent(makePointerEvent("pointermove", { clientX: 100, clientY: 210 }));
    await el.updateComplete;
    const preview = el.shadowRoot!.querySelector("path.edge-preview")!;
    expect(preview.classList.contains("invalid")).toBe(true);
    expect(preview.classList.contains("ready")).toBe(false);

    // Escape cancels connect mode.
    wrap.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    await el.updateComplete;
    expect(el.connectFrom).toBe("");
    expect(el.shadowRoot!.querySelector("path.edge-preview")).toBeNull();

    // Start again, release on empty space, then click empty canvas to cancel.
    srcOut.dispatchEvent(makePointerEvent("pointerdown", { clientX: 236, clientY: 78 }));
    wrap.dispatchEvent(makePointerEvent("pointerup", { clientX: 236, clientY: 78 }));
    await el.updateComplete;
    expect(el.connectFrom).toBe("src-1");

    wrap.dispatchEvent(makePointerEvent("pointerdown", { clientX: 600, clientY: 300 }));
    await el.updateComplete;
    expect(el.connectFrom).toBe("");
    expect(el.shadowRoot!.querySelector("path.edge-preview")).toBeNull();
  });

  it("emits jc-node-edit on node double-click but ignores output port double-click", async () => {
    const el = await mountCanvas();
    const edits: string[] = [];
    el.addEventListener("jc-node-edit", (e) => edits.push((e as CustomEvent<{ nodeId: string }>).detail.nodeId));

    const srcOut = el.shadowRoot!.querySelectorAll("g.port-out-group")[0]!;
    srcOut.dispatchEvent(new MouseEvent("dblclick", { bubbles: true, cancelable: true }));
    await el.updateComplete;
    expect(edits).toEqual([]);

    const srcNode = el.shadowRoot!.querySelector('g.node-group[aria-label="Source One (input mllp)"]')!;
    srcNode.dispatchEvent(new MouseEvent("dblclick", { bubbles: true, cancelable: true }));
    await el.updateComplete;
    expect(edits).toEqual(["src-1"]);
  });

  it("renders per-edge filter/transformer badges, output node response badge, and emits jc-edge-edit on double-click", async () => {
    const def: Definition = {
      storage: { preset: "production" },
      nodes: [
        { id: "src-1", name: "Source One", kind: "input", type: "mllp", enabled: true },
        { id: "src-2", name: "Source Two", kind: "input", type: "file", enabled: true },
        {
          id: "mid-1",
          name: "Stage",
          kind: "internal",
          type: "script",
          enabled: true,
          response_transformer: { language: "lua", script: "function transform_response(resp, ctx) return 'SENT' end" },
        },
        {
          id: "dst-plain",
          name: "Plain Dest",
          kind: "output",
          type: "file",
          enabled: true,
        },
        {
          id: "dst-resp",
          name: "Response Dest",
          kind: "output",
          type: "file",
          enabled: true,
          response_transformer: { language: "lua", script: "function transform_response(resp, ctx) return 'SENT' end" },
        },
      ],
      edges: [
        {
          from: "src-1",
          to: "mid-1",
          filter: { language: "lua", script: "function filter(msg, ctx) return true end" },
          transformer: { language: "lua", script: "function transform(msg, ctx) return msg end" },
        },
        {
          from: "src-2",
          to: "mid-1",
          filter: { language: "lua", script: "function filter(msg, ctx) return false end" },
        },
        { from: "mid-1", to: "dst-plain" },
        {
          from: "mid-1",
          to: "dst-resp",
          transformer: { language: "lua", script: "function transform(msg, ctx) return msg end" },
        },
      ],
    };
    const el = await mountCanvas(def);
    const edgeEdits: Array<{ from: string; to: string }> = [];
    el.addEventListener("jc-edge-edit", (e) => edgeEdits.push((e as CustomEvent).detail));

    const groups = el.shadowRoot!.querySelectorAll("g.edge-group");
    expect(groups).toHaveLength(4);

    // src-1 -> mid-1: both edge icons, human-readable title
    const firstEdgeTitle = groups[0]!.querySelector("path.edge title")!.textContent ?? "";
    expect(firstEdgeTitle).toContain("Source One → Stage");
    expect(firstEdgeTitle).not.toContain("src-1");
    expect(firstEdgeTitle).not.toContain("mid-1");
    const badgeBoth = groups[0]!.querySelector("g.edge-badge-group");
    expect(badgeBoth).not.toBeNull();
    expect(badgeBoth!.querySelector(".edge-icon-filter")).not.toBeNull();
    expect(badgeBoth!.querySelector(".edge-icon-transformer")).not.toBeNull();

    // src-2 -> mid-1 (fan-in to same node): filter icon only
    const badgeFanInFilter = groups[1]!.querySelector("g.edge-badge-group");
    expect(badgeFanInFilter).not.toBeNull();
    expect(badgeFanInFilter!.querySelector(".edge-icon-filter")).not.toBeNull();
    expect(badgeFanInFilter!.querySelector(".edge-icon-transformer")).toBeNull();

    // mid-1 -> dst-plain: no badge
    expect(groups[2]!.querySelector("g.edge-badge-group")).toBeNull();

    // mid-1 -> dst-resp: transformer icon only on edge (no response icon on arrow)
    const badgeTx = groups[3]!.querySelector("g.edge-badge-group");
    expect(badgeTx).not.toBeNull();
    expect(badgeTx!.querySelector(".edge-icon-filter")).toBeNull();
    expect(badgeTx!.querySelector(".edge-icon-transformer")).not.toBeNull();

    // Response transformer badge renders ONLY on output node card
    const midNode = el.shadowRoot!.querySelector('g.node-group[aria-label="Stage (internal script)"]')!;
    expect(midNode.querySelector(".node-resp-badge")).toBeNull();
    const plainNode = el.shadowRoot!.querySelector('g.node-group[aria-label="Plain Dest (output file)"]')!;
    expect(plainNode.querySelector(".node-resp-badge")).toBeNull();
    const respNode = el.shadowRoot!.querySelector('g.node-group[aria-label="Response Dest (output file)"]')!;
    expect(respNode.querySelector(".node-resp-badge")).not.toBeNull();

    // Double-clicking badge and hit path emit jc-edge-edit.
    badgeBoth!.dispatchEvent(new MouseEvent("dblclick", { bubbles: true, cancelable: true }));
    groups[2]!.querySelector("path.edge-hit")!.dispatchEvent(
      new MouseEvent("dblclick", { bubbles: true, cancelable: true }),
    );
    await el.updateComplete;
    expect(edgeEdits).toEqual([
      { from: "src-1", to: "mid-1" },
      { from: "mid-1", to: "dst-plain" },
    ]);
  });

  it("resets livePositions when parent supplies updated positions (e.g. discard)", async () => {
    const el = await mountCanvas();
    const wrap = el.shadowRoot!.querySelector(".canvas-wrap")!;
    el.selectedNodeId = "src-1";
    await el.updateComplete;

    const srcNode = () => el.shadowRoot!.querySelector('g.node-group[aria-label="Source One (input mllp)"]')!;
    expect(srcNode().getAttribute("transform")).toBe("translate(40, 40)");

    wrap.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
    el.requestUpdate();
    await el.updateComplete;
    expect(srcNode().getAttribute("transform")).toBe("translate(50, 40)");

    el.positions = {
      "src-1": { x: 40, y: 40 },
      "src-2": { x: 40, y: 180 },
      "dst-1": { x: 320, y: 40 },
    };
    await el.updateComplete;
    expect(srcNode().getAttribute("transform")).toBe("translate(40, 40)");
  });

  it("renders ON/DISABLED badges and dims edges attached to disabled connectors", async () => {
    const def: Definition = {
      storage: { preset: "production" },
      nodes: [
        { id: "src-on", name: "Active Listener", kind: "input", type: "mllp", enabled: true },
        { id: "dst-off", name: "Paused Sender", kind: "output", type: "mllp", enabled: false },
      ],
      edges: [{ from: "src-on", to: "dst-off" }],
    };
    const el = await mountCanvas(def);
    el.liveOverlay = true;
    await el.updateComplete;

    const onNode = el.shadowRoot!.querySelector('g.node-group[aria-label="Active Listener (input mllp)"]')!;
    expect(onNode).not.toBeNull();
    expect(onNode.classList.contains("disabled")).toBe(false);
    expect(onNode.querySelector(".node-state-badge.enabled .state-txt")?.textContent?.trim()).toBe("ON");

    const offNode = el.shadowRoot!.querySelector('g.node-group[aria-label="Paused Sender (output mllp, disabled)"]')!;
    expect(offNode).not.toBeNull();
    expect(offNode.classList.contains("disabled")).toBe(true);
    expect(offNode.querySelector(".node-state-badge.disabled .state-txt")?.textContent?.trim()).toBe("DISABLED");
    expect(offNode.querySelector("circle.status-dot")).toBeNull();

    const edge = el.shadowRoot!.querySelector("path.edge")!;
    expect(edge.classList.contains("disabled")).toBe(true);
    expect(el.shadowRoot!.querySelector("path.edge-hit title")?.textContent).toContain(
      "inactive — connector disabled",
    );
  });

  it("shows active count badges and tooltip counts for multi-step edge filters and transformers", async () => {
    const def: Definition = {
      storage: { preset: "production" },
      nodes: [
        { id: "src-1", name: "Listener", kind: "input", type: "mllp", enabled: true },
        { id: "dst-1", name: "Sender", kind: "output", type: "mllp", enabled: true },
      ],
      edges: [
        {
          from: "src-1",
          to: "dst-1",
          filters: [
            { id: "f1", script: "function filter(msg, ctx) return true end" },
            { id: "f2", enabled: false, script: "function filter(msg, ctx) return false end" },
            { id: "f3", operator: "OR", script: "function filter(msg, ctx) return true end" },
          ],
          transformers: [
            { id: "t1", script: "function transform(msg, ctx) return msg end" },
            { id: "t2", script: "function transform(msg, ctx) return msg end" },
          ],
        },
      ],
    };
    const el = await mountCanvas(def);
    const title = el.shadowRoot!.querySelector("path.edge title")?.textContent ?? "";
    expect(title).toContain("2 Filters & 2 Transformers");
    const counts = Array.from(el.shadowRoot!.querySelectorAll("text.edge-count-txt")).map((n) => n.textContent?.trim());
    expect(counts).toEqual(["×2", "×2"]);
  });
});
