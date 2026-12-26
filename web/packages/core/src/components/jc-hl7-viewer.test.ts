// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import "./index.js";
import "./jc-hl7-viewer.js";
import type { JcHl7Viewer } from "./jc-hl7-viewer.js";

const SAMPLE_HL7 = [
  "MSH|^~\\&|HIS|FAC|JC|LAB|20261213090000||ADT^A01^ADT_A01|MSG001|P|2.5.1",
  "PID|1||MRN100^^^HOSP~MRN200^^^NAT||Doe^Jane^Q||19850505|F",
  "OBX|1|NM|8480-6^Systolic||120|mmHg",
].join("\r");

describe("jc-hl7-viewer", () => {
  it("renders empty state when raw HL7 payload is empty", async () => {
    const el = document.createElement("jc-hl7-viewer") as JcHl7Viewer;
    el.raw = "";
    document.body.appendChild(el);
    await el.updateComplete;

    expect(el.shadowRoot!.querySelector("jc-empty-state")).not.toBeNull();
    expect(el.shadowRoot!.querySelector('[role="tree"]')).toBeNull();
  });

  it("renders segment tree, expands/collapses nodes, filters, and emits jc-hl7-path-select", async () => {
    const el = document.createElement("jc-hl7-viewer") as JcHl7Viewer;
    el.raw = SAMPLE_HL7;
    document.body.appendChild(el);
    await el.updateComplete;

    const segItems = () => Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>("li.seg-item"));
    expect(segItems().length).toBe(3);
    // Default expandedKeys has seg-0 and seg-1
    expect(segItems()[0].getAttribute("aria-expanded")).toBe("true");
    expect(segItems()[1].getAttribute("aria-expanded")).toBe("true");
    expect(segItems()[2].getAttribute("aria-expanded")).toBe("false");

    // Toggle seg-2 open
    const obxToggle = segItems()[2].querySelector("button.toggle-btn") as HTMLButtonElement;
    obxToggle.click();
    await el.updateComplete;
    expect(segItems()[2].getAttribute("aria-expanded")).toBe("true");

    // Expand All reveals composite/repetition children
    const buttons = Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>("jc-button"));
    const expandAllBtn = buttons.find((b) => b.textContent?.includes("Expand All"))!;
    const collapseAllBtn = buttons.find((b) => b.textContent?.includes("Collapse All"))!;
    expandAllBtn.click();
    await el.updateComplete;
    const allPathBtns = Array.from(el.shadowRoot!.querySelectorAll<HTMLButtonElement>("button.path-btn"));
    expect(allPathBtns.some((b) => b.textContent?.trim() === "PID.3[2].1")).toBe(true);

    // Click a path button -> emits jc-hl7-path-select and updates live badge
    let selected: { path: string; value: string; fieldName: string } | null = null;
    el.addEventListener("jc-hl7-path-select", (e) => {
      selected = (e as CustomEvent<{ path: string; value: string; fieldName: string }>).detail;
    });
    const pid3Btn = allPathBtns.find((b) => b.textContent?.trim() === "PID.3[2].1")!;
    pid3Btn.click();
    await el.updateComplete;

    expect(selected).not.toBeNull();
    expect(selected!.path).toBe("PID.3[2].1");
    expect(selected!.value).toBe("MRN200");
    expect(el.shadowRoot!.querySelector("jc-badge")?.textContent).toContain("PID.3[2].1");

    // Collapse All hides all segment field lists
    collapseAllBtn.click();
    await el.updateComplete;
    expect(segItems().every((s) => s.getAttribute("aria-expanded") === "false")).toBe(true);

    // Filter narrows to matching segments and auto-expands them
    const filterInput = el.shadowRoot!.querySelector("jc-input")!;
    filterInput.dispatchEvent(new CustomEvent("jc-input", { detail: { value: "OBX" }, bubbles: true, composed: true }));
    await el.updateComplete;
    expect(segItems().length).toBe(1);
    expect(segItems()[0].textContent).toContain("OBX[1]");
    expect(segItems()[0].getAttribute("aria-expanded")).toBe("true");
  });
});
