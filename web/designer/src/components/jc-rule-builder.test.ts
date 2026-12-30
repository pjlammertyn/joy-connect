// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import "../../../packages/core/src/components/index.js";
import "./jc-rule-builder.js";
import type { JcRuleBuilder } from "./jc-rule-builder.js";

describe("jc-rule-builder", () => {
  it("compiles transformer rules, handles add/update/remove, and emits jc-apply-lua", async () => {
    const el = document.createElement("jc-rule-builder") as JcRuleBuilder;
    el.mode = "transformer";
    el.metadataColumns = ["patient_id"];
    document.body.appendChild(el);
    await el.updateComplete;

    expect(el.shadowRoot!.querySelector(".preview")?.textContent).toContain("function transform(msg, ctx)");

    let applied: { code: string; kind: string } | null = null;
    el.addEventListener("jc-apply-lua", (e) => {
      applied = (e as CustomEvent<{ code: string; kind: string }>).detail;
    });

    const convertBtn = () =>
      Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
        b.textContent?.includes("Convert to Script"),
      )!;
    const addBtn = () =>
      Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
        b.textContent?.includes("Add Rule"),
      )!;

    expect(convertBtn().hasAttribute("disabled")).toBe(false);
    convertBtn().click();
    expect(applied).not.toBeNull();
    expect(applied!.kind).toBe("transformer");
    expect(applied!.code).toContain("function transform(msg, ctx)");

    // Add a rule and switch it to metadata with undeclared column -> error disables Convert
    addBtn().click();
    await el.updateComplete;
    expect(el.transformRules.length).toBe(2);

    const cards = () => Array.from(el.shadowRoot!.querySelectorAll(".rule-card"));
    const actionSelect = cards()[1].querySelector("jc-select")!;
    actionSelect.dispatchEvent(new CustomEvent("jc-change", { detail: { value: "metadata" }, bubbles: true, composed: true }));
    await el.updateComplete;

    const metaKeyInput = Array.from(cards()[1].querySelectorAll("jc-input")).find(
      (i) => (i as unknown as { label: string }).label === "Metadata Column",
    )!;
    metaKeyInput.dispatchEvent(new CustomEvent("jc-input", { detail: { value: "bad_col" }, bubbles: true, composed: true }));
    await el.updateComplete;

    expect(el.shadowRoot!.querySelector('[role="alert"]')?.textContent).toContain("bad_col");
    expect(convertBtn().hasAttribute("disabled")).toBe(true);
    applied = null;
    convertBtn().click();
    expect(applied).toBeNull();

    // Remove the invalid rule -> error clears
    const removeBtn = cards()[1].querySelector<HTMLElement>("jc-button")!;
    removeBtn.click();
    await el.updateComplete;
    expect(el.transformRules.length).toBe(1);
    expect(el.shadowRoot!.querySelector('[role="alert"]')).toBeNull();
    expect(convertBtn().hasAttribute("disabled")).toBe(false);
  });

  it("renders all transformer rule kind fields cleanly", async () => {
    const el = document.createElement("jc-rule-builder") as JcRuleBuilder;
    el.mode = "transformer";
    el.transformRules = [
      { kind: "constant", dstPath: "MSH.4.1", value: "FAC" },
      { kind: "lookup", srcPath: "PID.8", dstPath: "PID.8", table: "sex_map", defaultValue: "U" },
      { kind: "replace", dstPath: "PID.5.1", pattern: "[^A-Z]", replacement: "" },
      { kind: "case_trim", dstPath: "PID.5.1", caseOp: "upper" },
      { kind: "date_reformat", dstPath: "PID.7", toLayout: "2006-01-02" },
      { kind: "delete", dstPath: "NTE" },
    ];
    document.body.appendChild(el);
    await el.updateComplete;

    const preview = el.shadowRoot!.querySelector(".preview")?.textContent ?? "";
    expect(preview).toContain('msg:set("MSH.4.1", "FAC")');
    expect(preview).toContain('lookup.get("sex_map"');
    expect(preview).toContain('msg:delete("NTE")');
  });

  it("supports filter mode combinator switching, rule editing, and jc-apply-lua", async () => {
    const el = document.createElement("jc-rule-builder") as JcRuleBuilder;
    el.mode = "filter";
    document.body.appendChild(el);
    await el.updateComplete;

    let applied: { code: string; kind: string } | null = null;
    el.addEventListener("jc-apply-lua", (e) => {
      applied = (e as CustomEvent<{ code: string; kind: string }>).detail;
    });

    const addBtn = Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("Add Rule"),
    )!;
    addBtn.click();
    await el.updateComplete;
    expect(el.filterRules.length).toBe(2);

    const combSelect = el.shadowRoot!.querySelector(".toolbar jc-select")!;
    combSelect.dispatchEvent(new CustomEvent("jc-change", { detail: { value: "any" }, bubbles: true, composed: true }));
    await el.updateComplete;
    expect(el.combinator).toBe("any");
    expect(el.shadowRoot!.querySelector(".preview")?.textContent).toContain(" or ");

    const secondCard = el.shadowRoot!.querySelectorAll(".rule-card")[1];
    const condSelect = secondCard.querySelector("jc-select")!;
    condSelect.dispatchEvent(new CustomEvent("jc-change", { detail: { value: "matches" }, bubbles: true, composed: true }));
    await el.updateComplete;

    const patternInput = Array.from(secondCard.querySelectorAll("jc-input")).find(
      (i) => (i as unknown as { label: string }).label === "Regex Pattern",
    )!;
    patternInput.dispatchEvent(new CustomEvent("jc-input", { detail: { value: "^A0" }, bubbles: true, composed: true }));
    await el.updateComplete;

    const convertBtn = Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("Convert to Script"),
    )!;
    convertBtn.click();
    expect(applied).not.toBeNull();
    expect(applied!.kind).toBe("filter");
    expect(applied!.code).toContain("^A0");

    // Remove second rule
    secondCard.querySelector<HTMLElement>("jc-button")!.click();
    await el.updateComplete;
    expect(el.filterRules.length).toBe(1);
  });

  it("compiles JavaScript transformer and filter rules when language is js", async () => {
    const el = document.createElement("jc-rule-builder") as JcRuleBuilder;
    el.mode = "transformer";
    el.language = "js";
    document.body.appendChild(el);
    await el.updateComplete;

    expect(el.shadowRoot!.querySelector(".preview")?.textContent).toContain("function transform(msg, ctx) {");
    expect(el.shadowRoot!.querySelector(".preview")?.getAttribute("aria-label")).toBe("Compiled JavaScript preview");

    let applied: { code: string; kind: string; language?: string } | null = null;
    el.addEventListener("jc-apply-lua", (e) => {
      applied = (e as CustomEvent<{ code: string; kind: string; language?: string }>).detail;
    });
    const convertBtn = Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("Convert to Script"),
    )!;
    convertBtn.click();
    expect(applied).not.toBeNull();
    expect(applied!.language).toBe("js");

    el.mode = "filter";
    await el.updateComplete;
    expect(el.shadowRoot!.querySelector(".preview")?.textContent).toContain("function filter(msg, ctx) {");
  });
});
