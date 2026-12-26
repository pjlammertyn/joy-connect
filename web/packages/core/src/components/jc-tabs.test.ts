// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import "./jc-tabs.js";
import type { JcTabs } from "./jc-tabs.js";

describe("jc-tabs", () => {
  const sampleTabs = [
    { id: "overview", label: "Overview" },
    { id: "script", label: "Script" },
    { id: "history", label: "History" },
  ];

  it("selects the first tab by default and switches on click", async () => {
    const el = document.createElement("jc-tabs") as JcTabs;
    el.tabs = sampleTabs;
    el.label = "Flow Sections";
    document.body.appendChild(el);
    await el.updateComplete;

    const buttons = () => Array.from(el.shadowRoot!.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
    expect(buttons().length).toBe(3);
    expect(buttons()[0].getAttribute("aria-selected")).toBe("true");
    expect(buttons()[0].getAttribute("tabindex")).toBe("0");
    expect(buttons()[1].getAttribute("aria-selected")).toBe("false");
    expect(buttons()[1].getAttribute("tabindex")).toBe("-1");

    const changes: string[] = [];
    el.addEventListener("jc-tab-change", (e) => {
      changes.push((e as CustomEvent<{ id: string }>).detail.id);
    });

    buttons()[1].click();
    await el.updateComplete;

    expect(el.activeId).toBe("script");
    expect(changes).toEqual(["script"]);
    expect(buttons()[1].getAttribute("aria-selected")).toBe("true");
    expect(buttons()[0].getAttribute("aria-selected")).toBe("false");
  });

  it("supports ArrowRight, ArrowLeft, Home, End keyboard navigation and ignores other keys", async () => {
    const el = document.createElement("jc-tabs") as JcTabs;
    el.tabs = sampleTabs;
    el.activeId = "history";
    document.body.appendChild(el);
    await el.updateComplete;

    const tablist = el.shadowRoot!.querySelector('[role="tablist"]') as HTMLElement;
    const changes: string[] = [];
    el.addEventListener("jc-tab-change", (e) => {
      changes.push((e as CustomEvent<{ id: string }>).detail.id);
    });

    // ArrowRight wraps from last to first
    tablist.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true, cancelable: true }));
    await el.updateComplete;
    expect(el.activeId).toBe("overview");

    // ArrowLeft wraps from first to last
    tablist.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true, cancelable: true }));
    await el.updateComplete;
    expect(el.activeId).toBe("history");

    // Home jumps to first
    tablist.dispatchEvent(new KeyboardEvent("keydown", { key: "Home", bubbles: true, cancelable: true }));
    await el.updateComplete;
    expect(el.activeId).toBe("overview");

    // End jumps to last
    tablist.dispatchEvent(new KeyboardEvent("keydown", { key: "End", bubbles: true, cancelable: true }));
    await el.updateComplete;
    expect(el.activeId).toBe("history");

    // Unrelated key is ignored
    const other = new KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true });
    tablist.dispatchEvent(other);
    await el.updateComplete;
    expect(other.defaultPrevented).toBe(false);
    expect(changes).toEqual(["overview", "history", "overview", "history"]);
  });

  it("ignores keydown when tabs list is empty", async () => {
    const el = document.createElement("jc-tabs") as JcTabs;
    el.tabs = [];
    document.body.appendChild(el);
    await el.updateComplete;

    const tablist = el.shadowRoot!.querySelector('[role="tablist"]') as HTMLElement;
    const ev = new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true, cancelable: true });
    tablist.dispatchEvent(ev);
    expect(ev.defaultPrevented).toBe(false);
  });
});
