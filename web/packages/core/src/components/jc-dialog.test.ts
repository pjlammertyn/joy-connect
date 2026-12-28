// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it, vi } from "vitest";
import "./index.js";
import "./jc-dialog.js";
import type { JcDialog } from "./jc-dialog.js";

describe("jc-dialog", () => {
  it("opens via showModal, closes programmatically, and emits jc-close", async () => {
    const el = document.createElement("jc-dialog") as JcDialog;
    el.heading = "Edit Flow";
    document.body.appendChild(el);
    await el.updateComplete;

    const dlg = el.shadowRoot!.querySelector("dialog") as HTMLDialogElement;
    const showModalSpy = vi.spyOn(dlg, "showModal");
    const closeSpy = vi.spyOn(dlg, "close");

    let closedDetail: { returnValue: string } | null = null;
    el.addEventListener("jc-close", (e) => {
      closedDetail = (e as CustomEvent<{ returnValue: string }>).detail;
    });

    el.open = true;
    await el.updateComplete;
    expect(showModalSpy).toHaveBeenCalledTimes(1);
    expect(dlg.hasAttribute("open")).toBe(true);

    el.open = false;
    await el.updateComplete;
    expect(closeSpy).toHaveBeenCalledWith("");
    expect(closedDetail).toEqual({ returnValue: "" });
  });

  it("closes with cancel returnValue when clean close button is clicked", async () => {
    const el = document.createElement("jc-dialog") as JcDialog;
    el.heading = "Details";
    el.open = true;
    document.body.appendChild(el);
    await el.updateComplete;

    let closedDetail: { returnValue: string } | null = null;
    el.addEventListener("jc-close", (e) => {
      closedDetail = (e as CustomEvent<{ returnValue: string }>).detail;
    });

    const closeBtn = el.shadowRoot!.querySelector('jc-button[label="Close dialog"]') as HTMLElement;
    closeBtn.click();
    await el.updateComplete;

    expect(el.open).toBe(false);
    expect(closedDetail).toEqual({ returnValue: "cancel" });
  });

  it("guards dirty dismissal via close button and cancel event until Discard is confirmed", async () => {
    const el = document.createElement("jc-dialog") as JcDialog;
    el.heading = "Unsaved Form";
    el.dirty = true;
    el.open = true;
    document.body.appendChild(el);
    await el.updateComplete;

    const dlg = el.shadowRoot!.querySelector("dialog") as HTMLDialogElement;
    const banner = el.shadowRoot!.querySelector(".dirty-banner") as HTMLElement;
    expect(banner.getAttribute("data-visible")).toBe("false");

    let closedDetail: { returnValue: string } | null = null;
    el.addEventListener("jc-close", (e) => {
      closedDetail = (e as CustomEvent<{ returnValue: string }>).detail;
    });

    // Simulate cancel event (e.g. Escape key)
    const cancelEv = new Event("cancel", { cancelable: true });
    dlg.dispatchEvent(cancelEv);
    await el.updateComplete;

    expect(cancelEv.defaultPrevented).toBe(true);
    expect(el.open).toBe(true);
    expect(el.confirmClose).toBe(true);
    expect(banner.getAttribute("data-visible")).toBe("true");

    const discardBtn = el.shadowRoot!.querySelector(".discard-btn") as HTMLElement;
    expect(discardBtn).not.toBeNull();
    discardBtn.click();
    await el.updateComplete;

    expect(el.dirty).toBe(false);
    expect(el.open).toBe(false);
    expect(el.confirmClose).toBe(false);
    expect(closedDetail).toEqual({ returnValue: "discard" });
  });

  it("shows dirty confirmation when close button is clicked without requestClose", async () => {
    const el = document.createElement("jc-dialog") as JcDialog;
    el.heading = "Dirty Fallback";
    el.dirty = true;
    el.open = true;
    document.body.appendChild(el);
    await el.updateComplete;

    const dlg = el.shadowRoot!.querySelector("dialog") as HTMLDialogElement & {
      requestClose?: (value?: string) => void;
    };
    const origRequestClose = dlg.requestClose;
    Object.defineProperty(dlg, "requestClose", { value: undefined, configurable: true });

    const closeBtn = el.shadowRoot!.querySelector('jc-button[label="Close dialog"]') as HTMLElement;
    closeBtn.click();
    await el.updateComplete;

    expect(el.confirmClose).toBe(true);
    expect(el.open).toBe(true);

    // Second click proceeds to close when confirmClose is already true
    closeBtn.click();
    await el.updateComplete;
    expect(el.open).toBe(false);

    if (origRequestClose !== undefined) {
      Object.defineProperty(dlg, "requestClose", { value: origRequestClose, configurable: true });
    }
  });

  it("supports size=full viewport mode and emits jc-close", async () => {
    const el = document.createElement("jc-dialog") as JcDialog;
    el.setAttribute("size", "full");
    el.heading = "Connector Settings";
    document.body.appendChild(el);
    await el.updateComplete;

    const dlg = el.shadowRoot!.querySelector("dialog") as HTMLDialogElement;
    const showModalSpy = vi.spyOn(dlg, "showModal");
    let closedDetail: { returnValue: string } | null = null;
    el.addEventListener("jc-close", (e) => {
      closedDetail = (e as CustomEvent<{ returnValue: string }>).detail;
    });

    el.open = true;
    await el.updateComplete;
    expect(el.getAttribute("size")).toBe("full");
    expect(showModalSpy).toHaveBeenCalledTimes(1);
    expect(dlg.hasAttribute("open")).toBe(true);

    el.open = false;
    await el.updateComplete;
    expect(closedDetail).toEqual({ returnValue: "" });
  });
});
