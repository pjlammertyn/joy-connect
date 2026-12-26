// SPDX-License-Identifier: MPL-2.0

import { afterEach, vi } from "vitest";

if (typeof Element !== "undefined" && !Element.prototype.scrollIntoView) {
  Element.prototype.scrollIntoView = () => {};
}

if (typeof HTMLDialogElement !== "undefined") {
  if (!HTMLDialogElement.prototype.showModal) {
    HTMLDialogElement.prototype.showModal = function showModal(this: HTMLDialogElement) {
      this.setAttribute("open", "");
    };
  }
  if (!HTMLDialogElement.prototype.close) {
    HTMLDialogElement.prototype.close = function close(
      this: HTMLDialogElement,
      returnValue?: string,
    ) {
      if (returnValue !== undefined) {
        this.returnValue = returnValue;
      }
      this.removeAttribute("open");
      this.dispatchEvent(new Event("close"));
    };
  }
}

if (typeof ElementInternals !== "undefined") {
  if (!ElementInternals.prototype.setFormValue) {
    ElementInternals.prototype.setFormValue = () => {};
  }
  if (!ElementInternals.prototype.setValidity) {
    ElementInternals.prototype.setValidity = () => {};
  }
}

afterEach(() => {
  if (typeof document !== "undefined") {
    document.body.replaceChildren();
    document.documentElement.lang = "en";
    document.documentElement.className = "";
    delete document.documentElement.dataset.theme;
    delete document.documentElement.dataset.density;
  }
  if (typeof localStorage !== "undefined") {
    localStorage.clear();
  }
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});
