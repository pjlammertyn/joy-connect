// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html } from "lit";
import { appServicesContext } from "../context/app-context.js";

export class JcCan extends SignalWatcher(LitElement) {
  static properties = {
    permission: { type: String },
    mode: { type: String },
    reason: { type: String },
  };

  declare permission: string;
  declare mode: "hide" | "disable";
  declare reason: string;

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

  static styles = css`
    :host {
      display: contents;
    }
    .disabled-wrap {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      opacity: 0.6;
    }
  `;

  constructor() {
    super();
    this.permission = "";
    this.mode = "hide";
    this.reason = "Insufficient permission";
  }

  render() {
    const session = this.svc.value?.session;
    const allowed = !this.permission || Boolean(session?.can(this.permission));
    if (allowed) {
      return html`<slot></slot>`;
    }
    if (this.mode === "disable") {
      return html`<span class="disabled-wrap" aria-disabled="true" title=${this.reason}>
        <slot></slot>
        <jc-tooltip .text=${this.reason} label="Permission required"></jc-tooltip>
      </span>`;
    }
    return html``;
  }
}

if (!customElements.get("jc-can")) {
  customElements.define("jc-can", JcCan);
}
