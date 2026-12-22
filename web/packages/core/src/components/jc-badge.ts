// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html } from "lit";

export class JcBadge extends LitElement {
  static properties = {
    tone: { type: String, reflect: true },
  };

  declare tone: "neutral" | "ok" | "warn" | "err" | "info";

  static styles = css`
    :host {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
      color: var(--jc-text);
      font-size: var(--jc-text-xs, 12px);
      font-weight: 600;
      line-height: 1.3;
    }
    :host([tone="ok"]) {
      border-color: var(--jc-ok);
      color: var(--jc-ok);
    }
    :host([tone="warn"]) {
      border-color: var(--jc-warn);
      color: var(--jc-warn);
    }
    :host([tone="err"]) {
      border-color: var(--jc-err);
      color: var(--jc-err);
    }
    :host([tone="info"]) {
      border-color: var(--jc-info);
      color: var(--jc-info);
    }
  `;

  constructor() {
    super();
    this.tone = "neutral";
  }

  render() {
    return html`<slot></slot>`;
  }
}

if (!customElements.get("jc-badge")) {
  customElements.define("jc-badge", JcBadge);
}
