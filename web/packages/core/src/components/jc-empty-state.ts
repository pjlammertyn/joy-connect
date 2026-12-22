// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html } from "lit";

export class JcSkeleton extends LitElement {
  static properties = {
    lines: { type: Number },
  };

  declare lines: number;

  static styles = css`
    :host {
      display: grid;
      gap: 8px;
    }
    .bar {
      block-size: 14px;
      border-radius: var(--jc-radius-sm, 3px);
      background: linear-gradient(
        90deg,
        var(--jc-surface-2) 25%,
        var(--jc-border) 50%,
        var(--jc-surface-2) 75%
      );
      background-size: 200% 100%;
      animation: shimmer 1.2s infinite;
    }
    @media (prefers-reduced-motion: reduce) {
      .bar {
        animation: none;
      }
    }
    @keyframes shimmer {
      0% {
        background-position: 200% 0;
      }
      100% {
        background-position: -200% 0;
      }
    }
  `;

  constructor() {
    super();
    this.lines = 3;
  }

  render() {
    const rows = Array.from({ length: Math.max(1, this.lines) });
    return html`<div role="status" aria-busy="true" aria-label="Loading">
      ${rows.map(() => html`<div class="bar"></div>`)}
    </div>`;
  }
}

export class JcEmptyState extends LitElement {
  static properties = {
    heading: { type: String },
    description: { type: String },
  };

  declare heading: string;
  declare description: string;

  static styles = css`
    :host {
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      text-align: center;
      gap: 8px;
      padding: var(--jc-space-8, 32px);
      border: 1px dashed var(--jc-border);
      border-radius: var(--jc-radius-lg, 10px);
      background: var(--jc-surface);
      color: var(--jc-text-muted);
    }
    h3 {
      margin: 0;
      color: var(--jc-text);
      font-size: var(--jc-text-lg, 16px);
    }
    p {
      margin: 0;
      max-inline-size: 46ch;
    }
  `;

  constructor() {
    super();
    this.heading = "Nothing here yet";
    this.description = "";
  }

  render() {
    return html`
      <h3>${this.heading}</h3>
      ${this.description ? html`<p>${this.description}</p>` : ""}
      <slot></slot>
    `;
  }
}

if (!customElements.get("jc-skeleton")) {
  customElements.define("jc-skeleton", JcSkeleton);
}
if (!customElements.get("jc-empty-state")) {
  customElements.define("jc-empty-state", JcEmptyState);
}
