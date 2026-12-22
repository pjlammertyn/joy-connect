// SPDX-License-Identifier: MPL-2.0
// Minimal in-repo SVG sparkline component for Viewer Dashboard & live metrics (gui.md §2, §8.1).

import { LitElement, css, html, svg } from "lit";

export class JcSparkline extends LitElement {
  static properties = {
    values: { attribute: false },
    label: { type: String },
    tone: { type: String }, // info | ok | warn | err
  };

  declare values: number[];
  declare label: string;
  declare tone: string;

  static styles = css`
    :host {
      display: inline-block;
      inline-size: 140px;
      block-size: 32px;
    }
    svg {
      display: block;
      inline-size: 100%;
      block-size: 100%;
    }
    polyline {
      fill: none;
      stroke-width: 2;
      stroke-linecap: round;
      stroke-linejoin: round;
    }
    polyline.tone-info { stroke: var(--jc-accent, #2563eb); }
    polyline.tone-ok { stroke: var(--jc-ok, #16a34a); }
    polyline.tone-warn { stroke: var(--jc-warn, #d97706); }
    polyline.tone-err { stroke: var(--jc-err, #dc2626); }
  `;

  constructor() {
    super();
    this.values = [];
    this.label = "Trend";
    this.tone = "info";
  }

  render() {
    const vals = this.values.length > 1 ? this.values : [0, 0];
    const min = Math.min(...vals);
    const max = Math.max(...vals);
    const span = max - min || 1;
    const pts = vals
      .map((v, i) => {
        const x = Math.round((i / (vals.length - 1)) * 136) + 2;
        const y = Math.round(28 - ((v - min) / span) * 24);
        return `${x},${y}`;
      })
      .join(" ");

    return html`
      <svg viewBox="0 0 140 32" role="img" aria-label=${this.label}>
        <polyline class=${`tone-${this.tone || "info"}`} points=${pts}></polyline>
      </svg>
    `;
  }
}

if (!customElements.get("jc-sparkline")) {
  customElements.define("jc-sparkline", JcSparkline);
}
