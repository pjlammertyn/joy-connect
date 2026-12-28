// SPDX-License-Identifier: MPL-2.0
// Interactive minimap component for jc-flow-canvas and jc-workspace-canvas (gui.md §5.1).

import { LitElement, css, html, svg } from "lit";

export interface MinimapNode {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
  kind?: string;
  selected?: boolean;
  disabled?: boolean;
}

export class JcFlowMinimap extends LitElement {
  static properties = {
    nodes: { attribute: false },
    graphWidth: { type: Number },
    graphHeight: { type: Number },
  };

  declare nodes: MinimapNode[];
  declare graphWidth: number;
  declare graphHeight: number;

  static styles = css`
    :host {
      display: block;
      inline-size: 192px;
      block-size: 120px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      box-shadow: 0 2px 6px rgb(0 0 0 / 0.12);
      overflow: hidden;
    }
    svg {
      display: block;
      inline-size: 100%;
      block-size: 100%;
      cursor: pointer;
    }
    rect.n-input { fill: var(--jc-ok, #16a34a); opacity: 0.85; }
    rect.n-internal { fill: var(--jc-accent, #2563eb); opacity: 0.85; }
    rect.n-output { fill: var(--jc-warn, #d97706); opacity: 0.85; }
    rect.n-flow { fill: var(--jc-accent, #2563eb); opacity: 0.85; }
    rect.disabled { fill: var(--jc-text-muted, #94a3b8); opacity: 0.4; }
    rect.selected { stroke: var(--jc-text, #0f172a); stroke-width: 14; }
  `;

  constructor() {
    super();
    this.nodes = [];
    this.graphWidth = 800;
    this.graphHeight = 480;
  }

  private onClickMap(e: MouseEvent) {
    const svgEl = e.currentTarget as SVGSVGElement;
    const rect = svgEl.getBoundingClientRect();
    const rx = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
    const ry = Math.max(0, Math.min(1, (e.clientY - rect.top) / Math.max(1, rect.height)));
    this.dispatchEvent(
      new CustomEvent("jc-minimap-navigate", {
        detail: { x: Math.round(rx * this.graphWidth), y: Math.round(ry * this.graphHeight) },
        bubbles: true,
        composed: true,
      }),
    );
  }

  render() {
    const w = Math.max(400, this.graphWidth);
    const h = Math.max(240, this.graphHeight);
    return html`
      <svg viewBox=${`0 0 ${w} ${h}`} aria-label="Flow Minimap" @click=${this.onClickMap}>
        ${this.nodes.map((n) => {
          const cls = [
            n.kind === "input" ? "n-input" : n.kind === "output" ? "n-output" : n.kind === "flow" ? "n-flow" : "n-internal",
            n.disabled ? "disabled" : "",
            n.selected ? "selected" : "",
          ]
            .filter(Boolean)
            .join(" ");
          return svg`<rect class=${cls} x=${n.x} y=${n.y} width=${n.width} height=${n.height} rx="12"></rect>`;
        })}
      </svg>
    `;
  }
}

if (!customElements.get("jc-flow-minimap")) {
  customElements.define("jc-flow-minimap", JcFlowMinimap);
}
