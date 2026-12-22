// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html } from "lit";

export class JcSplitter extends LitElement {
  static properties = {
    ratio: { type: Number },
    min: { type: Number },
    max: { type: Number },
  };

  declare ratio: number;
  declare min: number;
  declare max: number;

  private dragging = false;

  static styles = css`
    :host {
      display: grid;
      grid-template-columns: var(--jc-split-left, 50%) 6px 1fr;
      min-block-size: 160px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      overflow: hidden;
    }
    .pane {
      overflow: auto;
      padding: var(--jc-space-3, 12px);
    }
    .handle {
      background: var(--jc-border);
      cursor: col-resize;
    }
    .handle:hover,
    .handle:focus-visible {
      background: var(--jc-accent);
    }
  `;

  constructor() {
    super();
    this.ratio = 50;
    this.min = 20;
    this.max = 80;
  }

  updated() {
    this.style.setProperty("--jc-split-left", `${this.ratio}%`);
  }

  private clamp(v: number): number {
    return Math.min(this.max, Math.max(this.min, v));
  }

  private onKeyDown(e: KeyboardEvent) {
    if (e.key === "ArrowLeft") {
      e.preventDefault();
      this.ratio = this.clamp(this.ratio - 5);
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      this.ratio = this.clamp(this.ratio + 5);
    }
  }

  private onPointerDown(e: PointerEvent) {
    this.dragging = true;
    (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
  }

  private onPointerMove(e: PointerEvent) {
    if (!this.dragging) return;
    const rect = this.getBoundingClientRect();
    if (rect.width <= 0) return;
    this.ratio = this.clamp(Math.round(((e.clientX - rect.left) / rect.width) * 100));
  }

  private onPointerUp() {
    this.dragging = false;
  }

  render() {
    return html`
      <div class="pane"><slot name="start"></slot></div>
      <div
        class="handle"
        role="separator"
        aria-orientation="vertical"
        aria-label="Resize split panes"
        aria-valuenow=${this.ratio}
        aria-valuemin=${this.min}
        aria-valuemax=${this.max}
        tabindex="0"
        @keydown=${this.onKeyDown}
        @pointerdown=${this.onPointerDown}
        @pointermove=${this.onPointerMove}
        @pointerup=${this.onPointerUp}
      ></div>
      <div class="pane"><slot name="end"></slot></div>
    `;
  }
}

if (!customElements.get("jc-splitter")) {
  customElements.define("jc-splitter", JcSplitter);
}
