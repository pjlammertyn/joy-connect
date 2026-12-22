// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html } from "lit";

let nextTipID = 0;

export class JcTooltip extends LitElement {
  static properties = {
    text: { type: String },
    label: { type: String },
  };

  declare text: string;
  declare label: string;

  private readonly tipID = `jc-tip-${++nextTipID}`;

  static styles = css`
    :host {
      display: inline-flex;
      align-items: center;
    }
    button.trigger {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      padding: 2px;
      border: 1px solid transparent;
      border-radius: var(--jc-radius-sm, 3px);
      background: transparent;
      color: var(--jc-text-muted);
      cursor: help;
    }
    button.trigger:hover,
    button.trigger:focus-visible {
      color: var(--jc-accent);
      border-color: var(--jc-border);
    }
    [popover] {
      max-inline-size: 280px;
      padding: 6px 10px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      color: var(--jc-text);
      font-size: var(--jc-text-xs, 12px);
      box-shadow: var(--jc-shadow-sm);
    }
    [popover]:not(:popover-open) {
      display: none;
    }
    @supports (position-area: block-start) {
      [popover] {
        inset: auto;
        margin: 0;
        position-area: block-start;
        position-try-fallbacks: flip-block;
      }
    }
  `;

  constructor() {
    super();
    this.text = "";
    this.label = "Help";
  }

  private onBeforeToggle(e: Event) {
    const te = e as ToggleEvent;
    const tip = e.target as HTMLElement;
    // Where popover="hint" falls back to "manual", upgrade toggletip to "auto" before opening.
    if (te.newState === "open" && tip.popover !== "hint") {
      tip.popover = "auto";
    }
  }

  render() {
    return html`
      <button
        type="button"
        class="trigger"
        popovertarget=${this.tipID}
        popovertargetaction="show"
        interestfor=${this.tipID}
        aria-label=${this.label}
        aria-describedby=${this.tipID}
      >
        <slot><jc-icon name="info" .size=${14}></jc-icon></slot>
      </button>
      <div
        id=${this.tipID}
        role="tooltip"
        popover="hint"
        @beforetoggle=${this.onBeforeToggle}
      >
        ${this.text}
      </div>
    `;
  }
}

if (!customElements.get("jc-tooltip")) {
  customElements.define("jc-tooltip", JcTooltip);
}
