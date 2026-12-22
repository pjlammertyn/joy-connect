// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html } from "lit";
import type { IconName } from "./jc-icon.js";

export type LedState = "running" | "paused" | "stopped" | "error" | "deploying" | "undeployed";

const LED_META: Record<LedState, { icon: IconName; tone: string; label: string }> = {
  running: { icon: "play", tone: "ok", label: "Running" },
  paused: { icon: "pause", tone: "warn", label: "Paused" },
  stopped: { icon: "stop", tone: "neutral", label: "Stopped" },
  error: { icon: "x", tone: "err", label: "Error" },
  deploying: { icon: "refresh", tone: "info", label: "Deploying" },
  undeployed: { icon: "circle", tone: "neutral", label: "Undeployed" },
};

export class JcLed extends LitElement {
  static properties = {
    state: { type: String, reflect: true },
    label: { type: String },
  };

  declare state: LedState;
  declare label: string;

  static styles = css`
    :host {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: var(--jc-text-xs, 12px);
      font-weight: 600;
    }
    .dot {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      inline-size: 18px;
      block-size: 18px;
      border-radius: 999px;
      border: 1px solid currentColor;
    }
    :host([state="running"]) {
      color: var(--jc-ok);
    }
    :host([state="paused"]) {
      color: var(--jc-warn);
    }
    :host([state="error"]) {
      color: var(--jc-err);
    }
    :host([state="deploying"]) {
      color: var(--jc-info);
    }
    :host([state="stopped"]),
    :host([state="undeployed"]) {
      color: var(--jc-text-muted);
    }
  `;

  constructor() {
    super();
    this.state = "undeployed";
    this.label = "";
  }

  render() {
    const meta = LED_META[this.state] ?? LED_META.undeployed;
    const text = this.label || meta.label;
    return html`<span class="dot" aria-hidden="true"><jc-icon .name=${meta.icon} .size=${11}></jc-icon></span><span>${text}</span>`;
  }
}

if (!customElements.get("jc-led")) {
  customElements.define("jc-led", JcLed);
}
