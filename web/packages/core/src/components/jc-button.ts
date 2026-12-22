// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html, nothing } from "lit";

export class JcButton extends LitElement {
  static formAssociated = true;
  static shadowRootOptions = { ...LitElement.shadowRootOptions, delegatesFocus: true };

  static properties = {
    variant: { type: String, reflect: true },
    size: { type: String, reflect: true },
    type: { type: String },
    disabled: { type: Boolean, reflect: true },
    loading: { type: Boolean, reflect: true },
    label: { type: String },
  };

  declare variant: "primary" | "secondary" | "ghost" | "danger";
  declare size: "sm" | "md";
  declare type: "button" | "submit" | "reset";
  declare disabled: boolean;
  declare loading: boolean;
  declare label: string;

  private readonly internals = typeof this.attachInternals === "function" ? this.attachInternals() : undefined;

  static styles = css`
    :host {
      display: inline-flex;
    }
    button {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      min-block-size: 32px;
      min-inline-size: 32px;
      padding: var(--jc-ctrl-pad-y, 7px) var(--jc-ctrl-pad-x, 12px);
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-border);
      background: var(--jc-surface);
      color: var(--jc-text);
      font: inherit;
      font-weight: 500;
      cursor: pointer;
      transition: background var(--jc-dur-fast, 120ms), border-color var(--jc-dur-fast, 120ms);
    }
    button:hover:not(:disabled) {
      background: var(--jc-surface-2);
    }
    :host([variant="primary"]) button {
      background: var(--jc-accent);
      border-color: var(--jc-accent);
      color: var(--jc-accent-text);
    }
    :host([variant="primary"]) button:hover:not(:disabled) {
      filter: brightness(1.08);
    }
    :host([variant="danger"]) button {
      background: var(--jc-err);
      border-color: var(--jc-err);
      color: #ffffff;
    }
    :host([variant="ghost"]) button {
      background: transparent;
      border-color: transparent;
    }
    :host([size="sm"]) button {
      min-block-size: 26px;
      padding: 3px 8px;
      font-size: var(--jc-text-xs, 12px);
    }
    button:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }
    button:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 2px;
    }
  `;

  constructor() {
    super();
    this.variant = "secondary";
    this.size = "md";
    this.type = "button";
    this.disabled = false;
    this.loading = false;
    this.label = "";
  }

  private onClick(e: MouseEvent) {
    if (this.disabled || this.loading || e.defaultPrevented) return;
    if (this.type !== "submit" && this.type !== "reset") return;
    const form = this.internals?.form ?? this.closest("form");
    if (!form) return;
    if (this.type === "submit") {
      if (typeof form.requestSubmit === "function") {
        form.requestSubmit();
      } else {
        form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
      }
    } else {
      form.reset();
    }
  }

  render() {
    const isDisabled = this.disabled || this.loading;
    return html`<button
      type=${this.type}
      ?disabled=${isDisabled}
      aria-busy=${this.loading ? "true" : "false"}
      aria-label=${this.label || nothing}
      @click=${this.onClick}
    >
      <slot></slot>
    </button>`;
  }
}

if (!customElements.get("jc-button")) {
  customElements.define("jc-button", JcButton);
}
