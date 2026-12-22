// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html } from "lit";

let nextCheckboxID = 0;

export class JcCheckbox extends LitElement {
  static shadowRootOptions = { ...LitElement.shadowRootOptions, delegatesFocus: true };

  static properties = {
    label: { type: String },
    checked: { type: Boolean, reflect: true },
    disabled: { type: Boolean, reflect: true },
    variant: { type: String, reflect: true },
  };

  declare label: string;
  declare checked: boolean;
  declare disabled: boolean;
  declare variant: "checkbox" | "switch";

  private readonly boxID = `jc-chk-${++nextCheckboxID}`;

  static styles = css`
    :host {
      display: inline-flex;
      align-items: center;
    }
    label {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      cursor: pointer;
      min-block-size: 28px;
      font-size: var(--jc-text-sm, 13px);
    }
    input {
      inline-size: 18px;
      block-size: 18px;
      margin: 0;
      accent-color: var(--jc-accent);
    }
    :host([variant="switch"]) input {
      appearance: none;
      inline-size: 36px;
      block-size: 20px;
      border-radius: 999px;
      border: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
      position: relative;
      transition: background var(--jc-dur-fast, 120ms);
    }
    :host([variant="switch"]) input::after {
      content: "";
      position: absolute;
      inset-block-start: 2px;
      inset-inline-start: 2px;
      inline-size: 14px;
      block-size: 14px;
      border-radius: 50%;
      background: var(--jc-text-muted);
      transition: transform var(--jc-dur-fast, 120ms);
    }
    :host([variant="switch"]) input:checked {
      background: var(--jc-accent);
      border-color: var(--jc-accent);
    }
    :host([variant="switch"]) input:checked::after {
      background: var(--jc-accent-text);
      transform: translateX(16px);
    }
    input:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }
  `;

  constructor() {
    super();
    this.label = "";
    this.checked = false;
    this.disabled = false;
    this.variant = "checkbox";
  }

  private onChange(e: Event) {
    this.checked = (e.target as HTMLInputElement).checked;
    this.dispatchEvent(
      new CustomEvent("jc-change", { detail: { checked: this.checked }, bubbles: true, composed: true }),
    );
  }

  render() {
    return html`<label for=${this.boxID}>
      <input
        id=${this.boxID}
        type="checkbox"
        role=${this.variant === "switch" ? "switch" : "checkbox"}
        .checked=${this.checked}
        ?disabled=${this.disabled}
        @change=${this.onChange}
      />
      <span>${this.label}<slot></slot></span>
    </label>`;
  }
}

if (!customElements.get("jc-checkbox")) {
  customElements.define("jc-checkbox", JcCheckbox);
}
