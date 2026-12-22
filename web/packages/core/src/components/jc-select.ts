// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html, nothing } from "lit";

export interface SelectOption {
  value: string;
  label: string;
  disabled?: boolean;
}

let nextSelectID = 0;

export class JcSelect extends LitElement {
  static shadowRootOptions = { ...LitElement.shadowRootOptions, delegatesFocus: true };

  static properties = {
    label: { type: String },
    ariaLabel: { type: String, attribute: "aria-label" },
    value: { type: String },
    options: { attribute: false },
    disabled: { type: Boolean },
    error: { type: String },
  };

  declare label: string;
  declare ariaLabel: string;
  declare value: string;
  declare options: SelectOption[];
  declare disabled: boolean;
  declare error: string;

  private readonly selectID = `jc-sel-${++nextSelectID}`;

  static styles = css`
    :host {
      display: grid;
      gap: 4px;
    }
    label {
      font-size: var(--jc-text-sm, 13px);
      font-weight: 500;
    }
    select {
      inline-size: 100%;
      min-block-size: 34px;
      padding: var(--jc-ctrl-pad-y, 7px) var(--jc-ctrl-pad-x, 12px);
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-border);
      background: var(--jc-surface);
      color: var(--jc-text);
      font: inherit;
    }
    select:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 1px;
    }
    .err {
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-err);
    }
  `;

  constructor() {
    super();
    this.label = "";
    this.ariaLabel = "";
    this.value = "";
    this.options = [];
    this.disabled = false;
    this.error = "";
  }

  private onChange(e: Event) {
    this.value = (e.target as HTMLSelectElement).value;
    this.dispatchEvent(
      new CustomEvent("jc-change", { detail: { value: this.value }, bubbles: true, composed: true }),
    );
  }

  render() {
    return html`
      ${this.label ? html`<label for=${this.selectID}>${this.label}</label>` : ""}
      <select
        id=${this.selectID}
        .value=${this.value}
        ?disabled=${this.disabled}
        aria-label=${!this.label && this.ariaLabel ? this.ariaLabel : nothing}
        aria-invalid=${this.error ? "true" : "false"}
        @change=${this.onChange}
      >
        ${this.options.map(
          (opt) =>
            html`<option value=${opt.value} ?disabled=${Boolean(opt.disabled)} ?selected=${opt.value === this.value}>
              ${opt.label}
            </option>`,
        )}
      </select>
      ${this.error ? html`<span class="err">${this.error}</span>` : ""}
    `;
  }
}

if (!customElements.get("jc-select")) {
  customElements.define("jc-select", JcSelect);
}
