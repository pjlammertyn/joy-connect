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
    hint: { type: String },
    ariaLabel: { type: String, attribute: "aria-label" },
    value: { type: String },
    options: { attribute: false },
    disabled: { type: Boolean },
    error: { type: String },
    compact: { type: Boolean, reflect: true },
  };

  declare label: string;
  declare hint: string;
  declare ariaLabel: string;
  declare value: string;
  declare options: SelectOption[];
  declare disabled: boolean;
  declare error: string;
  declare compact: boolean;

  private readonly selectID = `jc-sel-${++nextSelectID}`;
  private readonly hintID = `${this.selectID}-hint`;
  private readonly errID = `${this.selectID}-err`;

  static styles = css`
    :host {
      display: block;
    }
    :host([compact]) {
      container-type: inline-size;
    }
    .ctrl {
      display: grid;
      gap: 4px;
    }
    :host([compact]) .ctrl {
      gap: 2px;
    }
    label {
      font-size: var(--jc-text-sm, 13px);
      font-weight: 500;
    }
    :host([compact]) label {
      font-size: 12px;
      line-height: 1.2;
    }
    select {
      box-sizing: border-box;
      inline-size: 100%;
      min-block-size: 34px;
      padding: var(--jc-ctrl-pad-y, 7px) var(--jc-ctrl-pad-x, 12px);
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-border);
      background: var(--jc-surface);
      color: var(--jc-text);
      font: inherit;
    }
    :host([compact]) select {
      min-block-size: 28px;
      block-size: 28px;
      padding: 3px 8px;
      font-size: 12px;
      border-radius: var(--jc-radius-sm, 5px);
    }
    select:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 1px;
    }
    .hint {
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-text-muted);
    }
    .err {
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-err);
    }
    @container (inline-size >= 300px) {
      :host([compact]) .ctrl.has-label {
        grid-template-columns: minmax(110px, 165px) minmax(0, 1fr);
        align-items: center;
        column-gap: 10px;
        row-gap: 2px;
      }
      :host([compact]) .ctrl.has-label label {
        text-align: end;
      }
      :host([compact]) .ctrl.has-label .hint,
      :host([compact]) .ctrl.has-label .err {
        grid-column: 2;
      }
    }
  `;

  constructor() {
    super();
    this.label = "";
    this.hint = "";
    this.ariaLabel = "";
    this.value = "";
    this.options = [];
    this.disabled = false;
    this.error = "";
    this.compact = false;
  }

  private onChange(e: Event) {
    this.value = (e.target as HTMLSelectElement).value;
    this.dispatchEvent(
      new CustomEvent("jc-change", { detail: { value: this.value }, bubbles: true, composed: true }),
    );
  }

  updated() {
    const sel = this.shadowRoot?.querySelector("select");
    if (sel && sel.value !== this.value) {
      sel.value = this.value;
    }
  }

  render() {
    const describedBy: string[] = [];
    if (this.hint) describedBy.push(this.hintID);
    if (this.error) describedBy.push(this.errID);
    return html`<div class=${this.label ? "ctrl has-label" : "ctrl"}>
      ${this.label ? html`<label for=${this.selectID}>${this.label}</label>` : ""}
      ${this.hint ? html`<span id=${this.hintID} class="hint">${this.hint}</span>` : nothing}
      <select
        id=${this.selectID}
        .value=${this.value}
        ?disabled=${this.disabled}
        aria-label=${!this.label && this.ariaLabel ? this.ariaLabel : nothing}
        aria-describedby=${describedBy.length > 0 ? describedBy.join(" ") : nothing}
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
      ${this.error ? html`<span id=${this.errID} class="err">${this.error}</span>` : ""}
    </div>`;
  }
}

if (!customElements.get("jc-select")) {
  customElements.define("jc-select", JcSelect);
}
