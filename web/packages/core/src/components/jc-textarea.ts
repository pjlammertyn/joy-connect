// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html } from "lit";

let nextTextareaID = 0;

export class JcTextarea extends LitElement {
  static shadowRootOptions = { ...LitElement.shadowRootOptions, delegatesFocus: true };

  static properties = {
    label: { type: String },
    value: { type: String },
    rows: { type: Number },
    monospace: { type: Boolean, reflect: true },
    readonly: { type: Boolean },
    disabled: { type: Boolean },
    error: { type: String },
    compact: { type: Boolean, reflect: true },
  };

  declare label: string;
  declare value: string;
  declare rows: number;
  declare monospace: boolean;
  declare readonly: boolean;
  declare disabled: boolean;
  declare error: string;
  declare compact: boolean;

  private readonly taID = `jc-ta-${++nextTextareaID}`;

  static styles = css`
    :host {
      display: grid;
      gap: 4px;
    }
    :host([compact]) {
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
    textarea {
      box-sizing: border-box;
      inline-size: 100%;
      padding: var(--jc-ctrl-pad-y, 7px) var(--jc-ctrl-pad-x, 12px);
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-border);
      background: var(--jc-surface);
      color: var(--jc-text);
      font: inherit;
      resize: vertical;
    }
    :host([compact]) textarea {
      padding: 4px 8px;
      font-size: 12px;
      border-radius: var(--jc-radius-sm, 5px);
    }
    :host([monospace]) textarea {
      font-family: var(--jc-font-mono);
      font-size: var(--jc-text-xs, 12px);
    }
    textarea:focus-visible {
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
    this.value = "";
    this.rows = 4;
    this.monospace = false;
    this.readonly = false;
    this.disabled = false;
    this.error = "";
    this.compact = false;
  }

  private onInput(e: Event) {
    this.value = (e.target as HTMLTextAreaElement).value;
    this.dispatchEvent(
      new CustomEvent("jc-input", { detail: { value: this.value }, bubbles: true, composed: true }),
    );
  }

  render() {
    const effRows = this.compact && this.rows === 4 ? 3 : this.rows;
    return html`
      ${this.label ? html`<label for=${this.taID}>${this.label}</label>` : ""}
      <textarea
        id=${this.taID}
        .value=${this.value}
        rows=${effRows}
        ?readonly=${this.readonly}
        ?disabled=${this.disabled}
        aria-invalid=${this.error ? "true" : "false"}
        @input=${this.onInput}
      ></textarea>
      ${this.error ? html`<span class="err">${this.error}</span>` : ""}
    `;
  }
}

if (!customElements.get("jc-textarea")) {
  customElements.define("jc-textarea", JcTextarea);
}
