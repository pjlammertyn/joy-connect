// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html, nothing } from "lit";

let nextInputID = 0;

export class JcInput extends LitElement {
  static formAssociated = true;
  static shadowRootOptions = { ...LitElement.shadowRootOptions, delegatesFocus: true };

  static properties = {
    label: { type: String },
    hint: { type: String },
    value: { type: String },
    type: { type: String },
    placeholder: { type: String },
    name: { type: String },
    autocomplete: { type: String },
    inputmode: { type: String },
    pattern: { type: String },
    minlength: { type: Number },
    autocorrect: { type: Boolean },
    autocapitalize: { type: String },
    spellcheck: { type: Boolean },
    error: { type: String },
    required: { type: Boolean },
    disabled: { type: Boolean },
    readonly: { type: Boolean },
    compact: { type: Boolean, reflect: true },
    revealed: { type: Boolean, state: true },
  };

  declare label: string;
  declare hint: string;
  declare value: string;
  declare type: string;
  declare placeholder: string;
  declare name: string;
  declare autocomplete: string;
  declare inputmode: string;
  declare pattern: string;
  declare minlength: number;
  declare autocorrect: boolean;
  declare autocapitalize: string;
  declare spellcheck: boolean;
  declare error: string;
  declare required: boolean;
  declare disabled: boolean;
  declare readonly: boolean;
  declare compact: boolean;
  declare revealed: boolean;

  private readonly inputID = `jc-in-${++nextInputID}`;
  private readonly hintID = `${this.inputID}-hint`;
  private readonly errID = `${this.inputID}-err`;
  private readonly internals = typeof this.attachInternals === "function" ? this.attachInternals() : undefined;

  static styles = css`
    :host {
      display: block;
    }
    .compact-container {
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
      color: var(--jc-text);
    }
    :host([compact]) label {
      font-size: 12px;
      line-height: 1.2;
    }
    .hint {
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-text-muted);
    }
    .input-row {
      display: flex;
      align-items: stretch;
      gap: 4px;
      min-inline-size: 0;
    }
    input {
      box-sizing: border-box;
      flex: 1 1 auto;
      inline-size: 100%;
      min-block-size: 34px;
      padding: var(--jc-ctrl-pad-y, 7px) var(--jc-ctrl-pad-x, 12px);
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-border);
      background: var(--jc-surface);
      color: var(--jc-text);
      font: inherit;
    }
    :host([compact]) input {
      min-block-size: 28px;
      block-size: 28px;
      padding: 3px 8px;
      font-size: 12px;
      border-radius: var(--jc-radius-sm, 5px);
    }
    input:is(:user-invalid, [aria-invalid="true"]) {
      border-color: var(--jc-err);
    }
    input:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }
    input:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 1px;
    }
    button.reveal {
      box-sizing: border-box;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-inline-size: 34px;
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
      color: var(--jc-text);
      cursor: pointer;
    }
    :host([compact]) button.reveal {
      min-inline-size: 28px;
      block-size: 28px;
      border-radius: var(--jc-radius-sm, 5px);
    }
    .err {
      min-block-size: 16px;
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-err);
    }
    @container (inline-size >= 300px) {
      .compact-container .ctrl.has-label {
        grid-template-columns: minmax(110px, 165px) minmax(0, 1fr);
        align-items: center;
        column-gap: 10px;
        row-gap: 2px;
      }
      .compact-container .ctrl.has-label label {
        text-align: end;
      }
      .compact-container .ctrl.has-label .hint,
      .compact-container .ctrl.has-label .err {
        grid-column: 2;
      }
    }
  `;

  constructor() {
    super();
    this.label = "";
    this.hint = "";
    this.value = "";
    this.type = "text";
    this.placeholder = "";
    this.name = "";
    this.autocomplete = "";
    this.inputmode = "";
    this.pattern = "";
    this.minlength = 0;
    this.autocorrect = false;
    this.autocapitalize = "none";
    this.spellcheck = false;
    this.error = "";
    this.required = false;
    this.disabled = false;
    this.readonly = false;
    this.compact = false;
    this.revealed = false;
  }

  protected override updated() {
    this.syncFormInternals();
  }

  formResetCallback() {
    this.value = "";
    this.syncFormInternals();
  }

  private syncFormInternals() {
    if (!this.internals) return;
    this.internals.setFormValue(this.value);
    const input = this.shadowRoot?.querySelector<HTMLInputElement>("input");
    if (!input || this.disabled || this.readonly) {
      this.internals.setValidity({});
      return;
    }
    if (!input.validity.valid) {
      this.internals.setValidity(input.validity, input.validationMessage, input);
    } else {
      this.internals.setValidity({});
    }
  }

  private onInput(e: Event) {
    const target = e.target as HTMLInputElement;
    this.value = target.value;
    this.syncFormInternals();
    this.dispatchEvent(
      new CustomEvent("jc-input", { detail: { value: this.value }, bubbles: true, composed: true }),
    );
  }

  private onKeyDown(e: KeyboardEvent) {
    if (e.key === "Enter" && !e.isComposing && !this.disabled) {
      const form = this.internals?.form ?? this.closest("form");
      if (form) {
        e.preventDefault();
        if (typeof form.requestSubmit === "function") {
          form.requestSubmit();
        } else {
          form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
        }
      }
    }
  }

  render() {
    const isPassword = this.type === "password";
    const effectiveType = isPassword && this.revealed ? "text" : this.type;
    const describedBy: string[] = [];
    if (this.hint) describedBy.push(this.hintID);
    if (this.error) describedBy.push(this.errID);

    const inner = html`<div class=${this.label ? "ctrl has-label" : "ctrl"}>
      ${this.label ? html`<label for=${this.inputID}>${this.label}</label>` : nothing}
      ${this.hint ? html`<span id=${this.hintID} class="hint">${this.hint}</span>` : nothing}
      <div class="input-row">
        <input
          id=${this.inputID}
          .value=${this.value}
          type=${effectiveType}
          name=${this.name || nothing}
          placeholder=${this.placeholder || nothing}
          autocomplete=${this.autocomplete || "off"}
          inputmode=${this.inputmode || nothing}
          pattern=${this.pattern || nothing}
          minlength=${this.minlength > 0 ? this.minlength : nothing}
          autocorrect=${this.autocorrect ? "on" : "off"}
          autocapitalize=${this.autocapitalize}
          spellcheck=${this.spellcheck ? "true" : "false"}
          ?required=${this.required}
          ?disabled=${this.disabled}
          ?readonly=${this.readonly}
          aria-invalid=${this.error ? "true" : "false"}
          aria-describedby=${describedBy.length > 0 ? describedBy.join(" ") : nothing}
          @input=${this.onInput}
          @keydown=${this.onKeyDown}
        />
        ${isPassword
          ? html`<button
              type="button"
              class="reveal"
              aria-pressed=${this.revealed ? "true" : "false"}
              aria-label=${this.revealed ? "Hide password" : "Show password"}
              @click=${() => (this.revealed = !this.revealed)}
            >
              <jc-icon name=${this.revealed ? "eye-off" : "eye"} .size=${15}></jc-icon>
            </button>`
          : nothing}
      </div>
      ${this.error ? html`<span id=${this.errID} class="err">${this.error}</span>` : nothing}
    </div>`;

    return this.compact && this.label
      ? html`<div class="compact-container">${inner}</div>`
      : inner;
  }
}

if (!customElements.get("jc-input")) {
  customElements.define("jc-input", JcInput);
}
