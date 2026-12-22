// SPDX-License-Identifier: MPL-2.0
// Schema-driven connector property form for Designer Inspector (gui.md §3.3, §6.4).

import { LitElement, css, html } from "lit";

export interface SchemaFieldDef {
  name: string;
  type: string;
  label: string;
  required?: boolean;
  default?: unknown;
  enum?: string[];
  help?: string;
}

export class JcSchemaForm extends LitElement {
  static properties = {
    fields: { attribute: false },
    value: { attribute: false },
    readonly: { type: Boolean },
  };

  declare fields: SchemaFieldDef[];
  declare value: Record<string, unknown>;
  declare readonly: boolean;

  static styles = css`
    :host {
      display: grid;
      gap: 10px;
    }
    .field {
      display: grid;
      gap: 4px;
    }
    .help {
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-text-muted);
    }
  `;

  constructor() {
    super();
    this.fields = [];
    this.value = {};
    this.readonly = false;
  }

  private emitChange(name: string, nextVal: unknown) {
    if (this.readonly) return;
    const updated = { ...(this.value ?? {}), [name]: nextVal };
    this.dispatchEvent(
      new CustomEvent("jc-schema-change", {
        detail: { value: updated, field: name },
        bubbles: true,
        composed: true,
      }),
    );
  }

  render() {
    const vals = this.value ?? {};
    return html`
      ${this.fields.map((f) => {
        const cur = vals[f.name] ?? f.default ?? "";
        if (f.type === "boolean") {
          return html`
            <div class="field">
              <jc-checkbox
                variant="switch"
                .label=${f.label}
                .checked=${Boolean(cur)}
                ?disabled=${this.readonly}
                @jc-change=${(e: CustomEvent<{ checked: boolean }>) => this.emitChange(f.name, e.detail.checked)}
              ></jc-checkbox>
              ${f.help ? html`<span class="help">${f.help}</span>` : null}
            </div>
          `;
        }
        if (f.type === "enum" && f.enum?.length) {
          return html`
            <div class="field">
              <jc-select
                .label=${f.label}
                .value=${String(cur)}
                ?disabled=${this.readonly}
                .options=${f.enum.map((opt) => ({ value: opt, label: opt }))}
                @jc-change=${(e: CustomEvent<{ value: string }>) => this.emitChange(f.name, e.detail.value)}
              ></jc-select>
              ${f.help ? html`<span class="help">${f.help}</span>` : null}
            </div>
          `;
        }
        if (f.type === "text") {
          return html`
            <div class="field">
              <jc-textarea
                .label=${f.label}
                .value=${String(cur)}
                ?disabled=${this.readonly}
                @jc-input=${(e: CustomEvent<{ value: string }>) => this.emitChange(f.name, e.detail.value)}
              ></jc-textarea>
              ${f.help ? html`<span class="help">${f.help}</span>` : null}
            </div>
          `;
        }
        return html`
          <div class="field">
            <jc-input
              .label=${f.required ? `${f.label} *` : f.label}
              .type=${f.type === "integer" ? "number" : "text"}
              .placeholder=${f.type === "secret-ref" ? "${secret:my_key}" : ""}
              .value=${String(cur)}
              ?disabled=${this.readonly}
              @jc-input=${(e: CustomEvent<{ value: string }>) =>
                this.emitChange(f.name, f.type === "integer" ? Number(e.detail.value) : e.detail.value)}
            ></jc-input>
            ${f.help ? html`<span class="help">${f.help}</span>` : null}
          </div>
        `;
      })}
    `;
  }
}

if (!customElements.get("jc-schema-form")) {
  customElements.define("jc-schema-form", JcSchemaForm);
}
