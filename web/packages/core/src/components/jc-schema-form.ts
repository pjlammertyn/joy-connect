// SPDX-License-Identifier: MPL-2.0
// Schema-driven connector property form for Designer Inspector (gui.md §3.3, §6.4).

import { LitElement, css, html, nothing } from "lit";

export interface SchemaFieldOption {
  value: unknown;
  label: string;
}

export interface SchemaFieldCondition {
  field: string;
  values: unknown[];
}

export interface SchemaFieldDef {
  name: string;
  type: string;
  label: string;
  required?: boolean;
  default?: unknown;
  enum?: string[];
  options?: SchemaFieldOption[];
  group?: string;
  help?: string;
  visible_when?: SchemaFieldCondition[];
  warning_when?: SchemaFieldCondition[];
  warning_message?: string;
}

export type CodeFieldRenderer = (
  field: SchemaFieldDef,
  value: string,
  onChange: (next: string) => void,
  readonly: boolean,
) => unknown;

let nextSchemaFormID = 0;

/** Reads a flat or dot-delimited nested property path from an object. */
export function getByPath(obj: Record<string, unknown>, path: string): unknown {
  if (!path.includes(".")) return obj[path];
  let cur: unknown = obj;
  for (const part of path.split(".")) {
    if (cur == null || typeof cur !== "object" || Array.isArray(cur)) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  return cur;
}

/** Immutably writes a flat or dot-delimited nested property path on an object. */
export function setByPath(
  obj: Record<string, unknown>,
  path: string,
  nextVal: unknown,
): Record<string, unknown> {
  if (!path.includes(".")) return { ...obj, [path]: nextVal };
  const parts = path.split(".");
  const [head, ...rest] = parts;
  const existing = obj[head];
  const child =
    existing != null && typeof existing === "object" && !Array.isArray(existing)
      ? (existing as Record<string, unknown>)
      : {};
  return { ...obj, [head]: setByPath(child, rest.join("."), nextVal) };
}

export class JcSchemaForm extends LitElement {
  static properties = {
    fields: { attribute: false },
    value: { attribute: false },
    readonly: { type: Boolean },
    compact: { type: Boolean, reflect: true },
    fillCode: { type: Boolean, reflect: true, attribute: "fill-code" },
    renderCodeField: { attribute: false },
  };

  declare fields: SchemaFieldDef[];
  declare value: Record<string, unknown>;
  declare readonly: boolean;
  declare compact: boolean;
  declare fillCode: boolean;
  declare renderCodeField?: CodeFieldRenderer;

  private readonly formID = `jc-sf-${++nextSchemaFormID}`;

  static styles = css`
    :host {
      display: block;
      container-type: inline-size;
    }
    :host([fill-code]) {
      display: flex;
      flex-direction: column;
      flex: 1 1 auto;
      min-block-size: 0;
    }
    .form-fill-layout {
      display: flex;
      flex-direction: column;
      flex: 1 1 auto;
      min-block-size: 0;
      gap: 8px;
    }
    .form-fill-layout .form-grid {
      flex-shrink: 0;
    }
    .field.field-code {
      flex: 1 1 auto;
      min-block-size: 280px;
      display: flex;
      flex-direction: column;
    }
    .form-grid {
      display: grid;
      grid-template-columns: minmax(0, 1fr);
      gap: 6px 12px;
      align-items: start;
    }
    :host([compact]) .form-grid {
      gap: 5px 14px;
    }
    @container (inline-size >= 520px) {
      .form-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
    }
    .group-heading {
      grid-column: 1 / -1;
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--jc-text-muted);
      border-block-start: 1px solid var(--jc-border);
      padding-block-start: 6px;
      margin-block-start: 2px;
    }
    :host([compact]) .group-heading {
      padding-block-start: 5px;
      margin-block-start: 2px;
    }
    .field {
      display: grid;
      gap: 2px;
      min-inline-size: 0;
    }
    .field.span-full {
      grid-column: 1 / -1;
    }
    .field.field-bool {
      align-self: end;
      padding-block: 4px;
    }
    :host([compact]) .field.field-bool {
      align-self: center;
      padding-block: 2px;
    }
    :host([compact]) fieldset.radio-group {
      gap: 2px;
    }
    .help {
      font-size: 11px;
      line-height: 1.3;
      color: var(--jc-text-muted);
    }
    fieldset.radio-group {
      border: 0;
      margin: 0;
      padding: 0;
      display: grid;
      gap: 3px;
    }
    legend.radio-legend {
      font-size: var(--jc-text-xs, 12px);
      font-weight: 500;
      color: var(--jc-text);
      padding: 0;
      margin-block-end: 1px;
    }
    .radio-options {
      display: flex;
      flex-wrap: wrap;
      gap: 4px 14px;
    }
    label.radio-option {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      min-block-size: 24px;
      cursor: pointer;
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-text);
    }
    label.radio-option input[type="radio"] {
      inline-size: 16px;
      block-size: 16px;
      margin: 0;
      accent-color: var(--jc-accent);
      cursor: inherit;
    }
    label.radio-option input[type="radio"]:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 2px;
    }
    label.radio-option input[type="radio"]:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }
    @supports not (accent-color: var(--jc-accent)) {
      label.radio-option {
        position: relative;
        padding-inline-start: 24px;
      }
      label.radio-option input[type="radio"] {
        position: absolute;
        clip-path: inset(50%);
        overflow: hidden;
        width: 1px;
        height: 1px;
        margin: -1px;
        padding: 0;
        border: 0;
        white-space: nowrap;
      }
      label.radio-option input[type="radio"] + span::before {
        content: "";
        position: absolute;
        inset-inline-start: 0;
        inset-block-start: 50%;
        transform: translateY(-50%);
        inline-size: 16px;
        block-size: 16px;
        border-radius: 50%;
        border: 2px solid var(--jc-border);
        background: var(--jc-surface, #fff);
        box-sizing: border-box;
      }
      label.radio-option input[type="radio"]:checked + span::before {
        border-color: var(--jc-accent);
        background: radial-gradient(circle, var(--jc-accent) 0 4px, transparent 4.5px);
      }
      label.radio-option input[type="radio"]:focus-visible + span::before {
        outline: 2px solid var(--jc-accent);
        outline-offset: 2px;
      }
    }
    .field-warning {
      display: flex;
      align-items: flex-start;
      gap: 8px;
      border: 1px solid var(--jc-warn, #d97706);
      background: color-mix(in srgb, var(--jc-warn, #d97706) 12%, transparent);
      color: var(--jc-text);
      border-radius: var(--jc-radius-sm, 6px);
      padding: 6px 8px;
      font-size: 11px;
      line-height: 1.35;
    }
    .warning-icon {
      color: var(--jc-warn, #d97706);
      font-weight: 700;
      flex-shrink: 0;
    }
  `;

  constructor() {
    super();
    this.fields = [];
    this.value = {};
    this.readonly = false;
    this.compact = false;
    this.fillCode = false;
  }

  private effectiveValue(fieldName: string, vals: Record<string, unknown>): unknown {
    const raw = getByPath(vals, fieldName);
    if (raw !== undefined) return raw;
    return this.fields.find((f) => f.name === fieldName)?.default;
  }

  private matchesConditions(
    conds: SchemaFieldCondition[] | undefined,
    vals: Record<string, unknown>,
  ): boolean {
    if (!conds?.length) return true;
    return conds.every((cond) => {
      const actual = this.effectiveValue(cond.field, vals);
      return cond.values.some((expected) => expected === actual);
    });
  }

  private emitChange(field: SchemaFieldDef, nextVal: unknown) {
    if (this.readonly) return;
    let updated = setByPath(this.value ?? {}, field.name, nextVal);
    // Materialize defaults for visible_when conditions on legacy objects so saving stays consistent.
    if (field.visible_when?.length) {
      for (const cond of field.visible_when) {
        if (getByPath(updated, cond.field) === undefined) {
          const defVal = this.fields.find((f) => f.name === cond.field)?.default;
          if (defVal !== undefined) {
            updated = setByPath(updated, cond.field, defVal);
          }
        }
      }
    }
    this.dispatchEvent(
      new CustomEvent("jc-schema-change", {
        detail: { value: updated, field: field.name },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private renderWarning(f: SchemaFieldDef, vals: Record<string, unknown>) {
    if (!f.warning_message || !f.warning_when?.length || !this.matchesConditions(f.warning_when, vals)) {
      return nothing;
    }
    return html`
      <div class="field-warning" role="alert">
        <span class="warning-icon" aria-hidden="true">⚠</span>
        <span>${f.warning_message}</span>
      </div>
    `;
  }

  private isCodeField(f: SchemaFieldDef): boolean {
    return (
      f.type === "code" ||
      (f.type === "text" && f.name === "code" && Boolean(this.renderCodeField))
    );
  }

  private renderField(
    f: SchemaFieldDef,
    vals: Record<string, unknown>,
    showGroup: boolean,
    fillMode = false,
  ) {
    const cur = getByPath(vals, f.name) ?? f.default ?? "";
    const groupHeading = showGroup ? html`<div class="group-heading">${f.group}</div>` : nothing;
    const label = f.required ? `${f.label} *` : f.label;
    const helpEl = f.help ? html`<span class="help">${f.help}</span>` : nothing;
    const warnEl = this.renderWarning(f, vals);

    if (f.type === "radio" && f.options?.length) {
      const radioName = `${this.formID}-${f.name}`;
      const spanFull = Boolean(f.warning_message || f.options.length > 3);
      return html`
        ${groupHeading}
        <div class=${spanFull ? "field span-full" : "field"}>
          <fieldset class="radio-group">
            <legend class="radio-legend">${label}</legend>
            <div class="radio-options">
              ${f.options.map((opt, idx) => {
                const optID = `${radioName}-${idx}`;
                return html`
                  <label class="radio-option" for=${optID}>
                    <input
                      id=${optID}
                      type="radio"
                      name=${radioName}
                      .checked=${cur === opt.value}
                      ?disabled=${this.readonly}
                      @change=${() => this.emitChange(f, opt.value)}
                    />
                    <span>${opt.label}</span>
                  </label>
                `;
              })}
            </div>
          </fieldset>
          ${helpEl} ${warnEl}
        </div>
      `;
    }
    if (f.type === "boolean") {
      return html`
        ${groupHeading}
        <div class="field field-bool">
          <jc-checkbox
            variant="switch"
            .label=${f.label}
            .checked=${Boolean(cur)}
            ?disabled=${this.readonly}
            @jc-change=${(e: CustomEvent<{ checked: boolean }>) => this.emitChange(f, e.detail.checked)}
          ></jc-checkbox>
          ${helpEl} ${warnEl}
        </div>
      `;
    }
    if (f.type === "enum" && f.enum?.length) {
      return html`
        ${groupHeading}
        <div class=${f.warning_message ? "field span-full" : "field"}>
          <jc-select
            .label=${f.label}
            .value=${String(cur)}
            ?compact=${this.compact}
            ?disabled=${this.readonly}
            .options=${f.enum.map((opt) => ({ value: opt, label: opt }))}
            @jc-change=${(e: CustomEvent<{ value: string }>) => this.emitChange(f, e.detail.value)}
          ></jc-select>
          ${helpEl} ${warnEl}
        </div>
      `;
    }
    if (this.isCodeField(f)) {
      return html`
        ${groupHeading}
        <div class=${fillMode ? "field field-code" : "field span-full"}>
          ${this.renderCodeField
            ? this.renderCodeField(
                f,
                String(cur),
                (next) => this.emitChange(f, next),
                this.readonly,
              )
            : html`
                <jc-textarea
                  monospace
                  .label=${label}
                  .value=${String(cur)}
                  .rows=${14}
                  ?disabled=${this.readonly}
                  @jc-input=${(e: CustomEvent<{ value: string }>) =>
                    this.emitChange(f, e.detail.value)}
                ></jc-textarea>
              `}
          ${helpEl} ${warnEl}
        </div>
      `;
    }
    if (f.type === "text") {
      return html`
        ${groupHeading}
        <div class="field span-full">
          <jc-textarea
            .label=${f.label}
            .value=${String(cur)}
            ?compact=${this.compact}
            ?disabled=${this.readonly}
            @jc-input=${(e: CustomEvent<{ value: string }>) => this.emitChange(f, e.detail.value)}
          ></jc-textarea>
          ${helpEl} ${warnEl}
        </div>
      `;
    }
    return html`
      ${groupHeading}
      <div class="field">
        <jc-input
          .label=${label}
          .type=${f.type === "integer" ? "number" : "text"}
          .placeholder=${f.type === "secret-ref" ? "${secret:my_key}" : ""}
          .value=${String(cur)}
          ?compact=${this.compact}
          ?disabled=${this.readonly}
          @jc-input=${(e: CustomEvent<{ value: string }>) =>
            this.emitChange(f, f.type === "integer" ? Number(e.detail.value) : e.detail.value)}
        ></jc-input>
        ${helpEl} ${warnEl}
      </div>
    `;
  }

  render() {
    const vals = this.value ?? {};
    const visibleEntries: Array<{ field: SchemaFieldDef; showGroup: boolean }> = [];
    let lastGroup = "";
    for (const f of this.fields) {
      if (!this.matchesConditions(f.visible_when, vals)) continue;
      const showGroup = Boolean(f.group && f.group !== lastGroup);
      if (f.group) lastGroup = f.group;
      visibleEntries.push({ field: f, showGroup });
    }

    const useFillLayout = this.fillCode && visibleEntries.some((e) => this.isCodeField(e.field));
    if (!useFillLayout) {
      return html`<div class="form-grid">
        ${visibleEntries.map((e) => this.renderField(e.field, vals, e.showGroup))}
      </div>`;
    }

    const blocks: Array<
      | { kind: "grid"; entries: Array<{ field: SchemaFieldDef; showGroup: boolean }> }
      | { kind: "code"; entry: { field: SchemaFieldDef; showGroup: boolean } }
    > = [];
    for (const entry of visibleEntries) {
      if (this.isCodeField(entry.field)) {
        blocks.push({ kind: "code", entry });
      } else {
        const last = blocks[blocks.length - 1];
        if (last && last.kind === "grid") {
          last.entries.push(entry);
        } else {
          blocks.push({ kind: "grid", entries: [entry] });
        }
      }
    }

    return html`<div class="form-fill-layout">
      ${blocks.map((b) =>
        b.kind === "grid"
          ? html`<div class="form-grid">
              ${b.entries.map((e) => this.renderField(e.field, vals, e.showGroup))}
            </div>`
          : this.renderField(b.entry.field, vals, b.entry.showGroup, true),
      )}
    </div>`;
  }
}

if (!customElements.get("jc-schema-form")) {
  customElements.define("jc-schema-form", JcSchemaForm);
}
