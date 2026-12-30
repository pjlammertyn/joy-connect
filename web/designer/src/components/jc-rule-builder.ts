// SPDX-License-Identifier: MPL-2.0

import { css, html, LitElement, nothing } from "lit";
import {
  compileFilterRulesToJS,
  compileFilterRulesToLua,
  compileTransformRulesToJS,
  compileTransformRulesToLua,
  type FilterOp,
  type FilterRule,
  type RuleCompileResult,
  type TransformRule,
  type TransformRuleKind,
} from "../../../packages/core/src/index.js";

const TRANSFORM_KINDS: { value: TransformRuleKind; label: string }[] = [
  { value: "map", label: "Map Field (Copy Path)" },
  { value: "constant", label: "Set Constant" },
  { value: "copy_to_map", label: "Copy to Flow Map" },
  { value: "metadata", label: "Index Metadata Column" },
  { value: "lookup", label: "Lookup Table" },
  { value: "replace", label: "Regex Replace" },
  { value: "case_trim", label: "Case / Trim" },
  { value: "date_reformat", label: "Date Reformat" },
  { value: "delete", label: "Delete Path" },
];

const FILTER_OPS: { value: FilterOp; label: string }[] = [
  { value: "eq", label: "Equals (==)" },
  { value: "ne", label: "Not Equals (~=)" },
  { value: "in", label: "In Set" },
  { value: "matches", label: "Regex Matches" },
  { value: "exists", label: "Path Exists" },
  { value: "empty", label: "Path Empty" },
];

const CASE_OPS = [
  { value: "upper", label: "Uppercase" },
  { value: "lower", label: "Lowercase" },
  { value: "trim", label: "Trim Whitespace" },
];

export class JcRuleBuilder extends LitElement {
  static override properties = {
    mode: { type: String },
    language: { type: String },
    metadataColumns: { attribute: false },
    transformRules: { attribute: false },
    filterRules: { attribute: false },
    combinator: { type: String, state: true },
  };

  declare mode: "transformer" | "filter";
  declare language: "lua" | "js";
  declare metadataColumns: string[];
  declare transformRules: TransformRule[];
  declare filterRules: FilterRule[];
  declare combinator: "all" | "any";

  static override styles = css`
    :host {
      display: grid;
      gap: 0.75rem;
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
    }
    .rule-card {
      border: 1px solid var(--jc-border, #d0d7de);
      border-radius: var(--jc-radius-md, 6px);
      padding: 0.75rem;
      display: grid;
      gap: 0.5rem;
      background: var(--jc-surface, #ffffff);
    }
    .rule-row {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: end;
    }
    .rule-row > jc-input,
    .rule-row > jc-select {
      flex: 1 1 150px;
      min-inline-size: 0;
    }
    .rule-row > jc-button {
      flex: 0 0 auto;
    }
    .errors {
      color: var(--jc-err, #cf222e);
      font-size: 0.85rem;
      display: grid;
      gap: 0.25rem;
    }
    .preview {
      margin: 0;
      padding: 0.75rem;
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-border, #d0d7de);
      background: var(--jc-surface-muted, #f6f8fa);
      font-family: var(--jc-font-mono, ui-monospace, monospace);
      font-size: 12.5px;
      overflow-x: auto;
      white-space: pre;
    }
  `;

  constructor() {
    super();
    this.mode = "transformer";
    this.language = "lua";
    this.metadataColumns = [];
    this.transformRules = [
      { kind: "map", srcPath: "PID.5.1", dstPath: "PID.5.1", defaultValue: "" },
    ];
    this.filterRules = [
      { path: "MSH.9.1", op: "eq", values: ["ADT"] },
    ];
    this.combinator = "all";
  }

  private compile(): RuleCompileResult {
    if (this.language === "js") {
      if (this.mode === "filter") {
        return compileFilterRulesToJS(this.filterRules, this.combinator);
      }
      return compileTransformRulesToJS(this.transformRules, this.metadataColumns);
    }
    if (this.mode === "filter") {
      return compileFilterRulesToLua(this.filterRules, this.combinator);
    }
    return compileTransformRulesToLua(this.transformRules, this.metadataColumns);
  }

  private updateTransformRule(idx: number, patch: Partial<TransformRule>): void {
    this.transformRules = this.transformRules.map((r, i) => (i === idx ? { ...r, ...patch } : r));
  }

  private removeTransformRule(idx: number): void {
    this.transformRules = this.transformRules.filter((_, i) => i !== idx);
  }

  private addTransformRule(): void {
    this.transformRules = [
      ...this.transformRules,
      { kind: "map", srcPath: "PID.3.1", dstPath: "PID.3.1" },
    ];
  }

  private updateFilterRule(idx: number, patch: Partial<FilterRule>): void {
    this.filterRules = this.filterRules.map((r, i) => (i === idx ? { ...r, ...patch } : r));
  }

  private removeFilterRule(idx: number): void {
    this.filterRules = this.filterRules.filter((_, i) => i !== idx);
  }

  private addFilterRule(): void {
    this.filterRules = [
      ...this.filterRules,
      { path: "MSH.9.2", op: "eq", values: ["A01"] },
    ];
  }

  private applyCompiledLua(): void {
    const compiled = this.compile();
    if (compiled.errors.length > 0) {
      return;
    }
    this.dispatchEvent(
      new CustomEvent("jc-apply-lua", {
        detail: { code: compiled.code, kind: this.mode, language: this.language },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private renderTransformRow(rule: TransformRule, idx: number) {
    const needsSrc = ["map", "copy_to_map", "metadata", "lookup"].includes(rule.kind);
    const needsDst = ["map", "constant", "lookup", "replace", "case_trim", "date_reformat", "delete"].includes(rule.kind);
    return html`
      <div class="rule-card">
        <div class="rule-row">
          <jc-select
            label=${`Rule #${idx + 1} Action`}
            .value=${rule.kind}
            .options=${TRANSFORM_KINDS}
            @jc-change=${(e: CustomEvent<{ value: string }>) =>
              this.updateTransformRule(idx, { kind: e.detail.value as TransformRuleKind })}
          ></jc-select>
          ${needsSrc
            ? html`<jc-input
                label="Source Path"
                .value=${rule.srcPath ?? ""}
                @jc-input=${(e: CustomEvent<{ value: string }>) =>
                  this.updateTransformRule(idx, { srcPath: e.detail.value })}
              ></jc-input>`
            : nothing}
          ${needsDst
            ? html`<jc-input
                label=${rule.kind === "delete" ? "Target Path" : "Destination Path"}
                .value=${rule.dstPath ?? rule.srcPath ?? ""}
                @jc-input=${(e: CustomEvent<{ value: string }>) =>
                  this.updateTransformRule(idx, { dstPath: e.detail.value })}
              ></jc-input>`
            : nothing}
          ${rule.kind === "constant"
            ? html`<jc-input
                label="Constant Value"
                .value=${rule.value ?? ""}
                @jc-input=${(e: CustomEvent<{ value: string }>) =>
                  this.updateTransformRule(idx, { value: e.detail.value })}
              ></jc-input>`
            : nothing}
          ${rule.kind === "map" || rule.kind === "lookup"
            ? html`<jc-input
                label="Default Value"
                .value=${rule.defaultValue ?? ""}
                @jc-input=${(e: CustomEvent<{ value: string }>) =>
                  this.updateTransformRule(idx, { defaultValue: e.detail.value })}
              ></jc-input>`
            : nothing}
          ${rule.kind === "copy_to_map" || rule.kind === "metadata"
            ? html`<jc-input
                label=${rule.kind === "metadata" ? "Metadata Column" : "Flow Map Key"}
                .value=${rule.key ?? ""}
                @jc-input=${(e: CustomEvent<{ value: string }>) =>
                  this.updateTransformRule(idx, { key: e.detail.value })}
              ></jc-input>`
            : nothing}
          ${rule.kind === "lookup"
            ? html`<jc-input
                label="Lookup Table"
                .value=${rule.table ?? ""}
                @jc-input=${(e: CustomEvent<{ value: string }>) =>
                  this.updateTransformRule(idx, { table: e.detail.value })}
              ></jc-input>`
            : nothing}
          ${rule.kind === "replace"
            ? html`<jc-input
                label="Regex Pattern"
                .value=${rule.pattern ?? ""}
                @jc-input=${(e: CustomEvent<{ value: string }>) =>
                  this.updateTransformRule(idx, { pattern: e.detail.value })}
              ></jc-input>
              <jc-input
                label="Replacement"
                .value=${rule.replacement ?? ""}
                @jc-input=${(e: CustomEvent<{ value: string }>) =>
                  this.updateTransformRule(idx, { replacement: e.detail.value })}
              ></jc-input>`
            : nothing}
          ${rule.kind === "case_trim"
            ? html`<jc-select
                label="Operation"
                .value=${rule.caseOp ?? "upper"}
                .options=${CASE_OPS}
                @jc-change=${(e: CustomEvent<{ value: string }>) =>
                  this.updateTransformRule(idx, { caseOp: e.detail.value as "upper" | "lower" | "trim" })}
              ></jc-select>`
            : nothing}
          ${rule.kind === "date_reformat"
            ? html`<jc-input
                label="Target Layout"
                .value=${rule.toLayout ?? "2006-01-02"}
                @jc-input=${(e: CustomEvent<{ value: string }>) =>
                  this.updateTransformRule(idx, { toLayout: e.detail.value })}
              ></jc-input>`
            : nothing}
          <jc-button variant="ghost" size="sm" @click=${() => this.removeTransformRule(idx)}>
            Remove
          </jc-button>
        </div>
      </div>
    `;
  }

  private renderFilterRow(rule: FilterRule, idx: number) {
    const needsValues = rule.op === "eq" || rule.op === "ne" || rule.op === "in";
    return html`
      <div class="rule-card">
        <div class="rule-row">
          <jc-input
            label=${`Rule #${idx + 1} Path`}
            .value=${rule.path}
            @jc-input=${(e: CustomEvent<{ value: string }>) =>
              this.updateFilterRule(idx, { path: e.detail.value })}
          ></jc-input>
          <jc-select
            label="Condition"
            .value=${rule.op}
            .options=${FILTER_OPS}
            @jc-change=${(e: CustomEvent<{ value: string }>) =>
              this.updateFilterRule(idx, { op: e.detail.value as FilterOp })}
          ></jc-select>
          ${needsValues
            ? html`<jc-input
                label=${rule.op === "in" ? "Values (comma separated)" : "Match Value"}
                .value=${rule.values.join(", ")}
                @jc-input=${(e: CustomEvent<{ value: string }>) =>
                  this.updateFilterRule(idx, {
                    values: e.detail.value
                      .split(",")
                      .map((v) => v.trim())
                      .filter(Boolean),
                  })}
              ></jc-input>`
            : nothing}
          ${rule.op === "matches"
            ? html`<jc-input
                label="Regex Pattern"
                .value=${rule.pattern ?? ""}
                @jc-input=${(e: CustomEvent<{ value: string }>) =>
                  this.updateFilterRule(idx, { pattern: e.detail.value })}
              ></jc-input>`
            : nothing}
          <jc-button variant="ghost" size="sm" @click=${() => this.removeFilterRule(idx)}>
            Remove
          </jc-button>
        </div>
      </div>
    `;
  }

  override render() {
    const compiled = this.compile();
    return html`
      <div class="toolbar">
        <strong>${this.mode === "filter" ? "Visual Filter Rules" : "Visual Transformer Rules"}</strong>
        <div class="toolbar">
          ${this.mode === "filter"
            ? html`<jc-select
                aria-label="Rule combinator"
                .value=${this.combinator}
                .options=${[
                  { value: "all", label: "Match ALL (AND)" },
                  { value: "any", label: "Match ANY (OR)" },
                ]}
                @jc-change=${(e: CustomEvent<{ value: string }>) =>
                  (this.combinator = e.detail.value === "any" ? "any" : "all")}
              ></jc-select>`
            : nothing}
          <jc-button
            variant="secondary"
            size="sm"
            @click=${() => (this.mode === "filter" ? this.addFilterRule() : this.addTransformRule())}
          >
            Add Rule
          </jc-button>
          <jc-button
            variant="primary"
            size="sm"
            ?disabled=${compiled.errors.length > 0}
            @click=${() => this.applyCompiledLua()}
          >
            Convert to Script
          </jc-button>
        </div>
      </div>

      ${this.mode === "filter"
        ? this.filterRules.map((r, i) => this.renderFilterRow(r, i))
        : this.transformRules.map((r, i) => this.renderTransformRow(r, i))}

      ${compiled.errors.length > 0
        ? html`<div class="errors" role="alert">
            ${compiled.errors.map((err) => html`<div>${err}</div>`)}
          </div>`
        : nothing}

      <pre class="preview" aria-label=${`Compiled ${this.language === "js" ? "JavaScript" : "Lua"} preview`}>${compiled.code}</pre>
    `;
  }
}

if (!customElements.get("jc-rule-builder")) {
  customElements.define("jc-rule-builder", JcRuleBuilder);
}
