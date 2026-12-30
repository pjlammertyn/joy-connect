// SPDX-License-Identifier: MPL-2.0

import { css, html, LitElement, nothing, type PropertyValues } from "lit";
import type { LintScriptFinding } from "../../../packages/core/src/index.js";
import type { LuaEditorHandle } from "./cm6-lua-loader.js";
import {
  LUA_SNIPPET_CATEGORIES,
  filterSnippets,
  variablesForContext,
  type LuaScriptContext,
} from "./lua-reference-snippets.js";

const LUA_SNIPPET_MIME = "application/x-jc-lua-snippet";

export class JcCodeEditor extends LitElement {
  static override properties = {
    value: { type: String },
    label: { type: String },
    language: { type: String },
    readonly: { type: Boolean },
    findings: { attribute: false },
    breakpoints: { attribute: false },
    activeLine: { type: Number },
    height: { type: String },
    fill: { type: Boolean, reflect: true },
    scriptContext: { type: String, attribute: "script-context" },
    showReference: { type: Boolean, attribute: "show-reference" },
    loading: { type: Boolean, state: true },
    referenceOpen: { type: Boolean, state: true },
    refCategory: { type: String, state: true },
    refQuery: { type: String, state: true },
  };

  declare value: string;
  declare label: string;
  declare language: "lua" | "js" | "yaml";
  declare readonly: boolean;
  declare findings: readonly LintScriptFinding[];
  declare breakpoints: readonly number[];
  declare activeLine: number | null;
  declare height: string;
  declare fill: boolean;
  declare scriptContext: LuaScriptContext;
  declare showReference: boolean;
  declare loading: boolean;
  declare referenceOpen: boolean;
  declare refCategory: string;
  declare refQuery: string;

  private handle: LuaEditorHandle | null = null;
  private mountToken = 0;

  static override styles = css`
    :host {
      display: block;
      container-type: inline-size;
    }
    :host([fill]) {
      display: flex;
      flex-direction: column;
      flex: 1 1 auto;
      min-block-size: 0;
      --jc-editor-height: 100%;
      --jc-editor-min-height: 240px;
      --jc-editor-max-height: none;
      --jc-editor-flex: 1 1 auto;
      --jc-editor-resize: none;
    }
    :host([fill]) .header {
      flex-shrink: 0;
    }
    :host([fill]) .editor-shell {
      flex: 1 1 auto;
      min-block-size: 0;
      grid-template-rows: minmax(0, 1fr);
    }
    :host([fill]) .editor-shell.has-ref {
      grid-template-rows: minmax(240px, 1fr) minmax(160px, 34%);
    }
    @container (inline-size >= 680px) {
      :host([fill]) .editor-shell.has-ref {
        grid-template-rows: minmax(0, 1fr);
      }
    }
    :host([fill]) .editor-pane {
      display: flex;
      flex-direction: column;
      min-block-size: 0;
    }
    :host([fill]) .cm-host {
      flex: 1 1 auto;
      min-block-size: 240px;
      display: flex;
      flex-direction: column;
    }
    :host([fill]) .ref-panel {
      height: auto;
      min-height: 0;
      max-height: none;
      min-block-size: 0;
    }
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
      margin-bottom: 0.35rem;
      flex-wrap: wrap;
    }
    .header-meta {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      flex-wrap: wrap;
    }
    .editor-label {
      font-size: 0.85rem;
      font-weight: 600;
      color: var(--jc-text-muted, #57606a);
    }
    .bp-summary {
      font-size: 0.78rem;
      color: var(--jc-danger, #cf222e);
      font-family: var(--jc-font-mono, ui-monospace, monospace);
    }
    .ref-toggle {
      font: inherit;
      font-size: 0.76rem;
      font-weight: 500;
      padding: 2px 8px;
      border-radius: var(--jc-radius-sm, 4px);
      border: 1px solid var(--jc-border, #d0d7de);
      background: var(--jc-surface-2, #edf1f7);
      color: var(--jc-text, #1f2328);
      cursor: pointer;
      transition: background-color 120ms ease-out, scale 120ms ease-out;
    }
    .ref-toggle:hover {
      border-color: var(--jc-accent, #0f5bd8);
    }
    .ref-toggle:active {
      scale: 0.97;
    }
    .ref-toggle:focus-visible {
      outline: 2px solid var(--jc-accent, #0f5bd8);
      outline-offset: 2px;
    }
    .editor-shell {
      display: grid;
      grid-template-columns: minmax(0, 1fr);
      gap: 8px;
      align-items: stretch;
    }
    @container (inline-size >= 680px) {
      .editor-shell.has-ref {
        grid-template-columns: minmax(0, 1fr) 256px;
      }
    }
    .editor-pane {
      min-inline-size: 0;
    }
    .cm-host {
      min-height: 280px;
    }
    .loading-note {
      padding: 0.75rem;
      border: 1px solid var(--jc-border, #d0d7de);
      border-radius: var(--jc-radius-md, 6px);
      font-size: 0.85rem;
      color: var(--jc-text-muted, #57606a);
    }
    .ref-panel {
      display: flex;
      flex-direction: column;
      height: var(--jc-editor-height, 420px);
      min-height: 280px;
      max-height: 78dvh;
      border: 1px solid var(--jc-border, #d0d7de);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface, #ffffff);
      overflow: hidden;
      font-size: 12px;
    }
    .ref-head {
      padding: 6px 8px;
      background: var(--jc-surface-2, #edf1f7);
      border-bottom: 1px solid var(--jc-border, #d0d7de);
      display: grid;
      gap: 5px;
    }
    .ref-head-title {
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--jc-text-muted, #57606a);
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .ref-head-hint {
      font-weight: 400;
      text-transform: none;
      letter-spacing: 0;
    }
    .ref-select,
    .ref-search {
      font: inherit;
      font-size: 12px;
      color: var(--jc-text, #1f2328);
      background: var(--jc-surface, #ffffff);
      border: 1px solid var(--jc-border, #d0d7de);
      border-radius: var(--jc-radius-sm, 4px);
      padding: 3px 6px;
      inline-size: 100%;
      box-sizing: border-box;
    }
    .ref-select:focus-visible,
    .ref-search:focus-visible {
      outline: 2px solid var(--jc-accent, #0f5bd8);
      outline-offset: 1px;
    }
    .ref-list {
      flex: 1 1 auto;
      min-height: 0;
      overflow-y: auto;
      padding: 4px;
      display: grid;
      gap: 3px;
      align-content: start;
    }
    .ref-item {
      font: inherit;
      color: var(--jc-text, #1f2328);
      background: transparent;
      border: 1px solid transparent;
      border-radius: var(--jc-radius-sm, 4px);
      padding: 4px 6px;
      text-align: left;
      cursor: grab;
      display: grid;
      gap: 1px;
      transition: background-color 120ms ease-out, border-color 120ms ease-out, scale 120ms ease-out;
    }
    .ref-item:hover {
      background: var(--jc-surface-2, #edf1f7);
      border-color: var(--jc-border, #d0d7de);
    }
    .ref-item:active {
      cursor: grabbing;
      scale: 0.99;
    }
    .ref-item:focus-visible {
      outline: 2px solid var(--jc-accent, #0f5bd8);
      outline-offset: 1px;
    }
    .ref-item-title {
      font-size: 12px;
      font-weight: 500;
      line-height: 1.25;
    }
    .ref-item-cat {
      font-size: 10px;
      color: var(--jc-text-muted, #57606a);
      line-height: 1.2;
    }
    .ref-empty {
      padding: 8px;
      font-size: 11px;
      color: var(--jc-text-muted, #57606a);
      text-align: center;
    }
    .ref-vars {
      flex-shrink: 0;
      border-top: 1px solid var(--jc-border, #d0d7de);
      background: var(--jc-surface-2, #edf1f7);
      max-height: 36%;
      display: flex;
      flex-direction: column;
      min-height: 0;
    }
    .ref-vars-title {
      padding: 4px 8px;
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--jc-text-muted, #57606a);
      border-bottom: 1px solid var(--jc-border, #d0d7de);
    }
    .ref-vars-list {
      overflow-y: auto;
      padding: 4px;
      display: flex;
      flex-wrap: wrap;
      gap: 4px;
    }
    .ref-var-item {
      font-family: var(--jc-font-mono, ui-monospace, monospace);
      font-size: 11px;
      color: var(--jc-text, #1f2328);
      background: var(--jc-surface, #ffffff);
      border: 1px solid var(--jc-border, #d0d7de);
      border-radius: var(--jc-radius-sm, 4px);
      padding: 2px 6px;
      cursor: grab;
      transition: border-color 120ms ease-out, scale 120ms ease-out;
    }
    .ref-var-item:hover {
      border-color: var(--jc-accent, #0f5bd8);
    }
    .ref-var-item:active {
      cursor: grabbing;
      scale: 0.97;
    }
    .ref-var-item:focus-visible {
      outline: 2px solid var(--jc-accent, #0f5bd8);
      outline-offset: 1px;
    }
  `;

  constructor() {
    super();
    this.value = "";
    this.label = "Lua Source";
    this.language = "lua";
    this.readonly = false;
    this.findings = [];
    this.breakpoints = [];
    this.activeLine = null;
    this.height = "";
    this.fill = false;
    this.scriptContext = "any";
    this.showReference = true;
    this.loading = true;
    this.referenceOpen = true;
    this.refCategory = "All";
    this.refQuery = "";
  }

  private get normalizedLanguage(): "lua" | "js" | "yaml" {
    const raw = (this.language ?? "lua").toLowerCase().trim();
    if (raw === "yaml") return "yaml";
    if (raw === "js" || raw === "javascript") return "js";
    return "lua";
  }

  private syncEditorHeight(): void {
    if (!this.fill && this.height) {
      this.style.setProperty("--jc-editor-height", this.height);
    } else {
      this.style.removeProperty("--jc-editor-height");
    }
  }

  protected override async firstUpdated(): Promise<void> {
    this.syncEditorHeight();
    const token = ++this.mountToken;
    const host = this.renderRoot.querySelector(".cm-host") as HTMLElement | null;
    if (!host) {
      return;
    }
    try {
      const { mountLuaEditor } = await import("./cm6-lua-loader.js");
      if (!this.isConnected || token !== this.mountToken) {
        return;
      }
      const lang = this.normalizedLanguage;
      const defaultAria =
        lang === "yaml" ? "YAML configuration" : lang === "js" ? "JavaScript script editor" : "Lua script editor";
      this.handle = mountLuaEditor({
        parent: host,
        root: this.shadowRoot ?? undefined,
        value: this.value ?? "",
        language: lang,
        readonly: Boolean(this.readonly),
        ariaLabel: this.label || defaultAria,
        breakpoints: this.breakpoints ?? [],
        activeLine: this.activeLine ?? null,
        findings: this.findings ?? [],
        onChange: (next) => {
          this.value = next;
          this.dispatchEvent(
            new CustomEvent("jc-input", {
              detail: { value: next },
              bubbles: true,
              composed: true,
            }),
          );
        },
        onToggleBreakpoint: (line) => {
          const set = new Set(this.breakpoints ?? []);
          if (set.has(line)) {
            set.delete(line);
          } else {
            set.add(line);
          }
          const updated = [...set].sort((a, b) => a - b);
          this.breakpoints = updated;
          this.handle?.setBreakpoints(updated);
          this.dispatchEvent(
            new CustomEvent("jc-breakpoint-toggle", {
              detail: { line, breakpoints: updated },
              bubbles: true,
              composed: true,
            }),
          );
        },
      });
    } finally {
      this.loading = false;
    }
  }

  protected override updated(changed: PropertyValues<this>): void {
    if (changed.has("height") || changed.has("fill")) {
      this.syncEditorHeight();
    }
    if (!this.handle) {
      return;
    }
    if (changed.has("value")) {
      this.handle.updateDoc(this.value ?? "");
    }
    if (changed.has("language")) {
      this.handle.setLanguage(this.normalizedLanguage);
    }
    if (changed.has("readonly")) {
      this.handle.setReadOnly(Boolean(this.readonly));
    }
    if (changed.has("findings")) {
      this.handle.setDiagnostics(this.findings ?? []);
    }
    if (changed.has("breakpoints")) {
      this.handle.setBreakpoints(this.breakpoints ?? []);
    }
    if (changed.has("activeLine")) {
      this.handle.setActiveLine(this.activeLine ?? null);
    }
  }

  override disconnectedCallback(): void {
    this.mountToken++;
    this.handle?.destroy();
    this.handle = null;
    super.disconnectedCallback();
  }

  insertText(snippet: string): void {
    if (this.readonly) {
      return;
    }
    if (this.handle) {
      this.handle.insertAtCursor(snippet);
      return;
    }
    const next = this.value ? `${this.value}\n${snippet}` : snippet;
    this.value = next;
    this.dispatchEvent(
      new CustomEvent("jc-input", {
        detail: { value: next },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private onSnippetDragStart(ev: DragEvent, code: string): void {
    if (!ev.dataTransfer) return;
    ev.dataTransfer.effectAllowed = "copy";
    ev.dataTransfer.setData(LUA_SNIPPET_MIME, code);
    ev.dataTransfer.setData("text/plain", code);
  }

  override render() {
    const lang = this.normalizedLanguage;
    const scriptLang = lang === "js" ? "js" : "lua";
    const langLabel = lang === "js" ? "JavaScript" : "Lua";
    const bpCount = (this.breakpoints ?? []).length;
    const canShowRef = !this.readonly && this.showReference && lang !== "yaml";
    const refVisible = canShowRef && this.referenceOpen;
    const showHeader = Boolean(this.label) || canShowRef;
    const snippets = refVisible ? filterSnippets(this.refCategory, this.refQuery, scriptLang) : [];
    const vars = refVisible ? variablesForContext(this.scriptContext, scriptLang) : [];

    return html`
      ${showHeader
        ? html`
            <div class="header">
              <label class="editor-label" id="editor-label">${this.label}</label>
              <div class="header-meta">
                ${bpCount > 0
                  ? html`<span class="bp-summary" aria-live="polite"
                      >Breakpoints: ${this.breakpoints.join(", ")}</span
                    >`
                  : nothing}
                ${canShowRef
                  ? html`<button
                      type="button"
                      class="ref-toggle"
                      aria-expanded=${String(this.referenceOpen)}
                      @click=${() => {
                        this.referenceOpen = !this.referenceOpen;
                      }}
                    >
                      ${this.referenceOpen ? "Hide Reference" : "Reference"}
                    </button>`
                  : nothing}
              </div>
            </div>
          `
        : nothing}
      <div class=${refVisible ? "editor-shell has-ref" : "editor-shell"}>
        <div class="editor-pane">
          ${this.loading
            ? html`<div class="loading-note">${lang === "yaml" ? "Loading YAML viewer…" : `Loading ${langLabel} editor…`}</div>`
            : nothing}
          <div
            class="cm-host"
            role="region"
            aria-labelledby=${this.label ? "editor-label" : nothing}
            aria-label=${!this.label ? (lang === "yaml" ? "YAML configuration" : `${langLabel} script editor`) : nothing}
          ></div>
        </div>
        ${refVisible
          ? html`
              <aside class="ref-panel" aria-label=${`${langLabel} Reference and Available Variables`}>
                <div class="ref-head">
                  <div class="ref-head-title">
                    <span>Reference</span>
                    <span class="ref-head-hint">Drag or click</span>
                  </div>
                  <select
                    class="ref-select"
                    aria-label="Filter reference category"
                    .value=${this.refCategory}
                    @change=${(ev: Event) => {
                      this.refCategory = (ev.target as HTMLSelectElement).value;
                    }}
                  >
                    <option value="All">All</option>
                    ${LUA_SNIPPET_CATEGORIES.map((cat) => html`<option value=${cat}>${cat}</option>`)}
                  </select>
                  <input
                    type="search"
                    class="ref-search"
                    placeholder="Filter utilities..."
                    aria-label="Filter reference utilities"
                    .value=${this.refQuery}
                    @input=${(ev: Event) => {
                      this.refQuery = (ev.target as HTMLInputElement).value;
                    }}
                  />
                </div>
                <div class="ref-list" role="list">
                  ${snippets.length === 0
                    ? html`<div class="ref-empty">No matching utilities.</div>`
                    : snippets.map(
                        (s) => html`
                          <button
                            type="button"
                            class="ref-item"
                            role="listitem"
                            draggable="true"
                            title=${`${s.description}\n\n${s.code.trim()}`}
                            @dragstart=${(ev: DragEvent) => this.onSnippetDragStart(ev, s.code)}
                            @click=${() => this.insertText(s.code)}
                          >
                            <span class="ref-item-title">${s.title}</span>
                            ${this.refCategory === "All"
                              ? html`<span class="ref-item-cat">${s.category}</span>`
                              : nothing}
                          </button>
                        `,
                      )}
                </div>
                ${vars.length > 0
                  ? html`
                      <div class="ref-vars">
                        <div class="ref-vars-title">Available Variables</div>
                        <div class="ref-vars-list" role="list">
                          ${vars.map(
                            (v) => html`
                              <button
                                type="button"
                                class="ref-var-item"
                                role="listitem"
                                draggable="true"
                                title=${v.description}
                                @dragstart=${(ev: DragEvent) => this.onSnippetDragStart(ev, v.insert)}
                                @click=${() => this.insertText(v.insert)}
                              >
                                ${v.label}
                              </button>
                            `,
                          )}
                        </div>
                      </div>
                    `
                  : nothing}
              </aside>
            `
          : nothing}
      </div>
    `;
  }
}

if (!customElements.get("jc-code-editor")) {
  customElements.define("jc-code-editor", JcCodeEditor);
}
