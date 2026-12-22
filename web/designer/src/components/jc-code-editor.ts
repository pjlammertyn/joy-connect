// SPDX-License-Identifier: MPL-2.0

import { css, html, LitElement, nothing, type PropertyValues } from "lit";
import type { LintScriptFinding } from "../../../packages/core/src/index.js";
import type { LuaEditorHandle } from "./cm6-lua-loader.js";

export class JcCodeEditor extends LitElement {
  static override properties = {
    value: { type: String },
    label: { type: String },
    readonly: { type: Boolean },
    findings: { attribute: false },
    breakpoints: { attribute: false },
    activeLine: { type: Number },
    loading: { type: Boolean, state: true },
  };

  declare value: string;
  declare label: string;
  declare readonly: boolean;
  declare findings: readonly LintScriptFinding[];
  declare breakpoints: readonly number[];
  declare activeLine: number | null;
  declare loading: boolean;

  private handle: LuaEditorHandle | null = null;
  private mountToken = 0;

  static override styles = css`
    :host {
      display: block;
    }
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
      margin-bottom: 0.35rem;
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
    .cm-host {
      min-height: 220px;
    }
    .loading-note {
      padding: 0.75rem;
      border: 1px solid var(--jc-border, #d0d7de);
      border-radius: var(--jc-radius-md, 6px);
      font-size: 0.85rem;
      color: var(--jc-text-muted, #57606a);
    }
  `;

  constructor() {
    super();
    this.value = "";
    this.label = "Lua Source";
    this.readonly = false;
    this.findings = [];
    this.breakpoints = [];
    this.activeLine = null;
    this.loading = true;
  }

  protected override async firstUpdated(): Promise<void> {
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
      this.handle = mountLuaEditor({
        parent: host,
        root: this.shadowRoot ?? undefined,
        value: this.value ?? "",
        readonly: Boolean(this.readonly),
        ariaLabel: this.label || "Lua script editor",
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
    if (!this.handle) {
      return;
    }
    if (changed.has("value")) {
      this.handle.updateDoc(this.value ?? "");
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

  override render() {
    const bpCount = (this.breakpoints ?? []).length;
    return html`
      <div class="header">
        <label class="editor-label" id="editor-label">${this.label}</label>
        ${bpCount > 0
          ? html`<span class="bp-summary" aria-live="polite"
              >Breakpoints: ${this.breakpoints.join(", ")}</span
            >`
          : nothing}
      </div>
      ${this.loading ? html`<div class="loading-note">Loading Lua editor…</div>` : nothing}
      <div class="cm-host" role="region" aria-labelledby="editor-label"></div>
    `;
  }
}

if (!customElements.get("jc-code-editor")) {
  customElements.define("jc-code-editor", JcCodeEditor);
}
