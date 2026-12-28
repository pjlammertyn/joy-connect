// SPDX-License-Identifier: MPL-2.0
// Visual HL7 v2 segment/field/component tree viewer (SPEC.md §10.3).

import { LitElement, css, html, nothing } from "lit";
import { parseHL7Message, type HL7Field, type HL7Segment } from "../hl7/hl7-parser.js";

export class JcHl7Viewer extends LitElement {
  static properties = {
    raw: { type: String },
    filterText: { type: String, state: true },
    expandedKeys: { attribute: false },
    copiedPath: { type: String, state: true },
  };

  declare raw: string;
  declare filterText: string;
  declare expandedKeys: Set<string>;
  declare copiedPath: string;

  static styles = css`
    :host {
      position: relative;
      display: grid;
      gap: 8px;
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: flex-end;
      gap: 8px;
    }
    .tree {
      list-style: none;
      margin: 0;
      padding: 8px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      display: grid;
      gap: 4px;
      max-block-size: 420px;
      overflow: auto;
      font-family: var(--jc-font-mono, monospace);
      font-size: var(--jc-text-xs, 12px);
    }
    .seg-item {
      display: grid;
      gap: 4px;
    }
    .seg-row,
    .field-row,
    .comp-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      min-block-size: 26px;
    }
    .field-list,
    .comp-list {
      list-style: none;
      margin: 0;
      padding-inline-start: 20px;
      display: grid;
      gap: 2px;
    }
    button.toggle-btn,
    button.path-btn {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      min-block-size: 24px;
      padding: 2px 8px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      background: var(--jc-surface);
      color: var(--jc-text);
      font-family: var(--jc-font-mono, monospace);
      font-size: 12px;
      cursor: pointer;
    }
    button.toggle-btn:hover,
    button.path-btn:hover {
      border-color: var(--jc-accent);
    }
    button.toggle-btn:focus-visible,
    button.path-btn:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 2px;
    }
    button.path-btn {
      color: var(--jc-accent);
      font-weight: 600;
    }
    .seg-badge {
      font-weight: 700;
    }
    .dict-name {
      font-family: var(--jc-font-sans, system-ui);
      color: var(--jc-text-muted);
      font-size: 11px;
    }
    .val-text {
      color: var(--jc-text);
      word-break: break-all;
    }
    .sr-only {
      position: absolute;
      inline-size: 1px;
      block-size: 1px;
      overflow: hidden;
      clip-path: inset(50%);
      white-space: nowrap;
    }
  `;

  constructor() {
    super();
    this.raw = "";
    this.filterText = "";
    this.expandedKeys = new Set(["seg-0", "seg-1"]);
    this.copiedPath = "";
  }

  private toggleKey(key: string) {
    const next = new Set(this.expandedKeys);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    this.expandedKeys = next;
  }

  private expandAll(segs: HL7Segment[]) {
    const next = new Set<string>();
    for (const s of segs) {
      next.add(`seg-${s.index}`);
      for (const f of s.fields) {
        if (f.repetitions.length > 1 || f.repetitions.some((r) => r.components.length > 0)) {
          next.add(`fld-${s.index}-${f.index}`);
        }
      }
    }
    this.expandedKeys = next;
  }

  private collapseAll() {
    this.expandedKeys = new Set();
  }

  private onSelectPath(path: string, value: string, fieldName: string) {
    this.copiedPath = path;
    void navigator.clipboard?.writeText(path).catch(() => undefined);
    this.dispatchEvent(
      new CustomEvent("jc-hl7-path-select", {
        detail: { path, value, fieldName },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private renderField(segIdx: number, f: HL7Field) {
    const fldKey = `fld-${segIdx}-${f.index}`;
    const hasSub = f.repetitions.length > 1 || f.repetitions.some((r) => r.components.length > 0);
    const expanded = this.expandedKeys.has(fldKey);

    return html`
      <li role="treeitem" aria-expanded=${hasSub ? String(expanded) : nothing}>
        <div class="field-row">
          ${hasSub
            ? html`
                <button
                  type="button"
                  class="toggle-btn"
                  aria-label=${`${expanded ? "Collapse" : "Expand"} ${f.path}`}
                  @click=${() => this.toggleKey(fldKey)}
                >
                  ${expanded ? "▾" : "▸"}
                </button>
              `
            : nothing}
          <button
            type="button"
            class="path-btn"
            title=${f.name ? `${f.path} — ${f.name} (click to copy/insert)` : f.path}
            @click=${() => this.onSelectPath(f.path, f.value, f.name)}
          >
            ${f.path}
          </button>
          ${f.name ? html`<span class="dict-name">${f.name}</span>` : nothing}
          <span class="val-text">${f.value || '""'}</span>
        </div>
        ${hasSub && expanded
          ? html`
              <ul class="comp-list" role="group">
                ${f.repetitions.map((rep) =>
                  rep.components.length > 0
                    ? rep.components.map(
                        (comp) => html`
                          <li role="treeitem">
                            <div class="comp-row">
                              <button
                                type="button"
                                class="path-btn"
                                title=${`${comp.path} (click to copy/insert)`}
                                @click=${() => this.onSelectPath(comp.path, comp.value, f.name)}
                              >
                                ${comp.path}
                              </button>
                              <span class="val-text">${comp.value || '""'}</span>
                            </div>
                            ${comp.subcomponents.length > 0
                              ? html`
                                  <ul class="comp-list" role="group">
                                    ${comp.subcomponents.map(
                                      (sub) => html`
                                        <li role="treeitem">
                                          <div class="comp-row">
                                            <button
                                              type="button"
                                              class="path-btn"
                                              @click=${() => this.onSelectPath(sub.path, sub.value, f.name)}
                                            >
                                              ${sub.path}
                                            </button>
                                            <span class="val-text">${sub.value || '""'}</span>
                                          </div>
                                        </li>
                                      `,
                                    )}
                                  </ul>
                                `
                              : nothing}
                          </li>
                        `,
                      )
                    : html`
                        <li role="treeitem">
                          <div class="comp-row">
                            <button
                              type="button"
                              class="path-btn"
                              @click=${() => this.onSelectPath(rep.path, rep.value, f.name)}
                            >
                              ${rep.path}
                            </button>
                            <span class="val-text">${rep.value || '""'}</span>
                          </div>
                        </li>
                      `,
                )}
              </ul>
            `
          : nothing}
      </li>
    `;
  }

  render() {
    const parsed = parseHL7Message(this.raw || "");
    const q = this.filterText.trim().toLowerCase();
    const segs = parsed.segments.filter((s) => {
      if (!q) return true;
      if (s.name.toLowerCase().includes(q) || s.raw.toLowerCase().includes(q)) return true;
      return s.fields.some(
        (f) => f.path.toLowerCase().includes(q) || f.name.toLowerCase().includes(q) || f.value.toLowerCase().includes(q),
      );
    });

    return html`
      <div class="toolbar">
        <jc-input
          type="search"
          label="Filter HL7 segments or fields"
          placeholder="PID, MSH.9, patient..."
          .value=${this.filterText}
          @jc-input=${(e: CustomEvent<{ value: string }>) => (this.filterText = e.detail.value)}
        ></jc-input>
        <jc-button size="sm" variant="ghost" @click=${() => this.expandAll(parsed.segments)}>
          Expand All
        </jc-button>
        <jc-button size="sm" variant="ghost" @click=${() => this.collapseAll()}>
          Collapse All
        </jc-button>
        ${this.copiedPath ? html`<jc-badge tone="ok">Selected ${this.copiedPath}</jc-badge>` : nothing}
      </div>

      <div class="sr-only" aria-live="polite">
        ${this.copiedPath ? `Selected HL7 path ${this.copiedPath}` : ""}
      </div>

      ${segs.length === 0
        ? html`<jc-empty-state heading="No matching HL7 segments" description="Provide a valid HL7 v2 payload or adjust your filter."></jc-empty-state>`
        : html`
            <ul class="tree" role="tree" aria-label="HL7 v2 Message Structure">
              ${segs.map((seg) => {
                const segKey = `seg-${seg.index}`;
                const expanded = this.expandedKeys.has(segKey) || Boolean(q);
                const visibleFields = seg.fields.filter((f) => {
                  if (!q) return f.raw !== "" || f.index <= 12;
                  return (
                    seg.name.toLowerCase().includes(q) ||
                    f.path.toLowerCase().includes(q) ||
                    f.name.toLowerCase().includes(q) ||
                    f.value.toLowerCase().includes(q)
                  );
                });
                return html`
                  <li class="seg-item" role="treeitem" aria-expanded=${String(expanded)}>
                    <div class="seg-row">
                      <button
                        type="button"
                        class="toggle-btn"
                        @click=${() => this.toggleKey(segKey)}
                      >
                        <span class="seg-badge">${expanded ? "▾" : "▸"} ${seg.name}[${seg.occurrence}]</span>
                      </button>
                      <span class="dict-name">${seg.fields.length} fields</span>
                    </div>
                    ${expanded
                      ? html`
                          <ul class="field-list" role="group">
                            ${visibleFields.map((f) => this.renderField(seg.index, f))}
                          </ul>
                        `
                      : nothing}
                  </li>
                `;
              })}
            </ul>
          `}
    `;
  }
}

if (!customElements.get("jc-hl7-viewer")) {
  customElements.define("jc-hl7-viewer", JcHl7Viewer);
}
