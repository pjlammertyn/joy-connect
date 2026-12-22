// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html } from "lit";

export interface TabDef {
  id: string;
  label: string;
}

export class JcTabs extends LitElement {
  static properties = {
    tabs: { attribute: false },
    activeId: { type: String },
    label: { type: String },
  };

  declare tabs: TabDef[];
  declare activeId: string;
  declare label: string;

  static styles = css`
    :host {
      display: block;
    }
    [role="tablist"] {
      display: flex;
      gap: 4px;
      border-block-end: 1px solid var(--jc-border);
      margin-block-end: var(--jc-space-3, 12px);
    }
    [role="tab"] {
      padding: 8px 12px;
      border: none;
      border-block-end: 2px solid transparent;
      background: transparent;
      color: var(--jc-text-muted);
      font: inherit;
      font-weight: 500;
      cursor: pointer;
    }
    [role="tab"][aria-selected="true"] {
      color: var(--jc-accent);
      border-block-end-color: var(--jc-accent);
    }
  `;

  constructor() {
    super();
    this.tabs = [];
    this.activeId = "";
    this.label = "Tabs";
  }

  private selectTab(id: string) {
    this.activeId = id;
    this.dispatchEvent(
      new CustomEvent("jc-tab-change", { detail: { id }, bubbles: true, composed: true }),
    );
  }

  private onKeyDown(e: KeyboardEvent) {
    if (this.tabs.length === 0) return;
    const idx = Math.max(
      0,
      this.tabs.findIndex((t) => t.id === this.activeId),
    );
    let next = idx;
    if (e.key === "ArrowRight") next = (idx + 1) % this.tabs.length;
    else if (e.key === "ArrowLeft") next = (idx - 1 + this.tabs.length) % this.tabs.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = this.tabs.length - 1;
    else return;

    e.preventDefault();
    const targetTab = this.tabs[next];
    this.selectTab(targetTab.id);
    this.updateComplete.then(() => {
      const btn = this.shadowRoot?.querySelector<HTMLButtonElement>(`[data-tab-id="${targetTab.id}"]`);
      btn?.focus();
    });
  }

  render() {
    const active = this.activeId || this.tabs[0]?.id || "";
    return html`
      <div role="tablist" aria-label=${this.label} @keydown=${this.onKeyDown}>
        ${this.tabs.map((t) => {
          const selected = t.id === active;
          return html`<button
            type="button"
            role="tab"
            data-tab-id=${t.id}
            aria-selected=${selected ? "true" : "false"}
            tabindex=${selected ? "0" : "-1"}
            @click=${() => this.selectTab(t.id)}
          >
            ${t.label}
          </button>`;
        })}
      </div>
      <div role="tabpanel">
        <slot></slot>
      </div>
    `;
  }
}

if (!customElements.get("jc-tabs")) {
  customElements.define("jc-tabs", JcTabs);
}
