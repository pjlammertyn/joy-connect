// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html } from "lit";

export interface MenuItem {
  id: string;
  label: string;
  disabled?: boolean;
}

let nextMenuID = 0;

export class JcMenu extends LitElement {
  static properties = {
    label: { type: String },
    items: { attribute: false },
    open: { type: Boolean, state: true },
  };

  declare label: string;
  declare items: MenuItem[];
  declare open: boolean;

  private readonly menuID = `jc-menu-${++nextMenuID}`;

  static styles = css`
    :host {
      display: inline-block;
      position: relative;
    }
    [popover] {
      margin: 4px 0 0 0;
      padding: 4px;
      min-inline-size: 160px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      color: var(--jc-text);
      box-shadow: var(--jc-shadow-md);
      list-style: none;
    }
    [popover]:not(:popover-open) {
      display: none;
    }
    @supports (position-area: block-end span-inline-start) {
      [popover] {
        inset: auto;
        position-area: block-end span-inline-start;
        position-try-fallbacks: flip-block, flip-inline;
      }
    }
    li button {
      inline-size: 100%;
      text-align: start;
      padding: 6px 10px;
      border: none;
      border-radius: var(--jc-radius-sm, 3px);
      background: transparent;
      color: var(--jc-text);
      font: inherit;
      cursor: pointer;
    }
    li button:hover:not(:disabled) {
      background: var(--jc-surface-2);
    }
    li button:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }
  `;

  constructor() {
    super();
    this.label = "Actions";
    this.items = [];
    this.open = false;
  }

  private onToggle(e: Event) {
    this.open = (e as ToggleEvent).newState === "open";
  }

  private selectItem(item: MenuItem) {
    if (item.disabled) return;
    const pop = this.shadowRoot?.querySelector<HTMLElement>(`#${this.menuID}`);
    pop?.hidePopover?.();
    this.dispatchEvent(
      new CustomEvent("jc-select", { detail: { id: item.id }, bubbles: true, composed: true }),
    );
  }

  render() {
    return html`
      <jc-button
        variant="secondary"
        size="sm"
        popovertarget=${this.menuID}
        aria-expanded=${this.open ? "true" : "false"}
      >
        <span>${this.label}</span>
        <jc-icon name="chevron-down" .size=${13}></jc-icon>
      </jc-button>
      <ul id=${this.menuID} popover="auto" role="menu" @toggle=${this.onToggle}>
        ${this.items.map(
          (item) =>
            html`<li role="none">
              <button
                type="button"
                role="menuitem"
                ?disabled=${Boolean(item.disabled)}
                @click=${() => this.selectItem(item)}
              >
                ${item.label}
              </button>
            </li>`,
        )}
      </ul>
    `;
  }
}

if (!customElements.get("jc-menu")) {
  customElements.define("jc-menu", JcMenu);
}
