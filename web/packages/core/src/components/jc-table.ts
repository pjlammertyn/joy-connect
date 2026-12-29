// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html, type TemplateResult } from "lit";

export interface TableColumn<T = Record<string, unknown>> {
  key: string;
  header: string;
  render?: (row: T) => TemplateResult | string | number;
}

let nextCaptionID = 0;

export class JcTable<T extends Record<string, unknown> = Record<string, unknown>> extends LitElement {
  static properties = {
    caption: { type: String },
    columns: { attribute: false },
    rows: { attribute: false },
    emptyText: { type: String },
  };

  declare caption: string;
  declare columns: TableColumn<T>[];
  declare rows: T[];
  declare emptyText: string;

  private readonly capID = `jc-tbl-${++nextCaptionID}`;

  static styles = css`
    .table-wrapper {
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: min(560px, 75vh);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      container-type: inline-size;
    }
    table {
      inline-size: 100%;
      border-collapse: separate;
      border-spacing: 0;
      text-align: start;
      font-size: var(--jc-text-sm, 13px);
    }
    caption {
      padding: 8px 12px;
      text-align: start;
      font-weight: 600;
      border-block-end: 1px solid var(--jc-border);
    }
    thead th {
      position: sticky;
      inset-block-start: 0;
      z-index: 1;
      background: var(--jc-surface-2);
      border-block-end: 1px solid var(--jc-border);
      padding: var(--jc-cell-pad-y, 8px) var(--jc-cell-pad-x, 12px);
      font-weight: 600;
      white-space: nowrap;
    }
    tbody td {
      padding: var(--jc-cell-pad-y, 8px) var(--jc-cell-pad-x, 12px);
      border-block-end: 1px solid var(--jc-border);
      vertical-align: top;
    }
    tbody td > svg {
      display: block;
    }
    tbody tr:hover {
      background: var(--jc-surface-2);
    }
    tbody tr {
      cursor: pointer;
    }
    tbody tr:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: -2px;
    }
    .mobile-label {
      display: none;
      font-weight: 600;
      color: var(--jc-text-muted);
      margin-inline-end: 6px;
    }
    @container (width < 600px) {
      table,
      thead,
      tbody,
      tr,
      td {
        display: block;
      }
      thead {
        display: none;
      }
      tbody tr {
        margin: 8px;
        border: 1px solid var(--jc-border);
        border-radius: var(--jc-radius-md, 6px);
      }
      tbody td {
        border-block-end: 1px solid var(--jc-border);
      }
      tbody td:last-child {
        border-block-end: none;
      }
      .mobile-label {
        display: inline;
      }
    }
  `;

  constructor() {
    super();
    this.caption = "Data table";
    this.columns = [];
    this.rows = [];
    this.emptyText = "No items.";
  }

  private activateRow(row: T, index: number) {
    this.dispatchEvent(
      new CustomEvent("jc-row-activate", {
        detail: { row, index },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private onRowKeyDown(e: KeyboardEvent, row: T, index: number) {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      this.activateRow(row, index);
      return;
    }
    const trs = Array.from(this.shadowRoot?.querySelectorAll<HTMLTableRowElement>("tbody tr") ?? []);
    if (e.key === "ArrowDown" && index + 1 < trs.length) {
      e.preventDefault();
      trs[index + 1]?.focus();
    } else if (e.key === "ArrowUp" && index > 0) {
      e.preventDefault();
      trs[index - 1]?.focus();
    }
  }

  render() {
    if (this.rows.length === 0) {
      return html`<jc-empty-state .heading=${this.emptyText}></jc-empty-state>`;
    }
    return html`<div tabindex="0" role="region" aria-labelledby=${this.capID} class="table-wrapper">
      <table>
        <caption id=${this.capID}>
          ${this.caption}
        </caption>
        <thead>
          <tr>
            ${this.columns.map((c) => html`<th scope="col">${c.header}</th>`)}
          </tr>
        </thead>
        <tbody>
          ${this.rows.map(
            (row, idx) => html`<tr
              tabindex="0"
              @click=${() => this.activateRow(row, idx)}
              @keydown=${(e: KeyboardEvent) => this.onRowKeyDown(e, row, idx)}
            >
              ${this.columns.map((c) => {
                const cell = c.render ? c.render(row) : String(row[c.key] ?? "");
                return html`<td><span class="mobile-label">${c.header}:</span>${cell}</td>`;
              })}
            </tr>`,
          )}
        </tbody>
      </table>
    </div>`;
  }
}

if (!customElements.get("jc-table")) {
  customElements.define("jc-table", JcTable);
}
