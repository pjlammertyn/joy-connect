// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html, nothing } from "lit";
import {
  DATA_TABLE_PAGE_SIZES,
  DEFAULT_DATA_TABLE_PAGE_SIZE,
  MAX_DATA_TABLE_COL_WIDTH,
  MIN_DATA_TABLE_COL_WIDTH,
  clampDataTableWidth,
  defaultDataTablePrefs,
  getOrderedDataTableColumns,
  getVisibleDataTableColumns,
  loadDataTablePrefs,
  moveDataTableColumnBy,
  reorderDataTableColumn,
  resetDataTablePrefs,
  saveDataTablePrefs,
  type DataTableColumn,
  type DataTablePrefs,
  type DataTableSortDir,
} from "./jc-data-table-helper.js";

let nextCapId = 0;

interface ActiveResize {
  colId: string;
  startX: number;
  startWidth: number;
  pointerId: number;
  target: HTMLElement;
}

export class JcDataTable<T extends Record<string, unknown> = Record<string, unknown>> extends LitElement {
  static properties = {
    caption: { type: String },
    storageKey: { type: String },
    columns: { attribute: false },
    rows: { attribute: false },
    total: { type: Number },
    page: { type: Number },
    pageSize: { type: Number },
    sortKey: { type: String },
    sortDir: { type: String },
    defaultSortKey: { type: String },
    defaultSortDir: { type: String },
    loading: { type: Boolean },
    emptyText: { type: String },
    rowKey: { type: String },
    selectedRowKey: { type: String },
    prefs: { attribute: false, state: true },
    colMenuOpen: { type: Boolean, state: true },
    dragColId: { type: String, state: true },
    dragOverColId: { type: String, state: true },
  };

  declare caption: string;
  declare storageKey: string;
  declare columns: DataTableColumn<T>[];
  declare rows: T[];
  declare total: number;
  declare page: number;
  declare pageSize: number;
  declare sortKey: string;
  declare sortDir: DataTableSortDir;
  declare defaultSortKey: string;
  declare defaultSortDir: DataTableSortDir;
  declare loading: boolean;
  declare emptyText: string;
  declare rowKey: string;
  declare selectedRowKey: string;
  declare prefs: DataTablePrefs;
  declare colMenuOpen: boolean;
  declare dragColId: string;
  declare dragOverColId: string;

  private readonly capID = `jc-dt-${++nextCapId}`;
  private prefsLoadedFor = "";
  private activeResize: ActiveResize | null = null;

  static styles = css`
    :host {
      display: flex;
      flex-direction: column;
      flex: 1 1 auto;
      min-block-size: 0;
      min-inline-size: 0;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      overflow: hidden;
    }
    .dt-head {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 12px;
      padding: 8px 12px;
      border-block-end: 1px solid var(--jc-border);
      background: var(--jc-surface);
    }
    .dt-title-wrap {
      display: flex;
      flex-wrap: wrap;
      align-items: baseline;
      gap: 8px;
      min-inline-size: 0;
    }
    .dt-caption {
      font-size: var(--jc-text-sm, 13px);
      font-weight: 600;
      color: var(--jc-text);
    }
    .dt-summary {
      font-size: 12px;
      color: var(--jc-text-muted);
      font-variant-numeric: tabular-nums;
    }
    .col-menu-wrap {
      position: relative;
    }
    .col-btn {
      font: inherit;
      font-size: 12px;
      font-weight: 500;
      padding: 4px 10px;
      border-radius: var(--jc-radius-sm, 5px);
      border: 1px solid var(--jc-border);
      background: var(--jc-surface);
      color: var(--jc-text);
      cursor: pointer;
    }
    .col-btn:hover {
      background: var(--jc-surface-2);
    }
    .col-popover {
      position: absolute;
      inset-block-start: calc(100% + 4px);
      inset-inline-end: 0;
      z-index: 25;
      inline-size: min(290px, 85vw);
      max-block-size: 360px;
      overflow: auto;
      padding: 10px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      box-shadow: var(--jc-shadow-md, 0 8px 24px rgba(15, 23, 42, 0.16));
      display: grid;
      gap: 6px;
    }
    .col-pop-title {
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--jc-text-muted);
      margin-block-end: 2px;
    }
    .col-pop-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      font-size: 13px;
    }
    .col-pop-row label {
      display: flex;
      align-items: center;
      gap: 6px;
      flex: 1 1 auto;
      min-inline-size: 0;
      cursor: pointer;
    }
    .col-pop-row span {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .col-move-btns {
      display: inline-flex;
      gap: 2px;
      flex-shrink: 0;
    }
    .mini-icon-btn {
      font: inherit;
      font-size: 12px;
      line-height: 1;
      inline-size: 24px;
      block-size: 24px;
      border: 1px solid var(--jc-border);
      border-radius: 4px;
      background: var(--jc-surface);
      color: var(--jc-text);
      cursor: pointer;
    }
    .mini-icon-btn:hover:not(:disabled) {
      background: var(--jc-surface-2);
    }
    .mini-icon-btn:disabled {
      opacity: 0.4;
      cursor: not-allowed;
    }
    .col-pop-footer {
      border-block-start: 1px solid var(--jc-border);
      padding-block-start: 8px;
      margin-block-start: 2px;
      display: flex;
      justify-content: flex-end;
    }
    .table-scroll {
      flex: 1 1 auto;
      min-block-size: 0;
      overflow: auto;
      max-inline-size: 100%;
    }
    table {
      inline-size: 100%;
      table-layout: fixed;
      border-collapse: separate;
      border-spacing: 0;
      font-size: var(--jc-text-sm, 13px);
      text-align: start;
    }
    thead th {
      position: sticky;
      inset-block-start: 0;
      z-index: 2;
      background: var(--jc-surface-2);
      border-block-end: 1px solid var(--jc-border);
      padding: 0;
      font-weight: 600;
      font-size: 12px;
      color: var(--jc-text-muted);
      white-space: nowrap;
      user-select: none;
    }
    thead th[data-drag-over="true"] {
      box-shadow: inset 3px 0 0 var(--jc-accent);
    }
    .th-inner {
      position: relative;
      display: flex;
      align-items: center;
      min-block-size: 34px;
      padding-inline: 10px 14px;
      overflow: hidden;
    }
    .th-sort {
      all: unset;
      box-sizing: border-box;
      display: flex;
      align-items: center;
      gap: 4px;
      flex: 1 1 auto;
      min-inline-size: 0;
      cursor: pointer;
      color: inherit;
      font-weight: 600;
      padding-block: 6px;
    }
    .th-sort:hover {
      color: var(--jc-text);
    }
    .th-sort:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: -2px;
      border-radius: 3px;
    }
    .th-static {
      display: flex;
      align-items: center;
      flex: 1 1 auto;
      min-inline-size: 0;
      padding-block: 6px;
    }
    .th-label {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .sort-arrow {
      flex-shrink: 0;
      font-size: 10px;
      opacity: 0.7;
    }
    .sort-arrow.active {
      opacity: 1;
      color: var(--jc-accent);
    }
    .col-resizer {
      position: absolute;
      inset-block: 0;
      inset-inline-end: 0;
      inline-size: 7px;
      cursor: col-resize;
      touch-action: none;
    }
    .col-resizer:hover,
    .col-resizer:focus-visible {
      background: color-mix(in srgb, var(--jc-accent) 40%, transparent);
      outline: none;
    }
    tbody td {
      padding: var(--jc-cell-pad-y, 8px) 10px;
      border-block-end: 1px solid var(--jc-border);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      vertical-align: middle;
    }
    tbody td[data-align="center"],
    thead th[data-align="center"] .th-inner {
      text-align: center;
      justify-content: center;
    }
    tbody td[data-align="end"],
    thead th[data-align="end"] .th-inner {
      text-align: end;
      justify-content: flex-end;
    }
    tbody tr:hover {
      background: var(--jc-surface-2);
    }
    tbody tr[data-selected="true"] {
      background: color-mix(in srgb, var(--jc-accent) 12%, var(--jc-surface));
    }
    tbody tr[data-selected="true"] td:first-child {
      box-shadow: inset 3px 0 0 var(--jc-accent);
    }
    tbody tr {
      cursor: pointer;
    }
    tbody tr:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: -2px;
    }
    .empty-row {
      padding: 20px 12px;
      text-align: center;
      color: var(--jc-text-muted);
      cursor: default;
    }
    .skeleton-wrap {
      padding: 12px;
    }
    .dt-pager {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 12px;
      padding: 8px 12px;
      border-block-start: 1px solid var(--jc-border);
      background: var(--jc-surface);
      font-size: 12px;
      color: var(--jc-text-muted);
    }
    .pager-group {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
    }
    .pager-select {
      font: inherit;
      font-size: 12px;
      color: var(--jc-text);
      background: var(--jc-surface);
      border: 1px solid var(--jc-border);
      border-radius: 4px;
      padding: 3px 6px;
    }
    .pager-btn {
      font: inherit;
      font-size: 12px;
      color: var(--jc-text);
      background: var(--jc-surface);
      border: 1px solid var(--jc-border);
      border-radius: 4px;
      padding: 3px 8px;
      cursor: pointer;
    }
    .pager-btn:hover:not(:disabled) {
      background: var(--jc-surface-2);
    }
    .pager-btn:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
    .pager-info {
      font-variant-numeric: tabular-nums;
      padding-inline: 4px;
    }
  `;

  constructor() {
    super();
    this.caption = "Data table";
    this.storageKey = "";
    this.columns = [];
    this.rows = [];
    this.total = 0;
    this.page = 1;
    this.pageSize = DEFAULT_DATA_TABLE_PAGE_SIZE;
    this.sortKey = "";
    this.sortDir = "desc";
    this.defaultSortKey = "";
    this.defaultSortDir = "desc";
    this.loading = false;
    this.emptyText = "No records found.";
    this.rowKey = "id";
    this.selectedRowKey = "";
    this.prefs = defaultDataTablePrefs([], "", "desc", DEFAULT_DATA_TABLE_PAGE_SIZE);
    this.colMenuOpen = false;
    this.dragColId = "";
    this.dragOverColId = "";
  }

  private readonly handleDocClick = (e: MouseEvent) => {
    if (!this.colMenuOpen) return;
    const path = e.composedPath();
    const wrap = this.shadowRoot?.querySelector(".col-menu-wrap");
    if (wrap && !path.includes(wrap)) {
      this.colMenuOpen = false;
    }
  };

  private readonly handleDocKeyDown = (e: KeyboardEvent) => {
    if (e.key === "Escape" && this.colMenuOpen) {
      this.colMenuOpen = false;
    }
  };

  override connectedCallback() {
    super.connectedCallback();
    document.addEventListener("click", this.handleDocClick);
    document.addEventListener("keydown", this.handleDocKeyDown);
  }

  override disconnectedCallback() {
    super.disconnectedCallback();
    document.removeEventListener("click", this.handleDocClick);
    document.removeEventListener("keydown", this.handleDocKeyDown);
  }

  protected override willUpdate(changed: Map<string, unknown>) {
    if (
      changed.has("storageKey") ||
      changed.has("columns") ||
      (!this.prefsLoadedFor && this.columns.length > 0)
    ) {
      const key = this.storageKey || "__default__";
      if (this.prefsLoadedFor !== key || this.prefs.order.length === 0) {
        const defSort = this.defaultSortKey || this.sortKey || this.columns[0]?.id || "";
        this.prefs = loadDataTablePrefs(
          this.storageKey,
          this.columns,
          defSort,
          this.defaultSortDir,
          this.pageSize,
        );
        this.prefsLoadedFor = key;
      }
    }
  }

  protected override updated() {
    this.syncColumnWidthsToDOM();
  }

  private syncColumnWidthsToDOM() {
    const cols = this.shadowRoot?.querySelectorAll<HTMLTableColElement>("col[data-col-id]");
    if (!cols) return;
    const colMap = new Map(this.columns.map((c) => [c.id, c]));
    for (const colEl of cols) {
      const id = colEl.dataset.colId;
      if (!id) continue;
      const w = this.prefs.widths[id] ?? colMap.get(id)?.defaultWidth;
      if (typeof w === "number" && Number.isFinite(w)) {
        colEl.style.inlineSize = `${clampDataTableWidth(w)}px`;
      }
    }
  }

  private updatePrefs(next: DataTablePrefs) {
    this.prefs = next;
    saveDataTablePrefs(this.storageKey, next);
  }

  private get effectiveSortKey(): string {
    return this.sortKey || this.prefs.sortKey || this.defaultSortKey || this.columns[0]?.id || "";
  }

  private get effectiveSortDir(): DataTableSortDir {
    return this.sortDir === "asc" || this.sortDir === "desc" ? this.sortDir : this.prefs.sortDir;
  }

  private get effectivePageSize(): number {
    return this.pageSize > 0 ? this.pageSize : this.prefs.pageSize;
  }

  private onToggleSort(col: DataTableColumn<T>) {
    if (col.sortable === false) return;
    const curKey = this.effectiveSortKey;
    const curDir = this.effectiveSortDir;
    const nextDir: DataTableSortDir = curKey === col.id && curDir === "desc" ? "asc" : "desc";
    this.sortKey = col.id;
    this.sortDir = nextDir;
    this.updatePrefs({ ...this.prefs, sortKey: col.id, sortDir: nextDir });
    this.dispatchEvent(
      new CustomEvent("jc-sort-change", {
        detail: { sortKey: col.id, sortDir: nextDir },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private emitPageChange(page: number, pageSize: number) {
    const safePage = Math.max(1, page);
    this.page = safePage;
    this.pageSize = pageSize;
    this.updatePrefs({ ...this.prefs, pageSize });
    this.dispatchEvent(
      new CustomEvent("jc-page-change", {
        detail: { page: safePage, pageSize },
        bubbles: true,
        composed: true,
      }),
    );
  }

  private onResizerPointerDown(e: PointerEvent, col: DataTableColumn<T>) {
    e.preventDefault();
    e.stopPropagation();
    const target = e.currentTarget as HTMLElement;
    const startWidth = this.prefs.widths[col.id] ?? col.defaultWidth;
    this.activeResize = {
      colId: col.id,
      startX: e.clientX,
      startWidth,
      pointerId: e.pointerId,
      target,
    };
    target.setPointerCapture?.(e.pointerId);
  }

  private onResizerPointerMove(e: PointerEvent) {
    if (!this.activeResize || e.pointerId !== this.activeResize.pointerId) return;
    const dx = e.clientX - this.activeResize.startX;
    const nextWidth = clampDataTableWidth(this.activeResize.startWidth + dx);
    this.prefs = {
      ...this.prefs,
      widths: { ...this.prefs.widths, [this.activeResize.colId]: nextWidth },
    };
    this.syncColumnWidthsToDOM();
  }

  private onResizerPointerUp(e: PointerEvent) {
    if (!this.activeResize || e.pointerId !== this.activeResize.pointerId) return;
    this.activeResize.target.releasePointerCapture?.(e.pointerId);
    saveDataTablePrefs(this.storageKey, this.prefs);
    this.activeResize = null;
  }

  private onResizerKeyDown(e: KeyboardEvent, col: DataTableColumn<T>) {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    e.preventDefault();
    e.stopPropagation();
    const step = e.shiftKey ? 32 : 12;
    const delta = e.key === "ArrowRight" ? step : -step;
    const cur = this.prefs.widths[col.id] ?? col.defaultWidth;
    const nextWidth = clampDataTableWidth(cur + delta);
    this.updatePrefs({
      ...this.prefs,
      widths: { ...this.prefs.widths, [col.id]: nextWidth },
    });
  }

  private onColDragStart(e: DragEvent, colId: string) {
    this.dragColId = colId;
    if (e.dataTransfer) {
      e.dataTransfer.effectAllowed = "move";
      e.dataTransfer.setData("text/plain", colId);
    }
  }

  private onColDragOver(e: DragEvent, colId: string) {
    if (!this.dragColId || this.dragColId === colId) return;
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = "move";
    this.dragOverColId = colId;
  }

  private onColDrop(e: DragEvent, targetColId: string) {
    e.preventDefault();
    const fromId = this.dragColId || e.dataTransfer?.getData("text/plain") || "";
    this.dragColId = "";
    this.dragOverColId = "";
    if (!fromId || fromId === targetColId) return;
    this.updatePrefs({
      ...this.prefs,
      order: reorderDataTableColumn(this.prefs.order, fromId, targetColId),
    });
  }

  private onColDragEnd() {
    this.dragColId = "";
    this.dragOverColId = "";
  }

  private toggleColumnVisible(colId: string, visible: boolean) {
    const curHidden = new Set(this.prefs.hidden);
    if (visible) {
      curHidden.delete(colId);
    } else {
      const remaining = this.columns.filter((c) => c.id !== colId && !curHidden.has(c.id));
      if (remaining.length === 0) return;
      curHidden.add(colId);
    }
    this.updatePrefs({ ...this.prefs, hidden: Array.from(curHidden) });
  }

  private moveColumn(colId: string, delta: number) {
    this.updatePrefs({
      ...this.prefs,
      order: moveDataTableColumnBy(this.prefs.order, colId, delta),
    });
  }

  private resetLayout() {
    const defSort = this.defaultSortKey || this.columns[0]?.id || "";
    const reset = resetDataTablePrefs(
      this.storageKey,
      this.columns,
      defSort,
      this.defaultSortDir,
      DEFAULT_DATA_TABLE_PAGE_SIZE,
    );
    this.prefs = reset;
    this.colMenuOpen = false;
    this.syncColumnWidthsToDOM();
    if (this.sortKey !== reset.sortKey || this.sortDir !== reset.sortDir) {
      this.sortKey = reset.sortKey;
      this.sortDir = reset.sortDir;
      this.dispatchEvent(
        new CustomEvent("jc-sort-change", {
          detail: { sortKey: reset.sortKey, sortDir: reset.sortDir },
          bubbles: true,
          composed: true,
        }),
      );
    }
    if (this.pageSize !== reset.pageSize) {
      this.emitPageChange(1, reset.pageSize);
    }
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
    const trs = Array.from(this.shadowRoot?.querySelectorAll<HTMLTableRowElement>("tbody tr[data-row]") ?? []);
    if (e.key === "ArrowDown" && index + 1 < trs.length) {
      e.preventDefault();
      trs[index + 1]?.focus();
      if (this.selectedRowKey && this.rows[index + 1]) {
        this.activateRow(this.rows[index + 1], index + 1);
      }
    } else if (e.key === "ArrowUp" && index > 0) {
      e.preventDefault();
      trs[index - 1]?.focus();
      if (this.selectedRowKey && this.rows[index - 1]) {
        this.activateRow(this.rows[index - 1], index - 1);
      }
    }
  }

  render() {
    const orderedCols = getOrderedDataTableColumns(this.columns, this.prefs);
    const visibleCols = getVisibleDataTableColumns(this.columns, this.prefs);
    const hiddenSet = new Set(this.prefs.hidden);
    const activeSortKey = this.effectiveSortKey;
    const activeSortDir = this.effectiveSortDir;
    const pageSize = this.effectivePageSize;
    const total = Math.max(0, this.total);
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const currentPage = Math.max(1, Math.min(totalPages, this.page));
    const startIdx = total === 0 ? 0 : (currentPage - 1) * pageSize + 1;
    const endIdx = total === 0 ? 0 : Math.min(total, (currentPage - 1) * pageSize + this.rows.length);

    return html`
      <div class="dt-head">
        <div class="dt-title-wrap">
          <span id=${this.capID} class="dt-caption">${this.caption}</span>
          <span class="dt-summary">
            ${total > 0 ? `Showing ${startIdx.toLocaleString()}–${endIdx.toLocaleString()} of ${total.toLocaleString()}` : "0 records"}
          </span>
        </div>

        <div class="col-menu-wrap">
          <button
            type="button"
            class="col-btn"
            aria-expanded=${this.colMenuOpen ? "true" : "false"}
            aria-haspopup="true"
            @click=${() => {
              this.colMenuOpen = !this.colMenuOpen;
            }}
          >
            Columns (${visibleCols.length})
          </button>
          ${this.colMenuOpen
            ? html`
                <div class="col-popover" role="dialog" aria-label="Configure columns">
                  <div class="col-pop-title">Visible &amp; order</div>
                  ${orderedCols.map((col, idx) => {
                    const isVisible = !hiddenSet.has(col.id);
                    const isLastVisible = isVisible && visibleCols.length <= 1;
                    return html`
                      <div class="col-pop-row">
                        <label>
                          <input
                            type="checkbox"
                            .checked=${isVisible}
                            ?disabled=${isLastVisible}
                            @change=${(e: Event) => {
                              this.toggleColumnVisible(col.id, (e.target as HTMLInputElement).checked);
                            }}
                          />
                          <span>${col.label}</span>
                        </label>
                        <div class="col-move-btns">
                          <button
                            type="button"
                            class="mini-icon-btn"
                            title=${`Move ${col.label} left`}
                            aria-label=${`Move ${col.label} left`}
                            ?disabled=${idx === 0}
                            @click=${() => this.moveColumn(col.id, -1)}
                          >
                            ←
                          </button>
                          <button
                            type="button"
                            class="mini-icon-btn"
                            title=${`Move ${col.label} right`}
                            aria-label=${`Move ${col.label} right`}
                            ?disabled=${idx === orderedCols.length - 1}
                            @click=${() => this.moveColumn(col.id, 1)}
                          >
                            →
                          </button>
                        </div>
                      </div>
                    `;
                  })}
                  <div class="col-pop-footer">
                    <button
                      type="button"
                      class="col-btn"
                      @click=${() => this.resetLayout()}
                    >
                      Reset layout
                    </button>
                  </div>
                </div>
              `
            : nothing}
        </div>
      </div>

      <div tabindex="0" role="region" aria-labelledby=${this.capID} class="table-scroll">
        ${this.loading
          ? html`<div class="skeleton-wrap"><jc-skeleton .lines=${6}></jc-skeleton></div>`
          : html`
              <table>
                <colgroup>
                  ${visibleCols.map((col) => html`<col data-col-id=${col.id} />`)}
                </colgroup>
                <thead>
                  <tr>
                    ${visibleCols.map((col) => {
                      const sortable = col.sortable !== false;
                      const isSorted = activeSortKey === col.id;
                      const ariaSort = sortable
                        ? isSorted
                          ? activeSortDir === "asc"
                            ? "ascending"
                            : "descending"
                          : "none"
                        : undefined;
                      const arrow = isSorted ? (activeSortDir === "asc" ? "▲" : "▼") : "⇅";
                      const colWidth = this.prefs.widths[col.id] ?? col.defaultWidth;
                      return html`
                        <th
                          scope="col"
                          data-col-id=${col.id}
                          data-align=${col.align ?? "start"}
                          data-drag-over=${this.dragOverColId === col.id ? "true" : "false"}
                          aria-sort=${ariaSort ?? nothing}
                          draggable="true"
                          @dragstart=${(e: DragEvent) => this.onColDragStart(e, col.id)}
                          @dragover=${(e: DragEvent) => this.onColDragOver(e, col.id)}
                          @drop=${(e: DragEvent) => this.onColDrop(e, col.id)}
                          @dragend=${() => this.onColDragEnd()}
                        >
                          <div class="th-inner">
                            ${sortable
                              ? html`
                                  <button
                                    type="button"
                                    class="th-sort"
                                    title=${`Sort by ${col.label}`}
                                    @click=${() => this.onToggleSort(col)}
                                  >
                                    <span class="th-label">${col.label}</span>
                                    <span class=${isSorted ? "sort-arrow active" : "sort-arrow"} aria-hidden="true">${arrow}</span>
                                  </button>
                                `
                              : html`<span class="th-static"><span class="th-label">${col.label}</span></span>`}
                            <div
                              class="col-resizer"
                              role="separator"
                              aria-orientation="vertical"
                              aria-label=${`Resize ${col.label} column`}
                              aria-valuemin=${MIN_DATA_TABLE_COL_WIDTH}
                              aria-valuemax=${MAX_DATA_TABLE_COL_WIDTH}
                              aria-valuenow=${colWidth}
                              tabindex="0"
                              @pointerdown=${(e: PointerEvent) => this.onResizerPointerDown(e, col)}
                              @pointermove=${(e: PointerEvent) => this.onResizerPointerMove(e)}
                              @pointerup=${(e: PointerEvent) => this.onResizerPointerUp(e)}
                              @pointercancel=${(e: PointerEvent) => this.onResizerPointerUp(e)}
                              @keydown=${(e: KeyboardEvent) => this.onResizerKeyDown(e, col)}
                              @click=${(e: Event) => e.stopPropagation()}
                            ></div>
                          </div>
                        </th>
                      `;
                    })}
                  </tr>
                </thead>
                <tbody>
                  ${this.rows.length === 0
                    ? html`<tr>
                        <td colspan=${visibleCols.length} class="empty-row">${this.emptyText}</td>
                      </tr>`
                    : this.rows.map((row, idx) => {
                        const rowId = String(row[this.rowKey] ?? idx);
                        const isSelected = Boolean(this.selectedRowKey) && rowId === this.selectedRowKey;
                        return html`
                          <tr
                            data-row=${rowId}
                            data-selected=${isSelected ? "true" : "false"}
                            aria-selected=${isSelected ? "true" : nothing}
                            tabindex="0"
                            @click=${() => this.activateRow(row, idx)}
                            @keydown=${(e: KeyboardEvent) => this.onRowKeyDown(e, row, idx)}
                          >
                            ${visibleCols.map((col) => {
                              const content = col.render ? col.render(row) : String(row[col.id] ?? "");
                              const titleText = col.title ? col.title(row) : typeof content === "string" || typeof content === "number" ? String(content) : "";
                              return html`<td data-align=${col.align ?? "start"} title=${titleText || nothing}>${content}</td>`;
                            })}
                          </tr>
                        `;
                      })}
                </tbody>
              </table>
            `}
      </div>

      <div class="dt-pager">
        <div class="pager-group">
          <label for=${`${this.capID}-ps`}>Rows per page</label>
          <select
            id=${`${this.capID}-ps`}
            class="pager-select"
            .value=${String(pageSize)}
            @change=${(e: Event) => {
              const nextSize = Number((e.target as HTMLSelectElement).value) || DEFAULT_DATA_TABLE_PAGE_SIZE;
              this.emitPageChange(1, nextSize);
            }}
          >
            ${DATA_TABLE_PAGE_SIZES.map(
              (sz) => html`<option value=${String(sz)} ?selected=${sz === pageSize}>${sz}</option>`,
            )}
          </select>
        </div>

        <div class="pager-group">
          <span class="pager-info">Page ${currentPage} of ${totalPages}</span>
          <button
            type="button"
            class="pager-btn"
            ?disabled=${currentPage <= 1 || this.loading}
            aria-label="First page"
            @click=${() => this.emitPageChange(1, pageSize)}
          >
            First
          </button>
          <button
            type="button"
            class="pager-btn"
            ?disabled=${currentPage <= 1 || this.loading}
            aria-label="Previous page"
            @click=${() => this.emitPageChange(currentPage - 1, pageSize)}
          >
            Prev
          </button>
          <button
            type="button"
            class="pager-btn"
            ?disabled=${currentPage >= totalPages || this.loading}
            aria-label="Next page"
            @click=${() => this.emitPageChange(currentPage + 1, pageSize)}
          >
            Next
          </button>
          <button
            type="button"
            class="pager-btn"
            ?disabled=${currentPage >= totalPages || this.loading}
            aria-label="Last page"
            @click=${() => this.emitPageChange(totalPages, pageSize)}
          >
            Last
          </button>
        </div>
      </div>
    `;
  }
}

if (!customElements.get("jc-data-table")) {
  customElements.define("jc-data-table", JcDataTable);
}
