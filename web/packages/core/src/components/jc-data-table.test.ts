// SPDX-License-Identifier: MPL-2.0

import { afterEach, describe, expect, it } from "vitest";
import "./index.js";
import type { JcDataTable } from "./jc-data-table.js";
import { formatTableTimestamp, type DataTableColumn } from "./jc-data-table-helper.js";

interface TestRow extends Record<string, unknown> {
  id: number;
  ts_ns: number;
  actor: string;
  action: string;
}

const COLS: DataTableColumn<TestRow>[] = [
  { id: "ts_ns", label: "Timestamp", defaultWidth: 160, sortable: true, render: (r) => formatTableTimestamp(r.ts_ns) },
  { id: "id", label: "ID", defaultWidth: 80, sortable: true },
  { id: "actor", label: "Actor", defaultWidth: 140, sortable: true },
  { id: "action", label: "Action", defaultWidth: 180, sortable: true },
];

const ROWS: TestRow[] = [
  { id: 2, ts_ns: Date.UTC(2026, 11, 29, 10, 0, 2) * 1_000_000, actor: "bob", action: "flow.update" },
  { id: 1, ts_ns: Date.UTC(2026, 11, 29, 10, 0, 1) * 1_000_000, actor: "alice", action: "auth.login" },
];

afterEach(() => {
  document.body.replaceChildren();
  localStorage.clear();
});

async function mountTable(storageKey = "test:dt:v1"): Promise<JcDataTable<TestRow>> {
  const el = document.createElement("jc-data-table") as JcDataTable<TestRow>;
  el.caption = "Events";
  el.storageKey = storageKey;
  el.defaultSortKey = "ts_ns";
  el.defaultSortDir = "desc";
  el.columns = COLS;
  el.rows = ROWS;
  el.total = 60;
  el.page = 1;
  el.pageSize = 25;
  el.sortKey = "ts_ns";
  el.sortDir = "desc";
  document.body.appendChild(el);
  await el.updateComplete;
  return el;
}

describe("jc-data-table", () => {
  it("supports sorting, pagination, and page-size changes with localStorage persistence", async () => {
    const el = await mountTable("test:dt:sort");
    const sortEvents: Array<{ sortKey: string; sortDir: string }> = [];
    const pageEvents: Array<{ page: number; pageSize: number }> = [];
    el.addEventListener("jc-sort-change", (e) => sortEvents.push((e as CustomEvent).detail));
    el.addEventListener("jc-page-change", (e) => pageEvents.push((e as CustomEvent).detail));

    expect(el.shadowRoot!.textContent).toContain("Showing 1–2 of 60");
    expect(el.shadowRoot!.textContent).toContain("Page 1 of 3");

    // Click Timestamp sort header (desc -> asc)
    const tsBtn = el.shadowRoot!.querySelector<HTMLButtonElement>('th[data-col-id="ts_ns"] button.th-sort')!;
    tsBtn.click();
    await el.updateComplete;
    expect(sortEvents).toEqual([{ sortKey: "ts_ns", sortDir: "asc" }]);

    // Click Actor sort header (new col defaults to desc)
    const actorBtn = el.shadowRoot!.querySelector<HTMLButtonElement>('th[data-col-id="actor"] button.th-sort')!;
    actorBtn.click();
    await el.updateComplete;
    expect(sortEvents[1]).toEqual({ sortKey: "actor", sortDir: "desc" });

    // Next page
    const nextBtn = el.shadowRoot!.querySelector<HTMLButtonElement>('button[aria-label="Next page"]')!;
    nextBtn.click();
    await el.updateComplete;
    expect(pageEvents[0]).toEqual({ page: 2, pageSize: 25 });

    // Change page size
    const select = el.shadowRoot!.querySelector<HTMLSelectElement>("select.pager-select")!;
    select.value = "50";
    select.dispatchEvent(new Event("change", { bubbles: true }));
    await el.updateComplete;
    expect(pageEvents[1]).toEqual({ page: 1, pageSize: 50 });

    const saved = JSON.parse(localStorage.getItem("test:dt:sort") || "{}");
    expect(saved.sortKey).toBe("actor");
    expect(saved.sortDir).toBe("desc");
    expect(saved.pageSize).toBe(50);
  });

  it("supports keyboard resizing, column reorder via popover and drag, visibility toggle, and reset", async () => {
    const el = await mountTable("test:dt:cols");

    // Keyboard resize on Timestamp column
    const resizer = el.shadowRoot!.querySelector<HTMLElement>('div.col-resizer[aria-label="Resize Timestamp column"]')!;
    resizer.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", shiftKey: true, bubbles: true }));
    await el.updateComplete;
    const colEl = el.shadowRoot!.querySelector<HTMLTableColElement>('col[data-col-id="ts_ns"]')!;
    expect(colEl.style.inlineSize).toBe("192px");

    // Open Columns popover and move Timestamp right + hide IP/ID
    const colBtn = el.shadowRoot!.querySelector<HTMLButtonElement>("button.col-btn")!;
    colBtn.click();
    await el.updateComplete;

    const moveRight = el.shadowRoot!.querySelector<HTMLButtonElement>('button[aria-label="Move Timestamp right"]')!;
    moveRight.click();
    await el.updateComplete;
    let headers = Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>("thead th")).map((th) => th.dataset.colId);
    expect(headers.slice(0, 2)).toEqual(["id", "ts_ns"]);

    const idCheckbox = Array.from(el.shadowRoot!.querySelectorAll<HTMLDivElement>(".col-pop-row"))
      .find((row) => row.textContent?.includes("ID"))
      ?.querySelector<HTMLInputElement>('input[type="checkbox"]')!;
    idCheckbox.checked = false;
    idCheckbox.dispatchEvent(new Event("change", { bubbles: true }));
    await el.updateComplete;
    headers = Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>("thead th")).map((th) => th.dataset.colId);
    expect(headers).not.toContain("id");

    // Drag-and-drop reorder Actor before Timestamp
    const actorTh = el.shadowRoot!.querySelector<HTMLElement>('th[data-col-id="actor"]')!;
    const tsTh = el.shadowRoot!.querySelector<HTMLElement>('th[data-col-id="ts_ns"]')!;
    actorTh.dispatchEvent(new Event("dragstart", { bubbles: true }));
    tsTh.dispatchEvent(new Event("dragover", { bubbles: true, cancelable: true }));
    tsTh.dispatchEvent(new Event("drop", { bubbles: true, cancelable: true }));
    await el.updateComplete;
    headers = Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>("thead th")).map((th) => th.dataset.colId);
    expect(headers[0]).toBe("actor");

    // Reset layout restores default order & visibility
    const resetBtn = Array.from(el.shadowRoot!.querySelectorAll<HTMLButtonElement>(".col-pop-footer button")).find(
      (b) => b.textContent?.trim() === "Reset layout",
    )!;
    resetBtn.click();
    await el.updateComplete;
    headers = Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>("thead th")).map((th) => th.dataset.colId);
    expect(headers).toEqual(["ts_ns", "id", "actor", "action"]);
  });

  it("highlights selectedRowKey and activates adjacent rows on arrow key navigation", async () => {
    const el = await mountTable("test:dt:select");
    const activated: number[] = [];
    el.addEventListener("jc-row-activate", (e) => activated.push((e as CustomEvent<{ row: TestRow }>).detail.row.id));

    el.selectedRowKey = "2";
    await el.updateComplete;

    const firstRow = el.shadowRoot!.querySelector<HTMLTableRowElement>('tbody tr[data-row="2"]')!;
    expect(firstRow.getAttribute("data-selected")).toBe("true");
    expect(firstRow.getAttribute("aria-selected")).toBe("true");

    firstRow.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true }));
    expect(activated).toEqual([1]);
  });
});
