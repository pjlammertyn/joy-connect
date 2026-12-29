// SPDX-License-Identifier: MPL-2.0

import type { TemplateResult } from "lit";

export type DataTableSortDir = "asc" | "desc";

export interface DataTableColumn<T = Record<string, unknown>> {
  id: string;
  label: string;
  defaultWidth: number;
  sortable?: boolean;
  align?: "start" | "center" | "end";
  render?: (row: T) => TemplateResult | string | number;
  title?: (row: T) => string;
}

export interface DataTablePrefs {
  order: string[];
  widths: Record<string, number>;
  hidden: string[];
  pageSize: number;
  sortKey: string;
  sortDir: DataTableSortDir;
}

export const DATA_TABLE_PAGE_SIZES = [10, 25, 50, 100] as const;
export const DEFAULT_DATA_TABLE_PAGE_SIZE = 25;
export const MIN_DATA_TABLE_COL_WIDTH = 60;
export const MAX_DATA_TABLE_COL_WIDTH = 600;

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

export function clampDataTableWidth(width: number): number {
  if (!Number.isFinite(width)) return 140;
  return Math.max(MIN_DATA_TABLE_COL_WIDTH, Math.min(MAX_DATA_TABLE_COL_WIDTH, Math.round(width)));
}

export function defaultDataTablePrefs<T>(
  columns: readonly DataTableColumn<T>[],
  defaultSortKey: string,
  defaultSortDir: DataTableSortDir = "desc",
  defaultPageSize: number = DEFAULT_DATA_TABLE_PAGE_SIZE,
): DataTablePrefs {
  return {
    order: columns.map((c) => c.id),
    widths: Object.fromEntries(columns.map((c) => [c.id, clampDataTableWidth(c.defaultWidth)])),
    hidden: [],
    pageSize: (DATA_TABLE_PAGE_SIZES as readonly number[]).includes(defaultPageSize)
      ? defaultPageSize
      : DEFAULT_DATA_TABLE_PAGE_SIZE,
    sortKey: defaultSortKey || columns[0]?.id || "",
    sortDir: defaultSortDir === "asc" ? "asc" : "desc",
  };
}

export function loadDataTablePrefs<T>(
  storageKey: string,
  columns: readonly DataTableColumn<T>[],
  defaultSortKey: string,
  defaultSortDir: DataTableSortDir = "desc",
  defaultPageSize: number = DEFAULT_DATA_TABLE_PAGE_SIZE,
): DataTablePrefs {
  const def = defaultDataTablePrefs(columns, defaultSortKey, defaultSortDir, defaultPageSize);
  if (!storageKey || typeof localStorage === "undefined") {
    return def;
  }
  try {
    const raw = localStorage.getItem(storageKey);
    if (!raw) return def;
    const parsed = JSON.parse(raw) as Partial<DataTablePrefs>;
    const validIds = new Set(columns.map((c) => c.id));
    const order: string[] = [];
    if (Array.isArray(parsed.order)) {
      for (const id of parsed.order) {
        if (typeof id === "string" && validIds.has(id) && !order.includes(id)) {
          order.push(id);
        }
      }
    }
    for (const c of columns) {
      if (!order.includes(c.id)) order.push(c.id);
    }

    const widths: Record<string, number> = { ...def.widths };
    if (parsed.widths && typeof parsed.widths === "object") {
      for (const [k, v] of Object.entries(parsed.widths)) {
        if (validIds.has(k) && typeof v === "number" && Number.isFinite(v)) {
          widths[k] = clampDataTableWidth(v);
        }
      }
    }

    const hiddenRaw = Array.isArray(parsed.hidden)
      ? Array.from(
          new Set(
            parsed.hidden.filter((id): id is string => typeof id === "string" && validIds.has(id)),
          ),
        )
      : [];
    // Never allow all columns to be hidden.
    const hidden = hiddenRaw.length >= columns.length ? [] : hiddenRaw;

    const pageSize =
      typeof parsed.pageSize === "number" &&
      (DATA_TABLE_PAGE_SIZES as readonly number[]).includes(parsed.pageSize)
        ? parsed.pageSize
        : def.pageSize;

    const sortKey =
      typeof parsed.sortKey === "string" && validIds.has(parsed.sortKey)
        ? parsed.sortKey
        : def.sortKey;
    const sortDir: DataTableSortDir = parsed.sortDir === "asc" ? "asc" : "desc";

    return { order, widths, hidden, pageSize, sortKey, sortDir };
  } catch {
    return def;
  }
}

export function saveDataTablePrefs(storageKey: string, prefs: DataTablePrefs): void {
  if (!storageKey || typeof localStorage === "undefined") return;
  try {
    localStorage.setItem(storageKey, JSON.stringify(prefs));
  } catch {
    // Ignore storage quota or private-mode errors.
  }
}

export function resetDataTablePrefs<T>(
  storageKey: string,
  columns: readonly DataTableColumn<T>[],
  defaultSortKey: string,
  defaultSortDir: DataTableSortDir = "desc",
  defaultPageSize: number = DEFAULT_DATA_TABLE_PAGE_SIZE,
): DataTablePrefs {
  const def = defaultDataTablePrefs(columns, defaultSortKey, defaultSortDir, defaultPageSize);
  if (storageKey && typeof localStorage !== "undefined") {
    try {
      localStorage.removeItem(storageKey);
    } catch {
      // Ignore unavailable storage errors.
    }
  }
  return def;
}

export function getOrderedDataTableColumns<T>(
  columns: readonly DataTableColumn<T>[],
  prefs: DataTablePrefs,
): DataTableColumn<T>[] {
  const byId = new Map<string, DataTableColumn<T>>();
  for (const col of columns) {
    byId.set(col.id, col);
  }
  const ordered: DataTableColumn<T>[] = [];
  const seen = new Set<string>();
  for (const id of prefs.order) {
    const col = byId.get(id);
    if (col && !seen.has(id)) {
      ordered.push(col);
      seen.add(id);
    }
  }
  for (const col of columns) {
    if (!seen.has(col.id)) {
      ordered.push(col);
      seen.add(col.id);
    }
  }
  return ordered;
}

export function getVisibleDataTableColumns<T>(
  columns: readonly DataTableColumn<T>[],
  prefs: DataTablePrefs,
): DataTableColumn<T>[] {
  const hiddenSet = new Set(prefs.hidden);
  const visible = getOrderedDataTableColumns(columns, prefs).filter((c) => !hiddenSet.has(c.id));
  return visible.length > 0 ? visible : getOrderedDataTableColumns(columns, prefs);
}

export function reorderDataTableColumn(order: readonly string[], fromId: string, toId: string): string[] {
  if (fromId === toId) return [...order];
  const fromIdx = order.indexOf(fromId);
  const toIdx = order.indexOf(toId);
  if (fromIdx < 0 || toIdx < 0) return [...order];
  const next = [...order];
  const [moved] = next.splice(fromIdx, 1);
  next.splice(toIdx, 0, moved);
  return next;
}

export function moveDataTableColumnBy(order: readonly string[], id: string, delta: number): string[] {
  const idx = order.indexOf(id);
  if (idx < 0) return [...order];
  const target = Math.max(0, Math.min(order.length - 1, idx + delta));
  return reorderDataTableColumn(order, id, order[target]);
}

/**
 * Formats a Unix nanosecond timestamp (number > 1e12) or ISO date string into YYYY-MM-DD HH:mm:ss.
 */
export function formatTableTimestamp(input: number | string | undefined): string {
  if (input === undefined || input === null || input === "") return "—";
  let d: Date;
  if (typeof input === "number") {
    if (!Number.isFinite(input) || input <= 0) return "—";
    const ms = input > 1e12 ? Math.floor(input / 1_000_000) : input;
    d = new Date(ms);
  } else {
    d = new Date(input);
  }
  if (Number.isNaN(d.getTime())) return typeof input === "string" ? input : "—";
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}
