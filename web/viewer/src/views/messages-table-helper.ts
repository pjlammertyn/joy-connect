// SPDX-License-Identifier: MPL-2.0

import type { Flow, MessageDetail, SearchResultRow } from "../../../packages/core/src/index.js";

export type SortDir = "asc" | "desc";

export interface MessageColumnDef {
  id: string;
  label: string;
  defaultWidth: number;
  type: "number" | "text";
  isMetadata: boolean;
  metaKey?: string;
}

export interface MessagesTablePrefs {
  order: string[];
  widths: Record<string, number>;
  hidden: string[];
  metadataColumns: string[];
  pageSize: number;
  sortKey: string;
  sortDir: SortDir;
}

export interface FlowNodeMeta {
  id: string;
  label: string;
  kind: string;
  incomingIds: string[];
  incomingFrom: string[];
  depth: number;
}

export interface MessageConnectorSubRow {
  nodeId: string;
  nodeLabel: string;
  nodeKind: string;
  nodeSeq: number;
  depth: number;
  branchGlyph: string;
  arrowLabel: string;
  tsNs: number;
  completedTsNs: number;
  durationMs: number | null;
  attempts: number;
  status: string;
  errorText: string;
  ackCode: string;
  metadata: Record<string, string>;
}

export interface GroupedMessageRow {
  messageId: number;
  tsNs: number;
  messageType: string;
  status: string;
  sourceNodeId: string;
  sourceLabel: string;
  connectorSummary: string;
  metadata: Record<string, string>;
  subRows: MessageConnectorSubRow[];
}

export const BUILTIN_COLUMNS: readonly MessageColumnDef[] = [
  { id: "message_id", label: "ID", defaultWidth: 90, type: "number", isMetadata: false },
  { id: "ts_ns", label: "Timestamp", defaultWidth: 175, type: "number", isMetadata: false },
  { id: "connector", label: "Connector", defaultWidth: 220, type: "text", isMetadata: false },
  { id: "message_type", label: "Type", defaultWidth: 120, type: "text", isMetadata: false },
  { id: "status", label: "Status", defaultWidth: 115, type: "text", isMetadata: false },
];

export const DEFAULT_PAGE_SIZE = 25;
export const PAGE_SIZE_OPTIONS = [10, 25, 50, 100] as const;
export const MIN_COL_WIDTH = 60;
export const MAX_COL_WIDTH = 600;
export const DEFAULT_META_COL_WIDTH = 150;

const STATUS_PRIORITY: Record<string, number> = {
  ERROR: 6,
  QUEUED: 5,
  SENT: 4,
  FILTERED: 3,
  TRANSFORMED: 2,
  RECEIVED: 1,
};

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

export function formatTsNs(ns: number | undefined): string {
  if (!ns || !Number.isFinite(ns) || ns <= 0) return "—";
  const d = new Date(Math.floor(ns / 1_000_000));
  if (Number.isNaN(d.getTime())) return "—";
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

export function formatHopDurationMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return "";
  if (ms < 1) return "<1 ms";
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  if (ms >= 100) return `${Math.round(ms)} ms`;
  return `${Math.round(ms)} ms`;
}

const ACK_TEXT_RE = /\b(?:MSA\|(AA|AE|AR|CA|CE|CR)\b|(?:ACK|NACK)\s*\(?(AA|AE|AR|CA|CE|CR)\)?\b)/i;

export function extractAckCodeFromText(text?: string | null): string {
  if (!text) return "";
  const m = ACK_TEXT_RE.exec(text);
  if (!m) return "";
  return (m[1] || m[2] || "").toUpperCase();
}

export function extractAckCodeFromNode(node: {
  ack_code?: string;
  error_text?: string;
  maps?: Record<string, unknown>;
  content?: Record<string, unknown>;
}): string {
  if (typeof node.ack_code === "string" && node.ack_code.trim()) {
    return node.ack_code.trim().toUpperCase();
  }
  if (node.maps && typeof node.maps === "object") {
    for (const scope of ["connector", "response", "source"]) {
      const scopeVal = node.maps[scope];
      if (!scopeVal || typeof scopeVal !== "object" || Array.isArray(scopeVal)) continue;
      const rec = scopeVal as Record<string, unknown>;
      for (const k of ["ack_code", "msa_1"]) {
        const v = rec[k];
        if (typeof v === "string" && v.trim()) return v.trim().toUpperCase();
      }
      const httpStatus = rec.http_status;
      if (httpStatus !== undefined && httpStatus !== null && String(httpStatus).trim()) {
        return `HTTP ${String(httpStatus).trim()}`;
      }
    }
  }
  if (node.content && typeof node.content === "object") {
    for (const k of Object.keys(node.content)) {
      if (k.toLowerCase() !== "response") continue;
      const raw = node.content[k];
      const text =
        typeof raw === "string"
          ? raw
          : raw && typeof raw === "object"
            ? String((raw as Record<string, unknown>).payload ?? "")
            : "";
      const fromResp = extractAckCodeFromText(text);
      if (fromResp) return fromResp;
    }
  }
  return extractAckCodeFromText(node.error_text);
}

export function getSubRowModifiedMetadata(
  sr: MessageConnectorSubRow,
  parentRow: GroupedMessageRow,
  metaKey: string,
): { value: string; modified: boolean } {
  const srVal = sr.metadata[metaKey] ?? "";
  const parentVal = parentRow.metadata[metaKey] ?? "";
  if (!srVal || srVal === parentVal) {
    return { value: "", modified: false };
  }
  return { value: srVal, modified: true };
}

export function clampColumnWidth(width: number): number {
  if (!Number.isFinite(width)) return DEFAULT_META_COL_WIDTH;
  return Math.max(MIN_COL_WIDTH, Math.min(MAX_COL_WIDTH, Math.round(width)));
}

export function metaColId(fieldName: string): string {
  return `meta:${fieldName}`;
}

export function extractMetaDisplayValue(val: unknown): string {
  if (val === null || val === undefined) return "";
  if (typeof val === "string") return val;
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  if (typeof val === "object") {
    const rec = val as Record<string, unknown>;
    if ("type" in rec) {
      if (rec.null === true) return "";
      const t = String(rec.type ?? "").toLowerCase();
      if (t === "bool" || t === "boolean") {
        return Number(rec.i ?? 0) !== 0 || rec.s === "true" ? "true" : "false";
      }
      if (t === "timestamp") {
        const ns = Number(rec.i ?? 0);
        return ns > 0 ? formatTsNs(ns) : String(rec.s ?? "");
      }
      if (t === "int" || t === "int64" || t === "integer") {
        return String(rec.i ?? 0);
      }
      if (t === "float" || t === "double" || t === "float64") {
        return String(rec.f ?? 0);
      }
      return String(rec.s ?? "");
    }
    try {
      return JSON.stringify(val);
    } catch {
      return String(val);
    }
  }
  return String(val);
}

function normalizeMetadataMap(raw?: Record<string, unknown>): Record<string, string> {
  const out: Record<string, string> = {};
  if (!raw) return out;
  for (const [k, v] of Object.entries(raw)) {
    out[k] = extractMetaDisplayValue(v);
  }
  return out;
}

export function buildFlowNodeLookup(flow?: Flow | null): Map<string, FlowNodeMeta> {
  const lookup = new Map<string, FlowNodeMeta>();
  const nodes = flow?.spec?.nodes ?? [];
  const edges = flow?.spec?.edges ?? [];
  if (nodes.length === 0) return lookup;

  const incomingIds = new Map<string, string[]>();
  const outgoingIds = new Map<string, string[]>();
  for (const n of nodes) {
    const label = (typeof n.name === "string" && n.name.trim()) ? n.name.trim() : n.id;
    lookup.set(n.id, {
      id: n.id,
      label,
      kind: n.kind ?? "",
      incomingIds: [],
      incomingFrom: [],
      depth: 0,
    });
    incomingIds.set(n.id, []);
    outgoingIds.set(n.id, []);
  }

  for (const e of edges) {
    if (!e?.from || !e?.to) continue;
    if (!incomingIds.has(e.to)) incomingIds.set(e.to, []);
    incomingIds.get(e.to)!.push(e.from);
    if (!outgoingIds.has(e.from)) outgoingIds.set(e.from, []);
    outgoingIds.get(e.from)!.push(e.to);
  }

  // BFS topological depth from input/root nodes
  const depthMap = new Map<string, number>();
  const queue: string[] = [];
  for (const n of nodes) {
    const ins = incomingIds.get(n.id) ?? [];
    if (n.kind === "input" || ins.length === 0) {
      depthMap.set(n.id, 0);
      queue.push(n.id);
    }
  }
  let head = 0;
  const maxSteps = nodes.length * 4 + 16;
  while (head < queue.length && head < maxSteps) {
    const cur = queue[head++];
    const curDepth = depthMap.get(cur) ?? 0;
    for (const next of outgoingIds.get(cur) ?? []) {
      const candidate = curDepth + 1;
      const prev = depthMap.get(next);
      if (prev === undefined || candidate < prev) {
        depthMap.set(next, candidate);
        queue.push(next);
      }
    }
  }

  for (const [id, meta] of lookup.entries()) {
    meta.depth = depthMap.get(id) ?? 0;
    const ins = incomingIds.get(id) ?? [];
    meta.incomingIds = ins;
    meta.incomingFrom = ins.map((srcId) => lookup.get(srcId)?.label ?? srcId);
  }

  return lookup;
}

function aggregateStatus(statuses: string[]): string {
  let best = "RECEIVED";
  let bestRank = -1;
  for (const raw of statuses) {
    const st = (raw || "").toUpperCase();
    const rank = STATUS_PRIORITY[st] ?? 0;
    if (rank > bestRank) {
      bestRank = rank;
      best = st || best;
    }
  }
  return best;
}

function annotateSubRows(
  rawSubRows: Array<{
    nodeId: string;
    nodeKind: string;
    nodeSeq: number;
    tsNs: number;
    completedTsNs: number;
    attempts: number;
    status: string;
    errorText: string;
    ackCode: string;
    metadata: Record<string, string>;
  }>,
  lookup: Map<string, FlowNodeMeta>,
): MessageConnectorSubRow[] {
  const visitedIds = new Set(rawSubRows.map((r) => r.nodeId));

  // Compute longest path depth across visited nodes (with cycle guard)
  const memoDepth = new Map<string, number>();
  const visiting = new Set<string>();
  const computeDepth = (nodeId: string, fallbackKind: string, fallbackSeq: number): number => {
    if (memoDepth.has(nodeId)) return memoDepth.get(nodeId)!;
    if (visiting.has(nodeId)) return 0;
    const meta = lookup.get(nodeId);
    if (!meta) {
      return fallbackKind === "input" ? 0 : Math.max(1, fallbackSeq > 0 ? 1 : 0);
    }
    const visitedIns = meta.incomingIds.filter((id) => visitedIds.has(id));
    if (meta.kind === "input" || visitedIns.length === 0) {
      const d = meta.kind === "input" ? 0 : meta.depth;
      memoDepth.set(nodeId, d);
      return d;
    }
    visiting.add(nodeId);
    let maxParent = 0;
    for (const pid of visitedIns) {
      const pMeta = lookup.get(pid);
      const pd = computeDepth(pid, pMeta?.kind ?? "", 0);
      if (pd > maxParent) maxParent = pd;
    }
    visiting.delete(nodeId);
    const d = maxParent + 1;
    memoDepth.set(nodeId, d);
    return d;
  };

  const enriched: MessageConnectorSubRow[] = rawSubRows.map((r) => {
    const meta = lookup.get(r.nodeId);
    const depth = computeDepth(r.nodeId, r.nodeKind, r.nodeSeq);
    const nodeLabel = meta?.label ?? r.nodeId;
    const visitedIncoming = (meta?.incomingIds ?? [])
      .filter((id) => visitedIds.has(id))
      .map((id) => lookup.get(id)?.label ?? id);
    const incoming = visitedIncoming.length > 0 ? visitedIncoming : (meta?.incomingFrom ?? []);
    const arrowLabel = incoming.length > 0 ? `${incoming.join(", ")} → ${nodeLabel}` : nodeLabel;
    return {
      nodeId: r.nodeId,
      nodeLabel,
      nodeKind: r.nodeKind || meta?.kind || "",
      nodeSeq: r.nodeSeq,
      depth,
      branchGlyph: "",
      arrowLabel,
      tsNs: r.tsNs,
      completedTsNs: r.completedTsNs,
      durationMs: null,
      attempts: r.attempts,
      status: r.status,
      errorText: r.errorText,
      ackCode: r.ackCode,
      metadata: r.metadata,
    };
  });

  enriched.sort((a, b) => {
    if (a.depth !== b.depth) return a.depth - b.depth;
    if (a.nodeSeq !== b.nodeSeq) return a.nodeSeq - b.nodeSeq;
    if (a.tsNs !== b.tsNs) return a.tsNs - b.tsNs;
    return collator.compare(a.nodeId, b.nodeId);
  });

  // Compute per-hop duration relative to incoming parent completion timestamp when available.
  const byId = new Map<string, MessageConnectorSubRow>();
  for (const sr of enriched) {
    byId.set(sr.nodeId, sr);
  }
  for (const sr of enriched) {
    if (sr.completedTsNs > 0 && sr.tsNs > 0 && sr.completedTsNs >= sr.tsNs) {
      const meta = lookup.get(sr.nodeId);
      let baseline = sr.tsNs;
      if (meta && meta.incomingIds.length > 0) {
        let maxParentDone = 0;
        for (const pid of meta.incomingIds) {
          const parent = byId.get(pid);
          if (parent && parent.completedTsNs > 0 && parent.completedTsNs <= sr.completedTsNs) {
            if (parent.completedTsNs > maxParentDone) {
              maxParentDone = parent.completedTsNs;
            }
          }
        }
        if (maxParentDone > 0) {
          baseline = maxParentDone;
        }
      }
      sr.durationMs = Math.max(0, (sr.completedTsNs - baseline) / 1_000_000);
    } else {
      sr.durationMs = null;
    }
  }

  // Assign tree/branch glyphs grouped by depth level
  const depthCounts = new Map<number, number>();
  for (const sr of enriched) {
    depthCounts.set(sr.depth, (depthCounts.get(sr.depth) ?? 0) + 1);
  }
  const depthSeen = new Map<number, number>();
  for (const sr of enriched) {
    const count = depthCounts.get(sr.depth) ?? 1;
    const idx = depthSeen.get(sr.depth) ?? 0;
    depthSeen.set(sr.depth, idx + 1);
    if (sr.depth === 0 && count === 1) {
      sr.branchGlyph = "•";
    } else if (count > 1) {
      sr.branchGlyph = idx === count - 1 ? "└─" : "├─";
    } else {
      sr.branchGlyph = "↳";
    }
  }

  return enriched;
}

function buildConnectorSummary(subRows: MessageConnectorSubRow[]): {
  sourceNodeId: string;
  sourceLabel: string;
  connectorSummary: string;
} {
  if (subRows.length === 0) {
    return { sourceNodeId: "", sourceLabel: "—", connectorSummary: "—" };
  }
  const first = subRows.find((r) => r.nodeKind === "input") ?? subRows[0];
  if (subRows.length === 1) {
    return {
      sourceNodeId: first.nodeId,
      sourceLabel: first.nodeLabel,
      connectorSummary: first.nodeLabel,
    };
  }
  const others = subRows.length - 1;
  return {
    sourceNodeId: first.nodeId,
    sourceLabel: first.nodeLabel,
    connectorSummary: `${first.nodeLabel} (+${others} ${others === 1 ? "step" : "steps"})`,
  };
}

export function groupSearchRowsByMessage(
  rows: SearchResultRow[],
  flow?: Flow | null,
): GroupedMessageRow[] {
  const lookup = buildFlowNodeLookup(flow);
  const buckets = new Map<number, SearchResultRow[]>();
  const order: number[] = [];

  for (const row of rows) {
    let arr = buckets.get(row.message_id);
    if (!arr) {
      arr = [];
      buckets.set(row.message_id, arr);
      order.push(row.message_id);
    }
    arr.push(row);
  }

  const out: GroupedMessageRow[] = [];
  for (const msgId of order) {
    const items = buckets.get(msgId)!;
    const mergedMeta: Record<string, string> = {};
    let minTs = items[0]?.ts_ns ?? 0;
    let messageType = "";
    const statuses: string[] = [];

    const rawSubs = items.map((item) => {
      if (item.ts_ns > 0 && (minTs <= 0 || item.ts_ns < minTs)) {
        minTs = item.ts_ns;
      }
      if (!messageType && item.message_type) {
        messageType = item.message_type;
      }
      statuses.push(item.status);
      const norm = normalizeMetadataMap(item.metadata);
      for (const [k, v] of Object.entries(norm)) {
        if (v !== "" || !(k in mergedMeta)) {
          mergedMeta[k] = v;
        }
      }
      return {
        nodeId: item.node_id,
        nodeKind: item.node_kind,
        nodeSeq: item.node_seq,
        tsNs: item.ts_ns,
        completedTsNs: item.completed_ts_ns ?? 0,
        attempts: item.send_attempts ?? 0,
        status: item.status,
        errorText: item.error_text ?? "",
        ackCode: item.ack_code || extractAckCodeFromText(item.error_text),
        metadata: norm,
      };
    });

    const subRows = annotateSubRows(rawSubs, lookup);
    const { sourceNodeId, sourceLabel, connectorSummary } = buildConnectorSummary(subRows);

    out.push({
      messageId: msgId,
      tsNs: minTs,
      messageType,
      status: aggregateStatus(statuses),
      sourceNodeId,
      sourceLabel,
      connectorSummary,
      metadata: mergedMeta,
      subRows,
    });
  }

  return out;
}

export function mergeMessageDetailSubRows(
  row: GroupedMessageRow,
  detail: MessageDetail | null | undefined,
  flow?: Flow | null,
): MessageConnectorSubRow[] {
  if (!detail?.nodes || detail.nodes.length === 0) {
    return row.subRows;
  }
  const lookup = buildFlowNodeLookup(flow);
  const byNode = new Map<
    string,
    {
      nodeId: string;
      nodeKind: string;
      nodeSeq: number;
      tsNs: number;
      completedTsNs: number;
      attempts: number;
      status: string;
      errorText: string;
      ackCode: string;
      metadata: Record<string, string>;
    }
  >();

  for (const sr of row.subRows) {
    byNode.set(sr.nodeId, {
      nodeId: sr.nodeId,
      nodeKind: sr.nodeKind,
      nodeSeq: sr.nodeSeq,
      tsNs: sr.tsNs,
      completedTsNs: sr.completedTsNs,
      attempts: sr.attempts,
      status: sr.status,
      errorText: sr.errorText,
      ackCode: sr.ackCode,
      metadata: { ...sr.metadata },
    });
  }

  for (const dn of detail.nodes) {
    const existing = byNode.get(dn.node_id);
    const detailMeta = normalizeMetadataMap(dn.metadata as Record<string, unknown> | undefined);
    const mergedMeta = { ...(existing?.metadata ?? {}), ...detailMeta };
    const attemptsVal =
      typeof dn.send_attempts === "number"
        ? dn.send_attempts
        : typeof dn.attempts === "number"
          ? dn.attempts
          : (existing?.attempts ?? 0);
    const ackFromDetail = extractAckCodeFromNode({
      error_text: dn.error_text,
      maps: dn.maps as Record<string, unknown> | undefined,
      content: dn.content as Record<string, unknown> | undefined,
    });
    byNode.set(dn.node_id, {
      nodeId: dn.node_id,
      nodeKind: dn.node_kind || existing?.nodeKind || "",
      nodeSeq: typeof dn.node_seq === "number" ? dn.node_seq : (existing?.nodeSeq ?? 0),
      tsNs: existing?.tsNs || dn.created_at_ns || dn.updated_at_ns || 0,
      completedTsNs: dn.updated_at_ns || existing?.completedTsNs || 0,
      attempts: attemptsVal,
      status: dn.status || existing?.status || "",
      errorText: dn.error_text || existing?.errorText || "",
      ackCode: ackFromDetail || existing?.ackCode || "",
      metadata: mergedMeta,
    });
  }

  return annotateSubRows(Array.from(byNode.values()), lookup);
}

export function buildAllColumns(prefs: MessagesTablePrefs): MessageColumnDef[] {
  const map = new Map<string, MessageColumnDef>();
  for (const col of BUILTIN_COLUMNS) {
    map.set(col.id, col);
  }
  for (const key of prefs.metadataColumns) {
    const id = metaColId(key);
    map.set(id, {
      id,
      label: key,
      defaultWidth: DEFAULT_META_COL_WIDTH,
      type: "text",
      isMetadata: true,
      metaKey: key,
    });
  }

  const ordered: MessageColumnDef[] = [];
  const seen = new Set<string>();
  for (const id of prefs.order) {
    const col = map.get(id);
    if (col && !seen.has(id)) {
      ordered.push(col);
      seen.add(id);
    }
  }
  for (const [id, col] of map.entries()) {
    if (!seen.has(id)) {
      ordered.push(col);
      seen.add(id);
    }
  }
  return ordered;
}

export function getVisibleColumns(prefs: MessagesTablePrefs): MessageColumnDef[] {
  const hiddenSet = new Set(prefs.hidden);
  return buildAllColumns(prefs).filter((c) => !hiddenSet.has(c.id));
}

export function sortGroupedRows(
  rows: GroupedMessageRow[],
  sortKey: string,
  sortDir: SortDir,
): GroupedMessageRow[] {
  const factor = sortDir === "asc" ? 1 : -1;
  const copy = [...rows];
  copy.sort((a, b) => {
    let cmp = 0;
    if (sortKey === "message_id") {
      cmp = a.messageId - b.messageId;
    } else if (sortKey === "ts_ns") {
      cmp = a.tsNs - b.tsNs;
    } else if (sortKey === "connector") {
      cmp = collator.compare(a.connectorSummary, b.connectorSummary);
    } else if (sortKey === "message_type") {
      cmp = collator.compare(a.messageType, b.messageType);
    } else if (sortKey === "status") {
      cmp = collator.compare(a.status, b.status);
    } else if (sortKey.startsWith("meta:")) {
      const k = sortKey.slice(5);
      cmp = collator.compare(a.metadata[k] ?? "", b.metadata[k] ?? "");
    }
    if (cmp === 0) {
      cmp = a.messageId - b.messageId;
    }
    return cmp * factor;
  });
  return copy;
}

export function defaultTablePrefs(): MessagesTablePrefs {
  return {
    order: BUILTIN_COLUMNS.map((c) => c.id),
    widths: Object.fromEntries(BUILTIN_COLUMNS.map((c) => [c.id, c.defaultWidth])),
    hidden: [],
    metadataColumns: [],
    pageSize: DEFAULT_PAGE_SIZE,
    sortKey: "ts_ns",
    sortDir: "desc",
  };
}

function prefsStorageKey(flowId: string): string {
  return `jc:viewer:messages-table:v1:${flowId}`;
}

export function loadFlowTablePrefs(flowId: string): MessagesTablePrefs {
  const def = defaultTablePrefs();
  if (!flowId || typeof localStorage === "undefined") {
    return def;
  }
  try {
    const raw = localStorage.getItem(prefsStorageKey(flowId));
    if (!raw) return def;
    const parsed = JSON.parse(raw) as Partial<MessagesTablePrefs>;
    const metadataColumns = Array.isArray(parsed.metadataColumns)
      ? Array.from(
          new Set(
            parsed.metadataColumns
              .filter((k): k is string => typeof k === "string")
              .map((k) => k.trim())
              .filter((k) => k.length > 0),
          ),
        )
      : [];
    const validIds = new Set([
      ...BUILTIN_COLUMNS.map((c) => c.id),
      ...metadataColumns.map(metaColId),
    ]);
    const order: string[] = [];
    if (Array.isArray(parsed.order)) {
      for (const id of parsed.order) {
        if (typeof id === "string" && validIds.has(id) && !order.includes(id)) {
          order.push(id);
        }
      }
    }
    for (const id of validIds) {
      if (!order.includes(id)) order.push(id);
    }

    const widths: Record<string, number> = { ...def.widths };
    if (parsed.widths && typeof parsed.widths === "object") {
      for (const [k, v] of Object.entries(parsed.widths)) {
        if (validIds.has(k) && typeof v === "number" && Number.isFinite(v)) {
          widths[k] = clampColumnWidth(v);
        }
      }
    }

    const hidden = Array.isArray(parsed.hidden)
      ? Array.from(
          new Set(
            parsed.hidden.filter((id): id is string => typeof id === "string" && validIds.has(id)),
          ),
        )
      : [];

    const pageSize =
      typeof parsed.pageSize === "number" &&
      (PAGE_SIZE_OPTIONS as readonly number[]).includes(parsed.pageSize)
        ? parsed.pageSize
        : DEFAULT_PAGE_SIZE;

    const sortKey =
      typeof parsed.sortKey === "string" && validIds.has(parsed.sortKey)
        ? parsed.sortKey
        : def.sortKey;
    const sortDir: SortDir = parsed.sortDir === "asc" ? "asc" : "desc";

    return { order, widths, hidden, metadataColumns, pageSize, sortKey, sortDir };
  } catch {
    return def;
  }
}

export function saveFlowTablePrefs(flowId: string, prefs: MessagesTablePrefs): void {
  if (!flowId || typeof localStorage === "undefined") return;
  try {
    localStorage.setItem(prefsStorageKey(flowId), JSON.stringify(prefs));
  } catch {
    // Ignore quota or unavailable storage errors.
  }
}

export function resetFlowTablePrefs(flowId: string): MessagesTablePrefs {
  const def = defaultTablePrefs();
  if (flowId && typeof localStorage !== "undefined") {
    try {
      localStorage.removeItem(prefsStorageKey(flowId));
    } catch {
      // Ignore unavailable storage errors.
    }
  }
  return def;
}

export function reorderColumn(order: string[], fromId: string, toId: string): string[] {
  if (fromId === toId) return [...order];
  const fromIdx = order.indexOf(fromId);
  const toIdx = order.indexOf(toId);
  if (fromIdx < 0 || toIdx < 0) return [...order];
  const next = [...order];
  const [moved] = next.splice(fromIdx, 1);
  next.splice(toIdx, 0, moved);
  return next;
}

export function moveColumnBy(order: string[], id: string, delta: number): string[] {
  const idx = order.indexOf(id);
  if (idx < 0) return [...order];
  const target = Math.max(0, Math.min(order.length - 1, idx + delta));
  return reorderColumn(order, id, order[target]);
}

export function addMetadataColumn(prefs: MessagesTablePrefs, rawKey: string): MessagesTablePrefs {
  const key = rawKey.trim();
  if (!key) return prefs;
  const id = metaColId(key);
  const metadataColumns = prefs.metadataColumns.includes(key)
    ? prefs.metadataColumns
    : [...prefs.metadataColumns, key];
  const order = prefs.order.includes(id) ? prefs.order : [...prefs.order, id];
  const hidden = prefs.hidden.filter((h) => h !== id);
  const widths =
    id in prefs.widths ? prefs.widths : { ...prefs.widths, [id]: DEFAULT_META_COL_WIDTH };
  return { ...prefs, metadataColumns, order, hidden, widths };
}

export function removeMetadataColumn(prefs: MessagesTablePrefs, key: string): MessagesTablePrefs {
  const id = metaColId(key);
  const metadataColumns = prefs.metadataColumns.filter((k) => k !== key);
  const order = prefs.order.filter((c) => c !== id);
  const hidden = prefs.hidden.filter((h) => h !== id);
  const widths = { ...prefs.widths };
  delete widths[id];
  const sortKey = prefs.sortKey === id ? "ts_ns" : prefs.sortKey;
  return { ...prefs, metadataColumns, order, hidden, widths, sortKey };
}
