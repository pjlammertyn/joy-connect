// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import {
  ApiError,
  appServicesContext,
  type AlertEventRecord,
  type AppServices,
  type Flow,
  type FlowRuntimeStatus,
  type SystemHealthResponse,
  type SystemInfoResponse,
} from "../../../packages/core/src/index.js";
import {
  aggregateWindowSeries,
  bucketsToSamples,
  buildWindowSeries,
  recordStatusDelta,
  renderMiniActivitySVG,
  renderOutcomeDonutSVG,
  renderTrafficGraphSVG,
  summarizeSeries,
  type ThroughputSample,
} from "./dashboard-charts.js";

type StatsMode = "live" | "lifetime";

type SortKey =
  | "status"
  | "name"
  | "revision"
  | "deployed"
  | "received"
  | "filtered"
  | "queued"
  | "sent"
  | "errored"
  | "connection";

type SortDir = "asc" | "desc";

type ConnectionTone = "neutral" | "ok" | "warn" | "err" | "info";

interface ConnectionSummary {
  label: string;
  tone: ConnectionTone;
  detail: string;
  rank: number;
}

interface FlowStatRow {
  flow: Flow;
  status: FlowRuntimeStatus | null;
  state: string;
  revision: number;
  deployedNs: number;
  received: number;
  filtered: number;
  queued: number;
  sent: number;
  errored: number;
  connection: ConnectionSummary;
}

const SSE_FLOW_EVENTS = [
  "flow.started",
  "flow.stopped",
  "flow.paused",
  "flow.updated",
  "flow.rolled_back",
] as const;

const REQUEST_TIMEOUT_MS = 15000;

const STATE_RANK: Record<string, number> = {
  DEGRADED: 0,
  STARTING: 1,
  STOPPING: 2,
  STARTED: 3,
  PAUSED: 4,
  STOPPED: 5,
};

const AUTO_REFRESH_MS = 5000;

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

function fmtCount(n: number): string {
  return n.toLocaleString();
}

function fmtTimestampNs(ns: number): string {
  if (!ns || !Number.isFinite(ns) || ns <= 0) return "—";
  const d = new Date(Math.floor(ns / 1_000_000));
  if (Number.isNaN(d.getTime())) return "—";
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

function fmtClockTime(d: Date): string {
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

function summarizeConnection(st: FlowRuntimeStatus | null, state: string): ConnectionSummary {
  const nodes = st?.nodes ?? {};
  const entries = Object.entries(nodes);
  const details: string[] = [];
  for (const [id, val] of entries) {
    details.push(`${id}: ${val}`);
  }
  if (st?.last_error) {
    details.push(`Last error: ${st.last_error}`);
  }
  const detail = details.join("\n");

  if (entries.length > 0) {
    const values = entries.map(([, v]) => String(v).toUpperCase());
    const degradedCount = values.filter((v) => v === "DEGRADED").length;
    const connectedCount = values.filter((v) => v === "CONNECTED").length;
    const listeningCount = values.filter((v) => v === "LISTENING").length;
    if (degradedCount > 0) {
      return {
        label: entries.length > 1 ? `Degraded (${degradedCount}/${entries.length})` : "Degraded",
        tone: "err",
        detail,
        rank: 0,
      };
    }
    if (connectedCount > 0) {
      return {
        label: entries.length > 1 ? `Connected (${connectedCount}/${entries.length})` : "Connected",
        tone: "ok",
        detail,
        rank: 1,
      };
    }
    if (listeningCount > 0) {
      return {
        label: "Listening",
        tone: "info",
        detail,
        rank: 2,
      };
    }
    return {
      label: "Idle",
      tone: "neutral",
      detail,
      rank: 4,
    };
  }

  if (state === "STARTED") {
    return { label: "Active", tone: "ok", detail: detail || "Flow is running", rank: 1 };
  }
  if (state === "PAUSED") {
    return { label: "Paused", tone: "warn", detail: detail || "Flow is paused", rank: 3 };
  }
  if (state === "DEGRADED") {
    return { label: "Degraded", tone: "err", detail: detail || "Flow is degraded", rank: 0 };
  }
  return { label: "Disconnected", tone: "neutral", detail: detail || "Not deployed", rank: 5 };
}

function stateBadgeClass(state: string): string {
  switch (state) {
    case "STARTED":
      return "is-started";
    case "PAUSED":
      return "is-paused";
    case "DEGRADED":
      return "is-degraded";
    case "STARTING":
    case "STOPPING":
      return "is-starting";
    default:
      return "is-stopped";
  }
}

export class JcViewerDashboardView extends SignalWatcher(LitElement) {
  static properties = {
    info: { attribute: false },
    health: { attribute: false },
    openAlerts: { attribute: false },
    flowStatuses: { attribute: false },
    loading: { type: Boolean, state: true },
    refreshingStats: { type: Boolean, state: true },
    statsQuery: { type: String, state: true },
    sortKey: { type: String, state: true },
    sortDir: { type: String, state: true },
    autoRefresh: { type: Boolean, state: true },
    lastUpdatedAt: { type: String, state: true },
    selectedFlowId: { type: String, state: true },
    statsMode: { type: String, state: true },
    hoverIndex: { attribute: false },
  };

  declare info: SystemInfoResponse | null;
  declare health: SystemHealthResponse | null;
  declare openAlerts: AlertEventRecord[];
  declare flowStatuses: Record<string, FlowRuntimeStatus>;
  declare loading: boolean;
  declare refreshingStats: boolean;
  declare statsQuery: string;
  declare sortKey: SortKey;
  declare sortDir: SortDir;
  declare autoRefresh: boolean;
  declare lastUpdatedAt: string;
  declare selectedFlowId: string;
  declare statsMode: StatsMode;
  declare hoverIndex: number | null;

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

  private refreshTimer: number | null = null;
  private sseDebounceTimer: number | null = null;
  private sseUnsubs: Array<() => void> = [];
  private sseBound = false;
  private statsAbortCtrl: AbortController | null = null;
  private statsInFlight = false;
  private statsPendingRefresh = false;
  private statsPendingManual = false;
  private metaAbortCtrl: AbortController | null = null;
  private usedStatusFallback = false;
  private initialLoaded = false;
  private mounted = false;
  private lastFlowIdsKey = "";
  private prevStreamState = "";
  private flowHistory: Record<string, ThroughputSample[]> = {};

  static styles = css`
    :host {
      display: grid;
      gap: var(--jc-space-4, 16px);
    }
    h1 {
      margin: 0;
    }
    .cards {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px;
    }
    .card {
      container-type: inline-size;
      content-visibility: auto;
      contain-intrinsic-size: auto 220px auto 110px;
      display: grid;
      gap: 8px;
      padding: var(--jc-space-4, 16px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
    }
    @supports not (content-visibility: auto) {
      .card,
      .widget-card {
        contain: layout style paint;
      }
    }
    .card h2 {
      margin: 0;
      font-size: var(--jc-text-md, 14px);
      color: var(--jc-text-muted);
    }
    .charts-grid {
      display: grid;
      grid-template-columns: minmax(0, 2fr) minmax(260px, 1fr);
      gap: 12px;
    }
    @media (max-width: 960px) {
      .charts-grid {
        grid-template-columns: minmax(0, 1fr);
      }
    }
    .widget-card {
      container-type: inline-size;
      content-visibility: auto;
      contain-intrinsic-size: auto 320px auto 240px;
      display: grid;
      gap: 10px;
      padding: var(--jc-space-4, 16px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      min-inline-size: 0;
    }
    .widget-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .widget-title-group {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }
    .widget-head h2 {
      margin: 0;
      font-size: var(--jc-text-md, 15px);
    }
    .widget-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-text-muted);
      font-variant-numeric: tabular-nums;
    }
    .traffic-svg {
      display: block;
      inline-size: 100%;
      block-size: 184px;
      overflow: visible;
    }
    .traffic-svg .grid-line {
      stroke: var(--jc-border);
      stroke-dasharray: 3 3;
      stroke-width: 1;
    }
    .traffic-svg .axis-label {
      fill: var(--jc-text-muted);
      font-size: 10px;
      font-variant-numeric: tabular-nums;
    }
    .traffic-svg .area-received {
      fill: var(--jc-accent, #2563eb);
      fill-opacity: 0.14;
    }
    .traffic-svg .area-sent {
      fill: var(--jc-ok, #16a34a);
      fill-opacity: 0.16;
    }
    .traffic-svg .area-errored {
      fill: var(--jc-err, #dc2626);
      fill-opacity: 0.16;
    }
    .traffic-svg polyline {
      fill: none;
      stroke-width: 2;
      stroke-linejoin: round;
      stroke-linecap: round;
    }
    .traffic-svg .line-received {
      stroke: var(--jc-accent, #2563eb);
    }
    .traffic-svg .line-sent {
      stroke: var(--jc-ok, #16a34a);
    }
    .traffic-svg .line-filtered {
      stroke: var(--jc-warn, #d97706);
      stroke-dasharray: 4 2;
    }
    .traffic-svg .line-errored {
      stroke: var(--jc-err, #dc2626);
    }
    .traffic-svg .hover-guide {
      stroke: var(--jc-text-muted);
      stroke-width: 1;
      stroke-dasharray: 2 2;
    }
    .traffic-svg .dot-received { fill: var(--jc-accent, #2563eb); }
    .traffic-svg .dot-sent { fill: var(--jc-ok, #16a34a); }
    .traffic-svg .dot-filtered { fill: var(--jc-warn, #d97706); }
    .traffic-svg .dot-errored { fill: var(--jc-err, #dc2626); }
    .chart-legend {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 14px;
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-text-muted);
      font-variant-numeric: tabular-nums;
    }
    .chart-legend-item {
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }
    .swatch {
      inline-size: 10px;
      block-size: 3px;
      border-radius: 2px;
      display: inline-block;
    }
    .swatch.is-received { background: var(--jc-accent, #2563eb); }
    .swatch.is-sent { background: var(--jc-ok, #16a34a); }
    .swatch.is-filtered { background: var(--jc-warn, #d97706); }
    .swatch.is-errored { background: var(--jc-err, #dc2626); }
    .hover-readout {
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-text);
      font-variant-numeric: tabular-nums;
    }
    .donut-wrap {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: center;
      gap: 16px;
    }
    .donut-svg {
      inline-size: 128px;
      block-size: 128px;
      flex-shrink: 0;
    }
    .donut-track {
      fill: none;
      stroke: var(--jc-surface-2);
      stroke-width: 14;
    }
    .donut-seg {
      fill: none;
      stroke-width: 14;
      stroke-linecap: butt;
    }
    .donut-seg.seg-sent { stroke: var(--jc-ok, #16a34a); }
    .donut-seg.seg-filtered { stroke: var(--jc-warn, #d97706); }
    .donut-seg.seg-queued { stroke: var(--jc-accent, #2563eb); }
    .donut-seg.seg-errored { stroke: var(--jc-err, #dc2626); }
    .donut-pct {
      fill: var(--jc-text);
      font-size: 20px;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
    }
    .donut-sub {
      fill: var(--jc-text-muted);
      font-size: 11px;
    }
    .donut-legend {
      margin: 0;
      display: grid;
      gap: 6px;
      min-inline-size: 140px;
      flex: 1;
    }
    .legend-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      font-size: var(--jc-text-xs, 12px);
    }
    .legend-item dt {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      color: var(--jc-text-muted);
    }
    .legend-item dd {
      margin: 0;
      font-weight: 600;
      font-variant-numeric: tabular-nums;
    }
    .legend-pct {
      color: var(--jc-text-muted);
      font-weight: 400;
    }
    .legend-swatch {
      inline-size: 9px;
      block-size: 9px;
      border-radius: 2px;
      display: inline-block;
    }
    .legend-swatch.seg-sent { background: var(--jc-ok, #16a34a); }
    .legend-swatch.seg-filtered { background: var(--jc-warn, #d97706); }
    .legend-swatch.seg-queued { background: var(--jc-accent, #2563eb); }
    .legend-swatch.seg-errored { background: var(--jc-err, #dc2626); }
    .mode-toggle {
      display: inline-flex;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      overflow: hidden;
      background: var(--jc-surface-2);
    }
    .mode-btn {
      padding: 4px 10px;
      border: none;
      background: transparent;
      color: var(--jc-text-muted);
      font: inherit;
      font-size: var(--jc-text-xs, 12px);
      font-weight: 600;
      cursor: pointer;
    }
    .mode-btn[aria-pressed="true"] {
      background: var(--jc-accent, #2563eb);
      color: #fff;
    }
    .mode-btn:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: -2px;
    }
    .mini-spark-svg {
      display: block;
      inline-size: 96px;
      block-size: 26px;
    }
    .mini-spark-svg .mini-area {
      fill: var(--jc-ok, #16a34a);
      fill-opacity: 0.16;
    }
    .mini-spark-svg .mini-line {
      fill: none;
      stroke: var(--jc-ok, #16a34a);
      stroke-width: 1.75;
      stroke-linecap: round;
      stroke-linejoin: round;
    }
    .mini-spark-svg .mini-err-line {
      fill: none;
      stroke: var(--jc-err, #dc2626);
      stroke-width: 1.5;
      stroke-linecap: round;
      stroke-linejoin: round;
    }
    .mini-spark-svg.is-err .mini-area {
      fill: var(--jc-err, #dc2626);
      fill-opacity: 0.12;
    }
    .mini-spark-svg.is-err .mini-line {
      stroke: var(--jc-accent, #2563eb);
    }
    .mini-spark-svg.is-idle .mini-area {
      fill: var(--jc-text-muted);
      fill-opacity: 0.08;
    }
    .mini-spark-svg.is-idle .mini-line {
      stroke: var(--jc-border);
    }
    .activity-col {
      inline-size: 110px;
    }
    .metric {
      font-size: var(--jc-text-2xl, 24px);
      font-weight: 700;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }
    .stats-section {
      display: grid;
      gap: 12px;
      padding: var(--jc-space-4, 16px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
    }
    .stats-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }
    .stats-title-group {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }
    .stats-title-group h2 {
      margin: 0;
      font-size: var(--jc-text-lg, 16px);
    }
    .stats-controls {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }
    .refresh-btn {
      flex-shrink: 0;
    }
    .stats-filter {
      min-inline-size: 200px;
    }
    .updated-label {
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-text-muted);
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }
    .stats-table-wrap {
      overflow: auto;
      max-inline-size: 100%;
      max-block-size: min(520px, 65vh);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
    }
    .stats-table {
      inline-size: 100%;
      border-collapse: separate;
      border-spacing: 0;
      font-size: var(--jc-text-sm, 13px);
    }
    .stats-table thead th {
      position: sticky;
      inset-block-start: 0;
      z-index: 1;
      background: var(--jc-surface-2);
      border-block-end: 1px solid var(--jc-border);
      padding: 6px 10px;
      text-align: start;
      white-space: nowrap;
      font-weight: 600;
    }
    .stats-table thead th.num-col,
    .stats-table tbody td.num-col,
    .stats-table tfoot td.num-col {
      text-align: end;
      font-variant-numeric: tabular-nums;
    }
    .sort-btn {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 0;
      border: none;
      background: transparent;
      color: inherit;
      font: inherit;
      font-weight: 600;
      cursor: pointer;
    }
    .sort-btn:hover {
      color: var(--jc-accent);
    }
    .sort-btn:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 2px;
      border-radius: 3px;
    }
    .sort-indicator {
      font-size: 10px;
      color: var(--jc-text-muted);
    }
    .stats-table thead th[aria-sort="ascending"] .sort-indicator,
    .stats-table thead th[aria-sort="descending"] .sort-indicator {
      color: var(--jc-accent);
    }
    .stats-table tbody td {
      padding: 8px 10px;
      border-block-end: 1px solid var(--jc-border);
      vertical-align: middle;
      white-space: nowrap;
    }
    .stats-table tbody tr {
      cursor: pointer;
    }
    .stats-table tbody tr:hover {
      background: var(--jc-surface-2);
    }
    .stats-table tbody tr.is-selected {
      background: var(--jc-surface-2);
      outline: 1px solid var(--jc-accent);
      outline-offset: -1px;
    }
    .stats-table tbody tr:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: -2px;
    }
    .stats-table tbody tr:last-child td {
      border-block-end: none;
    }
    .stats-table tfoot td {
      padding: 8px 10px;
      border-block-start: 2px solid var(--jc-border);
      background: var(--jc-surface-2);
      font-weight: 700;
      white-space: nowrap;
    }
    .flow-name-cell {
      display: flex;
      flex-direction: column;
      gap: 1px;
    }
    .flow-name {
      font-weight: 600;
    }
    .flow-group {
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-text-muted);
    }
    .state-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
      font-size: var(--jc-text-xs, 12px);
      font-weight: 600;
      line-height: 1.3;
    }
    .state-dot {
      inline-size: 7px;
      block-size: 7px;
      border-radius: 999px;
      background: var(--jc-text-muted);
      flex-shrink: 0;
    }
    .state-pill.is-started {
      border-color: var(--jc-ok);
      color: var(--jc-ok);
    }
    .state-pill.is-started .state-dot {
      background: var(--jc-ok);
    }
    .state-pill.is-paused {
      border-color: var(--jc-warn);
      color: var(--jc-warn);
    }
    .state-pill.is-paused .state-dot {
      background: var(--jc-warn);
    }
    .state-pill.is-degraded {
      border-color: var(--jc-err);
      color: var(--jc-err);
    }
    .state-pill.is-degraded .state-dot {
      background: var(--jc-err);
    }
    .state-pill.is-starting {
      border-color: var(--jc-info);
      color: var(--jc-info);
    }
    .state-pill.is-starting .state-dot {
      background: var(--jc-info);
    }
    .state-pill.is-stopped {
      color: var(--jc-text-muted);
    }
    .num-warn {
      color: var(--jc-warn);
      font-weight: 600;
    }
    .num-ok {
      color: var(--jc-ok);
      font-weight: 600;
    }
    .num-err {
      color: var(--jc-err);
      font-weight: 600;
    }
    .mono-ts {
      font-variant-numeric: tabular-nums;
      color: var(--jc-text-muted);
      font-size: var(--jc-text-xs, 12px);
    }
    .empty-cell {
      text-align: center;
      color: var(--jc-text-muted);
      padding: 20px 12px;
    }
  `;

  constructor() {
    super();
    this.info = null;
    this.health = null;
    this.openAlerts = [];
    this.flowStatuses = {};
    this.loading = false;
    this.refreshingStats = false;
    this.statsQuery = "";
    this.sortKey = "name";
    this.sortDir = "asc";
    this.autoRefresh = true;
    this.lastUpdatedAt = "";
    this.selectedFlowId = "";
    this.statsMode = "live";
    this.hoverIndex = null;
  }

  private get services(): AppServices | undefined {
    return this.svc.value;
  }

  connectedCallback() {
    super.connectedCallback();
    this.mounted = true;
    this.bindSSE();
    this.startAutoRefresh();
    void this.refresh(false);
  }

  disconnectedCallback() {
    this.mounted = false;
    super.disconnectedCallback();
    this.stopAutoRefresh();
    if (this.sseDebounceTimer !== null) {
      clearTimeout(this.sseDebounceTimer);
      this.sseDebounceTimer = null;
    }
    this.statsAbortCtrl?.abort();
    this.statsAbortCtrl = null;
    this.statsInFlight = false;
    this.statsPendingRefresh = false;
    this.statsPendingManual = false;
    this.metaAbortCtrl?.abort();
    this.metaAbortCtrl = null;
    for (const unsub of this.sseUnsubs) {
      unsub();
    }
    this.sseUnsubs = [];
    this.sseBound = false;
  }

  updated() {
    this.bindSSE();
    const s = this.services;
    if (!s || !s.session.isAuthenticated.get()) return;
    const streamState = s.events.state.get();
    if (!this.initialLoaded) {
      this.prevStreamState = streamState;
      void this.refresh(false);
      return;
    }
    if (
      streamState === "connected" &&
      (this.prevStreamState === "reconnecting" || this.prevStreamState === "disconnected")
    ) {
      void this.loadFlowStatuses({ manual: false });
    }
    this.prevStreamState = streamState;
    const flowIdsKey = s.flows.items
      .get()
      .map((f) => f.id)
      .join(",");
    if (flowIdsKey && flowIdsKey !== this.lastFlowIdsKey) {
      this.lastFlowIdsKey = flowIdsKey;
      if (this.usedStatusFallback) {
        void this.loadFlowStatuses({ manual: false });
      }
    }
  }

  private bindSSE() {
    const s = this.services;
    if (!s || this.sseBound) return;
    this.sseBound = true;
    this.sseUnsubs.push(
      s.events.subscribe("flow.status", (payload) => {
        if (!this.autoRefresh) return;
        const st = payload as Partial<FlowRuntimeStatus> | null;
        if (st && typeof st.flow_id === "string" && st.stats != null) {
          const prev = this.flowStatuses[st.flow_id];
          const nextSt = st as FlowRuntimeStatus;
          this.flowHistory = {
            ...this.flowHistory,
            [st.flow_id]: recordStatusDelta(prev, nextSt, this.flowHistory[st.flow_id]),
          };
          this.flowStatuses = { ...this.flowStatuses, [st.flow_id]: nextSt };
          this.lastUpdatedAt = fmtClockTime(new Date());
        }
      }),
    );
    this.sseUnsubs.push(
      s.events.subscribe("resync", () => {
        void this.loadFlowStatuses({ manual: false });
      }),
    );
    for (const evt of SSE_FLOW_EVENTS) {
      this.sseUnsubs.push(
        s.events.subscribe(evt, () => {
          this.scheduleStatsRefresh();
        }),
      );
    }
    for (const evt of ["flow.created", "flow.deleted", "flow.deployed", "flow.undeployed"] as const) {
      this.sseUnsubs.push(
        s.events.subscribe(evt, () => {
          void s.flows
            .list()
            .then(() => this.loadFlowStatuses({ manual: false }))
            .catch(() => undefined);
        }),
      );
    }
  }

  private scheduleStatsRefresh() {
    if (this.sseDebounceTimer !== null) {
      clearTimeout(this.sseDebounceTimer);
    }
    this.sseDebounceTimer = window.setTimeout(() => {
      this.sseDebounceTimer = null;
      void this.loadFlowStatuses({ manual: false });
    }, 200);
  }

  private startAutoRefresh() {
    this.stopAutoRefresh();
    if (!this.autoRefresh) return;
    this.refreshTimer = window.setInterval(() => {
      if (document.visibilityState === "hidden") return;
      const streamState = this.services?.events.state.get();
      if (streamState === "connected") {
        // SSE pushes flow.status deltas in real time; only nudge the 60s sliding chart window.
        if (Object.keys(this.flowStatuses).length > 0) {
          this.requestUpdate();
        }
        return;
      }
      void this.loadFlowStatuses({ manual: false });
    }, AUTO_REFRESH_MS);
  }

  private stopAutoRefresh() {
    if (this.refreshTimer !== null) {
      clearInterval(this.refreshTimer);
      this.refreshTimer = null;
    }
  }

  private toggleAutoRefresh() {
    this.autoRefresh = !this.autoRefresh;
    if (this.autoRefresh) {
      this.startAutoRefresh();
    } else {
      this.stopAutoRefresh();
    }
  }

  private refresh(forceFlows: boolean) {
    const s = this.services;
    if (!s || !s.session.isAuthenticated.get()) return;
    this.initialLoaded = true;
    this.bindSSE();

    // Always kick off in-memory flow stats immediately without waiting for SQLite health/alerts/flows.
    void this.loadFlowStatuses({ manual: forceFlows });

    this.metaAbortCtrl?.abort();
    const metaCtrl = new AbortController();
    this.metaAbortCtrl = metaCtrl;
    const metaTimer = window.setTimeout(() => metaCtrl.abort(), REQUEST_TIMEOUT_MS);
    const sig = metaCtrl.signal;

    const needFlows = forceFlows || s.flows.items.get().length === 0;
    const pending: Array<Promise<unknown>> = [];
    if (needFlows) {
      pending.push(
        s.flows
          .list("", sig)
          .then(() => {
            if (metaCtrl.signal.aborted) return;
            const nextKey = s.flows.items
              .get()
              .map((f) => f.id)
              .join(",");
            const changed = nextKey !== this.lastFlowIdsKey;
            this.lastFlowIdsKey = nextKey;
            if (changed && nextKey && this.usedStatusFallback) {
              void this.loadFlowStatuses({ manual: false });
            }
          })
          .catch(() => undefined),
      );
    }
    if (s.session.can("system:read")) {
      pending.push(
        s.api
          .getSystemInfo(sig)
          .then((res) => {
            if (!metaCtrl.signal.aborted) this.info = res;
          })
          .catch(() => undefined),
      );
      pending.push(
        s.api
          .getSystemHealth(sig)
          .then((res) => {
            if (!metaCtrl.signal.aborted) this.health = res;
          })
          .catch(() => undefined),
      );
    }
    pending.push(
      s.api
        .listAlertEvents("open", sig)
        .then((res) => {
          if (!metaCtrl.signal.aborted) this.openAlerts = res.items ?? [];
        })
        .catch(() => undefined),
    );

    void Promise.allSettled(pending).finally(() => {
      clearTimeout(metaTimer);
      if (this.metaAbortCtrl === metaCtrl) {
        this.metaAbortCtrl = null;
      }
      this.loading = false;
    });
  }

  private async loadFlowStatuses(opts: { manual: boolean }) {
    const s = this.services;
    if (!s || !s.session.isAuthenticated.get() || !this.mounted) return;
    if (this.statsInFlight) {
      this.statsPendingRefresh = true;
      if (opts.manual) {
        this.statsPendingManual = true;
        this.refreshingStats = true;
      }
      return;
    }
    this.statsInFlight = true;
    const reqCtrl = new AbortController();
    this.statsAbortCtrl = reqCtrl;
    const timer = window.setTimeout(() => reqCtrl.abort(), REQUEST_TIMEOUT_MS);
    if (opts.manual) {
      this.refreshingStats = true;
    }

    try {
      let items: FlowRuntimeStatus[] | null = null;
      try {
        const bulk = await s.api.listFlowStatuses(reqCtrl.signal);
        if (bulk && Array.isArray(bulk.items)) {
          items = bulk.items;
          this.usedStatusFallback = false;
        }
      } catch (err) {
        if (reqCtrl.signal.aborted) return;
        if (!(err instanceof ApiError && err.status === 404)) {
          throw err;
        }
      }

      if (items === null) {
        this.usedStatusFallback = true;
        const flows = s.flows.items.get();
        const results = await Promise.all(
          flows.map(async (f) => s.api.getFlowStatus(f.id, reqCtrl.signal).catch(() => null)),
        );
        items = results.filter((st): st is FlowRuntimeStatus => st !== null);
      }

      if (reqCtrl.signal.aborted || !this.mounted) return;
      const nowMs = Date.now();
      const next: Record<string, FlowRuntimeStatus> = {};
      const nextHist: Record<string, ThroughputSample[]> = { ...this.flowHistory };
      for (const st of items) {
        if (st && typeof st.flow_id === "string" && st.stats != null) {
          next[st.flow_id] = st;
          if (Array.isArray(st.history)) {
            nextHist[st.flow_id] = bucketsToSamples(st.history, nowMs);
          } else {
            nextHist[st.flow_id] = recordStatusDelta(
              this.flowStatuses[st.flow_id],
              st,
              nextHist[st.flow_id],
              nowMs,
            );
          }
        }
      }
      this.flowHistory = nextHist;
      this.flowStatuses = next;
      this.lastUpdatedAt = fmtClockTime(new Date(nowMs));
    } catch {
      // Aborted or transient network failure; keep last known in-memory stats visible.
    } finally {
      clearTimeout(timer);
      if (this.statsAbortCtrl === reqCtrl) {
        this.statsAbortCtrl = null;
      }
      this.statsInFlight = false;
      if (this.statsPendingRefresh && this.mounted) {
        const manual = this.statsPendingManual;
        this.statsPendingRefresh = false;
        this.statsPendingManual = false;
        void this.loadFlowStatuses({ manual });
      } else {
        this.refreshingStats = false;
      }
    }
  }

  private toggleSort(key: SortKey) {
    if (this.sortKey === key) {
      this.sortDir = this.sortDir === "asc" ? "desc" : "asc";
    } else {
      this.sortKey = key;
      this.sortDir = key === "received" || key === "filtered" || key === "queued" || key === "sent" || key === "errored" || key === "deployed" ? "desc" : "asc";
    }
  }

  private getAriaSort(key: SortKey): "ascending" | "descending" | "none" {
    if (this.sortKey !== key) return "none";
    return this.sortDir === "asc" ? "ascending" : "descending";
  }

  private sortGlyph(key: SortKey): string {
    if (this.sortKey !== key) return "↕";
    return this.sortDir === "asc" ? "▲" : "▼";
  }

  private pickStats(status: FlowRuntimeStatus | null) {
    if (!status) return null;
    if (this.statsMode === "lifetime") {
      return status.lifetime_stats ?? status.stats;
    }
    return status.stats;
  }

  private buildRows(flows: Flow[]): FlowStatRow[] {
    const q = this.statsQuery.trim().toLowerCase();
    const rows: FlowStatRow[] = flows
      .filter((f) => !q || f.name.toLowerCase().includes(q) || (f.group ?? "").toLowerCase().includes(q))
      .map((flow) => {
        const status = this.flowStatuses[flow.id] ?? null;
        const state = (status?.state || "STOPPED").toUpperCase();
        const stats = this.pickStats(status);
        return {
          flow,
          status,
          state,
          revision: status?.revision ?? flow.revision,
          deployedNs: status?.deployed_at_ns || status?.started_at_ns || 0,
          received: Number(stats?.received ?? 0),
          filtered: Number(stats?.filtered ?? 0),
          queued: Number(stats?.queued ?? 0),
          sent: Number(stats?.sent ?? 0),
          errored: Number(stats?.errored ?? 0),
          connection: summarizeConnection(status, state),
        };
      });

    const dir = this.sortDir === "asc" ? 1 : -1;
    rows.sort((a, b) => {
      let cmp = 0;
      switch (this.sortKey) {
        case "status":
          cmp = (STATE_RANK[a.state] ?? 9) - (STATE_RANK[b.state] ?? 9);
          break;
        case "name":
          cmp = a.flow.name.localeCompare(b.flow.name);
          break;
        case "revision":
          cmp = a.revision - b.revision;
          break;
        case "deployed":
          cmp = a.deployedNs - b.deployedNs;
          break;
        case "received":
          cmp = a.received - b.received;
          break;
        case "filtered":
          cmp = a.filtered - b.filtered;
          break;
        case "queued":
          cmp = a.queued - b.queued;
          break;
        case "sent":
          cmp = a.sent - b.sent;
          break;
        case "errored":
          cmp = a.errored - b.errored;
          break;
        case "connection":
          cmp = a.connection.rank - b.connection.rank;
          break;
      }
      if (cmp === 0) {
        cmp = a.flow.name.localeCompare(b.flow.name);
      }
      return cmp * dir;
    });
    return rows;
  }

  private openFlowRow(flowId: string) {
    const s = this.services;
    if (!s) return;
    const encoded = encodeURIComponent(flowId);
    if (s.session.can("message:read_meta")) {
      void s.router.navigate(`/flows/${encoded}/messages`);
    } else {
      void s.router.navigate(`/flows/${encoded}`);
    }
  }

  private onRowKeyDown(e: KeyboardEvent, flowId: string) {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      this.openFlowRow(flowId);
    }
  }

  private renderSortHeader(key: SortKey, label: string, numeric = false) {
    return html`
      <th scope="col" class=${numeric ? "num-col" : ""} aria-sort=${this.getAriaSort(key)}>
        <button type="button" class="sort-btn" @click=${() => this.toggleSort(key)}>
          <span>${label}</span>
          <span class="sort-indicator" aria-hidden="true">${this.sortGlyph(key)}</span>
        </button>
      </th>
    `;
  }

  private renderChartsGrid(rows: FlowStatRow[], flows: Flow[]) {
    const nowMs = Date.now();
    const selectedRow = this.selectedFlowId
      ? rows.find((r) => r.flow.id === this.selectedFlowId) ?? null
      : null;
    const scopeFlows = selectedRow ? [selectedRow.flow.id] : flows.map((f) => f.id);
    const scopeRows = selectedRow ? [selectedRow] : rows;
    const scopeLabel = selectedRow ? selectedRow.flow.name : "All Visible Flows";

    const series = aggregateWindowSeries(scopeFlows, this.flowHistory, nowMs);
    const summary = summarizeSeries(series);
    const totals = scopeRows.reduce(
      (acc, r) => ({
        received: acc.received + r.received,
        filtered: acc.filtered + r.filtered,
        queued: acc.queued + r.queued,
        sent: acc.sent + r.sent,
        errored: acc.errored + r.errored,
      }),
      { received: 0, filtered: 0, queued: 0, sent: 0, errored: 0 },
    );
    const modeLabel = this.statsMode === "lifetime" ? "Lifetime" : "Live";
    const hoverSample =
      this.hoverIndex !== null && this.hoverIndex >= 0 && this.hoverIndex < series.length
        ? series[this.hoverIndex]
        : null;

    return html`
      <div class="charts-grid" aria-label="Traffic and Delivery Charts">
        <article class="widget-card chart-card">
          <div class="widget-head">
            <div class="widget-title-group">
              <h2>Message Throughput (Live — 60s)</h2>
              ${selectedRow
                ? html`
                    <jc-badge tone="info">Scoped: ${selectedRow.flow.name}</jc-badge>
                    <jc-button
                      size="sm"
                      variant="ghost"
                      @click=${() => {
                        this.selectedFlowId = "";
                      }}
                    >
                      All Flows
                    </jc-button>
                  `
                : nothing}
            </div>
            <div class="widget-meta">
              <jc-badge tone=${summary.currentRate > 0 ? "ok" : "neutral"}>${summary.currentRate} msg/s</jc-badge>
              <span>Peak: ${summary.peak}/s</span>
            </div>
          </div>
          ${renderTrafficGraphSVG(series, {
            label: `Live 60-second message throughput for ${scopeLabel}`,
            hoverIndex: this.hoverIndex,
            onHover: (idx) => {
              if (this.hoverIndex !== idx) this.hoverIndex = idx;
            },
          })}
          <div class="chart-legend">
            <span class="chart-legend-item"><span class="swatch is-received" aria-hidden="true"></span>Received (${summary.totalReceived})</span>
            <span class="chart-legend-item"><span class="swatch is-sent" aria-hidden="true"></span>Sent (${summary.totalSent})</span>
            <span class="chart-legend-item"><span class="swatch is-filtered" aria-hidden="true"></span>Filtered (${summary.totalFiltered})</span>
            <span class="chart-legend-item"><span class="swatch is-errored" aria-hidden="true"></span>Errored (${summary.totalErrored})</span>
            ${hoverSample
              ? html`
                  <span class="hover-readout">
                    ${new Date(hoverSample.tsSec * 1000).toTimeString().slice(0, 8)} —
                    in ${hoverSample.received}, sent ${hoverSample.sent}, flt ${hoverSample.filtered}, err ${hoverSample.errored}
                  </span>
                `
              : nothing}
          </div>
        </article>

        <article class="widget-card donut-card">
          <div class="widget-head">
            <h2>Delivery Breakdown</h2>
            <jc-badge tone=${this.statsMode === "lifetime" ? "info" : "ok"}>${modeLabel}</jc-badge>
          </div>
          ${renderOutcomeDonutSVG(totals, {
            label: `${modeLabel} delivery breakdown for ${scopeLabel}`,
            modeLabel,
          })}
        </article>
      </div>
    `;
  }

  private renderStatsSection(flows: Flow[], rows: FlowStatRow[]) {
    const startedCount = flows.filter((f) => (this.flowStatuses[f.id]?.state ?? "").toUpperCase() === "STARTED").length;
    const totals = rows.reduce(
      (acc, r) => ({
        received: acc.received + r.received,
        filtered: acc.filtered + r.filtered,
        queued: acc.queued + r.queued,
        sent: acc.sent + r.sent,
        errored: acc.errored + r.errored,
      }),
      { received: 0, filtered: 0, queued: 0, sent: 0, errored: 0 },
    );
    const canMessages = this.services?.session.can("message:read_meta") ?? false;
    const selectedVisible = this.selectedFlowId
      ? flows.some((f) => f.id === this.selectedFlowId)
      : false;
    const rowHint = canMessages
      ? "Double-click to open flow (Canvas & Messages)"
      : "Double-click to inspect flow canvas";
    const nowMs = Date.now();

    return html`
      <section class="stats-section" aria-label="Flow Statistics">
        <div class="stats-header">
          <div class="stats-title-group">
            <h2>Flow Statistics</h2>
            <jc-badge tone=${startedCount > 0 ? "ok" : "neutral"}>
              ${startedCount} started / ${flows.length} flows
            </jc-badge>
            ${this.lastUpdatedAt
              ? html`<span class="updated-label">Updated ${this.lastUpdatedAt}</span>`
              : nothing}
          </div>
          <div class="stats-controls">
            <div class="mode-toggle" role="group" aria-label="Statistics Scope">
              <button
                type="button"
                class="mode-btn"
                aria-pressed=${this.statsMode === "live" ? "true" : "false"}
                title="Live statistics since last deploy"
                @click=${() => {
                  this.statsMode = "live";
                }}
              >
                Live
              </button>
              <button
                type="button"
                class="mode-btn"
                aria-pressed=${this.statsMode === "lifetime" ? "true" : "false"}
                title="Cumulative lifetime statistics across deploys and restarts"
                @click=${() => {
                  this.statsMode = "lifetime";
                }}
              >
                Lifetime
              </button>
            </div>
            ${selectedVisible
              ? html`
                  <jc-button
                    size="sm"
                    variant="secondary"
                    @click=${() => void this.services?.router.navigate(`/flows/${encodeURIComponent(this.selectedFlowId)}`)}
                  >
                    Canvas
                  </jc-button>
                  ${canMessages
                    ? html`
                        <jc-button
                          size="sm"
                          variant="primary"
                          @click=${() => void this.services?.router.navigate(`/flows/${encodeURIComponent(this.selectedFlowId)}/messages`)}
                        >
                          Messages
                        </jc-button>
                      `
                    : nothing}
                `
              : nothing}
            <jc-input
              class="stats-filter"
              type="search"
              placeholder="Filter flows..."
              aria-label="Filter flows"
              .value=${this.statsQuery}
              @jc-input=${(e: CustomEvent<{ value: string }>) => {
                this.statsQuery = e.detail.value;
              }}
            ></jc-input>
            ${(() => {
              const sseConnected = this.services?.events.state.get() === "connected";
              const modeLabel = !this.autoRefresh
                ? "Auto-update: Paused"
                : sseConnected
                  ? "Auto-update: On"
                  : "Auto-refresh: 5s";
              const modeTitle = !this.autoRefresh
                ? "Live statistics updates are paused (click to resume)"
                : sseConnected
                  ? "Receiving real-time statistics updates (click to pause)"
                  : "Live connection interrupted; refreshing every 5s until reconnected";
              return html`
                <jc-button
                  class="live-toggle-btn"
                  size="sm"
                  variant=${this.autoRefresh ? "secondary" : "ghost"}
                  title=${modeTitle}
                  @click=${() => this.toggleAutoRefresh()}
                >
                  ${modeLabel}
                </jc-button>
              `;
            })()}
            <jc-button
              class="refresh-btn"
              size="sm"
              variant="secondary"
              ?loading=${this.refreshingStats}
              @click=${() => this.refresh(true)}
            >
              <jc-icon name="refresh" .size=${14}></jc-icon>
              <span>Refresh</span>
            </jc-button>
          </div>
        </div>

        <div class="stats-table-wrap" role="region" aria-label="Flow Statistics Table">
          <table class="stats-table">
            <thead>
              <tr>
                ${this.renderSortHeader("status", "Status")}
                ${this.renderSortHeader("name", "Flow")}
                ${this.renderSortHeader("revision", "Rev", true)}
                ${this.renderSortHeader("deployed", "Last Deployed")}
                ${this.renderSortHeader("received", "Received", true)}
                ${this.renderSortHeader("filtered", "Filtered", true)}
                ${this.renderSortHeader("queued", "Queued", true)}
                ${this.renderSortHeader("sent", "Sent", true)}
                ${this.renderSortHeader("errored", "Errored", true)}
                <th scope="col" class="activity-col">Activity</th>
                ${this.renderSortHeader("connection", "Connection")}
              </tr>
            </thead>
            <tbody>
              ${rows.length === 0
                ? html`
                    <tr>
                      <td class="empty-cell" colspan="11">
                        ${flows.length === 0
                          ? !this.initialLoaded || this.loading
                            ? "Loading flow statistics..."
                            : "No flows visible to your role scope."
                          : "No flows match your filter."}
                      </td>
                    </tr>
                  `
                : rows.map(
                    (r) => html`
                      <tr
                        class=${this.selectedFlowId === r.flow.id ? "is-selected" : ""}
                        tabindex="0"
                        title=${rowHint}
                        @click=${() => {
                          this.selectedFlowId = r.flow.id;
                        }}
                        @dblclick=${() => this.openFlowRow(r.flow.id)}
                        @keydown=${(e: KeyboardEvent) => this.onRowKeyDown(e, r.flow.id)}
                      >
                        <td>
                          <span class="state-pill ${stateBadgeClass(r.state)}">
                            <span class="state-dot" aria-hidden="true"></span>
                            <span>${r.state}</span>
                          </span>
                        </td>
                        <td>
                          <div class="flow-name-cell">
                            <span class="flow-name">${r.flow.name}</span>
                            ${r.flow.group ? html`<span class="flow-group">${r.flow.group}</span>` : nothing}
                          </div>
                        </td>
                        <td class="num-col">${r.revision}</td>
                        <td class="mono-ts">${fmtTimestampNs(r.deployedNs)}</td>
                        <td class="num-col">${fmtCount(r.received)}</td>
                        <td class="num-col">${fmtCount(r.filtered)}</td>
                        <td class="num-col ${r.queued > 0 ? "num-warn" : ""}">${fmtCount(r.queued)}</td>
                        <td class="num-col ${r.sent > 0 ? "num-ok" : ""}">${fmtCount(r.sent)}</td>
                        <td class="num-col ${r.errored > 0 ? "num-err" : ""}">${fmtCount(r.errored)}</td>
                        <td class="activity-col">
                          ${renderMiniActivitySVG(buildWindowSeries(this.flowHistory[r.flow.id], nowMs), {
                            label: r.flow.name,
                            hasErrors: r.errored > 0,
                          })}
                        </td>
                        <td title=${r.connection.detail}>
                          <jc-badge tone=${r.connection.tone}>${r.connection.label}</jc-badge>
                        </td>
                      </tr>
                    `,
                  )}
            </tbody>
            ${rows.length > 0
              ? html`
                  <tfoot>
                    <tr>
                      <td colspan="4">Total (${rows.length} ${rows.length === 1 ? "flow" : "flows"})</td>
                      <td class="num-col">${fmtCount(totals.received)}</td>
                      <td class="num-col">${fmtCount(totals.filtered)}</td>
                      <td class="num-col ${totals.queued > 0 ? "num-warn" : ""}">${fmtCount(totals.queued)}</td>
                      <td class="num-col ${totals.sent > 0 ? "num-ok" : ""}">${fmtCount(totals.sent)}</td>
                      <td class="num-col ${totals.errored > 0 ? "num-err" : ""}">${fmtCount(totals.errored)}</td>
                      <td colspan="2"></td>
                    </tr>
                  </tfoot>
                `
              : nothing}
          </table>
        </div>
      </section>
    `;
  }

  render() {
    const s = this.services;
    const flows = s?.flows.items.get() ?? [];
    const rows = this.buildRows(flows);
    const enabledCount = flows.filter((f) => f.enabled).length;
    const flowSpark = flows.length > 0 ? flows.map((f) => (f.enabled ? f.revision + 2 : 1)) : [1, 1];
    const alertSpark = this.openAlerts.length > 0 ? this.openAlerts.map((a) => Number(a.value) || 1) : [0, 0];

    return html`
      <h1>${s?.i18n.t("nav.dashboard") ?? "Dashboard"}</h1>
      <div class="cards">
        <article class="card">
          <h2>Visible Flows</h2>
          <div class="metric">${flows.length}</div>
          <span>${enabledCount} enabled</span>
          <jc-sparkline label="Flow Activity" tone="ok" .values=${flowSpark}></jc-sparkline>
        </article>
        <article class="card">
          <h2>Control Plane SQLite</h2>
          <jc-led
            state=${this.health?.sqlite === "ok" ? "running" : this.health ? "error" : "undeployed"}
            label=${this.health?.sqlite ?? "unknown"}
          ></jc-led>
          <span>Status: ${this.health?.status ?? "restricted"}</span>
        </article>
        <article class="card">
          <h2>Audit Store</h2>
          <jc-led
            state=${this.health?.audit === "ok" ? "running" : this.health ? "error" : "undeployed"}
            label=${this.health?.audit ?? "unknown"}
          ></jc-led>
          ${this.info
            ? html`<span>${s?.i18n.t("greeting.node", { node: this.info.server_id || this.info.component })}</span>`
            : nothing}
        </article>
        <article class="card">
          <h2>Open Alerts</h2>
          <div class="metric">${this.openAlerts.length}</div>
          <jc-badge tone=${this.openAlerts.length > 0 ? "warn" : "ok"}>
            ${this.openAlerts.length > 0 ? `${this.openAlerts.length} active` : "All clear"}
          </jc-badge>
          <jc-sparkline
            label="Alert Magnitudes"
            tone=${this.openAlerts.length > 0 ? "warn" : "info"}
            .values=${alertSpark}
          ></jc-sparkline>
        </article>
      </div>

      ${this.renderChartsGrid(rows, flows)}
      ${this.renderStatsSection(flows, rows)}

      <div class="row">
        <jc-button variant="primary" @click=${() => void s?.router.navigate("/flows")}>
          View Read-Only Flows
        </jc-button>
        <jc-button variant="secondary" @click=${() => void s?.router.navigate("/workspaces")}>
          ${s?.i18n.t("nav.workspaces") ?? "Workspace Map"}
        </jc-button>
        <jc-button variant="secondary" @click=${() => void s?.router.navigate("/operations")}>
          ${s?.i18n.t("nav.operations") ?? "Operations"}
        </jc-button>
        <jc-can permission="audit:read">
          <jc-button variant="secondary" @click=${() => void s?.router.navigate("/audit")}>
            Open Audit Trail
          </jc-button>
        </jc-can>
      </div>
    `;
  }
}

if (!customElements.get("jc-viewer-dashboard-view")) {
  customElements.define("jc-viewer-dashboard-view", JcViewerDashboardView);
}
