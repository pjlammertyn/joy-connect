// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing, type TemplateResult } from "lit";
import {
  appServicesContext,
  isLikelyHL7,
  tokenizePayload,
  type AppServices,
  type Flow,
  type MessageDetail,
  type MessageProcessedEvent,
  type RelatedMessageEntry,
  type SearchMetaOp,
  type SearchMetaPred,
  type SearchMetaValue,
  type SearchPayloadPred,
  type SearchQueryRequest,
  type SearchResultRow,
  type SearchStats,
} from "../../../packages/core/src/index.js";
import {
  addMetadataColumn,
  buildAllColumns,
  clampColumnWidth,
  defaultTablePrefs,
  extractMetaDisplayValue,
  formatHopDurationMs,
  formatTsNs,
  getSubRowModifiedMetadata,
  getVisibleColumns,
  groupSearchRowsByMessage,
  loadFlowTablePrefs,
  MAX_COL_WIDTH,
  mergeMessageDetailSubRows,
  metaColId,
  MIN_COL_WIDTH,
  moveColumnBy,
  PAGE_SIZE_OPTIONS,
  removeMetadataColumn,
  reorderColumn,
  resetFlowTablePrefs,
  saveFlowTablePrefs,
  type GroupedMessageRow,
  type MessageColumnDef,
  type MessageConnectorSubRow,
  type MessagesTablePrefs,
} from "./messages-table-helper.js";

type ContentViewMode = "text" | "tree";

interface MetaConditionRow {
  id: number;
  field: string;
  op: SearchMetaOp;
  value: string;
  ignoreCase: boolean;
}

interface ContentConditionRow {
  id: number;
  stage: string;
  contains: string;
  ignoreCase: boolean;
}

interface ActiveFilterChip {
  id: string;
  label: string;
  remove: () => void;
}

const PAYLOAD_STAGES = [
  "all",
  "raw",
  "processed_raw",
  "transformed",
  "encoded",
  "sent",
  "response",
  "response_transformed",
] as const;

function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "0 ms";
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  if (ms >= 100) return `${Math.round(ms)} ms`;
  return `${ms.toFixed(1)} ms`;
}

const META_OP_OPTIONS: Array<{ value: SearchMetaOp; label: string }> = [
  { value: "eq", label: "Equals (=)" },
  { value: "contains", label: "Contains" },
  { value: "prefix", label: "Starts with" },
  { value: "in", label: "In (comma-separated)" },
  { value: "gt", label: ">" },
  { value: "ge", label: ">=" },
  { value: "lt", label: "<" },
  { value: "le", label: "<=" },
  { value: "not_null", label: "Exists" },
  { value: "is_null", label: "Is empty" },
];

interface StagePayload {
  stage: string;
  dataType: string;
  text: string;
}

interface VisibleNavRow {
  rowKey: string;
  messageId: number;
  nodeId: string | null;
  isSubRow: boolean;
}

function escCss(s: string): string {
  return typeof CSS !== "undefined" && typeof CSS.escape === "function"
    ? CSS.escape(s)
    : s.replace(/["\\]/g, "\\$&");
}

export class JcMessagesView extends SignalWatcher(LitElement) {
  static properties = {
    flowId: { type: String },
    embedded: { type: Boolean },
    selectedFlowId: { type: String, state: true },
    statusFilter: { type: String, state: true },
    startTime: { type: String, state: true },
    endTime: { type: String, state: true },
    allDay: { type: Boolean, state: true },
    advancedSearchOpen: { type: Boolean, state: true },
    selectedConnectorIds: { attribute: false },
    minMessageId: { type: String, state: true },
    maxMessageId: { type: String, state: true },
    minOriginalId: { type: String, state: true },
    maxOriginalId: { type: String, state: true },
    minSendAttempts: { type: String, state: true },
    maxSendAttempts: { type: String, state: true },
    hasErrorOnly: { type: Boolean, state: true },
    hasAttachmentOnly: { type: Boolean, state: true },
    contentFilters: { attribute: false },
    metaLogic: { type: String, state: true },
    metaConditions: { attribute: false },
    payloadStage: { type: String, state: true },
    availableFlowMetaKeys: { attribute: false },
    payloadContains: { type: String, state: true },
    lastSearchDurationMs: { attribute: false },
    counting: { type: Boolean, state: true },
    countDurationMs: { attribute: false },
    messages: { attribute: false },
    searchStats: { attribute: false },
    totalMessages: { type: Number, state: true },
    nextCursor: { type: String, state: true },
    pageIndex: { type: Number, state: true },
    pageCursors: { attribute: false },
    loading: { type: Boolean, state: true },
    liveStream: { type: Boolean, state: true },
    pendingLiveCount: { type: Number, state: true },
    tablePrefs: { attribute: false },
    columnsPanelOpen: { type: Boolean, state: true },
    newMetaColName: { type: String, state: true },
    expandedMessageIds: { attribute: false },
    detailCache: { attribute: false },
    selectedMessageId: { type: Number, state: true },
    selectedNodeId: { type: String, state: true },
    selectedDetail: { attribute: false },
    relatedMessages: { attribute: false },
    relatedCorrelationId: { type: String, state: true },
    accessReason: { type: String, state: true },
    tombstoneReason: { type: String, state: true },
    reprocessReason: { type: String, state: true },
    confirmDialogKind: { type: String, state: true },
    confirmActionBusy: { type: Boolean, state: true },
    contentLoaded: { type: Boolean, state: true },
    contentError: { type: String, state: true },
    contentViewMode: { type: String, state: true },
    sortAnnouncement: { type: String, state: true },
    dragColId: { type: String, state: true },
    dropColId: { type: String, state: true },
    dropSide: { type: String, state: true },
  };

  declare flowId: string;
  declare embedded: boolean;
  declare selectedFlowId: string;
  declare statusFilter: string;
  declare startTime: string;
  declare endTime: string;
  declare allDay: boolean;
  declare advancedSearchOpen: boolean;
  declare selectedConnectorIds: string[] | null;
  declare minMessageId: string;
  declare maxMessageId: string;
  declare minOriginalId: string;
  declare maxOriginalId: string;
  declare minSendAttempts: string;
  declare maxSendAttempts: string;
  declare hasErrorOnly: boolean;
  declare hasAttachmentOnly: boolean;
  declare contentFilters: ContentConditionRow[];
  declare metaLogic: "and" | "or";
  declare metaConditions: MetaConditionRow[];
  declare payloadStage: string;
  declare availableFlowMetaKeys: string[];
  declare payloadContains: string;
  declare lastSearchDurationMs: number | null;
  declare counting: boolean;
  declare countDurationMs: number | null;
  declare messages: SearchResultRow[];
  declare searchStats: SearchStats | null;
  declare totalMessages: number | null;
  declare nextCursor: string;
  declare pageIndex: number;
  declare pageCursors: string[];
  declare loading: boolean;
  declare liveStream: boolean;
  declare pendingLiveCount: number;
  declare tablePrefs: MessagesTablePrefs;
  declare columnsPanelOpen: boolean;
  declare newMetaColName: string;
  declare expandedMessageIds: Set<number>;
  declare detailCache: Map<number, MessageDetail>;
  declare selectedMessageId: number | null;
  declare selectedNodeId: string | null;
  declare selectedDetail: MessageDetail | null;
  declare relatedMessages: RelatedMessageEntry[];
  declare relatedCorrelationId: string;
  declare accessReason: string;
  declare tombstoneReason: string;
  declare reprocessReason: string;
  declare confirmDialogKind: "" | "reprocess" | "erase";
  declare confirmActionBusy: boolean;
  declare contentLoaded: boolean;
  declare contentError: string;
  declare contentViewMode: ContentViewMode;
  declare sortAnnouncement: string;
  declare dragColId: string;
  declare dropColId: string;
  declare dropSide: "before" | "after" | "";

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

  private flowsInitializing = false;
  private inspectSeq = 0;
  private searchSeq = 0;
  private nextCondId = 2;
  private nextContentCondId = 1;
  private hasActiveServerFilter = false;
  private sseUnsub: (() => void) | null = null;
  private liveReloadTimer: number | null = null;
  private activeResize: {
    colId: string;
    startX: number;
    startWidth: number;
    pointerId: number;
    target: HTMLElement;
  } | null = null;

  static styles = css`
    :host {
      display: flex;
      flex-direction: column;
      flex: 1 1 auto;
      min-block-size: 0;
      gap: var(--jc-space-4, 16px);
    }
    h1 {
      margin: 0;
    }
    section {
      display: grid;
      gap: 12px;
      padding: var(--jc-space-4, 16px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      min-inline-size: 0;
    }
    section.messages-panel {
      display: flex;
      flex-direction: column;
      flex: 1 1 0%;
      min-block-size: 0;
    }
    section.messages-panel.has-detail {
      flex: 1 1 54%;
      min-block-size: 260px;
    }
    section.messages-panel > :not(.table-wrap) {
      flex-shrink: 0;
    }
    section.detail-panel {
      display: flex;
      flex-direction: column;
      flex: 0 1 46%;
      min-block-size: 220px;
      max-block-size: 48vh;
      overflow: auto;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      align-items: flex-end;
      gap: 10px;
    }
    .toolbar-between {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }
    .sr-only {
      position: absolute;
      inline-size: 1px;
      block-size: 1px;
      overflow: hidden;
      clip-path: inset(50%);
      white-space: nowrap;
    }
    .columns-panel {
      display: grid;
      gap: 10px;
      padding: 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
    }
    .columns-list {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
      gap: 6px 10px;
    }
    .col-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      padding: 4px 8px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      background: var(--jc-surface);
      font-size: var(--jc-text-xs, 12px);
    }
    .col-item label {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      cursor: pointer;
      min-inline-size: 0;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .col-item-actions {
      display: inline-flex;
      align-items: center;
      gap: 2px;
      flex-shrink: 0;
    }
    .mini-btn {
      font: inherit;
      font-size: 11px;
      padding: 1px 5px;
      min-inline-size: 22px;
      min-block-size: 22px;
      border: 1px solid var(--jc-border);
      border-radius: 3px;
      background: var(--jc-surface-2);
      color: var(--jc-text);
      cursor: pointer;
    }
    .mini-btn:hover:not(:disabled) {
      border-color: var(--jc-accent);
      color: var(--jc-accent);
    }
    .mini-btn:disabled {
      opacity: 0.45;
      cursor: not-allowed;
    }
    .chip-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      font-size: var(--jc-text-xs, 12px);
    }
    .chip-btn {
      font: inherit;
      font-size: 11px;
      padding: 2px 8px;
      border: 1px solid var(--jc-border);
      border-radius: 999px;
      background: var(--jc-surface);
      color: var(--jc-text);
      cursor: pointer;
    }
    .chip-btn:hover {
      border-color: var(--jc-accent);
      color: var(--jc-accent);
    }
    .meta-add-row {
      display: flex;
      flex-wrap: wrap;
      align-items: flex-end;
      gap: 8px;
    }
    .table-wrap {
      flex: 1 1 0%;
      min-block-size: 180px;
      overflow: auto;
      max-inline-size: 100%;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      container-type: inline-size;
    }
    .table-wrap:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: -2px;
    }
    table.msg-table {
      table-layout: fixed;
      inline-size: max-content;
      min-inline-size: 100%;
      border-collapse: separate;
      border-spacing: 0;
      font-size: var(--jc-text-sm, 13px);
    }
    col.col-expand {
      inline-size: 38px;
    }
    thead th {
      position: sticky;
      inset-block-start: 0;
      z-index: 2;
      background: var(--jc-surface-2);
      border-block-end: 1px solid var(--jc-border);
      border-inline-end: 1px solid color-mix(in srgb, var(--jc-border) 60%, transparent);
      padding: 0;
      text-align: start;
      font-weight: 600;
      white-space: nowrap;
      user-select: none;
    }
    thead th.th-expand {
      inline-size: 38px;
      min-inline-size: 38px;
      padding: 6px;
      text-align: center;
      inset-inline-start: 0;
      z-index: 3;
    }
    thead th.is-dragging {
      opacity: 0.45;
    }
    thead th[data-drop="before"] {
      box-shadow: inset 3px 0 0 var(--jc-accent);
    }
    thead th[data-drop="after"] {
      box-shadow: inset -3px 0 0 var(--jc-accent);
    }
    .th-inner {
      position: relative;
      display: flex;
      align-items: stretch;
      min-block-size: 34px;
    }
    .sort-btn {
      flex: 1 1 auto;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      min-inline-size: 0;
      min-block-size: 28px;
      padding: 6px 12px 6px 10px;
      border: 0;
      background: transparent;
      color: inherit;
      font: inherit;
      font-weight: 600;
      text-align: start;
      cursor: grab;
    }
    .sort-btn:hover {
      color: var(--jc-accent);
    }
    .sort-btn:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: -2px;
    }
    .sort-label {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .sort-ind {
      font-size: 10px;
      color: var(--jc-text-muted);
      flex-shrink: 0;
    }
    th[aria-sort="ascending"] .sort-ind,
    th[aria-sort="descending"] .sort-ind {
      color: var(--jc-accent);
    }
    .col-resizer {
      position: absolute;
      inset-block: 0;
      inset-inline-end: -3px;
      inline-size: 7px;
      cursor: col-resize;
      z-index: 4;
      touch-action: none;
    }
    .col-resizer:hover,
    .col-resizer:focus-visible {
      background: color-mix(in srgb, var(--jc-accent) 45%, transparent);
      outline: none;
    }
    tbody tr {
      cursor: pointer;
    }
    tbody td {
      padding: 7px 10px;
      border-block-end: 1px solid var(--jc-border);
      border-inline-end: 1px solid color-mix(in srgb, var(--jc-border) 40%, transparent);
      vertical-align: middle;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    tbody td.td-expand {
      position: sticky;
      inset-inline-start: 0;
      background: var(--jc-surface);
      padding: 4px;
      text-align: center;
      z-index: 1;
    }
    tbody tr.parent-row:hover td {
      background: color-mix(in srgb, var(--jc-surface-2) 65%, var(--jc-surface));
    }
    tbody tr.sub-row td {
      background: color-mix(in srgb, var(--jc-surface-2) 45%, var(--jc-surface));
      font-size: var(--jc-text-xs, 12px);
      padding-block: 5px;
    }
    tbody tr.sub-row:hover td {
      background: color-mix(in srgb, var(--jc-surface-2) 85%, var(--jc-surface));
    }
    tbody tr.is-selected td {
      background: color-mix(in srgb, var(--jc-accent) 12%, var(--jc-surface));
    }
    tbody tr.is-selected td.td-expand {
      background: color-mix(in srgb, var(--jc-accent) 12%, var(--jc-surface));
    }
    tbody tr.is-node-selected td {
      background: color-mix(in srgb, var(--jc-accent) 20%, var(--jc-surface));
    }
    tbody tr:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: -2px;
    }
    .expand-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      inline-size: 24px;
      block-size: 24px;
      border: 1px solid var(--jc-border);
      border-radius: 4px;
      background: var(--jc-surface);
      color: var(--jc-text);
      font-family: var(--jc-font-mono);
      font-size: 13px;
      font-weight: 700;
      line-height: 1;
      cursor: pointer;
    }
    .expand-btn:hover {
      border-color: var(--jc-accent);
      color: var(--jc-accent);
    }
    .expand-btn:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 1px;
    }
    .conn-cell {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      min-inline-size: 0;
      max-inline-size: 100%;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .conn-cell[data-depth="1"] {
      padding-inline-start: 14px;
    }
    .conn-cell[data-depth="2"] {
      padding-inline-start: 28px;
    }
    .conn-cell[data-depth="3"] {
      padding-inline-start: 42px;
    }
    .conn-cell[data-depth="4"] {
      padding-inline-start: 56px;
    }
    .branch-glyph {
      color: var(--jc-text-muted);
      font-family: var(--jc-font-mono);
      flex-shrink: 0;
    }
    .num-cell {
      font-variant-numeric: tabular-nums;
    }
    .ts-cell {
      font-variant-numeric: tabular-nums;
      color: var(--jc-text-muted);
      font-size: var(--jc-text-xs, 12px);
    }
    .step-count {
      font-size: 11px;
      color: var(--jc-text-muted);
    }
    .empty-cell {
      text-align: center;
      color: var(--jc-text-muted);
      padding: 24px 12px;
    }
    .pager {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-text-muted);
    }
    .pager-controls {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
    }
    .page-size-sel {
      font: inherit;
      font-size: 12px;
      color: var(--jc-text);
      background: var(--jc-surface);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      padding: 4px 6px;
    }
    .page-info {
      font-variant-numeric: tabular-nums;
      padding-inline: 6px;
      color: var(--jc-text);
      font-weight: 500;
    }
    .detail-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }
    .detail-header h2 {
      margin: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }
    .detail-split {
      display: grid;
      grid-template-columns: minmax(0, 1.35fr) minmax(300px, 1fr);
      gap: 16px;
      align-items: start;
    }
    @media (max-width: 960px) {
      .detail-split {
        grid-template-columns: minmax(0, 1fr);
      }
    }
    .detail-pane {
      display: grid;
      gap: 10px;
      min-inline-size: 0;
      align-content: start;
    }
    .pane-title {
      margin: 0;
      font-size: var(--jc-text-sm, 13px);
      font-weight: 700;
      color: var(--jc-text);
    }
    .kv-section-label {
      font-size: 11px;
      font-weight: 600;
      color: var(--jc-text-muted);
      text-transform: uppercase;
      letter-spacing: 0.03em;
      margin-block-start: 2px;
    }
    .kv-list {
      display: grid;
      grid-template-columns: minmax(110px, max-content) minmax(0, 1fr);
      margin: 0;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      overflow: hidden;
      font-size: var(--jc-text-xs, 12px);
    }
    .kv-key {
      padding: 6px 10px;
      font-weight: 600;
      color: var(--jc-text-muted);
      border-block-end: 1px solid color-mix(in srgb, var(--jc-border) 55%, transparent);
      border-inline-end: 1px solid color-mix(in srgb, var(--jc-border) 55%, transparent);
      background: color-mix(in srgb, var(--jc-surface-2) 60%, var(--jc-surface));
      overflow-wrap: anywhere;
    }
    .kv-val {
      margin: 0;
      padding: 6px 10px;
      font-family: var(--jc-font-mono);
      color: var(--jc-text);
      border-block-end: 1px solid color-mix(in srgb, var(--jc-border) 55%, transparent);
      overflow-wrap: anywhere;
      white-space: pre-wrap;
    }
    .kv-key:nth-last-of-type(1),
    .kv-val:nth-last-of-type(1) {
      border-block-end: 0;
    }
    .mode-group {
      display: inline-flex;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      overflow: hidden;
    }
    .mode-btn {
      padding: 5px 10px;
      border: none;
      background: var(--jc-surface-2);
      color: var(--jc-text);
      font: inherit;
      font-size: var(--jc-text-xs, 12px);
      font-weight: 600;
      cursor: pointer;
    }
    .mode-btn + .mode-btn {
      border-inline-start: 1px solid var(--jc-border);
    }
    .mode-btn[aria-pressed="true"] {
      background: var(--jc-accent);
      color: #fff;
    }
    .envelope-grid {
      display: flex;
      flex-wrap: wrap;
      gap: 12px 24px;
      padding: 10px 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      font-size: var(--jc-text-xs, 12px);
    }
    .envelope-item {
      display: flex;
      gap: 6px;
      align-items: baseline;
    }
    .envelope-label {
      color: var(--jc-text-muted);
      font-weight: 600;
    }
    pre.code {
      margin: 0;
      padding: 10px 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      font-family: var(--jc-font-mono);
      font-size: var(--jc-text-xs, 12px);
      overflow: auto;
      max-block-size: 360px;
      white-space: pre-wrap;
      word-break: break-word;
    }
    pre.code code {
      font: inherit;
    }
    .tok-seg,
    .tok-tag {
      color: var(--jc-tok-key, #0b4fb8);
      font-weight: 600;
    }
    .tok-key {
      color: var(--jc-tok-key, #0b4fb8);
    }
    .tok-attr,
    .tok-keyword {
      color: var(--jc-tok-keyword, #7c2d96);
    }
    .tok-string {
      color: var(--jc-tok-string, #116329);
    }
    .tok-number {
      color: var(--jc-tok-number, #9a4d00);
    }
    .tok-sep {
      color: var(--jc-tok-sep, #b45309);
      font-weight: 600;
    }
    .tok-subsep {
      color: var(--jc-tok-subsep, #0e7490);
    }
    .tok-punct {
      color: var(--jc-tok-punct, #57657a);
    }
    .tok-comment {
      color: var(--jc-tok-punct, #57657a);
      font-style: italic;
    }
    mark.tok-match {
      background: var(--jc-tok-match-bg, #fde68a);
      color: inherit;
      border-radius: 2px;
      padding: 0 1px;
    }
    .node-card {
      display: grid;
      gap: 8px;
      padding: 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      min-inline-size: 0;
    }
    .stage-block {
      display: grid;
      gap: 6px;
    }
    .stage-header {
      display: flex;
      align-items: center;
      gap: 8px;
      font-size: var(--jc-text-xs, 12px);
    }
    .tree-root {
      padding: 8px 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      font-family: var(--jc-font-mono);
      font-size: var(--jc-text-xs, 12px);
      overflow: auto;
      max-block-size: 400px;
    }
    .tree-node {
      margin-inline-start: 14px;
    }
    .tree-node > summary {
      cursor: pointer;
      padding: 2px 0;
    }
    .tree-leaf {
      margin-inline-start: 28px;
      padding: 1px 0;
    }
    .tree-key {
      font-weight: 600;
      color: var(--jc-accent);
    }
    .tree-val {
      color: var(--jc-text);
    }
    .tree-meta {
      color: var(--jc-text-muted);
    }
    .notice {
      padding: 10px 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      font-size: var(--jc-text-sm, 13px);
      color: var(--jc-text-muted);
    }
    .notice.is-err {
      border-color: var(--jc-err);
      color: var(--jc-err);
    }
    .advanced-panel {
      display: grid;
      gap: 10px;
      padding: 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      min-inline-size: 0;
    }
    .cond-list {
      display: grid;
      gap: 8px;
    }
    .cond-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }
    .cond-logic {
      min-inline-size: 38px;
      text-align: center;
      font-size: 11px;
      font-weight: 700;
      color: var(--jc-accent);
      text-transform: uppercase;
    }
    .adv-select,
    .adv-input {
      box-sizing: border-box;
      max-inline-size: 100%;
      min-block-size: 32px;
      padding: 4px 8px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      background: var(--jc-surface);
      color: var(--jc-text);
      font: inherit;
      font-size: var(--jc-text-xs, 12px);
    }
    .adv-select {
      min-inline-size: 190px;
    }
    .adv-op {
      min-inline-size: 155px;
    }
    .adv-input {
      flex: 1 1 200px;
      min-inline-size: 160px;
    }
    .adv-input:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }
    .adv-remove-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      inline-size: 30px;
      block-size: 30px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      background: var(--jc-surface);
      color: var(--jc-text-muted);
      font: inherit;
      font-size: 15px;
      cursor: pointer;
    }
    .adv-remove-btn:hover {
      border-color: var(--jc-err);
      color: var(--jc-err);
    }
    .adv-select:focus-visible,
    .adv-input:focus-visible,
    .adv-remove-btn:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 1px;
    }
    .adv-stage-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-text-muted);
    }
    .time-field,
    .payload-field {
      display: grid;
      gap: 4px;
    }
    .field-label-row {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: var(--jc-text-sm, 13px);
      font-weight: 500;
      color: var(--jc-text);
    }
    .slow-badge {
      display: inline-flex;
      align-items: center;
      padding: 1px 6px;
      border: 1px solid color-mix(in srgb, var(--jc-warn, #b45309) 45%, transparent);
      border-radius: 999px;
      background: color-mix(in srgb, var(--jc-warn, #f59e0b) 14%, transparent);
      color: var(--jc-warn, #b45309);
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.03em;
      text-transform: uppercase;
      line-height: 1.4;
      cursor: help;
    }
    .all-day-label {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      min-block-size: 34px;
      font-size: var(--jc-text-xs, 12px);
      font-weight: 500;
      color: var(--jc-text);
      cursor: pointer;
    }
    .search-duration {
      display: inline-flex;
      align-items: center;
      padding: 3px 9px;
      border: 1px solid var(--jc-border);
      border-radius: 999px;
      background: var(--jc-surface-2);
      color: var(--jc-text);
      font-size: var(--jc-text-xs, 12px);
      font-weight: 600;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }
    .adv-section {
      display: grid;
      gap: 8px;
      min-inline-size: 0;
      padding-block-start: 10px;
      border-block-start: 1px solid color-mix(in srgb, var(--jc-border) 70%, transparent);
    }
    .adv-section:first-child {
      padding-block-start: 0;
      border-block-start: 0;
    }
    .adv-section-title {
      font-size: var(--jc-text-xs, 12px);
      font-weight: 700;
      color: var(--jc-text);
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }
    .adv-actions-inline {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: var(--jc-text-xs, 12px);
    }
    .link-btn {
      border: 0;
      background: transparent;
      padding: 2px 4px;
      color: var(--jc-accent);
      font: inherit;
      font-size: var(--jc-text-xs, 12px);
      font-weight: 600;
      cursor: pointer;
    }
    .link-btn:hover {
      text-decoration: underline;
    }
    .connector-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(195px, 1fr));
      gap: 6px 10px;
    }
    .connector-check {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 8px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      background: var(--jc-surface);
      font-size: var(--jc-text-xs, 12px);
      cursor: pointer;
      min-inline-size: 0;
    }
    .connector-check span {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .adv-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(min(220px, 100%), 1fr));
      gap: 12px 16px;
      align-items: end;
    }
    .adv-field {
      display: grid;
      gap: 4px;
      min-inline-size: 0;
      font-size: var(--jc-text-xs, 12px);
      font-weight: 600;
      color: var(--jc-text-muted);
    }
    .range-pair {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr);
      align-items: center;
      gap: 6px;
      min-inline-size: 0;
    }
    .range-input {
      inline-size: 100%;
      min-inline-size: 0;
      flex: initial;
    }
    .adv-checkbox-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px 14px;
      min-block-size: 32px;
      min-inline-size: 0;
    }
    .adv-check-label {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: var(--jc-text-xs, 12px);
      font-weight: 500;
      color: var(--jc-text);
      cursor: pointer;
      white-space: nowrap;
    }
    .adv-hint {
      font-size: 11px;
      color: var(--jc-text-muted);
    }
    .active-filters-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      padding: 8px 10px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: color-mix(in srgb, var(--jc-surface-2) 70%, var(--jc-surface));
      font-size: var(--jc-text-xs, 12px);
    }
    .active-filters-label {
      font-weight: 700;
      color: var(--jc-text-muted);
      margin-inline-end: 2px;
    }
    .filter-chip {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 4px 2px 9px;
      border: 1px solid color-mix(in srgb, var(--jc-accent) 45%, var(--jc-border));
      border-radius: 999px;
      background: color-mix(in srgb, var(--jc-accent) 10%, var(--jc-surface));
      color: var(--jc-text);
      font-size: 11px;
      font-weight: 600;
      max-inline-size: 280px;
    }
    .filter-chip span {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .filter-chip-remove {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      inline-size: 18px;
      block-size: 18px;
      border: 0;
      border-radius: 999px;
      background: transparent;
      color: var(--jc-text-muted);
      font: inherit;
      font-size: 13px;
      line-height: 1;
      cursor: pointer;
    }
    .filter-chip-remove:hover {
      background: color-mix(in srgb, var(--jc-err) 15%, transparent);
      color: var(--jc-err);
    }
    .hop-attempts {
      display: inline-flex;
      align-items: center;
      padding: 1px 6px;
      border: 1px solid var(--jc-border);
      border-radius: 999px;
      background: var(--jc-surface);
      color: var(--jc-text-muted);
      font-size: 11px;
      font-weight: 600;
      font-variant-numeric: tabular-nums;
    }
    .hop-ts-wrap {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      min-inline-size: 0;
    }
    .hop-duration {
      display: inline-flex;
      align-items: center;
      padding: 1px 5px;
      border-radius: 4px;
      background: color-mix(in srgb, var(--jc-accent) 12%, transparent);
      color: var(--jc-accent);
      font-size: 11px;
      font-weight: 600;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }
    .hop-error-pill {
      display: inline-block;
      max-inline-size: 180px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      padding: 1px 6px;
      border: 1px solid color-mix(in srgb, var(--jc-err) 45%, transparent);
      border-radius: 4px;
      background: color-mix(in srgb, var(--jc-err) 12%, transparent);
      color: var(--jc-err);
      font-size: 11px;
      font-weight: 600;
    }
    .hop-stage-summary {
      font-size: 11px;
      color: var(--jc-text-muted);
      font-variant-numeric: tabular-nums;
    }
    .hop-meta-same {
      color: var(--jc-text-muted);
    }
    .hop-meta-modified {
      font-weight: 600;
      color: var(--jc-accent);
    }
    .confirm-body {
      display: grid;
      gap: 12px;
    }
    .confirm-desc {
      margin: 0;
      font-size: var(--jc-text-sm, 13px);
      color: var(--jc-text);
      line-height: 1.5;
    }
    .confirm-warn {
      margin: 0;
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-err);
    }
  `;

  constructor() {
    super();
    this.flowId = "";
    this.embedded = false;
    this.selectedFlowId = "";
    this.statusFilter = "";
    this.startTime = "";
    this.endTime = "";
    this.allDay = false;
    this.advancedSearchOpen = false;
    this.selectedConnectorIds = null;
    this.minMessageId = "";
    this.maxMessageId = "";
    this.minOriginalId = "";
    this.maxOriginalId = "";
    this.minSendAttempts = "";
    this.maxSendAttempts = "";
    this.hasErrorOnly = false;
    this.hasAttachmentOnly = false;
    this.contentFilters = [];
    this.metaLogic = "and";
    this.metaConditions = [{ id: 1, field: "", op: "eq", value: "", ignoreCase: false }];
    this.payloadStage = "all";
    this.availableFlowMetaKeys = [];
    this.payloadContains = "";
    this.lastSearchDurationMs = null;
    this.counting = false;
    this.countDurationMs = null;
    this.messages = [];
    this.searchStats = null;
    this.totalMessages = null;
    this.nextCursor = "";
    this.pageIndex = 0;
    this.pageCursors = [""];
    this.loading = false;
    this.liveStream = true;
    this.pendingLiveCount = 0;
    this.tablePrefs = defaultTablePrefs();
    this.columnsPanelOpen = false;
    this.newMetaColName = "";
    this.expandedMessageIds = new Set();
    this.detailCache = new Map();
    this.selectedMessageId = null;
    this.selectedNodeId = null;
    this.selectedDetail = null;
    this.relatedMessages = [];
    this.relatedCorrelationId = "";
    this.accessReason = "";
    this.tombstoneReason = "";
    this.reprocessReason = "";
    this.confirmDialogKind = "";
    this.confirmActionBusy = false;
    this.contentLoaded = false;
    this.contentError = "";
    this.contentViewMode = "text";
    this.sortAnnouncement = "";
    this.dragColId = "";
    this.dropColId = "";
    this.dropSide = "";
  }

  private get services(): AppServices | undefined {
    return this.svc.value;
  }

  private currentFlow(): Flow | null {
    const flows = this.services?.flows.items.get() ?? [];
    return flows.find((f) => f.id === this.selectedFlowId) ?? null;
  }

  connectedCallback() {
    super.connectedCallback();
    this.bindSSE();
    void this.initFlows();
  }

  disconnectedCallback() {
    super.disconnectedCallback();
    this.sseUnsub?.();
    this.sseUnsub = null;
    if (this.liveReloadTimer !== null) {
      clearTimeout(this.liveReloadTimer);
      this.liveReloadTimer = null;
    }
  }

  updated(changed: Map<string, unknown>) {
    this.bindSSE();
    if (changed.has("flowId") && this.flowId && this.selectedFlowId !== this.flowId) {
      this.switchFlow(this.flowId);
      return;
    }
    if (!this.selectedFlowId && !this.flowsInitializing && this.services?.session.isAuthenticated.get()) {
      void this.initFlows();
    }
    this.syncColumnWidthsToDOM();
  }

  private bindSSE() {
    const s = this.services;
    if (!s || this.sseUnsub) return;
    this.sseUnsub = s.events.subscribe("message.processed", (payload) => {
      this.onMessageProcessed(payload);
    });
  }

  private scheduleLiveReload() {
    if (this.liveReloadTimer !== null) {
      clearTimeout(this.liveReloadTimer);
    }
    this.liveReloadTimer = window.setTimeout(() => {
      this.liveReloadTimer = null;
      void this.loadMessages({ resetPage: true });
    }, 600);
  }

  private onMessageProcessed(payload: unknown) {
    const ev = payload as Partial<MessageProcessedEvent> | null;
    if (!ev || ev.flow_id !== this.selectedFlowId || typeof ev.message_id !== "number") {
      return;
    }
    const msgId = ev.message_id;
    if (this.selectedMessageId === msgId) {
      const nextCache = new Map(this.detailCache);
      nextCache.delete(msgId);
      this.detailCache = nextCache;
      void this.fetchDetailMetaIntoCache(msgId);
    }
    const isNewestFirst =
      (this.tablePrefs.sortKey === "ts_ns" || this.tablePrefs.sortKey === "message_id") &&
      this.tablePrefs.sortDir === "desc";
    if (!this.liveStream || this.pageIndex > 0 || !isNewestFirst) {
      this.pendingLiveCount += 1;
      return;
    }
    if (this.hasActiveServerFilter) {
      this.scheduleLiveReload();
      return;
    }

    const existingForMsg = this.messages.some((r) => r.message_id === msgId);
    const wantedStatus = this.statusFilter.trim().toUpperCase();
    if (!existingForMsg) {
      if (wantedStatus && (ev.status ?? "").toUpperCase() !== wantedStatus) {
        return;
      }
    }

    const incomingNodes =
      Array.isArray(ev.nodes) && ev.nodes.length > 0
        ? ev.nodes
        : [
            {
              node_id: ev.source_node_id || "",
              node_kind: "input",
              node_seq: 0,
              status: ev.status || "RECEIVED",
            },
          ];

    const tsNs = typeof ev.ts_ns === "number" && ev.ts_ns > 0 ? ev.ts_ns : Date.now() * 1_000_000;
    const toRow = (nd: {
      node_id: string;
      node_kind: string;
      node_seq: number;
      status: string;
      metadata?: Record<string, string>;
    }): SearchResultRow => ({
      flow_id: ev.flow_id!,
      message_id: msgId,
      node_id: nd.node_id,
      node_kind: nd.node_kind,
      node_seq: nd.node_seq,
      node_name: nd.node_id,
      ts_ns: tsNs,
      status: nd.status,
      message_type: ev.message_type,
      source: "live",
      metadata: nd.metadata,
    });

    if (existingForMsg) {
      const nextRows = [...this.messages];
      for (const nd of incomingNodes) {
        const idx = nextRows.findIndex((r) => r.message_id === msgId && r.node_id === nd.node_id);
        if (idx >= 0) {
          const prev = nextRows[idx];
          nextRows[idx] = {
            ...prev,
            status: nd.status || prev.status,
            message_type: ev.message_type ?? prev.message_type,
            metadata: nd.metadata ? { ...(prev.metadata ?? {}), ...nd.metadata } : prev.metadata,
          };
        } else {
          nextRows.push(toRow(nd));
        }
      }
      this.messages = nextRows;
      return;
    }

    const combined = [...incomingNodes.map(toRow), ...this.messages];
    const maxMsgs = Math.max(1, this.tablePrefs.pageSize);
    const seen = new Set<number>();
    const trimmed: SearchResultRow[] = [];
    for (const row of combined) {
      if (!seen.has(row.message_id)) {
        if (seen.size >= maxMsgs) continue;
        seen.add(row.message_id);
      }
      trimmed.push(row);
    }
    this.messages = trimmed;
    if (this.totalMessages !== null) {
      this.totalMessages += 1;
    }
  }

  private syncColumnWidthsToDOM() {
    const cols = this.shadowRoot?.querySelectorAll<HTMLTableColElement>("col[data-col-id]");
    if (!cols) return;
    for (const col of cols) {
      const id = col.dataset.colId;
      if (!id) continue;
      const w = this.tablePrefs.widths[id];
      if (typeof w === "number" && Number.isFinite(w)) {
        col.style.inlineSize = `${clampColumnWidth(w)}px`;
      }
    }
  }

  private switchFlow(flowId: string) {
    this.selectedFlowId = flowId;
    this.tablePrefs = loadFlowTablePrefs(flowId);
    this.expandedMessageIds = new Set();
    this.detailCache = new Map();
    this.selectedMessageId = null;
    this.selectedNodeId = null;
    this.selectedDetail = null;
    this.confirmDialogKind = "";
    this.contentLoaded = false;
    this.contentError = "";
    this.pageIndex = 0;
    this.pageCursors = [""];
    this.nextCursor = "";
    this.totalMessages = null;
    this.countDurationMs = null;
    this.pendingLiveCount = 0;
    this.availableFlowMetaKeys = [];
    this.selectedConnectorIds = null;
    this.hasActiveServerFilter = false;
    void this.loadMessages({ resetPage: true });
  }

  private updatePrefs(next: MessagesTablePrefs) {
    this.tablePrefs = next;
    if (this.selectedFlowId) {
      saveFlowTablePrefs(this.selectedFlowId, next);
    }
  }

  private async initFlows() {
    const s = this.services;
    if (!s || !s.session.isAuthenticated.get() || this.flowsInitializing) return;
    this.flowsInitializing = true;
    try {
      if (s.flows.items.get().length === 0) {
        await s.flows.list().catch(() => undefined);
      }
      if (!this.selectedFlowId) {
        const target = this.flowId || s.flows.items.get()[0]?.id || "";
        if (target) {
          this.switchFlow(target);
        }
      }
    } finally {
      this.flowsInitializing = false;
    }
  }

  private parseOptionalInt(raw: string): number | undefined {
    const t = raw.trim();
    if (!t) return undefined;
    const n = Number(t);
    if (!Number.isFinite(n) || !Number.isInteger(n)) return undefined;
    return n;
  }

  private flowConnectorOptions(): Array<{ id: string; label: string; kind: string }> {
    const map = new Map<string, { id: string; label: string; kind: string }>();
    const nodes = this.currentFlow()?.spec?.nodes ?? [];
    for (const n of nodes) {
      if (!n?.id) continue;
      map.set(n.id, {
        id: n.id,
        label: typeof n.name === "string" && n.name.trim() ? n.name.trim() : n.id,
        kind: n.kind ?? "",
      });
    }
    for (const row of this.messages) {
      if (row.node_id && !map.has(row.node_id)) {
        map.set(row.node_id, {
          id: row.node_id,
          label: row.node_name || row.node_id,
          kind: row.node_kind || "",
        });
      }
    }
    return Array.from(map.values());
  }

  private activeConnectorSelection(): string[] | undefined {
    if (this.selectedConnectorIds === null) return undefined;
    const allIds = this.flowConnectorOptions().map((c) => c.id);
    if (allIds.length > 0 && this.selectedConnectorIds.length >= allIds.length) {
      const selSet = new Set(this.selectedConnectorIds);
      if (allIds.every((id) => selSet.has(id))) {
        return undefined;
      }
    }
    return [...this.selectedConnectorIds];
  }

  private buildSearchRequestPayload(opts: { cursor?: string; limit?: number; skipCount?: boolean } = {}): {
    body: Omit<SearchQueryRequest, "flow_id">;
    usesContent: boolean;
    hasServerFilter: boolean;
    emptyConnectorMatch: boolean;
  } {
    const s = this.services;
    const preds = this.buildSearchPreds();
    const { fromNs, toNs } = this.parseTimeRangeNs();
    const canReadContent = s?.session.can("message:read_content") ?? false;
    const connectors = this.activeConnectorSelection();
    const emptyConnectorMatch = Array.isArray(connectors) && connectors.length === 0;

    const minMessageId = this.parseOptionalInt(this.minMessageId);
    const maxMessageId = this.parseOptionalInt(this.maxMessageId);
    const minOriginalId = this.parseOptionalInt(this.minOriginalId);
    const maxOriginalId = this.parseOptionalInt(this.maxOriginalId);
    const minSendAttempts = this.parseOptionalInt(this.minSendAttempts);
    const maxSendAttempts = this.parseOptionalInt(this.maxSendAttempts);

    const activeContentRows = canReadContent
      ? this.contentFilters.filter((c) => c.contains.trim().length > 0)
      : [];
    const quickContains = canReadContent ? this.payloadContains.trim() : "";

    let payload: SearchPayloadPred | undefined;
    let payloads: SearchPayloadPred[] | undefined;
    if (activeContentRows.length > 0) {
      const combined: SearchPayloadPred[] = [];
      if (quickContains) {
        combined.push({
          stage: this.payloadStage || "all",
          contains: quickContains,
          case_insensitive: true,
        });
      }
      for (const row of activeContentRows) {
        combined.push({
          stage: row.stage || "all",
          contains: row.contains.trim(),
          case_insensitive: row.ignoreCase,
        });
      }
      payloads = combined;
    } else if (quickContains) {
      payload = {
        stage: this.payloadStage || "all",
        contains: quickContains,
        case_insensitive: true,
      };
    }

    const usesContent = Boolean(payload) || Boolean(payloads && payloads.length > 0);
    const hasServerFilter =
      preds.length > 0 ||
      usesContent ||
      fromNs !== undefined ||
      toNs !== undefined ||
      Boolean(connectors) ||
      minMessageId !== undefined ||
      maxMessageId !== undefined ||
      minOriginalId !== undefined ||
      maxOriginalId !== undefined ||
      minSendAttempts !== undefined ||
      maxSendAttempts !== undefined ||
      this.hasErrorOnly ||
      this.hasAttachmentOnly;

    const body: Omit<SearchQueryRequest, "flow_id"> = {
      from_ns: fromNs,
      to_ns: toNs,
      status: this.statusFilter ? [this.statusFilter] : undefined,
      connector: connectors && connectors.length > 0 ? connectors : undefined,
      min_message_id: minMessageId,
      max_message_id: maxMessageId,
      min_original_message_id: minOriginalId,
      max_original_message_id: maxOriginalId,
      min_send_attempts: minSendAttempts,
      max_send_attempts: maxSendAttempts,
      has_error: this.hasErrorOnly || undefined,
      has_attachment: this.hasAttachmentOnly || undefined,
      preds: preds.length > 0 ? preds : undefined,
      pred_logic: preds.length > 0 ? this.metaLogic : undefined,
      payload,
      payloads,
      sort_by: this.tablePrefs.sortKey || "ts_ns",
      direction: this.tablePrefs.sortDir || "desc",
      limit: opts.limit ?? this.tablePrefs.pageSize,
      cursor: opts.cursor,
      group_by_message: true,
      skip_count: opts.skipCount ? true : undefined,
    };

    return { body, usesContent, hasServerFilter, emptyConnectorMatch };
  }

  private async loadMessages(opts: { resetPage?: boolean } = {}) {
    const s = this.services;
    if (!s || !this.selectedFlowId) return;
    if (opts.resetPage) {
      this.pageIndex = 0;
      this.pageCursors = [""];
      this.nextCursor = "";
      this.expandedMessageIds = new Set();
      this.detailCache = new Map();
      this.pendingLiveCount = 0;
    }
    const seq = ++this.searchSeq;
    const cursor = this.pageCursors[this.pageIndex] || undefined;
    const { body, usesContent, hasServerFilter, emptyConnectorMatch } = this.buildSearchRequestPayload({
      cursor,
      limit: this.tablePrefs.pageSize,
      skipCount: true,
    });
    if (emptyConnectorMatch) {
      this.messages = [];
      this.totalMessages = 0;
      this.nextCursor = "";
      this.lastSearchDurationMs = 0;
      this.hasActiveServerFilter = true;
      return;
    }
    const clientStartMs = typeof performance !== "undefined" ? performance.now() : Date.now();
    this.loading = true;
    try {
      const res = await s.api.searchFlowMessages(
        this.selectedFlowId,
        body,
        usesContent ? { reason: this.accessReason.trim() || undefined } : undefined,
      );
      if (seq !== this.searchSeq) return;
      const clientEndMs = typeof performance !== "undefined" ? performance.now() : Date.now();
      this.messages = res.rows ?? [];
      this.searchStats = res.stats ?? null;
      this.lastSearchDurationMs =
        res.stats && typeof res.stats.elapsed_ns === "number" && res.stats.elapsed_ns > 0
          ? res.stats.elapsed_ns / 1e6
          : Math.max(0, clientEndMs - clientStartMs);
      this.nextCursor = res.next_cursor ?? "";
      this.totalMessages = typeof res.total_messages === "number" ? res.total_messages : null;
      if (Array.isArray(res.metadata_keys)) {
        this.availableFlowMetaKeys = res.metadata_keys;
      }
      this.hasActiveServerFilter = hasServerFilter;
    } catch (err) {
      if (seq !== this.searchSeq) return;
      if (hasServerFilter) {
        this.hasActiveServerFilter = false;
      }
      s.toasts.push(err instanceof Error ? err.message : "Failed to load messages", "err");
    } finally {
      if (seq === this.searchSeq) {
        this.loading = false;
      }
    }
  }

  private async runCount() {
    const s = this.services;
    if (!s || !this.selectedFlowId || this.counting) return;
    const { body, usesContent, emptyConnectorMatch } = this.buildSearchRequestPayload({
      cursor: undefined,
      limit: 1,
      skipCount: false,
    });
    if (emptyConnectorMatch) {
      this.totalMessages = 0;
      this.countDurationMs = 0;
      return;
    }
    const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
    this.counting = true;
    try {
      const res = await s.api.searchFlowMessages(
        this.selectedFlowId,
        body,
        usesContent ? { reason: this.accessReason.trim() || undefined } : undefined,
      );
      const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();
      this.totalMessages = typeof res.total_messages === "number" ? res.total_messages : (res.rows?.length ?? 0);
      this.countDurationMs =
        res.stats && typeof res.stats.elapsed_ns === "number" && res.stats.elapsed_ns > 0
          ? res.stats.elapsed_ns / 1e6
          : Math.max(0, t1 - t0);
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Failed to count messages", "err");
    } finally {
      this.counting = false;
    }
  }

  private getGroupedRows(): GroupedMessageRow[] {
    return groupSearchRowsByMessage(this.messages, this.currentFlow());
  }

  private getSubRowsForMessage(row: GroupedMessageRow): MessageConnectorSubRow[] {
    const cached =
      this.detailCache.get(row.messageId) ??
      (this.selectedDetail?.envelope.message_id === row.messageId ? this.selectedDetail : null);
    return mergeMessageDetailSubRows(row, cached, this.currentFlow());
  }

  private buildVisibleNavRows(grouped: GroupedMessageRow[]): VisibleNavRow[] {
    const nav: VisibleNavRow[] = [];
    for (const row of grouped) {
      nav.push({
        rowKey: `m:${row.messageId}`,
        messageId: row.messageId,
        nodeId: null,
        isSubRow: false,
      });
      if (this.expandedMessageIds.has(row.messageId)) {
        for (const sr of this.getSubRowsForMessage(row)) {
          nav.push({
            rowKey: `m:${row.messageId}:n:${sr.nodeId}`,
            messageId: row.messageId,
            nodeId: sr.nodeId,
            isSubRow: true,
          });
        }
      }
    }
    return nav;
  }

  private allMetadataKeys(): string[] {
    const set = new Set<string>();
    for (const k of this.availableFlowMetaKeys) {
      if (k) set.add(k);
    }
    const flow = this.currentFlow();
    for (const mc of flow?.spec?.storage?.metadata_columns ?? []) {
      if (mc?.name) set.add(mc.name);
    }
    for (const row of this.messages) {
      if (row.metadata) {
        for (const k of Object.keys(row.metadata)) {
          if (k) set.add(k);
        }
      }
    }
    for (const det of this.detailCache.values()) {
      for (const n of det.nodes ?? []) {
        if (n.metadata) {
          for (const k of Object.keys(n.metadata)) {
            if (k) set.add(k);
          }
        }
      }
    }
    return Array.from(set).sort();
  }

  private availableMetaSuggestions(): string[] {
    return this.allMetadataKeys().filter((k) => !this.tablePrefs.metadataColumns.includes(k));
  }

  private filterMetadataKeys(): string[] {
    const set = new Set<string>(this.allMetadataKeys());
    set.add("message_type");
    return Array.from(set).sort();
  }

  private declaredFieldType(field: string): SearchMetaValue["type"] {
    const mc = this.currentFlow()?.spec?.storage?.metadata_columns?.find((c) => c.name === field);
    const t = String(mc?.type ?? "").toLowerCase();
    if (t === "int" || t === "double" || t === "bool" || t === "timestamp") {
      return t;
    }
    return "string";
  }

  private toMetaValue(raw: string, fieldType: SearchMetaValue["type"]): SearchMetaValue {
    if (fieldType === "int") {
      const n = Number(raw);
      if (Number.isInteger(n)) return { type: "int", i: n };
    } else if (fieldType === "double") {
      const f = Number(raw);
      if (Number.isFinite(f)) return { type: "double", f };
    } else if (fieldType === "bool") {
      const low = raw.toLowerCase();
      if (low === "true" || low === "1" || low === "yes") return { type: "bool", i: 1 };
      if (low === "false" || low === "0" || low === "no") return { type: "bool", i: 0 };
    }
    return { type: "string", s: raw };
  }

  private buildSearchPreds(): SearchMetaPred[] {
    const out: SearchMetaPred[] = [];
    for (const c of this.metaConditions) {
      const field = c.field.trim();
      if (!field) continue;
      if (c.op === "not_null" || c.op === "is_null") {
        out.push({ field, op: c.op });
        continue;
      }
      const rawVal = c.value.trim();
      if (c.op === "eq" && !rawVal) {
        out.push({ field, op: "not_null" });
        continue;
      }
      if (!rawVal) continue;
      const ft = this.declaredFieldType(field);
      const ciPatch = c.ignoreCase ? { ignore_case: true as const } : {};
      if (c.op === "in") {
        const parts = rawVal
          .split(",")
          .map((p) => p.trim())
          .filter(Boolean);
        if (parts.length > 0) {
          out.push({ field, op: "in", values: parts.map((p) => this.toMetaValue(p, ft)), ...ciPatch });
        }
        continue;
      }
      out.push({ field, op: c.op, values: [this.toMetaValue(rawVal, ft)], ...ciPatch });
    }
    return out;
  }

  private activeAdvancedFilterCount(): number {
    let count = this.buildSearchPreds().length;
    if (this.activeConnectorSelection() !== undefined) count += 1;
    if (this.parseOptionalInt(this.minMessageId) !== undefined || this.parseOptionalInt(this.maxMessageId) !== undefined) count += 1;
    if (this.parseOptionalInt(this.minOriginalId) !== undefined || this.parseOptionalInt(this.maxOriginalId) !== undefined) count += 1;
    if (this.parseOptionalInt(this.minSendAttempts) !== undefined || this.parseOptionalInt(this.maxSendAttempts) !== undefined) count += 1;
    if (this.hasErrorOnly) count += 1;
    if (this.hasAttachmentOnly) count += 1;
    count += this.contentFilters.filter((c) => c.contains.trim().length > 0).length;
    return count;
  }

  private parseTimeRangeNs(): { fromNs?: number; toNs?: number } {
    const startRaw = this.startTime.trim();
    const endRaw = this.endTime.trim();
    let fromNs: number | undefined;
    let toNs: number | undefined;

    if (this.allDay && startRaw) {
      const datePart = startRaw.split("T")[0];
      const dayStart = Date.parse(`${datePart}T00:00:00`);
      if (Number.isFinite(dayStart)) {
        fromNs = dayStart * 1_000_000;
        toNs = (dayStart + 86_400_000) * 1_000_000;
        return { fromNs, toNs };
      }
    }

    if (startRaw) {
      const ms = Date.parse(startRaw);
      if (Number.isFinite(ms)) {
        fromNs = ms * 1_000_000;
      }
    }
    if (!this.allDay && endRaw) {
      const ms = Date.parse(endRaw);
      if (Number.isFinite(ms)) {
        toNs = ms * 1_000_000;
      }
    }
    return { fromNs, toNs };
  }

  private hasAnyFilter(): boolean {
    return Boolean(
      this.statusFilter ||
        this.startTime.trim() ||
        this.endTime.trim() ||
        this.allDay ||
        this.payloadContains.trim() ||
        this.activeAdvancedFilterCount() > 0,
    );
  }

  private addMetaCondition() {
    this.metaConditions = [
      ...this.metaConditions,
      { id: this.nextCondId++, field: "", op: "eq", value: "", ignoreCase: false },
    ];
  }

  private updateMetaCondition(id: number, patch: Partial<Omit<MetaConditionRow, "id">>) {
    this.metaConditions = this.metaConditions.map((c) => (c.id === id ? { ...c, ...patch } : c));
  }

  private removeMetaCondition(id: number) {
    const next = this.metaConditions.filter((c) => c.id !== id);
    this.metaConditions =
      next.length > 0
        ? next
        : [{ id: this.nextCondId++, field: "", op: "eq", value: "", ignoreCase: false }];
  }

  private addContentCondition() {
    this.contentFilters = [
      ...this.contentFilters,
      { id: this.nextContentCondId++, stage: "all", contains: "", ignoreCase: true },
    ];
  }

  private updateContentCondition(id: number, patch: Partial<Omit<ContentConditionRow, "id">>) {
    this.contentFilters = this.contentFilters.map((c) => (c.id === id ? { ...c, ...patch } : c));
  }

  private removeContentCondition(id: number) {
    this.contentFilters = this.contentFilters.filter((c) => c.id !== id);
  }

  private toggleConnectorSelection(connectorId: string, checked: boolean) {
    const allIds = this.flowConnectorOptions().map((c) => c.id);
    const current = new Set(this.selectedConnectorIds === null ? allIds : this.selectedConnectorIds);
    if (checked) {
      current.add(connectorId);
    } else {
      current.delete(connectorId);
    }
    if (allIds.length > 0 && allIds.every((id) => current.has(id))) {
      this.selectedConnectorIds = null;
    } else {
      this.selectedConnectorIds = Array.from(current);
    }
  }

  private clearAllFilters() {
    this.statusFilter = "";
    this.startTime = "";
    this.endTime = "";
    this.allDay = false;
    this.selectedConnectorIds = null;
    this.minMessageId = "";
    this.maxMessageId = "";
    this.minOriginalId = "";
    this.maxOriginalId = "";
    this.minSendAttempts = "";
    this.maxSendAttempts = "";
    this.hasErrorOnly = false;
    this.hasAttachmentOnly = false;
    this.contentFilters = [];
    this.payloadContains = "";
    this.payloadStage = "all";
    this.metaLogic = "and";
    this.metaConditions = [{ id: this.nextCondId++, field: "", op: "eq", value: "", ignoreCase: false }];
    this.countDurationMs = null;
    this.hasActiveServerFilter = false;
    void this.loadMessages({ resetPage: true });
  }

  private buildActiveFilterChips(): ActiveFilterChip[] {
    const chips: ActiveFilterChip[] = [];
    if (this.allDay && this.startTime.trim()) {
      const datePart = this.startTime.trim().split("T")[0];
      chips.push({
        id: "time-all-day",
        label: `Date: ${datePart} (all day)`,
        remove: () => {
          this.allDay = false;
          this.startTime = "";
          this.endTime = "";
          void this.loadMessages({ resetPage: true });
        },
      });
    } else if (this.startTime.trim() || this.endTime.trim()) {
      chips.push({
        id: "time-range",
        label: `Time: ${this.startTime.trim() || "any"} → ${this.endTime.trim() || "any"}`,
        remove: () => {
          this.startTime = "";
          this.endTime = "";
          void this.loadMessages({ resetPage: true });
        },
      });
    }
    if (this.statusFilter) {
      chips.push({
        id: "status",
        label: `Status: ${this.statusFilter}`,
        remove: () => {
          this.statusFilter = "";
          void this.loadMessages({ resetPage: true });
        },
      });
    }
    const selConns = this.activeConnectorSelection();
    if (selConns !== undefined) {
      const options = this.flowConnectorOptions();
      const label =
        selConns.length === 0
          ? "Connectors: none"
          : `Connectors: ${selConns
              .map((id) => options.find((o) => o.id === id)?.label ?? id)
              .join(", ")}`;
      chips.push({
        id: "connectors",
        label,
        remove: () => {
          this.selectedConnectorIds = null;
          void this.loadMessages({ resetPage: true });
        },
      });
    }
    if (this.minMessageId.trim() || this.maxMessageId.trim()) {
      chips.push({
        id: "msg-id-range",
        label: `Message ID: ${this.minMessageId.trim() || "*"}–${this.maxMessageId.trim() || "*"}`,
        remove: () => {
          this.minMessageId = "";
          this.maxMessageId = "";
          void this.loadMessages({ resetPage: true });
        },
      });
    }
    if (this.minOriginalId.trim() || this.maxOriginalId.trim()) {
      chips.push({
        id: "orig-id-range",
        label: `Original ID: ${this.minOriginalId.trim() || "*"}–${this.maxOriginalId.trim() || "*"}`,
        remove: () => {
          this.minOriginalId = "";
          this.maxOriginalId = "";
          void this.loadMessages({ resetPage: true });
        },
      });
    }
    if (this.minSendAttempts.trim() || this.maxSendAttempts.trim()) {
      chips.push({
        id: "attempts-range",
        label: `Attempts: ${this.minSendAttempts.trim() || "0"}–${this.maxSendAttempts.trim() || "*"}`,
        remove: () => {
          this.minSendAttempts = "";
          this.maxSendAttempts = "";
          void this.loadMessages({ resetPage: true });
        },
      });
    }
    if (this.hasErrorOnly) {
      chips.push({
        id: "has-error",
        label: "Has Error",
        remove: () => {
          this.hasErrorOnly = false;
          void this.loadMessages({ resetPage: true });
        },
      });
    }
    if (this.hasAttachmentOnly) {
      chips.push({
        id: "has-attachment",
        label: "Has Attachment",
        remove: () => {
          this.hasAttachmentOnly = false;
          void this.loadMessages({ resetPage: true });
        },
      });
    }
    if (this.payloadContains.trim()) {
      const stageLabel = this.payloadStage === "all" ? "all stages" : this.payloadStage;
      chips.push({
        id: "payload-quick",
        label: `Payload (${stageLabel}): "${this.payloadContains.trim()}"`,
        remove: () => {
          this.payloadContains = "";
          void this.loadMessages({ resetPage: true });
        },
      });
    }
    for (const c of this.contentFilters) {
      if (!c.contains.trim()) continue;
      const stageLabel = c.stage === "all" ? "all stages" : c.stage;
      chips.push({
        id: `content-${c.id}`,
        label: `Content (${stageLabel}): "${c.contains.trim()}"${c.ignoreCase ? " (i)" : ""}`,
        remove: () => {
          this.removeContentCondition(c.id);
          void this.loadMessages({ resetPage: true });
        },
      });
    }
    for (const m of this.metaConditions) {
      const field = m.field.trim();
      if (!field) continue;
      if (m.op === "not_null" || m.op === "is_null") {
        chips.push({
          id: `meta-${m.id}`,
          label: `${field} ${m.op === "not_null" ? "exists" : "is empty"}`,
          remove: () => {
            this.removeMetaCondition(m.id);
            void this.loadMessages({ resetPage: true });
          },
        });
        continue;
      }
      if (!m.value.trim()) {
        if (m.op === "eq") {
          chips.push({
            id: `meta-${m.id}`,
            label: `${field} exists`,
            remove: () => {
              this.removeMetaCondition(m.id);
              void this.loadMessages({ resetPage: true });
            },
          });
        }
        continue;
      }
      chips.push({
        id: `meta-${m.id}`,
        label: `${field} ${m.op} "${m.value.trim()}"${m.ignoreCase ? " (i)" : ""}`,
        remove: () => {
          this.removeMetaCondition(m.id);
          void this.loadMessages({ resetPage: true });
        },
      });
    }
    return chips;
  }

  private renderActiveFilterChips() {
    const chips = this.buildActiveFilterChips();
    if (chips.length === 0) return nothing;
    return html`
      <div class="active-filters-bar" role="region" aria-label="Current search filters">
        <span class="active-filters-label">Current Search:</span>
        ${chips.map(
          (chip) => html`
            <span class="filter-chip" data-chip-id=${chip.id}>
              <span title=${chip.label}>${chip.label}</span>
              <button
                type="button"
                class="filter-chip-remove"
                aria-label="Remove filter ${chip.label}"
                @click=${chip.remove}
              >
                ×
              </button>
            </span>
          `,
        )}
        <button type="button" class="link-btn" @click=${() => this.clearAllFilters()}>
          Reset all
        </button>
      </div>
    `;
  }

  private renderAdvancedSearchPanel() {
    const keys = this.filterMetadataKeys();
    const connectors = this.flowConnectorOptions();
    const selectedConnSet =
      this.selectedConnectorIds === null
        ? new Set(connectors.map((c) => c.id))
        : new Set(this.selectedConnectorIds);
    const canReadContent = this.services?.session.can("message:read_content") ?? false;
    return html`
      <div class="advanced-panel" role="region" aria-label="Advanced search">
        ${connectors.length > 0
          ? html`
              <div class="adv-section">
                <div class="toolbar-between">
                  <span class="adv-section-title">Connectors</span>
                  <div class="adv-actions-inline">
                    <button
                      type="button"
                      class="link-btn"
                      @click=${() => {
                        this.selectedConnectorIds = null;
                      }}
                    >
                      Select All
                    </button>
                    <span>|</span>
                    <button
                      type="button"
                      class="link-btn"
                      @click=${() => {
                        this.selectedConnectorIds = [];
                      }}
                    >
                      Deselect All
                    </button>
                  </div>
                </div>
                <div class="connector-grid" role="group" aria-label="Included connectors">
                  ${connectors.map((cn) => {
                    const checked = selectedConnSet.has(cn.id);
                    return html`
                      <label class="connector-check">
                        <input
                          type="checkbox"
                          .checked=${checked}
                          @change=${(e: Event) => {
                            this.toggleConnectorSelection(cn.id, (e.target as HTMLInputElement).checked);
                          }}
                        />
                        <span title=${`${cn.label} (${cn.id})`}>${cn.label}</span>
                        ${cn.kind ? html`<jc-badge tone="neutral">${cn.kind}</jc-badge>` : nothing}
                      </label>
                    `;
                  })}
                </div>
                ${this.selectedConnectorIds !== null && this.selectedConnectorIds.length === 0
                  ? html`<span class="adv-hint">No connectors selected — search will return 0 messages.</span>`
                  : nothing}
              </div>
            `
          : nothing}

        <div class="adv-section">
          <span class="adv-section-title">IDs, Attempts &amp; Flags</span>
          <div class="adv-grid">
            <div class="adv-field">
              <span>Message ID range</span>
              <div class="range-pair">
                <input
                  type="number"
                  class="adv-input range-input"
                  aria-label="Minimum message ID"
                  placeholder="Min"
                  .value=${this.minMessageId}
                  @input=${(e: Event) => {
                    this.minMessageId = (e.target as HTMLInputElement).value;
                  }}
                />
                <span>–</span>
                <input
                  type="number"
                  class="adv-input range-input"
                  aria-label="Maximum message ID"
                  placeholder="Max"
                  .value=${this.maxMessageId}
                  @input=${(e: Event) => {
                    this.maxMessageId = (e.target as HTMLInputElement).value;
                  }}
                />
              </div>
            </div>
            <div class="adv-field">
              <span>Original ID range (reprocessed)</span>
              <div class="range-pair">
                <input
                  type="number"
                  class="adv-input range-input"
                  aria-label="Minimum original ID"
                  placeholder="Min"
                  .value=${this.minOriginalId}
                  @input=${(e: Event) => {
                    this.minOriginalId = (e.target as HTMLInputElement).value;
                  }}
                />
                <span>–</span>
                <input
                  type="number"
                  class="adv-input range-input"
                  aria-label="Maximum original ID"
                  placeholder="Max"
                  .value=${this.maxOriginalId}
                  @input=${(e: Event) => {
                    this.maxOriginalId = (e.target as HTMLInputElement).value;
                  }}
                />
              </div>
            </div>
            <div class="adv-field">
              <span>Send Attempts range</span>
              <div class="range-pair">
                <input
                  type="number"
                  min="0"
                  class="adv-input range-input"
                  aria-label="Minimum send attempts"
                  placeholder="Min"
                  .value=${this.minSendAttempts}
                  @input=${(e: Event) => {
                    this.minSendAttempts = (e.target as HTMLInputElement).value;
                  }}
                />
                <span>–</span>
                <input
                  type="number"
                  min="0"
                  class="adv-input range-input"
                  aria-label="Maximum send attempts"
                  placeholder="Max"
                  .value=${this.maxSendAttempts}
                  @input=${(e: Event) => {
                    this.maxSendAttempts = (e.target as HTMLInputElement).value;
                  }}
                />
              </div>
            </div>
            <div class="adv-checkbox-row">
              <label class="adv-check-label">
                <input
                  type="checkbox"
                  .checked=${this.hasErrorOnly}
                  @change=${(e: Event) => {
                    this.hasErrorOnly = (e.target as HTMLInputElement).checked;
                  }}
                />
                <span>Has Error</span>
              </label>
              <label class="adv-check-label">
                <input
                  type="checkbox"
                  .checked=${this.hasAttachmentOnly}
                  @change=${(e: Event) => {
                    this.hasAttachmentOnly = (e.target as HTMLInputElement).checked;
                  }}
                />
                <span>Has Attachment</span>
              </label>
            </div>
          </div>
        </div>

        <div class="adv-section">
          <div class="toolbar-between">
            <div class="row">
              <strong class="adv-section-title">Metadata Filters</strong>
              <div class="mode-group" role="group" aria-label="Combine conditions with">
                <button
                  type="button"
                  class="mode-btn"
                  aria-pressed=${this.metaLogic === "and"}
                  @click=${() => {
                    this.metaLogic = "and";
                  }}
                >
                  AND
                </button>
                <button
                  type="button"
                  class="mode-btn"
                  aria-pressed=${this.metaLogic === "or"}
                  @click=${() => {
                    this.metaLogic = "or";
                  }}
                >
                  OR
                </button>
              </div>
            </div>
            <div class="row">
              <jc-button size="sm" variant="secondary" @click=${() => this.addMetaCondition()}>
                + Add Condition
              </jc-button>
              <jc-button size="sm" variant="ghost" @click=${() => this.clearAllFilters()}>
                Clear Filters
              </jc-button>
            </div>
          </div>

          <div class="cond-list">
            ${this.metaConditions.map((cond, idx) => {
              const valDisabled = cond.op === "not_null" || cond.op === "is_null";
              const options =
                cond.field && !keys.includes(cond.field) ? [cond.field, ...keys] : keys;
              const placeholder = valDisabled
                ? "No value required"
                : cond.op === "in"
                  ? "val1, val2, …"
                  : cond.field === "message_type"
                    ? "e.g. ADT^A01, Patient, Order"
                    : "Value";
              return html`
                <div class="cond-row" data-cond-id=${String(cond.id)}>
                  ${idx > 0
                    ? html`<span class="cond-logic">${this.metaLogic.toUpperCase()}</span>`
                    : nothing}
                  <select
                    class="adv-select"
                    aria-label="Metadata key"
                    .value=${cond.field}
                    @change=${(e: Event) => {
                      this.updateMetaCondition(cond.id, {
                        field: (e.target as HTMLSelectElement).value,
                      });
                    }}
                  >
                    <option value="">Select metadata key…</option>
                    ${options.map(
                      (k) => html`<option value=${k} ?selected=${cond.field === k}>${k}</option>`,
                    )}
                  </select>
                  <select
                    class="adv-select adv-op"
                    aria-label="Operator"
                    .value=${cond.op}
                    @change=${(e: Event) => {
                      const nextOp = (e.target as HTMLSelectElement).value as SearchMetaOp;
                      this.updateMetaCondition(cond.id, {
                        op: nextOp,
                        value: nextOp === "not_null" || nextOp === "is_null" ? "" : cond.value,
                      });
                    }}
                  >
                    ${META_OP_OPTIONS.map(
                      (o) =>
                        html`<option value=${o.value} ?selected=${cond.op === o.value}>${o.label}</option>`,
                    )}
                  </select>
                  <input
                    type="text"
                    class="adv-input"
                    aria-label="Metadata value"
                    placeholder=${placeholder}
                    .value=${cond.value}
                    ?disabled=${valDisabled}
                    @input=${(e: Event) => {
                      this.updateMetaCondition(cond.id, {
                        value: (e.target as HTMLInputElement).value,
                      });
                    }}
                    @keydown=${(e: KeyboardEvent) => {
                      if (e.key === "Enter") {
                        void this.loadMessages({ resetPage: true });
                      }
                    }}
                  />
                  <label class="adv-check-label" title="Match value ignoring letter case">
                    <input
                      type="checkbox"
                      aria-label="Ignore case"
                      .checked=${cond.ignoreCase}
                      ?disabled=${valDisabled}
                      @change=${(e: Event) => {
                        this.updateMetaCondition(cond.id, {
                          ignoreCase: (e.target as HTMLInputElement).checked,
                        });
                      }}
                    />
                    <span>Ignore case</span>
                  </label>
                  <button
                    type="button"
                    class="adv-remove-btn"
                    aria-label="Remove condition"
                    title="Remove condition"
                    @click=${() => this.removeMetaCondition(cond.id)}
                  >
                    ×
                  </button>
                </div>
              `;
            })}
          </div>
        </div>

        ${canReadContent
          ? html`
              <div class="adv-section">
                <div class="toolbar-between">
                  <div class="row">
                    <strong class="adv-section-title">Content Search</strong>
                    <span
                      class="slow-badge"
                      title="Decrypts and scans stored payloads across selected stages. Combine with time or metadata filters for faster results."
                    >
                      Slow
                    </span>
                  </div>
                  <jc-button size="sm" variant="secondary" @click=${() => this.addContentCondition()}>
                    + Add Content Filter
                  </jc-button>
                </div>
                <div class="adv-stage-row">
                  <label for="adv-payload-stage">Quick search stage:</label>
                  <select
                    id="adv-payload-stage"
                    class="adv-select"
                    aria-label="Payload stage"
                    .value=${this.payloadStage}
                    @change=${(e: Event) => {
                      this.payloadStage = (e.target as HTMLSelectElement).value;
                    }}
                  >
                    ${PAYLOAD_STAGES.map(
                      (st) =>
                        html`<option value=${st} ?selected=${this.payloadStage === st}>
                          ${st === "all" ? "All stages" : st}
                        </option>`,
                    )}
                  </select>
                </div>
                ${this.contentFilters.length > 0
                  ? html`
                      <div class="cond-list">
                        ${this.contentFilters.map(
                          (cf, idx) => html`
                            <div class="cond-row" data-content-cond-id=${String(cf.id)}>
                              ${idx > 0 ? html`<span class="cond-logic">AND</span>` : nothing}
                              <select
                                class="adv-select"
                                aria-label="Content stage"
                                .value=${cf.stage}
                                @change=${(e: Event) => {
                                  this.updateContentCondition(cf.id, {
                                    stage: (e.target as HTMLSelectElement).value,
                                  });
                                }}
                              >
                                ${PAYLOAD_STAGES.map(
                                  (st) =>
                                    html`<option value=${st} ?selected=${cf.stage === st}>
                                      ${st === "all" ? "All stages" : st}
                                    </option>`,
                                )}
                              </select>
                              <input
                                type="text"
                                class="adv-input"
                                aria-label="Content contains"
                                placeholder="Contains text…"
                                .value=${cf.contains}
                                @input=${(e: Event) => {
                                  this.updateContentCondition(cf.id, {
                                    contains: (e.target as HTMLInputElement).value,
                                  });
                                }}
                                @keydown=${(e: KeyboardEvent) => {
                                  if (e.key === "Enter") {
                                    void this.loadMessages({ resetPage: true });
                                  }
                                }}
                              />
                              <label class="adv-check-label">
                                <input
                                  type="checkbox"
                                  aria-label="Content ignore case"
                                  .checked=${cf.ignoreCase}
                                  @change=${(e: Event) => {
                                    this.updateContentCondition(cf.id, {
                                      ignoreCase: (e.target as HTMLInputElement).checked,
                                    });
                                  }}
                                />
                                <span>Ignore case</span>
                              </label>
                              <button
                                type="button"
                                class="adv-remove-btn"
                                aria-label="Remove content filter"
                                title="Remove content filter"
                                @click=${() => this.removeContentCondition(cf.id)}
                              >
                                ×
                              </button>
                            </div>
                          `,
                        )}
                      </div>
                    `
                  : nothing}
              </div>
            `
          : nothing}
      </div>
    `;
  }

  private toggleExpandMessage(messageId: number, e?: Event) {
    e?.stopPropagation();
    const next = new Set(this.expandedMessageIds);
    if (next.has(messageId)) {
      next.delete(messageId);
    } else {
      next.add(messageId);
      // Lazily hydrate full connector path when expanded if not already cached
      if (!this.detailCache.has(messageId)) {
        void this.fetchDetailMetaIntoCache(messageId);
      }
    }
    this.expandedMessageIds = next;
  }

  private async fetchDetailMetaIntoCache(messageId: number) {
    const s = this.services;
    if (!s || !this.selectedFlowId) return;
    try {
      const det = await s.api.getFlowMessage(this.selectedFlowId, messageId, {
        includeContent: false,
      });
      const nextCache = new Map(this.detailCache);
      nextCache.set(messageId, det);
      this.detailCache = nextCache;
    } catch {
      // Keep search-row sub-rows if detail endpoint is unavailable.
    }
  }

  private async selectRow(messageId: number, nodeId: string | null) {
    const sameMessage = this.selectedMessageId === messageId;
    this.selectedMessageId = messageId;
    this.selectedNodeId = nodeId;
    this.contentError = "";
    const wantContent = this.services?.session.can("message:read_content") ?? false;
    if (sameMessage && this.selectedDetail?.envelope.message_id === messageId && (!wantContent || this.contentLoaded)) {
      return;
    }
    await this.inspectMessage(messageId, wantContent);
  }

  private onTableRowKeyDown(e: KeyboardEvent, current: VisibleNavRow, navRows: VisibleNavRow[]) {
    const idx = navRows.findIndex((r) => r.rowKey === current.rowKey);
    if (idx < 0) return;

    const focusAndSelect = (target: VisibleNavRow) => {
      void this.selectRow(target.messageId, target.nodeId);
      void this.updateComplete.then(() => {
        const tr = this.shadowRoot?.querySelector<HTMLTableRowElement>(
          `tr[data-row-key="${escCss(target.rowKey)}"]`,
        );
        tr?.focus();
      });
    };

    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (idx + 1 < navRows.length) {
        focusAndSelect(navRows[idx + 1]);
      }
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (idx - 1 >= 0) {
        focusAndSelect(navRows[idx - 1]);
      }
      return;
    }
    if (e.key === "Home") {
      e.preventDefault();
      if (navRows.length > 0) focusAndSelect(navRows[0]);
      return;
    }
    if (e.key === "End") {
      e.preventDefault();
      if (navRows.length > 0) focusAndSelect(navRows[navRows.length - 1]);
      return;
    }
    if (e.key === "ArrowRight" && !current.isSubRow) {
      e.preventDefault();
      if (!this.expandedMessageIds.has(current.messageId)) {
        this.toggleExpandMessage(current.messageId);
      } else if (idx + 1 < navRows.length && navRows[idx + 1].messageId === current.messageId) {
        focusAndSelect(navRows[idx + 1]);
      }
      return;
    }
    if (e.key === "ArrowLeft") {
      e.preventDefault();
      if (current.isSubRow) {
        const parent = navRows.find((r) => !r.isSubRow && r.messageId === current.messageId);
        if (parent) focusAndSelect(parent);
      } else if (this.expandedMessageIds.has(current.messageId)) {
        this.toggleExpandMessage(current.messageId);
      }
      return;
    }
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      void this.selectRow(current.messageId, current.nodeId);
    }
  }

  private toggleSort(col: MessageColumnDef) {
    const dir =
      this.tablePrefs.sortKey === col.id
        ? this.tablePrefs.sortDir === "asc"
          ? "desc"
          : "asc"
        : col.type === "number"
          ? "desc"
          : "asc";
    this.updatePrefs({ ...this.tablePrefs, sortKey: col.id, sortDir: dir });
    this.sortAnnouncement = `Sorted by ${col.label}, ${dir === "asc" ? "ascending" : "descending"}`;
    void this.loadMessages({ resetPage: true });
  }

  private onResizerPointerDown(e: PointerEvent, col: MessageColumnDef) {
    e.preventDefault();
    e.stopPropagation();
    const target = e.currentTarget as HTMLElement;
    const startWidth = this.tablePrefs.widths[col.id] ?? col.defaultWidth;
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
    if (!this.activeResize) return;
    const delta = e.clientX - this.activeResize.startX;
    const nextWidth = clampColumnWidth(this.activeResize.startWidth + delta);
    const colEl = this.shadowRoot?.querySelector<HTMLTableColElement>(
      `col[data-col-id="${escCss(this.activeResize.colId)}"]`,
    );
    if (colEl) {
      colEl.style.inlineSize = `${nextWidth}px`;
    }
  }

  private onResizerPointerUp(e: PointerEvent) {
    if (!this.activeResize) return;
    const delta = e.clientX - this.activeResize.startX;
    const nextWidth = clampColumnWidth(this.activeResize.startWidth + delta);
    const { colId, pointerId, target } = this.activeResize;
    this.activeResize = null;
    target.releasePointerCapture?.(pointerId);
    this.updatePrefs({
      ...this.tablePrefs,
      widths: { ...this.tablePrefs.widths, [colId]: nextWidth },
    });
  }

  private onResizerKeyDown(e: KeyboardEvent, col: MessageColumnDef) {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    e.preventDefault();
    e.stopPropagation();
    const delta = e.key === "ArrowRight" ? 10 : -10;
    const cur = this.tablePrefs.widths[col.id] ?? col.defaultWidth;
    const nextWidth = clampColumnWidth(cur + delta);
    this.updatePrefs({
      ...this.tablePrefs,
      widths: { ...this.tablePrefs.widths, [col.id]: nextWidth },
    });
  }

  private onHeaderDragStart(e: DragEvent, colId: string) {
    if (this.activeResize) {
      e.preventDefault();
      return;
    }
    this.dragColId = colId;
    if (e.dataTransfer) {
      e.dataTransfer.effectAllowed = "move";
      e.dataTransfer.setData("text/plain", colId);
    }
  }

  private onHeaderDragOver(e: DragEvent, targetColId: string) {
    if (!this.dragColId || this.dragColId === targetColId) return;
    e.preventDefault();
    const th = e.currentTarget as HTMLElement;
    const rect = th.getBoundingClientRect();
    const mid = rect.left + rect.width / 2;
    this.dropColId = targetColId;
    this.dropSide = e.clientX < mid ? "before" : "after";
  }

  private onHeaderDrop(e: DragEvent, targetColId: string) {
    e.preventDefault();
    const fromId = this.dragColId || e.dataTransfer?.getData("text/plain") || "";
    this.dragColId = "";
    this.dropColId = "";
    this.dropSide = "";
    if (!fromId || fromId === targetColId) return;
    const nextOrder = reorderColumn(this.tablePrefs.order, fromId, targetColId);
    this.updatePrefs({ ...this.tablePrefs, order: nextOrder });
  }

  private onHeaderDragEnd() {
    this.dragColId = "";
    this.dropColId = "";
    this.dropSide = "";
  }

  private toggleColumnVisible(colId: string, visible: boolean) {
    const set = new Set(this.tablePrefs.hidden);
    if (visible) {
      set.delete(colId);
    } else {
      const visibleNow = getVisibleColumns(this.tablePrefs);
      if (visibleNow.length <= 1) return; // Keep at least one column visible.
      set.add(colId);
    }
    this.updatePrefs({ ...this.tablePrefs, hidden: Array.from(set) });
  }

  private addMetaCol(rawKey: string) {
    const key = rawKey.trim();
    if (!key) return;
    this.updatePrefs(addMetadataColumn(this.tablePrefs, key));
    this.newMetaColName = "";
  }

  private removeMetaCol(key: string) {
    const prevKey = this.tablePrefs.sortKey;
    const prevDir = this.tablePrefs.sortDir;
    const next = removeMetadataColumn(this.tablePrefs, key);
    this.updatePrefs(next);
    if (next.sortKey !== prevKey || next.sortDir !== prevDir) {
      void this.loadMessages({ resetPage: true });
    }
  }

  private goToPage(action: "first" | "prev" | "next") {
    if (action === "first") {
      if (this.pageIndex === 0) return;
      this.pageIndex = 0;
      void this.loadMessages();
      return;
    }
    if (action === "prev") {
      if (this.pageIndex === 0) return;
      this.pageIndex -= 1;
      void this.loadMessages();
      return;
    }
    if (action === "next") {
      if (!this.nextCursor) return;
      const nextIdx = this.pageIndex + 1;
      const nextStack = this.pageCursors.slice(0, nextIdx);
      nextStack.push(this.nextCursor);
      this.pageCursors = nextStack;
      this.pageIndex = nextIdx;
      void this.loadMessages();
    }
  }

  private changePageSize(nextSize: number) {
    if (!(PAGE_SIZE_OPTIONS as readonly number[]).includes(nextSize)) return;
    this.updatePrefs({ ...this.tablePrefs, pageSize: nextSize });
    void this.loadMessages({ resetPage: true });
  }

  private async inspectMessage(messageId: number, includeContent = false) {
    const s = this.services;
    if (!s || !this.selectedFlowId) return;
    const seq = ++this.inspectSeq;
    this.relatedMessages = [];
    this.relatedCorrelationId = "";
    this.confirmDialogKind = "";
    this.contentError = "";
    void s.api
      .getRelatedMessages(this.selectedFlowId, messageId)
      .then((rel) => {
        if (seq !== this.inspectSeq) return;
        this.relatedCorrelationId = rel.correlation_id ?? "";
        this.relatedMessages = rel.items ?? [];
      })
      .catch(() => undefined);
    try {
      const det = await s.api.getFlowMessage(this.selectedFlowId, messageId, {
        includeContent,
        reason: includeContent ? this.accessReason.trim() || undefined : undefined,
      });
      if (seq !== this.inspectSeq) return;
      this.selectedDetail = det;
      const nextCache = new Map(this.detailCache);
      nextCache.set(messageId, det);
      this.detailCache = nextCache;
      this.contentLoaded = includeContent;
    } catch (err) {
      if (seq !== this.inspectSeq) return;
      if (includeContent) {
        this.contentError = err instanceof Error ? err.message : "Failed to load payload content";
        try {
          const metaOnly = await s.api.getFlowMessage(this.selectedFlowId, messageId, {
            includeContent: false,
          });
          if (seq !== this.inspectSeq) return;
          this.selectedDetail = metaOnly;
          this.contentLoaded = false;
          return;
        } catch {
          // Fall through to search-row fallback
        }
      }
      const matching = this.messages.filter((r) => r.message_id === messageId);
      if (matching.length > 0) {
        const first = matching[0];
        this.selectedDetail = {
          envelope: {
            flow_id: first.flow_id,
            message_id: first.message_id,
            received_at_ns: first.ts_ns,
            inbound_type: first.message_type ?? "",
            status: first.status,
            message_type: first.message_type,
            source_node_id: first.node_id,
          },
          nodes: matching.map((r) => ({
            flow_id: r.flow_id,
            message_id: r.message_id,
            node_id: r.node_id,
            node_kind: r.node_kind,
            node_seq: r.node_seq,
            status: r.status,
            attempts: 1,
            max_attempts: 1,
            created_at_ns: r.ts_ns,
            updated_at_ns: r.ts_ns,
            metadata: r.metadata
              ? Object.fromEntries(
                  Object.entries(r.metadata).map(([k, v]) => [k, extractMetaDisplayValue(v)]),
                )
              : undefined,
            content: r.payloads,
          })),
        };
        this.contentLoaded = Boolean(first.payloads);
        return;
      }
      s.toasts.push("Failed to load message detail", "err");
    }
  }

  private openConfirmDialog(kind: "reprocess" | "erase") {
    this.confirmDialogKind = kind;
  }

  private closeConfirmDialog() {
    if (this.confirmActionBusy) return;
    this.confirmDialogKind = "";
  }

  private async tombstoneSelected() {
    const s = this.services;
    if (!s || !this.selectedDetail || this.confirmActionBusy) return;
    const reason = this.tombstoneReason.trim() || "manual erasure";
    this.confirmActionBusy = true;
    try {
      const res = await s.api.tombstoneMessage(
        this.selectedDetail.envelope.flow_id,
        this.selectedDetail.envelope.message_id,
        { reason },
      );
      s.toasts.push(`Tombstoned message #${res.message_id}.`, "ok");
      this.confirmDialogKind = "";
      this.tombstoneReason = "";
      this.selectedDetail = null;
      this.selectedMessageId = null;
      this.selectedNodeId = null;
      await this.loadMessages({ resetPage: true });
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Tombstone failed", "err");
    } finally {
      this.confirmActionBusy = false;
    }
  }

  private async reprocessSelected() {
    const s = this.services;
    if (!s || !this.selectedDetail || this.confirmActionBusy) return;
    const reason = this.reprocessReason.trim() || undefined;
    this.confirmActionBusy = true;
    try {
      const res = await s.api.reprocessFlowMessage(
        this.selectedDetail.envelope.flow_id,
        this.selectedDetail.envelope.message_id,
        reason,
      );
      s.toasts.push(`Reprocessed as message #${res.message_id} (${res.status}).`, "ok");
      this.confirmDialogKind = "";
      this.reprocessReason = "";
      await this.loadMessages({ resetPage: true });
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Reprocess failed", "err");
    } finally {
      this.confirmActionBusy = false;
    }
  }

  private async retryNode(nodeId: string) {
    const s = this.services;
    if (!s || !this.selectedDetail) return;
    try {
      await s.api.retryMessageNode(
        this.selectedDetail.envelope.flow_id,
        this.selectedDetail.envelope.message_id,
        nodeId,
      );
      s.toasts.push(`Queued retry for node ${nodeId}.`, "ok");
      await this.inspectMessage(this.selectedDetail.envelope.message_id, this.contentLoaded);
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Retry failed", "err");
    }
  }

  private async resolveNode(nodeId: string) {
    const s = this.services;
    if (!s || !this.selectedDetail) return;
    try {
      await s.api.resolveMessageNode(
        this.selectedDetail.envelope.flow_id,
        this.selectedDetail.envelope.message_id,
        nodeId,
      );
      s.toasts.push(`Marked node ${nodeId} resolved.`, "ok");
      await this.inspectMessage(this.selectedDetail.envelope.message_id, this.contentLoaded);
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Resolve failed", "err");
    }
  }

  private extractNodeStages(content: Record<string, unknown> | undefined): StagePayload[] {
    if (!content) return [];
    const out: StagePayload[] = [];
    for (const [stage, val] of Object.entries(content)) {
      if (typeof val === "string") {
        out.push({ stage, dataType: isLikelyHL7(val) ? "hl7v2" : "text", text: val });
      } else if (val && typeof val === "object") {
        const rec = val as Record<string, unknown>;
        const text =
          typeof rec.payload === "string"
            ? rec.payload
            : typeof rec.raw === "string"
              ? rec.raw
              : JSON.stringify(rec, null, 2);
        const dataType =
          typeof rec.data_type === "string" ? rec.data_type : isLikelyHL7(text) ? "hl7v2" : "text";
        out.push({ stage, dataType, text });
      }
    }
    return out;
  }

  private getActivePayloadSearchTerms(): string[] {
    const terms: string[] = [];
    if (this.payloadContains.trim()) terms.push(this.payloadContains.trim());
    for (const cf of this.contentFilters) {
      const val = cf.contains.trim();
      if (val) terms.push(val);
    }
    return terms;
  }

  private renderHighlightedCode(text: string, dataType: string): TemplateResult {
    const formatted = this.formatStageText(text, dataType);
    const tokens = tokenizePayload(formatted, dataType, this.getActivePayloadSearchTerms());
    return html`<pre class="code"><code>${tokens.map((t) => {
      if (t.match) {
        return t.kind === "plain"
          ? html`<mark class="tok-match">${t.text}</mark>`
          : html`<mark class="tok-match tok-${t.kind}">${t.text}</mark>`;
      }
      return t.kind === "plain" ? t.text : html`<span class="tok-${t.kind}">${t.text}</span>`;
    })}</code></pre>`;
  }

  private formatStageText(text: string, dataType: string): string {
    const dt = dataType.toLowerCase();
    if (dt.includes("hl7") || isLikelyHL7(text)) {
      return text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    }
    const trimmed = text.trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        return JSON.stringify(JSON.parse(trimmed), null, 2);
      } catch {
        return text;
      }
    }
    return text;
  }

  private renderJsonTreeNode(key: string, value: unknown): TemplateResult {
    if (value !== null && typeof value === "object") {
      const entries = Array.isArray(value)
        ? value.map((v, i) => [String(i), v] as const)
        : Object.entries(value as Record<string, unknown>);
      const label = Array.isArray(value) ? `[${entries.length}]` : `{${entries.length}}`;
      return html`
        <details class="tree-node" open>
          <summary>
            <span class="tree-key">${key}</span>
            <span class="tree-meta"> ${label}</span>
          </summary>
          ${entries.map(([k, v]) => this.renderJsonTreeNode(k, v))}
        </details>
      `;
    }
    return html`
      <div class="tree-leaf">
        <span class="tree-key">${key}:</span>
        <span class="tree-val"> ${JSON.stringify(value)}</span>
      </div>
    `;
  }

  private renderXmlTreeNode(el: Element): TemplateResult {
    const attrs = Array.from(el.attributes)
      .map((a) => `${a.name}="${a.value}"`)
      .join(" ");
    const childEls = Array.from(el.children);
    const directText = childEls.length === 0 ? (el.textContent ?? "").trim() : "";
    if (childEls.length === 0) {
      return html`
        <div class="tree-leaf">
          <span class="tree-key">&lt;${el.tagName}${attrs ? ` ${attrs}` : ""}&gt;</span>
          ${directText ? html`<span class="tree-val">${directText}</span>` : nothing}
          <span class="tree-key">&lt;/${el.tagName}&gt;</span>
        </div>
      `;
    }
    return html`
      <details class="tree-node" open>
        <summary>
          <span class="tree-key">&lt;${el.tagName}${attrs ? ` ${attrs}` : ""}&gt;</span>
          <span class="tree-meta"> (${childEls.length})</span>
        </summary>
        ${childEls.map((child) => this.renderXmlTreeNode(child))}
      </details>
    `;
  }

  private renderStructuredTree(text: string, dataType: string): TemplateResult {
    if (dataType.toLowerCase().includes("hl7") || isLikelyHL7(text)) {
      return html`<jc-hl7-viewer .raw=${text}></jc-hl7-viewer>`;
    }
    const trimmed = text.trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try {
        const parsed: unknown = JSON.parse(trimmed);
        return html`<div class="tree-root">${this.renderJsonTreeNode("root", parsed)}</div>`;
      } catch {
        // Fall through to plain text fallback
      }
    }
    if (trimmed.startsWith("<") && typeof DOMParser !== "undefined") {
      try {
        const doc = new DOMParser().parseFromString(trimmed, "application/xml");
        if (!doc.querySelector("parsererror") && doc.documentElement) {
          return html`<div class="tree-root">${this.renderXmlTreeNode(doc.documentElement)}</div>`;
        }
      } catch {
        // Fall through to plain text fallback
      }
    }
    return html`
      <div class="notice">Tree view is available for HL7 v2, JSON, and XML payloads.</div>
      ${this.renderHighlightedCode(text, dataType)}
    `;
  }

  private renderStatusBadge(status: string) {
    const st = (status || "").toUpperCase();
    const tone = st === "ERROR" ? "err" : st === "SENT" ? "ok" : st === "QUEUED" ? "warn" : "info";
    return html`<jc-badge tone=${tone}>${st || "—"}</jc-badge>`;
  }

  private renderCellValue(col: MessageColumnDef, row: GroupedMessageRow, isExpanded: boolean) {
    if (col.id === "message_id") {
      return html`<span class="num-cell">${row.messageId}</span>`;
    }
    if (col.id === "ts_ns") {
      return html`<span class="ts-cell">${formatTsNs(row.tsNs)}</span>`;
    }
    if (col.id === "connector") {
      const steps = this.getSubRowsForMessage(row).length;
      return html`
        <span class="conn-cell" title=${row.connectorSummary}>
          <span>${row.sourceLabel}</span>
          ${steps > 1 && !isExpanded
            ? html`<span class="step-count">(+${steps - 1} ${steps - 1 === 1 ? "step" : "steps"})</span>`
            : nothing}
        </span>
      `;
    }
    if (col.id === "message_type") {
      return html`${row.messageType || "—"}`;
    }
    if (col.id === "status") {
      return this.renderStatusBadge(row.status);
    }
    if (col.isMetadata && col.metaKey) {
      const v = row.metadata[col.metaKey] ?? "";
      return html`<span title=${v}>${v || "—"}</span>`;
    }
    return html`—`;
  }

  private renderAckBadge(code: string) {
    const upper = code.toUpperCase();
    const isErr = upper === "AE" || upper === "AR" || upper === "CE" || upper === "CR" || (upper.startsWith("HTTP ") && Number(upper.slice(5)) >= 400);
    const isOk = upper === "AA" || upper === "CA" || (upper.startsWith("HTTP ") && Number(upper.slice(5)) < 400);
    const tone = isErr ? "err" : isOk ? "ok" : "neutral";
    const label =
      upper.startsWith("HTTP ")
        ? upper
        : upper === "AE" || upper === "AR" || upper === "CE" || upper === "CR"
          ? `NACK: ${upper}`
          : `ACK: ${upper}`;
    return html`<jc-badge tone=${tone}>${label}</jc-badge>`;
  }

  private renderSubRowCellValue(
    col: MessageColumnDef,
    sr: MessageConnectorSubRow,
    parentRow: GroupedMessageRow,
  ) {
    if (col.id === "message_id") {
      return sr.attempts > 0
        ? html`<span class="hop-attempts" title="${sr.attempts} send attempt(s)">${sr.attempts} att</span>`
        : html``;
    }
    if (col.id === "ts_ns") {
      const dur = formatHopDurationMs(sr.durationMs);
      return html`
        <span class="hop-ts-wrap">
          <span class="ts-cell">${formatTsNs(sr.completedTsNs || sr.tsNs)}</span>
          ${dur ? html`<span class="hop-duration" title="Hop duration">${dur}</span>` : nothing}
        </span>
      `;
    }
    if (col.id === "connector") {
      const depthAttr = String(Math.min(sr.depth, 4));
      return html`
        <span class="conn-cell" data-depth=${depthAttr} title=${sr.errorText ? `${sr.arrowLabel} — ${sr.errorText}` : sr.arrowLabel}>
          <span class="branch-glyph" aria-hidden="true">${sr.branchGlyph}</span>
          <span>${sr.arrowLabel}</span>
          ${sr.nodeKind ? html`<jc-badge tone="neutral">${sr.nodeKind}</jc-badge>` : nothing}
          ${sr.errorText
            ? html`<span class="hop-error-pill" title=${sr.errorText}>${sr.errorText}</span>`
            : sr.ackCode
              ? this.renderAckBadge(sr.ackCode)
              : nothing}
        </span>
      `;
    }
    if (col.id === "message_type") {
      const parts: string[] = [];
      if (sr.nodeKind) parts.push(sr.nodeKind);
      const dur = formatHopDurationMs(sr.durationMs);
      if (dur) parts.push(dur);
      if (sr.attempts > 0) parts.push(`${sr.attempts} att`);
      return html`<span class="hop-stage-summary">${parts.length > 0 ? parts.join(" · ") : "—"}</span>`;
    }
    if (col.id === "status") {
      return this.renderStatusBadge(sr.status);
    }
    if (col.isMetadata && col.metaKey) {
      const diff = getSubRowModifiedMetadata(sr, parentRow, col.metaKey);
      if (!diff.modified) {
        return html`<span class="hop-meta-same">—</span>`;
      }
      const prev = parentRow.metadata[col.metaKey] || "—";
      return html`<span class="hop-meta-modified" title=${`Modified at ${sr.nodeLabel} (message: ${prev})`}>${diff.value}</span>`;
    }
    return html`—`;
  }

  private renderColumnsPanel() {
    const allCols = buildAllColumns(this.tablePrefs);
    const hiddenSet = new Set(this.tablePrefs.hidden);
    const suggestions = this.availableMetaSuggestions();
    return html`
      <div class="columns-panel" role="region" aria-label="Column settings">
        <div class="toolbar-between">
          <strong>Columns & Metadata</strong>
          <jc-button
            size="sm"
            variant="ghost"
            @click=${() => {
              const prevKey = this.tablePrefs.sortKey;
              const prevDir = this.tablePrefs.sortDir;
              const next = resetFlowTablePrefs(this.selectedFlowId);
              this.tablePrefs = next;
              if (next.sortKey !== prevKey || next.sortDir !== prevDir) {
                void this.loadMessages({ resetPage: true });
              }
            }}
          >
            Reset Layout
          </jc-button>
        </div>

        <div class="columns-list">
          ${allCols.map((col, idx) => {
            const visible = !hiddenSet.has(col.id);
            return html`
              <div class="col-item">
                <label>
                  <input
                    type="checkbox"
                    .checked=${visible}
                    @change=${(e: Event) => {
                      this.toggleColumnVisible(col.id, (e.target as HTMLInputElement).checked);
                    }}
                  />
                  <span>${col.label}</span>
                </label>
                <div class="col-item-actions">
                  <button
                    type="button"
                    class="mini-btn"
                    title="Move column left"
                    aria-label="Move ${col.label} left"
                    ?disabled=${idx === 0}
                    @click=${() => {
                      this.updatePrefs({
                        ...this.tablePrefs,
                        order: moveColumnBy(this.tablePrefs.order, col.id, -1),
                      });
                    }}
                  >
                    ←
                  </button>
                  <button
                    type="button"
                    class="mini-btn"
                    title="Move column right"
                    aria-label="Move ${col.label} right"
                    ?disabled=${idx === allCols.length - 1}
                    @click=${() => {
                      this.updatePrefs({
                        ...this.tablePrefs,
                        order: moveColumnBy(this.tablePrefs.order, col.id, 1),
                      });
                    }}
                  >
                    →
                  </button>
                  ${col.isMetadata && col.metaKey
                    ? html`
                        <button
                          type="button"
                          class="mini-btn"
                          title="Remove metadata column"
                          aria-label="Remove ${col.label}"
                          @click=${() => this.removeMetaCol(col.metaKey!)}
                        >
                          ×
                        </button>
                      `
                    : nothing}
                </div>
              </div>
            `;
          })}
        </div>

        ${suggestions.length > 0
          ? html`
              <div class="chip-row">
                <span>Quick add metadata:</span>
                ${suggestions.map(
                  (key) => html`
                    <button type="button" class="chip-btn" @click=${() => this.addMetaCol(key)}>
                      + ${key}
                    </button>
                  `,
                )}
              </div>
            `
          : nothing}

        <div class="meta-add-row">
          <jc-input
            compact
            label="Add metadata column"
            placeholder="e.g. patient_id"
            .value=${this.newMetaColName}
            @jc-input=${(e: CustomEvent<{ value: string }>) => {
              this.newMetaColName = e.detail.value;
            }}
          ></jc-input>
          <jc-button
            size="sm"
            variant="secondary"
            @click=${() => this.addMetaCol(this.newMetaColName)}
          >
            Add Column
          </jc-button>
        </div>
      </div>
    `;
  }

  private formatMetadataValue(val: unknown): string {
    if (val === null || val === undefined) return "—";
    if (typeof val === "string") return val === "" ? "—" : val;
    if (typeof val === "number" || typeof val === "boolean") return String(val);
    if (Array.isArray(val)) {
      return val.length === 0 ? "—" : val.map((item) => this.formatMetadataValue(item)).join(", ");
    }
    if (typeof val === "object") {
      const rec = val as Record<string, unknown>;
      if ("type" in rec) {
        const extracted = extractMetaDisplayValue(rec);
        return extracted === "" ? "—" : extracted;
      }
      const pairs = Object.keys(rec)
        .sort()
        .map((k) => `${k}: ${this.formatMetadataValue(rec[k])}`);
      return pairs.length === 0 ? "—" : pairs.join(", ");
    }
    return String(val);
  }

  private renderKeyValueList(entries: Array<[string, string]>, ariaLabel: string) {
    return html`
      <dl class="kv-list" aria-label=${ariaLabel}>
        ${entries.map(
          ([k, v]) => html`
            <dt class="kv-key">${k}</dt>
            <dd class="kv-val">${v}</dd>
          `,
        )}
      </dl>
    `;
  }

  private renderEnvelopeSummary(det: MessageDetail) {
    return html`
      <div class="envelope-grid">
        <div class="envelope-item">
          <span class="envelope-label">Message ID:</span>
          <span>${det.envelope.message_id}</span>
        </div>
        <div class="envelope-item">
          <span class="envelope-label">Source Node:</span>
          <span>${det.envelope.source_node_id || "—"}</span>
        </div>
        <div class="envelope-item">
          <span class="envelope-label">Type:</span>
          <span>${det.envelope.message_type || det.envelope.inbound_type || "—"}</span>
        </div>
        <div class="envelope-item">
          <span class="envelope-label">Status:</span>
          <span>${det.envelope.status}</span>
        </div>
        <div class="envelope-item">
          <span class="envelope-label">Received:</span>
          <span>${formatTsNs(det.envelope.received_at_ns)}</span>
        </div>
      </div>
    `;
  }

  private renderMetadataPane(det: MessageDetail) {
    const s = this.services;
    const allNodes = det.nodes ?? [];
    const filteredNodes = this.selectedNodeId
      ? allNodes.filter((n) => n.node_id === this.selectedNodeId)
      : allNodes;

    return html`
      <h3 class="pane-title">Metadata</h3>
      ${filteredNodes.length === 0
        ? html`<div class="notice">No metadata recorded.</div>`
        : filteredNodes.map((n) => {
            const attempts = n.send_attempts ?? n.attempts ?? 0;
            const metaEntries = n.metadata
              ? Object.keys(n.metadata)
                  .sort()
                  .map((k): [string, string] => [k, this.formatMetadataValue(n.metadata![k])])
              : [];
            const mapSections: Array<{ label: string; entries: Array<[string, string]> }> = [];
            const looseMapEntries: Array<[string, string]> = [];
            if (n.maps && typeof n.maps === "object") {
              for (const scope of Object.keys(n.maps).sort()) {
                const scopeVal = (n.maps as Record<string, unknown>)[scope];
                if (scopeVal && typeof scopeVal === "object" && !Array.isArray(scopeVal)) {
                  const rec = scopeVal as Record<string, unknown>;
                  const entries = Object.keys(rec)
                    .sort()
                    .map((k): [string, string] => [k, this.formatMetadataValue(rec[k])]);
                  if (entries.length > 0) {
                    mapSections.push({ label: `Map: ${scope}`, entries });
                  }
                } else {
                  looseMapEntries.push([scope, this.formatMetadataValue(scopeVal)]);
                }
              }
            }
            if (looseMapEntries.length > 0) {
              mapSections.unshift({ label: "Maps", entries: looseMapEntries });
            }
            const hasAnyFields = metaEntries.length > 0 || mapSections.length > 0;
            return html`
              <div class="node-card">
                <div class="detail-header">
                  <div>
                    <strong>${n.node_id}</strong> (${n.node_kind})
                    ${this.renderStatusBadge(n.status)}
                    <span>Attempts: ${attempts}</span>
                  </div>
                  ${n.node_kind === "output"
                    ? html`
                        <div class="row">
                          <jc-can permission="message:retry">
                            <jc-button size="sm" variant="secondary" @click=${() => void this.retryNode(n.node_id)}>
                              ${s?.i18n.t("messages.retry") ?? "Retry Node"}
                            </jc-button>
                            <jc-button size="sm" variant="ghost" @click=${() => void this.resolveNode(n.node_id)}>
                              ${s?.i18n.t("messages.resolve") ?? "Mark Resolved"}
                            </jc-button>
                          </jc-can>
                        </div>
                      `
                    : nothing}
                </div>
                ${n.error_text ? html`<div><strong>Error:</strong> ${n.error_text}</div>` : nothing}
                ${metaEntries.length > 0
                  ? html`
                      ${mapSections.length > 0
                        ? html`<div class="kv-section-label">Metadata</div>`
                        : nothing}
                      ${this.renderKeyValueList(metaEntries, `Metadata for ${n.node_id}`)}
                    `
                  : nothing}
                ${mapSections.map(
                  (sec) => html`
                    <div class="kv-section-label">${sec.label}</div>
                    ${this.renderKeyValueList(sec.entries, `${sec.label} for ${n.node_id}`)}
                  `,
                )}
                ${!hasAnyFields && !n.error_text
                  ? html`<div class="notice">No metadata recorded.</div>`
                  : nothing}
              </div>
            `;
          })}
    `;
  }

  private renderRelatedMessages() {
    const s = this.services;
    if (this.relatedMessages.length === 0) return nothing;
    return html`
      <div>
        <h3>
          ${s?.i18n.t("messages.trace") ?? "Cross-Flow Trace"}
          ${this.relatedCorrelationId ? html`<code> (${this.relatedCorrelationId})</code>` : nothing}
        </h3>
        <jc-table
          caption="Correlated Cross-Flow Messages"
          .columns=${[
            { key: "flow_name", header: "Flow" },
            { key: "message_id", header: "Message ID" },
            { key: "status", header: "Status" },
          ]}
          .rows=${this.relatedMessages.map((rm) => ({
            flow_id: rm.flow_id,
            flow_name: rm.flow_name,
            message_id: rm.message_id,
            status: rm.status,
          }))}
          @jc-row-activate=${(e: CustomEvent<{ row: { flow_id: string } }>) =>
            void s?.router.navigate(`/flows/${encodeURIComponent(e.detail.row.flow_id)}/messages`)}
        ></jc-table>
      </div>
    `;
  }

  private renderContentPane(det: MessageDetail) {
    const s = this.services;
    const canReadContent = s?.session.can("message:read_content") ?? false;
    const allNodes = det.nodes ?? [];
    const scopedNodes = this.selectedNodeId
      ? allNodes.filter((n) => n.node_id === this.selectedNodeId)
      : allNodes;
    const nodesWithStages = scopedNodes
      .map((n) => ({
        node: n,
        stages: this.extractNodeStages(n.content as Record<string, unknown> | undefined),
      }))
      .filter((item) => item.stages.length > 0);

    return html`
      <div class="detail-header">
        <h3 class="pane-title">Content</h3>
        <div class="mode-group" role="group" aria-label="Content format">
          <button
            type="button"
            class="mode-btn"
            aria-pressed=${this.contentViewMode === "text"}
            @click=${() => (this.contentViewMode = "text")}
          >
            Text
          </button>
          <button
            type="button"
            class="mode-btn"
            aria-pressed=${this.contentViewMode === "tree"}
            @click=${() => (this.contentViewMode = "tree")}
          >
            Tree View
          </button>
        </div>
      </div>

      ${canReadContent
        ? html`
            <div class="row">
              <jc-input
                label="PHI Access Reason (audited)"
                placeholder="Ticket INC-1234"
                .value=${this.accessReason}
                @jc-input=${(e: CustomEvent<{ value: string }>) => (this.accessReason = e.detail.value)}
              ></jc-input>
              <jc-button
                size="sm"
                variant="secondary"
                @click=${() => void this.inspectMessage(det.envelope.message_id, true)}
              >
                ${this.contentLoaded ? "Reload Content" : (s?.i18n.t("messages.showContent") ?? "Load Payload Content")}
              </jc-button>
            </div>
          `
        : nothing}

      ${!canReadContent
        ? html`<div class="notice">You do not have permission (<code>message:read_content</code>) to view payload content.</div>`
        : this.contentError
          ? html`<div class="notice is-err">${this.contentError}</div>`
          : !this.contentLoaded
            ? html`<div class="notice">Click <strong>Load Payload Content</strong> to fetch message payloads.</div>`
            : nodesWithStages.length === 0
              ? html`<div class="notice">No payload content stored for this message.</div>`
              : nodesWithStages.map(
                  ({ node, stages }) => html`
                    <div class="node-card">
                      <div>
                        <strong>${node.node_id}</strong> (${node.node_kind})
                        ${this.renderStatusBadge(node.status)}
                      </div>
                      ${stages.map(
                        (st) => html`
                          <div class="stage-block">
                            <div class="stage-header">
                              <strong>Stage: ${st.stage}</strong>
                              <jc-badge tone="info">${st.dataType}</jc-badge>
                            </div>
                            ${this.contentViewMode === "tree"
                              ? this.renderStructuredTree(st.text, st.dataType)
                              : this.renderHighlightedCode(st.text, st.dataType)}
                          </div>
                        `,
                      )}
                    </div>
                  `,
                )}
    `;
  }

  render() {
    const s = this.services;
    const flows = s?.flows.items.get() ?? [];
    const det = this.selectedDetail;
    const visibleCols = getVisibleColumns(this.tablePrefs);
    const groupedRows = this.getGroupedRows();
    const navRows = this.buildVisibleNavRows(groupedRows);
    const pageStart = groupedRows.length > 0 ? this.pageIndex * this.tablePrefs.pageSize + 1 : 0;
    const pageEnd = pageStart > 0 ? pageStart + groupedRows.length - 1 : 0;
    const totalPages =
      this.totalMessages !== null && this.totalMessages > 0
        ? Math.ceil(this.totalMessages / this.tablePrefs.pageSize)
        : null;

    return html`
      <section class=${det ? "messages-panel has-detail" : "messages-panel"}>
        ${this.embedded
          ? nothing
          : html`<h1>${s?.i18n.t("messages.title") ?? "Live Message Browser"}</h1>`}
        <div class="row">
          ${this.embedded
            ? nothing
            : html`
                <jc-select
                  label="Flow"
                  .value=${this.selectedFlowId}
                  .options=${flows.map((f) => ({ value: f.id, label: f.name || f.id }))}
                  @jc-change=${(e: CustomEvent<{ value: string }>) => {
                    this.switchFlow(e.detail.value);
                  }}
                ></jc-select>
              `}
          <div class="time-field">
            <label class="field-label-row" for="msg-start-time">Start Time</label>
            <input
              id="msg-start-time"
              type="datetime-local"
              step="1"
              class="adv-input"
              aria-label="Start time"
              .value=${this.startTime}
              @input=${(e: Event) => {
                this.startTime = (e.target as HTMLInputElement).value;
              }}
            />
          </div>
          <div class="time-field">
            <label class="field-label-row" for="msg-end-time">End Time</label>
            <input
              id="msg-end-time"
              type="datetime-local"
              step="1"
              class="adv-input"
              aria-label="End time"
              .value=${this.endTime}
              ?disabled=${this.allDay}
              @input=${(e: Event) => {
                this.endTime = (e.target as HTMLInputElement).value;
              }}
            />
          </div>
          <label class="all-day-label">
            <input
              type="checkbox"
              .checked=${this.allDay}
              @change=${(e: Event) => {
                this.allDay = (e.target as HTMLInputElement).checked;
                if (this.allDay && this.startTime) {
                  const datePart = this.startTime.split("T")[0];
                  this.startTime = `${datePart}T00:00:00`;
                  this.endTime = `${datePart}T23:59:59`;
                }
              }}
            />
            <span>All day</span>
          </label>
          <jc-select
            label="Status"
            .value=${this.statusFilter}
            .options=${[
              { value: "", label: "All statuses" },
              { value: "SENT", label: "SENT" },
              { value: "QUEUED", label: "QUEUED" },
              { value: "ERROR", label: "ERROR" },
              { value: "FILTERED", label: "FILTERED" },
              { value: "TRANSFORMED", label: "TRANSFORMED" },
              { value: "RECEIVED", label: "RECEIVED" },
            ]}
            @jc-change=${(e: CustomEvent<{ value: string }>) => (this.statusFilter = e.detail.value)}
          ></jc-select>
          <jc-can permission="message:read_content">
            <div class="payload-field">
              <label class="field-label-row" for="msg-payload-contains">
                <span>${s?.i18n.t("messages.payloadContains") ?? "Payload contains"}</span>
                <span
                  class="slow-badge"
                  title="Decrypts and scans stored message payloads. Combine with Start/End Time or metadata filters for faster results."
                >
                  Slow
                </span>
              </label>
              <input
                id="msg-payload-contains"
                type="search"
                class="adv-input"
                aria-label=${s?.i18n.t("messages.payloadContains") ?? "Payload contains"}
                placeholder="PID|"
                .value=${this.payloadContains}
                @input=${(e: Event) => {
                  this.payloadContains = (e.target as HTMLInputElement).value;
                }}
                @keydown=${(e: KeyboardEvent) => {
                  if (e.key === "Enter") {
                    void this.loadMessages({ resetPage: true });
                  }
                }}
              />
            </div>
          </jc-can>
          <jc-button
            variant="primary"
            ?loading=${this.loading}
            @click=${() => void this.loadMessages({ resetPage: true })}
          >
            Search
          </jc-button>
          <jc-button
            class="adv-toggle-btn"
            variant=${this.advancedSearchOpen || this.activeAdvancedFilterCount() > 0 ? "secondary" : "ghost"}
            aria-expanded=${this.advancedSearchOpen ? "true" : "false"}
            @click=${() => {
              this.advancedSearchOpen = !this.advancedSearchOpen;
            }}
          >
            ${this.activeAdvancedFilterCount() > 0
              ? `Advanced Search (${this.activeAdvancedFilterCount()})`
              : "Advanced Search"}
          </jc-button>
          ${this.hasAnyFilter()
            ? html`
                <jc-button variant="ghost" @click=${() => this.clearAllFilters()}>
                  Clear
                </jc-button>
              `
            : nothing}
        </div>

        ${this.advancedSearchOpen ? this.renderAdvancedSearchPanel() : nothing}

        ${this.renderActiveFilterChips()}

        <div class="toolbar-between">
          <div class="row">
            ${this.loading
              ? html`<span class="search-duration" role="status">Searching…</span>`
              : this.lastSearchDurationMs !== null
                ? html`
                    <span class="search-duration" role="status">
                      Search took ${formatDurationMs(this.lastSearchDurationMs)}
                    </span>
                  `
                : nothing}
            ${this.searchStats
              ? html`
                  <jc-badge tone="info">
                    Live: ${this.searchStats.live_rows} | Archive files: ${this.searchStats.files_opened}/${this.searchStats.files_considered} opened
                  </jc-badge>
                `
              : nothing}
            <jc-button
              class="live-stream-btn"
              size="sm"
              variant=${this.liveStream ? "secondary" : "ghost"}
              title=${this.liveStream
                ? "Automatically adding new messages as they arrive (click to pause)"
                : "Live message updates are paused (click to resume)"}
              @click=${() => {
                this.liveStream = !this.liveStream;
                if (this.liveStream && this.pendingLiveCount > 0 && this.pageIndex === 0) {
                  this.pendingLiveCount = 0;
                  void this.loadMessages({ resetPage: true });
                }
              }}
            >
              ${!this.liveStream
                ? "Auto-update: Paused"
                : s?.events.state.get() === "connected"
                  ? "Auto-update: On"
                  : "Auto-update: Reconnecting…"}
            </jc-button>
            ${this.pendingLiveCount > 0
              ? html`
                  <jc-button
                    class="pending-live-btn"
                    size="sm"
                    variant="primary"
                    @click=${() => {
                      this.liveStream = true;
                      this.pendingLiveCount = 0;
                      void this.loadMessages({ resetPage: true });
                    }}
                  >
                    +${this.pendingLiveCount} new
                  </jc-button>
                `
              : nothing}
          </div>
          <jc-button
            size="sm"
            variant=${this.columnsPanelOpen ? "primary" : "secondary"}
            @click=${() => {
              this.columnsPanelOpen = !this.columnsPanelOpen;
            }}
          >
            <jc-icon name="settings" .size=${14}></jc-icon>
            <span>Columns (${visibleCols.length})</span>
          </jc-button>
        </div>

        ${this.columnsPanelOpen ? this.renderColumnsPanel() : nothing}

        <div class="sr-only" role="status">${this.sortAnnouncement}</div>

        <div class="table-wrap" role="region" aria-labelledby="msg-table-caption" tabindex="0">
          <table class="msg-table">
            <caption id="msg-table-caption" class="sr-only">Messages</caption>
            <colgroup>
              <col class="col-expand" />
              ${visibleCols.map((col) => html`<col data-col-id=${col.id} />`)}
            </colgroup>
            <thead>
              <tr>
                <th scope="col" class="th-expand" aria-label="Expand connectors"></th>
                ${visibleCols.map((col) => {
                  const isSorted = this.tablePrefs.sortKey === col.id;
                  const ariaSort = isSorted
                    ? this.tablePrefs.sortDir === "asc"
                      ? "ascending"
                      : "descending"
                    : nothing;
                  const glyph = isSorted
                    ? this.tablePrefs.sortDir === "asc"
                      ? "▲"
                      : "▼"
                    : "↕";
                  const isDropTarget = this.dropColId === col.id && this.dragColId !== col.id;
                  return html`
                    <th
                      scope="col"
                      draggable="true"
                      data-col-id=${col.id}
                      class=${this.dragColId === col.id ? "is-dragging" : ""}
                      data-drop=${isDropTarget ? this.dropSide : nothing}
                      aria-sort=${ariaSort}
                      @dragstart=${(e: DragEvent) => this.onHeaderDragStart(e, col.id)}
                      @dragover=${(e: DragEvent) => this.onHeaderDragOver(e, col.id)}
                      @drop=${(e: DragEvent) => this.onHeaderDrop(e, col.id)}
                      @dragend=${() => this.onHeaderDragEnd()}
                    >
                      <div class="th-inner">
                        <button
                          type="button"
                          class="sort-btn"
                          aria-description="Sortable"
                          @click=${() => this.toggleSort(col)}
                        >
                          <span class="sort-label">${col.label}</span>
                          <span class="sort-ind" aria-hidden="true">${glyph}</span>
                        </button>
                        <div
                          class="col-resizer"
                          role="separator"
                          aria-orientation="vertical"
                          aria-label="Resize ${col.label} column"
                          aria-valuemin=${MIN_COL_WIDTH}
                          aria-valuemax=${MAX_COL_WIDTH}
                          aria-valuenow=${this.tablePrefs.widths[col.id] ?? col.defaultWidth}
                          tabindex="0"
                          @pointerdown=${(e: PointerEvent) => this.onResizerPointerDown(e, col)}
                          @pointermove=${(e: PointerEvent) => this.onResizerPointerMove(e)}
                          @pointerup=${(e: PointerEvent) => this.onResizerPointerUp(e)}
                          @pointercancel=${(e: PointerEvent) => this.onResizerPointerUp(e)}
                          @keydown=${(e: KeyboardEvent) => this.onResizerKeyDown(e, col)}
                        ></div>
                      </div>
                    </th>
                  `;
                })}
              </tr>
            </thead>
            <tbody>
              ${groupedRows.length === 0
                ? html`
                    <tr>
                      <td class="empty-cell" colspan=${visibleCols.length + 1}>
                        ${this.loading ? "Loading messages..." : "No messages found."}
                      </td>
                    </tr>
                  `
                : groupedRows.map((row) => {
                    const isExpanded = this.expandedMessageIds.has(row.messageId);
                    const isParentSelected =
                      this.selectedMessageId === row.messageId && this.selectedNodeId === null;
                    const parentNav: VisibleNavRow = {
                      rowKey: `m:${row.messageId}`,
                      messageId: row.messageId,
                      nodeId: null,
                      isSubRow: false,
                    };
                    const subRows = isExpanded ? this.getSubRowsForMessage(row) : [];
                    return html`
                      <tr
                        class="parent-row ${isParentSelected ? "is-selected" : ""}"
                        data-row-key=${parentNav.rowKey}
                        tabindex="0"
                        @click=${() => void this.selectRow(row.messageId, null)}
                        @keydown=${(e: KeyboardEvent) => this.onTableRowKeyDown(e, parentNav, navRows)}
                      >
                        <td class="td-expand">
                          <button
                            type="button"
                            class="expand-btn"
                            aria-expanded=${isExpanded ? "true" : "false"}
                            aria-label=${isExpanded
                              ? `Collapse connectors for message ${row.messageId}`
                              : `Expand connectors for message ${row.messageId}`}
                            @click=${(e: Event) => this.toggleExpandMessage(row.messageId, e)}
                          >
                            ${isExpanded ? "−" : "+"}
                          </button>
                        </td>
                        ${visibleCols.map(
                          (col) => html`<td>${this.renderCellValue(col, row, isExpanded)}</td>`,
                        )}
                      </tr>
                      ${isExpanded
                        ? subRows.map((sr) => {
                            const subNav: VisibleNavRow = {
                              rowKey: `m:${row.messageId}:n:${sr.nodeId}`,
                              messageId: row.messageId,
                              nodeId: sr.nodeId,
                              isSubRow: true,
                            };
                            const isSubSelected =
                              this.selectedMessageId === row.messageId &&
                              this.selectedNodeId === sr.nodeId;
                            return html`
                              <tr
                                class="sub-row ${isSubSelected ? "is-node-selected" : ""}"
                                data-row-key=${subNav.rowKey}
                                tabindex="0"
                                @click=${() => void this.selectRow(row.messageId, sr.nodeId)}
                                @keydown=${(e: KeyboardEvent) =>
                                  this.onTableRowKeyDown(e, subNav, navRows)}
                              >
                                <td class="td-expand"></td>
                                ${visibleCols.map(
                                  (col) => html`<td>${this.renderSubRowCellValue(col, sr, row)}</td>`,
                                )}
                              </tr>
                            `;
                          })
                        : nothing}
                    `;
                  })}
            </tbody>
          </table>
        </div>

        <div class="pager">
          <div class="row">
            <span>
              ${groupedRows.length > 0
                ? this.totalMessages !== null
                  ? `Showing ${pageStart}–${pageEnd} of ${this.totalMessages} messages`
                  : `Showing ${pageStart}–${pageEnd} messages`
                : "0 messages"}
            </span>
            <jc-button
              class="count-btn"
              size="sm"
              variant="secondary"
              ?loading=${this.counting}
              title="Calculate exact total matching messages for current filters"
              @click=${() => void this.runCount()}
            >
              Count
            </jc-button>
            ${this.countDurationMs !== null
              ? html`<span class="adv-hint">(${formatDurationMs(this.countDurationMs)})</span>`
              : nothing}
          </div>
          <div class="pager-controls">
            <label>
              Rows/page
              <select
                class="page-size-sel"
                aria-label="Rows per page"
                .value=${String(this.tablePrefs.pageSize)}
                @change=${(e: Event) => {
                  this.changePageSize(Number((e.target as HTMLSelectElement).value));
                }}
              >
                ${PAGE_SIZE_OPTIONS.map(
                  (sz) => html`<option value=${String(sz)}>${sz}</option>`,
                )}
              </select>
            </label>
            <jc-button
              size="sm"
              variant="secondary"
              ?disabled=${this.pageIndex === 0 || this.loading}
              @click=${() => this.goToPage("first")}
            >
              First
            </jc-button>
            <jc-button
              size="sm"
              variant="secondary"
              ?disabled=${this.pageIndex === 0 || this.loading}
              @click=${() => this.goToPage("prev")}
            >
              Prev
            </jc-button>
            <span class="page-info">
              ${totalPages !== null
                ? `Page ${this.pageIndex + 1} of ${totalPages}`
                : `Page ${this.pageIndex + 1}`}
            </span>
            <jc-button
              size="sm"
              variant="secondary"
              ?disabled=${!this.nextCursor || this.loading}
              @click=${() => this.goToPage("next")}
            >
              Next
            </jc-button>
          </div>
        </div>
      </section>

      ${det
        ? html`
            <section class="detail-panel">
              <div class="detail-header">
                <h2>
                  Message #${det.envelope.message_id}
                  ${this.renderStatusBadge(det.envelope.status)}
                  ${det.envelope.message_type
                    ? html`<jc-badge tone="neutral">${det.envelope.message_type}</jc-badge>`
                    : nothing}
                  ${this.selectedNodeId
                    ? html`
                        <jc-badge tone="info">Connector: ${this.selectedNodeId}</jc-badge>
                        <jc-button
                          size="sm"
                          variant="ghost"
                          @click=${() => {
                            this.selectedNodeId = null;
                          }}
                        >
                          Show all
                        </jc-button>
                      `
                    : nothing}
                </h2>
                <div class="row">
                  <jc-can permission="message:reprocess">
                    <jc-button size="sm" variant="secondary" @click=${() => this.openConfirmDialog("reprocess")}>
                      ${s?.i18n.t("messages.reprocess") ?? "Reprocess"}
                    </jc-button>
                  </jc-can>
                  <jc-can permission="message:erase">
                    <jc-button size="sm" variant="danger" @click=${() => this.openConfirmDialog("erase")}>
                      ${s?.i18n.t("messages.tombstone") ?? "Erase (Tombstone)"}
                    </jc-button>
                  </jc-can>
                </div>
              </div>

              ${this.renderEnvelopeSummary(det)}

              <div class="detail-split">
                <div class="detail-pane" role="region" aria-label="Message content">
                  ${this.renderContentPane(det)}
                </div>
                <div class="detail-pane" role="region" aria-label="Message metadata">
                  ${this.renderMetadataPane(det)}
                </div>
              </div>

              ${this.renderRelatedMessages()}
            </section>

            <jc-dialog
              data-dialog="reprocess-confirm"
              heading="Confirm Reprocess"
              .open=${this.confirmDialogKind === "reprocess"}
              @jc-close=${() => {
                if (!this.confirmActionBusy && this.confirmDialogKind === "reprocess") {
                  this.confirmDialogKind = "";
                }
              }}
            >
              <div class="confirm-body">
                <p class="confirm-desc">
                  Reprocess <strong>Message #${det.envelope.message_id}</strong>${det.envelope.message_type
                    ? html` (<code>${det.envelope.message_type}</code>)`
                    : nothing}
                  from its stored RAW payload through the current deployed flow DAG as a new message ID?
                </p>
                <jc-input
                  label="Reprocess reason"
                  placeholder="e.g. Downstream recovered / Ticket INC-1234"
                  autofocus
                  .value=${this.reprocessReason}
                  @jc-input=${(e: CustomEvent<{ value: string }>) => (this.reprocessReason = e.detail.value)}
                ></jc-input>
              </div>
              <div slot="footer" class="row">
                <jc-button
                  variant="ghost"
                  ?disabled=${this.confirmActionBusy}
                  @click=${() => this.closeConfirmDialog()}
                >
                  Cancel
                </jc-button>
                <jc-button
                  variant="primary"
                  ?disabled=${this.confirmActionBusy}
                  @click=${() => void this.reprocessSelected()}
                >
                  ${this.confirmActionBusy ? "Reprocessing…" : "Confirm Reprocess"}
                </jc-button>
              </div>
            </jc-dialog>

            <jc-dialog
              data-dialog="erase-confirm"
              heading="Confirm Erasure (Tombstone)"
              .open=${this.confirmDialogKind === "erase"}
              @jc-close=${() => {
                if (!this.confirmActionBusy && this.confirmDialogKind === "erase") {
                  this.confirmDialogKind = "";
                }
              }}
            >
              <div class="confirm-body">
                <p class="confirm-desc">
                  Are you sure you want to erase <strong>Message #${det.envelope.message_id}</strong>${det.envelope.message_type
                    ? html` (<code>${det.envelope.message_type}</code>)`
                    : nothing}?
                </p>
                <p class="confirm-warn">
                  This immediately hides the message from searches and permanently purges it from Parquet archives on the next compaction.
                </p>
                <jc-input
                  label=${s?.i18n.t("messages.tombstoneReason") ?? "Erasure reason"}
                  placeholder="GDPR / erasure"
                  .value=${this.tombstoneReason}
                  @jc-input=${(e: CustomEvent<{ value: string }>) => (this.tombstoneReason = e.detail.value)}
                ></jc-input>
              </div>
              <div slot="footer" class="row">
                <jc-button
                  variant="ghost"
                  autofocus
                  ?disabled=${this.confirmActionBusy}
                  @click=${() => this.closeConfirmDialog()}
                >
                  Cancel
                </jc-button>
                <jc-button
                  variant="danger"
                  ?disabled=${this.confirmActionBusy}
                  @click=${() => void this.tombstoneSelected()}
                >
                  ${this.confirmActionBusy ? "Erasing…" : "Confirm Erase"}
                </jc-button>
              </div>
            </jc-dialog>
          `
        : nothing}
    `;
  }
}

if (!customElements.get("jc-messages-view")) {
  customElements.define("jc-messages-view", JcMessagesView);
}
