// SPDX-License-Identifier: MPL-2.0

import { consume } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import {
  appServicesContext,
  type AppServices,
  type BreakpointTarget,
  type DebugCommand,
  type DebugEvalResponse,
  type DebugSessionView,
  type LibraryTestResult,
  type LibraryVersionRecord,
} from "../../../packages/core/src/index.js";
import "../components/jc-code-editor.js";
import {
  computeSideBySideDiff,
  foldUnchangedRows,
  type DiffSpan,
} from "./diff-helper.js";
import {
  buildSimulateHarness,
  extractExportedFunctions,
  groupLibraries,
  normalizeLibraryLanguage,
  starterLibraryCode,
  starterLibraryTests,
  suggestNextVersion,
  validateLibraryName,
  type LibraryGroup,
  type LibraryLanguage,
} from "./library-helper.js";

type EditorTab = "code" | "tests" | "simulate" | "versions";
type DiffField = "code" | "test_code";

interface PendingConfirm {
  heading: string;
  message: string;
  confirmLabel: string;
  variant: "danger" | "primary";
  action: () => Promise<void> | void;
}

function formatTs(ns: number): string {
  if (!ns) return "built-in";
  try {
    return new Date(ns / 1_000_000).toLocaleString();
  } catch {
    return "-";
  }
}

function formatDebugValue(val: unknown): string {
  if (val === undefined) return "nil";
  if (typeof val === "string") return val;
  try {
    return JSON.stringify(val);
  } catch {
    return String(val);
  }
}

export class JcLibrariesView extends SignalWatcher(LitElement) {
  @consume({ context: appServicesContext, subscribe: true })
  accessor services!: AppServices;

  static properties = {
    versions: { state: true },
    loading: { state: true },
    searchQuery: { state: true },
    builtInExpanded: { state: true },
    selectedName: { state: true },
    selectedVersion: { state: true },
    draftCode: { state: true },
    draftTests: { state: true },
    draftDoc: { state: true },
    draftLanguage: { state: true },
    savedSnapshot: { state: true },
    activeTab: { state: true },
    busy: { state: true },
    errorMsg: { state: true },
    testResult: { state: true },
    // New Library dialog
    newLibOpen: { state: true },
    newLibName: { state: true },
    newLibVersion: { state: true },
    newLibLanguage: { state: true },
    newLibDoc: { state: true },
    newLibError: { state: true },
    // New Version dialog
    newVerOpen: { state: true },
    newVerValue: { state: true },
    newVerDoc: { state: true },
    newVerError: { state: true },
    // Confirmation dialog
    confirmState: { state: true },
    // Diff state
    diffLeftVersion: { state: true },
    diffField: { state: true },
    diffChangesOnly: { state: true },
    diffActiveHunk: { state: true },
    // Simulate & Debug state
    selectedFnName: { state: true },
    harnessCode: { state: true },
    libBreakpoints: { state: true },
    harnessBreakpoints: { state: true },
    debugSession: { state: true },
    debugBusy: { state: true },
    watchExpr: { state: true },
    watchResult: { state: true },
    watchHistory: { state: true },
  };

  declare versions: LibraryVersionRecord[];
  declare loading: boolean;
  declare searchQuery: string;
  declare builtInExpanded: boolean;
  declare selectedName: string;
  declare selectedVersion: string;
  declare draftCode: string;
  declare draftTests: string;
  declare draftDoc: string;
  declare draftLanguage: LibraryLanguage;
  declare savedSnapshot: string;
  declare activeTab: EditorTab;
  declare busy: boolean;
  declare errorMsg: string;
  declare testResult: LibraryTestResult | null;

  declare newLibOpen: boolean;
  declare newLibName: string;
  declare newLibVersion: string;
  declare newLibLanguage: LibraryLanguage;
  declare newLibDoc: string;
  declare newLibError: string;

  declare newVerOpen: boolean;
  declare newVerValue: string;
  declare newVerDoc: string;
  declare newVerError: string;

  declare confirmState: PendingConfirm | null;

  declare diffLeftVersion: string;
  declare diffField: DiffField;
  declare diffChangesOnly: boolean;
  declare diffActiveHunk: number;

  declare selectedFnName: string;
  declare harnessCode: string;
  declare libBreakpoints: number[];
  declare harnessBreakpoints: number[];
  declare debugSession: DebugSessionView | null;
  declare debugBusy: boolean;
  declare watchExpr: string;
  declare watchResult: DebugEvalResponse | null;
  declare watchHistory: Array<{ expr: string; res: DebugEvalResponse }>;

  private unsubscribeDebugSSE: Array<() => void> = [];
  private pollTimer: ReturnType<typeof setInterval> | null = null;

  static styles = css`
    :host {
      display: flex;
      flex-direction: column;
      gap: var(--jc-space-4, 16px);
      flex: 1 1 auto;
      min-block-size: 0;
    }
    h1 {
      margin: 0;
      flex-shrink: 0;
    }
    .panel {
      flex: 1 1 auto;
      min-block-size: 0;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      display: grid;
      grid-template-columns: 270px minmax(0, 1fr);
      overflow: hidden;
    }
    @media (max-width: 860px) {
      .panel {
        grid-template-columns: minmax(0, 1fr);
        grid-template-rows: 220px minmax(0, 1fr);
      }
    }
    .sidebar {
      display: flex;
      flex-direction: column;
      min-block-size: 0;
      border-inline-end: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
    }
    @media (max-width: 860px) {
      .sidebar {
        border-inline-end: none;
        border-block-end: 1px solid var(--jc-border);
      }
    }
    .sidebar-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 10px 12px 6px;
      flex-shrink: 0;
    }
    .sidebar-title {
      font-size: 13px;
      font-weight: 700;
      color: var(--jc-text);
    }
    .sidebar-search {
      padding: 0 12px 8px;
      flex-shrink: 0;
    }
    .sidebar-list {
      flex: 1 1 auto;
      min-block-size: 0;
      overflow-y: auto;
      padding: 0 8px 10px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .lib-item {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
      align-items: center;
      gap: 6px;
      padding: 7px 8px;
      border: 1px solid transparent;
      border-radius: var(--jc-radius-sm, 5px);
      background: transparent;
      color: var(--jc-text);
      text-align: left;
      cursor: pointer;
    }
    .lib-item:hover {
      background: color-mix(in srgb, var(--jc-accent) 7%, var(--jc-surface));
    }
    .lib-item.selected {
      background: var(--jc-surface);
      border-color: var(--jc-accent);
      box-shadow: inset 3px 0 0 var(--jc-accent);
    }
    .lib-item-main {
      min-inline-size: 0;
      display: grid;
      gap: 2px;
      cursor: pointer;
      background: transparent;
      border: 0;
      padding: 0;
      font: inherit;
      color: inherit;
      text-align: left;
    }
    .lib-item-name {
      font-size: 13px;
      font-weight: 600;
      font-family: var(--jc-font-mono);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .lib-item-meta {
      display: flex;
      align-items: center;
      gap: 6px;
      font-size: 11px;
      color: var(--jc-text-muted);
    }
    .lib-del-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      inline-size: 26px;
      block-size: 26px;
      padding: 0;
      border: 0;
      border-radius: 4px;
      background: transparent;
      color: var(--jc-text-muted);
      cursor: pointer;
    }
    .lib-del-btn:hover {
      color: var(--jc-danger, #b91c1c);
      background: color-mix(in srgb, var(--jc-danger, #b91c1c) 12%, transparent);
    }
    .sidebar-empty {
      padding: 16px 10px;
      font-size: 12px;
      color: var(--jc-text-muted);
      text-align: center;
      display: grid;
      gap: 6px;
    }
    .section-toggle {
      display: flex;
      align-items: center;
      gap: 6px;
      width: 100%;
      margin-top: 8px;
      padding: 6px 8px;
      border: 0;
      border-top: 1px solid var(--jc-border);
      background: transparent;
      color: var(--jc-text-muted);
      font: inherit;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      cursor: pointer;
      text-align: left;
    }
    .section-toggle:hover {
      color: var(--jc-text);
    }
    .workspace {
      display: flex;
      flex-direction: column;
      min-block-size: 0;
      min-inline-size: 0;
      padding: 12px 16px;
      gap: 10px;
      overflow: hidden;
    }
    .workspace-empty {
      flex: 1 1 auto;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      gap: 10px;
      text-align: center;
      color: var(--jc-text-muted);
      padding: 24px;
    }
    .ws-head {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 12px;
    }
    .ws-identity {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      min-inline-size: 0;
    }
    .ws-name {
      font-size: 16px;
      font-weight: 700;
      font-family: var(--jc-font-mono);
    }
    .ws-actions {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
    }
    .compact-select {
      font: inherit;
      font-size: 12px;
      color: var(--jc-text);
      background: var(--jc-surface);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      padding: 4px 8px;
      min-inline-size: 86px;
    }
    .compact-select:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 1px;
    }
    .alert-err {
      flex-shrink: 0;
      padding: 6px 10px;
      border-radius: var(--jc-radius-sm, 4px);
      border: 1px solid color-mix(in srgb, var(--jc-danger, #b91c1c) 40%, var(--jc-border));
      background: color-mix(in srgb, var(--jc-danger, #b91c1c) 10%, var(--jc-surface));
      color: var(--jc-danger, #b91c1c);
      font-size: 12px;
    }
    .alert-ok {
      flex-shrink: 0;
      padding: 6px 10px;
      border-radius: var(--jc-radius-sm, 4px);
      border: 1px solid color-mix(in srgb, #15803d 40%, var(--jc-border));
      background: color-mix(in srgb, #16a34a 10%, var(--jc-surface));
      color: #15803d;
      font-size: 12px;
    }
    .pub-notice {
      flex-shrink: 0;
      font-size: 12px;
      color: var(--jc-text-muted);
      background: var(--jc-surface-2);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      padding: 5px 10px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
    }
    jc-tabs {
      flex: 1 1 auto;
      min-block-size: 0;
    }
    .tab-fill {
      flex: 1 1 auto;
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .tab-toolbar {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }
    .muted {
      font-size: 12px;
      color: var(--jc-text-muted);
    }
    .mono {
      font-family: var(--jc-font-mono);
    }
    .btn-icon {
      margin-inline-end: 4px;
    }
    /* Simulate & Debug */
    .sim-split {
      flex: 1 1 auto;
      min-block-size: 0;
      display: grid;
      grid-template-columns: minmax(0, 1.35fr) minmax(260px, 0.9fr);
      gap: 10px;
      overflow: hidden;
    }
    @media (max-width: 1020px) {
      .sim-split {
        grid-template-columns: minmax(0, 1fr);
        grid-template-rows: minmax(0, 1fr) 260px;
      }
    }
    .sim-editors {
      min-block-size: 0;
      display: grid;
      grid-template-rows: minmax(150px, 34%) minmax(200px, 1fr);
      gap: 8px;
      overflow: hidden;
    }
    .sim-editor-box {
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    .sim-inspector {
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      gap: 8px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      padding: 10px;
      overflow-y: auto;
    }
    .insp-card {
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 5px);
      background: var(--jc-surface);
      padding: 8px 10px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .insp-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--jc-text-muted);
    }
    .insp-pre {
      margin: 0;
      padding: 6px 8px;
      border-radius: 4px;
      background: var(--jc-surface-2);
      font-family: var(--jc-font-mono);
      font-size: 12px;
      white-space: pre-wrap;
      word-break: break-word;
      max-block-size: 180px;
      overflow: auto;
    }
    .dbg-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 12px;
      font-family: var(--jc-font-mono);
    }
    .dbg-table th,
    .dbg-table td {
      text-align: left;
      padding: 4px 6px;
      border-bottom: 1px solid var(--jc-border);
      vertical-align: top;
      word-break: break-word;
    }
    .dbg-table th {
      font-family: inherit;
      font-size: 11px;
      color: var(--jc-text-muted);
      font-weight: 600;
    }
    .stack-list {
      display: flex;
      flex-direction: column;
      gap: 3px;
      font-size: 12px;
      font-family: var(--jc-font-mono);
    }
    .stack-row {
      display: flex;
      justify-content: space-between;
      gap: 6px;
      padding: 3px 6px;
      border-radius: 4px;
      background: var(--jc-surface-2);
    }
    .watch-form {
      display: grid;
      grid-template-columns: minmax(0, 1fr) auto;
      gap: 6px;
      align-items: center;
    }
    .debug-step-controls {
      display: inline-flex;
      align-items: center;
      gap: 2px;
      padding: 2px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 5px);
      background: var(--jc-surface);
    }
    .debug-icon-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      inline-size: 28px;
      block-size: 28px;
      padding: 0;
      border: 0;
      border-radius: 4px;
      background: transparent;
      color: var(--jc-accent);
      cursor: pointer;
    }
    .debug-icon-btn:hover:not(:disabled) {
      background: var(--jc-surface-2);
    }
    .debug-icon-btn:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 1px;
    }
    .debug-icon-btn:disabled {
      opacity: 0.4;
      cursor: not-allowed;
    }
    .debug-icon-btn.stop {
      color: var(--jc-danger, #b91c1c);
    }
    .debug-icon-btn.stop:hover:not(:disabled) {
      background: color-mix(in srgb, var(--jc-danger, #b91c1c) 12%, transparent);
    }
    .debug-step-sep {
      inline-size: 1px;
      block-size: 18px;
      background: var(--jc-border);
      margin-inline: 2px;
    }
    /* Versions & Side-by-Side Diff */
    .versions-layout {
      flex: 1 1 auto;
      min-block-size: 0;
      display: grid;
      grid-template-columns: 270px minmax(0, 1fr);
      gap: 10px;
      overflow: hidden;
    }
    @media (max-width: 980px) {
      .versions-layout {
        grid-template-columns: minmax(0, 1fr);
        grid-template-rows: 170px minmax(0, 1fr);
      }
    }
    .ver-list {
      min-block-size: 0;
      overflow-y: auto;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      padding: 6px;
      display: flex;
      flex-direction: column;
      gap: 5px;
    }
    .ver-card {
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 5px);
      background: var(--jc-surface);
      padding: 8px;
      display: grid;
      gap: 5px;
      cursor: pointer;
    }
    .ver-card.active {
      border-color: var(--jc-accent);
      box-shadow: inset 3px 0 0 var(--jc-accent);
    }
    .ver-card-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
    }
    .ver-actions {
      display: flex;
      flex-wrap: wrap;
      gap: 4px;
    }
    .edge-seg {
      display: inline-flex;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      overflow: hidden;
    }
    .edge-seg-btn {
      font: inherit;
      font-size: 12px;
      padding: 3px 8px;
      border: 0;
      background: var(--jc-surface);
      color: var(--jc-text-muted);
      cursor: pointer;
    }
    .edge-seg-btn + .edge-seg-btn {
      border-inline-start: 1px solid var(--jc-border);
    }
    .edge-seg-btn.active {
      background: var(--jc-accent);
      color: #fff;
      font-weight: 600;
    }
    .diff-viewer {
      flex: 1 1 auto;
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      overflow: hidden;
    }
    .diff-toolbar {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 12px;
      padding: 6px 10px;
      border-block-end: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
    }
    .diff-toolbar-left,
    .diff-toolbar-right {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }
    .diff-toolbar-title {
      font-size: 0.85rem;
      font-weight: 700;
    }
    .diff-stat-add {
      font-family: var(--jc-font-mono);
      font-size: 0.74rem;
      font-weight: 700;
      padding: 2px 6px;
      border-radius: 999px;
      color: color-mix(in srgb, #15803d 92%, var(--jc-text));
      background: color-mix(in srgb, #16a34a 16%, transparent);
    }
    .diff-stat-del {
      font-family: var(--jc-font-mono);
      font-size: 0.74rem;
      font-weight: 700;
      padding: 2px 6px;
      border-radius: 999px;
      color: color-mix(in srgb, #b91c1c 92%, var(--jc-text));
      background: color-mix(in srgb, #dc2626 16%, transparent);
    }
    .diff-hunk-counter {
      font-family: var(--jc-font-mono);
      font-size: 0.74rem;
      color: var(--jc-text-muted);
    }
    .diff-col-heads {
      flex-shrink: 0;
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
      border-block-end: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
    }
    .diff-col-head {
      padding: 5px 10px;
      font-size: 0.76rem;
      font-weight: 700;
      color: var(--jc-text-muted);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .diff-col-head + .diff-col-head {
      border-inline-start: 1px solid var(--jc-border);
    }
    .diff-scroll {
      flex: 1 1 auto;
      min-block-size: 0;
      overflow: auto;
      font-family: var(--jc-font-mono);
      font-size: var(--jc-text-xs, 12px);
      line-height: 1.5;
    }
    .diff-row {
      display: grid;
      grid-template-columns: 48px minmax(0, 1fr) 48px minmax(0, 1fr);
      min-inline-size: max(100%, 680px);
    }
    .diff-gutter {
      padding: 0 6px;
      text-align: end;
      color: var(--jc-text-muted);
      background: var(--jc-surface-2);
      border-inline-end: 1px solid color-mix(in srgb, var(--jc-border) 75%, transparent);
      -webkit-user-select: none;
      user-select: none;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }
    .diff-gutter.right {
      border-inline-start: 1px solid var(--jc-border);
    }
    .diff-cell {
      padding: 0 8px;
      white-space: pre;
      overflow-wrap: normal;
      overflow: hidden;
      text-overflow: clip;
    }
    .diff-cell-empty {
      background: repeating-linear-gradient(
        -45deg,
        transparent,
        transparent 5px,
        color-mix(in srgb, var(--jc-border) 28%, transparent) 5px,
        color-mix(in srgb, var(--jc-border) 28%, transparent) 10px
      );
    }
    .diff-gutter-del {
      background: color-mix(in srgb, #dc2626 18%, var(--jc-surface-2));
      color: color-mix(in srgb, #b91c1c 92%, var(--jc-text));
    }
    .diff-cell-del {
      background: color-mix(in srgb, #dc2626 11%, var(--jc-surface));
    }
    .diff-mark-del {
      background: color-mix(in srgb, #dc2626 28%, transparent);
      border-radius: 2px;
    }
    .diff-gutter-add {
      background: color-mix(in srgb, #16a34a 18%, var(--jc-surface-2));
      color: color-mix(in srgb, #15803d 92%, var(--jc-text));
    }
    .diff-cell-add {
      background: color-mix(in srgb, #16a34a 11%, var(--jc-surface));
    }
    .diff-mark-add {
      background: color-mix(in srgb, #16a34a 28%, transparent);
      border-radius: 2px;
    }
    .diff-row.hunk-active {
      box-shadow: inset 0 1px 0 var(--jc-accent);
    }
    .diff-hunk-sep {
      padding: 4px 12px;
      text-align: center;
      font-size: 0.72rem;
      color: var(--jc-text-muted);
      background: color-mix(in srgb, var(--jc-accent) 6%, var(--jc-surface-2));
      border-block: 1px solid color-mix(in srgb, var(--jc-border) 70%, transparent);
    }
    .dlg-form {
      display: grid;
      gap: 12px;
    }
  `;

  constructor() {
    super();
    this.versions = [];
    this.loading = false;
    this.searchQuery = "";
    this.builtInExpanded = false;
    this.selectedName = "";
    this.selectedVersion = "";
    this.draftCode = "";
    this.draftTests = "";
    this.draftDoc = "";
    this.draftLanguage = "lua";
    this.savedSnapshot = "";
    this.activeTab = "code";
    this.busy = false;
    this.errorMsg = "";
    this.testResult = null;

    this.newLibOpen = false;
    this.newLibName = "";
    this.newLibVersion = "1.0.0";
    this.newLibLanguage = "lua";
    this.newLibDoc = "";
    this.newLibError = "";

    this.newVerOpen = false;
    this.newVerValue = "";
    this.newVerDoc = "";
    this.newVerError = "";

    this.confirmState = null;

    this.diffLeftVersion = "";
    this.diffField = "code";
    this.diffChangesOnly = false;
    this.diffActiveHunk = 0;

    this.selectedFnName = "";
    this.harnessCode = "";
    this.libBreakpoints = [];
    this.harnessBreakpoints = [];
    this.debugSession = null;
    this.debugBusy = false;
    this.watchExpr = "";
    this.watchResult = null;
    this.watchHistory = [];
  }

  connectedCallback() {
    super.connectedCallback();
    const s = this.services;
    if (s?.events) {
      for (const evType of ["debug.paused", "debug.resumed", "debug.completed", "debug.error", "debug.stopped"]) {
        this.unsubscribeDebugSSE.push(
          s.events.subscribe(evType, (payload: unknown) => {
            const view = payload as DebugSessionView | null;
            if (view && this.debugSession && view.id === this.debugSession.id) {
              this.applyDebugSession(view);
            }
          }),
        );
      }
    }
    void this.refresh();
  }

  disconnectedCallback() {
    super.disconnectedCallback();
    for (const unsub of this.unsubscribeDebugSSE) {
      unsub();
    }
    this.unsubscribeDebugSSE = [];
    this.stopPolling();
    if (this.debugSession && (this.debugSession.state === "running" || this.debugSession.state === "paused")) {
      void this.services?.api.stopDebugSession(this.debugSession.id).catch(() => {});
    }
  }

  private get groups() {
    return groupLibraries(this.versions);
  }

  private get currentGroup(): LibraryGroup | undefined {
    const { custom, builtIn } = this.groups;
    return custom.find((g) => g.name === this.selectedName) ?? builtIn.find((g) => g.name === this.selectedName);
  }

  private get currentRecord(): LibraryVersionRecord | undefined {
    const g = this.currentGroup;
    if (!g) return undefined;
    return g.versions.find((v) => v.version === this.selectedVersion) ?? g.latest;
  }

  private get isEditable(): boolean {
    const rec = this.currentRecord;
    return Boolean(rec && !rec.read_only && !rec.published);
  }

  private get isDirty(): boolean {
    if (!this.currentRecord || !this.isEditable) return false;
    return this.snapshotDraft() !== this.savedSnapshot;
  }

  private snapshotDraft(): string {
    return JSON.stringify({
      code: this.draftCode,
      tests: this.draftTests,
      doc: this.draftDoc,
      language: this.draftLanguage,
    });
  }

  private toast(msg: string, tone: "info" | "ok" | "warn" | "err" = "info") {
    this.services?.toasts.push(msg, tone);
  }

  private stopPolling() {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
  }

  private applyDebugSession(view: DebugSessionView) {
    this.debugSession = view;
    if (view.state === "running") {
      if (!this.pollTimer) {
        this.pollTimer = setInterval(() => {
          const sid = this.debugSession?.id;
          if (!sid) {
            this.stopPolling();
            return;
          }
          void this.services.api
            .getDebugSession(sid)
            .then((v) => this.applyDebugSession(v))
            .catch(() => this.stopPolling());
        }, 500);
      }
    } else {
      this.stopPolling();
    }
  }

  private async refresh(selectTarget?: { name: string; version?: string }) {
    this.loading = true;
    this.errorMsg = "";
    try {
      const res = await this.services.api.listLibraryVersions();
      this.versions = res.items ?? [];
      const { custom, builtIn } = this.groups;

      if (selectTarget) {
        const g = custom.find((x) => x.name === selectTarget.name) ?? builtIn.find((x) => x.name === selectTarget.name);
        if (g) {
          this.loadSelection(g, selectTarget.version ?? g.latest.version);
          return;
        }
      }

      const existing = this.currentGroup;
      if (existing) {
        const ver = existing.versions.find((v) => v.version === this.selectedVersion)?.version ?? existing.latest.version;
        this.selectedVersion = ver;
        const rec = existing.versions.find((v) => v.version === ver) ?? existing.latest;
        if (!this.isDirty) {
          this.applyRecordToDraft(rec, false);
        }
        if (!this.diffLeftVersion || !existing.versions.some((v) => v.version === this.diffLeftVersion)) {
          this.diffLeftVersion = this.pickDefaultDiffBaseline(existing, ver);
        }
      } else if (custom.length > 0) {
        this.loadSelection(custom[0]!, custom[0]!.latest.version);
      } else {
        this.selectedName = "";
        this.selectedVersion = "";
        this.draftCode = "";
        this.draftTests = "";
        this.draftDoc = "";
        this.savedSnapshot = "";
      }
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    } finally {
      this.loading = false;
    }
  }

  private pickDefaultDiffBaseline(group: LibraryGroup, currentVer: string): string {
    const other = group.versions.find((v) => v.version !== currentVer);
    return other?.version ?? currentVer;
  }

  private applyRecordToDraft(rec: LibraryVersionRecord, resetDebugHarness: boolean) {
    this.draftCode = rec.code ?? "";
    this.draftTests = rec.test_code ?? "";
    this.draftDoc = rec.doc ?? "";
    this.draftLanguage = normalizeLibraryLanguage(rec.language);
    this.savedSnapshot = this.snapshotDraft();
    this.testResult = null;
    if (resetDebugHarness) {
      const fns = extractExportedFunctions(this.draftCode, this.draftLanguage);
      const first = fns[0];
      this.selectedFnName = first?.name ?? "";
      this.harnessCode = buildSimulateHarness(rec.name, first, this.draftLanguage);
    }
  }

  private loadSelection(group: LibraryGroup, version: string) {
    const switchingLib = this.selectedName !== group.name;
    if (switchingLib && this.debugSession && (this.debugSession.state === "running" || this.debugSession.state === "paused")) {
      void this.services.api.stopDebugSession(this.debugSession.id).catch(() => {});
    }
    if (switchingLib) {
      this.stopPolling();
      this.debugSession = null;
      this.libBreakpoints = [];
      this.harnessBreakpoints = [];
      this.watchResult = null;
      this.watchHistory = [];
      this.watchExpr = "";
      if (group.readOnly) {
        this.builtInExpanded = true;
      }
    }
    this.selectedName = group.name;
    const rec = group.versions.find((v) => v.version === version) ?? group.latest;
    this.selectedVersion = rec.version;
    this.diffLeftVersion = this.pickDefaultDiffBaseline(group, rec.version);
    this.diffActiveHunk = 0;
    this.errorMsg = "";
    this.applyRecordToDraft(rec, switchingLib || !this.harnessCode);
  }

  private openNewLibraryDialog() {
    this.newLibName = "";
    this.newLibVersion = "1.0.0";
    this.newLibLanguage = "lua";
    this.newLibDoc = "";
    this.newLibError = "";
    this.newLibOpen = true;
  }

  private async submitNewLibrary() {
    const nameErr = validateLibraryName(this.newLibName);
    if (nameErr) {
      this.newLibError = nameErr;
      return;
    }
    const name = this.newLibName.trim();
    const version = this.newLibVersion.trim() || "1.0.0";
    if (this.versions.some((v) => v.name === name)) {
      this.newLibError = `Library "${name}" already exists.`;
      return;
    }
    this.busy = true;
    this.newLibError = "";
    try {
      await this.services.api.saveLibraryVersion({
        name,
        version,
        language: this.newLibLanguage,
        doc: this.newLibDoc.trim(),
        code: starterLibraryCode(name, this.newLibLanguage),
        test_code: starterLibraryTests(name, this.newLibLanguage),
      });
      this.newLibOpen = false;
      this.activeTab = "code";
      await this.refresh({ name, version });
      this.toast(`Created library ${name}@${version}`, "ok");
    } catch (e) {
      this.newLibError = e instanceof Error ? e.message : String(e);
    } finally {
      this.busy = false;
    }
  }

  private openNewVersionDialog() {
    const g = this.currentGroup;
    if (!g || g.readOnly) return;
    this.newVerValue = suggestNextVersion(g.versions.map((v) => v.version));
    this.newVerDoc = this.draftDoc;
    this.newVerError = "";
    this.newVerOpen = true;
  }

  private async submitNewVersion() {
    const g = this.currentGroup;
    if (!g) return;
    const version = this.newVerValue.trim();
    if (!version) {
      this.newVerError = "Version is required.";
      return;
    }
    if (g.versions.some((v) => v.version === version)) {
      this.newVerError = `Version "${version}" already exists for ${g.name}.`;
      return;
    }
    this.busy = true;
    this.newVerError = "";
    try {
      await this.services.api.saveLibraryVersion({
        name: g.name,
        version,
        language: this.draftLanguage,
        doc: this.newVerDoc.trim(),
        code: this.draftCode,
        test_code: this.draftTests,
      });
      this.newVerOpen = false;
      await this.refresh({ name: g.name, version });
      this.toast(`Created draft ${g.name}@${version}`, "ok");
    } catch (e) {
      this.newVerError = e instanceof Error ? e.message : String(e);
    } finally {
      this.busy = false;
    }
  }

  private async saveDraft(): Promise<boolean> {
    const rec = this.currentRecord;
    if (!rec || !this.isEditable) return false;
    this.busy = true;
    this.errorMsg = "";
    try {
      await this.services.api.saveLibraryVersion({
        name: rec.name,
        version: rec.version,
        language: this.draftLanguage,
        doc: this.draftDoc,
        code: this.draftCode,
        test_code: this.draftTests,
      });
      this.savedSnapshot = this.snapshotDraft();
      await this.refresh({ name: rec.name, version: rec.version });
      this.toast(`Saved draft ${rec.name}@${rec.version}`, "ok");
      return true;
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
      return false;
    } finally {
      this.busy = false;
    }
  }

  private requestPublish() {
    const rec = this.currentRecord;
    if (!rec || !this.isEditable) return;
    this.confirmState = {
      heading: `Publish ${rec.name}@${rec.version}`,
      message:
        "Published versions are immutable and immediately available to deployed flows via require(). Continue?",
      confirmLabel: "Publish",
      variant: "primary",
      action: async () => {
        if (this.isDirty) {
          const ok = await this.saveDraft();
          if (!ok) return;
        }
        this.busy = true;
        this.errorMsg = "";
        try {
          await this.services.api.publishLibraryVersion(rec.name, rec.version);
          await this.refresh({ name: rec.name, version: rec.version });
          this.toast(`Published ${rec.name}@${rec.version}`, "ok");
        } catch (e) {
          this.errorMsg = e instanceof Error ? e.message : String(e);
        } finally {
          this.busy = false;
        }
      },
    };
  }

  private requestDeleteVersion(name: string, version: string) {
    this.confirmState = {
      heading: `Delete ${name}@${version}`,
      message: `Permanently delete version ${version} of "${name}"? Flows referencing it may stop working on redeploy.`,
      confirmLabel: "Delete Version",
      variant: "danger",
      action: async () => {
        this.busy = true;
        this.errorMsg = "";
        try {
          await this.services.api.deleteLibraryVersion(name, version);
          await this.refresh({ name });
          this.toast(`Deleted ${name}@${version}`, "ok");
        } catch (e) {
          this.errorMsg = e instanceof Error ? e.message : String(e);
        } finally {
          this.busy = false;
        }
      },
    };
  }

  private requestDeleteLibrary(name: string, count: number) {
    this.confirmState = {
      heading: `Delete library ${name}`,
      message: `Permanently delete "${name}" and all ${count} stored version${count === 1 ? "" : "s"}? This cannot be undone.`,
      confirmLabel: "Delete Library",
      variant: "danger",
      action: async () => {
        this.busy = true;
        this.errorMsg = "";
        try {
          await this.services.api.deleteLibraryAllVersions(name);
          if (this.selectedName === name) {
            this.selectedName = "";
            this.selectedVersion = "";
          }
          await this.refresh();
          this.toast(`Deleted library ${name}`, "ok");
        } catch (e) {
          this.errorMsg = e instanceof Error ? e.message : String(e);
        } finally {
          this.busy = false;
        }
      },
    };
  }

  private requestLoadIntoDraft(ver: LibraryVersionRecord) {
    if (!this.isEditable) return;
    this.confirmState = {
      heading: `Load v${ver.version} into current draft`,
      message: `Replace the current editor contents (${this.selectedName}@${this.selectedVersion}) with code and unit tests from v${ver.version}?`,
      confirmLabel: "Load into Draft",
      variant: "primary",
      action: () => {
        this.draftCode = ver.code ?? "";
        this.draftTests = ver.test_code ?? "";
        this.draftDoc = ver.doc ?? this.draftDoc;
        this.draftLanguage = normalizeLibraryLanguage(ver.language);
        this.toast(`Loaded v${ver.version} into draft (unsaved)`, "info");
      },
    };
  }

  private async runTests() {
    const rec = this.currentRecord;
    if (!rec) return;
    if (this.isEditable && this.isDirty) {
      const ok = await this.saveDraft();
      if (!ok) return;
    }
    this.busy = true;
    this.errorMsg = "";
    try {
      this.testResult = await this.services.api.testLibraryVersion(rec.name, rec.version);
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    } finally {
      this.busy = false;
    }
  }

  private buildBreakpointTargets(): BreakpointTarget[] {
    const targets: BreakpointTarget[] = [];
    if (this.selectedName) {
      for (const line of this.libBreakpoints) {
        targets.push({ scope: "library", role: this.selectedName, line, enabled: true });
      }
    }
    for (const line of this.harnessBreakpoints) {
      targets.push({ scope: "node", node_id: "harness", role: "dest", line, enabled: true });
    }
    return targets;
  }

  private async syncLiveBreakpoints() {
    const sess = this.debugSession;
    if (!sess || (sess.state !== "running" && sess.state !== "paused")) return;
    try {
      const updated = await this.services.api.updateDebugBreakpoints(sess.id, this.buildBreakpointTargets());
      this.applyDebugSession(updated);
    } catch {
      // ignore transient sync error if session ended
    }
  }

  private async startSimulation(stopOnEntry: boolean) {
    const rec = this.currentRecord;
    if (!rec) return;
    if (!this.harnessCode.trim()) {
      this.errorMsg = "Call harness code is required to simulate.";
      return;
    }
    if (this.debugSession && (this.debugSession.state === "running" || this.debugSession.state === "paused")) {
      await this.services.api.stopDebugSession(this.debugSession.id).catch(() => {});
    }
    this.debugBusy = true;
    this.errorMsg = "";
    this.watchResult = null;
    this.watchHistory = [];
    try {
      const view = await this.services.api.startLibraryDebugSession({
        name: rec.name,
        version: rec.version,
        language: this.draftLanguage,
        code: this.draftCode,
        harness_code: this.harnessCode,
        breakpoints: this.buildBreakpointTargets(),
        stop_on_entry: stopOnEntry,
      });
      this.applyDebugSession(view);
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    } finally {
      this.debugBusy = false;
    }
  }

  private async sendDebugCmd(cmd: DebugCommand) {
    const sess = this.debugSession;
    if (!sess) return;
    this.debugBusy = true;
    try {
      const view = await this.services.api.sendDebugCommand(sess.id, cmd);
      this.applyDebugSession(view);
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    } finally {
      this.debugBusy = false;
    }
  }

  private async stopDebug() {
    const sess = this.debugSession;
    if (!sess) return;
    this.debugBusy = true;
    try {
      const view = await this.services.api.stopDebugSession(sess.id);
      this.applyDebugSession(view);
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    } finally {
      this.debugBusy = false;
    }
  }

  private async evalWatch(e?: Event) {
    e?.preventDefault();
    const sess = this.debugSession;
    const expr = this.watchExpr.trim();
    if (!sess || !expr || sess.state !== "paused") return;
    try {
      const res = await this.services.api.evalDebugExpression(sess.id, expr);
      this.watchResult = res;
      this.watchHistory = [{ expr, res }, ...this.watchHistory.slice(0, 9)];
    } catch (err) {
      const res: DebugEvalResponse = { type: "error", error: err instanceof Error ? err.message : String(err) };
      this.watchResult = res;
    }
  }

  private scrollToDiffHunk(targetIdx: number) {
    this.diffActiveHunk = targetIdx;
    void this.updateComplete.then(() => {
      const el = this.shadowRoot?.querySelector(`.diff-row[data-hunk-idx="${targetIdx}"]`);
      el?.scrollIntoView({ block: "center", behavior: "smooth" });
    });
  }

  private renderDiffSpans(spans: readonly DiffSpan[] | undefined, fallback: string, markClass: string) {
    if (!spans || spans.length === 0) return fallback;
    return spans.map((sp) => (sp.changed ? html`<span class=${markClass}>${sp.text}</span>` : sp.text));
  }

  private renderSideBySideDiff(leftText: string, rightText: string, leftTitle: string, rightTitle: string, heading: string) {
    const res = computeSideBySideDiff(leftText, rightText);
    const hunkIdxByRow = new Map(res.hunkStartIndices.map((rowIdx, hIdx) => [res.rows[rowIdx], hIdx]));
    const displayRows = this.diffChangesOnly ? foldUnchangedRows(res.rows, 3) : res.rows;
    const totalHunks = res.hunkStartIndices.length;
    const activeHunk = totalHunks > 0 ? Math.min(this.diffActiveHunk, totalHunks - 1) : 0;

    return html`
      <div class="diff-viewer">
        <div class="diff-toolbar">
          <div class="diff-toolbar-left">
            <span class="diff-toolbar-title">${heading}</span>
            ${totalHunks === 0
              ? html`<jc-badge tone="ok">Identical</jc-badge>`
              : html`
                  <span class="diff-stat-add">+${res.addedCount}</span>
                  <span class="diff-stat-del">-${res.removedCount}</span>
                `}
            <div class="edge-seg" role="group" aria-label="Diff field">
              <button
                type="button"
                class=${this.diffField === "code" ? "edge-seg-btn active" : "edge-seg-btn"}
                @click=${() => {
                  this.diffField = "code";
                  this.diffActiveHunk = 0;
                }}
              >
                Module Code
              </button>
              <button
                type="button"
                class=${this.diffField === "test_code" ? "edge-seg-btn active" : "edge-seg-btn"}
                @click=${() => {
                  this.diffField = "test_code";
                  this.diffActiveHunk = 0;
                }}
              >
                Unit Tests
              </button>
            </div>
          </div>
          <div class="diff-toolbar-right">
            ${totalHunks > 0
              ? html`
                  <span class="diff-hunk-counter">Change ${activeHunk + 1} / ${totalHunks}</span>
                  <jc-button
                    size="sm"
                    variant="ghost"
                    @click=${() => this.scrollToDiffHunk((activeHunk - 1 + totalHunks) % totalHunks)}
                  >
                    ↑ Prev
                  </jc-button>
                  <jc-button
                    size="sm"
                    variant="ghost"
                    @click=${() => this.scrollToDiffHunk((activeHunk + 1) % totalHunks)}
                  >
                    ↓ Next
                  </jc-button>
                `
              : nothing}
            <div class="edge-seg" role="group" aria-label="Diff view filter">
              <button
                type="button"
                class=${!this.diffChangesOnly ? "edge-seg-btn active" : "edge-seg-btn"}
                @click=${() => (this.diffChangesOnly = false)}
              >
                All lines
              </button>
              <button
                type="button"
                class=${this.diffChangesOnly ? "edge-seg-btn active" : "edge-seg-btn"}
                @click=${() => (this.diffChangesOnly = true)}
              >
                Changes only
              </button>
            </div>
          </div>
        </div>
        <div class="diff-col-heads">
          <div class="diff-col-head">${leftTitle}</div>
          <div class="diff-col-head">${rightTitle}</div>
        </div>
        <div class="diff-scroll" role="region" aria-label=${heading}>
          ${displayRows.length === 0
            ? html`<div class="diff-hunk-sep">No lines to display.</div>`
            : displayRows.map((row) => {
                if (row.kind === "hunk-sep") {
                  return html`<div class="diff-hunk-sep">
                    ⋯ ${row.hiddenCount} unchanged line${row.hiddenCount === 1 ? "" : "s"} hidden ⋯
                  </div>`;
                }
                const hunkIdx = hunkIdxByRow.get(row);
                const isHunkStart = hunkIdx !== undefined;
                const isActiveHunk = isHunkStart && hunkIdx === activeHunk;
                const leftChanged = row.kind === "remove" || row.kind === "change";
                const rightChanged = row.kind === "add" || row.kind === "change";
                const leftEmpty = row.kind === "add";
                const rightEmpty = row.kind === "remove";
                return html`
                  <div
                    class=${isActiveHunk ? "diff-row hunk-active" : "diff-row"}
                    data-hunk-idx=${isHunkStart ? String(hunkIdx) : nothing}
                  >
                    <div class=${leftChanged ? "diff-gutter diff-gutter-del" : "diff-gutter"}>
                      ${leftEmpty ? "" : `${row.leftLineNo ?? ""}${leftChanged ? " -" : ""}`}
                    </div>
                    <div
                      class=${leftEmpty
                        ? "diff-cell diff-cell-empty"
                        : leftChanged
                          ? "diff-cell diff-cell-del"
                          : "diff-cell"}
                    >${leftEmpty
                      ? ""
                      : row.kind === "change"
                        ? this.renderDiffSpans(row.leftSpans, row.leftText, "diff-mark-del")
                        : row.leftText}</div>
                    <div class=${rightChanged ? "diff-gutter right diff-gutter-add" : "diff-gutter right"}>
                      ${rightEmpty ? "" : `${row.rightLineNo ?? ""}${rightChanged ? " +" : ""}`}
                    </div>
                    <div
                      class=${rightEmpty
                        ? "diff-cell diff-cell-empty"
                        : rightChanged
                          ? "diff-cell diff-cell-add"
                          : "diff-cell"}
                    >${rightEmpty
                      ? ""
                      : row.kind === "change"
                        ? this.renderDiffSpans(row.rightSpans, row.rightText, "diff-mark-add")
                        : row.rightText}</div>
                  </div>
                `;
              })}
        </div>
      </div>
    `;
  }

  private renderSidebar() {
    const { custom, builtIn } = this.groups;
    const q = this.searchQuery.trim().toLowerCase();
    const filteredCustom = q ? custom.filter((g) => g.name.toLowerCase().includes(q)) : custom;
    const filteredBuiltIn = q ? builtIn.filter((g) => g.name.toLowerCase().includes(q)) : builtIn;

    const renderRow = (g: LibraryGroup) => {
      const selected = g.name === this.selectedName;
      return html`
        <div class=${selected ? "lib-item selected" : "lib-item"}>
          <button
            type="button"
            class="lib-item-main"
            @click=${() => this.loadSelection(g, g.latest.version)}
          >
            <span class="lib-item-name" title=${g.name}>${g.name}</span>
            <span class="lib-item-meta">
              <span>v${g.latest.version}</span>
              <jc-badge tone="info">${normalizeLibraryLanguage(g.latest.language) === "js" ? "JS" : "Lua"}</jc-badge>
              ${g.readOnly
                ? html`<jc-badge tone="info">std</jc-badge>`
                : g.hasDraft
                  ? html`<jc-badge tone="warn">Draft</jc-badge>`
                  : html`<jc-badge tone="ok">Pub</jc-badge>`}
              <span>${g.versions.length} ver</span>
            </span>
          </button>
          ${g.readOnly
            ? nothing
            : html`
                <button
                  type="button"
                  class="lib-del-btn"
                  title=${`Delete ${g.name}`}
                  aria-label=${`Delete ${g.name}`}
                  @click=${(e: Event) => {
                    e.stopPropagation();
                    this.requestDeleteLibrary(g.name, g.versions.length);
                  }}
                >
                  <jc-icon name="trash" .size=${14}></jc-icon>
                </button>
              `}
        </div>
      `;
    };

    return html`
      <aside class="sidebar" aria-label="Libraries list">
        <div class="sidebar-head">
          <span class="sidebar-title">Custom Libraries (${custom.length})</span>
          <jc-button size="sm" variant="primary" @click=${() => this.openNewLibraryDialog()}>
            <jc-icon class="btn-icon" name="plus" .size=${13}></jc-icon>New
          </jc-button>
        </div>
        <div class="sidebar-search">
          <jc-input
            compact
            type="search"
            placeholder="Filter libraries..."
            .value=${this.searchQuery}
            @jc-input=${(e: CustomEvent<{ value: string }>) => {
              this.searchQuery = e.detail.value;
            }}
          ></jc-input>
        </div>
        <div class="sidebar-list">
          ${filteredCustom.length === 0
            ? html`
                <div class="sidebar-empty">
                  <span>${q ? "No matching custom libraries." : "No custom libraries yet."}</span>
                  ${!q
                    ? html`<jc-button size="sm" @click=${() => this.openNewLibraryDialog()}>
                        Create first library
                      </jc-button>`
                    : nothing}
                </div>
              `
            : filteredCustom.map(renderRow)}

          ${filteredBuiltIn.length > 0
            ? html`
                <button
                  type="button"
                  class="section-toggle"
                  aria-expanded=${String(this.builtInExpanded || Boolean(q))}
                  @click=${() => (this.builtInExpanded = !this.builtInExpanded)}
                >
                  <jc-icon
                    name=${this.builtInExpanded || q ? "chevron-down" : "chevron-right"}
                    .size=${12}
                  ></jc-icon>
                  Built-in Packs (${filteredBuiltIn.length})
                </button>
                ${this.builtInExpanded || q ? filteredBuiltIn.map(renderRow) : nothing}
              `
            : nothing}
        </div>
      </aside>
    `;
  }

  private renderSimulateTab(rec: LibraryVersionRecord) {
    const lang = this.draftLanguage;
    const langLabel = lang === "js" ? "JavaScript" : "Lua";
    const fns = extractExportedFunctions(this.draftCode, lang);
    const sess = this.debugSession;
    const isActive = Boolean(sess && (sess.state === "running" || sess.state === "paused"));
    const isPaused = sess?.state === "paused";
    const pausedTarget = sess?.paused?.target;
    const libActiveLine =
      isPaused && pausedTarget?.scope === "library" && pausedTarget.role === rec.name
        ? pausedTarget.line
        : null;
    const harnessActiveLine =
      isPaused && pausedTarget?.scope === "node" && pausedTarget.node_id === "harness"
        ? pausedTarget.line
        : null;
    const totalBps = this.libBreakpoints.length + this.harnessBreakpoints.length;
    const stateTone =
      sess?.state === "completed"
        ? "ok"
        : sess?.state === "error"
          ? "err"
          : sess?.state === "paused"
            ? "warn"
            : "info";

    return html`
      <div class="tab-fill">
        <div class="tab-toolbar">
          <div class="row">
            <label class="muted" for="sim-fn-select">Function</label>
            <select
              id="sim-fn-select"
              class="compact-select"
              .value=${this.selectedFnName}
              @change=${(e: Event) => {
                const name = (e.target as HTMLSelectElement).value;
                this.selectedFnName = name;
                const found = fns.find((f) => f.name === name);
                this.harnessCode = buildSimulateHarness(rec.name, found, lang);
              }}
            >
              ${fns.length === 0
                ? html`<option value="">(custom snippet)</option>`
                : fns.map((f) => html`<option value=${f.name}>${f.name}(${f.params.join(", ")})</option>`)}
            </select>
            <jc-button
              size="sm"
              variant="primary"
              ?disabled=${this.debugBusy}
              @click=${() => void this.startSimulation(false)}
            >
              <jc-icon class="btn-icon" name="play" .size=${13}></jc-icon>Simulate
            </jc-button>
            <jc-button
              size="sm"
              ?disabled=${this.debugBusy}
              @click=${() => void this.startSimulation(true)}
            >
              <jc-icon class="btn-icon" name="debug-step-into" .size=${13}></jc-icon>Debug
            </jc-button>
          </div>
          <div class="row">
            ${isActive
              ? html`
                  <div class="debug-step-controls" role="toolbar" aria-label="Debugger controls">
                    <button
                      type="button"
                      class="debug-icon-btn"
                      title="Continue"
                      aria-label="Continue"
                      ?disabled=${this.debugBusy || !isPaused}
                      @click=${() => void this.sendDebugCmd("continue")}
                    >
                      <jc-icon name="debug-continue" .size=${16}></jc-icon>
                    </button>
                    <button
                      type="button"
                      class="debug-icon-btn"
                      title="Step Over"
                      aria-label="Step Over"
                      ?disabled=${this.debugBusy || !isPaused}
                      @click=${() => void this.sendDebugCmd("step_over")}
                    >
                      <jc-icon name="debug-step-over" .size=${16}></jc-icon>
                    </button>
                    <button
                      type="button"
                      class="debug-icon-btn"
                      title="Step Into"
                      aria-label="Step Into"
                      ?disabled=${this.debugBusy || !isPaused}
                      @click=${() => void this.sendDebugCmd("step_into")}
                    >
                      <jc-icon name="debug-step-into" .size=${16}></jc-icon>
                    </button>
                    <button
                      type="button"
                      class="debug-icon-btn"
                      title="Step Out"
                      aria-label="Step Out"
                      ?disabled=${this.debugBusy || !isPaused}
                      @click=${() => void this.sendDebugCmd("step_out")}
                    >
                      <jc-icon name="debug-step-out" .size=${16}></jc-icon>
                    </button>
                    <span class="debug-step-sep" aria-hidden="true"></span>
                    <button
                      type="button"
                      class="debug-icon-btn stop"
                      title="Stop"
                      aria-label="Stop"
                      @click=${() => void this.stopDebug()}
                    >
                      <jc-icon name="debug-stop" .size=${16}></jc-icon>
                    </button>
                  </div>
                `
              : nothing}
            ${sess ? html`<jc-badge tone=${stateTone}>${sess.state}</jc-badge>` : nothing}
          </div>
        </div>

        <div class="sim-split">
          <div class="sim-editors">
            <div class="sim-editor-box">
              <jc-code-editor
                fill
                label=${`Call Harness (${langLabel} — click gutter for breakpoints)`}
                .language=${lang}
                script-context="library"
                .value=${this.harnessCode}
                .breakpoints=${this.harnessBreakpoints}
                .activeLine=${harnessActiveLine}
                @jc-input=${(e: CustomEvent<{ value: string }>) => {
                  this.harnessCode = e.detail.value;
                }}
                @jc-breakpoint-toggle=${(e: CustomEvent<{ breakpoints: number[] }>) => {
                  this.harnessBreakpoints = e.detail.breakpoints;
                  void this.syncLiveBreakpoints();
                }}
              ></jc-code-editor>
            </div>
            <div class="sim-editor-box">
              <jc-code-editor
                fill
                label=${`Module: ${rec.name}@${rec.version} (click gutter for breakpoints)`}
                .language=${lang}
                script-context="library"
                ?readonly=${!this.isEditable}
                .value=${this.draftCode}
                .breakpoints=${this.libBreakpoints}
                .activeLine=${libActiveLine}
                @jc-input=${(e: CustomEvent<{ value: string }>) => {
                  if (this.isEditable) this.draftCode = e.detail.value;
                }}
                @jc-breakpoint-toggle=${(e: CustomEvent<{ breakpoints: number[] }>) => {
                  this.libBreakpoints = e.detail.breakpoints;
                  void this.syncLiveBreakpoints();
                }}
              ></jc-code-editor>
            </div>
          </div>

          <aside class="sim-inspector" aria-label="Simulation and debugger inspector">
            <div class="insp-card">
              <div class="insp-head">
                <span>Breakpoints (${totalBps})</span>
                ${totalBps > 0
                  ? html`<jc-button
                      size="sm"
                      variant="ghost"
                      @click=${() => {
                        this.libBreakpoints = [];
                        this.harnessBreakpoints = [];
                        void this.syncLiveBreakpoints();
                      }}
                    >
                      Clear
                    </jc-button>`
                  : nothing}
              </div>
              <div class="muted mono">
                ${totalBps === 0
                  ? "Click line numbers in either editor to set breakpoints."
                  : [
                      ...this.harnessBreakpoints.map((l) => `harness:L${l}`),
                      ...this.libBreakpoints.map((l) => `${rec.name}:L${l}`),
                    ].join(", ")}
              </div>
            </div>

            ${sess?.error ? html`<div class="alert-err" role="alert">${sess.error}</div>` : nothing}

            ${sess?.paused
              ? html`
                  <div class="insp-card">
                    <div class="insp-head">
                      <span>Paused at</span>
                      <span class="mono">
                        ${pausedTarget?.scope === "library"
                          ? `${pausedTarget.role}:L${pausedTarget.line}`
                          : `harness:L${pausedTarget?.line ?? 0}`}
                      </span>
                    </div>
                  </div>
                  <div class="insp-card">
                    <div class="insp-head"><span>Locals (${sess.paused.locals.length})</span></div>
                    ${sess.paused.locals.length === 0
                      ? html`<span class="muted">No local variables in scope.</span>`
                      : html`
                          <table class="dbg-table">
                            <thead>
                              <tr><th>Name</th><th>Type</th><th>Value</th></tr>
                            </thead>
                            <tbody>
                              ${sess.paused.locals.map(
                                (lv) => html`
                                  <tr>
                                    <td>${lv.name}</td>
                                    <td>${lv.type}</td>
                                    <td>${formatDebugValue(lv.value)}</td>
                                  </tr>
                                `,
                              )}
                            </tbody>
                          </table>
                        `}
                  </div>
                  <div class="insp-card">
                    <div class="insp-head"><span>Watch Expression</span></div>
                    <form class="watch-form" @submit=${(e: Event) => void this.evalWatch(e)}>
                      <jc-input
                        compact
                        placeholder=${lang === "js" ? "e.g. sum" : "e.g. sum or tostring(x)"}
                        .value=${this.watchExpr}
                        @jc-input=${(e: CustomEvent<{ value: string }>) => {
                          this.watchExpr = e.detail.value;
                        }}
                      ></jc-input>
                      <jc-button size="sm" type="submit">Eval</jc-button>
                    </form>
                    ${this.watchResult
                      ? html`<div class=${this.watchResult.error ? "alert-err" : "insp-pre"}>
                          ${this.watchResult.error
                            ? this.watchResult.error
                            : `${this.watchResult.type}: ${formatDebugValue(this.watchResult.value)}`}
                        </div>`
                      : nothing}
                    ${this.watchHistory.length > 1
                      ? html`<div class="stack-list">
                          ${this.watchHistory.slice(1).map(
                            (h) => html`
                              <div class="stack-row">
                                <span>${h.expr}</span>
                                <span>${h.res.error ? h.res.error : formatDebugValue(h.res.value)}</span>
                              </div>
                            `,
                          )}
                        </div>`
                      : nothing}
                  </div>
                  <div class="insp-card">
                    <div class="insp-head"><span>Call Stack (${sess.paused.call_stack.length})</span></div>
                    <div class="stack-list">
                      ${sess.paused.call_stack.map(
                        (fr) => html`
                          <div class="stack-row">
                            <span>${fr.function || "(chunk)"}</span>
                            <span>${fr.role}:L${fr.line}</span>
                          </div>
                        `,
                      )}
                    </div>
                  </div>
                `
              : nothing}

            <div class="insp-card">
              <div class="insp-head"><span>Return Value</span></div>
              ${sess?.final_outputs?.result !== undefined
                ? html`<pre class="insp-pre">${sess.final_outputs.result || "nil"}</pre>`
                : html`<span class="muted">Click <strong>Simulate</strong> or <strong>Debug</strong> to run the harness against live editor code.</span>`}
            </div>

            ${sess?.final_outputs?.logs
              ? html`
                  <div class="insp-card">
                    <div class="insp-head"><span>Logs</span></div>
                    <pre class="insp-pre">${sess.final_outputs.logs}</pre>
                  </div>
                `
              : nothing}
          </aside>
        </div>
      </div>
    `;
  }

  private renderVersionsTab(group: LibraryGroup, currentRec: LibraryVersionRecord) {
    const leftVer = group.versions.find((v) => v.version === this.diffLeftVersion) ?? group.versions[0]!;
    const leftText = this.diffField === "code" ? leftVer.code : leftVer.test_code ?? "";
    const rightText = this.diffField === "code" ? this.draftCode : this.draftTests;
    const rightLabel = this.isDirty
      ? `v${currentRec.version} (unsaved draft)`
      : `v${currentRec.version}${currentRec.published ? " (published)" : " (draft)"}`;

    return html`
      <div class="versions-layout">
        <div class="ver-list" aria-label="Library version history">
          ${group.versions.map((v) => {
            const isLeft = v.version === leftVer.version;
            const isCurrent = v.version === currentRec.version;
            return html`
              <div
                class=${isLeft ? "ver-card active" : "ver-card"}
                @click=${() => {
                  this.diffLeftVersion = v.version;
                  this.diffActiveHunk = 0;
                }}
              >
                <div class="ver-card-top">
                  <strong class="mono">v${v.version}</strong>
                  <div class="row">
                    <jc-badge tone="info">${normalizeLibraryLanguage(v.language) === "js" ? "JS" : "Lua"}</jc-badge>
                    ${v.read_only
                      ? html`<jc-badge tone="info">std</jc-badge>`
                      : v.published
                        ? html`<jc-badge tone="ok">Published</jc-badge>`
                        : html`<jc-badge tone="warn">Draft</jc-badge>`}
                  </div>
                </div>
                <div class="muted">
                  ${formatTs(v.created_at_ns)}${v.created_by ? ` · ${v.created_by}` : ""}
                </div>
                <div class="muted mono">${v.sha256 ? v.sha256.slice(0, 12) : "-"}</div>
                <div class="ver-actions">
                  ${!isCurrent
                    ? html`<jc-button
                        size="sm"
                        variant="ghost"
                        @click=${(e: Event) => {
                          e.stopPropagation();
                          this.loadSelection(group, v.version);
                        }}
                      >
                        Open
                      </jc-button>`
                    : nothing}
                  ${this.isEditable && !isCurrent
                    ? html`<jc-button
                        size="sm"
                        variant="ghost"
                        @click=${(e: Event) => {
                          e.stopPropagation();
                          this.requestLoadIntoDraft(v);
                        }}
                      >
                        Load into Draft
                      </jc-button>`
                    : nothing}
                  ${!v.read_only
                    ? html`<jc-button
                        size="sm"
                        variant="ghost"
                        @click=${(e: Event) => {
                          e.stopPropagation();
                          this.requestDeleteVersion(v.name, v.version);
                        }}
                      >
                        Delete
                      </jc-button>`
                    : nothing}
                </div>
              </div>
            `;
          })}
        </div>
        ${this.renderSideBySideDiff(
          leftText,
          rightText,
          `v${leftVer.version}${leftVer.published ? " (published)" : " (draft)"}`,
          rightLabel,
          `Comparing v${leftVer.version} → ${rightLabel}`,
        )}
      </div>
    `;
  }

  private renderWorkspace() {
    const group = this.currentGroup;
    const rec = this.currentRecord;
    if (!group || !rec) {
      return html`
        <div class="workspace">
          <div class="workspace-empty">
            <strong>Select a library or create a new one</strong>
            <span class="muted">
              Custom Lua or JavaScript libraries can be imported from any flow via <code>require("namespace.name")</code> once published.
            </span>
            <jc-button variant="primary" @click=${() => this.openNewLibraryDialog()}>
              <jc-icon class="btn-icon" name="plus" .size=${14}></jc-icon>New Library
            </jc-button>
          </div>
        </div>
      `;
    }

    const libActiveLine =
      this.debugSession?.state === "paused" &&
      this.debugSession.paused?.target.scope === "library" &&
      this.debugSession.paused.target.role === rec.name
        ? this.debugSession.paused.target.line
        : null;

    return html`
      <div class="workspace">
        <div class="ws-head">
          <div class="ws-identity">
            <span class="ws-name">${rec.name}</span>
            <select
              class="compact-select"
              aria-label="Library version"
              .value=${this.selectedVersion}
              @change=${(e: Event) => {
                const ver = (e.target as HTMLSelectElement).value;
                this.loadSelection(group, ver);
              }}
            >
              ${group.versions.map(
                (v) => html`<option value=${v.version}>v${v.version}${v.published ? "" : " (draft)"}</option>`,
              )}
            </select>
            ${this.isEditable
              ? html`
                  <select
                    class="compact-select"
                    aria-label="Library language"
                    .value=${this.draftLanguage}
                    @change=${(e: Event) => {
                      this.draftLanguage = normalizeLibraryLanguage((e.target as HTMLSelectElement).value);
                    }}
                  >
                    <option value="lua">Lua</option>
                    <option value="js">JavaScript</option>
                  </select>
                `
              : html`<jc-badge tone="info">${this.draftLanguage === "js" ? "JS" : "Lua"}</jc-badge>`}
            ${rec.read_only
              ? html`<jc-badge tone="info">Read-only</jc-badge>`
              : rec.published
                ? html`<jc-badge tone="ok">Published</jc-badge>`
                : html`<jc-badge tone="warn">Draft</jc-badge>`}
            ${this.isDirty ? html`<jc-badge tone="warn">Unsaved</jc-badge>` : nothing}
          </div>
          <div class="ws-actions">
            ${this.isEditable
              ? html`
                  <jc-button
                    size="sm"
                    variant="primary"
                    ?disabled=${this.busy || !this.isDirty}
                    @click=${() => void this.saveDraft()}
                  >
                    Save Draft
                  </jc-button>
                  <jc-button size="sm" ?disabled=${this.busy} @click=${() => this.requestPublish()}>
                    Publish
                  </jc-button>
                  <jc-button size="sm" variant="ghost" ?disabled=${this.busy} @click=${() => this.openNewVersionDialog()}>
                    New Version
                  </jc-button>
                  <jc-button
                    size="sm"
                    variant="danger"
                    ?disabled=${this.busy}
                    @click=${() => this.requestDeleteVersion(rec.name, rec.version)}
                  >
                    Delete Version
                  </jc-button>
                `
              : !rec.read_only
                ? html`
                    <jc-button
                      size="sm"
                      variant="primary"
                      ?disabled=${this.busy}
                      @click=${() => this.openNewVersionDialog()}
                    >
                      Edit as New Version
                    </jc-button>
                    <jc-button
                      size="sm"
                      variant="danger"
                      ?disabled=${this.busy}
                      @click=${() => this.requestDeleteVersion(rec.name, rec.version)}
                    >
                      Delete Version
                    </jc-button>
                  `
                : nothing}
          </div>
        </div>

        ${rec.published && !rec.read_only
          ? html`
              <div class="pub-notice">
                <span>Published versions are immutable. Create a new draft version to make changes.</span>
                <jc-button size="sm" @click=${() => this.openNewVersionDialog()}>Edit as New Version</jc-button>
              </div>
            `
          : nothing}

        ${this.errorMsg ? html`<div class="alert-err" role="alert">${this.errorMsg}</div>` : nothing}

        <jc-tabs
          label="Library editor tabs"
          .tabs=${[
            { id: "code", label: "Module Code" },
            { id: "tests", label: "Unit Tests" },
            { id: "simulate", label: "Simulate & Debug" },
            { id: "versions", label: `Versions (${group.versions.length})` },
          ]}
          .activeId=${this.activeTab}
          @jc-tab-change=${(e: CustomEvent<{ id: EditorTab }>) => {
            this.activeTab = e.detail.id;
          }}
        >
          ${this.activeTab === "code"
            ? html`
                <div class="tab-fill">
                  <jc-code-editor
                    fill
                    label=${`${this.draftLanguage === "js" ? "JavaScript" : "Lua"} Module Code`}
                    .language=${this.draftLanguage}
                    script-context="library"
                    show-reference
                    ?readonly=${!this.isEditable}
                    .value=${this.draftCode}
                    .breakpoints=${this.libBreakpoints}
                    .activeLine=${libActiveLine}
                    @jc-input=${(e: CustomEvent<{ value: string }>) => {
                      if (this.isEditable) this.draftCode = e.detail.value;
                    }}
                    @jc-breakpoint-toggle=${(e: CustomEvent<{ breakpoints: number[] }>) => {
                      this.libBreakpoints = e.detail.breakpoints;
                      void this.syncLiveBreakpoints();
                    }}
                  ></jc-code-editor>
                </div>
              `
            : nothing}

          ${this.activeTab === "tests"
            ? html`
                <div class="tab-fill">
                  <div class="tab-toolbar">
                    <jc-button size="sm" variant="primary" ?disabled=${this.busy} @click=${() => void this.runTests()}>
                      <jc-icon class="btn-icon" name="play" .size=${13}></jc-icon>Run Unit Tests
                    </jc-button>
                    ${this.testResult
                      ? html`<div class=${this.testResult.passed ? "alert-ok" : "alert-err"}>
                          ${this.testResult.name}@${this.testResult.version}:
                          ${this.testResult.passed ? "PASS" : this.testResult.error || "FAIL"}
                          (${this.testResult.duration_ms} ms)
                        </div>`
                      : html`<span class="muted">Offline assertions run in an isolated ${this.draftLanguage === "js" ? "JavaScript" : "Lua"} sandbox.</span>`}
                  </div>
                  <jc-code-editor
                    fill
                    label=${`${this.draftLanguage === "js" ? "JavaScript" : "Lua"} Unit Tests`}
                    .language=${this.draftLanguage}
                    script-context="library"
                    ?readonly=${!this.isEditable}
                    .value=${this.draftTests}
                    @jc-input=${(e: CustomEvent<{ value: string }>) => {
                      if (this.isEditable) this.draftTests = e.detail.value;
                    }}
                  ></jc-code-editor>
                </div>
              `
            : nothing}

          ${this.activeTab === "simulate" ? this.renderSimulateTab(rec) : nothing}
          ${this.activeTab === "versions" ? this.renderVersionsTab(group, rec) : nothing}
        </jc-tabs>
      </div>
    `;
  }

  private renderDialogs() {
    return html`
      <jc-dialog
        heading="New Custom Library"
        ?open=${this.newLibOpen}
        @jc-close=${() => {
          this.newLibOpen = false;
        }}
      >
        <div class="dlg-form">
          <jc-input
            label="Library Name"
            hint="Lowercase dot-separated namespace (e.g. acme.helpers). 'std.*' is reserved."
            placeholder="acme.helpers"
            .value=${this.newLibName}
            @jc-input=${(e: CustomEvent<{ value: string }>) => {
              this.newLibName = e.detail.value;
              this.newLibError = "";
            }}
          ></jc-input>
          <jc-input
            label="Initial Version"
            placeholder="1.0.0"
            .value=${this.newLibVersion}
            @jc-input=${(e: CustomEvent<{ value: string }>) => {
              this.newLibVersion = e.detail.value;
            }}
          ></jc-input>
          <jc-select
            label="Language"
            .value=${this.newLibLanguage}
            .options=${[
              { value: "lua", label: "Lua" },
              { value: "js", label: "JavaScript" },
            ]}
            @jc-change=${(e: CustomEvent<{ value: string }>) => {
              this.newLibLanguage = normalizeLibraryLanguage(e.detail.value);
            }}
          ></jc-select>
          <jc-input
            label="Description (optional)"
            placeholder="Shared formatting and validation helpers"
            .value=${this.newLibDoc}
            @jc-input=${(e: CustomEvent<{ value: string }>) => {
              this.newLibDoc = e.detail.value;
            }}
          ></jc-input>
          ${this.newLibError ? html`<div class="alert-err" role="alert">${this.newLibError}</div>` : nothing}
        </div>
        <div slot="footer" class="row">
          <jc-button @click=${() => (this.newLibOpen = false)}>Cancel</jc-button>
          <jc-button variant="primary" ?disabled=${this.busy} @click=${() => void this.submitNewLibrary()}>
            Create Library
          </jc-button>
        </div>
      </jc-dialog>

      <jc-dialog
        heading=${`New Version for ${this.selectedName}`}
        ?open=${this.newVerOpen}
        @jc-close=${() => {
          this.newVerOpen = false;
        }}
      >
        <div class="dlg-form">
          <jc-input
            label="Version"
            hint="Copies current module code and unit tests into a new editable draft."
            .value=${this.newVerValue}
            @jc-input=${(e: CustomEvent<{ value: string }>) => {
              this.newVerValue = e.detail.value;
              this.newVerError = "";
            }}
          ></jc-input>
          <jc-input
            label="Description (optional)"
            .value=${this.newVerDoc}
            @jc-input=${(e: CustomEvent<{ value: string }>) => {
              this.newVerDoc = e.detail.value;
            }}
          ></jc-input>
          ${this.newVerError ? html`<div class="alert-err" role="alert">${this.newVerError}</div>` : nothing}
        </div>
        <div slot="footer" class="row">
          <jc-button @click=${() => (this.newVerOpen = false)}>Cancel</jc-button>
          <jc-button variant="primary" ?disabled=${this.busy} @click=${() => void this.submitNewVersion()}>
            Create Draft
          </jc-button>
        </div>
      </jc-dialog>

      <jc-dialog
        heading=${this.confirmState?.heading ?? "Confirm"}
        ?open=${Boolean(this.confirmState)}
        @jc-close=${() => {
          this.confirmState = null;
        }}
      >
        <p class="muted">${this.confirmState?.message ?? ""}</p>
        <div slot="footer" class="row">
          <jc-button @click=${() => (this.confirmState = null)}>Cancel</jc-button>
          <jc-button
            variant=${this.confirmState?.variant ?? "primary"}
            @click=${() => {
              const fn = this.confirmState?.action;
              this.confirmState = null;
              if (fn) void fn();
            }}
          >
            ${this.confirmState?.confirmLabel ?? "Confirm"}
          </jc-button>
        </div>
      </jc-dialog>
    `;
  }

  render() {
    const t = (k: Parameters<AppServices["i18n"]["t"]>[0]) => this.services?.i18n.t(k) ?? k;
    return html`
      <h1>${t("libraries.title")}</h1>
      <div class="panel">
        ${this.renderSidebar()}
        ${this.renderWorkspace()}
      </div>
      ${this.renderDialogs()}
    `;
  }
}

if (!customElements.get("jc-libraries-view")) {
  customElements.define("jc-libraries-view", JcLibrariesView);
}
