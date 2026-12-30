// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import { live } from "lit/directives/live.js";
import {
  ApiError,
  DATA_TYPE_OPTIONS,
  UndoHistory,
  addFlowEdge,
  addFlowNode,
  appServicesContext,
  createDefaultDefinition,
  defaultNodeDataTypes,
  extractSavedPositions,
  isLikelyHL7,
  mergeNodePosition,
  removeFlowEdge,
  removeFlowNode,
  type AppServices,
  type BreakpointTarget,
  type CodeFieldRenderer,
  type ConnectorDescriptorRecord,
  type ConnectorFieldSchemaRecord,
  type DataTypeDescriptorRecord,
  type DebugCommand,
  type DebugEvalResponse,
  type DebugNodeTrace,
  type DebugSessionView,
  type Definition,
  type FieldError,
  type Flow,
  type FlowRuntimeStatus,
  type FlowsNode,
  type LibraryRecord,
  type LintScriptResponse,
  type Revision,
  type SchemaFieldDef,
} from "../../../packages/core/src/index.js";
import "../components/jc-code-editor.js";
import type { LuaScriptContext } from "../components/lua-reference-snippets.js";
import "../components/jc-rule-builder.js";
import { computeFlowRuntimeControls } from "./flow-runtime-controls.js";
import {
  INITIAL_STATE_OPTIONS,
  SCRIPT_LANGUAGE_OPTIONS,
  STEP_SCRIPT_LANGUAGE_OPTIONS,
  STORAGE_PRESET_OPTIONS,
  getStoragePresetSummary,
  normalizeScriptLanguage,
  resolveScriptLanguage,
} from "./flow-settings-options.js";
import {
  isDefaultPayloadTemplate,
  partitionConnectorDialog,
  type ConnectorDialogTabId,
} from "./connector-dialog-tabs.js";
import {
  applyTargetCodeToDefinition,
  defaultScriptStub,
  flattenBreakpoints,
  listDagScriptTargets,
  parseTargetKey,
  pickDefaultScriptTargetForInput,
  targetKey,
  type DagScriptTarget,
} from "./dag-debug-helper.js";
import {
  DEBUG_SAMPLE_PRESETS,
  debugTraceStatusTone,
  defaultSampleForInboundType,
  formatDebugTraceRole,
  isBuiltInSamplePayload,
  samplePresetsForInboundType,
} from "./debug-samples.js";
import {
  computeSideBySideDiff,
  foldUnchangedRows,
  type DiffSpan,
} from "./diff-helper.js";
import {
  addEdgeStep,
  countActiveEdgeSteps,
  defaultEdgeStepStub,
  extractEdgeSteps,
  moveEdgeStep,
  removeEdgeStep,
  serializeEdgeSteps,
  type EditableEdgeStep,
  type EdgeStepKind,
} from "./edge-steps-helper.js";

export class JcFlowEditorView extends SignalWatcher(LitElement) {
  static properties = {
    flowId: { type: String },
    flow: { attribute: false },
    revisions: { attribute: false },
    name: { type: String, state: true },
    description: { type: String, state: true },
    group: { type: String, state: true },
    tagsText: { type: String, state: true },
    enabled: { type: Boolean, state: true },
    comment: { type: String, state: true },
    spec: { attribute: false },
    ui: { attribute: false },
    yamlText: { type: String, state: true },
    activeTab: { type: String, state: true },
    dirty: { type: Boolean, state: true },
    saving: { type: Boolean, state: true },
    validationErrors: { attribute: false },
    selectedRevision: { attribute: false },
    conflictFlow: { attribute: false },
    diffChangesOnly: { type: Boolean, state: true },
    diffActiveHunk: { type: Number, state: true },
    runtimeStatus: { attribute: false },
    runtimeBusy: { type: Boolean, state: true },
    selectedNodeId: { type: String, state: true },
    scriptPayload: { type: String, state: true },
    lintResult: { attribute: false },
    connectors: { attribute: false },
    dataTypes: { attribute: false },
    dataTypesDialogOpen: { type: Boolean, state: true },
    settingsDialogOpen: { type: Boolean, state: true },
    dataTypesEditMode: { type: String, state: true },
    dataTypesSelectedNodeId: { type: String, state: true },
    paletteQuery: { type: String, state: true },
    breakpointsByTarget: { attribute: false },
    selectedScriptTarget: { type: String, state: true },
    selectedHookRole: { type: String, state: true },
    libraries: { attribute: false },
    simInputNodeId: { type: String, state: true },
    debugSession: { attribute: false },
    debugBusy: { type: Boolean, state: true },
    debugWatchExpr: { type: String, state: true },
    debugWatchResult: { attribute: false },
    debugRightTab: { type: String, state: true },
    debugInputView: { type: String, state: true },
    debugOutputView: { type: String, state: true },
    debugPauseTab: { type: String, state: true },
    selectedTraceIdx: { type: Number, state: true },
    editingNodeId: { type: String, state: true },
    editingEdge: { attribute: false },
    edgeDialogTab: { type: String, state: true },
    edgeEditorMode: { type: String, state: true },
    edgeName: { type: String, state: true },
    edgeDescription: { type: String, state: true },
    edgePriority: { type: Number, state: true },
    edgeWaitForPrevious: { type: Boolean, state: true },
    edgeErrorAction: { type: String, state: true },
    edgeFilters: { attribute: false },
    edgeTransformers: { attribute: false },
    selectedEdgeFilterIdx: { type: Number, state: true },
    selectedEdgeTransformerIdx: { type: Number, state: true },
    edgeEnabled: { type: Boolean, state: true },
    pendingDelete: { attribute: false },
    pendingScriptAction: { attribute: false },
    pendingRollback: { attribute: false },
    confirmDiscard: { type: Boolean, state: true },
    confirmUndeploy: { type: Boolean, state: true },
    validatedSpecSnapshot: { type: String, state: true },
    templateToggleOverrides: { attribute: false },
    nodeDialogTab: { type: String, state: true },
    connectorsLoading: { type: Boolean, state: true },
    connectorsError: { type: String, state: true },
  };

  declare flowId: string;
  declare flow: Flow | null;
  declare revisions: Revision[];
  declare name: string;
  declare description: string;
  declare group: string;
  declare tagsText: string;
  declare enabled: boolean;
  declare comment: string;
  declare spec: Definition;
  declare ui: Record<string, unknown>;
  declare yamlText: string;
  declare activeTab: "canvas" | "hooks" | "debug" | "config" | "revisions";
  declare dirty: boolean;
  declare saving: boolean;
  declare validationErrors: FieldError[];
  declare selectedRevision: Revision | null;
  declare conflictFlow: Flow | null;
  declare diffChangesOnly: boolean;
  declare diffActiveHunk: number;
  declare runtimeStatus: FlowRuntimeStatus | null;
  declare runtimeBusy: boolean;
  declare selectedNodeId: string;
  declare scriptPayload: string;
  declare lintResult: LintScriptResponse | null;
  declare connectors: ConnectorDescriptorRecord[];
  declare dataTypes: DataTypeDescriptorRecord[];
  declare dataTypesDialogOpen: boolean;
  declare settingsDialogOpen: boolean;
  declare dataTypesEditMode: "single" | "bulk";
  declare dataTypesSelectedNodeId: string;
  declare paletteQuery: string;
  declare breakpointsByTarget: Record<string, BreakpointTarget[]>;
  declare selectedScriptTarget: string;
  declare selectedHookRole: "preprocess" | "postprocess" | "on_deploy" | "on_undeploy";
  declare libraries: LibraryRecord[];
  declare simInputNodeId: string;
  declare debugSession: DebugSessionView | null;
  declare debugBusy: boolean;
  declare debugWatchExpr: string;
  declare debugWatchResult: DebugEvalResponse | null;
  declare debugRightTab: "trace" | "debugger";
  declare debugInputView: "raw" | "tree";
  declare debugOutputView: "raw" | "tree";
  declare debugPauseTab: "locals" | "stack" | "message";
  declare selectedTraceIdx: number;
  declare editingNodeId: string;
  declare editingEdge: { from: string; to: string } | null;
  declare edgeDialogTab: "settings" | "filter" | "transformer";
  declare edgeEditorMode: "code" | "rules";
  declare edgeName: string;
  declare edgeDescription: string;
  declare edgePriority: number;
  declare edgeWaitForPrevious: boolean;
  declare edgeErrorAction: string;
  declare edgeFilters: EditableEdgeStep[];
  declare edgeTransformers: EditableEdgeStep[];
  declare selectedEdgeFilterIdx: number;
  declare selectedEdgeTransformerIdx: number;
  declare edgeEnabled: boolean;
  declare pendingDelete:
    | { kind: "node"; nodeId: string; label: string }
    | { kind: "edge"; from: string; to: string; label: string }
    | { kind: "edge-step"; stepKind: EdgeStepKind; index: number; label: string }
    | null;
  declare pendingScriptAction: {
    action: "template" | "clear";
    label: string;
    hasExistingCode: boolean;
    onConfirm: () => void;
  } | null;
  declare pendingRollback: Revision | null;
  declare confirmDiscard: boolean;
  declare confirmUndeploy: boolean;
  declare validatedSpecSnapshot: string;
  declare templateToggleOverrides: Record<string, boolean>;
  declare nodeDialogTab: ConnectorDialogTabId;
  declare connectorsLoading: boolean;
  declare connectorsError: string;

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
    callback: () => {
      this.ensureCatalogsLoaded();
    },
  });
  private readonly history = new UndoHistory<Definition>(200, 1000);
  private removeLeaveHook: (() => void) | null = null;
  private unsubscribeDebugSSE: Array<() => void> = [];
  private draggingConnector: ConnectorDescriptorRecord | null = null;
  private loadingDataTypes = false;
  private loadingLibraries = false;

  static styles = css`
    :host {
      position: relative;
      display: flex;
      flex-direction: column;
      gap: var(--jc-space-2, 8px);
      flex: 1 1 auto;
      min-block-size: 0;
    }
    .header-bar {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 0 2px;
    }
    .header-bar h1 {
      margin: 2px 0 0;
      font-size: 1.35rem;
    }
    jc-tabs {
      flex: 1 1 auto;
      min-block-size: 0;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }
    .detail-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }
    .grid-2 {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 12px;
    }
    .initial-state-wrap {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: var(--jc-text-xs, 12px);
      color: var(--jc-text-muted);
    }
    .initial-state-select {
      height: 28px;
      padding: 0 8px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      color: var(--jc-text);
      font: inherit;
      font-size: var(--jc-text-xs, 12px);
    }
    .initial-state-select:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }
    .settings-form {
      display: grid;
      gap: 12px;
    }
    .preset-help {
      padding: 8px 10px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      font-size: var(--jc-text-xs, 12px);
      line-height: 1.45;
      color: var(--jc-text-muted);
    }
    section {
      flex-shrink: 0;
      display: grid;
      gap: 12px;
      padding: var(--jc-space-4, 16px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
    }
    .problems {
      flex-shrink: 0;
      padding: 10px 14px;
      border: 1px solid var(--jc-err);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
    }
    pre.code {
      margin: 0;
      padding: 12px;
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
      font-family: var(--jc-font-mono);
      font-size: var(--jc-text-xs, 12px);
      overflow: auto;
      max-block-size: 360px;
    }
    .diff-line {
      display: block;
      font-family: var(--jc-font-mono);
      font-size: var(--jc-text-xs, 12px);
      white-space: pre;
    }
    .diff-add {
      color: var(--jc-ok);
    }
    .diff-remove {
      color: var(--jc-err);
    }
    .revisions-pane {
      flex: 1 1 auto;
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      gap: 8px;
      padding: 10px 14px;
      overflow: hidden;
    }
    .revisions-list-wrap {
      flex-shrink: 0;
      max-block-size: 185px;
      overflow: auto;
      border: none;
      background: transparent;
    }
    .revisions-diff-wrap {
      flex: 1 1 auto;
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    .conflict-diff-box {
      block-size: min(62dvh, 560px);
      display: flex;
      flex-direction: column;
      min-block-size: 0;
      overflow: hidden;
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
      font-size: 0.88rem;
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
      min-inline-size: max(100%, 720px);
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
    .editor-grid {
      flex: 1 1 auto;
      min-block-size: 0;
      display: grid;
      grid-template-columns: 220px minmax(0, 1fr);
      gap: 12px;
      align-items: stretch;
      overflow: hidden;
    }
    .side-panel {
      display: grid;
      gap: 8px;
      align-content: start;
      padding: 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      min-block-size: 0;
      overflow: auto;
    }
    .canvas-pane {
      display: flex;
      flex-direction: column;
      min-block-size: 0;
      padding: 8px;
      overflow: hidden;
    }
    .hooks-pane {
      flex: 1 1 auto;
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      gap: 8px;
      padding: 10px 14px;
      overflow: hidden;
    }
    .config-pane {
      flex: 1 1 auto;
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      gap: 8px;
      padding: 10px 14px;
      overflow: hidden;
    }
    .config-pane > .detail-header,
    .config-pane > .palette-meta {
      flex-shrink: 0;
    }
    .hooks-toolbar {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 12px;
    }
    .hooks-toolbar-left {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
      flex: 1 1 320px;
      min-inline-size: 0;
    }
    .hooks-toolbar-left h2 {
      margin: 0;
      font-size: 1.05rem;
      white-space: nowrap;
    }
    .hooks-toolbar-left jc-select {
      flex: 1 1 260px;
      max-inline-size: 420px;
      min-inline-size: 180px;
    }
    .hooks-lint-box {
      flex-shrink: 0;
      max-block-size: 120px;
      overflow: auto;
    }
    .dialog-stack {
      display: grid;
      gap: 8px;
    }
    .dialog-top-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
    }
    .connector-header-bar {
      display: flex;
      align-items: flex-end;
      justify-content: space-between;
      gap: 10px 14px;
      flex-wrap: wrap;
      padding-block-end: 8px;
      border-block-end: 1px solid var(--jc-border);
    }
    .connector-header-main {
      display: flex;
      align-items: flex-end;
      gap: 10px;
      flex: 1 1 280px;
      min-inline-size: 0;
      flex-wrap: wrap;
    }
    .connector-header-main jc-input {
      flex: 1 1 200px;
      min-inline-size: 160px;
    }
    .connector-tab-body {
      display: grid;
      gap: 10px;
      padding-block-start: 4px;
    }
    .connector-dialog-stack {
      display: flex;
      flex-direction: column;
      flex: 1 1 auto;
      min-block-size: 0;
      gap: 8px;
    }
    .connector-dialog-stack .connector-header-bar {
      flex-shrink: 0;
    }
    .connector-dialog-stack .connector-tab-body {
      flex: 1 1 auto;
      min-block-size: 0;
      align-content: start;
      overflow: auto;
    }
    .connector-dialog-stack .connector-tab-body-fill {
      display: flex;
      flex-direction: column;
      overflow: auto;
    }
    .connector-section-fill {
      flex: 1 1 auto;
      min-block-size: 320px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .connector-section-fill > .detail-header,
    .connector-section-fill > .palette-meta {
      flex-shrink: 0;
    }
    .edge-dialog-bar {
      flex-shrink: 0;
    }
    .edge-tab-scroll {
      flex: 1 1 auto;
      min-block-size: 0;
      overflow: auto;
      display: grid;
      gap: 8px;
      align-content: start;
    }
    .edge-steps-layout {
      flex: 1 1 auto;
      min-block-size: 0;
      display: grid;
      grid-template-columns: 232px minmax(0, 1fr);
      gap: 10px;
      align-items: stretch;
    }
    @media (max-width: 780px) {
      .edge-steps-layout {
        grid-template-columns: minmax(0, 1fr);
        grid-template-rows: minmax(140px, 32%) minmax(260px, 1fr);
      }
    }
    .edge-steps-sidebar {
      display: flex;
      flex-direction: column;
      min-block-size: 0;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 6px);
      background: var(--jc-surface-2);
      overflow: hidden;
    }
    .edge-steps-head {
      flex-shrink: 0;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      padding: 6px 8px;
      border-bottom: 1px solid var(--jc-border);
      background: var(--jc-surface);
    }
    .edge-steps-title {
      font-size: 0.74rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--jc-text-muted);
    }
    .edge-steps-list {
      flex: 1 1 auto;
      min-block-size: 0;
      overflow-y: auto;
      padding: 6px;
      display: flex;
      flex-direction: column;
      gap: 0;
    }
    .edge-step-connector {
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 3px 0;
      position: relative;
    }
    .edge-step-connector::before {
      content: "";
      position: absolute;
      inset-inline: 18px;
      top: 50%;
      border-top: 1px solid var(--jc-border);
    }
    .edge-step-op-btn {
      position: relative;
      z-index: 1;
      font: inherit;
      font-size: 0.66rem;
      font-weight: 700;
      letter-spacing: 0.04em;
      padding: 1px 8px;
      border-radius: 999px;
      border: 1px solid var(--jc-border);
      background: var(--jc-surface);
      color: var(--jc-accent);
      cursor: pointer;
    }
    .edge-step-op-btn.or {
      color: var(--jc-warn, #d97706);
      border-color: color-mix(in srgb, var(--jc-warn, #d97706) 45%, transparent);
    }
    .edge-step-op-btn:hover:not(:disabled) {
      border-color: currentColor;
    }
    .edge-step-op-btn:disabled {
      cursor: default;
      opacity: 0.75;
    }
    .edge-step-connector-gap {
      block-size: 6px;
    }
    .edge-step-item {
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 6px);
      background: var(--jc-surface);
      padding: 7px 8px;
      display: grid;
      gap: 2px;
      cursor: pointer;
      transition: border-color 120ms ease, background-color 120ms ease;
    }
    .edge-step-item:hover {
      border-color: var(--jc-accent);
    }
    .edge-step-item.selected {
      border-color: var(--jc-accent);
      background: color-mix(in srgb, var(--jc-accent) 9%, var(--jc-surface));
    }
    .edge-step-item.disabled {
      opacity: 0.62;
      border-style: dashed;
    }
    .edge-step-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 4px;
      min-inline-size: 0;
    }
    .edge-step-label {
      display: flex;
      align-items: center;
      gap: 5px;
      min-inline-size: 0;
      font-size: 0.82rem;
      font-weight: 600;
      color: var(--jc-text);
    }
    .edge-step-name {
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .edge-step-item.disabled .edge-step-name {
      text-decoration: line-through;
    }
    .edge-step-order {
      flex-shrink: 0;
      font-family: var(--jc-font-mono, ui-monospace, monospace);
      font-size: 0.74rem;
      font-weight: 500;
      color: var(--jc-text-muted);
    }
    .edge-step-actions {
      display: flex;
      align-items: center;
      gap: 1px;
      flex-shrink: 0;
      opacity: 0.3;
      transition: opacity 120ms ease;
    }
    .edge-step-item:hover .edge-step-actions,
    .edge-step-item:focus-within .edge-step-actions,
    .edge-step-item.selected .edge-step-actions {
      opacity: 1;
    }
    .edge-step-icon-btn {
      font: inherit;
      font-size: 0.76rem;
      line-height: 1;
      padding: 3px 4px;
      border: 1px solid transparent;
      border-radius: 4px;
      background: transparent;
      color: var(--jc-text-muted);
      cursor: pointer;
    }
    .edge-step-icon-btn:hover:not(:disabled) {
      border-color: var(--jc-border);
      background: var(--jc-surface-2);
      color: var(--jc-text);
    }
    .edge-step-icon-btn.danger:hover:not(:disabled) {
      color: var(--jc-danger, #dc2626);
      border-color: color-mix(in srgb, var(--jc-danger, #dc2626) 40%, transparent);
    }
    .edge-step-icon-btn:disabled {
      opacity: 0.3;
      cursor: default;
    }
    .edge-step-editor {
      min-inline-size: 0;
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .edge-step-toolbar {
      flex-shrink: 0;
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px 12px;
      padding: 6px 10px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 6px);
      background: var(--jc-surface-2);
    }
    .edge-step-meta {
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 10px;
      min-inline-size: 0;
      flex: 1 1 auto;
    }
    .edge-step-meta > jc-checkbox {
      flex-shrink: 0;
    }
    .edge-step-controls {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-shrink: 0;
    }
    .edge-step-name-field {
      box-sizing: border-box;
      block-size: 30px;
      inline-size: clamp(160px, 22vw, 240px);
      padding: 4px 9px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 5px);
      background: var(--jc-surface);
      color: var(--jc-text);
      font: inherit;
      font-size: 0.82rem;
    }
    .edge-step-name-field:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 1px;
    }
    .edge-step-name-field:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }
    .edge-seg {
      display: inline-flex;
      align-items: center;
      flex-shrink: 0;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 5px);
      background: var(--jc-surface);
      padding: 2px;
      gap: 2px;
    }
    .edge-seg-btn {
      font: inherit;
      font-size: 0.74rem;
      font-weight: 600;
      line-height: 1.2;
      padding: 4px 9px;
      border: none;
      border-radius: 3px;
      background: transparent;
      color: var(--jc-text-muted);
      cursor: pointer;
    }
    .edge-seg-btn:hover:not(:disabled):not(.active) {
      color: var(--jc-text);
      background: var(--jc-surface-2);
    }
    .edge-seg-btn.active {
      background: var(--jc-accent);
      color: #ffffff;
    }
    .edge-seg-btn.active.or {
      background: var(--jc-warn, #d97706);
      color: #ffffff;
    }
    .edge-seg-btn:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 1px;
    }
    .edge-seg-btn:disabled {
      cursor: default;
      opacity: 0.65;
    }
    .edge-step-empty {
      flex: 1 1 auto;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      gap: 10px;
      padding: 24px;
      text-align: center;
      border: 1px dashed var(--jc-border);
      border-radius: var(--jc-radius-sm, 6px);
      background: var(--jc-surface-2);
      color: var(--jc-text-muted);
    }
    .edge-steps-sidebar-empty {
      padding: 12px 8px;
      font-size: 0.78rem;
      color: var(--jc-text-muted);
      text-align: center;
    }
    .connector-section-box {
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 6px);
      padding: 8px 10px;
      background: var(--jc-surface-2);
      display: grid;
      gap: 8px;
    }
    .dialog-grid-2 {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px 12px;
      align-items: end;
    }
    @media (max-width: 640px) {
      .dialog-grid-2 {
        grid-template-columns: minmax(0, 1fr);
      }
    }
    details.dt-props-panel {
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 6px);
      padding: 6px 10px;
      background: var(--jc-surface-2);
    }
    details.dt-props-panel summary {
      cursor: pointer;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      font-size: var(--jc-text-sm, 13px);
      font-weight: 600;
      list-style: none;
    }
    details.dt-props-panel summary::-webkit-details-marker {
      display: none;
    }
    .dt-props-body {
      margin-block-start: 6px;
      display: grid;
      gap: 6px;
    }
    .dt-mode-bar {
      display: flex;
      align-items: center;
      gap: 16px;
      border: 0;
      margin: 0;
      padding: 0;
    }
    .dt-mode-bar label {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: var(--jc-text-sm, 13px);
      cursor: pointer;
    }
    .dt-mode-bar input[type="radio"] {
      accent-color: var(--jc-accent);
    }
    .dt-table-wrap {
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 6px);
      max-block-size: 200px;
      overflow: auto;
    }
    table.dt-table {
      width: 100%;
      border-collapse: collapse;
      font-size: var(--jc-text-sm, 13px);
    }
    table.dt-table th,
    table.dt-table td {
      padding: 6px 10px;
      border-block-end: 1px solid var(--jc-border);
      text-align: left;
      vertical-align: middle;
    }
    table.dt-table th {
      position: sticky;
      top: 0;
      background: var(--jc-surface-2);
      z-index: 1;
      font-weight: 600;
    }
    table.dt-table tr.selected {
      background: color-mix(in srgb, var(--jc-accent) 12%, transparent);
    }
    table.dt-table tbody tr {
      cursor: pointer;
    }
    .dt-split-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
      gap: 12px;
    }
    .dt-card {
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 6px);
      padding: 12px;
      display: grid;
      align-content: start;
      gap: 10px;
      background: var(--jc-surface);
    }
    .dt-card-head {
      display: flex;
      align-items: flex-end;
      justify-content: space-between;
      gap: 8px;
    }
    .dt-card-head jc-select {
      flex: 1;
      min-width: 140px;
    }
    .dt-scroll {
      max-block-size: 300px;
      overflow: auto;
      padding-inline-end: 2px;
    }
    .sr-only {
      position: absolute;
      clip-path: inset(50%);
      overflow: hidden;
      width: 1px;
      height: 1px;
      margin: -1px;
      padding: 0;
      border: 0;
      white-space: nowrap;
    }
    .side-panel h3 {
      margin: 0;
      font-size: var(--jc-text-sm, 13px);
    }
    .palette-item {
      display: grid;
      gap: 2px;
      padding: 6px 8px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      color: var(--jc-text);
      text-align: left;
      cursor: default;
      -webkit-user-select: none;
      user-select: none;
      font: inherit;
      font-size: var(--jc-text-xs, 12px);
    }
    .palette-item[draggable="true"] {
      cursor: grab;
    }
    .palette-item[draggable="true"]:active {
      cursor: grabbing;
    }
    .palette-item:hover {
      border-color: var(--jc-accent);
    }
    .palette-meta {
      color: var(--jc-text-muted);
      font-size: 11px;
    }
    @media (max-width: 960px) {
      .editor-grid {
        grid-template-columns: 1fr;
        overflow: visible;
      }
    }
    .debug-workspace {
      flex: 1 1 auto;
      min-block-size: 0;
      display: grid;
      grid-template-columns: minmax(300px, 38%) minmax(0, 1fr);
      gap: 10px;
      padding: 10px 14px;
      overflow: hidden;
    }
    @media (max-width: 960px) {
      .debug-workspace {
        grid-template-columns: minmax(0, 1fr);
        grid-template-rows: minmax(260px, 42%) minmax(360px, 1fr);
        overflow: auto;
      }
    }
    .debug-pane {
      display: flex;
      flex-direction: column;
      min-inline-size: 0;
      min-block-size: 0;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      overflow: hidden;
    }
    .debug-pane-head {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 7px 10px;
      border-block-end: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
    }
    .debug-pane-head h2 {
      margin: 0;
      font-size: 0.92rem;
      white-space: nowrap;
    }
    .debug-preset-bar {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      padding: 7px 10px;
      border-block-end: 1px solid var(--jc-border);
    }
    .debug-preset-btn {
      font: inherit;
      font-size: 0.74rem;
      font-weight: 600;
      padding: 3px 8px;
      border: 1px solid var(--jc-border);
      border-radius: 999px;
      background: var(--jc-surface-2);
      color: var(--jc-text);
      cursor: pointer;
    }
    .debug-preset-btn:hover {
      border-color: var(--jc-accent);
      color: var(--jc-accent);
    }
    .debug-input-meta {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px 12px;
      padding: 7px 10px;
      border-block-end: 1px solid var(--jc-border);
    }
    .debug-meta-field {
      display: flex;
      align-items: center;
      gap: 6px;
      min-inline-size: 0;
      flex: 1 1 140px;
    }
    .debug-meta-type {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      flex-shrink: 0;
    }
    .debug-input-view-toggle {
      margin-inline-start: auto;
    }
    .debug-meta-label {
      flex-shrink: 0;
      font-size: 0.76rem;
      font-weight: 600;
      color: var(--jc-text-muted);
    }
    .debug-native-select {
      box-sizing: border-box;
      block-size: 28px;
      min-inline-size: 0;
      flex: 1 1 auto;
      padding: 2px 8px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 5px);
      background: var(--jc-surface);
      color: var(--jc-text);
      font: inherit;
      font-size: 0.8rem;
    }
    .debug-native-select:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 1px;
    }
    .debug-target-select {
      max-inline-size: 460px;
    }
    .debug-input-body {
      flex: 1 1 auto;
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      overflow: hidden;
    }
    .debug-payload-area {
      flex: 1 1 auto;
      min-block-size: 0;
      inline-size: 100%;
      box-sizing: border-box;
      resize: none;
      border: 0;
      padding: 10px 12px;
      background: var(--jc-surface);
      color: var(--jc-text);
      font-family: var(--jc-font-mono);
      font-size: var(--jc-text-xs, 12px);
      line-height: 1.48;
      overflow: auto;
    }
    .debug-payload-area:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: -2px;
    }
    .debug-tree-scroll {
      flex: 1 1 auto;
      min-block-size: 0;
      overflow: auto;
      padding: 8px 10px;
    }
    .debug-run-bar {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 8px 10px;
      border-block-start: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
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
      color: var(--jc-err);
    }
    .debug-icon-btn.stop:hover:not(:disabled) {
      background: color-mix(in srgb, var(--jc-err) 12%, transparent);
    }
    .debug-step-sep {
      inline-size: 1px;
      block-size: 18px;
      background: var(--jc-border);
      margin-inline: 2px;
    }
    .debug-btn-icon {
      margin-inline-end: 5px;
    }
    .debug-trace-body {
      flex: 1 1 auto;
      min-block-size: 0;
      overflow: auto;
      display: flex;
      flex-direction: column;
      gap: 10px;
      padding: 10px;
    }
    .debug-empty {
      display: grid;
      gap: 6px;
      justify-items: center;
      text-align: center;
      padding: 28px 16px;
      color: var(--jc-text-muted);
      font-size: 0.85rem;
    }
    .debug-empty-fill {
      flex: 1 1 auto;
      display: grid;
      place-content: center;
      gap: 10px;
      text-align: center;
      padding: 24px 16px;
      color: var(--jc-text-muted);
      font-size: 0.85rem;
    }
    .debug-subhead {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .debug-subhead h3 {
      margin: 0;
      font-size: 0.82rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--jc-text-muted);
    }
    .debug-trace-list {
      display: grid;
      gap: 6px;
    }
    .debug-trace-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 7px 10px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 6px);
      background: var(--jc-surface);
      cursor: pointer;
      transition: border-color 120ms ease, background-color 120ms ease;
    }
    .debug-trace-item:hover {
      border-color: var(--jc-accent);
    }
    .debug-trace-item.selected {
      border-color: var(--jc-accent);
      background: color-mix(in srgb, var(--jc-accent) 8%, var(--jc-surface));
    }
    .debug-trace-main {
      display: flex;
      flex-direction: column;
      gap: 2px;
      min-inline-size: 0;
      flex: 1 1 auto;
    }
    .debug-trace-title {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      font-size: 0.83rem;
    }
    .debug-trace-idx {
      font-family: var(--jc-font-mono);
      font-size: 0.72rem;
      color: var(--jc-text-muted);
    }
    .debug-trace-preview {
      font-family: var(--jc-font-mono);
      font-size: 0.74rem;
      color: var(--jc-text-muted);
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .debug-trace-actions {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-shrink: 0;
    }
    .debug-detail-card {
      display: grid;
      gap: 8px;
      padding: 10px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 6px);
      background: var(--jc-surface-2);
    }
    .debug-meta-chips {
      display: flex;
      flex-wrap: wrap;
      gap: 5px;
    }
    .debug-meta-chip {
      font-family: var(--jc-font-mono);
      font-size: 0.72rem;
      padding: 2px 6px;
      border: 1px solid var(--jc-border);
      border-radius: 4px;
      background: var(--jc-surface);
    }
    .debug-output-card {
      display: grid;
      gap: 6px;
      padding: 8px 10px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 6px);
      background: var(--jc-surface-2);
    }
    .debug-output-pre {
      margin: 0;
      padding: 8px 10px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 5px);
      background: var(--jc-surface);
      font-family: var(--jc-font-mono);
      font-size: var(--jc-text-xs, 12px);
      line-height: 1.45;
      overflow: auto;
      max-block-size: 260px;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .debug-script-bar {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      padding: 7px 10px;
      border-block-end: 1px solid var(--jc-border);
      background: var(--jc-surface);
    }
    .debug-bp-strip {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      padding: 5px 10px;
      border-block-end: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
    }
    .debug-bp-chip {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 6px;
      border: 1px solid var(--jc-border);
      border-radius: 999px;
      background: var(--jc-surface);
      font-family: var(--jc-font-mono);
      font-size: 0.72rem;
    }
    .debug-bp-chip.disabled {
      opacity: 0.55;
    }
    .debug-bp-jump {
      font: inherit;
      padding: 0;
      border: 0;
      background: transparent;
      color: var(--jc-text);
      cursor: pointer;
    }
    .debug-bp-jump:hover {
      color: var(--jc-accent);
      text-decoration: underline;
    }
    .debug-bp-remove {
      font: inherit;
      font-size: 0.85rem;
      line-height: 1;
      padding: 0 2px;
      border: 0;
      background: transparent;
      color: var(--jc-text-muted);
      cursor: pointer;
    }
    .debug-bp-remove:hover {
      color: var(--jc-err);
    }
    .debug-bp-clear {
      margin-inline-start: auto;
      font: inherit;
      font-size: 0.72rem;
      font-weight: 600;
      padding: 2px 6px;
      border: 0;
      border-radius: 4px;
      background: transparent;
      color: var(--jc-text-muted);
      cursor: pointer;
    }
    .debug-bp-clear:hover {
      color: var(--jc-err);
      background: color-mix(in srgb, var(--jc-err) 10%, transparent);
    }
    .debug-code-fill {
      flex: 1 1 auto;
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      overflow: hidden;
      padding: 8px 10px;
    }
    .debug-paused-drawer {
      flex-shrink: 0;
      block-size: 210px;
      display: flex;
      flex-direction: column;
      border-block-start: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
      overflow: hidden;
    }
    .debug-drawer-head {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 5px 10px;
      border-block-end: 1px solid var(--jc-border);
      background: var(--jc-surface);
    }
    .debug-drawer-body {
      flex: 1 1 auto;
      min-block-size: 0;
      overflow: auto;
      display: flex;
      flex-direction: column;
      gap: 6px;
      padding: 8px 10px;
    }
    .debug-watch-row {
      display: flex;
      align-items: center;
      gap: 6px;
    }
    .debug-watch-input {
      flex: 1 1 auto;
      min-inline-size: 0;
      block-size: 28px;
      box-sizing: border-box;
      padding: 2px 8px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 5px);
      background: var(--jc-surface);
      color: var(--jc-text);
      font-family: var(--jc-font-mono);
      font-size: 0.78rem;
    }
    .debug-var-list {
      margin: 0;
      padding-left: 16px;
      font-family: var(--jc-font-mono);
      font-size: var(--jc-text-xs, 12px);
      line-height: 1.5;
    }
  `;

  constructor() {
    super();
    this.flowId = "";
    this.flow = null;
    this.revisions = [];
    this.name = "";
    this.description = "";
    this.group = "";
    this.tagsText = "";
    this.enabled = false;
    this.comment = "";
    this.spec = createDefaultDefinition();
    this.ui = {};
    this.yamlText = "";
    this.activeTab = "canvas";
    this.dirty = false;
    this.saving = false;
    this.validationErrors = [];
    this.selectedRevision = null;
    this.conflictFlow = null;
    this.diffChangesOnly = false;
    this.diffActiveHunk = 0;
    this.runtimeStatus = null;
    this.runtimeBusy = false;
    this.selectedNodeId = "";
    this.scriptPayload = DEBUG_SAMPLE_PRESETS[0].payload;
    this.lintResult = null;
    this.connectors = [];
    this.connectorsLoading = false;
    this.connectorsError = "";
    this.dataTypes = [];
    this.dataTypesDialogOpen = false;
    this.settingsDialogOpen = false;
    this.dataTypesEditMode = "single";
    this.dataTypesSelectedNodeId = "";
    this.paletteQuery = "";
    this.breakpointsByTarget = {};
    this.selectedScriptTarget = "";
    this.selectedHookRole = "preprocess";
    this.libraries = [];
    this.simInputNodeId = "";
    this.debugSession = null;
    this.debugBusy = false;
    this.debugWatchExpr = "";
    this.debugWatchResult = null;
    this.debugRightTab = "trace";
    this.debugInputView = "raw";
    this.debugOutputView = "raw";
    this.debugPauseTab = "locals";
    this.selectedTraceIdx = -1;
    this.editingNodeId = "";
    this.editingEdge = null;
    this.edgeDialogTab = "transformer";
    this.edgeEditorMode = "code";
    this.edgeName = "";
    this.edgeDescription = "";
    this.edgePriority = 0;
    this.edgeWaitForPrevious = false;
    this.edgeErrorAction = "continue";
    this.edgeFilters = [];
    this.edgeTransformers = [];
    this.selectedEdgeFilterIdx = 0;
    this.selectedEdgeTransformerIdx = 0;
    this.edgeEnabled = true;
    this.pendingDelete = null;
    this.pendingScriptAction = null;
    this.pendingRollback = null;
    this.confirmDiscard = false;
    this.confirmUndeploy = false;
    this.validatedSpecSnapshot = "";
    this.templateToggleOverrides = {};
    this.nodeDialogTab = "settings";
  }

  private get dagScriptTargets(): DagScriptTarget[] {
    return listDagScriptTargets(this.spec, this.libraries);
  }

  private get flowHookTargets(): DagScriptTarget[] {
    return this.dagScriptTargets.filter((t) => t.scope === "flow");
  }

  private get activeHookTarget(): DagScriptTarget | undefined {
    return this.flowHookTargets.find((t) => t.role === this.selectedHookRole) ?? this.flowHookTargets[0];
  }

  private get activeHookBreakpoints(): number[] {
    const key = targetKey("flow", "", this.selectedHookRole);
    const list = this.breakpointsByTarget[key] ?? [];
    return list.filter((b) => b.enabled).map((b) => b.line);
  }

  private get activeHookDebugLine(): number | null {
    const sess = this.debugSession;
    if (!sess || sess.state !== "paused" || !sess.paused) return null;
    const t = sess.paused.target;
    if (t.scope !== "flow" || t.role !== this.selectedHookRole) return null;
    return t.line;
  }

  private onHookCodeEdited(nextCode: string) {
    const key = targetKey("flow", "", this.selectedHookRole);
    this.spec = applyTargetCodeToDefinition(this.spec, key, nextCode);
    this.dirty = true;
  }

  private onHookLanguageChanged(nextLang: string) {
    const role = this.selectedHookRole as keyof NonNullable<Definition["scripts"]>;
    const prevScripts = { ...(this.spec.scripts ?? {}) };
    const prev = prevScripts[role];
    if (!nextLang && !(prev?.script ?? "").trim()) {
      delete prevScripts[role];
    } else {
      prevScripts[role] = {
        ...(prev ?? { script: "" }),
        language: nextLang || undefined,
      };
    }
    this.spec = { ...this.spec, scripts: prevScripts };
    this.dirty = true;
  }

  private handleBreakpointsChangedForHook(lines: number[]) {
    const key = targetKey("flow", "", this.selectedHookRole);
    const existing = new Map((this.breakpointsByTarget[key] ?? []).map((b) => [b.line, b]));
    const updated: BreakpointTarget[] = lines.map((line) => {
      const prev = existing.get(line);
      return {
        scope: "flow",
        node_id: undefined,
        role: this.selectedHookRole,
        line,
        condition: prev?.condition ?? "",
        enabled: true,
      };
    });
    this.breakpointsByTarget = {
      ...this.breakpointsByTarget,
      [key]: updated,
    };
    void this.syncLiveBreakpoints();
  }

  private async runHookLint() {
    const s = this.services;
    const target = this.activeHookTarget;
    if (!s || !target) return;
    try {
      this.lintResult = await s.api.lintScript({
        kind: target.scriptKind,
        language: target.language,
        code: target.code,
      });
      s.toasts.push(
        this.lintResult.valid ? "Hook lint passed." : "Hook lint reported findings.",
        this.lintResult.valid ? "ok" : "warn",
      );
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Hook lint failed", "err");
    }
  }

  private get activeScriptTargetKey(): string {
    const all = this.dagScriptTargets;
    if (this.selectedScriptTarget && all.some((t) => t.key === this.selectedScriptTarget)) {
      return this.selectedScriptTarget;
    }
    const populated = all.find((t) => t.code.trim() !== "");
    if (populated) return populated.key;
    if (all[0]) return all[0].key;
    if (this.selectedNodeId) return targetKey("node", this.selectedNodeId, "transformer");
    return targetKey("flow", "", "preprocess");
  }

  private get activeScriptTarget(): DagScriptTarget | undefined {
    const key = this.activeScriptTargetKey;
    return this.dagScriptTargets.find((t) => t.key === key);
  }

  private get activeBreakpoints(): number[] {
    const list = this.breakpointsByTarget[this.activeScriptTargetKey] ?? [];
    return list.filter((b) => b.enabled).map((b) => b.line);
  }

  private breakpointTargetKey(t: {
    scope: "flow" | "node" | "edge" | "library";
    node_id?: string;
    edge_from?: string;
    edge_to?: string;
    role: string;
  }): string {
    if (t.scope === "edge") {
      return targetKey("edge", `${t.edge_from ?? ""}->${t.edge_to ?? ""}`, t.role);
    }
    return targetKey(t.scope, t.node_id ?? "", t.role);
  }

  private get activeDebugLine(): number | null {
    const sess = this.debugSession;
    if (!sess || sess.state !== "paused" || !sess.paused) return null;
    const pausedKey = this.breakpointTargetKey(sess.paused.target);
    return pausedKey === this.activeScriptTargetKey ? sess.paused.target.line : null;
  }

  private selectScriptTargetKey(key: string) {
    this.selectedScriptTarget = key;
    const parsed = parseTargetKey(key);
    if (parsed.scope === "node") {
      this.selectedNodeId = parsed.nodeId;
    }
  }

  private resolveInputInboundType(nodeId: string): string {
    const nodes = this.spec.nodes ?? [];
    const node =
      nodes.find((n) => n.id === nodeId) ??
      nodes.find((n) => n.kind === "input");
    if (!node) return "raw";
    return (
      node.inbound_type ||
      defaultNodeDataTypes("input", node.type, this.findConnectorDesc(node.type, node.kind)).inbound_type ||
      "raw"
    );
  }

  private syncDebugSampleForInput(nodeId?: string, forceSample = false) {
    const nextType = this.resolveInputInboundType(nodeId ?? this.simInputNodeId);
    if (forceSample || isBuiltInSamplePayload(this.scriptPayload)) {
      this.scriptPayload = defaultSampleForInboundType(nextType);
    }
    if (!isLikelyHL7(this.scriptPayload)) {
      this.debugInputView = "raw";
    }
  }

  private selectDefaultScriptTargetForInput(inputNodeId?: string) {
    const target = pickDefaultScriptTargetForInput(
      this.spec,
      this.dagScriptTargets,
      inputNodeId ?? this.simInputNodeId,
    );
    if (target) {
      this.selectedScriptTarget = target.key;
    }
  }

  private applySamplePreset(presetId: string) {
    const preset = DEBUG_SAMPLE_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    this.scriptPayload = preset.payload;
    if (!isLikelyHL7(preset.payload)) {
      this.debugInputView = "raw";
    }
  }

  private openEditForTargetKey(key: string) {
    const parsed = parseTargetKey(key);
    if (parsed.scope === "edge") {
      this.openEdgeEditor(parsed.edgeFrom, parsed.edgeTo);
      if (parsed.role === "filter" || parsed.role.startsWith("filter:")) {
        this.edgeDialogTab = "filter";
        if (parsed.role.startsWith("filter:")) {
          const idx = Number(parsed.role.slice("filter:".length));
          if (Number.isInteger(idx) && idx >= 0 && idx < this.edgeFilters.length) {
            this.selectedEdgeFilterIdx = idx;
          }
        }
      } else {
        this.edgeDialogTab = "transformer";
        if (parsed.role.startsWith("transformer:")) {
          const idx = Number(parsed.role.slice("transformer:".length));
          if (Number.isInteger(idx) && idx >= 0 && idx < this.edgeTransformers.length) {
            this.selectedEdgeTransformerIdx = idx;
          }
        }
      }
      return;
    }
    if (parsed.scope === "node") {
      this.openNodeSettings(parsed.nodeId);
      if (parsed.role === "response_transformer") {
        this.nodeDialogTab = "ack";
      }
      return;
    }
    if (parsed.scope === "flow") {
      const r = parsed.role;
      if (r === "preprocess" || r === "postprocess" || r === "on_deploy" || r === "on_undeploy") {
        this.selectedHookRole = r;
      }
      this.activeTab = "hooks";
      return;
    }
    if (parsed.scope === "library") {
      void this.services?.router.navigate("/libraries");
    }
  }

  private openEditForTraceStep(tr: DebugNodeTrace) {
    if (tr.node_kind === "flow") {
      this.openEditForTargetKey(targetKey("flow", "", tr.role));
      return;
    }
    const isFilter = tr.role === "filter" || tr.role.startsWith("filter:");
    const isXform = tr.role === "transformer" || tr.role.startsWith("transformer:");
    if (isFilter || isXform) {
      const incoming = (this.spec.edges ?? []).filter((e) => e.to === tr.node_id);
      const preferred =
        incoming.find((e) =>
          isFilter
            ? (e.filters?.length ?? 0) > 0 || Boolean(e.filter?.script?.trim())
            : (e.transformers?.length ?? 0) > 0 || Boolean(e.transformer?.script?.trim()),
        ) ?? incoming[0];
      if (preferred) {
        this.openEditForTargetKey(targetKey("edge", `${preferred.from}->${preferred.to}`, tr.role));
        return;
      }
    }
    this.openEditForTargetKey(targetKey("node", tr.node_id, tr.role));
  }

  private toggleBreakpointForActiveTarget(line: number) {
    const key = this.activeScriptTargetKey;
    const parsed = parseTargetKey(key);
    const list = this.breakpointsByTarget[key] ?? [];
    const existing = list.find((b) => b.line === line);
    let next: BreakpointTarget[];
    if (existing && existing.enabled) {
      next = list.filter((b) => b.line !== line);
    } else if (existing) {
      next = list.map((b) => (b.line === line ? { ...b, enabled: true } : b));
    } else {
      next = [
        ...list,
        {
          scope: parsed.scope,
          node_id: parsed.scope === "node" ? parsed.nodeId : undefined,
          edge_from: parsed.scope === "edge" ? parsed.edgeFrom : undefined,
          edge_to: parsed.scope === "edge" ? parsed.edgeTo : undefined,
          role: parsed.role,
          line,
          condition: "",
          enabled: true,
        },
      ].sort((a, b) => a.line - b.line);
    }
    const copy = { ...this.breakpointsByTarget };
    if (next.length === 0) {
      delete copy[key];
    } else {
      copy[key] = next;
    }
    this.breakpointsByTarget = copy;
    void this.syncLiveBreakpoints();
  }

  private clearAllBreakpoints() {
    this.breakpointsByTarget = {};
    void this.syncLiveBreakpoints();
  }

  private removeBreakpoint(key: string, line: number) {
    const next = (this.breakpointsByTarget[key] ?? []).filter((b) => b.line !== line);
    const copy = { ...this.breakpointsByTarget };
    if (next.length === 0) {
      delete copy[key];
    } else {
      copy[key] = next;
    }
    this.breakpointsByTarget = copy;
    void this.syncLiveBreakpoints();
  }

  private toggleBreakpointEnabled(key: string, line: number) {
    const next = (this.breakpointsByTarget[key] ?? []).map((b) =>
      b.line === line ? { ...b, enabled: !b.enabled } : b,
    );
    this.breakpointsByTarget = { ...this.breakpointsByTarget, [key]: next };
    void this.syncLiveBreakpoints();
  }

  private async syncLiveBreakpoints() {
    const s = this.services;
    const sess = this.debugSession;
    if (!s || !sess || (sess.state !== "paused" && sess.state !== "running")) return;
    try {
      this.debugSession = await s.api.updateDebugBreakpoints(sess.id, flattenBreakpoints(this.breakpointsByTarget));
    } catch {
      // Ignore transient sync errors
    }
  }

  private applyDebugSessionView(view: DebugSessionView) {
    this.debugSession = view;
    if (view.state === "paused" && view.paused) {
      const key = this.breakpointTargetKey(view.paused.target);
      this.selectScriptTargetKey(key);
      this.debugRightTab = "debugger";
    } else if (view.state === "completed" || view.state === "error") {
      const trace = view.trace ?? [];
      this.selectedTraceIdx = trace.length > 0 ? trace.length - 1 : -1;
      this.debugRightTab = "trace";
    }
  }

  private async startDagDebugSimulation(mode: "run" | "debug") {
    const s = this.services;
    if (!s || !this.flow || this.debugBusy) return;
    this.debugBusy = true;
    this.debugWatchResult = null;
    this.selectedTraceIdx = -1;
    const bps = mode === "debug" ? flattenBreakpoints(this.breakpointsByTarget) : [];
    this.debugRightTab = mode === "debug" ? "debugger" : "trace";
    try {
      const firstInput = (this.spec.nodes ?? []).find((n) => n.kind === "input");
      const inputId = this.simInputNodeId || firstInput?.id || "";
      const view = await s.api.startDebugSession(this.flow.id, {
        spec: this.spec as unknown as Record<string, unknown>,
        input_node_id: inputId || undefined,
        inbound_type: this.resolveInputInboundType(inputId),
        payload: this.scriptPayload,
        breakpoints: bps,
        stop_on_entry: mode === "debug" && bps.length === 0,
      });
      this.applyDebugSessionView(view);
      s.toasts.push(
        `${mode === "debug" ? "Debug session" : "Flow run"} ${view.state}.`,
        view.state === "error" ? "err" : "ok",
      );
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Failed to start flow run", "err");
    } finally {
      this.debugBusy = false;
    }
  }

  private async sendDagDebugCommand(cmd: DebugCommand) {
    const s = this.services;
    const sess = this.debugSession;
    if (!s || !sess || this.debugBusy) return;
    this.debugBusy = true;
    try {
      const view = await s.api.sendDebugCommand(sess.id, cmd);
      this.applyDebugSessionView(view);
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : `Debug ${cmd} failed`, "err");
    } finally {
      this.debugBusy = false;
    }
  }

  private async runDebugWatchEval() {
    const s = this.services;
    const sess = this.debugSession;
    const expr = this.debugWatchExpr.trim();
    if (!s || !sess || !expr) return;
    try {
      this.debugWatchResult = await s.api.evalDebugExpression(sess.id, expr);
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Watch eval failed", "err");
    }
  }

  private async stopDagDebugSession() {
    const s = this.services;
    const sess = this.debugSession;
    if (!s || !sess) return;
    try {
      this.debugSession = await s.api.stopDebugSession(sess.id);
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Stop debug failed", "err");
    }
  }

  private get services(): AppServices | undefined {
    return this.svc.value;
  }

  connectedCallback() {
    super.connectedCallback();
    const s = this.services;
    if (s) {
      this.removeLeaveHook = s.router.addBeforeLeave(() => {
        if (!this.dirty) return true;
        s.toasts.push("Save or discard edits before leaving this flow.", "warn");
        return false;
      });
      this.ensureCatalogsLoaded();
      for (const evType of ["debug.paused", "debug.resumed", "debug.completed", "debug.error", "debug.stopped"]) {
        this.unsubscribeDebugSSE.push(
          s.events.subscribe(evType, (payload: unknown) => {
            const view = payload as DebugSessionView | null;
            if (view && this.debugSession && view.id === this.debugSession.id) {
              this.applyDebugSessionView(view);
            }
          }),
        );
      }
      this.unsubscribeDebugSSE.push(
        s.events.subscribe("flow.status", (payload: unknown) => {
          const st = payload as Partial<FlowRuntimeStatus> | null;
          if (st && typeof st.flow_id === "string" && st.flow_id === this.flowId && st.stats != null) {
            this.runtimeStatus = st as FlowRuntimeStatus;
          }
        }),
      );
      this.unsubscribeDebugSSE.push(
        s.events.subscribe("flow.undeployed", (payload: unknown) => {
          const data = payload as { flow_id?: string } | null;
          if (data?.flow_id === this.flowId) {
            void this.refreshRuntimeStatus();
          }
        }),
      );
    }
  }

  disconnectedCallback() {
    super.disconnectedCallback();
    this.removeLeaveHook?.();
    this.removeLeaveHook = null;
    for (const off of this.unsubscribeDebugSSE) off();
    this.unsubscribeDebugSSE = [];
  }

  updated(changed: Map<string, unknown>) {
    if (changed.has("flowId") && this.flowId) {
      void this.loadFlow();
    }
    if (this.activeTab === "debug") {
      const inputSel = this.renderRoot.querySelector("select.debug-input-select") as HTMLSelectElement | null;
      if (inputSel) {
        const firstInputId = (this.spec.nodes ?? []).find((n) => n.kind === "input")?.id ?? "";
        const wantInput = this.simInputNodeId || firstInputId;
        if (wantInput && inputSel.value !== wantInput) {
          inputSel.value = wantInput;
        }
      }
      const targetSel = this.renderRoot.querySelector("select.debug-target-select") as HTMLSelectElement | null;
      if (targetSel) {
        const wantTarget = this.activeScriptTargetKey;
        if (wantTarget && targetSel.value !== wantTarget) {
          targetSel.value = wantTarget;
        }
      }
    }
  }

  private applyLoadedFlow(fl: Flow) {
    const isDifferentFlow = this.flow?.id !== fl.id;
    this.flow = fl;
    if (isDifferentFlow) {
      this.runtimeStatus = null;
    }
    this.name = fl.name;
    this.description = fl.description ?? "";
    this.group = fl.group ?? "";
    this.tagsText = (fl.tags ?? []).join(", ");
    this.enabled = fl.enabled;
    this.spec = structuredClone(fl.spec);
    this.ui = fl.ui ? structuredClone(fl.ui) : {};
    this.comment = "";
    this.editingNodeId = "";
    this.editingEdge = null;
    this.pendingDelete = null;
    this.pendingScriptAction = null;
    this.pendingRollback = null;
    this.confirmDiscard = false;
    this.confirmUndeploy = false;
    this.settingsDialogOpen = false;
    this.validatedSpecSnapshot = JSON.stringify(fl.spec);
    this.templateToggleOverrides = {};
    this.nodeDialogTab = "settings";
    this.lintResult = null;
    this.dirty = false;
    this.validationErrors = [];
    this.conflictFlow = null;
    this.history.clear();
    const firstInput = (fl.spec.nodes ?? []).find((n) => n.kind === "input");
    this.simInputNodeId = firstInput?.id ?? "";
    if (firstInput) {
      this.syncDebugSampleForInput(firstInput.id, isDifferentFlow);
    }
    const targets = listDagScriptTargets(fl.spec, this.libraries);
    const defaultTarget = pickDefaultScriptTargetForInput(fl.spec, targets, this.simInputNodeId);
    if (defaultTarget) {
      this.selectedScriptTarget = defaultTarget.key;
    }
  }

  private discardChanges() {
    if (!this.flow) return;
    this.applyLoadedFlow(this.flow);
    this.services?.toasts.push("Discarded unsaved changes.", "info");
  }

  private async loadFlow() {
    const s = this.services;
    if (!s || !this.flowId) return;
    this.ensureCatalogsLoaded();
    try {
      const fl = await s.flows.loadOne(this.flowId);
      this.applyLoadedFlow(fl);
      const revResp = await s.api.listFlowRevisions(this.flowId);
      this.revisions = revResp.items ?? [];
      this.selectedRevision = this.revisions[1] ?? this.revisions[0] ?? null;
      this.diffActiveHunk = 0;
      void this.refreshRuntimeStatus();
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Failed to load flow", "err");
    }
  }

  private async refreshRuntimeStatus() {
    const s = this.services;
    if (!s || !this.flowId) return;
    try {
      this.runtimeStatus = await s.api.getFlowStatus(this.flowId);
    } catch {
      // Preserve last known runtime status on transient errors/timeouts so UI doesn't falsely show NOT DEPLOYED.
    }
  }

  private async runRuntimeAction(action: "deploy" | "start" | "pause" | "stop" | "undeploy") {
    const s = this.services;
    if (!s || !this.flow || this.runtimeBusy) return;
    this.runtimeBusy = true;
    try {
      if (action === "deploy") {
        this.runtimeStatus = await s.api.deployFlow(this.flow.id);
        const state = (this.runtimeStatus?.state ?? "").toUpperCase();
        if (state === "STARTED") {
          s.toasts.push(`Flow deployed (rev ${this.flow.revision}) and started.`, "ok");
        } else {
          s.toasts.push(`Flow deployed (rev ${this.flow.revision}) in stopped state.`, "ok");
        }
        return;
      } else if (action === "start") {
        this.runtimeStatus = await s.api.startFlow(this.flow.id);
      } else if (action === "pause") {
        this.runtimeStatus = await s.api.pauseFlow(this.flow.id);
      } else if (action === "stop") {
        this.runtimeStatus = await s.api.stopFlow(this.flow.id);
      } else {
        await s.api.undeployFlow(this.flow.id);
        await this.refreshRuntimeStatus();
      }
      s.toasts.push(`Flow ${action} completed.`, "ok");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : `Flow ${action} failed`, "err");
    } finally {
      this.runtimeBusy = false;
    }
  }

  private setSpec(next: Definition, label = "Edit DAG", coalesceKey?: string) {
    this.history.push({ label, key: coalesceKey, before: this.spec, after: next });
    this.spec = next;
    this.dirty = true;
    this.syncDebugSampleForInput();
  }

  private undoSpec() {
    const prev = this.history.undo();
    if (!prev) return;
    this.spec = prev;
    this.dirty = true;
  }

  private redoSpec() {
    const nxt = this.history.redo();
    if (!nxt) return;
    this.spec = nxt;
    this.dirty = true;
  }

  private onPaletteDragStart(e: DragEvent, c: ConnectorDescriptorRecord) {
    this.draggingConnector = c;
    if (e.dataTransfer) {
      e.dataTransfer.effectAllowed = "copy";
      e.dataTransfer.setData("application/x-jc-connector", JSON.stringify({ type: c.type, kind: c.kind }));
      e.dataTransfer.setData("text/plain", c.type);
    }
  }

  private renderLuaCodeField: CodeFieldRenderer = (field, value, onChange, readonly) => {
    const editingNode = this.editingNodeId
      ? (this.spec.nodes ?? []).find((n) => n.id === this.editingNodeId)
      : undefined;
    const scriptContext: LuaScriptContext =
      editingNode?.type === "script-source"
        ? "script_source"
        : editingNode?.type === "script-dest"
          ? "script_dest"
          : "any";
    const props = (editingNode?.properties ?? {}) as Record<string, unknown>;
    const propLang = typeof props.language === "string" ? props.language : "";
    const nodeLang = resolveScriptLanguage(this.spec.script_language, propLang);
    return html`
      <jc-code-editor
        fill
        .label=${field.required ? `${field.label} *` : field.label}
        .language=${nodeLang}
        .value=${value}
        .scriptContext=${scriptContext}
        ?readonly=${readonly}
        @jc-input=${(ev: CustomEvent<{ value: string }>) => onChange(ev.detail.value)}
      ></jc-code-editor>
    `;
  };

  private toSchemaFields(fields?: ConnectorFieldSchemaRecord[]): SchemaFieldDef[] {
    return (fields ?? []).map((f) => ({
      name: f.name,
      type: f.type,
      label: f.label,
      required: f.required,
      default: f.default,
      enum: f.enum,
      options: f.options,
      group: f.group,
      help: f.help,
      visible_when: f.visible_when,
      warning_when: f.warning_when,
      warning_message: f.warning_message,
    }));
  }

  private findConnectorDesc(type?: string, kind?: string): ConnectorDescriptorRecord | undefined {
    const t = (type ?? "").toLowerCase().trim();
    const k = (kind ?? "").toLowerCase().trim();
    if (!t) return undefined;
    return (
      (k ? this.connectors.find((c) => c.type.toLowerCase() === t && c.kind.toLowerCase() === k) : undefined) ??
      this.connectors.find((c) => c.type.toLowerCase() === t)
    );
  }

  private ensureCatalogsLoaded(forceConnectors = false, requiredNode?: { type: string; kind: string }) {
    const s = this.services;
    if (!s) return;
    if ((this.connectors.length === 0 || forceConnectors) && !this.connectorsLoading) {
      this.connectorsLoading = true;
      this.connectorsError = "";
      void s.api
        .listConnectors()
        .then((res) => {
          this.connectors = res.items ?? [];
        })
        .catch((err) => {
          this.connectorsError = err instanceof Error ? err.message : "Failed to load connector schemas";
        })
        .finally(() => {
          this.connectorsLoading = false;
        });
    } else if (requiredNode && !this.connectorsLoading && !this.findConnectorDesc(requiredNode.type, requiredNode.kind)) {
      this.connectorsLoading = true;
      this.connectorsError = "";
      void s.api
        .getConnectorSchema(requiredNode.type, requiredNode.kind)
        .then((desc) => {
          if (desc) {
            const exists = this.connectors.some(
              (c) => c.type.toLowerCase() === desc.type.toLowerCase() && c.kind.toLowerCase() === desc.kind.toLowerCase(),
            );
            this.connectors = exists
              ? this.connectors.map((c) =>
                  c.type.toLowerCase() === desc.type.toLowerCase() && c.kind.toLowerCase() === desc.kind.toLowerCase()
                    ? desc
                    : c,
                )
              : [...this.connectors, desc];
          }
        })
        .catch((err) => {
          this.connectorsError = err instanceof Error ? err.message : "Failed to load connector schema";
        })
        .finally(() => {
          this.connectorsLoading = false;
        });
    }
    if (this.dataTypes.length === 0 && !this.loadingDataTypes) {
      this.loadingDataTypes = true;
      void s.api
        .listDataTypes()
        .then((res) => {
          this.dataTypes = res.items ?? [];
        })
        .catch(() => undefined)
        .finally(() => {
          this.loadingDataTypes = false;
        });
    }
    if (this.libraries.length === 0 && !this.loadingLibraries) {
      this.loadingLibraries = true;
      void s.api
        .listLibraries()
        .then((res) => {
          this.libraries = res.items ?? [];
        })
        .catch(() => undefined)
        .finally(() => {
          this.loadingLibraries = false;
        });
    }
  }

  private findDataTypeDesc(dt?: string): DataTypeDescriptorRecord | undefined {
    const key = (dt ?? "").toLowerCase().trim();
    if (!key) return undefined;
    return this.dataTypes.find((d) => d.type.toLowerCase() === key);
  }

  private openDataTypesDialog() {
    this.ensureCatalogsLoaded();
    const nodes = this.spec.nodes ?? [];
    if (!this.dataTypesSelectedNodeId || !nodes.some((n) => n.id === this.dataTypesSelectedNodeId)) {
      this.dataTypesSelectedNodeId = this.selectedNodeId && nodes.some((n) => n.id === this.selectedNodeId)
        ? this.selectedNodeId
        : (nodes[0]?.id ?? "");
    }
    this.dataTypesDialogOpen = true;
  }

  private updateDataTypeBulkOrSingle(
    targetNodeId: string,
    direction: "inbound" | "outbound",
    nextType: string,
  ) {
    const isBulk = this.dataTypesEditMode === "bulk";
    this.setSpec(
      {
        ...this.spec,
        nodes: (this.spec.nodes ?? []).map((n) => {
          const applies = isBulk
            ? direction === "inbound"
              ? n.kind === "input"
              : true
            : n.id === targetNodeId;
          if (!applies) return n;
          if (direction === "inbound") {
            if (n.kind !== "input") return n;
            return { ...n, inbound_type: nextType, inbound_properties: undefined };
          }
          return {
            ...n,
            outbound_type: nextType || undefined,
            outbound_properties: undefined,
          };
        }),
      },
      isBulk ? `Bulk set ${direction} data type` : `Set ${targetNodeId} ${direction} data type`,
    );
  }

  private updateDataTypePropsBulkOrSingle(
    targetNodeId: string,
    direction: "inbound" | "outbound",
    nextProps: Record<string, unknown> | undefined,
  ) {
    const isBulk = this.dataTypesEditMode === "bulk";
    const clone = () => (nextProps ? structuredClone(nextProps) : undefined);
    this.setSpec(
      {
        ...this.spec,
        nodes: (this.spec.nodes ?? []).map((n) => {
          const applies = isBulk
            ? direction === "inbound"
              ? n.kind === "input"
              : true
            : n.id === targetNodeId;
          if (!applies) return n;
          if (direction === "inbound") {
            if (n.kind !== "input") return n;
            return { ...n, inbound_properties: clone() };
          }
          return { ...n, outbound_properties: clone() };
        }),
      },
      isBulk ? `Bulk edit ${direction} data type properties` : `Edit ${targetNodeId} ${direction} data type properties`,
    );
  }

  private addPaletteConnector(c: ConnectorDescriptorRecord, pos?: { x: number; y: number }) {
    const existing = new Set((this.spec.nodes ?? []).map((n) => n.id));
    let n = 1;
    while (existing.has(`${c.type}-${n}`)) n++;
    const id = `${c.type}-${n}`;
    const kind = c.kind === "input" || c.kind === "output" ? c.kind : "internal";
    this.setSpec(
      addFlowNode(this.spec, {
        id,
        name: c.label,
        kind,
        type: c.type,
        ...defaultNodeDataTypes(kind, c.type, c),
        enabled: true,
        properties: c.defaults ? structuredClone(c.defaults) : {},
      }),
      `Add ${c.type}`,
    );
    if (pos) {
      this.ui = mergeNodePosition(this.ui, id, pos);
    }
    this.selectedNodeId = id;
  }

  private updateSelectedNodeProps(nextProps: Record<string, unknown>) {
    if (!this.selectedNodeId) return;
    this.updateNodeById(
      this.selectedNodeId,
      (n) => ({ ...n, properties: nextProps }),
      `Edit ${this.selectedNodeId} properties`,
      `props:${this.selectedNodeId}`,
    );
  }

  private updateNodeById(
    nodeId: string,
    updater: (n: NonNullable<Definition["nodes"]>[number]) => NonNullable<Definition["nodes"]>[number],
    label: string,
    coalesceKey?: string,
  ) {
    const nodes = (this.spec.nodes ?? []).map((n) => (n.id === nodeId ? updater(n) : n));
    this.setSpec({ ...this.spec, nodes }, label, coalesceKey);
  }

  private closeNodeSettings() {
    if (this.editingNodeId && this.editingNodeId in this.templateToggleOverrides) {
      const next = { ...this.templateToggleOverrides };
      delete next[this.editingNodeId];
      this.templateToggleOverrides = next;
    }
    this.editingNodeId = "";
    this.nodeDialogTab = "settings";
  }

  private openNodeSettings(nodeId: string) {
    this.selectedNodeId = nodeId;
    this.editingNodeId = nodeId;
    this.nodeDialogTab = "settings";
    const node = (this.spec.nodes ?? []).find((n) => n.id === nodeId);
    this.ensureCatalogsLoaded(false, node ? { type: node.type, kind: node.kind } : undefined);
  }

  private openEdgeEditor(from: string, to: string) {
    const edge = (this.spec.edges ?? []).find((e) => e.from === from && e.to === to);
    const dst = (this.spec.nodes ?? []).find((n) => n.id === to);
    this.editingEdge = { from, to };
    this.edgeName = edge?.name ?? "";
    this.edgeDescription = edge?.description ?? "";
    this.edgePriority = edge?.priority ?? 0;
    this.edgeWaitForPrevious = Boolean(edge?.wait_for_previous);
    this.edgeErrorAction = edge?.error_action || "continue";
    this.edgeFilters = extractEdgeSteps(edge, dst, "filter");
    this.edgeTransformers = extractEdgeSteps(edge, dst, "transformer");
    this.selectedEdgeFilterIdx = 0;
    this.selectedEdgeTransformerIdx = 0;
    this.edgeEnabled = edge?.enabled !== false;
    this.edgeDialogTab = this.edgeFilters.length > 0
      ? "filter"
      : this.edgeTransformers.length > 0
        ? "transformer"
        : "settings";
    this.edgeEditorMode = "code";
  }

  private updateEdgeStep(kind: EdgeStepKind, index: number, patch: Partial<EditableEdgeStep>) {
    if (kind === "filter") {
      this.edgeFilters = this.edgeFilters.map((st, i) => (i === index ? { ...st, ...patch } : st));
    } else {
      this.edgeTransformers = this.edgeTransformers.map((st, i) => (i === index ? { ...st, ...patch } : st));
    }
  }

  private handleAddEdgeStep(kind: EdgeStepKind) {
    const effectiveLang = normalizeScriptLanguage(this.spec.script_language);
    if (kind === "filter") {
      const res = addEdgeStep(this.edgeFilters, "filter", undefined, "", effectiveLang);
      this.edgeFilters = res.steps;
      this.selectedEdgeFilterIdx = res.selectedIdx;
    } else {
      const res = addEdgeStep(this.edgeTransformers, "transformer", undefined, "", effectiveLang);
      this.edgeTransformers = res.steps;
      this.selectedEdgeTransformerIdx = res.selectedIdx;
    }
    this.edgeEditorMode = "code";
  }

  private handleMoveEdgeStep(kind: EdgeStepKind, index: number, delta: -1 | 1) {
    if (kind === "filter") {
      const res = moveEdgeStep(this.edgeFilters, index, delta);
      this.edgeFilters = res.steps;
      this.selectedEdgeFilterIdx = res.selectedIdx;
    } else {
      const res = moveEdgeStep(this.edgeTransformers, index, delta);
      this.edgeTransformers = res.steps;
      this.selectedEdgeTransformerIdx = res.selectedIdx;
    }
  }

  private requestDeleteEdgeStep(kind: EdgeStepKind, index: number) {
    const list = kind === "filter" ? this.edgeFilters : this.edgeTransformers;
    const step = list[index];
    if (!step) return;
    const fallback = `${kind === "filter" ? "Filter" : "Transformer"} #${index + 1}`;
    this.pendingDelete = {
      kind: "edge-step",
      stepKind: kind,
      index,
      label: step.name.trim() ? `${step.name.trim()} (${fallback})` : fallback,
    };
  }

  private saveEdgeEditor() {
    const edgeRef = this.editingEdge;
    if (!edgeRef) return;
    const incomingCount = (this.spec.edges ?? []).filter((e) => e.to === edgeRef.to).length;
    const serFilters = serializeEdgeSteps(this.edgeFilters, "filter");
    const serXforms = serializeEdgeSteps(this.edgeTransformers, "transformer");
    const edges = (this.spec.edges ?? []).map((e) => {
      if (e.from !== edgeRef.from || e.to !== edgeRef.to) return e;
      const name = this.edgeName.trim() || undefined;
      const description = this.edgeDescription.trim() || undefined;
      const priority = Number.isFinite(this.edgePriority) && this.edgePriority !== 0 ? Math.trunc(this.edgePriority) : undefined;
      const wait_for_previous = this.edgeWaitForPrevious || undefined;
      const error_action = this.edgeErrorAction && this.edgeErrorAction !== "continue" ? this.edgeErrorAction : undefined;
      return {
        ...e,
        name,
        description,
        priority,
        wait_for_previous,
        error_action,
        enabled: this.edgeEnabled,
        filter: serFilters.single,
        filters: serFilters.list,
        transformer: serXforms.single,
        transformers: serXforms.list,
      };
    });
    const nodes =
      incomingCount === 1
        ? (this.spec.nodes ?? []).map((n) => {
            if (n.id !== edgeRef.to) return n;
            if (!n.filter && !n.transformer) return n;
            return { ...n, filter: undefined, transformer: undefined };
          })
        : this.spec.nodes;
    this.setSpec({ ...this.spec, nodes, edges }, `Edit connection ${edgeRef.from} -> ${edgeRef.to}`);
    this.editingEdge = null;
    this.services?.toasts.push("Connection updated.", "ok");
  }

  private requestDeleteNode(nodeId: string) {
    const node = (this.spec.nodes ?? []).find((n) => n.id === nodeId);
    this.pendingDelete = { kind: "node", nodeId, label: node?.name || node?.type || "connector" };
  }

  private requestDeleteEdge(from: string, to: string) {
    const src = (this.spec.nodes ?? []).find((n) => n.id === from);
    const dst = (this.spec.nodes ?? []).find((n) => n.id === to);
    this.pendingDelete = {
      kind: "edge",
      from,
      to,
      label: `${src?.name || src?.type || "Source"} → ${dst?.name || dst?.type || "Destination"}`,
    };
  }

  private confirmPendingDelete() {
    const target = this.pendingDelete;
    if (!target) return;
    if (target.kind === "node") {
      this.setSpec(removeFlowNode(this.spec, target.nodeId), `Remove ${target.nodeId}`);
      if (this.selectedNodeId === target.nodeId) this.selectedNodeId = "";
      if (this.editingNodeId === target.nodeId) this.editingNodeId = "";
      if (target.nodeId in this.templateToggleOverrides) {
        const next = { ...this.templateToggleOverrides };
        delete next[target.nodeId];
        this.templateToggleOverrides = next;
      }
      if (this.editingEdge && (this.editingEdge.from === target.nodeId || this.editingEdge.to === target.nodeId)) {
        this.editingEdge = null;
      }
      this.services?.toasts.push(`Deleted connector ${target.label}.`, "ok");
    } else if (target.kind === "edge-step") {
      if (target.stepKind === "filter") {
        const res = removeEdgeStep(this.edgeFilters, target.index);
        this.edgeFilters = res.steps;
        this.selectedEdgeFilterIdx = res.selectedIdx;
      } else {
        const res = removeEdgeStep(this.edgeTransformers, target.index);
        this.edgeTransformers = res.steps;
        this.selectedEdgeTransformerIdx = res.selectedIdx;
      }
      this.services?.toasts.push(`Removed ${target.label}.`, "ok");
    } else {
      this.setSpec(removeFlowEdge(this.spec, target.from, target.to), `Disconnect ${target.from} -> ${target.to}`);
      if (this.editingEdge && this.editingEdge.from === target.from && this.editingEdge.to === target.to) {
        this.editingEdge = null;
      }
      this.services?.toasts.push(`Deleted connection ${target.label}.`, "ok");
    }
    this.pendingDelete = null;
  }

  private requestScriptAction(
    action: "template" | "clear",
    label: string,
    currentCode: string,
    onConfirm: () => void,
  ) {
    this.pendingScriptAction = {
      action,
      label,
      hasExistingCode: currentCode.trim() !== "",
      onConfirm,
    };
  }

  private confirmPendingScriptAction() {
    const pending = this.pendingScriptAction;
    this.pendingScriptAction = null;
    pending?.onConfirm();
  }

  private isDagValidated(): boolean {
    return (
      this.validatedSpecSnapshot !== "" &&
      this.validationErrors.length === 0 &&
      JSON.stringify(this.spec) === this.validatedSpecSnapshot
    );
  }

  private async validateSpec() {
    const s = this.services;
    if (!s) return;
    try {
      const res = await s.api.validateFlow({ name: this.name.trim(), spec: this.spec });
      this.validationErrors = res.errors ?? [];
      this.validatedSpecSnapshot = res.valid && this.validationErrors.length === 0 ? JSON.stringify(this.spec) : "";
      s.toasts.push(res.valid ? "Flow DAG is valid." : "Validation found issues.", res.valid ? "ok" : "warn");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Validation failed", "err");
    }
  }

  private normalizedTags(): string[] {
    return this.tagsText
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
  }

  private hasUnsavedFlowChanges(): boolean {
    const fl = this.flow;
    if (!fl) return false;
    const tags = this.normalizedTags();
    const origTags = fl.tags ?? [];
    if (
      this.name.trim() !== fl.name ||
      this.description.trim() !== (fl.description ?? "") ||
      this.enabled !== fl.enabled ||
      this.group.trim() !== (fl.group ?? "") ||
      tags.length !== origTags.length ||
      tags.some((t, i) => t !== origTags[i])
    ) {
      return true;
    }
    if (JSON.stringify(this.spec) !== JSON.stringify(fl.spec)) {
      return true;
    }
    return JSON.stringify(this.ui ?? {}) !== JSON.stringify(fl.ui ?? {});
  }

  private async save(forceIfMatch?: string) {
    const s = this.services;
    if (!s || !this.flow || this.saving) return;
    if (!forceIfMatch && !this.hasUnsavedFlowChanges()) {
      this.dirty = false;
      s.toasts.push("No changes to save.", "info");
      return;
    }
    this.saving = true;
    const prevRev = this.flow.revision;
    const tags = this.normalizedTags();
    const ifMatch = forceIfMatch ?? `"${this.flow.revision}"`;
    try {
      const updated = await s.flows.update(
        this.flow.id,
        {
          name: this.name.trim(),
          description: this.description.trim() || undefined,
          enabled: this.enabled,
          group: this.group.trim() || undefined,
          tags: tags.length > 0 ? tags : undefined,
          spec: this.spec,
          ui: this.ui,
          comment: this.comment.trim() || "Updated via Designer",
        },
        ifMatch,
      );
      this.applyLoadedFlow(updated);
      const revResp = await s.api.listFlowRevisions(updated.id);
      this.revisions = revResp.items ?? [];
      this.selectedRevision = this.revisions[1] ?? this.revisions[0] ?? null;
      this.diffActiveHunk = 0;
      s.toasts.push(
        updated.revision === prevRev
          ? "Saved canvas layout (no new revision)."
          : `Saved ${updated.name} (revision ${updated.revision}).`,
        "ok",
      );
    } catch (err) {
      if (err instanceof ApiError && err.status === 412) {
        const latest = await s.flows.loadOne(this.flow.id);
        this.conflictFlow = latest;
        this.diffActiveHunk = 0;
        return;
      }
      s.toasts.push(err instanceof Error ? err.message : "Save failed", "err");
    } finally {
      this.saving = false;
    }
  }

  private async loadYAML() {
    const s = this.services;
    if (!s || !this.flow) return;
    try {
      this.yamlText = await s.api.exportFlowYAML(this.flow.id);
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "YAML export failed", "err");
    }
  }

  private confirmPendingRollback() {
    const rev = this.pendingRollback;
    this.pendingRollback = null;
    if (rev) {
      void this.rollbackTo(rev.revision);
    }
  }

  private async rollbackTo(rev: number) {
    const s = this.services;
    if (!s || !this.flow) return;
    const prevRev = this.flow.revision;
    try {
      const updated = await s.api.rollbackFlow(
        this.flow.id,
        { target_revision: rev, comment: `Rollback to r${rev}` },
        `"${this.flow.revision}"`,
      );
      this.applyLoadedFlow(updated);
      const revResp = await s.api.listFlowRevisions(updated.id);
      this.revisions = revResp.items ?? [];
      this.selectedRevision = this.revisions[1] ?? this.revisions[0] ?? null;
      this.diffActiveHunk = 0;
      s.toasts.push(
        updated.revision === prevRev
          ? `Flow already matches revision ${rev}.`
          : `Rolled back to revision ${rev} (new revision ${updated.revision}).`,
        updated.revision === prevRev ? "info" : "ok",
      );
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Rollback failed", "err");
    }
  }

  private scrollToDiffHunk(hunkIdx: number) {
    this.diffActiveHunk = hunkIdx;
    void this.updateComplete.then(() => {
      const target = this.renderRoot.querySelector(`.diff-row[data-hunk-idx="${hunkIdx}"]`) as HTMLElement | null;
      target?.scrollIntoView({ block: "center", behavior: "smooth" });
    });
  }

  private renderDiffSpans(spans: readonly DiffSpan[] | undefined, fallback: string, markClass: string) {
    if (!spans || spans.length === 0) return fallback;
    return spans.map((sp) => (sp.changed ? html`<mark class=${markClass}>${sp.text}</mark>` : sp.text));
  }

  private renderSideBySideDiff(
    leftText: string,
    rightText: string,
    leftTitle: string,
    rightTitle: string,
    heading?: string,
  ) {
    const res = computeSideBySideDiff(leftText, rightText);
    const hunkIdxByRow = new Map(res.hunkStartIndices.map((rowIdx, hIdx) => [res.rows[rowIdx], hIdx]));
    const displayRows = this.diffChangesOnly ? foldUnchangedRows(res.rows, 3) : res.rows;
    const totalHunks = res.hunkStartIndices.length;
    const activeHunk = totalHunks > 0 ? Math.min(this.diffActiveHunk, totalHunks - 1) : 0;

    return html`
      <div class="diff-viewer">
        <div class="diff-toolbar">
          <div class="diff-toolbar-left">
            ${heading ? html`<span class="diff-toolbar-title">${heading}</span>` : nothing}
            ${totalHunks === 0
              ? html`<jc-badge tone="ok">Identical</jc-badge>`
              : html`
                  <span class="diff-stat-add">+${res.addedCount}</span>
                  <span class="diff-stat-del">-${res.removedCount}</span>
                `}
          </div>
          <div class="diff-toolbar-right">
            ${totalHunks > 0
              ? html`
                  <span class="diff-hunk-counter">Change ${activeHunk + 1} / ${totalHunks}</span>
                  <jc-button
                    size="sm"
                    variant="ghost"
                    title="Previous change"
                    aria-label="Previous change"
                    @click=${() => this.scrollToDiffHunk((activeHunk - 1 + totalHunks) % totalHunks)}
                  >
                    ↑ Prev
                  </jc-button>
                  <jc-button
                    size="sm"
                    variant="ghost"
                    title="Next change"
                    aria-label="Next change"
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
        <div class="diff-scroll" role="region" aria-label=${heading || "Side-by-side diff"}>
          ${displayRows.length === 0
            ? html`<div class="diff-hunk-sep">No lines to display.</div>`
            : displayRows.map((row) => {
                if (row.kind === "hunk-sep") {
                  return html`<div class="diff-hunk-sep">⋯ ${row.hiddenCount} unchanged line${row.hiddenCount === 1 ? "" : "s"} hidden ⋯</div>`;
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

  render() {
    const s = this.services;
    const canWrite = Boolean(s?.session.can("flow:write"));
    const fl = this.flow;
    const ctrl = computeFlowRuntimeControls({
      status: this.runtimeStatus,
      flowRevision: fl?.revision ?? 0,
      busy: this.runtimeBusy,
      hasUnsavedChanges: this.dirty && this.hasUnsavedFlowChanges(),
    });

    return html`
      <div class="header-bar">
        <div>
          <jc-button size="sm" variant="ghost" @click=${() => void s?.router.navigate("/flows")}>
            ← Back to Flows
          </jc-button>
          <h1>${fl ? `${this.name || fl.name} (rev ${fl.revision})` : "Loading flow..."}</h1>
        </div>
        <div class="row">
          ${fl
            ? html`<jc-badge tone=${ctrl.badgeTone}>${ctrl.badgeLabel}</jc-badge>`
            : nothing}
          ${ctrl.outdated
            ? html`<jc-badge tone="warn">Outdated (deployed rev ${this.runtimeStatus?.revision})</jc-badge>`
            : nothing}
          ${this.dirty ? html`<jc-badge tone="warn">Unsaved changes</jc-badge>` : nothing}
          ${!canWrite ? html`<jc-badge tone="info">Read-only</jc-badge>` : nothing}
          <jc-can permission="flow:deploy">
            ${ctrl.showDeploy
              ? html`
                  <jc-button
                    size="sm"
                    variant="secondary"
                    ?disabled=${ctrl.deployDisabled}
                    ?loading=${this.runtimeBusy}
                    title=${ctrl.deployTitle}
                    @click=${() => void this.runRuntimeAction("deploy")}
                  >
                    ${ctrl.deployLabel}
                  </jc-button>
                `
              : nothing}
            ${ctrl.showUndeploy
              ? html`
                  <jc-button
                    size="sm"
                    variant="ghost"
                    ?disabled=${ctrl.undeployDisabled}
                    title="Stop and undeploy flow (hides it from Viewer)"
                    @click=${() => (this.confirmUndeploy = true)}
                  >
                    Undeploy
                  </jc-button>
                `
              : nothing}
          </jc-can>
          <jc-can permission="flow:operate">
            <jc-button
              size="sm"
              variant=${ctrl.startDisabled ? "ghost" : "secondary"}
              ?disabled=${ctrl.startDisabled}
              title=${ctrl.startTitle}
              @click=${() => void this.runRuntimeAction("start")}
            >
              ${ctrl.startLabel}
            </jc-button>
            <jc-button
              size="sm"
              variant=${ctrl.pauseDisabled ? "ghost" : "secondary"}
              ?disabled=${ctrl.pauseDisabled}
              @click=${() => void this.runRuntimeAction("pause")}
            >
              ${s?.i18n.t("flows.pause") ?? "Pause"}
            </jc-button>
            <jc-button
              size="sm"
              variant=${ctrl.stopDisabled ? "ghost" : "secondary"}
              ?disabled=${ctrl.stopDisabled}
              @click=${() => void this.runRuntimeAction("stop")}
            >
              ${s?.i18n.t("flows.stop") ?? "Stop"}
            </jc-button>
          </jc-can>
          <label class="initial-state-wrap" title="Runtime state entered automatically when deployed">
            <span>Initial State</span>
            <select
              class="initial-state-select"
              aria-label="Initial state on deploy"
              .value=${live(this.spec.initial_state === "stopped" ? "stopped" : "started")}
              ?disabled=${!canWrite}
              @change=${(e: Event) => {
                const val = (e.target as HTMLSelectElement).value === "stopped" ? "stopped" : "started";
                this.setSpec({ ...this.spec, initial_state: val }, "Change initial state");
              }}
            >
              <option value="started">Started</option>
              <option value="stopped">Stopped</option>
            </select>
          </label>
          <jc-button size="sm" variant="ghost" @click=${() => (this.settingsDialogOpen = true)}>
            Settings
          </jc-button>
          <jc-button size="sm" variant="ghost" @click=${() => this.openDataTypesDialog()}>
            Data Types
          </jc-button>
          ${(() => {
            const dagValidated = this.isDagValidated();
            return html`
              <jc-button
                variant=${dagValidated ? "ghost" : "secondary"}
                ?disabled=${dagValidated}
                title=${dagValidated ? "Current DAG is valid" : "Validate flow DAG"}
                @click=${this.validateSpec}
              >
                ${dagValidated ? "DAG Validated" : (s?.i18n.t("flows.validate") ?? "Validate DAG")}
              </jc-button>
            `;
          })()}
          ${this.dirty && canWrite
            ? html`
                <jc-button
                  variant="ghost"
                  ?disabled=${this.saving}
                  @click=${() => (this.confirmDiscard = true)}
                >
                  ${s?.i18n.t("flows.discard") ?? "Discard Changes"}
                </jc-button>
              `
            : nothing}
          <jc-button
            variant="primary"
            ?disabled=${!canWrite || !this.dirty || !this.hasUnsavedFlowChanges()}
            ?loading=${this.saving}
            @click=${() => void this.save()}
          >
            ${s?.i18n.t("flows.save") ?? "Save Changes"}
          </jc-button>
        </div>
      </div>

      ${this.validationErrors.length > 0
        ? html`<div class="problems" role="alert">
            <strong>Validation Issues (${this.validationErrors.length})</strong>
            <ul>
              ${this.validationErrors.map(
                (fe) => html`<li><code>${fe.pointer || "/"}</code> (${fe.code}): ${fe.message}</li>`,
              )}
            </ul>
          </div>`
        : nothing}

      <jc-tabs
        .tabs=${[
          { id: "canvas", label: "Canvas" },
          { id: "hooks", label: "Hooks" },
          { id: "debug", label: "Test & Debug" },
          { id: "config", label: "Config" },
          { id: "revisions", label: `Revisions (${this.revisions.length})` },
        ]}
        .activeId=${this.activeTab}
        @jc-tab-change=${(e: CustomEvent<{ id: "canvas" | "hooks" | "debug" | "config" | "revisions" }>) => {
          this.activeTab = e.detail.id;
          if (e.detail.id === "config") {
            void this.loadYAML();
          } else if (e.detail.id === "debug") {
            this.syncDebugSampleForInput();
          } else if (e.detail.id === "revisions" && !this.selectedRevision && this.revisions.length > 0) {
            this.selectedRevision = this.revisions[1] ?? this.revisions[0];
            this.diffActiveHunk = 0;
          }
        }}
      >
        ${this.activeTab === "canvas"
          ? html`
              <div class="editor-grid">
                <aside class="side-panel">
                  <h3>Connectors</h3>
                  <jc-input
                    type="search"
                    label=""
                    placeholder="Filter connectors..."
                    .value=${this.paletteQuery}
                    @jc-input=${(e: CustomEvent<{ value: string }>) => (this.paletteQuery = e.detail.value)}
                  ></jc-input>
                  ${this.connectors
                    .filter((c) => {
                      const q = this.paletteQuery.trim().toLowerCase();
                      return !q || c.label.toLowerCase().includes(q) || c.type.toLowerCase().includes(q) || c.category.toLowerCase().includes(q);
                    })
                    .map(
                      (c) => html`
                        <button
                          type="button"
                          class="palette-item"
                          draggable=${canWrite ? "true" : "false"}
                          title=${canWrite ? "Drag onto the canvas to add" : ""}
                          ?disabled=${!canWrite}
                          @dragstart=${(e: DragEvent) => this.onPaletteDragStart(e, c)}
                          @dragend=${() => {
                            this.draggingConnector = null;
                          }}
                        >
                          <strong>${c.label}</strong>
                          <span class="palette-meta">${c.kind} · ${c.category}</span>
                        </button>
                      `,
                    )}
                </aside>

                <section class="canvas-pane">
                  <jc-flow-canvas
                    .definition=${this.spec}
                    .positions=${extractSavedPositions(this.ui)}
                    .selectedNodeId=${this.selectedNodeId}
                    .liveOverlay=${false}
                    .debugPausedNodeId=${this.debugSession?.state === "paused"
                      ? (this.debugSession.paused?.target.node_id ?? this.debugSession.paused?.target.edge_to ?? "")
                      : ""}
                    .debugVisitedNodes=${Object.fromEntries((this.debugSession?.trace ?? []).map((tr) => [tr.node_id, tr.status]))}
                    ?readonly=${!canWrite}
                    @jc-node-select=${(e: CustomEvent<{ nodeId: string }>) => {
                      this.selectedNodeId = e.detail.nodeId;
                    }}
                    @jc-node-edit=${(e: CustomEvent<{ nodeId: string }>) => {
                      this.openNodeSettings(e.detail.nodeId);
                    }}
                    @jc-node-move=${(e: CustomEvent<{ nodeId: string; x: number; y: number }>) => {
                      this.ui = mergeNodePosition(this.ui, e.detail.nodeId, { x: e.detail.x, y: e.detail.y });
                      this.dirty = true;
                    }}
                    @jc-node-delete=${(e: CustomEvent<{ nodeId: string }>) => {
                      if (!canWrite) return;
                      this.requestDeleteNode(e.detail.nodeId);
                    }}
                    @jc-connector-drop=${(e: CustomEvent<{ type: string; kind?: string; x: number; y: number }>) => {
                      if (!canWrite) return;
                      const conn =
                        this.connectors.find((c) => c.type === e.detail.type && (!e.detail.kind || c.kind === e.detail.kind)) ??
                        this.connectors.find((c) => c.type === e.detail.type) ??
                        this.draggingConnector;
                      if (conn) {
                        this.addPaletteConnector(conn, { x: e.detail.x, y: e.detail.y });
                      }
                      this.draggingConnector = null;
                    }}
                    @jc-edge-create=${(e: CustomEvent<{ from: string; to: string }>) => {
                      const res = addFlowEdge(this.spec, e.detail.from, e.detail.to);
                      if (res.error) {
                        s?.toasts.push(res.error, "warn");
                        return;
                      }
                      this.setSpec(res.def, `Connect ${e.detail.from} -> ${e.detail.to}`);
                    }}
                    @jc-edge-edit=${(e: CustomEvent<{ from: string; to: string }>) => {
                      this.openEdgeEditor(e.detail.from, e.detail.to);
                    }}
                    @jc-auto-layout=${(e: CustomEvent<{ positions: Record<string, { x: number; y: number }> }>) => {
                      let nextUi = this.ui;
                      for (const [nid, p] of Object.entries(e.detail.positions ?? {})) {
                        nextUi = mergeNodePosition(nextUi, nid, p);
                      }
                      this.ui = nextUi;
                      this.dirty = true;
                    }}
                    @jc-export-svg=${(e: CustomEvent<{ svg: string }>) => {
                      void navigator.clipboard?.writeText(e.detail.svg).catch(() => undefined);
                      s?.toasts.push("SVG diagram copied to clipboard.", "ok");
                    }}
                  >
                    ${canWrite
                      ? html`
                          <jc-button
                            slot="toolbar-actions"
                            size="sm"
                            variant="ghost"
                            ?disabled=${!this.history.canUndo()}
                            @click=${this.undoSpec}
                          >
                            Undo
                          </jc-button>
                          <jc-button
                            slot="toolbar-actions"
                            size="sm"
                            variant="ghost"
                            ?disabled=${!this.history.canRedo()}
                            @click=${this.redoSpec}
                          >
                            Redo
                          </jc-button>
                        `
                      : nothing}
                  </jc-flow-canvas>
                </section>
              </div>
            `
          : nothing}

        ${this.activeTab === "hooks"
          ? (() => {
              const hookTargets = this.flowHookTargets;
              const hookTarget = this.activeHookTarget;
              const hookCode = hookTarget?.code ?? "";
              const hookOverrideLang =
                this.spec.scripts?.[this.selectedHookRole as keyof NonNullable<Definition["scripts"]>]?.language ?? "";
              const hookLang = resolveScriptLanguage(this.spec.script_language, hookOverrideLang);
              const hookLangLabel = hookLang === "js" ? "JavaScript" : "Lua";
              return html`
                <section class="hooks-pane">
                  <div class="hooks-toolbar">
                    <div class="hooks-toolbar-left">
                      <h2>Flow Hooks</h2>
                      <jc-select
                        compact
                        label="Flow Hook"
                        .value=${this.selectedHookRole}
                        .options=${hookTargets.map((t) => ({
                          value: t.role,
                          label: `${t.label.replace("Flow Hook · ", "")}${t.code.trim() ? " (configured)" : " (empty)"}`,
                        }))}
                        @jc-change=${(
                          e: CustomEvent<{ value: "preprocess" | "postprocess" | "on_deploy" | "on_undeploy" }>,
                        ) => {
                          this.selectedHookRole = e.detail.value;
                        }}
                      ></jc-select>
                      <jc-select
                        compact
                        label="Language"
                        .value=${hookOverrideLang}
                        .options=${STEP_SCRIPT_LANGUAGE_OPTIONS}
                        ?disabled=${!canWrite}
                        @jc-change=${(e: CustomEvent<{ value: string }>) => {
                          this.onHookLanguageChanged(e.detail.value);
                        }}
                      ></jc-select>
                    </div>
                    <div class="row">
                      <jc-button size="sm" variant="secondary" @click=${() => void this.runHookLint()}>
                        Lint Hook
                      </jc-button>
                      ${canWrite
                        ? html`
                            <jc-button
                              size="sm"
                              variant="ghost"
                              @click=${() =>
                                this.requestScriptAction(
                                  "template",
                                  `${this.selectedHookRole} hook`,
                                  hookCode,
                                  () => this.onHookCodeEdited(defaultScriptStub(this.selectedHookRole, hookLang)),
                                )}
                            >
                              Insert Template
                            </jc-button>
                            <jc-button
                              size="sm"
                              variant="ghost"
                              ?disabled=${!hookCode.trim()}
                              @click=${() =>
                                this.requestScriptAction(
                                  "clear",
                                  `${this.selectedHookRole} hook`,
                                  hookCode,
                                  () => this.onHookCodeEdited(""),
                                )}
                            >
                              Clear
                            </jc-button>
                          `
                        : nothing}
                    </div>
                  </div>
                  <jc-code-editor
                    fill
                    label=${`${hookLangLabel} Hook Source`}
                    .language=${hookLang}
                    .value=${hookCode}
                    .scriptContext=${this.selectedHookRole}
                    ?readonly=${!canWrite}
                    .findings=${this.lintResult?.findings ?? []}
                    .breakpoints=${this.activeHookBreakpoints}
                    .activeLine=${this.activeHookDebugLine}
                    @jc-input=${(e: CustomEvent<{ value: string }>) => this.onHookCodeEdited(e.detail.value)}
                    @jc-breakpoint-toggle=${(e: CustomEvent<{ line: number; breakpoints: number[] }>) =>
                      this.handleBreakpointsChangedForHook(e.detail.breakpoints)}
                  ></jc-code-editor>
                  ${this.lintResult
                    ? html`
                        <div class="hooks-lint-box">
                          <jc-badge tone=${this.lintResult.valid ? "ok" : "warn"}>
                            ${this.lintResult.valid ? "Lint Clean" : `Findings: ${(this.lintResult.findings ?? []).length}`}
                          </jc-badge>
                          ${(this.lintResult.findings ?? []).length > 0
                            ? html`<ul>
                                ${(this.lintResult.findings ?? []).map(
                                  (f) => html`<li>Line ${f.line}: [${f.severity}] <code>${f.code}</code> — ${f.message}</li>`,
                                )}
                              </ul>`
                            : nothing}
                        </div>
                      `
                    : nothing}
                </section>
              `;
            })()
          : nothing}

        ${this.activeTab === "debug"
          ? (() => {
              const inputNodes = (this.spec.nodes ?? []).filter((n) => n.kind === "input");
              const targets = this.dagScriptTargets;
              const activeTarget = this.activeScriptTarget;
              const activeKey = this.activeScriptTargetKey;
              const bpEntries = Object.entries(this.breakpointsByTarget).flatMap(([k, list]) =>
                list.map((bp) => ({ key: k, bp })),
              );
              const totalBps = bpEntries.length;
              const sess = this.debugSession;
              const isDebugActive = Boolean(sess && (sess.state === "paused" || sess.state === "running"));
              const trace = sess?.trace ?? [];
              const selectedTrace =
                this.selectedTraceIdx >= 0 && this.selectedTraceIdx < trace.length
                  ? trace[this.selectedTraceIdx]
                  : undefined;
              const finalOutputs = Object.entries(sess?.final_outputs ?? {});
              const hasAnyHl7Output = finalOutputs.some(([, txt]) => isLikelyHL7(txt));
              const inputIsHl7 = isLikelyHL7(this.scriptPayload);
              const nodeNameById = new Map(
                (this.spec.nodes ?? []).map((n) => [n.id, n.name || n.type || n.id]),
              );
              const targetLabelByKey = new Map(targets.map((t) => [t.key, t.label]));
              const activeInputId = this.simInputNodeId || inputNodes[0]?.id || "";
              const activeInboundType = this.resolveInputInboundType(activeInputId);
              const activeInboundLabel =
                DATA_TYPE_OPTIONS.find((opt) => opt.value === activeInboundType)?.label ?? activeInboundType;
              const matchingPresets = samplePresetsForInboundType(activeInboundType);
              const formatBpShort = (key: string, line: number) => {
                const lbl = targetLabelByKey.get(key) ?? key;
                const short = lbl.length > 34 ? `${lbl.slice(0, 31)}…` : lbl;
                return `${short}:${line}`;
              };
              const paused = sess?.paused;
              return html`
                <div class="debug-workspace">
                  <div class="debug-pane">
                    <div class="debug-pane-head">
                      <h2>Sample Input</h2>
                    </div>
                    <div class="debug-preset-bar">
                      ${matchingPresets.map(
                        (preset) => html`
                          <button
                            type="button"
                            class="debug-preset-btn"
                            @click=${() => this.applySamplePreset(preset.id)}
                          >
                            ${preset.label}
                          </button>
                        `,
                      )}
                    </div>
                    <div class="debug-input-meta">
                      ${inputNodes.length === 1
                        ? html`
                            <jc-badge tone="info">
                              Input: ${inputNodes[0].name || inputNodes[0].type}
                            </jc-badge>
                          `
                        : inputNodes.length > 1
                          ? html`
                              <label class="debug-meta-field">
                                <span class="debug-meta-label">Input</span>
                                <select
                                  class="debug-native-select debug-input-select"
                                  .value=${live(activeInputId)}
                                  @change=${(e: Event) => {
                                    const nextId = (e.target as HTMLSelectElement).value;
                                    this.simInputNodeId = nextId;
                                    this.syncDebugSampleForInput(nextId);
                                    this.selectDefaultScriptTargetForInput(nextId);
                                  }}
                                >
                                  ${inputNodes.map(
                                    (n) => html`<option value=${n.id} ?selected=${n.id === activeInputId} .selected=${n.id === activeInputId}>${n.name || n.type}</option>`,
                                  )}
                                </select>
                              </label>
                            `
                          : nothing}
                      <div class="debug-meta-type" title="Configured on the selected input connector">
                        <span class="debug-meta-label">Type</span>
                        <jc-badge tone="info">${activeInboundLabel}</jc-badge>
                      </div>
                      ${inputIsHl7
                        ? html`
                            <div class="edge-seg debug-input-view-toggle" role="group" aria-label="Sample payload view">
                              <button
                                type="button"
                                class=${this.debugInputView === "raw" ? "edge-seg-btn active" : "edge-seg-btn"}
                                @click=${() => (this.debugInputView = "raw")}
                              >
                                Raw
                              </button>
                              <button
                                type="button"
                                class=${this.debugInputView === "tree" ? "edge-seg-btn active" : "edge-seg-btn"}
                                @click=${() => (this.debugInputView = "tree")}
                              >
                                HL7 Tree
                              </button>
                            </div>
                          `
                        : nothing}
                    </div>
                    <div class="debug-input-body">
                      ${this.debugInputView === "tree" && inputIsHl7
                        ? html`
                            <div class="debug-tree-scroll">
                              <jc-hl7-viewer .raw=${this.scriptPayload}></jc-hl7-viewer>
                            </div>
                          `
                        : html`
                            <textarea
                              class="debug-payload-area"
                              aria-label="Sample inbound payload"
                              spellcheck="false"
                              placeholder="Paste or pick a sample payload..."
                              .value=${this.scriptPayload}
                              @input=${(e: Event) => {
                                this.scriptPayload = (e.target as HTMLTextAreaElement).value;
                              }}
                            ></textarea>
                          `}
                    </div>
                    <div class="debug-run-bar">
                      <div class="row">
                        <jc-button
                          size="sm"
                          variant="primary"
                          ?loading=${this.debugBusy}
                          @click=${() => void this.startDagDebugSimulation("run")}
                        >
                          <jc-icon class="debug-btn-icon" name="play" size="13"></jc-icon>Run Flow
                        </jc-button>
                        <jc-button
                          size="sm"
                          variant="secondary"
                          ?disabled=${this.debugBusy}
                          title=${totalBps > 0
                            ? `Debug with ${totalBps} breakpoint${totalBps === 1 ? "" : "s"}`
                            : "Debug from first script line (stop on entry)"}
                          @click=${() => void this.startDagDebugSimulation("debug")}
                        >
                          <jc-icon class="debug-btn-icon" name="debug" size="14"></jc-icon>Debug${totalBps > 0 ? ` (${totalBps})` : ""}
                        </jc-button>
                      </div>
                      ${sess
                        ? html`
                            <jc-badge
                              tone=${sess.state === "paused"
                                ? "warn"
                                : sess.state === "completed"
                                  ? "ok"
                                  : sess.state === "error"
                                    ? "err"
                                    : "info"}
                            >
                              ${sess.state}
                            </jc-badge>
                          `
                        : nothing}
                    </div>
                  </div>

                  <div class="debug-pane">
                    <div class="debug-pane-head">
                      <div class="edge-seg" role="tablist" aria-label="Test and Debug view">
                        <button
                          type="button"
                          role="tab"
                          aria-selected=${String(this.debugRightTab === "trace")}
                          class=${this.debugRightTab === "trace" ? "edge-seg-btn active" : "edge-seg-btn"}
                          @click=${() => (this.debugRightTab = "trace")}
                        >
                          Trace &amp; Output${trace.length > 0 ? ` (${trace.length})` : ""}
                        </button>
                        <button
                          type="button"
                          role="tab"
                          aria-selected=${String(this.debugRightTab === "debugger")}
                          class=${this.debugRightTab === "debugger" ? "edge-seg-btn active" : "edge-seg-btn"}
                          @click=${() => (this.debugRightTab = "debugger")}
                        >
                          Script &amp; Breakpoints${totalBps > 0 ? ` (${totalBps})` : ""}
                        </button>
                      </div>
                      ${isDebugActive
                        ? html`
                            <div class="debug-step-controls" role="toolbar" aria-label="Debugger controls">
                              <button
                                type="button"
                                class="debug-icon-btn"
                                title="Continue"
                                aria-label="Continue"
                                ?disabled=${this.debugBusy}
                                @click=${() => void this.sendDagDebugCommand("continue")}
                              >
                                <jc-icon name="debug-continue" size="16"></jc-icon>
                              </button>
                              <button
                                type="button"
                                class="debug-icon-btn"
                                title="Step Over"
                                aria-label="Step Over"
                                ?disabled=${this.debugBusy}
                                @click=${() => void this.sendDagDebugCommand("step_over")}
                              >
                                <jc-icon name="debug-step-over" size="16"></jc-icon>
                              </button>
                              <button
                                type="button"
                                class="debug-icon-btn"
                                title="Step Into"
                                aria-label="Step Into"
                                ?disabled=${this.debugBusy}
                                @click=${() => void this.sendDagDebugCommand("step_into")}
                              >
                                <jc-icon name="debug-step-into" size="16"></jc-icon>
                              </button>
                              <button
                                type="button"
                                class="debug-icon-btn"
                                title="Step Out"
                                aria-label="Step Out"
                                ?disabled=${this.debugBusy}
                                @click=${() => void this.sendDagDebugCommand("step_out")}
                              >
                                <jc-icon name="debug-step-out" size="16"></jc-icon>
                              </button>
                              <span class="debug-step-sep" aria-hidden="true"></span>
                              <button
                                type="button"
                                class="debug-icon-btn stop"
                                title="Stop"
                                aria-label="Stop"
                                @click=${() => void this.stopDagDebugSession()}
                              >
                                <jc-icon name="debug-stop" size="16"></jc-icon>
                              </button>
                            </div>
                          `
                        : nothing}
                    </div>

                    ${this.debugRightTab === "trace"
                      ? html`
                          <div class="debug-trace-body">
                            ${sess?.error
                              ? html`<div class="problems" role="alert">${sess.error}</div>`
                              : nothing}
                            ${!sess
                              ? html`
                                  <div class="debug-empty">
                                    <strong>No run yet</strong>
                                    <span>Pick or paste a sample payload on the left, then click <strong>Run Flow</strong> to dry-run the DAG and inspect every step.</span>
                                    <span>Switch to <strong>Script &amp; Breakpoints</strong> to inspect Lua code and click gutters to set breakpoints.</span>
                                  </div>
                                `
                              : nothing}
                            ${trace.length > 0
                              ? html`
                                  <div class="debug-subhead">
                                    <h3>Execution Trace (${trace.length})</h3>
                                    <span class="palette-meta">Click a step for details or Edit to open its dialog.</span>
                                  </div>
                                  <div class="debug-trace-list">
                                    ${trace.map((tr, idx) => {
                                      const isSelected = idx === this.selectedTraceIdx;
                                      const stepLabel = tr.node_name || nodeNameById.get(tr.node_id) || tr.node_id;
                                      const snippet = tr.error || tr.output_preview || "";
                                      return html`
                                        <div
                                          class=${isSelected ? "debug-trace-item selected" : "debug-trace-item"}
                                          @click=${() => (this.selectedTraceIdx = idx)}
                                        >
                                          <div class="debug-trace-main">
                                            <div class="debug-trace-title">
                                              <span class="debug-trace-idx">#${idx + 1}</span>
                                              <strong>${stepLabel}</strong>
                                              <span class="palette-meta">· ${formatDebugTraceRole(tr.role)}</span>
                                            </div>
                                            ${snippet
                                              ? html`<div class="debug-trace-preview">${snippet}</div>`
                                              : nothing}
                                          </div>
                                          <div class="debug-trace-actions">
                                            <jc-badge tone=${debugTraceStatusTone(tr.status)}>${tr.status}</jc-badge>
                                            <jc-button
                                              size="sm"
                                              variant="ghost"
                                              @click=${(e: Event) => {
                                                e.stopPropagation();
                                                this.openEditForTraceStep(tr);
                                              }}
                                            >
                                              Edit
                                            </jc-button>
                                          </div>
                                        </div>
                                      `;
                                    })}
                                  </div>
                                `
                              : nothing}
                            ${selectedTrace &&
                            (selectedTrace.error ||
                              selectedTrace.output_preview ||
                              Object.keys(selectedTrace.metadata ?? {}).length > 0)
                              ? html`
                                  <div class="debug-detail-card">
                                    <div class="debug-subhead">
                                      <h3>
                                        Step #${this.selectedTraceIdx + 1}:
                                        ${selectedTrace.node_name || nodeNameById.get(selectedTrace.node_id) || selectedTrace.node_id}
                                        · ${formatDebugTraceRole(selectedTrace.role)}
                                      </h3>
                                      <jc-button
                                        size="sm"
                                        variant="secondary"
                                        @click=${() => this.openEditForTraceStep(selectedTrace)}
                                      >
                                        Edit in Flow
                                      </jc-button>
                                    </div>
                                    ${selectedTrace.error
                                      ? html`<div class="problems" role="alert">${selectedTrace.error}</div>`
                                      : nothing}
                                    ${selectedTrace.output_preview
                                      ? html`<pre class="debug-output-pre">${selectedTrace.output_preview}</pre>`
                                      : nothing}
                                    ${Object.keys(selectedTrace.metadata ?? {}).length > 0
                                      ? html`
                                          <div class="debug-meta-chips">
                                            ${Object.entries(selectedTrace.metadata ?? {}).map(
                                              ([k, v]) => html`<span class="debug-meta-chip">${k}=${v}</span>`,
                                            )}
                                          </div>
                                        `
                                      : nothing}
                                  </div>
                                `
                              : nothing}
                            ${finalOutputs.length > 0
                              ? html`
                                  <div class="debug-subhead">
                                    <h3>Outbound Payloads (${finalOutputs.length})</h3>
                                    ${hasAnyHl7Output
                                      ? html`
                                          <div class="edge-seg" role="group" aria-label="Outbound payload view">
                                            <button
                                              type="button"
                                              class=${this.debugOutputView === "raw" ? "edge-seg-btn active" : "edge-seg-btn"}
                                              @click=${() => (this.debugOutputView = "raw")}
                                            >
                                              Raw
                                            </button>
                                            <button
                                              type="button"
                                              class=${this.debugOutputView === "tree" ? "edge-seg-btn active" : "edge-seg-btn"}
                                              @click=${() => (this.debugOutputView = "tree")}
                                            >
                                              HL7 Tree
                                            </button>
                                          </div>
                                        `
                                      : nothing}
                                  </div>
                                  ${finalOutputs.map(
                                    ([nodeId, payload]) => html`
                                      <div class="debug-output-card">
                                        <div class="debug-subhead">
                                          <strong>${nodeNameById.get(nodeId) ?? nodeId}</strong>
                                          <jc-button
                                            size="sm"
                                            variant="ghost"
                                            @click=${() => {
                                              void navigator.clipboard?.writeText(payload).catch(() => undefined);
                                              s?.toasts.push("Outbound payload copied.", "ok");
                                            }}
                                          >
                                            Copy
                                          </jc-button>
                                        </div>
                                        ${this.debugOutputView === "tree" && isLikelyHL7(payload)
                                          ? html`<jc-hl7-viewer .raw=${payload}></jc-hl7-viewer>`
                                          : html`<pre class="debug-output-pre">${payload}</pre>`}
                                      </div>
                                    `,
                                  )}
                                `
                              : nothing}
                          </div>
                        `
                      : html`
                          <div class="debug-script-bar">
                            <select
                              class="debug-native-select debug-target-select"
                              aria-label="Script target"
                              .value=${live(activeKey)}
                              @change=${(e: Event) => {
                                this.selectScriptTargetKey((e.target as HTMLSelectElement).value);
                              }}
                            >
                              ${targets.map(
                                (t) => html`
                                  <option value=${t.key} ?selected=${t.key === activeKey} .selected=${t.key === activeKey}>
                                    ${t.label}${t.code.trim() ? "" : " (empty)"}
                                  </option>
                                `,
                              )}
                            </select>
                            <jc-badge tone="info">Read-only</jc-badge>
                            <jc-button
                              size="sm"
                              variant="secondary"
                              ?disabled=${!activeTarget}
                              @click=${() => this.openEditForTargetKey(activeKey)}
                            >
                              Edit in Flow
                            </jc-button>
                          </div>
                          <div class="debug-bp-strip" aria-label="Breakpoints">
                            ${totalBps === 0
                              ? html`<span class="palette-meta">Click a line number or gutter to toggle a breakpoint.</span>`
                              : html`
                                  ${bpEntries.map(
                                    ({ key, bp }) => html`
                                      <span class=${bp.enabled ? "debug-bp-chip" : "debug-bp-chip disabled"}>
                                        <input
                                          type="checkbox"
                                          aria-label=${`Toggle breakpoint ${formatBpShort(key, bp.line)}`}
                                          .checked=${bp.enabled}
                                          @change=${() => this.toggleBreakpointEnabled(key, bp.line)}
                                        />
                                        <button
                                          type="button"
                                          class="debug-bp-jump"
                                          title=${`${targetLabelByKey.get(key) ?? key} line ${bp.line}`}
                                          @click=${() => this.selectScriptTargetKey(key)}
                                        >
                                          ${formatBpShort(key, bp.line)}
                                        </button>
                                        <button
                                          type="button"
                                          class="debug-bp-remove"
                                          aria-label=${`Remove breakpoint line ${bp.line}`}
                                          @click=${() => this.removeBreakpoint(key, bp.line)}
                                        >
                                          ×
                                        </button>
                                      </span>
                                    `,
                                  )}
                                  <button
                                    type="button"
                                    class="debug-bp-clear"
                                    @click=${() => this.clearAllBreakpoints()}
                                  >
                                    Clear all
                                  </button>
                                `}
                          </div>
                          <div class="debug-code-fill">
                            ${!activeTarget
                              ? html`
                                  <div class="debug-empty-fill">
                                    <span>No script targets found in this flow.</span>
                                  </div>
                                `
                              : !activeTarget.code.trim()
                                ? html`
                                    <div class="debug-empty-fill">
                                      <span>No script configured for <strong>${activeTarget.label}</strong>.</span>
                                      ${!activeTarget.readonly
                                        ? html`
                                            <div>
                                              <jc-button
                                                size="sm"
                                                variant="primary"
                                                @click=${() => this.openEditForTargetKey(activeKey)}
                                              >
                                                Edit in Flow
                                              </jc-button>
                                            </div>
                                          `
                                        : nothing}
                                    </div>
                                  `
                                : html`
                                    <jc-code-editor
                                      fill
                                      readonly
                                      .language=${activeTarget.language}
                                      label=""
                                      .showReference=${false}
                                      .value=${activeTarget.code}
                                      .scriptContext=${activeTarget.scriptKind as LuaScriptContext}
                                      .breakpoints=${this.activeBreakpoints}
                                      .activeLine=${this.activeDebugLine}
                                      @jc-breakpoint-toggle=${(
                                        e: CustomEvent<{ line: number; breakpoints: number[] }>,
                                      ) => this.toggleBreakpointForActiveTarget(e.detail.line)}
                                    ></jc-code-editor>
                                  `}
                          </div>
                          ${paused
                            ? html`
                                <div class="debug-paused-drawer">
                                  <div class="debug-drawer-head">
                                    <div class="row">
                                      <jc-badge tone="warn">
                                        Paused line ${paused.target.line}
                                      </jc-badge>
                                      <span class="palette-meta">
                                        ${paused.reason ? `${paused.reason} · ` : ""}${formatDebugTraceRole(paused.target.role)}
                                      </span>
                                    </div>
                                    <div class="edge-seg" role="tablist" aria-label="Debugger inspector">
                                      <button
                                        type="button"
                                        role="tab"
                                        aria-selected=${String(this.debugPauseTab === "locals")}
                                        class=${this.debugPauseTab === "locals" ? "edge-seg-btn active" : "edge-seg-btn"}
                                        @click=${() => (this.debugPauseTab = "locals")}
                                      >
                                        Locals &amp; Watch
                                      </button>
                                      <button
                                        type="button"
                                        role="tab"
                                        aria-selected=${String(this.debugPauseTab === "stack")}
                                        class=${this.debugPauseTab === "stack" ? "edge-seg-btn active" : "edge-seg-btn"}
                                        @click=${() => (this.debugPauseTab = "stack")}
                                      >
                                        Call Stack
                                      </button>
                                      <button
                                        type="button"
                                        role="tab"
                                        aria-selected=${String(this.debugPauseTab === "message")}
                                        class=${this.debugPauseTab === "message" ? "edge-seg-btn active" : "edge-seg-btn"}
                                        @click=${() => (this.debugPauseTab = "message")}
                                      >
                                        Message Snapshot
                                      </button>
                                    </div>
                                  </div>
                                  <div class="debug-drawer-body">
                                    ${this.debugPauseTab === "locals"
                                      ? html`
                                          <div class="debug-watch-row">
                                            <input
                                              type="text"
                                              class="debug-watch-input"
                                              aria-label="Watch expression"
                                              placeholder=${activeTarget?.language === "js"
                                                ? 'Watch expression (e.g. msg.get("PID.3.1"))'
                                                : 'Watch expression (e.g. msg:get("PID.3.1"))'}
                                              .value=${this.debugWatchExpr}
                                              @input=${(e: Event) => {
                                                this.debugWatchExpr = (e.target as HTMLInputElement).value;
                                              }}
                                              @keydown=${(e: KeyboardEvent) => {
                                                if (e.key === "Enter") {
                                                  void this.runDebugWatchEval();
                                                }
                                              }}
                                            />
                                            <jc-button
                                              size="sm"
                                              variant="secondary"
                                              @click=${() => void this.runDebugWatchEval()}
                                            >
                                              Eval
                                            </jc-button>
                                          </div>
                                          ${this.debugWatchResult
                                            ? html`<pre class="debug-output-pre">${this.debugWatchResult.error
                                                ? `Error: ${this.debugWatchResult.error}`
                                                : `${this.debugWatchResult.type}: ${JSON.stringify(this.debugWatchResult.value, null, 2)}`}</pre>`
                                            : nothing}
                                          ${(paused.locals ?? []).length === 0 && (paused.upvalues ?? []).length === 0
                                            ? html`<span class="palette-meta">No locals or upvalues in scope.</span>`
                                            : html`
                                                <ul class="debug-var-list">
                                                  ${(paused.locals ?? []).map(
                                                    (v) => html`<li><code>${v.name}</code> (${v.type}) = ${JSON.stringify(v.value)}</li>`,
                                                  )}
                                                  ${(paused.upvalues ?? []).map(
                                                    (v) => html`<li><code>[up] ${v.name}</code> (${v.type}) = ${JSON.stringify(v.value)}</li>`,
                                                  )}
                                                </ul>
                                              `}
                                        `
                                      : this.debugPauseTab === "stack"
                                        ? html`
                                            <ul class="debug-var-list">
                                              ${(paused.call_stack ?? []).map(
                                                (f) =>
                                                  html`<li>#${f.level} ${f.function} (${f.node_id ? `${f.node_id}:${f.role}` : f.role}:${f.line})</li>`,
                                              )}
                                            </ul>
                                          `
                                        : paused.message_raw && isLikelyHL7(paused.message_raw)
                                          ? html`<jc-hl7-viewer .raw=${paused.message_raw}></jc-hl7-viewer>`
                                          : paused.message_raw
                                            ? html`<pre class="debug-output-pre">${paused.message_raw}</pre>`
                                            : html`<span class="palette-meta">No message payload at this hook.</span>`}
                                  </div>
                                </div>
                              `
                            : nothing}
                        `}
                  </div>
                </div>
              `;
            })()
          : nothing}

        ${this.activeTab === "config"
          ? html`<section class="config-pane">
              <div class="detail-header">
                <div class="row">
                  <h2>Flow Configuration</h2>
                  <jc-badge tone="info">Read-only YAML</jc-badge>
                </div>
                <div class="row">
                  <jc-button size="sm" @click=${this.loadYAML}>Refresh</jc-button>
                  <jc-button
                    size="sm"
                    @click=${() => {
                      void navigator.clipboard?.writeText(this.yamlText).catch(() => undefined);
                      s?.toasts.push("YAML copied.", "ok");
                    }}
                  >
                    Copy YAML
                  </jc-button>
                </div>
              </div>
              ${this.dirty
                ? html`<span class="palette-meta">Displays the last saved configuration. Save changes to refresh.</span>`
                : nothing}
              <jc-code-editor
                fill
                readonly
                language="yaml"
                label=""
                .showReference=${false}
                .value=${this.yamlText || "# Loading YAML..."}
              ></jc-code-editor>
            </section>`
          : nothing}

        ${this.activeTab === "revisions"
          ? html`<section class="revisions-pane">
              <div class="revisions-list-wrap">
                <jc-table
                  caption="Revision History"
                  .columns=${[
                    { key: "revision", header: "Rev" },
                    { key: "comment", header: "Comment" },
                    { key: "created_at", header: "Created" },
                    {
                      key: "actions",
                      header: "Actions",
                      render: (row: Record<string, unknown>) => {
                        const rev = row._rev as Revision;
                        const isSelected = this.selectedRevision?.revision === rev.revision;
                        const isCurrentRev = rev.revision === fl?.revision;
                        const matchesCurrentSpec = JSON.stringify(rev.spec) === JSON.stringify(this.spec);
                        const rollbackDisabled = isCurrentRev || (!this.dirty && matchesCurrentSpec);
                        return html`<div class="row">
                          <jc-button
                            size="sm"
                            variant=${isSelected ? "primary" : "ghost"}
                            @click=${() => {
                              this.selectedRevision = rev;
                              this.diffActiveHunk = 0;
                            }}
                          >
                            Diff
                          </jc-button>
                          <jc-can permission="flow:write">
                            <jc-button
                              size="sm"
                              variant="secondary"
                              ?disabled=${rollbackDisabled}
                              title=${isCurrentRev
                                ? "This is already the current revision"
                                : rollbackDisabled
                                  ? "Current flow definition already matches this revision"
                                  : `Rollback flow to revision ${rev.revision}`}
                              @click=${() => {
                                this.pendingRollback = rev;
                              }}
                            >
                              ${s?.i18n.t("flows.rollback") ?? "Rollback"}
                            </jc-button>
                          </jc-can>
                        </div>`;
                      },
                    },
                  ]}
                  .rows=${this.revisions.map((r) => ({
                    revision: r.revision,
                    comment: r.comment || "-",
                    created_at: r.created_at,
                    _rev: r,
                  }))}
                ></jc-table>
              </div>
              <div class="revisions-diff-wrap">
                ${this.selectedRevision
                  ? this.renderSideBySideDiff(
                      JSON.stringify(this.selectedRevision.spec, null, 2),
                      JSON.stringify(this.spec, null, 2),
                      `Revision ${this.selectedRevision.revision} (${this.selectedRevision.comment || "saved"})`,
                      `Current${this.dirty ? " (unsaved edits)" : fl ? ` (rev ${fl.revision})` : ""}`,
                      `Revision ${this.selectedRevision.revision} → Current`,
                    )
                  : html`<div class="debug-empty-fill">Select a revision above to compare with the current flow.</div>`}
              </div>
            </section>`
          : nothing}
      </jc-tabs>

      <jc-dialog
        size="xl"
        heading=${s?.i18n.t("flows.conflict.title") ?? "Save Conflict"}
        .open=${this.conflictFlow !== null}
        @jc-close=${() => (this.conflictFlow = null)}
      >
        <p>Another user updated this flow to revision ${this.conflictFlow?.revision}. Review changes below:</p>
        ${this.conflictFlow
          ? html`<div class="conflict-diff-box">
              ${this.renderSideBySideDiff(
                JSON.stringify(this.conflictFlow.spec, null, 2),
                JSON.stringify(this.spec, null, 2),
                `Server (Revision ${this.conflictFlow.revision})`,
                "Your Local Changes",
              )}
            </div>`
          : nothing}
        <jc-button
          slot="footer"
          @click=${() => {
            if (this.conflictFlow) this.applyLoadedFlow(this.conflictFlow);
          }}
        >
          Reload Server Version
        </jc-button>
        <jc-button
          slot="footer"
          variant="danger"
          @click=${() => {
            const latestRev = this.conflictFlow?.revision;
            this.conflictFlow = null;
            if (latestRev) void this.save(`"${latestRev}"`);
          }}
        >
          Overwrite with My Changes
        </jc-button>
      </jc-dialog>

      ${(() => {
        const sel = this.editingNodeId
          ? (this.spec.nodes ?? []).find((n) => n.id === this.editingNodeId)
          : undefined;
        const desc = sel ? this.findConnectorDesc(sel.type, sel.kind) : undefined;
        const fields: SchemaFieldDef[] = this.toSchemaFields(desc?.fields);
        const effDT = sel
          ? sel.kind === "input"
            ? sel.inbound_type || defaultNodeDataTypes("input", sel.type, desc).inbound_type || "raw"
            : (sel.outbound_type ?? "")
          : "";
        const dtDesc = sel ? this.findDataTypeDesc(effDT) : undefined;
        const part = sel
          ? partitionConnectorDialog(sel, fields, dtDesc, (raw) => this.toSchemaFields(raw))
          : undefined;
        const activeNodeTab: ConnectorDialogTabId =
          part && part.tabs.some((t) => t.id === this.nodeDialogTab)
            ? this.nodeDialogTab
            : (part?.tabs[0]?.id ?? "settings");
        const props = (sel?.properties ?? {}) as Record<string, unknown>;
        const inProps = (sel?.inbound_properties ?? {}) as Record<string, unknown>;
        const outProps = (sel?.outbound_properties ?? {}) as Record<string, unknown>;
        const hasCustomIn = Object.keys(inProps).length > 0;
        const hasCustomOut = Object.keys(outProps).length > 0;
        const hasCustomAckDT = Boolean(
          part && part.ackDataTypeFields.some((f) => inProps[f.name] !== undefined),
        );
        const queueFields: SchemaFieldDef[] = [
          {
            name: "queue.mode",
            type: "radio",
            label: "Queue Messages",
            default: "queue_always",
            group: "Queue & Retry Settings",
            options: [
              { value: "queue_always", label: "Always (durable queue)" },
              { value: "queue_on_failure", label: "On Failure (send sync, queue on error)" },
              { value: "never", label: "Never (synchronous)" },
            ],
          },
          { name: "queue.threads", type: "integer", label: "Max Worker Threads", default: 1, group: "Queue & Retry Settings" },
          {
            name: "queue.retry.max_attempts",
            type: "integer",
            label: "Max Retry Attempts (0 = unlimited)",
            default: 0,
            group: "Queue & Retry Settings",
            visible_when: [{ field: "queue.mode", values: ["queue_always", "queue_on_failure"] }],
          },
          {
            name: "queue.retry.initial_delay_ms",
            type: "integer",
            label: "Initial Retry Delay (ms)",
            default: 5000,
            group: "Queue & Retry Settings",
            visible_when: [{ field: "queue.mode", values: ["queue_always", "queue_on_failure"] }],
          },
          {
            name: "queue.retry.max_delay_ms",
            type: "integer",
            label: "Max Retry Delay (ms)",
            default: 300000,
            group: "Queue & Retry Settings",
            visible_when: [{ field: "queue.mode", values: ["queue_always", "queue_on_failure"] }],
          },
          { name: "queue.ordering_key_column", type: "string", label: "Ordering Key Column (optional)", group: "Ordering & Poison Handling" },
          { name: "queue.ordering_key_expr", type: "string", label: "Ordering Key Expression (optional)", group: "Ordering & Poison Handling" },
          {
            name: "queue.poison_policy",
            type: "enum",
            label: "Poison Message Policy",
            default: "pause_key",
            enum: ["pause_key", "dead_letter_and_continue"],
            group: "Ordering & Poison Handling",
          },
        ];
        const updateProps = (nodeId: string, nextProps: Record<string, unknown>) =>
          this.updateNodeById(
            nodeId,
            (n) => ({ ...n, properties: nextProps }),
            `Edit ${nodeId} properties`,
            `props:${nodeId}`,
          );
        return html`
          <jc-dialog
            size="full"
            heading=${sel ? `Connector: ${sel.name || sel.type}` : "Connector Settings"}
            .open=${Boolean(sel)}
            @jc-close=${() => this.closeNodeSettings()}
          >
            ${sel && part
              ? html`
                  <div class="connector-dialog-stack">
                    <div class="connector-header-bar">
                      <div class="connector-header-main">
                        <jc-badge tone="info">${sel.kind} · ${sel.type}</jc-badge>
                        <jc-input
                          compact
                          label="Name"
                          .value=${sel.name ?? ""}
                          placeholder=${sel.type}
                          ?disabled=${!canWrite}
                          @jc-input=${(ev: CustomEvent<{ value: string }>) =>
                            this.updateNodeById(
                              sel.id,
                              (n) => ({ ...n, name: ev.detail.value }),
                              `Rename ${sel.id}`,
                              `name:${sel.id}`,
                            )}
                        ></jc-input>
                      </div>
                      <jc-checkbox
                        variant="switch"
                        label="Connector Enabled"
                        .checked=${sel.enabled !== false}
                        ?disabled=${!canWrite}
                        @jc-change=${(ev: CustomEvent<{ checked: boolean }>) =>
                          this.updateNodeById(
                            sel.id,
                            (n) => ({ ...n, enabled: ev.detail.checked }),
                            `Toggle ${sel.id}`,
                          )}
                      ></jc-checkbox>
                    </div>

                    ${!desc
                      ? this.connectorsLoading
                        ? html`<span class="palette-meta">Loading connector settings…</span>`
                        : html`
                            <div class="row">
                              <span class="palette-meta">
                                Could not load connector settings${this.connectorsError ? `: ${this.connectorsError}` : ""}.
                              </span>
                              <jc-button
                                size="sm"
                                variant="secondary"
                                @click=${() => this.ensureCatalogsLoaded(true, { type: sel.type, kind: sel.kind })}
                              >
                                Retry
                              </jc-button>
                            </div>
                          `
                      : nothing}

                    <jc-tabs
                      label="Connector configuration tabs"
                      .tabs=${part.tabs}
                      .activeId=${activeNodeTab}
                      @jc-tab-change=${(ev: CustomEvent<{ id: ConnectorDialogTabId }>) => {
                        this.nodeDialogTab = ev.detail.id;
                      }}
                    >
                      ${activeNodeTab === "settings" && part.settingsFields.length > 0
                        ? (() => {
                            const hasCodeSettings = part.settingsFields.some(
                              (f) => f.type === "code" || (f.type === "text" && f.name === "code"),
                            );
                            return html`
                              <div class=${hasCodeSettings ? "connector-tab-body connector-tab-body-fill" : "connector-tab-body"}>
                                <jc-schema-form
                                  compact
                                  ?fill-code=${hasCodeSettings}
                                  .fields=${part.settingsFields}
                                  .value=${props}
                                  .renderCodeField=${this.renderLuaCodeField}
                                  ?readonly=${!canWrite}
                                  @jc-schema-change=${(ev: CustomEvent<{ value: Record<string, unknown> }>) =>
                                    updateProps(sel.id, ev.detail.value)}
                                ></jc-schema-form>
                              </div>
                            `;
                          })()
                        : nothing}

                      ${activeNodeTab === "security"
                        ? html`
                            <div class="connector-tab-body">
                              <jc-schema-form
                                compact
                                .fields=${part.securityFields}
                                .value=${props}
                                ?readonly=${!canWrite}
                                @jc-schema-change=${(ev: CustomEvent<{ value: Record<string, unknown> }>) =>
                                  updateProps(sel.id, ev.detail.value)}
                              ></jc-schema-form>
                            </div>
                          `
                        : nothing}

                      ${activeNodeTab === "ack"
                        ? html`
                            <div class=${sel.kind === "output" ? "connector-tab-body connector-tab-body-fill" : "connector-tab-body"}>
                              ${part.ackFields.length > 0
                                ? html`
                                    <jc-schema-form
                                      compact
                                      .fields=${part.ackFields}
                                      .value=${props}
                                      ?readonly=${!canWrite}
                                      @jc-schema-change=${(ev: CustomEvent<{ value: Record<string, unknown> }>) =>
                                        updateProps(sel.id, ev.detail.value)}
                                    ></jc-schema-form>
                                  `
                                : nothing}
                              ${sel.kind === "input" && part.ackDataTypeFields.length > 0
                                ? html`
                                    <div class="connector-section-box">
                                      <div class="detail-header">
                                        <div class="row">
                                          <strong>${dtDesc?.label ?? effDT} ACK Response Generation</strong>
                                          ${hasCustomAckDT
                                            ? html`<jc-badge tone="info">Customized</jc-badge>`
                                            : html`<jc-badge tone="neutral">Defaults</jc-badge>`}
                                        </div>
                                        ${canWrite
                                          ? html`
                                              <jc-button
                                                size="sm"
                                                variant="ghost"
                                                ?disabled=${!hasCustomAckDT}
                                                @click=${() => {
                                                  const cleaned = { ...inProps };
                                                  for (const f of part.ackDataTypeFields) {
                                                    delete cleaned[f.name];
                                                  }
                                                  this.updateNodeById(
                                                    sel.id,
                                                    (n) => ({
                                                      ...n,
                                                      inbound_properties:
                                                        Object.keys(cleaned).length > 0 ? cleaned : undefined,
                                                    }),
                                                    `Reset ${sel.id} ACK response properties`,
                                                  );
                                                }}
                                              >
                                                Restore ACK Defaults
                                              </jc-button>
                                            `
                                          : nothing}
                                      </div>
                                      <jc-schema-form
                                        compact
                                        .fields=${part.ackDataTypeFields}
                                        .value=${inProps}
                                        ?readonly=${!canWrite}
                                        @jc-schema-change=${(ev: CustomEvent<{ value: Record<string, unknown> }>) =>
                                          this.updateNodeById(
                                            sel.id,
                                            (n) => ({ ...n, inbound_properties: ev.detail.value }),
                                            `Edit ${sel.id} ACK response properties`,
                                            `inprops:${sel.id}`,
                                          )}
                                      ></jc-schema-form>
                                    </div>
                                  `
                                : nothing}
                              ${sel.kind === "output"
                                ? (() => {
                                    const respOverrideLang = sel.response_transformer?.language ?? "";
                                    const respLang = resolveScriptLanguage(this.spec.script_language, respOverrideLang);
                                    const respLangLabel = respLang === "js" ? "JavaScript" : "Lua";
                                    return html`
                                    <div class="connector-section-box connector-section-fill">
                                      <div class="detail-header">
                                        <div class="row">
                                          <strong>Response Transformer</strong>
                                          ${part.hasActiveResponseTransformer
                                            ? html`<jc-badge tone="ok">Active</jc-badge>`
                                            : nothing}
                                        </div>
                                        ${canWrite
                                          ? html`
                                              <div class="row">
                                                <jc-select
                                                  compact
                                                  aria-label="Response transformer language"
                                                  .value=${respOverrideLang}
                                                  .options=${STEP_SCRIPT_LANGUAGE_OPTIONS}
                                                  @jc-change=${(ev: CustomEvent<{ value: string }>) => {
                                                    const langVal = ev.detail.value;
                                                    this.updateNodeById(
                                                      sel.id,
                                                      (n) => {
                                                        const prevScript = n.response_transformer?.script ?? "";
                                                        if (!langVal && !prevScript.trim()) {
                                                          return { ...n, response_transformer: undefined };
                                                        }
                                                        return {
                                                          ...n,
                                                          response_transformer: {
                                                            ...(langVal ? { language: langVal } : {}),
                                                            script: prevScript,
                                                          },
                                                        };
                                                      },
                                                      `Change ${sel.id} response transformer language`,
                                                    );
                                                  }}
                                                ></jc-select>
                                                <jc-button
                                                  size="sm"
                                                  variant="ghost"
                                                  @click=${() =>
                                                    this.requestScriptAction(
                                                      "template",
                                                      `${sel.name || sel.type} response transformer`,
                                                      sel.response_transformer?.script ?? "",
                                                      () =>
                                                        this.updateNodeById(
                                                          sel.id,
                                                          (n) => ({
                                                            ...n,
                                                            response_transformer: {
                                                              ...(n.response_transformer?.language
                                                                ? { language: n.response_transformer.language }
                                                                : {}),
                                                              script: defaultScriptStub("response_transformer", respLang),
                                                            },
                                                          }),
                                                          `Insert ${sel.id} response transformer template`,
                                                        ),
                                                    )}
                                                >
                                                  Insert Template
                                                </jc-button>
                                                <jc-button
                                                  size="sm"
                                                  variant="ghost"
                                                  ?disabled=${!part.hasActiveResponseTransformer}
                                                  @click=${() =>
                                                    this.requestScriptAction(
                                                      "clear",
                                                      `${sel.name || sel.type} response transformer`,
                                                      sel.response_transformer?.script ?? "",
                                                      () =>
                                                        this.updateNodeById(
                                                          sel.id,
                                                          (n) => ({ ...n, response_transformer: undefined }),
                                                          `Clear ${sel.id} response transformer`,
                                                        ),
                                                    )}
                                                >
                                                  Clear
                                                </jc-button>
                                              </div>
                                            `
                                          : nothing}
                                      </div>
                                      <span class="palette-meta">
                                        Parses this destination's response (e.g. HL7 ACK, HTTP body) to determine SENT, QUEUED, or ERROR.
                                      </span>
                                      <jc-code-editor
                                        fill
                                        label=${`Response Transformer ${respLangLabel} Script`}
                                        .language=${respLang}
                                        script-context="response_transformer"
                                        .value=${sel.response_transformer?.script ?? ""}
                                        ?readonly=${!canWrite}
                                        @jc-input=${(ev: CustomEvent<{ value: string }>) => {
                                          const val = ev.detail.value;
                                          this.updateNodeById(
                                            sel.id,
                                            (n) => {
                                              const langVal = n.response_transformer?.language;
                                              return {
                                                ...n,
                                                response_transformer: val.trim()
                                                  ? { ...(langVal ? { language: langVal } : {}), script: val }
                                                  : langVal
                                                    ? { language: langVal, script: "" }
                                                    : undefined,
                                              };
                                            },
                                            `Edit ${sel.id} response transformer`,
                                            `resp:${sel.id}`,
                                          );
                                        }}
                                      ></jc-code-editor>
                                    </div>
                                  `;
                                  })()
                                : nothing}
                            </div>
                          `
                        : nothing}

                      ${activeNodeTab === "queue" && sel.kind === "output"
                        ? html`
                            <div class="connector-tab-body">
                              <jc-schema-form
                                compact
                                .fields=${queueFields}
                                .value=${{ queue: sel.queue ?? { mode: "queue_always", threads: 1 } }}
                                ?readonly=${!canWrite}
                                @jc-schema-change=${(ev: CustomEvent<{ value: Record<string, unknown> }>) => {
                                  const q = ev.detail.value.queue as FlowsNode["queue"];
                                  this.updateNodeById(
                                    sel.id,
                                    (n) => ({ ...n, queue: q }),
                                    `Edit ${sel.id} queue settings`,
                                    `queue:${sel.id}`,
                                  );
                                }}
                              ></jc-schema-form>
                            </div>
                          `
                        : nothing}

                      ${activeNodeTab === "template" && sel.kind === "output"
                        ? (() => {
                            const hasCustomTpl = !isDefaultPayloadTemplate(sel.template);
                            const useTemplate = this.templateToggleOverrides[sel.id] ?? hasCustomTpl;
                            const tplFields: SchemaFieldDef[] = [
                              {
                                name: "use_template",
                                type: "boolean",
                                label: "Wrap Outbound Payload with Template",
                                default: false,
                                group: "Payload Wrapper Template",
                                help: "Off by default — sends serialized message bytes directly (binary-safe). Enable to wrap text payloads with metadata or envelopes.",
                              },
                              {
                                name: "template",
                                type: "text",
                                label: "Outbound Payload Template",
                                default: "${message.toString()}",
                                group: "Payload Wrapper Template",
                                help: "Supports ${message.toString()} (serialized message), ${message.id}, ${meta.key}, and ${flow_map.key}.",
                                visible_when: [{ field: "use_template", values: [true] }],
                              },
                            ];
                            return html`
                              <div class="connector-tab-body">
                                ${part.templateFields.length > 0
                                  ? html`
                                      <jc-schema-form
                                        compact
                                        .fields=${part.templateFields}
                                        .value=${props}
                                        ?readonly=${!canWrite}
                                        @jc-schema-change=${(ev: CustomEvent<{ value: Record<string, unknown> }>) =>
                                          updateProps(sel.id, ev.detail.value)}
                                      ></jc-schema-form>
                                    `
                                  : nothing}
                                <jc-schema-form
                                  compact
                                  .fields=${tplFields}
                                  .value=${{
                                    use_template: useTemplate,
                                    template: sel.template ?? "${message.toString()}",
                                  }}
                                  ?readonly=${!canWrite}
                                  @jc-schema-change=${(ev: CustomEvent<{ value: Record<string, unknown> }>) => {
                                    const v = ev.detail.value;
                                    const nextUseTpl = Boolean(v.use_template);
                                    this.templateToggleOverrides = {
                                      ...this.templateToggleOverrides,
                                      [sel.id]: nextUseTpl,
                                    };
                                    const tpl =
                                      nextUseTpl &&
                                      typeof v.template === "string" &&
                                      !isDefaultPayloadTemplate(v.template)
                                        ? v.template
                                        : undefined;
                                    this.updateNodeById(
                                      sel.id,
                                      (n) => ({ ...n, template: tpl }),
                                      `Edit ${sel.id} outbound template`,
                                      `tpl:${sel.id}`,
                                    );
                                  }}
                                ></jc-schema-form>
                              </div>
                            `;
                          })()
                        : nothing}

                      ${activeNodeTab === "datatype"
                        ? sel.kind === "input"
                          ? html`
                              <div class="connector-tab-body">
                                <div class="dialog-grid-2">
                                  <jc-select
                                    compact
                                    label="Inbound Data Type"
                                    .value=${effDT}
                                    .options=${[...DATA_TYPE_OPTIONS]}
                                    ?disabled=${!canWrite}
                                    @jc-change=${(ev: CustomEvent<{ value: string }>) =>
                                      this.updateNodeById(
                                        sel.id,
                                        (n) => ({ ...n, inbound_type: ev.detail.value, inbound_properties: undefined }),
                                        `Set ${sel.id} inbound data type`,
                                      )}
                                  ></jc-select>
                                </div>
                                ${part.dataTypeFields.length > 0
                                  ? html`
                                      <div class="connector-section-box">
                                        <div class="detail-header">
                                          <div class="row">
                                            <strong>${dtDesc?.label ?? effDT} Properties</strong>
                                            ${hasCustomIn
                                              ? html`<jc-badge tone="info">Customized</jc-badge>`
                                              : html`<jc-badge tone="neutral">Defaults</jc-badge>`}
                                          </div>
                                          ${canWrite
                                            ? html`
                                                <jc-button
                                                  size="sm"
                                                  variant="ghost"
                                                  ?disabled=${!hasCustomIn}
                                                  @click=${() =>
                                                    this.updateNodeById(
                                                      sel.id,
                                                      (n) => ({ ...n, inbound_properties: undefined }),
                                                      `Reset ${sel.id} inbound data type properties`,
                                                    )}
                                                >
                                                  Restore Defaults
                                                </jc-button>
                                              `
                                            : nothing}
                                        </div>
                                        <jc-schema-form
                                          compact
                                          .fields=${part.dataTypeFields}
                                          .value=${inProps}
                                          ?readonly=${!canWrite}
                                          @jc-schema-change=${(ev: CustomEvent<{ value: Record<string, unknown> }>) =>
                                            this.updateNodeById(
                                              sel.id,
                                              (n) => ({ ...n, inbound_properties: ev.detail.value }),
                                              `Edit ${sel.id} inbound data type properties`,
                                              `inprops:${sel.id}`,
                                            )}
                                        ></jc-schema-form>
                                      </div>
                                    `
                                  : html`<span class="palette-meta">No additional inbound properties for this data type.</span>`}
                              </div>
                            `
                          : html`
                              <div class="connector-tab-body">
                                <div class="dialog-grid-2">
                                  <jc-select
                                    compact
                                    label="Outbound Data Type"
                                    .value=${effDT}
                                    .options=${[{ value: "", label: "Inherit from upstream" }, ...DATA_TYPE_OPTIONS]}
                                    ?disabled=${!canWrite}
                                    @jc-change=${(ev: CustomEvent<{ value: string }>) =>
                                      this.updateNodeById(
                                        sel.id,
                                        (n) => ({
                                          ...n,
                                          outbound_type: ev.detail.value || undefined,
                                          outbound_properties: undefined,
                                        }),
                                        `Set ${sel.id} outbound data type`,
                                      )}
                                  ></jc-select>
                                </div>
                                ${part.dataTypeFields.length > 0
                                  ? html`
                                      <div class="connector-section-box">
                                        <div class="detail-header">
                                          <div class="row">
                                            <strong>${dtDesc?.label ?? effDT} Outbound Properties</strong>
                                            ${hasCustomOut
                                              ? html`<jc-badge tone="info">Customized</jc-badge>`
                                              : html`<jc-badge tone="neutral">Defaults</jc-badge>`}
                                          </div>
                                          ${canWrite
                                            ? html`
                                                <jc-button
                                                  size="sm"
                                                  variant="ghost"
                                                  ?disabled=${!hasCustomOut}
                                                  @click=${() =>
                                                    this.updateNodeById(
                                                      sel.id,
                                                      (n) => ({ ...n, outbound_properties: undefined }),
                                                      `Reset ${sel.id} outbound data type properties`,
                                                    )}
                                                >
                                                  Restore Defaults
                                                </jc-button>
                                              `
                                            : nothing}
                                        </div>
                                        <jc-schema-form
                                          compact
                                          .fields=${part.dataTypeFields}
                                          .value=${outProps}
                                          ?readonly=${!canWrite}
                                          @jc-schema-change=${(ev: CustomEvent<{ value: Record<string, unknown> }>) =>
                                            this.updateNodeById(
                                              sel.id,
                                              (n) => ({ ...n, outbound_properties: ev.detail.value }),
                                              `Edit ${sel.id} outbound data type properties`,
                                              `outprops:${sel.id}`,
                                            )}
                                        ></jc-schema-form>
                                      </div>
                                    `
                                  : html`<span class="palette-meta">No additional outbound properties for this data type.</span>`}
                              </div>
                            `
                        : nothing}
                    </jc-tabs>
                  </div>
                `
              : nothing}
            ${canWrite && sel
              ? html`
                  <jc-button
                    slot="footer"
                    variant="danger"
                    @click=${() => this.requestDeleteNode(sel.id)}
                  >
                    Delete Connector
                  </jc-button>
                `
              : nothing}
            <jc-button slot="footer" variant="primary" @click=${() => this.closeNodeSettings()}>
              Done
            </jc-button>
          </jc-dialog>
        `;
      })()}

      ${(() => {
        const edgeRef = this.editingEdge;
        const src = edgeRef ? (this.spec.nodes ?? []).find((n) => n.id === edgeRef.from) : undefined;
        const dst = edgeRef ? (this.spec.nodes ?? []).find((n) => n.id === edgeRef.to) : undefined;
        const isFilter = this.edgeDialogTab === "filter";
        const activeKind: EdgeStepKind = isFilter ? "filter" : "transformer";
        const activeSteps = isFilter ? this.edgeFilters : this.edgeTransformers;
        const rawIdx = isFilter ? this.selectedEdgeFilterIdx : this.selectedEdgeTransformerIdx;
        const selectedIdx = activeSteps.length > 0 ? Math.min(Math.max(rawIdx, 0), activeSteps.length - 1) : 0;
        const selectedStep = activeSteps[selectedIdx];
        const activeFilterCount = countActiveEdgeSteps(this.edgeFilters);
        const activeTransformerCount = countActiveEdgeSteps(this.edgeTransformers);
        const stepTitle = isFilter ? "Filter" : "Transformer";
        const selectStep = (idx: number) => {
          if (isFilter) this.selectedEdgeFilterIdx = idx;
          else this.selectedEdgeTransformerIdx = idx;
        };
        return html`
          <jc-dialog
            size="full"
            heading=${edgeRef ? `Connection: ${src?.name || src?.type || "Source"} → ${dst?.name || dst?.type || "Destination"}` : "Edit Connection"}
            .open=${edgeRef !== null}
            @jc-close=${() => (this.editingEdge = null)}
          >
            ${edgeRef
              ? html`
                  <div class="connector-dialog-stack">
                    <div class="detail-header edge-dialog-bar">
                      <div class="row">
                        <jc-button
                          size="sm"
                          variant=${this.edgeDialogTab === "settings" ? "primary" : "secondary"}
                          @click=${() => (this.edgeDialogTab = "settings")}
                        >
                          Settings
                        </jc-button>
                        <jc-button
                          size="sm"
                          variant=${isFilter ? "primary" : "secondary"}
                          @click=${() => (this.edgeDialogTab = "filter")}
                        >
                          Filter ${activeFilterCount > 0 ? html`<jc-badge tone="warn">${activeFilterCount}</jc-badge>` : nothing}
                        </jc-button>
                        <jc-button
                          size="sm"
                          variant=${this.edgeDialogTab === "transformer" ? "primary" : "secondary"}
                          @click=${() => (this.edgeDialogTab = "transformer")}
                        >
                          Transformer ${activeTransformerCount > 0 ? html`<jc-badge tone="ok">${activeTransformerCount}</jc-badge>` : nothing}
                        </jc-button>
                      </div>
                      <jc-checkbox
                        variant="switch"
                        label="Connection Enabled"
                        .checked=${this.edgeEnabled}
                        ?disabled=${!canWrite}
                        @jc-change=${(ev: CustomEvent<{ checked: boolean }>) => (this.edgeEnabled = ev.detail.checked)}
                      ></jc-checkbox>
                    </div>
                    ${this.edgeDialogTab === "settings"
                      ? html`
                          <div class="edge-tab-scroll">
                            <div class="dialog-grid-2">
                              <jc-input
                                compact
                                label="Route Name (optional)"
                                .value=${this.edgeName}
                                placeholder="e.g. ADT to Billing"
                                ?disabled=${!canWrite}
                                @jc-input=${(ev: CustomEvent<{ value: string }>) => (this.edgeName = ev.detail.value)}
                              ></jc-input>
                              <jc-input
                                compact
                                type="number"
                                label="Execution Priority (lower runs first)"
                                .value=${String(this.edgePriority)}
                                ?disabled=${!canWrite}
                                @jc-input=${(ev: CustomEvent<{ value: string }>) => {
                                  const n = Number(ev.detail.value);
                                  this.edgePriority = Number.isFinite(n) ? Math.trunc(n) : 0;
                                }}
                              ></jc-input>
                            </div>
                            <div class="dialog-grid-2">
                              <jc-input
                                compact
                                label="Description (optional)"
                                .value=${this.edgeDescription}
                                placeholder="Notes about this route"
                                ?disabled=${!canWrite}
                                @jc-input=${(ev: CustomEvent<{ value: string }>) => (this.edgeDescription = ev.detail.value)}
                              ></jc-input>
                              <jc-select
                                compact
                                label="On Filter / Transformer Error"
                                .value=${this.edgeErrorAction}
                                .options=${[
                                  { value: "continue", label: "Continue other branches (isolate error)" },
                                  { value: "fail_message", label: "Fail entire message" },
                                ]}
                                ?disabled=${!canWrite}
                                @jc-change=${(ev: CustomEvent<{ value: string }>) => (this.edgeErrorAction = ev.detail.value)}
                              ></jc-select>
                            </div>
                            <jc-checkbox
                              variant="switch"
                              label="Wait for Previous Sibling Destination"
                              .checked=${this.edgeWaitForPrevious}
                              ?disabled=${!canWrite}
                              @jc-change=${(ev: CustomEvent<{ checked: boolean }>) => (this.edgeWaitForPrevious = ev.detail.checked)}
                            ></jc-checkbox>
                          </div>
                        `
                      : html`
                          <div class="edge-steps-layout">
                            <aside class="edge-steps-sidebar" aria-label=${`${stepTitle} steps`}>
                              <div class="edge-steps-head">
                                <span class="edge-steps-title">${stepTitle} Steps (${activeSteps.length})</span>
                                ${canWrite
                                  ? html`
                                      <jc-button
                                        size="sm"
                                        variant="secondary"
                                        @click=${() => this.handleAddEdgeStep(activeKind)}
                                      >
                                        + Add
                                      </jc-button>
                                    `
                                  : nothing}
                              </div>
                              <div class="edge-steps-list" role="listbox" aria-label=${`${stepTitle} step list`}>
                                ${activeSteps.length === 0
                                  ? html`<div class="edge-steps-sidebar-empty">No ${stepTitle.toLowerCase()} steps yet.</div>`
                                  : activeSteps.map((st, idx) => {
                                      const cls = [
                                        "edge-step-item",
                                        idx === selectedIdx ? "selected" : "",
                                        !st.enabled ? "disabled" : "",
                                      ]
                                        .filter(Boolean)
                                        .join(" ");
                                      const untitled = isFilter ? "Untitled filter" : "Untitled transformer";
                                      const displayName = st.name.trim() || untitled;
                                      return html`
                                        ${idx > 0
                                          ? isFilter
                                            ? html`
                                                <div class="edge-step-connector">
                                                  <button
                                                    type="button"
                                                    class=${st.operator === "OR" ? "edge-step-op-btn or" : "edge-step-op-btn"}
                                                    title=${canWrite ? "Toggle AND / OR" : `Combined with ${st.operator}`}
                                                    ?disabled=${!canWrite}
                                                    @click=${(ev: Event) => {
                                                      ev.stopPropagation();
                                                      this.updateEdgeStep("filter", idx, {
                                                        operator: st.operator === "OR" ? "AND" : "OR",
                                                      });
                                                    }}
                                                  >
                                                    ${st.operator}
                                                  </button>
                                                </div>
                                              `
                                            : html`<div class="edge-step-connector-gap"></div>`
                                          : nothing}
                                        <div
                                          class=${cls}
                                          role="option"
                                          aria-selected=${idx === selectedIdx ? "true" : "false"}
                                          tabindex="0"
                                          @click=${() => selectStep(idx)}
                                          @keydown=${(ev: KeyboardEvent) => {
                                            if (ev.key === "Enter" || ev.key === " ") {
                                              ev.preventDefault();
                                              selectStep(idx);
                                            }
                                          }}
                                        >
                                          <div class="edge-step-row">
                                            <div class="edge-step-label">
                                              <span class="edge-step-order">${idx + 1}.</span>
                                              <span class="edge-step-name" title=${displayName}>${displayName}</span>
                                            </div>
                                            ${canWrite
                                              ? html`
                                                  <div class="edge-step-actions">
                                                    <button
                                                      type="button"
                                                      class="edge-step-icon-btn"
                                                      title="Move up"
                                                      aria-label=${`Move ${displayName} up`}
                                                      ?disabled=${idx === 0}
                                                      @click=${(ev: Event) => {
                                                        ev.stopPropagation();
                                                        this.handleMoveEdgeStep(activeKind, idx, -1);
                                                      }}
                                                    >
                                                      ↑
                                                    </button>
                                                    <button
                                                      type="button"
                                                      class="edge-step-icon-btn"
                                                      title="Move down"
                                                      aria-label=${`Move ${displayName} down`}
                                                      ?disabled=${idx === activeSteps.length - 1}
                                                      @click=${(ev: Event) => {
                                                        ev.stopPropagation();
                                                        this.handleMoveEdgeStep(activeKind, idx, 1);
                                                      }}
                                                    >
                                                      ↓
                                                    </button>
                                                    <button
                                                      type="button"
                                                      class="edge-step-icon-btn danger"
                                                      title="Delete step"
                                                      aria-label=${`Delete ${displayName}`}
                                                      @click=${(ev: Event) => {
                                                        ev.stopPropagation();
                                                        this.requestDeleteEdgeStep(activeKind, idx);
                                                      }}
                                                    >
                                                      ×
                                                    </button>
                                                  </div>
                                                `
                                              : nothing}
                                          </div>
                                          ${!st.enabled
                                            ? html`<span class="palette-meta">Disabled</span>`
                                            : nothing}
                                        </div>
                                      `;
                                    })}
                              </div>
                            </aside>

                            <section class="edge-step-editor">
                              ${!selectedStep
                                ? html`
                                    <div class="edge-step-empty">
                                      <span>
                                        ${isFilter
                                          ? "No filter steps on this arrow. All messages pass through."
                                          : "No transformer steps on this arrow. Messages pass through unchanged."}
                                      </span>
                                      ${canWrite
                                        ? html`
                                            <jc-button
                                              variant="primary"
                                              @click=${() => this.handleAddEdgeStep(activeKind)}
                                            >
                                              + Add ${stepTitle} Step
                                            </jc-button>
                                          `
                                        : nothing}
                                    </div>
                                  `
                                : (() => {
                                    const stepLang = resolveScriptLanguage(this.spec.script_language, selectedStep.language);
                                    const stepLangLabel = stepLang === "js" ? "JavaScript" : "Lua";
                                    return html`
                                    <div class="edge-step-toolbar">
                                      <div class="edge-step-meta">
                                        <input
                                          type="text"
                                          class="edge-step-name-field"
                                          aria-label="Step name"
                                          placeholder="Step name (optional)"
                                          .value=${selectedStep.name}
                                          ?disabled=${!canWrite}
                                          @input=${(ev: Event) =>
                                            this.updateEdgeStep(activeKind, selectedIdx, {
                                              name: (ev.target as HTMLInputElement).value,
                                            })}
                                        />
                                        <jc-select
                                          compact
                                          aria-label="Step script language"
                                          .value=${selectedStep.language}
                                          .options=${STEP_SCRIPT_LANGUAGE_OPTIONS}
                                          ?disabled=${!canWrite}
                                          @jc-change=${(ev: CustomEvent<{ value: string }>) =>
                                            this.updateEdgeStep(activeKind, selectedIdx, { language: ev.detail.value })}
                                        ></jc-select>
                                        ${isFilter && selectedIdx > 0
                                          ? html`
                                              <div class="edge-seg" role="group" aria-label="Combine with previous step">
                                                <button
                                                  type="button"
                                                  class=${selectedStep.operator !== "OR" ? "edge-seg-btn active" : "edge-seg-btn"}
                                                  aria-pressed=${selectedStep.operator !== "OR" ? "true" : "false"}
                                                  ?disabled=${!canWrite}
                                                  @click=${() => this.updateEdgeStep("filter", selectedIdx, { operator: "AND" })}
                                                >
                                                  AND
                                                </button>
                                                <button
                                                  type="button"
                                                  class=${selectedStep.operator === "OR" ? "edge-seg-btn active or" : "edge-seg-btn"}
                                                  aria-pressed=${selectedStep.operator === "OR" ? "true" : "false"}
                                                  ?disabled=${!canWrite}
                                                  @click=${() => this.updateEdgeStep("filter", selectedIdx, { operator: "OR" })}
                                                >
                                                  OR
                                                </button>
                                              </div>
                                            `
                                          : nothing}
                                        <jc-checkbox
                                          variant="switch"
                                          label="Enabled"
                                          .checked=${selectedStep.enabled}
                                          ?disabled=${!canWrite}
                                          @jc-change=${(ev: CustomEvent<{ checked: boolean }>) =>
                                            this.updateEdgeStep(activeKind, selectedIdx, { enabled: ev.detail.checked })}
                                        ></jc-checkbox>
                                      </div>
                                      <div class="edge-step-controls">
                                        ${canWrite && this.edgeEditorMode === "code"
                                          ? (() => {
                                              const stepLabel = selectedStep.name.trim() || `${stepTitle} #${selectedIdx + 1}`;
                                              return html`
                                                <jc-button
                                                  size="sm"
                                                  variant="ghost"
                                                  @click=${() =>
                                                    this.requestScriptAction(
                                                      "template",
                                                      stepLabel,
                                                      selectedStep.script,
                                                      () =>
                                                        this.updateEdgeStep(activeKind, selectedIdx, {
                                                          script: defaultEdgeStepStub(activeKind, stepLang),
                                                        }),
                                                    )}
                                                >
                                                  Template
                                                </jc-button>
                                                <jc-button
                                                  size="sm"
                                                  variant="ghost"
                                                  ?disabled=${!selectedStep.script.trim()}
                                                  @click=${() =>
                                                    this.requestScriptAction(
                                                      "clear",
                                                      stepLabel,
                                                      selectedStep.script,
                                                      () => this.updateEdgeStep(activeKind, selectedIdx, { script: "" }),
                                                    )}
                                                >
                                                  Clear
                                                </jc-button>
                                              `;
                                            })()
                                          : nothing}
                                        <div class="edge-seg" role="group" aria-label="Editor mode">
                                          <button
                                            type="button"
                                            class=${this.edgeEditorMode === "code" ? "edge-seg-btn active" : "edge-seg-btn"}
                                            aria-pressed=${this.edgeEditorMode === "code" ? "true" : "false"}
                                            @click=${() => (this.edgeEditorMode = "code")}
                                          >
                                            Code
                                          </button>
                                          <button
                                            type="button"
                                            class=${this.edgeEditorMode === "rules" ? "edge-seg-btn active" : "edge-seg-btn"}
                                            aria-pressed=${this.edgeEditorMode === "rules" ? "true" : "false"}
                                            @click=${() => (this.edgeEditorMode = "rules")}
                                          >
                                            Rules
                                          </button>
                                        </div>
                                      </div>
                                    </div>
                                    ${this.edgeEditorMode === "code"
                                      ? html`
                                          <jc-code-editor
                                            fill
                                            label=${`${selectedStep.name.trim() || `${stepTitle} #${selectedIdx + 1}`} ${stepLangLabel} Script`}
                                            .language=${stepLang}
                                            .scriptContext=${isFilter ? "filter" : "transformer"}
                                            .value=${selectedStep.script}
                                            ?readonly=${!canWrite}
                                            @jc-input=${(ev: CustomEvent<{ value: string }>) =>
                                              this.updateEdgeStep(activeKind, selectedIdx, { script: ev.detail.value })}
                                          ></jc-code-editor>
                                        `
                                      : html`
                                          <div class="edge-tab-scroll">
                                            <jc-rule-builder
                                              .mode=${isFilter ? "filter" : "transformer"}
                                              .language=${stepLang}
                                              @jc-apply-lua=${(ev: CustomEvent<{ code: string }>) => {
                                                this.updateEdgeStep(activeKind, selectedIdx, { script: ev.detail.code });
                                                this.edgeEditorMode = "code";
                                                s?.toasts.push(`Compiled rules into ${stepTitle.toLowerCase()} step #${selectedIdx + 1}.`, "ok");
                                              }}
                                            ></jc-rule-builder>
                                          </div>
                                        `}
                                  `;
                                  })()}
                            </section>
                          </div>
                        `}
                  </div>
                `
              : nothing}
            ${canWrite && edgeRef
              ? html`
                  <jc-button
                    slot="footer"
                    variant="danger"
                    @click=${() => this.requestDeleteEdge(edgeRef.from, edgeRef.to)}
                  >
                    Delete Arrow
                  </jc-button>
                `
              : nothing}
            <jc-button slot="footer" variant="ghost" @click=${() => (this.editingEdge = null)}>
              Cancel
            </jc-button>
            ${canWrite
              ? html`
                  <jc-button slot="footer" variant="primary" @click=${this.saveEdgeEditor}>
                    Apply
                  </jc-button>
                `
              : nothing}
          </jc-dialog>
        `;
      })()}

      ${(() => {
        if (!this.dataTypesDialogOpen) return nothing;
        const nodes = this.spec.nodes ?? [];
        const activeNode = nodes.find((n) => n.id === this.dataTypesSelectedNodeId) ?? nodes[0];
        const isBulk = this.dataTypesEditMode === "bulk";
        const firstInput = nodes.find((n) => n.kind === "input");
        const inTargetNode = isBulk ? (activeNode?.kind === "input" ? activeNode : firstInput) : activeNode;
        const outTargetNode = activeNode;
        const inConnDesc = inTargetNode
          ? this.connectors.find((c) => c.type === inTargetNode.type && c.kind === inTargetNode.kind)
          : undefined;
        const inTypeVal =
          inTargetNode?.kind === "input"
            ? inTargetNode.inbound_type || defaultNodeDataTypes("input", inTargetNode.type, inConnDesc).inbound_type || "raw"
            : "";
        const outTypeVal = outTargetNode?.outbound_type ?? "";
        const inDTDesc = this.findDataTypeDesc(inTypeVal);
        const outDTDesc = this.findDataTypeDesc(outTypeVal || (outTargetNode?.kind === "input" ? inTypeVal : ""));
        const inPropsVal = (inTargetNode?.inbound_properties ?? {}) as Record<string, unknown>;
        const outPropsVal = (outTargetNode?.outbound_properties ?? {}) as Record<string, unknown>;
        const hasInCustom = Object.keys(inPropsVal).length > 0;
        const hasOutCustom = Object.keys(outPropsVal).length > 0;
        return html`
          <jc-dialog
            size="xl"
            heading="Set Data Types"
            .open=${this.dataTypesDialogOpen}
            @jc-close=${() => (this.dataTypesDialogOpen = false)}
          >
            <div class="dialog-stack">
              <fieldset class="dt-mode-bar">
                <legend class="sr-only">Edit Mode</legend>
                <label>
                  <input
                    type="radio"
                    name="dt-edit-mode"
                    .checked=${!isBulk}
                    @change=${() => (this.dataTypesEditMode = "single")}
                  />
                  <span>Single Edit</span>
                </label>
                <label>
                  <input
                    type="radio"
                    name="dt-edit-mode"
                    .checked=${isBulk}
                    @change=${() => (this.dataTypesEditMode = "bulk")}
                  />
                  <span>Bulk Edit</span>
                </label>
              </fieldset>

              <div class="dt-table-wrap">
                <table class="dt-table">
                  <thead>
                    <tr>
                      <th>Connector</th>
                      <th>Inbound</th>
                      <th>Outbound</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${nodes.map((n) => {
                      const cDesc = this.connectors.find((c) => c.type === n.type && c.kind === n.kind);
                      const rowIn =
                        n.kind === "input"
                          ? n.inbound_type || defaultNodeDataTypes("input", n.type, cDesc).inbound_type || "raw"
                          : "";
                      return html`
                        <tr
                          class=${activeNode?.id === n.id ? "selected" : ""}
                          @click=${() => (this.dataTypesSelectedNodeId = n.id)}
                        >
                          <td>
                            <strong>${n.name || n.type}</strong>
                            <span class="palette-meta"> · ${n.kind}</span>
                          </td>
                          <td>
                            ${n.kind === "input"
                              ? html`
                                  <jc-select
                                    .value=${rowIn}
                                    .options=${[...DATA_TYPE_OPTIONS]}
                                    ?disabled=${!canWrite}
                                    @click=${(e: Event) => e.stopPropagation()}
                                    @jc-change=${(e: CustomEvent<{ value: string }>) =>
                                      this.updateDataTypeBulkOrSingle(n.id, "inbound", e.detail.value)}
                                  ></jc-select>
                                `
                              : html`<span class="palette-meta">Inherited</span>`}
                          </td>
                          <td>
                            <jc-select
                              .value=${n.outbound_type ?? ""}
                              .options=${[
                                { value: "", label: n.kind === "input" ? "Same as inbound" : "Inherit from upstream" },
                                ...DATA_TYPE_OPTIONS,
                              ]}
                              ?disabled=${!canWrite}
                              @click=${(e: Event) => e.stopPropagation()}
                              @jc-change=${(e: CustomEvent<{ value: string }>) =>
                                this.updateDataTypeBulkOrSingle(n.id, "outbound", e.detail.value)}
                            ></jc-select>
                          </td>
                        </tr>
                      `;
                    })}
                  </tbody>
                </table>
              </div>

              <div class="dt-split-grid">
                <div class="dt-card">
                  <div class="dt-card-head">
                    <jc-select
                      label="Inbound Properties"
                      .value=${inTypeVal}
                      .options=${[...DATA_TYPE_OPTIONS]}
                      ?disabled=${!canWrite || !inTargetNode || inTargetNode.kind !== "input"}
                      @jc-change=${(e: CustomEvent<{ value: string }>) => {
                        if (inTargetNode) this.updateDataTypeBulkOrSingle(inTargetNode.id, "inbound", e.detail.value);
                      }}
                    ></jc-select>
                    <jc-button
                      size="sm"
                      variant="ghost"
                      ?disabled=${!canWrite || !inTargetNode || !hasInCustom}
                      @click=${() => {
                        if (inTargetNode) this.updateDataTypePropsBulkOrSingle(inTargetNode.id, "inbound", undefined);
                      }}
                    >
                      Restore Defaults
                    </jc-button>
                  </div>
                  ${inTargetNode?.kind === "input" && inDTDesc
                    ? html`
                        <div class="dt-scroll">
                          <jc-schema-form
                            .fields=${this.toSchemaFields(inDTDesc.inbound_fields)}
                            .value=${inPropsVal}
                            ?readonly=${!canWrite}
                            @jc-schema-change=${(ev: CustomEvent<{ value: Record<string, unknown> }>) => {
                              if (inTargetNode) {
                                this.updateDataTypePropsBulkOrSingle(inTargetNode.id, "inbound", ev.detail.value);
                              }
                            }}
                          ></jc-schema-form>
                        </div>
                      `
                    : html`<span class="palette-meta">Select an input connector (or switch to Bulk Edit) to configure inbound parser properties. Internal and output connectors inherit inbound documents from upstream.</span>`}
                </div>

                <div class="dt-card">
                  <div class="dt-card-head">
                    <jc-select
                      label="Outbound Properties"
                      .value=${outTypeVal}
                      .options=${[
                        {
                          value: "",
                          label: outTargetNode?.kind === "input" ? "Same as inbound" : "Inherit from upstream",
                        },
                        ...DATA_TYPE_OPTIONS,
                      ]}
                      ?disabled=${!canWrite || !outTargetNode}
                      @jc-change=${(e: CustomEvent<{ value: string }>) => {
                        if (outTargetNode) this.updateDataTypeBulkOrSingle(outTargetNode.id, "outbound", e.detail.value);
                      }}
                    ></jc-select>
                    <jc-button
                      size="sm"
                      variant="ghost"
                      ?disabled=${!canWrite || !outTargetNode || !hasOutCustom}
                      @click=${() => {
                        if (outTargetNode) this.updateDataTypePropsBulkOrSingle(outTargetNode.id, "outbound", undefined);
                      }}
                    >
                      Restore Defaults
                    </jc-button>
                  </div>
                  ${outDTDesc
                    ? html`
                        <div class="dt-scroll">
                          <jc-schema-form
                            .fields=${this.toSchemaFields(outDTDesc.outbound_fields)}
                            .value=${outPropsVal}
                            ?readonly=${!canWrite}
                            @jc-schema-change=${(ev: CustomEvent<{ value: Record<string, unknown> }>) => {
                              if (outTargetNode) {
                                this.updateDataTypePropsBulkOrSingle(outTargetNode.id, "outbound", ev.detail.value);
                              }
                            }}
                          ></jc-schema-form>
                        </div>
                      `
                    : html`<span class="palette-meta">Outbound data type inherits from upstream. Pick an explicit outbound data type above to configure serialization properties.</span>`}
                </div>
              </div>
            </div>
            <jc-button slot="footer" variant="primary" @click=${() => (this.dataTypesDialogOpen = false)}>
              Done
            </jc-button>
          </jc-dialog>
        `;
      })()}

      <jc-dialog
        heading="Flow Settings"
        .open=${this.settingsDialogOpen}
        @jc-close=${() => (this.settingsDialogOpen = false)}
      >
        <div class="settings-form">
          <jc-input
            label="Flow Name"
            hint="Lowercase identifier, e.g. adt-ingress"
            required
            .value=${this.name}
            .error=${!this.name.trim() ? "Flow name is required" : ""}
            ?disabled=${!canWrite}
            @jc-input=${(e: CustomEvent<{ value: string }>) => {
              this.name = e.detail.value;
              this.dirty = true;
            }}
          ></jc-input>
          <jc-input
            label="Description"
            .value=${this.description}
            ?disabled=${!canWrite}
            @jc-input=${(e: CustomEvent<{ value: string }>) => {
              this.description = e.detail.value;
              this.dirty = true;
            }}
          ></jc-input>
          <jc-checkbox
            variant="switch"
            label="Enabled"
            .checked=${this.enabled}
            ?disabled=${!canWrite}
            @jc-change=${(e: CustomEvent<{ checked: boolean }>) => {
              this.enabled = e.detail.checked;
              this.dirty = true;
            }}
          ></jc-checkbox>
          <jc-input
            label="Group"
            .value=${this.group}
            ?disabled=${!canWrite}
            @jc-input=${(e: CustomEvent<{ value: string }>) => {
              this.group = e.detail.value;
              this.dirty = true;
            }}
          ></jc-input>
          <jc-input
            label="Tags (comma-separated)"
            hint="Used for RBAC tag scoping (e.g. dev, adt)"
            .value=${this.tagsText}
            ?disabled=${!canWrite}
            @jc-input=${(e: CustomEvent<{ value: string }>) => {
              this.tagsText = e.detail.value;
              this.dirty = true;
            }}
          ></jc-input>
          <jc-select
            label="Storage Preset"
            hint="Controls which message payloads and stages are persisted for inspection and reprocessing."
            .value=${this.spec.storage?.preset || "production"}
            .options=${STORAGE_PRESET_OPTIONS}
            ?disabled=${!canWrite}
            @jc-change=${(e: CustomEvent<{ value: string }>) => {
              this.setSpec(
                {
                  ...this.spec,
                  storage: { ...(this.spec.storage ?? {}), preset: e.detail.value },
                },
                "Change storage preset",
              );
            }}
          ></jc-select>
          <div class="preset-help">
            ${getStoragePresetSummary(this.spec.storage?.preset)}
          </div>
          <jc-select
            label="Initial State"
            hint="Runtime state entered automatically when this flow is deployed."
            .value=${this.spec.initial_state === "stopped" ? "stopped" : "started"}
            .options=${INITIAL_STATE_OPTIONS}
            ?disabled=${!canWrite}
            @jc-change=${(e: CustomEvent<{ value: string }>) => {
              const val = e.detail.value === "stopped" ? "stopped" : "started";
              this.setSpec({ ...this.spec, initial_state: val }, "Change initial state");
            }}
          ></jc-select>
          <jc-select
            label="Default Script Language"
            hint="Default language for scripts in this flow that do not specify an override."
            .value=${normalizeScriptLanguage(this.spec.script_language)}
            .options=${SCRIPT_LANGUAGE_OPTIONS}
            ?disabled=${!canWrite}
            @jc-change=${(e: CustomEvent<{ value: string }>) => {
              const val = e.detail.value === "js" ? "js" : "lua";
              this.setSpec({ ...this.spec, script_language: val }, "Change default script language");
            }}
          ></jc-select>
        </div>
        <jc-button slot="footer" variant="primary" @click=${() => (this.settingsDialogOpen = false)}>
          Done
        </jc-button>
      </jc-dialog>

      <jc-dialog
        heading=${this.pendingDelete?.kind === "edge"
          ? "Delete Connection?"
          : this.pendingDelete?.kind === "edge-step"
            ? this.pendingDelete.stepKind === "filter"
              ? "Delete Filter Step?"
              : "Delete Transformer Step?"
            : "Delete Connector?"}
        .open=${this.pendingDelete !== null}
        @jc-close=${() => (this.pendingDelete = null)}
      >
        ${this.pendingDelete
          ? this.pendingDelete.kind === "node"
            ? html`<p>Are you sure you want to delete connector <strong>${this.pendingDelete.label}</strong>? Any arrows connected to it will also be removed.</p>`
            : this.pendingDelete.kind === "edge-step"
              ? html`<p>Are you sure you want to delete ${this.pendingDelete.stepKind} step <strong>${this.pendingDelete.label}</strong>?</p>`
              : html`<p>Are you sure you want to delete the connection <strong>${this.pendingDelete.label}</strong>?</p>`
          : nothing}
        <jc-button
          slot="footer"
          variant="secondary"
          autofocus
          @click=${() => (this.pendingDelete = null)}
        >
          Cancel
        </jc-button>
        <jc-button
          slot="footer"
          variant="danger"
          @click=${this.confirmPendingDelete}
        >
          Delete
        </jc-button>
      </jc-dialog>

      <jc-dialog
        heading=${this.pendingScriptAction?.action === "clear"
          ? "Clear Script?"
          : this.pendingScriptAction?.hasExistingCode
            ? "Replace Script with Template?"
            : "Insert Template?"}
        .open=${this.pendingScriptAction !== null}
        @jc-close=${() => (this.pendingScriptAction = null)}
      >
        ${this.pendingScriptAction
          ? this.pendingScriptAction.action === "clear"
            ? html`<p>Are you sure you want to clear the script for <strong>${this.pendingScriptAction.label}</strong>?</p>`
            : this.pendingScriptAction.hasExistingCode
              ? html`<p>Are you sure you want to replace the current script for <strong>${this.pendingScriptAction.label}</strong> with the default template?</p>`
              : html`<p>Insert the default Lua template into <strong>${this.pendingScriptAction.label}</strong>?</p>`
          : nothing}
        <jc-button
          slot="footer"
          variant="secondary"
          autofocus
          @click=${() => (this.pendingScriptAction = null)}
        >
          Cancel
        </jc-button>
        <jc-button
          slot="footer"
          variant=${this.pendingScriptAction?.action === "clear" || this.pendingScriptAction?.hasExistingCode ? "danger" : "primary"}
          @click=${this.confirmPendingScriptAction}
        >
          ${this.pendingScriptAction?.action === "clear"
            ? "Clear Script"
            : this.pendingScriptAction?.hasExistingCode
              ? "Replace with Template"
              : "Insert Template"}
        </jc-button>
      </jc-dialog>

      <jc-dialog
        heading=${this.pendingRollback ? `Rollback to Revision ${this.pendingRollback.revision}?` : "Rollback Flow?"}
        .open=${this.pendingRollback !== null}
        @jc-close=${() => (this.pendingRollback = null)}
      >
        ${this.pendingRollback
          ? html`
              <p>
                Are you sure you want to roll back
                <strong>${fl?.name || "this flow"}</strong> to
                <strong>revision ${this.pendingRollback.revision}</strong>${this.pendingRollback.comment
                  ? ` (${this.pendingRollback.comment})`
                  : ""}?
              </p>
              ${this.dirty
                ? html`<p class="palette-meta">Any unsaved changes in the editor will be discarded.</p>`
                : nothing}
            `
          : nothing}
        <jc-button
          slot="footer"
          variant="secondary"
          autofocus
          @click=${() => (this.pendingRollback = null)}
        >
          Cancel
        </jc-button>
        <jc-button
          slot="footer"
          variant="danger"
          @click=${this.confirmPendingRollback}
        >
          ${s?.i18n.t("flows.rollback") ?? "Rollback"}
        </jc-button>
      </jc-dialog>

      <jc-dialog
        heading="Undeploy Flow"
        .open=${this.confirmUndeploy}
        @jc-close=${() => (this.confirmUndeploy = false)}
      >
        <p>
          Are you sure you want to undeploy <strong>${fl?.name || "this flow"}</strong>?
          This will stop the flow if it is running and hide it from the Viewer until redeployed.
        </p>
        <jc-button
          slot="footer"
          variant="secondary"
          autofocus
          @click=${() => (this.confirmUndeploy = false)}
        >
          Cancel
        </jc-button>
        <jc-button
          slot="footer"
          variant="danger"
          @click=${() => {
            this.confirmUndeploy = false;
            void this.runRuntimeAction("undeploy");
          }}
        >
          Undeploy
        </jc-button>
      </jc-dialog>

      <jc-dialog
        heading="Discard Unsaved Changes?"
        .open=${this.confirmDiscard}
        @jc-close=${() => (this.confirmDiscard = false)}
      >
        <p>
          Are you sure you want to discard all unsaved changes to
          <strong>${fl?.name || "this flow"}</strong>?
        </p>
        <jc-button
          slot="footer"
          variant="secondary"
          autofocus
          @click=${() => (this.confirmDiscard = false)}
        >
          Cancel
        </jc-button>
        <jc-button
          slot="footer"
          variant="danger"
          @click=${this.discardChanges}
        >
          ${s?.i18n.t("flows.discard") ?? "Discard Changes"}
        </jc-button>
      </jc-dialog>
    `;
  }
}

if (!customElements.get("jc-flow-editor-view")) {
  customElements.define("jc-flow-editor-view", JcFlowEditorView);
}
