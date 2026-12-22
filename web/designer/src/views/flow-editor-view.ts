// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import {
  ApiError,
  UndoHistory,
  addFlowEdge,
  addFlowNode,
  appServicesContext,
  computeLineDiff,
  createDefaultDefinition,
  extractSavedPositions,
  isLikelyHL7,
  mergeNodePosition,
  removeFlowEdge,
  removeFlowNode,
  type AppServices,
  type BreakpointTarget,
  type ConnectorDescriptorRecord,
  type DebugCommand,
  type DebugEvalResponse,
  type DebugSessionView,
  type Definition,
  type DiffLine,
  type FieldError,
  type Flow,
  type FlowRuntimeStatus,
  type LibraryRecord,
  type LintScriptResponse,
  type Revision,
  type SchemaFieldDef,
  type TestScriptResponse,
} from "../../../packages/core/src/index.js";
import "../components/jc-code-editor.js";
import "../components/jc-rule-builder.js";
import {
  applyTargetCodeToDefinition,
  defaultLuaStub,
  flattenBreakpoints,
  listDagScriptTargets,
  parseTargetKey,
  targetKey,
  type DagScriptTarget,
} from "./dag-debug-helper.js";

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
    rawJSON: { type: String, state: true },
    yamlText: { type: String, state: true },
    activeTab: { type: String, state: true },
    dirty: { type: Boolean, state: true },
    saving: { type: Boolean, state: true },
    validationErrors: { attribute: false },
    newNodeID: { type: String, state: true },
    newNodeKind: { type: String, state: true },
    newNodeType: { type: String, state: true },
    edgeFrom: { type: String, state: true },
    edgeTo: { type: String, state: true },
    selectedRevision: { attribute: false },
    conflictFlow: { attribute: false },
    conflictDiff: { attribute: false },
    runtimeStatus: { attribute: false },
    runtimeBusy: { type: Boolean, state: true },
    selectedNodeId: { type: String, state: true },
    scriptKind: { type: String, state: true },
    scriptCode: { type: String, state: true },
    scriptInboundType: { type: String, state: true },
    scriptPayload: { type: String, state: true },
    lintResult: { attribute: false },
    testResult: { attribute: false },
    connectors: { attribute: false },
    paletteQuery: { type: String, state: true },
    liveOverlay: { type: Boolean, state: true },
    scriptEditorMode: { type: String, state: true },
    breakpointsByTarget: { attribute: false },
    showSampleHL7Tree: { type: Boolean, state: true },
    selectedScriptTarget: { type: String, state: true },
    libraries: { attribute: false },
    simInputNodeId: { type: String, state: true },
    debugSession: { attribute: false },
    debugBusy: { type: Boolean, state: true },
    debugWatchExpr: { type: String, state: true },
    debugWatchResult: { attribute: false },
    debugStopOnEntry: { type: Boolean, state: true },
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
  declare rawJSON: string;
  declare yamlText: string;
  declare activeTab: "canvas" | "scripts" | "outline" | "json" | "yaml" | "revisions";
  declare dirty: boolean;
  declare saving: boolean;
  declare validationErrors: FieldError[];
  declare newNodeID: string;
  declare newNodeKind: "input" | "internal" | "output";
  declare newNodeType: string;
  declare edgeFrom: string;
  declare edgeTo: string;
  declare selectedRevision: Revision | null;
  declare conflictFlow: Flow | null;
  declare conflictDiff: DiffLine[];
  declare runtimeStatus: FlowRuntimeStatus | null;
  declare runtimeBusy: boolean;
  declare selectedNodeId: string;
  declare scriptKind: string;
  declare scriptCode: string;
  declare scriptInboundType: string;
  declare scriptPayload: string;
  declare lintResult: LintScriptResponse | null;
  declare testResult: TestScriptResponse | null;
  declare connectors: ConnectorDescriptorRecord[];
  declare paletteQuery: string;
  declare liveOverlay: boolean;
  declare scriptEditorMode: "code" | "rules";
  declare breakpointsByTarget: Record<string, BreakpointTarget[]>;
  declare showSampleHL7Tree: boolean;
  declare selectedScriptTarget: string;
  declare libraries: LibraryRecord[];
  declare simInputNodeId: string;
  declare debugSession: DebugSessionView | null;
  declare debugBusy: boolean;
  declare debugWatchExpr: string;
  declare debugWatchResult: DebugEvalResponse | null;
  declare debugStopOnEntry: boolean;

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });
  private readonly history = new UndoHistory<Definition>(200, 1000);
  private removeLeaveHook: (() => void) | null = null;
  private unsubscribeDebugSSE: Array<() => void> = [];

  static styles = css`
    :host {
      display: grid;
      gap: var(--jc-space-4, 16px);
    }
    .header-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: var(--jc-space-4, 16px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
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
    section {
      display: grid;
      gap: 12px;
      padding: var(--jc-space-4, 16px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
    }
    .problems {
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
    .editor-grid {
      display: grid;
      grid-template-columns: 220px minmax(0, 1fr) 280px;
      gap: 12px;
      align-items: start;
    }
    .side-panel {
      display: grid;
      gap: 8px;
      padding: 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      max-block-size: 640px;
      overflow: auto;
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
      cursor: pointer;
      font: inherit;
      font-size: var(--jc-text-xs, 12px);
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
      }
    }
    .dbg-panel {
      display: grid;
      gap: 10px;
      padding: 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
    }
    .bp-list {
      display: grid;
      gap: 6px;
    }
    .bp-item {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      padding: 4px 8px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
    }
    .dbg-var-list {
      margin: 0;
      padding-left: 16px;
      font-family: var(--jc-font-mono);
      font-size: var(--jc-text-xs, 12px);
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
    this.rawJSON = JSON.stringify(this.spec, null, 2);
    this.yamlText = "";
    this.activeTab = "canvas";
    this.dirty = false;
    this.saving = false;
    this.validationErrors = [];
    this.newNodeID = "";
    this.newNodeKind = "internal";
    this.newNodeType = "script";
    this.edgeFrom = "";
    this.edgeTo = "";
    this.selectedRevision = null;
    this.conflictFlow = null;
    this.conflictDiff = [];
    this.runtimeStatus = null;
    this.runtimeBusy = false;
    this.selectedNodeId = "";
    this.scriptKind = "transformer";
    this.scriptCode = `function transform(msg, ctx)\n  ctx.log:info("transforming message")\nend`;
    this.scriptInboundType = "hl7v2";
    this.scriptPayload = "MSH|^~\\&|APP|FAC|RAPP|RFAC|20261212120000||ADT^A01|MSG1|P|2.5.1\rPID|1||MRN01||Doe^Jane||19850505|F\r";
    this.lintResult = null;
    this.testResult = null;
    this.connectors = [];
    this.paletteQuery = "";
    this.liveOverlay = true;
    this.scriptEditorMode = "code";
    this.breakpointsByTarget = {};
    this.showSampleHL7Tree = true;
    this.selectedScriptTarget = "";
    this.libraries = [];
    this.simInputNodeId = "";
    this.debugSession = null;
    this.debugBusy = false;
    this.debugWatchExpr = "";
    this.debugWatchResult = null;
    this.debugStopOnEntry = false;
  }

  private get dagScriptTargets(): DagScriptTarget[] {
    return listDagScriptTargets(this.spec, this.libraries);
  }

  private get activeScriptTargetKey(): string {
    if (this.selectedScriptTarget) {
      return this.selectedScriptTarget;
    }
    const all = this.dagScriptTargets;
    const populated = all.find((t) => t.code.trim() !== "");
    if (populated) return populated.key;
    if (this.selectedNodeId) return targetKey("node", this.selectedNodeId, this.scriptKind);
    return targetKey("flow", "", this.scriptKind);
  }

  private get activeScriptTarget(): DagScriptTarget | undefined {
    const key = this.activeScriptTargetKey;
    return this.dagScriptTargets.find((t) => t.key === key);
  }

  private get activeBreakpoints(): number[] {
    const list = this.breakpointsByTarget[this.activeScriptTargetKey] ?? [];
    return list.filter((b) => b.enabled).map((b) => b.line);
  }

  private get activeDebugLine(): number | null {
    const sess = this.debugSession;
    if (!sess || sess.state !== "paused" || !sess.paused) return null;
    const t = sess.paused.target;
    const pausedKey = targetKey(t.scope, t.node_id ?? "", t.role);
    return pausedKey === this.activeScriptTargetKey ? t.line : null;
  }

  private selectScriptTargetKey(key: string) {
    this.selectedScriptTarget = key;
    const parsed = parseTargetKey(key);
    if (parsed.scope === "node") {
      this.selectedNodeId = parsed.nodeId;
    }
    const target = this.dagScriptTargets.find((t) => t.key === key);
    if (target) {
      this.scriptKind = target.scriptKind;
      this.scriptCode = target.code || defaultLuaStub(target.role);
    }
  }

  private onScriptCodeEdited(nextCode: string) {
    this.scriptCode = nextCode;
    const target = this.activeScriptTarget;
    if (!target || target.readonly) return;
    const nextSpec = applyTargetCodeToDefinition(this.spec, target.key, nextCode);
    this.spec = nextSpec;
    this.rawJSON = JSON.stringify(nextSpec, null, 2);
    this.dirty = true;
  }

  private handleBreakpointsChangedForActive(lines: number[]) {
    const key = this.activeScriptTargetKey;
    const parsed = parseTargetKey(key);
    const existing = new Map((this.breakpointsByTarget[key] ?? []).map((b) => [b.line, b]));
    const updated: BreakpointTarget[] = lines.map((line) => {
      const prev = existing.get(line);
      return {
        scope: parsed.scope,
        node_id: parsed.scope === "node" ? parsed.nodeId : undefined,
        role: parsed.role,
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

  private updateBreakpointCondition(key: string, line: number, condition: string) {
    const next = (this.breakpointsByTarget[key] ?? []).map((b) =>
      b.line === line ? { ...b, condition } : b,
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
      const t = view.paused.target;
      const key = targetKey(t.scope, t.node_id ?? "", t.role);
      this.selectScriptTargetKey(key);
    }
  }

  private async startDagDebugSimulation() {
    const s = this.services;
    if (!s || !this.flow || this.debugBusy) return;
    this.debugBusy = true;
    this.debugWatchResult = null;
    try {
      const firstInput = (this.spec.nodes ?? []).find((n) => n.kind === "input");
      const view = await s.api.startDebugSession(this.flow.id, {
        spec: this.spec as unknown as Record<string, unknown>,
        input_node_id: this.simInputNodeId || firstInput?.id || undefined,
        inbound_type: this.scriptInboundType,
        payload: this.scriptPayload,
        breakpoints: flattenBreakpoints(this.breakpointsByTarget),
        stop_on_entry: this.debugStopOnEntry,
      });
      this.applyDebugSessionView(view);
      s.toasts.push(`DAG simulation ${view.state}.`, view.state === "error" ? "err" : "ok");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Failed to start DAG debug simulation", "err");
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

  private insertPathSnippet(path: string): void {
    const snippet = `msg:get("${path}")`;
    const editor = this.renderRoot.querySelector("jc-code-editor") as
      | (HTMLElement & { insertText?: (s: string) => void })
      | null;
    if (this.scriptEditorMode === "code" && editor?.insertText) {
      editor.insertText(snippet);
    } else {
      this.scriptCode = this.scriptCode ? `${this.scriptCode}\n${snippet}` : snippet;
    }
    void navigator.clipboard?.writeText(snippet).catch(() => undefined);
    this.services?.toasts.push(`Inserted ${snippet}`, "ok");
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
      if (this.connectors.length === 0) {
        void s.api.listConnectors().then((res) => {
          this.connectors = res.items ?? [];
        }).catch(() => undefined);
      }
      if (this.libraries.length === 0) {
        void s.api.listLibraries().then((res) => {
          this.libraries = res.items ?? [];
        }).catch(() => undefined);
      }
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
  }

  private applyLoadedFlow(fl: Flow) {
    this.flow = fl;
    this.name = fl.name;
    this.description = fl.description ?? "";
    this.group = fl.group ?? "";
    this.tagsText = (fl.tags ?? []).join(", ");
    this.enabled = fl.enabled;
    this.spec = fl.spec;
    this.ui = fl.ui ? { ...fl.ui } : {};
    this.rawJSON = JSON.stringify(fl.spec, null, 2);
    this.dirty = false;
    this.validationErrors = [];
    this.conflictFlow = null;
    this.history.clear();
    const firstInput = (fl.spec.nodes ?? []).find((n) => n.kind === "input");
    this.simInputNodeId = firstInput?.id ?? "";
    const targets = listDagScriptTargets(fl.spec, this.libraries);
    const firstWithScript = targets.find((t) => t.code.trim() !== "") ?? targets[0];
    if (firstWithScript) {
      this.selectedScriptTarget = firstWithScript.key;
      this.scriptKind = firstWithScript.scriptKind;
      this.scriptCode = firstWithScript.code || defaultLuaStub(firstWithScript.role);
    }
  }

  private async loadFlow() {
    const s = this.services;
    if (!s || !this.flowId) return;
    try {
      const fl = await s.flows.loadOne(this.flowId);
      this.applyLoadedFlow(fl);
      const revResp = await s.api.listFlowRevisions(this.flowId);
      this.revisions = revResp.items ?? [];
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
      this.runtimeStatus = null;
    }
  }

  private async runRuntimeAction(action: "deploy" | "start" | "pause" | "stop" | "undeploy") {
    const s = this.services;
    if (!s || !this.flow || this.runtimeBusy) return;
    this.runtimeBusy = true;
    try {
      if (action === "deploy") {
        this.runtimeStatus = await s.api.deployFlow(this.flow.id);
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

  private async runScriptLint() {
    const s = this.services;
    if (!s) return;
    try {
      this.lintResult = await s.api.lintScript({ kind: this.scriptKind, code: this.scriptCode });
      s.toasts.push(
        this.lintResult.valid ? "Script lint passed." : "Script lint reported findings.",
        this.lintResult.valid ? "ok" : "warn",
      );
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Script lint failed", "err");
    }
  }

  private async runScriptTest() {
    const s = this.services;
    if (!s) return;
    try {
      this.testResult = await s.api.testScript({
        kind: this.scriptKind,
        code: this.scriptCode,
        inbound_type: this.scriptInboundType,
        outbound_type: this.scriptInboundType,
        payload: this.scriptPayload,
      });
      s.toasts.push(
        this.testResult.error ? "Dry-run returned script error." : "Dry-run completed.",
        this.testResult.error ? "err" : "ok",
      );
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Dry-run test failed", "err");
    }
  }

  private setSpec(next: Definition, label = "Edit DAG", coalesceKey?: string) {
    this.history.push({ label, key: coalesceKey, before: this.spec, after: next });
    this.spec = next;
    this.rawJSON = JSON.stringify(next, null, 2);
    this.dirty = true;
  }

  private undoSpec() {
    const prev = this.history.undo();
    if (!prev) return;
    this.spec = prev;
    this.rawJSON = JSON.stringify(prev, null, 2);
    this.dirty = true;
  }

  private redoSpec() {
    const nxt = this.history.redo();
    if (!nxt) return;
    this.spec = nxt;
    this.rawJSON = JSON.stringify(nxt, null, 2);
    this.dirty = true;
  }

  private addPaletteConnector(c: ConnectorDescriptorRecord) {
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
        enabled: true,
        properties: c.defaults ? { ...c.defaults } : {},
      }),
      `Add ${c.type}`,
    );
    this.selectedNodeId = id;
  }

  private updateSelectedNodeProps(nextProps: Record<string, unknown>) {
    if (!this.selectedNodeId) return;
    const nodes = (this.spec.nodes ?? []).map((n) =>
      n.id === this.selectedNodeId ? { ...n, properties: nextProps } : n,
    );
    this.setSpec({ ...this.spec, nodes }, `Edit ${this.selectedNodeId} properties`, `props:${this.selectedNodeId}`);
  }

  private async validateSpec() {
    const s = this.services;
    if (!s) return;
    try {
      const res = await s.api.validateFlow({ name: this.name.trim(), spec: this.spec });
      this.validationErrors = res.errors ?? [];
      s.toasts.push(res.valid ? "Flow DAG is valid." : "Validation found issues.", res.valid ? "ok" : "warn");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Validation failed", "err");
    }
  }

  private async save(forceIfMatch?: string) {
    const s = this.services;
    if (!s || !this.flow || this.saving) return;
    this.saving = true;
    const tags = this.tagsText
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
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
      s.toasts.push(`Saved ${updated.name} (revision ${updated.revision}).`, "ok");
    } catch (err) {
      if (err instanceof ApiError && err.status === 412) {
        const latest = await s.flows.loadOne(this.flow.id);
        this.conflictFlow = latest;
        this.conflictDiff = computeLineDiff(
          JSON.stringify(latest.spec, null, 2),
          JSON.stringify(this.spec, null, 2),
        );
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

  private async rollbackTo(rev: number) {
    const s = this.services;
    if (!s || !this.flow) return;
    try {
      const updated = await s.api.rollbackFlow(
        this.flow.id,
        { target_revision: rev, comment: `Rollback to r${rev}` },
        `"${this.flow.revision}"`,
      );
      this.applyLoadedFlow(updated);
      const revResp = await s.api.listFlowRevisions(updated.id);
      this.revisions = revResp.items ?? [];
      s.toasts.push(`Rolled back to revision ${rev} (new revision ${updated.revision}).`, "ok");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Rollback failed", "err");
    }
  }

  private onAddNode(e: SubmitEvent) {
    e.preventDefault();
    const id = this.newNodeID.trim();
    if (!id) return;
    if ((this.spec.nodes ?? []).some((n) => n.id === id)) {
      this.services?.toasts.push(`Node ID ${id} already exists.`, "warn");
      return;
    }
    this.setSpec(
      addFlowNode(this.spec, {
        id,
        name: id,
        kind: this.newNodeKind,
        type: this.newNodeType.trim() || "script",
        enabled: true,
      }),
    );
    this.newNodeID = "";
  }

  private onAddEdge(e: SubmitEvent) {
    e.preventDefault();
    const res = addFlowEdge(this.spec, this.edgeFrom.trim(), this.edgeTo.trim());
    if (res.error) {
      this.services?.toasts.push(res.error, "warn");
      return;
    }
    this.setSpec(res.def);
  }

  private applyRawJSON() {
    try {
      const parsed = JSON.parse(this.rawJSON) as Definition;
      this.setSpec(parsed);
      this.services?.toasts.push("Applied raw JSON to outline.", "ok");
    } catch (err) {
      this.services?.toasts.push(err instanceof Error ? err.message : "Invalid JSON", "err");
    }
  }

  render() {
    const s = this.services;
    const canWrite = Boolean(s?.session.can("flow:write"));
    const fl = this.flow;

    return html`
      <div class="header-bar">
        <div>
          <jc-button size="sm" variant="ghost" @click=${() => void s?.router.navigate("/flows")}>
            ← Back to Flows
          </jc-button>
          <h1>${fl ? `${fl.name} (rev ${fl.revision})` : "Loading flow..."}</h1>
        </div>
        <div class="row">
          ${this.runtimeStatus
            ? html`<jc-badge
                tone=${this.runtimeStatus.state === "STARTED"
                  ? "ok"
                  : this.runtimeStatus.state === "DEGRADED"
                    ? "err"
                    : this.runtimeStatus.state === "PAUSED"
                      ? "warn"
                      : "info"}
              >
                ${this.runtimeStatus.state}
              </jc-badge>`
            : nothing}
          ${this.dirty ? html`<jc-badge tone="warn">Unsaved changes</jc-badge>` : nothing}
          ${!canWrite ? html`<jc-badge tone="info">Read-only</jc-badge>` : nothing}
          <jc-can permission="flow:deploy">
            <jc-button size="sm" variant="secondary" ?disabled=${this.runtimeBusy} @click=${() => void this.runRuntimeAction("deploy")}>
              ${s?.i18n.t("flows.deploy") ?? "Deploy"}
            </jc-button>
          </jc-can>
          <jc-can permission="flow:operate">
            <jc-button size="sm" variant="secondary" ?disabled=${this.runtimeBusy} @click=${() => void this.runRuntimeAction("start")}>
              ${s?.i18n.t("flows.start") ?? "Start"}
            </jc-button>
            <jc-button size="sm" variant="ghost" ?disabled=${this.runtimeBusy} @click=${() => void this.runRuntimeAction("pause")}>
              ${s?.i18n.t("flows.pause") ?? "Pause"}
            </jc-button>
            <jc-button size="sm" variant="ghost" ?disabled=${this.runtimeBusy} @click=${() => void this.runRuntimeAction("stop")}>
              ${s?.i18n.t("flows.stop") ?? "Stop"}
            </jc-button>
          </jc-can>
          <jc-button
            size="sm"
            variant="ghost"
            ?disabled=${!canWrite || !this.history.canUndo()}
            @click=${this.undoSpec}
          >
            Undo
          </jc-button>
          <jc-button
            size="sm"
            variant="ghost"
            ?disabled=${!canWrite || !this.history.canRedo()}
            @click=${this.redoSpec}
          >
            Redo
          </jc-button>
          <jc-button
            size="sm"
            variant=${this.liveOverlay ? "secondary" : "ghost"}
            @click=${() => (this.liveOverlay = !this.liveOverlay)}
          >
            Live: ${this.liveOverlay ? "ON" : "OFF"}
          </jc-button>
          <jc-button @click=${this.validateSpec}>${s?.i18n.t("flows.validate") ?? "Validate"}</jc-button>
          <jc-button
            variant="primary"
            ?disabled=${!canWrite}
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
          { id: "scripts", label: "Scripts & Test" },
          { id: "outline", label: "Outline & DAG" },
          { id: "json", label: "Raw JSON" },
          { id: "yaml", label: "GitOps YAML" },
          { id: "revisions", label: `Revisions (${this.revisions.length})` },
        ]}
        .activeId=${this.activeTab}
        @jc-tab-change=${(e: CustomEvent<{ id: "canvas" | "scripts" | "outline" | "json" | "yaml" | "revisions" }>) => {
          this.activeTab = e.detail.id;
          if (e.detail.id === "yaml") {
            void this.loadYAML();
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
                          ?disabled=${!canWrite}
                          @click=${() => this.addPaletteConnector(c)}
                        >
                          <strong>${c.label}</strong>
                          <span class="palette-meta">${c.kind} · ${c.category}</span>
                        </button>
                      `,
                    )}
                </aside>

                <section>
                  <jc-flow-canvas
                    .definition=${this.spec}
                    .positions=${extractSavedPositions(this.ui)}
                    .selectedNodeId=${this.selectedNodeId}
                    .liveOverlay=${this.liveOverlay}
                    .debugPausedNodeId=${this.debugSession?.state === "paused" ? (this.debugSession.paused?.target.node_id ?? "") : ""}
                    .debugVisitedNodes=${Object.fromEntries((this.debugSession?.trace ?? []).map((tr) => [tr.node_id, tr.status]))}
                    ?readonly=${!canWrite}
                    @jc-node-select=${(e: CustomEvent<{ nodeId: string }>) => {
                      this.selectedNodeId = e.detail.nodeId;
                      const node = (this.spec.nodes ?? []).find((n) => n.id === e.detail.nodeId);
                      if (node?.transformer?.script) {
                        this.selectScriptTargetKey(targetKey("node", node.id, "transformer"));
                      } else if (node?.filter?.script) {
                        this.selectScriptTargetKey(targetKey("node", node.id, "filter"));
                      } else if (node) {
                        this.selectScriptTargetKey(targetKey("node", node.id, "transformer"));
                      }
                    }}
                    @jc-node-move=${(e: CustomEvent<{ nodeId: string; x: number; y: number }>) => {
                      this.ui = mergeNodePosition(this.ui, e.detail.nodeId, { x: e.detail.x, y: e.detail.y });
                      this.dirty = true;
                    }}
                    @jc-node-delete=${(e: CustomEvent<{ nodeId: string }>) => {
                      if (!canWrite) return;
                      this.setSpec(removeFlowNode(this.spec, e.detail.nodeId), `Remove ${e.detail.nodeId}`);
                      if (this.selectedNodeId === e.detail.nodeId) this.selectedNodeId = "";
                    }}
                    @jc-edge-create=${(e: CustomEvent<{ from: string; to: string }>) => {
                      const res = addFlowEdge(this.spec, e.detail.from, e.detail.to);
                      if (res.error) {
                        s?.toasts.push(res.error, "warn");
                        return;
                      }
                      this.setSpec(res.def, `Connect ${e.detail.from} -> ${e.detail.to}`);
                    }}
                    @jc-edge-click=${(e: CustomEvent<{ from: string; to: string }>) => {
                      if (!canWrite) return;
                      this.setSpec(
                        removeFlowEdge(this.spec, e.detail.from, e.detail.to),
                        `Disconnect ${e.detail.from} -> ${e.detail.to}`,
                      );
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
                  ></jc-flow-canvas>
                </section>

                <aside class="side-panel">
                  <h3>Inspector</h3>
                  ${this.selectedNodeId
                    ? (() => {
                        const sel = (this.spec.nodes ?? []).find((n) => n.id === this.selectedNodeId);
                        if (!sel) return html`<span class="palette-meta">Select a node on the canvas.</span>`;
                        const desc = this.connectors.find((c) => c.type === sel.type && c.kind === sel.kind)
                          ?? this.connectors.find((c) => c.type === sel.type);
                        const fields: SchemaFieldDef[] = (desc?.fields ?? []).map((f) => ({
                          name: f.name,
                          type: f.type,
                          label: f.label,
                          required: f.required,
                          default: f.default,
                          enum: f.enum,
                          help: f.help,
                        }));
                        return html`
                          <div><strong>${sel.name || sel.id}</strong></div>
                          <div><code>${sel.id}</code></div>
                          <jc-badge tone="info">${sel.kind} · ${sel.type}</jc-badge>
                          ${fields.length > 0
                            ? html`
                                <jc-schema-form
                                  .fields=${fields}
                                  .value=${(sel.properties ?? {}) as Record<string, unknown>}
                                  ?readonly=${!canWrite}
                                  @jc-schema-change=${(ev: CustomEvent<{ value: Record<string, unknown> }>) =>
                                    this.updateSelectedNodeProps(ev.detail.value)}
                                ></jc-schema-form>
                              `
                            : html`<span class="palette-meta">No schema fields registered; edit script or outline.</span>`}
                          <div class="row">
                            <jc-button size="sm" variant="secondary" @click=${() => (this.activeTab = "scripts")}>
                              Scripts &amp; Test
                            </jc-button>
                            ${canWrite
                              ? html`
                                  <jc-button
                                    size="sm"
                                    variant="danger"
                                    @click=${() => {
                                      this.setSpec(removeFlowNode(this.spec, sel.id), `Remove ${sel.id}`);
                                      this.selectedNodeId = "";
                                    }}
                                  >
                                    Delete Node
                                  </jc-button>
                                `
                              : nothing}
                          </div>
                        `;
                      })()
                    : html`<span class="palette-meta">Select a node on the canvas to configure properties.</span>`}
                </aside>
              </div>
            `
          : nothing}

        ${this.activeTab === "scripts"
          ? html`
              <section>
                <div class="detail-header">
                  <h2>Lua Script Lint &amp; Dry-Run Sandbox</h2>
                  <div class="row">
                    <jc-button
                      size="sm"
                      variant=${this.scriptEditorMode === "code" ? "primary" : "ghost"}
                      @click=${() => (this.scriptEditorMode = "code")}
                    >
                      Code Editor
                    </jc-button>
                    <jc-button
                      size="sm"
                      variant=${this.scriptEditorMode === "rules" ? "primary" : "ghost"}
                      @click=${() => (this.scriptEditorMode = "rules")}
                    >
                      Rule Builder
                    </jc-button>
                  </div>
                </div>
                <div class="grid-2">
                  <jc-select
                    label="DAG Script Target"
                    .value=${this.activeScriptTargetKey}
                    .options=${this.dagScriptTargets.map((t) => ({
                      value: t.key,
                      label: `${t.label}${t.code.trim() ? "" : " (empty)"}`,
                    }))}
                    @jc-change=${(e: CustomEvent<{ value: string }>) => this.selectScriptTargetKey(e.detail.value)}
                  ></jc-select>
                  <jc-select
                    label="Script Kind"
                    .value=${this.scriptKind}
                    .options=${[
                      { value: "transformer", label: "Transformer (transform(msg, ctx))" },
                      { value: "filter", label: "Filter (filter(msg, ctx))" },
                      { value: "preprocessor", label: "Preprocessor (preprocess(raw, ctx))" },
                      { value: "postprocess", label: "Postprocess (postprocess(ctx))" },
                      { value: "response_transformer", label: "Response Transformer" },
                      { value: "deploy", label: "Deploy Hook (on_deploy(ctx))" },
                      { value: "undeploy", label: "Undeploy Hook (on_undeploy(ctx))" },
                      { value: "script_source", label: "Script Source (poll(ctx))" },
                      { value: "script_dest", label: "Script Destination (send(msg, ctx))" },
                      { value: "library", label: "Library Module (read-only)" },
                    ]}
                    @jc-change=${(e: CustomEvent<{ value: string }>) => (this.scriptKind = e.detail.value)}
                  ></jc-select>
                  <jc-select
                    label="Sample Inbound Datatype"
                    .value=${this.scriptInboundType}
                    .options=${[
                      { value: "hl7v2", label: "HL7 v2" },
                      { value: "json", label: "JSON" },
                      { value: "xml", label: "XML" },
                      { value: "raw", label: "Raw Text" },
                    ]}
                    @jc-change=${(e: CustomEvent<{ value: string }>) => (this.scriptInboundType = e.detail.value)}
                  ></jc-select>
                </div>
                ${this.scriptEditorMode === "code"
                  ? html`
                      <jc-code-editor
                        label="Lua Source"
                        .value=${this.scriptCode}
                        ?readonly=${!canWrite || Boolean(this.activeScriptTarget?.readonly)}
                        .findings=${this.lintResult?.findings ?? []}
                        .breakpoints=${this.activeBreakpoints}
                        .activeLine=${this.activeDebugLine}
                        @jc-input=${(e: CustomEvent<{ value: string }>) => this.onScriptCodeEdited(e.detail.value)}
                        @jc-breakpoint-toggle=${(e: CustomEvent<{ line: number; breakpoints: number[] }>) =>
                          this.handleBreakpointsChangedForActive(e.detail.breakpoints)}
                      ></jc-code-editor>
                    `
                  : html`
                      <jc-rule-builder
                        .mode=${this.scriptKind === "filter" ? "filter" : "transformer"}
                        @jc-apply-lua=${(e: CustomEvent<{ code: string }>) => {
                          this.onScriptCodeEdited(e.detail.code);
                          this.scriptEditorMode = "code";
                          s?.toasts.push("Compiled rule list into Lua script.", "ok");
                        }}
                      ></jc-rule-builder>
                    `}
                <div class="dbg-panel">
                  <div class="detail-header">
                    <strong>Cross-DAG Breakpoints (${flattenBreakpoints(this.breakpointsByTarget).length})</strong>
                  </div>
                  ${flattenBreakpoints(this.breakpointsByTarget).length === 0
                    ? html`<span class="palette-meta">Click the editor gutter on any flow hook, node script, or library module to add breakpoints.</span>`
                    : html`
                        <div class="bp-list">
                          ${Object.entries(this.breakpointsByTarget).flatMap(([k, list]) =>
                            list.map(
                              (bp) => html`
                                <div class="bp-item">
                                  <jc-checkbox
                                    label=${`${bp.scope === "node" ? `${bp.node_id}:${bp.role}` : bp.role}:${bp.line}`}
                                    .checked=${bp.enabled}
                                    @jc-change=${() => this.toggleBreakpointEnabled(k, bp.line)}
                                  ></jc-checkbox>
                                  <jc-button size="sm" variant="ghost" @click=${() => this.selectScriptTargetKey(k)}>
                                    Open
                                  </jc-button>
                                  <jc-input
                                    label="Condition"
                                    placeholder="e.g. iter == 2"
                                    .value=${bp.condition ?? ""}
                                    @jc-input=${(e: CustomEvent<{ value: string }>) =>
                                      this.updateBreakpointCondition(k, bp.line, e.detail.value)}
                                  ></jc-input>
                                  <jc-button size="sm" variant="ghost" @click=${() => this.removeBreakpoint(k, bp.line)}>
                                    Remove
                                  </jc-button>
                                </div>
                              `,
                            ),
                          )}
                        </div>
                      `}
                </div>
                <div class="row">
                  <jc-button
                    size="sm"
                    variant="ghost"
                    @click=${() => (this.showSampleHL7Tree = !this.showSampleHL7Tree)}
                  >
                    ${this.showSampleHL7Tree ? "Hide HL7 Tree" : "HL7 Visual Tree"}
                  </jc-button>
                </div>
                <jc-textarea
                  label="Sample Inbound Payload"
                  rows="4"
                  .value=${this.scriptPayload}
                  @jc-input=${(e: CustomEvent<{ value: string }>) => (this.scriptPayload = e.detail.value)}
                ></jc-textarea>
                ${this.showSampleHL7Tree && isLikelyHL7(this.scriptPayload)
                  ? html`
                      <jc-hl7-viewer
                        .raw=${this.scriptPayload}
                        @jc-hl7-path-select=${(e: CustomEvent<{ path: string; value: string; fieldName: string }>) =>
                          this.insertPathSnippet(e.detail.path)}
                      ></jc-hl7-viewer>
                    `
                  : nothing}
                <div class="row">
                  <jc-button variant="secondary" @click=${() => void this.runScriptLint()}>
                    ${s?.i18n.t("scripts.lint") ?? "Lint Script"}
                  </jc-button>
                  <jc-button variant="secondary" @click=${() => void this.runScriptTest()}>
                    ${s?.i18n.t("scripts.test") ?? "Dry-Run Test"}
                  </jc-button>
                </div>

                <div class="dbg-panel">
                  <div class="detail-header">
                    <h3>DAG Simulation &amp; Lua Debugger</h3>
                    ${this.debugSession
                      ? html`<jc-badge
                          tone=${this.debugSession.state === "paused"
                            ? "warn"
                            : this.debugSession.state === "completed"
                              ? "ok"
                              : this.debugSession.state === "error"
                                ? "err"
                                : "info"}
                        >
                          Debug: ${this.debugSession.state}
                        </jc-badge>`
                      : nothing}
                  </div>
                  <div class="row">
                    <jc-select
                      label="Inject Input Node"
                      .value=${this.simInputNodeId}
                      .options=${(this.spec.nodes ?? [])
                        .filter((n) => n.kind === "input")
                        .map((n) => ({ value: n.id, label: `${n.name || n.id} (${n.id})` }))}
                      @jc-change=${(e: CustomEvent<{ value: string }>) => (this.simInputNodeId = e.detail.value)}
                    ></jc-select>
                    <jc-checkbox
                      label="Stop on entry"
                      .checked=${this.debugStopOnEntry}
                      @jc-change=${(e: CustomEvent<{ checked: boolean }>) =>
                        (this.debugStopOnEntry = e.detail.checked)}
                    ></jc-checkbox>
                    <jc-button
                      variant="primary"
                      ?loading=${this.debugBusy}
                      @click=${() => void this.startDagDebugSimulation()}
                    >
                      Simulate &amp; Debug DAG
                    </jc-button>
                    ${this.debugSession && (this.debugSession.state === "paused" || this.debugSession.state === "running")
                      ? html`
                          <jc-button size="sm" variant="secondary" @click=${() => void this.sendDagDebugCommand("continue")}>
                            Continue
                          </jc-button>
                          <jc-button size="sm" variant="secondary" @click=${() => void this.sendDagDebugCommand("step_over")}>
                            Step Over
                          </jc-button>
                          <jc-button size="sm" variant="secondary" @click=${() => void this.sendDagDebugCommand("step_into")}>
                            Step Into
                          </jc-button>
                          <jc-button size="sm" variant="secondary" @click=${() => void this.sendDagDebugCommand("step_out")}>
                            Step Out
                          </jc-button>
                          <jc-button size="sm" variant="danger" @click=${() => void this.stopDagDebugSession()}>
                            Stop Debug
                          </jc-button>
                        `
                      : nothing}
                  </div>

                  ${this.debugSession?.paused
                    ? (() => {
                        const paused = this.debugSession!.paused!;
                        return html`
                          <div class="grid-2">
                            <div>
                              <strong>Call Stack</strong>
                              <ul class="dbg-var-list">
                                ${(paused.call_stack ?? []).map(
                                  (f) => html`<li>#${f.level} ${f.function} (${f.node_id ? `${f.node_id}:${f.role}` : f.role}:${f.line})</li>`,
                                )}
                              </ul>
                              <strong>Locals &amp; Upvalues</strong>
                              <ul class="dbg-var-list">
                                ${(paused.locals ?? []).map(
                                  (v) => html`<li><code>${v.name}</code> (${v.type}) = ${JSON.stringify(v.value)}</li>`,
                                )}
                                ${(paused.upvalues ?? []).map(
                                  (v) => html`<li><code>[up] ${v.name}</code> (${v.type}) = ${JSON.stringify(v.value)}</li>`,
                                )}
                              </ul>
                              <div class="row">
                                <jc-input
                                  label="Watch Expression"
                                  placeholder="e.g. msg:get(&quot;PID.3.1&quot;)"
                                  .value=${this.debugWatchExpr}
                                  @jc-input=${(e: CustomEvent<{ value: string }>) => (this.debugWatchExpr = e.detail.value)}
                                ></jc-input>
                                <jc-button size="sm" variant="secondary" @click=${() => void this.runDebugWatchEval()}>
                                  Evaluate
                                </jc-button>
                              </div>
                              ${this.debugWatchResult
                                ? html`<pre class="code">${this.debugWatchResult.error
                                    ? `Error: ${this.debugWatchResult.error}`
                                    : `${this.debugWatchResult.type}: ${JSON.stringify(this.debugWatchResult.value, null, 2)}`}</pre>`
                                : nothing}
                            </div>
                            <div>
                              <strong>Paused Message Snapshot</strong>
                              ${paused.message_raw && isLikelyHL7(paused.message_raw)
                                ? html`<jc-hl7-viewer .raw=${paused.message_raw}></jc-hl7-viewer>`
                                : paused.message_raw
                                  ? html`<pre class="code">${paused.message_raw}</pre>`
                                  : html`<span class="palette-meta">No message payload at this hook.</span>`}
                            </div>
                          </div>
                        `;
                      })()
                    : nothing}

                  ${(this.debugSession?.trace ?? []).length > 0
                    ? html`
                        <div>
                          <strong>DAG Trace</strong>
                          <jc-table
                            caption="DAG Simulation Trace"
                            .columns=${[
                              { key: "node_id", header: "Node" },
                              { key: "role", header: "Role" },
                              { key: "status", header: "Status" },
                              { key: "output_preview", header: "Output" },
                            ]}
                            .rows=${(this.debugSession?.trace ?? []).map((tr) => ({
                              node_id: tr.node_id,
                              role: tr.role,
                              status: tr.status,
                              output_preview: tr.output_preview ?? tr.error ?? "",
                            }))}
                          ></jc-table>
                        </div>
                      `
                    : nothing}

                  ${this.debugSession?.error
                    ? html`<div class="problems" role="alert">${this.debugSession.error}</div>`
                    : nothing}
                </div>
                ${this.lintResult
                  ? html`
                      <div>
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
                ${this.testResult
                  ? html`
                      <div>
                        <h3>Dry-Run Result</h3>
                        ${this.testResult.error
                          ? html`<div class="problems" role="alert">${this.testResult.error}</div>`
                          : html`<pre class="code">${JSON.stringify(this.testResult, null, 2)}</pre>`}
                      </div>
                    `
                  : nothing}
              </section>
            `
          : nothing}

        ${this.activeTab === "outline"
          ? html`
              <section>
                <h2>Flow Metadata &amp; Storage</h2>
                <div class="grid-2">
                  <jc-input
                    label="Name"
                    .value=${this.name}
                    ?disabled=${!canWrite}
                    @jc-input=${(e: CustomEvent<{ value: string }>) => {
                      this.name = e.detail.value;
                      this.dirty = true;
                    }}
                  ></jc-input>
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
                    .value=${this.tagsText}
                    ?disabled=${!canWrite}
                    @jc-input=${(e: CustomEvent<{ value: string }>) => {
                      this.tagsText = e.detail.value;
                      this.dirty = true;
                    }}
                  ></jc-input>
                  <jc-select
                    label="Storage Preset"
                    .value=${this.spec.storage?.preset ?? "production"}
                    ?disabled=${!canWrite}
                    .options=${[
                      { value: "production", label: "production" },
                      { value: "high-throughput", label: "high-throughput" },
                      { value: "ephemeral", label: "ephemeral" },
                    ]}
                    @jc-change=${(e: CustomEvent<{ value: string }>) =>
                      this.setSpec({
                        ...this.spec,
                        storage: { ...this.spec.storage, preset: e.detail.value },
                      })}
                  ></jc-select>
                  <jc-checkbox
                    variant="switch"
                    label="Flow Enabled"
                    .checked=${this.enabled}
                    ?disabled=${!canWrite}
                    @jc-change=${(e: CustomEvent<{ checked: boolean }>) => {
                      this.enabled = e.detail.checked;
                      this.dirty = true;
                    }}
                  ></jc-checkbox>
                </div>
              </section>

              <section>
                <h2>Nodes (${(this.spec.nodes ?? []).length})</h2>
                <jc-table
                  caption="DAG Nodes"
                  .columns=${[
                    { key: "id", header: "ID" },
                    { key: "kind", header: "Kind" },
                    { key: "type", header: "Connector Type" },
                    {
                      key: "remove",
                      header: "Remove",
                      render: (row: Record<string, unknown>) =>
                        html`<jc-button
                          size="sm"
                          variant="ghost"
                          ?disabled=${!canWrite}
                          @click=${() => this.setSpec(removeFlowNode(this.spec, String(row.id)))}
                        >
                          Remove
                        </jc-button>`,
                    },
                  ]}
                  .rows=${(this.spec.nodes ?? []).map((n) => ({ id: n.id, kind: n.kind, type: n.type }))}
                ></jc-table>
                ${canWrite
                  ? html`<form class="row" @submit=${this.onAddNode}>
                      <jc-input
                        label="New Node ID"
                        .value=${this.newNodeID}
                        required
                        @jc-input=${(e: CustomEvent<{ value: string }>) => (this.newNodeID = e.detail.value)}
                      ></jc-input>
                      <jc-select
                        label="Kind"
                        .value=${this.newNodeKind}
                        .options=${[
                          { value: "input", label: "input" },
                          { value: "internal", label: "internal" },
                          { value: "output", label: "output" },
                        ]}
                        @jc-change=${(e: CustomEvent<{ value: "input" | "internal" | "output" }>) =>
                          (this.newNodeKind = e.detail.value)}
                      ></jc-select>
                      <jc-input
                        label="Type"
                        .value=${this.newNodeType}
                        @jc-input=${(e: CustomEvent<{ value: string }>) => (this.newNodeType = e.detail.value)}
                      ></jc-input>
                      <jc-button type="submit" variant="secondary">Add Node</jc-button>
                    </form>`
                  : nothing}
              </section>

              <section>
                <h2>Edges (${(this.spec.edges ?? []).length})</h2>
                <jc-table
                  caption="DAG Edges"
                  .columns=${[
                    { key: "from", header: "From" },
                    { key: "to", header: "To" },
                    {
                      key: "remove",
                      header: "Remove",
                      render: (row: Record<string, unknown>) =>
                        html`<jc-button
                          size="sm"
                          variant="ghost"
                          ?disabled=${!canWrite}
                          @click=${() => this.setSpec(removeFlowEdge(this.spec, String(row.from), String(row.to)))}
                        >
                          Remove
                        </jc-button>`,
                    },
                  ]}
                  .rows=${(this.spec.edges ?? []).map((ed) => ({ from: ed.from, to: ed.to }))}
                ></jc-table>
                ${canWrite
                  ? html`<form class="row" @submit=${this.onAddEdge}>
                      <jc-select
                        label="Source"
                        .value=${this.edgeFrom}
                        .options=${(this.spec.nodes ?? []).map((n) => ({ value: n.id, label: n.id }))}
                        @jc-change=${(e: CustomEvent<{ value: string }>) => (this.edgeFrom = e.detail.value)}
                      ></jc-select>
                      <jc-select
                        label="Target"
                        .value=${this.edgeTo}
                        .options=${(this.spec.nodes ?? []).map((n) => ({ value: n.id, label: n.id }))}
                        @jc-change=${(e: CustomEvent<{ value: string }>) => (this.edgeTo = e.detail.value)}
                      ></jc-select>
                      <jc-button type="submit" variant="secondary">Connect Nodes</jc-button>
                    </form>`
                  : nothing}
              </section>
            `
          : nothing}

        ${this.activeTab === "json"
          ? html`<section>
              <jc-textarea
                label="Flow Definition JSON"
                .rows=${16}
                monospace
                ?readonly=${!canWrite}
                .value=${this.rawJSON}
                @jc-input=${(e: CustomEvent<{ value: string }>) => (this.rawJSON = e.detail.value)}
              ></jc-textarea>
              <div class="row">
                <jc-button variant="secondary" ?disabled=${!canWrite} @click=${this.applyRawJSON}>
                  Apply JSON to Outline
                </jc-button>
              </div>
            </section>`
          : nothing}

        ${this.activeTab === "yaml"
          ? html`<section>
              <div class="row">
                <jc-button size="sm" @click=${this.loadYAML}>Refresh YAML</jc-button>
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
              <pre class="code">${this.yamlText || "Loading YAML..."}</pre>
            </section>`
          : nothing}

        ${this.activeTab === "revisions"
          ? html`<section>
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
                      return html`<div class="row">
                        <jc-button size="sm" variant="ghost" @click=${() => (this.selectedRevision = rev)}>
                          Diff
                        </jc-button>
                        <jc-can permission="flow:write">
                          <jc-button size="sm" variant="secondary" @click=${() => void this.rollbackTo(rev.revision)}>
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
              ${this.selectedRevision
                ? html`
                    <h3>Diff: Current vs Revision ${this.selectedRevision.revision}</h3>
                    <pre class="code">${computeLineDiff(
                      JSON.stringify(this.selectedRevision.spec, null, 2),
                      JSON.stringify(this.spec, null, 2),
                    ).map(
                      (ln) =>
                        html`<span class="diff-line ${ln.kind === "add" ? "diff-add" : ln.kind === "remove" ? "diff-remove" : ""}"
                          >${ln.kind === "add" ? "+ " : ln.kind === "remove" ? "- " : "  "}${ln.text}</span
                        >`,
                    )}</pre>
                  `
                : nothing}
            </section>`
          : nothing}
      </jc-tabs>

      <jc-dialog
        heading=${s?.i18n.t("flows.conflict.title") ?? "Save Conflict"}
        .open=${this.conflictFlow !== null}
        @jc-close=${() => (this.conflictFlow = null)}
      >
        <p>Another user updated this flow to revision ${this.conflictFlow?.revision}. Review changes below:</p>
        <pre class="code">${this.conflictDiff.map(
          (ln) =>
            html`<span class="diff-line ${ln.kind === "add" ? "diff-add" : ln.kind === "remove" ? "diff-remove" : ""}"
              >${ln.kind === "add" ? "+ " : ln.kind === "remove" ? "- " : "  "}${ln.text}</span
            >`,
        )}</pre>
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
    `;
  }
}

if (!customElements.get("jc-flow-editor-view")) {
  customElements.define("jc-flow-editor-view", JcFlowEditorView);
}
