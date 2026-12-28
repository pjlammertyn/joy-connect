// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing, type TemplateResult } from "lit";
import {
  appServicesContext,
  isLikelyHL7,
  type AppServices,
  type MessageDetail,
  type RelatedMessageEntry,
  type SearchResultRow,
  type SearchStats,
} from "../../../packages/core/src/index.js";

type DetailTab = "metadata" | "content";
type ContentViewMode = "text" | "tree";

interface StagePayload {
  stage: string;
  dataType: string;
  text: string;
}

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

function formatTsNs(ns: number | undefined): string {
  if (!ns || !Number.isFinite(ns) || ns <= 0) return "—";
  const d = new Date(Math.floor(ns / 1_000_000));
  if (Number.isNaN(d.getTime())) return "—";
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

export class JcMessagesView extends SignalWatcher(LitElement) {
  static properties = {
    flowId: { type: String },
    embedded: { type: Boolean },
    selectedFlowId: { type: String, state: true },
    statusFilter: { type: String, state: true },
    typeFilter: { type: String, state: true },
    metaKey: { type: String, state: true },
    metaValue: { type: String, state: true },
    payloadContains: { type: String, state: true },
    messages: { attribute: false },
    searchStats: { attribute: false },
    loading: { type: Boolean, state: true },
    selectedMessageId: { type: Number, state: true },
    selectedDetail: { attribute: false },
    relatedMessages: { attribute: false },
    relatedCorrelationId: { type: String, state: true },
    accessReason: { type: String, state: true },
    tombstoneReason: { type: String, state: true },
    contentLoaded: { type: Boolean, state: true },
    contentError: { type: String, state: true },
    detailTab: { type: String, state: true },
    contentViewMode: { type: String, state: true },
  };

  declare flowId: string;
  declare embedded: boolean;
  declare selectedFlowId: string;
  declare statusFilter: string;
  declare typeFilter: string;
  declare metaKey: string;
  declare metaValue: string;
  declare payloadContains: string;
  declare messages: SearchResultRow[];
  declare searchStats: SearchStats | null;
  declare loading: boolean;
  declare selectedMessageId: number | null;
  declare selectedDetail: MessageDetail | null;
  declare relatedMessages: RelatedMessageEntry[];
  declare relatedCorrelationId: string;
  declare accessReason: string;
  declare tombstoneReason: string;
  declare contentLoaded: boolean;
  declare contentError: string;
  declare detailTab: DetailTab;
  declare contentViewMode: ContentViewMode;

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

  private flowsInitializing = false;
  private inspectSeq = 0;

  static styles = css`
    :host {
      display: grid;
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
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      align-items: flex-end;
      gap: 10px;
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
    .tab-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      border-block-end: 1px solid var(--jc-border);
      padding-block-end: 8px;
    }
    .tab-btn {
      padding: 6px 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      color: var(--jc-text);
      font: inherit;
      font-size: var(--jc-text-sm, 13px);
      font-weight: 600;
      cursor: pointer;
    }
    .tab-btn:hover {
      border-color: var(--jc-accent);
    }
    .tab-btn[aria-selected="true"] {
      background: var(--jc-accent);
      border-color: var(--jc-accent);
      color: #fff;
    }
    .tab-btn:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: 2px;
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
    .node-card {
      display: grid;
      gap: 8px;
      padding: 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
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
  `;

  constructor() {
    super();
    this.flowId = "";
    this.embedded = false;
    this.selectedFlowId = "";
    this.statusFilter = "";
    this.typeFilter = "";
    this.metaKey = "";
    this.metaValue = "";
    this.payloadContains = "";
    this.messages = [];
    this.searchStats = null;
    this.loading = false;
    this.selectedMessageId = null;
    this.selectedDetail = null;
    this.relatedMessages = [];
    this.relatedCorrelationId = "";
    this.accessReason = "";
    this.tombstoneReason = "";
    this.contentLoaded = false;
    this.contentError = "";
    this.detailTab = "metadata";
    this.contentViewMode = "text";
  }

  private extractNodeStages(content: Record<string, unknown> | undefined): StagePayload[] {
    if (!content) return [];
    const out: StagePayload[] = [];
    for (const [stage, val] of Object.entries(content)) {
      if (typeof val === "string") {
        out.push({ stage, dataType: isLikelyHL7(val) ? "hl7v2" : "text", text: val });
      } else if (val && typeof val === "object") {
        const rec = val as Record<string, unknown>;
        const text = typeof rec.payload === "string"
          ? rec.payload
          : typeof rec.raw === "string"
            ? rec.raw
            : JSON.stringify(rec, null, 2);
        const dataType = typeof rec.data_type === "string"
          ? rec.data_type
          : isLikelyHL7(text)
            ? "hl7v2"
            : "text";
        out.push({ stage, dataType, text });
      }
    }
    return out;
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
      <pre class="code">${text}</pre>
    `;
  }

  private get services(): AppServices | undefined {
    return this.svc.value;
  }

  connectedCallback() {
    super.connectedCallback();
    void this.initFlows();
  }

  updated(changed: Map<string, unknown>) {
    if (changed.has("flowId") && this.flowId && this.selectedFlowId !== this.flowId) {
      this.selectedFlowId = this.flowId;
      this.selectedMessageId = null;
      this.selectedDetail = null;
      this.contentLoaded = false;
      this.contentError = "";
      void this.loadMessages();
      return;
    }
    if (!this.selectedFlowId && !this.flowsInitializing && this.services?.session.isAuthenticated.get()) {
      void this.initFlows();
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
          this.selectedFlowId = target;
          await this.loadMessages();
        }
      }
    } finally {
      this.flowsInitializing = false;
    }
  }

  private async loadMessages() {
    const s = this.services;
    if (!s || !this.selectedFlowId) return;
    this.loading = true;
    try {
      const canReadContent = s.session.can("message:read_content");
      const res = await s.api.searchFlowMessages(this.selectedFlowId, {
        status: this.statusFilter ? [this.statusFilter] : undefined,
        message_type: this.typeFilter.trim() ? [this.typeFilter.trim()] : undefined,
        preds: this.metaKey.trim()
          ? [
              {
                field: this.metaKey.trim(),
                op: this.metaValue.trim() ? "eq" : "exists",
                values: this.metaValue.trim() ? [this.metaValue.trim()] : undefined,
              },
            ]
          : undefined,
        payload:
          canReadContent && this.payloadContains.trim()
            ? { stage: "raw", contains: this.payloadContains.trim(), case_insensitive: true }
            : undefined,
        limit: 50,
      });
      this.messages = res.rows ?? [];
      this.searchStats = res.stats ?? null;
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Failed to load messages", "err");
    } finally {
      this.loading = false;
    }
  }

  private async selectMessage(messageId: number) {
    this.selectedMessageId = messageId;
    this.contentError = "";
    const wantContent =
      this.detailTab === "content" && (this.services?.session.can("message:read_content") ?? false);
    await this.inspectMessage(messageId, wantContent);
  }

  private switchDetailTab(tab: DetailTab) {
    this.detailTab = tab;
    if (
      tab === "content" &&
      this.selectedDetail &&
      !this.contentLoaded &&
      (this.services?.session.can("message:read_content") ?? false)
    ) {
      void this.inspectMessage(this.selectedDetail.envelope.message_id, true);
    }
  }

  private async inspectMessage(messageId: number, includeContent = false) {
    const s = this.services;
    if (!s || !this.selectedFlowId) return;
    const seq = ++this.inspectSeq;
    this.relatedMessages = [];
    this.relatedCorrelationId = "";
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
            metadata: r.metadata ? Object.fromEntries(Object.entries(r.metadata).map(([k, v]) => [k, String(v)])) : undefined,
            content: r.payloads,
          })),
        };
        this.contentLoaded = Boolean(first.payloads);
        return;
      }
      s.toasts.push("Failed to load message detail", "err");
    }
  }

  private async tombstoneSelected() {
    const s = this.services;
    if (!s || !this.selectedDetail) return;
    const reason = this.tombstoneReason.trim() || "manual erasure";
    try {
      const res = await s.api.tombstoneMessage(
        this.selectedDetail.envelope.flow_id,
        this.selectedDetail.envelope.message_id,
        { reason },
      );
      s.toasts.push(`Tombstoned message #${res.message_id}.`, "ok");
      this.selectedDetail = null;
      this.selectedMessageId = null;
      await this.loadMessages();
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Tombstone failed", "err");
    }
  }

  private async reprocessSelected() {
    const s = this.services;
    if (!s || !this.selectedDetail) return;
    try {
      const res = await s.api.reprocessFlowMessage(
        this.selectedDetail.envelope.flow_id,
        this.selectedDetail.envelope.message_id,
      );
      s.toasts.push(`Reprocessed as message #${res.message_id} (${res.status}).`, "ok");
      await this.loadMessages();
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Reprocess failed", "err");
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

  private renderMetadataTab(det: MessageDetail) {
    const s = this.services;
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

      ${(det.nodes ?? []).map((n) => {
        const attempts = n.send_attempts ?? n.attempts ?? 0;
        const mapsObj = n.maps && Object.keys(n.maps).length > 0 ? n.maps : null;
        return html`
          <div class="node-card">
            <div class="detail-header">
              <div>
                <strong>${n.node_id}</strong> (${n.node_kind})
                <jc-badge tone=${n.status === "ERROR" ? "err" : n.status === "SENT" ? "ok" : "info"}>
                  ${n.status}
                </jc-badge>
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
            ${n.metadata && Object.keys(n.metadata).length > 0
              ? html`<pre class="code">${JSON.stringify(n.metadata, null, 2)}</pre>`
              : nothing}
            ${mapsObj
              ? html`
                  <div class="stage-header"><strong>Maps</strong></div>
                  <pre class="code">${JSON.stringify(mapsObj, null, 2)}</pre>
                `
              : nothing}
          </div>
        `;
      })}

      ${this.relatedMessages.length > 0
        ? html`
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
          `
        : nothing}
    `;
  }

  private renderContentTab(det: MessageDetail) {
    const s = this.services;
    const canReadContent = s?.session.can("message:read_content") ?? false;
    const nodesWithStages = (det.nodes ?? [])
      .map((n) => ({
        node: n,
        stages: this.extractNodeStages(n.content as Record<string, unknown> | undefined),
      }))
      .filter((item) => item.stages.length > 0);

    return html`
      <div class="detail-header">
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
      </div>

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
                        <jc-badge tone=${node.status === "ERROR" ? "err" : node.status === "SENT" ? "ok" : "info"}>
                          ${node.status}
                        </jc-badge>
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
                              : html`<pre class="code">${this.formatStageText(st.text, st.dataType)}</pre>`}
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

    return html`
      <section>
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
                  .options=${flows.map((f) => ({ value: f.id, label: `${f.name} (${f.id.slice(0, 8)})` }))}
                  @jc-change=${(e: CustomEvent<{ value: string }>) => {
                    this.selectedFlowId = e.detail.value;
                    this.selectedMessageId = null;
                    this.selectedDetail = null;
                    this.contentLoaded = false;
                    this.contentError = "";
                    void this.loadMessages();
                  }}
                ></jc-select>
              `}
          <jc-select
            label="Status"
            .value=${this.statusFilter}
            .options=${[
              { value: "", label: "All statuses" },
              { value: "SENT", label: "SENT" },
              { value: "QUEUED", label: "QUEUED" },
              { value: "ERROR", label: "ERROR" },
              { value: "FILTERED", label: "FILTERED" },
              { value: "RECEIVED", label: "RECEIVED" },
            ]}
            @jc-change=${(e: CustomEvent<{ value: string }>) => (this.statusFilter = e.detail.value)}
          ></jc-select>
          <jc-input
            label="Message Type"
            placeholder="ADT^A01"
            .value=${this.typeFilter}
            @jc-input=${(e: CustomEvent<{ value: string }>) => (this.typeFilter = e.detail.value)}
          ></jc-input>
          <jc-input
            label="Metadata Key"
            placeholder="patient_id"
            .value=${this.metaKey}
            @jc-input=${(e: CustomEvent<{ value: string }>) => (this.metaKey = e.detail.value)}
          ></jc-input>
          <jc-input
            label="Metadata Value"
            .value=${this.metaValue}
            @jc-input=${(e: CustomEvent<{ value: string }>) => (this.metaValue = e.detail.value)}
          ></jc-input>
          <jc-can permission="message:read_content">
            <jc-input
              label=${s?.i18n.t("messages.payloadContains") ?? "Payload contains"}
              placeholder="PID|"
              .value=${this.payloadContains}
              @jc-input=${(e: CustomEvent<{ value: string }>) => (this.payloadContains = e.detail.value)}
            ></jc-input>
          </jc-can>
          <jc-button variant="primary" ?loading=${this.loading} @click=${() => void this.loadMessages()}>
            Search
          </jc-button>
        </div>

        ${this.searchStats
          ? html`
              <div class="row">
                <jc-badge tone="info">
                  Live: ${this.searchStats.live_rows} | Archive files: ${this.searchStats.files_opened}/${this.searchStats.files_considered} opened | ${(this.searchStats.elapsed_ns / 1e6).toFixed(1)} ms
                </jc-badge>
              </div>
            `
          : nothing}

        <jc-table
          caption="Unified Messages"
          .columns=${[
            {
              key: "message_id",
              header: "ID",
              render: (row: Record<string, unknown>) =>
                Number(row.message_id) === this.selectedMessageId
                  ? html`<strong>${String(row.message_id)}</strong>`
                  : html`${String(row.message_id)}`,
            },
            { key: "node_id", header: "Node" },
            { key: "message_type", header: "Type" },
            { key: "status", header: "Status" },
            {
              key: "source",
              header: "Tier",
              render: (row: Record<string, unknown>) => html`
                <jc-badge tone=${row.source === "archive" ? "info" : "ok"}>
                  ${row.source === "archive"
                    ? s?.i18n.t("messages.source.archive") ?? "ARCHIVE"
                    : s?.i18n.t("messages.source.live") ?? "LIVE"}
                </jc-badge>
              `,
            },
            {
              key: "actions",
              header: "Inspect",
              render: (row: Record<string, unknown>) => html`
                <jc-button
                  size="sm"
                  variant=${Number(row.message_id) === this.selectedMessageId ? "primary" : "secondary"}
                  @click=${(e: Event) => {
                    e.stopPropagation();
                    void this.selectMessage(Number(row.message_id));
                  }}
                >
                  Inspect
                </jc-button>
              `,
            },
          ]}
          .rows=${this.messages.map((m) => ({
            message_id: m.message_id,
            node_id: m.node_id,
            message_type: m.message_type ?? "",
            status: m.status,
            source: m.source,
          }))}
          @jc-row-activate=${(e: CustomEvent<{ row: { message_id: number } }>) =>
            void this.selectMessage(Number(e.detail.row.message_id))}
        ></jc-table>
      </section>

      ${det
        ? html`
            <section>
              <div class="detail-header">
                <h2>
                  Message #${det.envelope.message_id}
                  <jc-badge tone=${det.envelope.status === "ERROR" ? "err" : det.envelope.status === "SENT" ? "ok" : "info"}>
                    ${det.envelope.status}
                  </jc-badge>
                  ${det.envelope.message_type
                    ? html`<jc-badge tone="neutral">${det.envelope.message_type}</jc-badge>`
                    : nothing}
                </h2>
                <div class="row">
                  <jc-can permission="message:reprocess">
                    <jc-button size="sm" variant="secondary" @click=${() => void this.reprocessSelected()}>
                      ${s?.i18n.t("messages.reprocess") ?? "Reprocess"}
                    </jc-button>
                  </jc-can>
                  <jc-can permission="message:erase">
                    <jc-input
                      label=${s?.i18n.t("messages.tombstoneReason") ?? "Erasure reason"}
                      placeholder="GDPR / erasure"
                      .value=${this.tombstoneReason}
                      @jc-input=${(e: CustomEvent<{ value: string }>) => (this.tombstoneReason = e.detail.value)}
                    ></jc-input>
                    <jc-button size="sm" variant="danger" @click=${() => void this.tombstoneSelected()}>
                      ${s?.i18n.t("messages.tombstone") ?? "Erase (Tombstone)"}
                    </jc-button>
                  </jc-can>
                </div>
              </div>

              <div class="tab-bar" role="tablist" aria-label="Message details">
                <button
                  type="button"
                  role="tab"
                  class="tab-btn"
                  aria-selected=${this.detailTab === "metadata"}
                  @click=${() => this.switchDetailTab("metadata")}
                >
                  Metadata
                </button>
                <button
                  type="button"
                  role="tab"
                  class="tab-btn"
                  aria-selected=${this.detailTab === "content"}
                  @click=${() => this.switchDetailTab("content")}
                >
                  Content
                </button>
              </div>

              ${this.detailTab === "metadata" ? this.renderMetadataTab(det) : this.renderContentTab(det)}
            </section>
          `
        : nothing}
    `;
  }
}

if (!customElements.get("jc-messages-view")) {
  customElements.define("jc-messages-view", JcMessagesView);
}
