// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import {
  appServicesContext,
  isLikelyHL7,
  type AppServices,
  type MessageDetail,
  type RelatedMessageEntry,
  type SearchResultRow,
  type SearchStats,
} from "../../../packages/core/src/index.js";

export class JcMessagesView extends SignalWatcher(LitElement) {
  static properties = {
    flowId: { type: String },
    selectedFlowId: { type: String, state: true },
    statusFilter: { type: String, state: true },
    typeFilter: { type: String, state: true },
    metaKey: { type: String, state: true },
    metaValue: { type: String, state: true },
    payloadContains: { type: String, state: true },
    messages: { attribute: false },
    searchStats: { attribute: false },
    loading: { type: Boolean, state: true },
    selectedDetail: { attribute: false },
    relatedMessages: { attribute: false },
    relatedCorrelationId: { type: String, state: true },
    accessReason: { type: String, state: true },
    tombstoneReason: { type: String, state: true },
    contentLoaded: { type: Boolean, state: true },
    showHL7Tree: { type: Boolean, state: true },
  };

  declare flowId: string;
  declare selectedFlowId: string;
  declare statusFilter: string;
  declare typeFilter: string;
  declare metaKey: string;
  declare metaValue: string;
  declare payloadContains: string;
  declare messages: SearchResultRow[];
  declare searchStats: SearchStats | null;
  declare loading: boolean;
  declare selectedDetail: MessageDetail | null;
  declare relatedMessages: RelatedMessageEntry[];
  declare relatedCorrelationId: string;
  declare accessReason: string;
  declare tombstoneReason: string;
  declare contentLoaded: boolean;
  declare showHL7Tree: boolean;

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

  static styles = css`
    :host {
      display: grid;
      gap: var(--jc-space-4, 16px);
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
    pre.code {
      margin: 0;
      padding: 10px 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      font-family: var(--jc-font-mono);
      font-size: var(--jc-text-xs, 12px);
      overflow: auto;
      max-block-size: 260px;
    }
    .node-card {
      display: grid;
      gap: 8px;
      padding: 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
    }
  `;

  constructor() {
    super();
    this.flowId = "";
    this.selectedFlowId = "";
    this.statusFilter = "";
    this.typeFilter = "";
    this.metaKey = "";
    this.metaValue = "";
    this.payloadContains = "";
    this.messages = [];
    this.searchStats = null;
    this.loading = false;
    this.selectedDetail = null;
    this.relatedMessages = [];
    this.relatedCorrelationId = "";
    this.accessReason = "";
    this.tombstoneReason = "";
    this.contentLoaded = false;
    this.showHL7Tree = true;
  }

  private extractHL7Stages(content: Record<string, unknown> | undefined): Array<{ stage: string; raw: string }> {
    if (!content) return [];
    const out: Array<{ stage: string; raw: string }> = [];
    for (const [stage, val] of Object.entries(content)) {
      if (typeof val === "string" && isLikelyHL7(val)) {
        out.push({ stage, raw: val });
      } else if (val && typeof val === "object") {
        const rec = val as Record<string, unknown>;
        const raw = typeof rec.raw === "string" ? rec.raw : typeof rec.payload === "string" ? rec.payload : "";
        if (raw && isLikelyHL7(raw)) {
          out.push({ stage, raw });
        }
      }
    }
    return out;
  }

  private get services(): AppServices | undefined {
    return this.svc.value;
  }

  private flowsInitializing = false;

  connectedCallback() {
    super.connectedCallback();
    void this.initFlows();
  }

  updated(changed: Map<string, unknown>) {
    if (changed.has("flowId") && this.flowId) {
      this.selectedFlowId = this.flowId;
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

  private async inspectMessage(messageId: number, includeContent = false) {
    const s = this.services;
    if (!s || !this.selectedFlowId) return;
    this.relatedMessages = [];
    this.relatedCorrelationId = "";
    void s.api
      .getRelatedMessages(this.selectedFlowId, messageId)
      .then((rel) => {
        this.relatedCorrelationId = rel.correlation_id ?? "";
        this.relatedMessages = rel.items ?? [];
      })
      .catch(() => undefined);
    try {
      this.selectedDetail = await s.api.getFlowMessage(this.selectedFlowId, messageId, {
        includeContent,
        reason: includeContent ? this.accessReason.trim() || undefined : undefined,
      });
      this.contentLoaded = includeContent;
    } catch {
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

  render() {
    const s = this.services;
    const flows = s?.flows.items.get() ?? [];
    const det = this.selectedDetail;

    return html`
      <section>
        <h1>${s?.i18n.t("messages.title") ?? "Live Message Browser"}</h1>
        <div class="row">
          <jc-select
            label="Flow"
            .value=${this.selectedFlowId}
            .options=${flows.map((f) => ({ value: f.id, label: `${f.name} (${f.id.slice(0, 8)})` }))}
            @jc-change=${(e: CustomEvent<{ value: string }>) => {
              this.selectedFlowId = e.detail.value;
              this.selectedDetail = null;
              void this.loadMessages();
            }}
          ></jc-select>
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
            { key: "message_id", header: "ID" },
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
                  variant="secondary"
                  @click=${() => void this.inspectMessage(Number(row.message_id), false)}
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

              <jc-can permission="message:read_content">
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
                    ${s?.i18n.t("messages.showContent") ?? "Load Payload Content"}
                  </jc-button>
                </div>
              </jc-can>

              ${det.nodes.map(
                (n) => html`
                  <div class="node-card">
                    <div class="detail-header">
                      <div>
                        <strong>${n.node_id}</strong> (${n.node_kind})
                        <jc-badge tone=${n.status === "ERROR" ? "err" : n.status === "SENT" ? "ok" : "info"}>
                          ${n.status}
                        </jc-badge>
                        <span>Attempts: ${n.attempts}</span>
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
                      ? html`<pre class="code">Metadata: ${JSON.stringify(n.metadata, null, 2)}</pre>`
                      : nothing}
                    ${n.content && Object.keys(n.content).length > 0
                      ? (() => {
                          const hl7Stages = this.extractHL7Stages(n.content);
                          if (hl7Stages.length === 0) {
                            return html`<pre class="code">Stages: ${JSON.stringify(n.content, null, 2)}</pre>`;
                          }
                          return html`
                            <div class="row">
                              <jc-button
                                size="sm"
                                variant="ghost"
                                @click=${() => (this.showHL7Tree = !this.showHL7Tree)}
                              >
                                ${this.showHL7Tree ? "Show Raw JSON" : "Visual HL7 Tree"}
                              </jc-button>
                            </div>
                            ${this.showHL7Tree
                              ? hl7Stages.map(
                                  (hs) => html`
                                    <div>
                                      <strong>Stage: ${hs.stage}</strong>
                                      <jc-hl7-viewer .raw=${hs.raw}></jc-hl7-viewer>
                                    </div>
                                  `,
                                )
                              : html`<pre class="code">Stages: ${JSON.stringify(n.content, null, 2)}</pre>`}
                          `;
                        })()
                      : nothing}
                  </div>
                `,
              )}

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
            </section>
          `
        : nothing}
    `;
  }
}

if (!customElements.get("jc-messages-view")) {
  customElements.define("jc-messages-view", JcMessagesView);
}
