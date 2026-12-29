// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing, type TemplateResult } from "lit";
import {
  DEFAULT_DATA_TABLE_PAGE_SIZE,
  appServicesContext,
  formatTableTimestamp,
  loadDataTablePrefs,
  tokenizePayload,
  type AppServices,
  type AuditRecord,
  type DataTableColumn,
  type DataTableSortDir,
  type VerifyReport,
} from "../../../packages/core/src/index.js";

const AUDIT_STORAGE_KEY = "jc:designer:audit-table:v1";

type DetailViewMode = "structured" | "json";

interface AuditTableRow extends Record<string, unknown> {
  id: number;
  ts_ns: number;
  actor_name: string;
  action: string;
  target: string;
  outcome: string;
  ip: string;
  hash: string;
  full_hash: string;
}

const AUDIT_COLUMNS: readonly DataTableColumn<AuditTableRow>[] = [
  {
    id: "ts_ns",
    label: "Timestamp",
    defaultWidth: 175,
    sortable: true,
    render: (row) => formatTableTimestamp(row.ts_ns),
    title: (row) => (row.ts_ns > 0 ? new Date(Math.floor(row.ts_ns / 1_000_000)).toISOString() : "—"),
  },
  { id: "id", label: "ID", defaultWidth: 80, sortable: true },
  { id: "actor_name", label: "Actor", defaultWidth: 150, sortable: true },
  { id: "action", label: "Action", defaultWidth: 190, sortable: true },
  { id: "target", label: "Target", defaultWidth: 220, sortable: true },
  {
    id: "outcome",
    label: "Outcome",
    defaultWidth: 110,
    sortable: true,
    render: (row) =>
      html`<jc-badge tone=${row.outcome === "success" ? "ok" : row.outcome === "denied" ? "warn" : "err"}>${row.outcome}</jc-badge>`,
  },
  { id: "ip", label: "IP", defaultWidth: 130, sortable: true },
  {
    id: "hash",
    label: "SHA-256 Prefix",
    defaultWidth: 150,
    sortable: true,
    title: (row) => row.full_hash || row.hash,
  },
];

function parseDetailJSON(raw?: string): { ok: true; value: unknown; pretty: string } | { ok: false; raw: string } {
  const src = (raw ?? "").trim();
  if (!src) return { ok: true, value: {}, pretty: "{}" };
  try {
    const parsed = JSON.parse(src);
    return { ok: true, value: parsed, pretty: JSON.stringify(parsed, null, 2) };
  } catch {
    return { ok: false, raw: src };
  }
}

function formatDetailValue(val: unknown): string {
  if (val === null) return "null";
  if (val === undefined) return "—";
  if (typeof val === "string") return val || "—";
  if (typeof val === "number" || typeof val === "boolean") return String(val);
  try {
    return JSON.stringify(val, null, 2);
  } catch {
    return String(val);
  }
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return Boolean(val) && typeof val === "object" && !Array.isArray(val);
}

export class JcAuditView extends SignalWatcher(LitElement) {
  static properties = {
    records: { attribute: false },
    total: { type: Number, state: true },
    page: { type: Number, state: true },
    pageSize: { type: Number, state: true },
    sortKey: { type: String, state: true },
    sortDir: { type: String, state: true },
    actionFilter: { type: String, state: true },
    flowFilter: { type: String, state: true },
    searchQuery: { type: String, state: true },
    loading: { type: Boolean, state: true },
    verifyReport: { attribute: false },
    selectedRecord: { attribute: false },
    detailViewMode: { type: String, state: true },
  };

  declare records: AuditRecord[];
  declare total: number;
  declare page: number;
  declare pageSize: number;
  declare sortKey: string;
  declare sortDir: DataTableSortDir;
  declare actionFilter: string;
  declare flowFilter: string;
  declare searchQuery: string;
  declare loading: boolean;
  declare verifyReport: VerifyReport | null;
  declare selectedRecord: AuditRecord | null;
  declare detailViewMode: DetailViewMode;

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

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
      flex-shrink: 0;
    }
    h2,
    h3 {
      margin: 0;
    }
    .toolbar {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: flex-end;
      justify-content: space-between;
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
    .row-center {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }
    .verify-banner {
      flex-shrink: 0;
      padding: 10px 14px;
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-ok);
      background: var(--jc-surface);
      display: flex;
      align-items: center;
      gap: 10px;
    }
    .verify-banner[data-valid="false"] {
      border-color: var(--jc-err);
    }
    jc-data-table {
      flex: 1 1 55%;
      min-block-size: 200px;
    }
    .detail-panel {
      flex: 0 1 42%;
      max-block-size: 46vh;
      overflow: auto;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      display: flex;
      flex-direction: column;
      gap: 12px;
      padding: 14px 16px;
    }
    .detail-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 12px;
      padding-block-end: 10px;
      border-block-end: 1px solid var(--jc-border);
    }
    .detail-title {
      font-size: var(--jc-text-md, 15px);
      font-weight: 700;
    }
    .detail-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: 14px 18px;
      align-items: start;
    }
    .detail-card {
      display: grid;
      gap: 8px;
      min-inline-size: 0;
    }
    .detail-card-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .section-label {
      font-size: 12px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--jc-text-muted);
    }
    .kv-table {
      inline-size: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }
    .kv-table th,
    .kv-table td {
      padding: 5px 8px;
      border-block-end: 1px solid var(--jc-border);
      text-align: start;
      vertical-align: top;
    }
    .kv-table th {
      inline-size: 145px;
      color: var(--jc-text-muted);
      font-weight: 500;
      white-space: nowrap;
    }
    .kv-table td {
      word-break: break-word;
    }
    .kv-table tr:last-child th,
    .kv-table tr:last-child td {
      border-block-end: none;
    }
    .reason-val {
      font-weight: 600;
      color: var(--jc-text);
    }
    .mono {
      font-family: var(--jc-font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
      font-size: 12px;
      word-break: break-all;
      white-space: pre-wrap;
    }
    .seg {
      display: inline-flex;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      overflow: hidden;
    }
    .seg-btn {
      font: inherit;
      font-size: 12px;
      padding: 3px 10px;
      border: 0;
      background: var(--jc-surface);
      color: var(--jc-text-muted);
      cursor: pointer;
    }
    .seg-btn + .seg-btn {
      border-inline-start: 1px solid var(--jc-border);
    }
    .seg-btn.active {
      background: var(--jc-accent);
      color: var(--jc-accent-text, #fff);
      font-weight: 600;
    }
    pre.code {
      margin: 0;
      padding: 10px 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      background: var(--jc-surface-2);
      font-family: var(--jc-font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
      font-size: 12px;
      line-height: 1.45;
      overflow: auto;
      max-block-size: 280px;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .tok-key {
      color: var(--jc-tok-key);
    }
    .tok-keyword {
      color: var(--jc-tok-keyword);
    }
    .tok-string {
      color: var(--jc-tok-string);
    }
    .tok-number {
      color: var(--jc-tok-number);
    }
    .tok-punct {
      color: var(--jc-tok-punct);
    }
    .muted {
      font-size: 13px;
      color: var(--jc-text-muted);
    }
  `;

  constructor() {
    super();
    const prefs = loadDataTablePrefs(AUDIT_STORAGE_KEY, AUDIT_COLUMNS, "ts_ns", "desc", DEFAULT_DATA_TABLE_PAGE_SIZE);
    this.records = [];
    this.total = 0;
    this.page = 1;
    this.pageSize = prefs.pageSize;
    this.sortKey = prefs.sortKey;
    this.sortDir = prefs.sortDir;
    this.actionFilter = "";
    this.flowFilter = "";
    this.searchQuery = "";
    this.loading = false;
    this.verifyReport = null;
    this.selectedRecord = null;
    this.detailViewMode = "structured";
  }

  private get services(): AppServices | undefined {
    return this.svc.value;
  }

  connectedCallback() {
    super.connectedCallback();
    void this.loadAudit();
  }

  private async loadAudit() {
    const s = this.services;
    if (!s || !s.session.can("audit:read")) return;
    this.loading = true;
    try {
      const offset = Math.max(0, (this.page - 1) * this.pageSize);
      const res = await s.api.queryAudit({
        limit: this.pageSize,
        offset,
        sort_by: this.sortKey,
        sort_dir: this.sortDir,
        action: this.actionFilter.trim() || undefined,
        flow_id: this.flowFilter.trim() || undefined,
        q: this.searchQuery.trim() || undefined,
      });
      const items = res.items ?? [];
      this.records = items;
      this.total = typeof res.total === "number" ? res.total : items.length;
      if (this.selectedRecord) {
        this.selectedRecord = items.find((r) => r.id === this.selectedRecord?.id) ?? null;
      }
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Failed to query audit log", "err");
    } finally {
      this.loading = false;
    }
  }

  private async verifyChain() {
    const s = this.services;
    if (!s) return;
    try {
      const rep = await s.api.verifyAudit(1);
      this.verifyReport = rep;
      s.toasts.push(
        rep.valid
          ? `Audit chain verified (${rep.verified_events} events).`
          : `Audit chain error: ${rep.error}`,
        rep.valid ? "ok" : "err",
      );
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Verify failed", "err");
    }
  }

  private async exportAudit(format: "ndjson" | "csv") {
    const s = this.services;
    if (!s) return;
    try {
      const content = await s.api.exportAudit({
        format,
        action: this.actionFilter.trim() || undefined,
        flow_id: this.flowFilter.trim() || undefined,
        limit: 50000,
      });
      const blob = new Blob([content], {
        type: format === "csv" ? "text/csv;charset=utf-8" : "application/x-ndjson;charset=utf-8",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `joy-connect-audit.${format}`;
      a.click();
      URL.revokeObjectURL(url);
      s.toasts.push(`Exported audit log (${format.toUpperCase()}).`, "ok");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Audit export failed", "err");
    }
  }

  private async copyRecordJSON(rec: AuditRecord) {
    const s = this.services;
    const parsed = parseDetailJSON(rec.detail_json);
    const payload = {
      ...rec,
      detail: parsed.ok ? parsed.value : rec.detail_json,
    };
    const text = JSON.stringify(payload, null, 2);
    try {
      await navigator.clipboard?.writeText(text);
      s?.toasts.push(`Copied audit event #${rec.id} JSON.`, "ok");
    } catch {
      s?.toasts.push("Clipboard copy failed.", "err");
    }
  }

  private renderHighlightedJSON(text: string): TemplateResult {
    const tokens = tokenizePayload(text, "json", []);
    return html`<pre class="code"><code>${tokens.map((t) =>
      t.kind === "plain" ? t.text : html`<span class="tok-${t.kind}">${t.text}</span>`,
    )}</code></pre>`;
  }

  private renderDetailPanel(rec: AuditRecord) {
    const s = this.services;
    const outcomeTone = rec.outcome === "success" ? "ok" : rec.outcome === "denied" ? "warn" : "err";
    const isoUtc = rec.ts_ns > 0 ? new Date(Math.floor(rec.ts_ns / 1_000_000)).toISOString() : "—";
    const target = `${rec.target_type}${rec.target_id ? `:${rec.target_id}` : ""}`;
    const parsed = parseDetailJSON(rec.detail_json);
    const objEntries = parsed.ok && isPlainObject(parsed.value) ? Object.entries(parsed.value) : null;
    const showStructured = this.detailViewMode === "structured" && objEntries !== null;

    return html`
      <section class="detail-panel" aria-label=${`Audit Event #${rec.id} details`}>
        <div class="detail-head">
          <div class="row-center">
            <h2 class="detail-title">Audit Event #${rec.id}</h2>
            <jc-badge tone=${outcomeTone}>${rec.outcome}</jc-badge>
            <jc-badge tone="info">${rec.action}</jc-badge>
          </div>
          <div class="row-center">
            ${rec.flow_id
              ? html`<jc-button
                  size="sm"
                  variant="ghost"
                  @click=${() => void s?.router.navigate(`/flows/${encodeURIComponent(rec.flow_id!)}`)}
                >
                  Open Flow
                </jc-button>`
              : nothing}
            <jc-button size="sm" @click=${() => void this.copyRecordJSON(rec)}>
              Copy JSON
            </jc-button>
            <jc-button
              size="sm"
              variant="ghost"
              aria-label="Close audit event details"
              @click=${() => {
                this.selectedRecord = null;
              }}
            >
              Close
            </jc-button>
          </div>
        </div>

        <div class="detail-grid">
          <div class="detail-card">
            <span class="section-label">Event Metadata</span>
            <table class="kv-table">
              <tbody>
                <tr>
                  <th scope="row">Timestamp (Local)</th>
                  <td>${formatTableTimestamp(rec.ts_ns)}</td>
                </tr>
                <tr>
                  <th scope="row">Timestamp (UTC)</th>
                  <td class="mono">${isoUtc}</td>
                </tr>
                <tr>
                  <th scope="row">Actor</th>
                  <td>${rec.actor_name} <span class="muted">(${rec.actor_type})</span></td>
                </tr>
                <tr>
                  <th scope="row">Actor ID</th>
                  <td class="mono">${rec.actor_id || "—"}</td>
                </tr>
                <tr>
                  <th scope="row">Action</th>
                  <td class="mono">${rec.action}</td>
                </tr>
                <tr>
                  <th scope="row">Outcome</th>
                  <td><jc-badge tone=${outcomeTone}>${rec.outcome}</jc-badge></td>
                </tr>
                <tr>
                  <th scope="row">Target</th>
                  <td class="mono">${target || "—"}</td>
                </tr>
                <tr>
                  <th scope="row">Flow ID</th>
                  <td class="mono">${rec.flow_id || "—"}</td>
                </tr>
                <tr>
                  <th scope="row">IP Address</th>
                  <td class="mono">${rec.ip || "—"}</td>
                </tr>
                <tr>
                  <th scope="row">Client</th>
                  <td>${rec.user_agent_class || "—"}</td>
                </tr>
                <tr>
                  <th scope="row">Request ID</th>
                  <td class="mono">${rec.request_id || "—"}</td>
                </tr>
                <tr>
                  <th scope="row">Reason</th>
                  <td class=${rec.reason ? "reason-val" : "muted"}>${rec.reason || "—"}</td>
                </tr>
                <tr>
                  <th scope="row">SHA-256 Hash</th>
                  <td class="mono">${rec.hash || "—"}</td>
                </tr>
                <tr>
                  <th scope="row">Previous Hash</th>
                  <td class="mono">${rec.prev_hash || "—"}</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="detail-card">
            <div class="detail-card-head">
              <span class="section-label">Event Details</span>
              <div class="seg" role="group" aria-label="Detail view mode">
                <button
                  type="button"
                  class=${this.detailViewMode === "structured" ? "seg-btn active" : "seg-btn"}
                  @click=${() => {
                    this.detailViewMode = "structured";
                  }}
                >
                  Structured
                </button>
                <button
                  type="button"
                  class=${this.detailViewMode === "json" ? "seg-btn active" : "seg-btn"}
                  @click=${() => {
                    this.detailViewMode = "json";
                  }}
                >
                  Raw JSON
                </button>
              </div>
            </div>

            ${showStructured
              ? objEntries.length === 0
                ? html`<div class="muted">No additional event details recorded.</div>`
                : html`
                    <table class="kv-table">
                      <tbody>
                        ${objEntries.map(
                          ([k, v]) => html`
                            <tr>
                              <th scope="row" class="mono">${k}</th>
                              <td class="mono">${formatDetailValue(v)}</td>
                            </tr>
                          `,
                        )}
                      </tbody>
                    </table>
                  `
              : this.renderHighlightedJSON(parsed.ok ? parsed.pretty : parsed.raw)}
          </div>
        </div>
      </section>
    `;
  }

  render() {
    const s = this.services;
    const rows: AuditTableRow[] = this.records.map((r) => ({
      id: r.id,
      ts_ns: r.ts_ns,
      actor_name: r.actor_name,
      action: r.action,
      target: `${r.target_type}${r.target_id ? `:${r.target_id}` : ""}`,
      outcome: r.outcome,
      ip: r.ip || "—",
      hash: (r.hash ?? "").slice(0, 14),
      full_hash: r.hash ?? "",
    }));

    return html`
      <h1>${s?.i18n.t("nav.audit") ?? "Audit Log"}</h1>

      <div class="toolbar">
        <search>
          <form
            class="row"
            @submit=${(e: SubmitEvent) => {
              e.preventDefault();
              this.page = 1;
              void this.loadAudit();
            }}
          >
            <jc-input
              label="Action"
              placeholder="e.g. flow.create"
              .value=${this.actionFilter}
              @jc-input=${(e: CustomEvent<{ value: string }>) => (this.actionFilter = e.detail.value)}
            ></jc-input>
            <jc-input
              label="Flow ID"
              .value=${this.flowFilter}
              @jc-input=${(e: CustomEvent<{ value: string }>) => (this.flowFilter = e.detail.value)}
            ></jc-input>
            <jc-input
              type="search"
              label="Search"
              placeholder="Actor, target, IP..."
              .value=${this.searchQuery}
              @jc-input=${(e: CustomEvent<{ value: string }>) => (this.searchQuery = e.detail.value)}
            ></jc-input>
            <jc-button type="submit" variant="secondary">Filter</jc-button>
          </form>
        </search>

        <div class="row">
          <jc-can permission="audit:read">
            <jc-button variant="primary" @click=${this.verifyChain}>
              <jc-icon name="shield" .size=${14}></jc-icon>
              <span>${s?.i18n.t("audit.verify") ?? "Verify Hash Chain"}</span>
            </jc-button>
          </jc-can>
          <jc-can permission="audit:export">
            <jc-button @click=${() => void this.exportAudit("ndjson")}>
              ${s?.i18n.t("audit.export.ndjson") ?? "Export NDJSON"}
            </jc-button>
            <jc-button @click=${() => void this.exportAudit("csv")}>
              ${s?.i18n.t("audit.export.csv") ?? "Export CSV"}
            </jc-button>
          </jc-can>
        </div>
      </div>

      ${this.verifyReport
        ? html`<div
            class="verify-banner"
            data-valid=${this.verifyReport.valid ? "true" : "false"}
            role="status"
          >
            <jc-badge tone=${this.verifyReport.valid ? "ok" : "err"}>
              ${this.verifyReport.valid ? "Hash Chain Valid" : "Hash Chain Tampered"}
            </jc-badge>
            <span>
              Verified ${this.verifyReport.verified_events} events (last ID: ${this.verifyReport.last_id})
            </span>
          </div>`
        : nothing}

      <jc-data-table
        caption="Tamper-Evident Audit Events"
        storageKey=${AUDIT_STORAGE_KEY}
        defaultSortKey="ts_ns"
        defaultSortDir="desc"
        rowKey="id"
        selectedRowKey=${this.selectedRecord ? String(this.selectedRecord.id) : ""}
        .columns=${AUDIT_COLUMNS as DataTableColumn<Record<string, unknown>>[]}
        .rows=${rows}
        .total=${this.total}
        .page=${this.page}
        .pageSize=${this.pageSize}
        .sortKey=${this.sortKey}
        .sortDir=${this.sortDir}
        .loading=${this.loading}
        emptyText="No audit events match the filter."
        @jc-row-activate=${(e: CustomEvent<{ row: AuditTableRow }>) => {
          const hit = this.records.find((r) => r.id === e.detail.row.id) ?? null;
          this.selectedRecord = hit;
        }}
        @jc-sort-change=${(e: CustomEvent<{ sortKey: string; sortDir: DataTableSortDir }>) => {
          this.sortKey = e.detail.sortKey;
          this.sortDir = e.detail.sortDir;
          this.page = 1;
          void this.loadAudit();
        }}
        @jc-page-change=${(e: CustomEvent<{ page: number; pageSize: number }>) => {
          this.page = e.detail.page;
          this.pageSize = e.detail.pageSize;
          void this.loadAudit();
        }}
      ></jc-data-table>

      ${this.selectedRecord ? this.renderDetailPanel(this.selectedRecord) : nothing}
    `;
  }
}

if (!customElements.get("jc-audit-view")) {
  customElements.define("jc-audit-view", JcAuditView);
}
