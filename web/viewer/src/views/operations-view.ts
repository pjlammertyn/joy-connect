// SPDX-License-Identifier: MPL-2.0

import { consume } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html } from "lit";
import {
  appServicesContext,
  type AlertEventRecord,
  type AlertRuleRecord,
  type AppServices,
  type StorageFileRecord,
} from "../../../packages/core/src/index.js";

export function formatBytes(bytes: number): string {
  const n = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

export class JcOperationsView extends SignalWatcher(LitElement) {
  @consume({ context: appServicesContext, subscribe: true })
  accessor services!: AppServices;

  static properties = {
    files: { attribute: false },
    rules: { attribute: false },
    events: { attribute: false },
    loading: { type: Boolean, state: true },
  };

  declare files: StorageFileRecord[];
  declare rules: AlertRuleRecord[];
  declare events: AlertEventRecord[];
  declare loading: boolean;

  static styles = css`
    :host { display: grid; gap: var(--jc-space-4, 16px); }
    h1 { margin: 0; }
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
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }
  `;

  constructor() {
    super();
    this.files = [];
    this.rules = [];
    this.events = [];
    this.loading = false;
  }

  connectedCallback() {
    super.connectedCallback();
    void this.refresh();
  }

  private async refresh() {
    const s = this.services;
    if (!s || !s.session.isAuthenticated.get()) return;
    this.loading = true;
    try {
      const [fRes, rRes, eRes] = await Promise.all([
        s.api.listStorageFiles().catch(() => ({ items: [] })),
        s.api.listAlertRules().catch(() => ({ items: [] })),
        s.api.listAlertEvents().catch(() => ({ items: [] })),
      ]);
      this.files = fRes.items ?? [];
      this.rules = rRes.items ?? [];
      this.events = eRes.items ?? [];
    } finally {
      this.loading = false;
    }
  }

  render() {
    const s = this.services;
    return html`
      <div class="row">
        <h1>${s?.i18n.t("operations.title") ?? "Operations & Storage"} (Read-Only)</h1>
        <jc-button size="sm" variant="secondary" ?loading=${this.loading} @click=${() => void this.refresh()}>
          Refresh
        </jc-button>
      </div>

      <section>
        <h2>Alert Events (${this.events.length})</h2>
        <jc-table
          caption="Recent Alert Events"
          .columns=${[
            { key: "rule_name", header: "Rule" },
            {
              key: "severity",
              header: "Severity",
              render: (row: Record<string, unknown>) =>
                html`<jc-badge tone=${row.severity === "critical" ? "err" : "warn"}>${String(row.severity)}</jc-badge>`,
            },
            { key: "status", header: "Status" },
            { key: "value", header: "Value" },
            { key: "message", header: "Message" },
          ]}
          .rows=${this.events.map((e) => ({
            rule_name: e.rule_name,
            severity: e.severity,
            status: e.status,
            value: e.value,
            message: e.message,
          }))}
          emptyText="No alert events recorded."
        ></jc-table>
      </section>

      <section>
        <h2>Configured Alert Rules (${this.rules.length})</h2>
        <jc-table
          caption="Alert Rules"
          .columns=${[
            { key: "name", header: "Name" },
            { key: "condition_type", header: "Condition" },
            { key: "threshold", header: "Threshold" },
            { key: "severity", header: "Severity" },
            { key: "enabled", header: "Enabled" },
          ]}
          .rows=${this.rules.map((r) => ({
            name: r.name,
            condition_type: r.condition_type,
            threshold: r.threshold,
            severity: r.severity,
            enabled: r.enabled ? "yes" : "no",
          }))}
          emptyText="No alert rules visible."
        ></jc-table>
      </section>

      <section>
        <h2>Parquet Archive Files (${this.files.length})</h2>
        <jc-table
          caption="Parquet Archive Segments"
          .columns=${[
            { key: "flow_id", header: "Flow" },
            { key: "path", header: "Path" },
            {
              key: "rows",
              header: "Rows",
              render: (row: Record<string, unknown>) => Number(row.rows ?? 0).toLocaleString(),
            },
            {
              key: "size_bytes",
              header: "Bytes",
              render: (row: Record<string, unknown>) => {
                const bytes = Number(row.size_bytes ?? 0);
                return html`<span title=${`${bytes.toLocaleString()} bytes`}>${formatBytes(bytes)}</span>`;
              },
            },
          ]}
          .rows=${this.files.map((f) => ({
            flow_id: f.flow_id,
            path: f.path,
            rows: f.rows ?? 0,
            size_bytes: f.size_bytes ?? 0,
          }))}
          emptyText="No Parquet archive files visible."
        ></jc-table>
      </section>
    `;
  }
}

if (!customElements.get("jc-operations-view")) {
  customElements.define("jc-operations-view", JcOperationsView);
}
