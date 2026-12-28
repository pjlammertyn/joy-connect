// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import {
  appServicesContext,
  type AppServices,
  type AuditRecord,
  type VerifyReport,
} from "../../../packages/core/src/index.js";

export class JcAuditView extends SignalWatcher(LitElement) {
  static properties = {
    records: { attribute: false },
    actionFilter: { type: String, state: true },
    flowFilter: { type: String, state: true },
    limitStr: { type: String, state: true },
    loading: { type: Boolean, state: true },
    verifyReport: { attribute: false },
  };

  declare records: AuditRecord[];
  declare actionFilter: string;
  declare flowFilter: string;
  declare limitStr: string;
  declare loading: boolean;
  declare verifyReport: VerifyReport | null;

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

  static styles = css`
    :host {
      display: grid;
      gap: var(--jc-space-4, 16px);
    }
    h1 {
      margin: 0;
    }
    .toolbar {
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
    .verify-banner {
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
  `;

  constructor() {
    super();
    this.records = [];
    this.actionFilter = "";
    this.flowFilter = "";
    this.limitStr = "100";
    this.loading = false;
    this.verifyReport = null;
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
      const limit = Number(this.limitStr) || 100;
      const res = await s.api.queryAudit({
        limit,
        action: this.actionFilter.trim() || undefined,
        flow_id: this.flowFilter.trim() || undefined,
      });
      this.records = res.items ?? [];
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
        limit: Number(this.limitStr) || 100,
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

  render() {
    const s = this.services;
    return html`
      <h1>${s?.i18n.t("nav.audit") ?? "Audit Log"}</h1>

      <div class="toolbar">
        <search>
          <form
            class="row"
            @submit=${(e: SubmitEvent) => {
              e.preventDefault();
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
              label="Limit"
              inputmode="numeric"
              .value=${this.limitStr}
              @jc-input=${(e: CustomEvent<{ value: string }>) => (this.limitStr = e.detail.value)}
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

      ${this.loading
        ? html`<jc-skeleton .lines=${6}></jc-skeleton>`
        : html`<jc-table
            caption="Tamper-Evident Audit Events"
            .columns=${[
              { key: "id", header: "ID" },
              { key: "actor_name", header: "Actor" },
              { key: "action", header: "Action" },
              { key: "target", header: "Target" },
              {
                key: "outcome",
                header: "Outcome",
                render: (row: Record<string, unknown>) =>
                  html`<jc-badge tone=${row.outcome === "success" ? "ok" : "warn"}>${row.outcome}</jc-badge>`,
              },
              { key: "hash", header: "SHA-256 Prefix" },
            ]}
            .rows=${this.records.map((r) => ({
              id: r.id,
              actor_name: r.actor_name,
              action: r.action,
              target: `${r.target_type}${r.target_id ? `:${r.target_id}` : ""}`,
              outcome: r.outcome,
              hash: (r.hash ?? "").slice(0, 14),
            }))}
            emptyText="No audit events match the filter."
          ></jc-table>`}
    `;
  }
}

if (!customElements.get("jc-audit-view")) {
  customElements.define("jc-audit-view", JcAuditView);
}
