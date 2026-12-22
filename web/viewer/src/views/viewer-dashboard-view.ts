// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import {
  appServicesContext,
  type AlertEventRecord,
  type AppServices,
  type SystemHealthResponse,
  type SystemInfoResponse,
} from "../../../packages/core/src/index.js";

export class JcViewerDashboardView extends SignalWatcher(LitElement) {
  static properties = {
    info: { attribute: false },
    health: { attribute: false },
    openAlerts: { attribute: false },
    loading: { type: Boolean, state: true },
  };

  declare info: SystemInfoResponse | null;
  declare health: SystemHealthResponse | null;
  declare openAlerts: AlertEventRecord[];
  declare loading: boolean;

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

  static styles = css`
    :host {
      display: grid;
      gap: var(--jc-space-4, 16px);
    }
    .cards {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px;
    }
    .card {
      display: grid;
      gap: 8px;
      padding: var(--jc-space-4, 16px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
    }
    .card h2 {
      margin: 0;
      font-size: var(--jc-text-md, 14px);
      color: var(--jc-text-muted);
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
  `;

  constructor() {
    super();
    this.info = null;
    this.health = null;
    this.openAlerts = [];
    this.loading = false;
  }

  private get services(): AppServices | undefined {
    return this.svc.value;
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
      const [infoRes, healthRes, alertsRes] = await Promise.all([
        s.session.can("system:read") ? s.api.getSystemInfo() : Promise.resolve(null),
        s.session.can("system:read") ? s.api.getSystemHealth() : Promise.resolve(null),
        s.api.listAlertEvents("open").catch(() => ({ items: [] })),
      ]);
      this.info = infoRes;
      this.health = healthRes;
      this.openAlerts = alertsRes.items ?? [];
      if (s.flows.items.get().length === 0) {
        await s.flows.list();
      }
    } catch {
      // Permission-scoped accounts may omit system:read.
    } finally {
      this.loading = false;
    }
  }

  render() {
    const s = this.services;
    const flows = s?.flows.items.get() ?? [];
    const enabledCount = flows.filter((f) => f.enabled).length;
    const flowSpark = flows.length > 0 ? flows.map((f) => (f.enabled ? f.revision + 2 : 1)) : [1, 1];
    const alertSpark = this.openAlerts.length > 0 ? this.openAlerts.map((a) => Number(a.value) || 1) : [0, 0];

    return html`
      <h1>${s?.i18n.t("nav.dashboard") ?? "Dashboard"}</h1>
      ${this.loading
        ? html`<jc-skeleton .lines=${4}></jc-skeleton>`
        : html`
            <div class="cards">
              <div class="card">
                <h2>Visible Flows</h2>
                <div class="metric">${flows.length}</div>
                <span>${enabledCount} enabled</span>
                <jc-sparkline label="Flow Activity" tone="ok" .values=${flowSpark}></jc-sparkline>
              </div>
              <div class="card">
                <h2>Control Plane SQLite</h2>
                <jc-led
                  state=${this.health?.sqlite === "ok" ? "running" : this.health ? "error" : "undeployed"}
                  label=${this.health?.sqlite ?? "unknown"}
                ></jc-led>
                <span>Status: ${this.health?.status ?? "restricted"}</span>
              </div>
              <div class="card">
                <h2>Audit Store</h2>
                <jc-led
                  state=${this.health?.audit === "ok" ? "running" : this.health ? "error" : "undeployed"}
                  label=${this.health?.audit ?? "unknown"}
                ></jc-led>
                ${this.info
                  ? html`<span>${s?.i18n.t("greeting.node", { node: this.info.server_id || this.info.component })}</span>`
                  : nothing}
              </div>
              <div class="card">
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
              </div>
            </div>
          `}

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
