// SPDX-License-Identifier: MPL-2.0

import { consume } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import {
  appServicesContext,
  extractCrossFlowLinks,
  extractSavedPositions,
  topologicalDeployOrder,
  type AppServices,
  type ConnectionGrantRecord,
  type CrossFlowLink,
  type DicomConformanceRecord,
  type WorkspaceRecord,
} from "../../../packages/core/src/index.js";

export class JcWorkspacesView extends SignalWatcher(LitElement) {
  @consume({ context: appServicesContext, subscribe: true })
  accessor services!: AppServices;

  static properties = {
    grants: { state: true },
    conformance: { state: true },
    workspaces: { state: true },
    selectedWorkspaceId: { type: String, state: true },
    newWsName: { type: String, state: true },
    newWsShared: { type: Boolean, state: true },
    deployBusy: { type: Boolean, state: true },
    errorMsg: { state: true },
  };

  declare grants: ConnectionGrantRecord[];
  declare conformance: DicomConformanceRecord | null;
  declare workspaces: WorkspaceRecord[];
  declare selectedWorkspaceId: string;
  declare newWsName: string;
  declare newWsShared: boolean;
  declare deployBusy: boolean;
  declare errorMsg: string;

  static styles = css`
    :host { display: grid; gap: 16px; }
    .panel {
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      padding: 16px;
      display: grid;
      gap: 12px;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      align-items: flex-end;
      gap: 10px;
    }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
    .card {
      border: 1px solid var(--jc-border);
      border-radius: 6px;
      padding: 10px;
      background: var(--jc-surface-2);
      font-size: 13px;
    }
    .err {
      padding: 8px 12px;
      border: 1px solid var(--jc-err);
      border-radius: 6px;
      color: var(--jc-err);
    }
  `;

  constructor() {
    super();
    this.grants = [];
    this.conformance = null;
    this.workspaces = [];
    this.selectedWorkspaceId = "all";
    this.newWsName = "";
    this.newWsShared = false;
    this.deployBusy = false;
    this.errorMsg = "";
  }

  connectedCallback() {
    super.connectedCallback();
    void this.refresh();
  }

  private async refresh() {
    try {
      await this.services.flows.list();
      const [wsRes, gRes, conf] = await Promise.all([
        this.services.api.listWorkspaces().catch(() => ({ items: [] })),
        this.services.api.listGrants().catch(() => ({ items: [] })),
        this.services.api.getDicomConformance().catch(() => null),
      ]);
      this.workspaces = wsRes.items ?? [];
      if (!this.workspaces.some((w) => w.id === this.selectedWorkspaceId) && this.workspaces.length > 0) {
        this.selectedWorkspaceId = this.workspaces[0]!.id;
      }
      this.grants = gRes.items ?? [];
      this.conformance = conf;
      this.errorMsg = "";
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    }
  }

  private get currentWorkspace(): WorkspaceRecord | undefined {
    return this.workspaces.find((w) => w.id === this.selectedWorkspaceId);
  }

  private async onCreateWorkspace(e: SubmitEvent) {
    e.preventDefault();
    const name = this.newWsName.trim();
    if (!name) return;
    try {
      const created = await this.services.api.createWorkspace({
        name,
        shared: this.newWsShared,
        layout: { nodes: {}, groups: [], notes: [] },
      });
      this.newWsName = "";
      this.selectedWorkspaceId = created.id;
      this.services.toasts.push(`Created workspace "${created.name}".`, "ok");
      await this.refresh();
    } catch (err) {
      this.services.toasts.push(err instanceof Error ? err.message : "Create workspace failed", "err");
    }
  }

  private async onSaveLayout() {
    const ws = this.currentWorkspace;
    if (!ws || ws.id === "all") return;
    try {
      await this.services.api.updateWorkspace(ws.id, {
        name: ws.name,
        shared: ws.shared,
        layout: ws.layout ?? { nodes: {} },
      });
      this.services.toasts.push(`Saved workspace "${ws.name}".`, "ok");
      await this.refresh();
    } catch (err) {
      this.services.toasts.push(err instanceof Error ? err.message : "Save workspace failed", "err");
    }
  }

  private async onDeleteWorkspace() {
    const ws = this.currentWorkspace;
    if (!ws || ws.id === "all") return;
    try {
      await this.services.api.deleteWorkspace(ws.id);
      this.selectedWorkspaceId = "all";
      this.services.toasts.push(`Deleted workspace "${ws.name}".`, "ok");
      await this.refresh();
    } catch (err) {
      this.services.toasts.push(err instanceof Error ? err.message : "Delete workspace failed", "err");
    }
  }

  private async onDeployOrdered() {
    const flows = this.services?.flows.items.get() ?? [];
    if (flows.length === 0 || this.deployBusy) return;
    this.deployBusy = true;
    try {
      const links = extractCrossFlowLinks(flows);
      const order = topologicalDeployOrder(
        flows.map((f) => f.id),
        links.map((l) => ({ from: l.from, to: l.to })),
        "deploy",
      );
      for (const fid of order) {
        await this.services.api.deployFlow(fid);
      }
      this.services.toasts.push(`Deployed ${order.length} flows in target-first dependency order.`, "ok");
    } catch (err) {
      this.services.toasts.push(err instanceof Error ? err.message : "Ordered deploy failed", "err");
    } finally {
      this.deployBusy = false;
    }
  }

  private async onCreateLink(from: string, to: string) {
    try {
      const res = await this.services.api.createFlowLink({
        from,
        to,
        ensure_target_reader: true,
      });
      this.services.toasts.push(`Linked ${res.from_flow_id} -> ${res.to_flow_id} (${res.writer_node_id}).`, "ok");
      await this.services.flows.list();
    } catch (err) {
      this.services.toasts.push(err instanceof Error ? err.message : "Cross-flow link rejected", "err");
    }
  }

  private async onDeleteLink(link: CrossFlowLink) {
    try {
      await this.services.api.deleteFlowLink(link.id);
      this.services.toasts.push(`Removed cross-flow link ${link.id}.`, "ok");
      await this.services.flows.list();
    } catch (err) {
      this.services.toasts.push(err instanceof Error ? err.message : "Delete cross-flow link failed", "err");
    }
  }

  render() {
    const t = (k: Parameters<AppServices["i18n"]["t"]>[0]) => this.services?.i18n.t(k) ?? k;
    const flows = this.services?.flows.items.get() ?? [];
    const canWrite = Boolean(this.services?.session.can("flow:write"));
    const ws = this.currentWorkspace;
    const positions = extractSavedPositions((ws?.layout ?? {}) as Record<string, unknown>);

    return html`
      <div class="panel">
        <div class="row">
          <h2>${t("workspaces.title")}</h2>
          <jc-can permission="flow:deploy">
            <jc-button variant="secondary" ?loading=${this.deployBusy} @click=${() => void this.onDeployOrdered()}>
              ${t("workspaces.deployAll")}
            </jc-button>
          </jc-can>
        </div>

        ${this.errorMsg ? html`<div class="err">${this.errorMsg}</div>` : nothing}

        <div class="row">
          <jc-select
            label="Workspace"
            .value=${this.selectedWorkspaceId}
            .options=${this.workspaces.map((w) => ({
              value: w.id,
              label: `${w.name}${w.shared ? " (Shared)" : ""}`,
            }))}
            @jc-change=${(e: CustomEvent<{ value: string }>) => (this.selectedWorkspaceId = e.detail.value)}
          ></jc-select>
          ${ws && ws.id !== "all" && canWrite
            ? html`
                <jc-button size="sm" variant="secondary" @click=${() => void this.onSaveLayout()}>
                  ${t("workspaces.save")}
                </jc-button>
                <jc-button size="sm" variant="danger" @click=${() => void this.onDeleteWorkspace()}>
                  ${t("workspaces.delete")}
                </jc-button>
              `
            : nothing}
        </div>

        ${canWrite
          ? html`
              <form class="row" @submit=${this.onCreateWorkspace}>
                <jc-input
                  label=${t("workspaces.create")}
                  placeholder="Clinical Core"
                  .value=${this.newWsName}
                  required
                  @jc-input=${(e: CustomEvent<{ value: string }>) => (this.newWsName = e.detail.value)}
                ></jc-input>
                <jc-checkbox
                  variant="switch"
                  label="Shared"
                  .checked=${this.newWsShared}
                  @jc-change=${(e: CustomEvent<{ checked: boolean }>) => (this.newWsShared = e.detail.checked)}
                ></jc-checkbox>
                <jc-button type="submit" size="sm" variant="primary">${t("workspaces.create")}</jc-button>
              </form>
            `
          : nothing}

        <jc-workspace-canvas
          .flows=${flows}
          .positions=${positions}
          ?readonly=${!canWrite}
          @jc-workspace-flow-open=${(e: CustomEvent<{ flowId: string }>) =>
            void this.services.router.navigate(`/flows/${encodeURIComponent(e.detail.flowId)}`)}
          @jc-workspace-link-create=${(e: CustomEvent<{ from: string; to: string }>) =>
            void this.onCreateLink(e.detail.from, e.detail.to)}
          @jc-workspace-link-delete=${(e: CustomEvent<{ link: CrossFlowLink }>) =>
            void this.onDeleteLink(e.detail.link)}
          @jc-export-svg=${(e: CustomEvent<{ svg: string }>) => {
            void navigator.clipboard?.writeText(e.detail.svg).catch(() => undefined);
            this.services.toasts.push("Workspace SVG copied to clipboard.", "ok");
          }}
        ></jc-workspace-canvas>
      </div>

      <div class="panel">
        <h3>Connection Grants per Flow</h3>
        <div class="grid">
          ${flows.map(
            (fl) => html`
              <div class="card">
                <strong>${fl.name}</strong>
                <div>ID: ${fl.id}</div>
                <div>
                  Grants:
                  ${this.grants
                    .filter((g) => g.flow_id === fl.id)
                    .map((g) => `${g.profile_name} (${g.capabilities.join(",")})`)
                    .join("; ") || "none"}
                </div>
              </div>
            `,
          )}
        </div>
      </div>

      ${this.conformance
        ? html`
            <div class="panel">
              <h3>${this.conformance.product_name}</h3>
              <div>Implementation UID: ${this.conformance.implementation_class_uid}</div>
              <div>DIMSE: ${this.conformance.supported_dimse_operations.join(", ")}</div>
              <div>Charsets: ${this.conformance.supported_character_sets.join(", ")}</div>
            </div>
          `
        : nothing}
    `;
  }
}

if (!customElements.get("jc-workspaces-view")) {
  customElements.define("jc-workspaces-view", JcWorkspacesView);
}
