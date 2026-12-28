// SPDX-License-Identifier: MPL-2.0

import { consume } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import {
  appServicesContext,
  extractSavedPositions,
  filterFlowsForWorkspace,
  type AppServices,
  type WorkspaceRecord,
} from "../../../packages/core/src/index.js";

export class JcViewerWorkspacesView extends SignalWatcher(LitElement) {
  @consume({ context: appServicesContext, subscribe: true })
  accessor services!: AppServices;

  static properties = {
    workspaces: { attribute: false },
    selectedWorkspaceId: { type: String, state: true },
    errorMsg: { type: String, state: true },
  };

  declare workspaces: WorkspaceRecord[];
  declare selectedWorkspaceId: string;
  declare errorMsg: string;

  static styles = css`
    :host { display: grid; gap: var(--jc-space-4, 16px); }
    h1 { margin: 0; }
    .panel {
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
    .err {
      padding: 8px 12px;
      border: 1px solid var(--jc-err);
      border-radius: 6px;
      color: var(--jc-err);
    }
  `;

  constructor() {
    super();
    this.workspaces = [];
    this.selectedWorkspaceId = "all";
    this.errorMsg = "";
  }

  private loaded = false;

  connectedCallback() {
    super.connectedCallback();
    if (this.services?.session.isAuthenticated.get()) {
      this.loaded = true;
      void this.refresh();
    }
  }

  protected override updated() {
    if (!this.loaded && this.services?.session.isAuthenticated.get()) {
      this.loaded = true;
      void this.refresh();
    }
  }

  private async refresh() {
    const s = this.services;
    if (!s || !s.session.isAuthenticated.get()) return;
    try {
      await s.flows.list();
      const wsRes = await s.api.listWorkspaces().catch(() => ({ items: [] }));
      this.workspaces = wsRes.items ?? [];
      if (!this.workspaces.some((w) => w.id === this.selectedWorkspaceId) && this.workspaces.length > 0) {
        this.selectedWorkspaceId = this.workspaces[0]!.id;
      }
      this.errorMsg = "";
    } catch (err) {
      this.loaded = false;
      this.errorMsg = err instanceof Error ? err.message : String(err);
    }
  }

  render() {
    const s = this.services;
    const flows = s?.flows.items.get() ?? [];
    const selected = this.workspaces.find((w) => w.id === this.selectedWorkspaceId);
    const visibleFlows = filterFlowsForWorkspace(flows, selected ?? null);
    const positions = extractSavedPositions((selected?.layout ?? {}) as Record<string, unknown>);

    return html`
      <h1>${s?.i18n.t("workspaces.title") ?? "Workspace Topology"}</h1>
      <div class="panel">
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
          <jc-button size="sm" variant="ghost" @click=${() => void this.refresh()}>Refresh</jc-button>
        </div>

        <jc-workspace-canvas
          .workspaceId=${this.selectedWorkspaceId}
          .flows=${visibleFlows}
          .positions=${positions}
          .readonly=${true}
          @jc-workspace-flow-open=${(e: CustomEvent<{ flowId: string }>) =>
            void s?.router.navigate(`/flows/${encodeURIComponent(e.detail.flowId)}`)}
          @jc-export-svg=${(e: CustomEvent<{ svg: string }>) => {
            void navigator.clipboard?.writeText(e.detail.svg).catch(() => undefined);
            s?.toasts.push("Workspace SVG copied to clipboard.", "ok");
          }}
        ></jc-workspace-canvas>
      </div>
    `;
  }
}

if (!customElements.get("jc-viewer-workspaces-view")) {
  customElements.define("jc-viewer-workspaces-view", JcViewerWorkspacesView);
}
