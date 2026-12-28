// SPDX-License-Identifier: MPL-2.0

import { consume } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import {
  appServicesContext,
  extractSavedPositions,
  extractWorkspaceFlowIds,
  filterFlowsForWorkspace,
  mergeNodePosition,
  type AppServices,
  type CrossFlowLink,
  type Flow,
  type NodePosition,
  type WorkspaceRecord,
} from "../../../packages/core/src/index.js";

export class JcWorkspacesView extends SignalWatcher(LitElement) {
  @consume({ context: appServicesContext, subscribe: true })
  accessor services!: AppServices;

  static properties = {
    workspaces: { state: true },
    selectedWorkspaceId: { type: String, state: true },
    draftLayouts: { attribute: false },
    dirtyWorkspaceIds: { attribute: false },
    pendingDeleteLink: { attribute: false },
    confirmDeleteWorkspace: { type: Boolean, state: true },
    createWorkspaceOpen: { type: Boolean, state: true },
    newWsName: { type: String, state: true },
    newWsShared: { type: Boolean, state: true },
    errorMsg: { state: true },
  };

  declare workspaces: WorkspaceRecord[];
  declare selectedWorkspaceId: string;
  declare draftLayouts: Record<string, Record<string, unknown>>;
  declare dirtyWorkspaceIds: Record<string, boolean>;
  declare pendingDeleteLink: CrossFlowLink | null;
  declare confirmDeleteWorkspace: boolean;
  declare createWorkspaceOpen: boolean;
  declare newWsName: string;
  declare newWsShared: boolean;
  declare errorMsg: string;

  static styles = css`
    :host { display: grid; gap: var(--jc-space-4, 16px); }
    h1 { margin: 0; }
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
    .membership-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 6px;
      padding: 8px 10px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
    }
    .membership-label {
      font-size: var(--jc-text-xs, 12px);
      font-weight: 600;
      color: var(--jc-text-muted);
      margin-inline-end: 4px;
    }
    .flow-chip {
      padding: 4px 10px;
      border: 1px solid var(--jc-border);
      border-radius: 999px;
      background: var(--jc-surface);
      color: var(--jc-text);
      font: inherit;
      font-size: var(--jc-text-xs, 12px);
      cursor: pointer;
    }
    .flow-chip:hover {
      border-color: var(--jc-accent);
    }
    .flow-chip[aria-pressed="true"] {
      background: var(--jc-accent);
      border-color: var(--jc-accent);
      color: #fff;
    }
    .err {
      padding: 8px 12px;
      border: 1px solid var(--jc-err);
      border-radius: 6px;
      color: var(--jc-err);
    }
    .dialog-actions {
      display: flex;
      justify-content: flex-end;
      gap: 8px;
    }
    .dialog-form {
      display: grid;
      gap: 12px;
    }
  `;

  constructor() {
    super();
    this.workspaces = [];
    this.selectedWorkspaceId = "all";
    this.draftLayouts = {};
    this.dirtyWorkspaceIds = {};
    this.pendingDeleteLink = null;
    this.confirmDeleteWorkspace = false;
    this.createWorkspaceOpen = false;
    this.newWsName = "";
    this.newWsShared = false;
    this.errorMsg = "";
  }

  connectedCallback() {
    super.connectedCallback();
    void this.refresh();
  }

  private async refresh() {
    try {
      await this.services.flows.list();
      const wsRes = await this.services.api.listWorkspaces().catch(() => ({ items: [] }));
      this.workspaces = wsRes.items ?? [];
      if (!this.workspaces.some((w) => w.id === this.selectedWorkspaceId) && this.workspaces.length > 0) {
        this.selectedWorkspaceId = this.workspaces[0]!.id;
      }
      this.errorMsg = "";
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    }
  }

  private get currentWorkspace(): WorkspaceRecord | undefined {
    return this.workspaces.find((w) => w.id === this.selectedWorkspaceId);
  }

  private getLayoutForWorkspace(ws?: WorkspaceRecord): Record<string, unknown> {
    if (!ws) return {};
    const draft = this.draftLayouts[ws.id];
    if (draft) return draft;
    return ws.layout && typeof ws.layout === "object"
      ? (ws.layout as Record<string, unknown>)
      : {};
  }

  private setWorkspaceDraft(wsId: string, nextLayout: Record<string, unknown>) {
    this.draftLayouts = { ...this.draftLayouts, [wsId]: nextLayout };
    this.dirtyWorkspaceIds = { ...this.dirtyWorkspaceIds, [wsId]: true };
  }

  private clearWorkspaceDraft(wsId: string) {
    const nextDrafts = { ...this.draftLayouts };
    delete nextDrafts[wsId];
    const nextDirty = { ...this.dirtyWorkspaceIds };
    delete nextDirty[wsId];
    this.draftLayouts = nextDrafts;
    this.dirtyWorkspaceIds = nextDirty;
  }

  private onFlowMove(flowId: string, x: number, y: number) {
    const ws = this.currentWorkspace;
    if (!ws) return;
    const nextLayout = mergeNodePosition(this.getLayoutForWorkspace(ws), flowId, { x, y });
    this.setWorkspaceDraft(ws.id, nextLayout);
  }

  private onAutoLayout(positions: Record<string, NodePosition>) {
    const ws = this.currentWorkspace;
    if (!ws) return;
    let nextLayout = this.getLayoutForWorkspace(ws);
    for (const [fid, pos] of Object.entries(positions)) {
      nextLayout = mergeNodePosition(nextLayout, fid, pos);
    }
    this.setWorkspaceDraft(ws.id, nextLayout);
  }

  private toggleFlowInWorkspace(flowId: string, allFlows: Flow[]) {
    const ws = this.currentWorkspace;
    if (!ws || ws.id === "all") return;
    const layout = this.getLayoutForWorkspace(ws);
    const current = extractWorkspaceFlowIds(layout) ?? allFlows.map((f) => f.id);
    const set = new Set(current);
    if (set.has(flowId)) {
      set.delete(flowId);
    } else {
      set.add(flowId);
    }
    this.setWorkspaceDraft(ws.id, { ...layout, flow_ids: Array.from(set) });
  }

  private setWorkspaceFlowSelection(ids: string[]) {
    const ws = this.currentWorkspace;
    if (!ws || ws.id === "all") return;
    const layout = this.getLayoutForWorkspace(ws);
    this.setWorkspaceDraft(ws.id, { ...layout, flow_ids: ids });
  }

  private async onCreateWorkspace(e: SubmitEvent) {
    e.preventDefault();
    const name = this.newWsName.trim();
    if (!name) return;
    try {
      const created = await this.services.api.createWorkspace({
        name,
        shared: this.newWsShared,
        layout: { nodes: {}, flow_ids: [], groups: [], notes: [] },
      });
      this.newWsName = "";
      this.newWsShared = false;
      this.createWorkspaceOpen = false;
      this.selectedWorkspaceId = created.id;
      this.services.toasts.push(`Created workspace "${created.name}".`, "ok");
      await this.refresh();
    } catch (err) {
      this.services.toasts.push(err instanceof Error ? err.message : "Create workspace failed", "err");
    }
  }

  private async onSaveLayout() {
    const ws = this.currentWorkspace;
    if (!ws) return;
    const layout = this.getLayoutForWorkspace(ws);
    try {
      await this.services.api.updateWorkspace(ws.id, {
        name: ws.name,
        shared: ws.shared,
        layout,
      });
      this.clearWorkspaceDraft(ws.id);
      this.services.toasts.push(`Saved workspace "${ws.name}".`, "ok");
      await this.refresh();
    } catch (err) {
      this.services.toasts.push(err instanceof Error ? err.message : "Save workspace failed", "err");
    }
  }

  private async onDeleteWorkspaceConfirmed() {
    const ws = this.currentWorkspace;
    this.confirmDeleteWorkspace = false;
    if (!ws || ws.id === "all") return;
    try {
      await this.services.api.deleteWorkspace(ws.id);
      this.clearWorkspaceDraft(ws.id);
      this.selectedWorkspaceId = "all";
      this.services.toasts.push(`Deleted workspace "${ws.name}".`, "ok");
      await this.refresh();
    } catch (err) {
      this.services.toasts.push(err instanceof Error ? err.message : "Delete workspace failed", "err");
    }
  }

  private async onCreateLink(from: string, to: string) {
    try {
      const res = await this.services.api.createFlowLink({
        from,
        to,
        ensure_target_reader: false,
      });
      this.services.toasts.push(`Linked ${res.from_flow_id} -> ${res.to_flow_id} (${res.writer_node_id}).`, "ok");
      await this.services.flows.list();
    } catch (err) {
      this.services.toasts.push(err instanceof Error ? err.message : "Cross-flow link rejected", "err");
    }
  }

  private async onDeleteLinkConfirmed() {
    const link = this.pendingDeleteLink;
    this.pendingDeleteLink = null;
    if (!link) return;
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
    const allFlows = this.services?.flows.items.get() ?? [];
    const canWrite = Boolean(this.services?.session.can("flow:write"));
    const ws = this.currentWorkspace;
    const activeLayout = this.getLayoutForWorkspace(ws);
    const visibleFlows = filterFlowsForWorkspace(allFlows, ws ? { id: ws.id, layout: activeLayout } : null);
    const positions = extractSavedPositions(activeLayout);
    const isCustomWs = Boolean(ws && ws.id !== "all");
    const isDirty = Boolean(ws && this.dirtyWorkspaceIds[ws.id]);
    const includedIds = new Set(extractWorkspaceFlowIds(activeLayout) ?? allFlows.map((f) => f.id));

    return html`
      <h1>${t("workspaces.title")}</h1>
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
          ${ws && canWrite
            ? html`
                <jc-button
                  size="sm"
                  variant=${isDirty ? "primary" : "secondary"}
                  ?disabled=${!isDirty}
                  @click=${() => void this.onSaveLayout()}
                >
                  ${t("workspaces.save")}${isDirty ? " *" : ""}
                </jc-button>
                ${isDirty
                  ? html`
                      <jc-button
                        size="sm"
                        variant="ghost"
                        @click=${() => this.clearWorkspaceDraft(ws.id)}
                      >
                        Discard
                      </jc-button>
                      <jc-badge tone="warn">Unsaved layout</jc-badge>
                    `
                  : nothing}
                ${isCustomWs
                  ? html`
                      <jc-button
                        size="sm"
                        variant="danger"
                        @click=${() => (this.confirmDeleteWorkspace = true)}
                      >
                        ${t("workspaces.delete")}
                      </jc-button>
                    `
                  : nothing}
              `
            : nothing}
          ${canWrite
            ? html`
                <jc-button
                  size="sm"
                  variant="primary"
                  @click=${() => {
                    this.newWsName = "";
                    this.newWsShared = false;
                    this.createWorkspaceOpen = true;
                  }}
                >
                  <jc-icon name="plus" .size=${14}></jc-icon>
                  <span>${t("workspaces.create")}</span>
                </jc-button>
              `
            : nothing}
        </div>

        ${isCustomWs && canWrite
          ? html`
              <div class="membership-bar" role="group" aria-label="Flows in workspace">
                <span class="membership-label">Flows in Workspace:</span>
                <jc-button
                  size="sm"
                  variant="ghost"
                  @click=${() => this.setWorkspaceFlowSelection(allFlows.map((f) => f.id))}
                >
                  All
                </jc-button>
                <jc-button
                  size="sm"
                  variant="ghost"
                  @click=${() => this.setWorkspaceFlowSelection([])}
                >
                  None
                </jc-button>
                ${allFlows.map(
                  (fl) => html`
                    <button
                      type="button"
                      class="flow-chip"
                      aria-pressed=${includedIds.has(fl.id)}
                      @click=${() => this.toggleFlowInWorkspace(fl.id, allFlows)}
                    >
                      ${fl.name}
                    </button>
                  `,
                )}
              </div>
            `
          : nothing}

        <jc-workspace-canvas
          .workspaceId=${this.selectedWorkspaceId}
          .flows=${visibleFlows}
          .positions=${positions}
          ?readonly=${!canWrite}
          @jc-workspace-flow-open=${(e: CustomEvent<{ flowId: string }>) =>
            void this.services.router.navigate(`/flows/${encodeURIComponent(e.detail.flowId)}`)}
          @jc-workspace-flow-move=${(e: CustomEvent<{ flowId: string; x: number; y: number }>) =>
            this.onFlowMove(e.detail.flowId, e.detail.x, e.detail.y)}
          @jc-workspace-auto-layout=${(e: CustomEvent<{ positions: Record<string, NodePosition> }>) =>
            this.onAutoLayout(e.detail.positions)}
          @jc-workspace-link-create=${(e: CustomEvent<{ from: string; to: string }>) =>
            void this.onCreateLink(e.detail.from, e.detail.to)}
          @jc-workspace-link-delete=${(e: CustomEvent<{ link: CrossFlowLink }>) => {
            this.pendingDeleteLink = e.detail.link;
          }}
          @jc-export-svg=${(e: CustomEvent<{ svg: string }>) => {
            void navigator.clipboard?.writeText(e.detail.svg).catch(() => undefined);
            this.services.toasts.push("Workspace SVG copied to clipboard.", "ok");
          }}
        ></jc-workspace-canvas>
      </div>

      <jc-dialog
        ?open=${this.createWorkspaceOpen}
        heading=${t("workspaces.create")}
        @jc-close=${() => (this.createWorkspaceOpen = false)}
      >
        <form id="new-workspace-form" class="dialog-form" @submit=${this.onCreateWorkspace}>
          <jc-input
            label="Workspace Name"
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
        </form>
        <div slot="footer" class="dialog-actions">
          <jc-button variant="ghost" @click=${() => (this.createWorkspaceOpen = false)}>Cancel</jc-button>
          <jc-button
            variant="primary"
            @click=${() => this.shadowRoot?.querySelector<HTMLFormElement>("#new-workspace-form")?.requestSubmit()}
          >
            Create
          </jc-button>
        </div>
      </jc-dialog>

      <jc-dialog
        ?open=${this.pendingDeleteLink !== null}
        heading="Remove Cross-Flow Link"
        @jc-close=${() => (this.pendingDeleteLink = null)}
      >
        <p>
          Remove cross-flow link
          <strong>${this.pendingDeleteLink?.label ?? this.pendingDeleteLink?.id ?? ""}</strong>?
        </p>
        <div slot="footer" class="dialog-actions">
          <jc-button variant="ghost" @click=${() => (this.pendingDeleteLink = null)}>Cancel</jc-button>
          <jc-button variant="danger" @click=${() => void this.onDeleteLinkConfirmed()}>Remove Link</jc-button>
        </div>
      </jc-dialog>

      <jc-dialog
        ?open=${this.confirmDeleteWorkspace}
        heading="Delete Workspace"
        @jc-close=${() => (this.confirmDeleteWorkspace = false)}
      >
        <p>
          Delete workspace <strong>${ws?.name ?? ""}</strong>? Flows themselves will not be deleted.
        </p>
        <div slot="footer" class="dialog-actions">
          <jc-button variant="ghost" @click=${() => (this.confirmDeleteWorkspace = false)}>Cancel</jc-button>
          <jc-button variant="danger" @click=${() => void this.onDeleteWorkspaceConfirmed()}>Delete</jc-button>
        </div>
      </jc-dialog>
    `;
  }
}

if (!customElements.get("jc-workspaces-view")) {
  customElements.define("jc-workspaces-view", JcWorkspacesView);
}
