// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import {
  appServicesContext,
  extractSavedPositions,
  type AppServices,
  type Flow,
  type Revision,
} from "../../../packages/core/src/index.js";

export class JcViewerFlowsView extends SignalWatcher(LitElement) {
  static properties = {
    flowId: { type: String },
    query: { type: String, state: true },
    selectedFlow: { attribute: false },
    revisions: { attribute: false },
    yamlText: { type: String, state: true },
    viewMode: { type: String, state: true },
  };

  declare flowId: string;
  declare query: string;
  declare selectedFlow: Flow | null;
  declare revisions: Revision[];
  declare yamlText: string;
  declare viewMode: "canvas" | "outline";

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
    pre.code {
      margin: 0;
      padding: 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      font-family: var(--jc-font-mono);
      font-size: var(--jc-text-xs, 12px);
      overflow: auto;
      max-block-size: 320px;
    }
  `;

  constructor() {
    super();
    this.flowId = "";
    this.query = "";
    this.selectedFlow = null;
    this.revisions = [];
    this.yamlText = "";
    this.viewMode = "canvas";
  }

  private get services(): AppServices | undefined {
    return this.svc.value;
  }

  connectedCallback() {
    super.connectedCallback();
    const s = this.services;
    if (s && s.session.isAuthenticated.get() && s.flows.items.get().length === 0) {
      void s.flows.list().catch(() => undefined);
    }
  }

  updated(changed: Map<string, unknown>) {
    if (changed.has("flowId")) {
      if (this.flowId) {
        void this.loadDetail(this.flowId);
      } else {
        this.selectedFlow = null;
        this.revisions = [];
        this.yamlText = "";
      }
    }
  }

  private async loadDetail(id: string) {
    const s = this.services;
    if (!s) return;
    try {
      const [fl, revs, yml] = await Promise.all([
        s.flows.loadOne(id),
        s.api.listFlowRevisions(id),
        s.api.exportFlowYAML(id),
      ]);
      this.selectedFlow = fl;
      this.revisions = revs.items ?? [];
      this.yamlText = yml;
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Failed to inspect flow", "err");
    }
  }

  render() {
    const s = this.services;

    if (this.flowId && this.selectedFlow) {
      const fl = this.selectedFlow;
      return html`
        <div class="row">
          <jc-button size="sm" variant="ghost" @click=${() => void s?.router.navigate("/flows")}>
            ← Back to Flows
          </jc-button>
          <h1>${fl.name} (Read-Only, rev ${fl.revision})</h1>
        </div>
        <section>
          <div class="row">
            <jc-badge tone="info">Preset: ${fl.spec.storage?.preset ?? "default"}</jc-badge>
            <jc-led state=${fl.enabled ? "running" : "stopped"} label=${fl.enabled ? "Enabled" : "Disabled"}></jc-led>
            <jc-button
              size="sm"
              variant=${this.viewMode === "canvas" ? "primary" : "ghost"}
              @click=${() => (this.viewMode = "canvas")}
            >
              Canvas
            </jc-button>
            <jc-button
              size="sm"
              variant=${this.viewMode === "outline" ? "primary" : "ghost"}
              @click=${() => (this.viewMode = "outline")}
            >
              Outline Tables
            </jc-button>
          </div>
          ${this.viewMode === "canvas"
            ? html`
                <jc-flow-canvas
                  .definition=${fl.spec}
                  .positions=${extractSavedPositions((fl.ui ?? {}) as Record<string, unknown>)}
                  .readonly=${true}
                  @jc-export-svg=${(e: CustomEvent<{ svg: string }>) => {
                    void navigator.clipboard?.writeText(e.detail.svg).catch(() => undefined);
                    s?.toasts.push("SVG diagram copied to clipboard.", "ok");
                  }}
                ></jc-flow-canvas>
              `
            : html`
                <h2>Topology Nodes</h2>
                <jc-table
                  caption="Read-Only DAG Nodes"
                  .columns=${[
                    { key: "id", header: "ID" },
                    { key: "kind", header: "Kind" },
                    { key: "type", header: "Connector Type" },
                  ]}
                  .rows=${(fl.spec.nodes ?? []).map((n) => ({ id: n.id, kind: n.kind, type: n.type }))}
                ></jc-table>
                <h2>Edges</h2>
                <jc-table
                  caption="Read-Only DAG Edges"
                  .columns=${[
                    { key: "from", header: "From" },
                    { key: "to", header: "To" },
                  ]}
                  .rows=${(fl.spec.edges ?? []).map((ed) => ({ from: ed.from, to: ed.to }))}
                ></jc-table>
              `}
          <h2>Revisions (${this.revisions.length})</h2>
          <jc-table
            caption="Revision History"
            .columns=${[
              { key: "revision", header: "Rev" },
              { key: "comment", header: "Comment" },
              { key: "created_at", header: "Created" },
            ]}
            .rows=${this.revisions.map((r) => ({
              revision: r.revision,
              comment: r.comment || "-",
              created_at: r.created_at,
            }))}
          ></jc-table>
          ${this.yamlText ? html`<h2>YAML Snapshot</h2><pre class="code">${this.yamlText}</pre>` : nothing}
        </section>
      `;
    }

    const q = this.query.trim().toLowerCase();
    const items = (s?.flows.items.get() ?? []).filter(
      (f) => !q || f.name.toLowerCase().includes(q) || (f.group ?? "").toLowerCase().includes(q),
    );

    return html`
      <h1>${s?.i18n.t("nav.flows") ?? "Flows"} (Read-Only)</h1>
      <section>
        <search>
          <form class="row" @submit=${(e: SubmitEvent) => e.preventDefault()}>
            <jc-input
              type="search"
              label="Filter flows"
              placeholder="Name or group..."
              .value=${this.query}
              @jc-input=${(e: CustomEvent<{ value: string }>) => (this.query = e.detail.value)}
            ></jc-input>
            <jc-button variant="ghost" @click=${() => void s?.flows.list()}>
              <jc-icon name="refresh" .size=${14}></jc-icon>
              <span>Refresh</span>
            </jc-button>
          </form>
        </search>

        <jc-table
          caption=${s?.i18n.t("flows.count", { count: items.length }) ?? "Read-Only Flows"}
          .columns=${[
            { key: "name", header: "Flow" },
            { key: "group", header: "Group" },
            { key: "tags", header: "Tags" },
            {
              key: "enabled",
              header: "State",
              render: (row: Record<string, unknown>) =>
                html`<jc-led state=${row.enabled ? "running" : "stopped"} label=${row.enabled ? "Enabled" : "Disabled"}></jc-led>`,
            },
            { key: "revision", header: "Rev" },
          ]}
          .rows=${items.map((f) => ({
            id: f.id,
            name: f.name,
            group: f.group || "-",
            tags: (f.tags ?? []).join(", ") || "-",
            enabled: f.enabled,
            revision: f.revision,
          }))}
          emptyText="No flows visible to your role scope."
          @jc-row-activate=${(e: CustomEvent<{ row: { id: string } }>) => {
            void s?.router.navigate(`/flows/${encodeURIComponent(e.detail.row.id)}`);
          }}
        ></jc-table>
      </section>
    `;
  }
}

if (!customElements.get("jc-viewer-flows-view")) {
  customElements.define("jc-viewer-flows-view", JcViewerFlowsView);
}
