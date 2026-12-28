// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import {
  appServicesContext,
  createDefaultDefinition,
  type AppServices,
  type Flow,
} from "../../../packages/core/src/index.js";
import {
  INITIAL_STATE_OPTIONS,
  STORAGE_PRESET_OPTIONS,
  getStoragePresetSummary,
} from "./flow-settings-options.js";

const BUILTIN_DEMO_FLOW_NAMES = [
  "Demo: HL7 MLLP Sync (No Queue)",
  "Demo: HL7 MLLP Queued (Dummy ACK)",
] as const;

export class JcFlowListView extends SignalWatcher(LitElement) {
  static properties = {
    query: { type: String, state: true },
    enabledFilter: { type: String, state: true },
    createOpen: { type: Boolean, state: true },
    importOpen: { type: Boolean, state: true },
    deleteTarget: { attribute: false },
    newName: { type: String, state: true },
    newGroup: { type: String, state: true },
    newTags: { type: String, state: true },
    newPreset: { type: String, state: true },
    newInitialState: { type: String, state: true },
    importYAMLText: { type: String, state: true },
    importUpsert: { type: Boolean, state: true },
    demoBusy: { type: Boolean, state: true },
  };

  declare query: string;
  declare enabledFilter: "all" | "enabled" | "disabled";
  declare createOpen: boolean;
  declare importOpen: boolean;
  declare deleteTarget: Flow | null;
  declare newName: string;
  declare newGroup: string;
  declare newTags: string;
  declare newPreset: string;
  declare newInitialState: "started" | "stopped";
  declare importYAMLText: string;
  declare importUpsert: boolean;
  declare demoBusy: boolean;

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
    .filters {
      display: flex;
      flex-wrap: wrap;
      align-items: flex-end;
      gap: 10px;
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }
    form.dialog-form {
      display: grid;
      gap: 10px;
    }
    .preset-help {
      padding: 8px 10px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface-2);
      font-size: var(--jc-text-xs, 12px);
      line-height: 1.45;
      color: var(--jc-text-muted);
    }
  `;

  constructor() {
    super();
    this.query = "";
    this.enabledFilter = "all";
    this.createOpen = false;
    this.importOpen = false;
    this.deleteTarget = null;
    this.newName = "";
    this.newGroup = "";
    this.newTags = "";
    this.newPreset = "production";
    this.newInitialState = "started";
    this.importYAMLText = "";
    this.importUpsert = false;
    this.demoBusy = false;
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

  private filteredFlows(): Flow[] {
    const items = this.services?.flows.items.get() ?? [];
    const q = this.query.trim().toLowerCase();
    return items.filter((f) => {
      if (this.enabledFilter === "enabled" && !f.enabled) return false;
      if (this.enabledFilter === "disabled" && f.enabled) return false;
      if (!q) return true;
      return (
        f.name.toLowerCase().includes(q) ||
        (f.group ?? "").toLowerCase().includes(q) ||
        (f.tags ?? []).some((t) => t.toLowerCase().includes(q))
      );
    });
  }

  private async onCreateSubmit(e: SubmitEvent) {
    e.preventDefault();
    const s = this.services;
    if (!s) return;
    const def = createDefaultDefinition();
    def.storage.preset = this.newPreset;
    def.initial_state = this.newInitialState;
    const tags = this.newTags
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
    try {
      const created = await s.flows.create({
        name: this.newName.trim(),
        enabled: false,
        group: this.newGroup.trim() || undefined,
        tags: tags.length > 0 ? tags : undefined,
        spec: def,
        comment: "Created via Designer",
      });
      this.createOpen = false;
      this.newName = "";
      this.newGroup = "";
      this.newTags = "";
      this.newPreset = "production";
      this.newInitialState = "started";
      s.toasts.push(`Created flow ${created.name}.`, "ok");
      await s.router.navigate(`/flows/${encodeURIComponent(created.id)}`);
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Failed to create flow", "err");
    }
  }

  private async onImportSubmit(e: SubmitEvent) {
    e.preventDefault();
    const s = this.services;
    if (!s) return;
    try {
      const fl = await s.api.importFlowYAML(this.importYAMLText, this.importUpsert);
      await s.flows.list();
      this.importOpen = false;
      this.importYAMLText = "";
      s.toasts.push(`Imported flow ${fl.name}.`, "ok");
      await s.router.navigate(`/flows/${encodeURIComponent(fl.id)}`);
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "YAML import failed", "err");
    }
  }

  private async onInstallDemos() {
    const s = this.services;
    if (!s || this.demoBusy) return;
    this.demoBusy = true;
    try {
      const res = await s.api.installDemoFlows();
      await s.flows.list();
      const names = (res.items ?? []).map((f) => f.name).join(", ");
      s.toasts.push(
        names ? `Installed demo flows: ${names}.` : "Installed built-in demo flows.",
        "ok",
      );
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Install demo flows failed", "err");
    } finally {
      this.demoBusy = false;
    }
  }

  private async confirmDelete() {
    const s = this.services;
    const target = this.deleteTarget;
    if (!s || !target) return;
    try {
      await s.api.deleteFlow(target.id, `"${target.revision}"`);
      this.deleteTarget = null;
      await s.flows.list();
      s.toasts.push(`Deleted flow ${target.name}.`, "info");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Delete failed", "err");
    }
  }

  render() {
    const s = this.services;
    const allFlows = s?.flows.items.get() ?? [];
    const demosInstalled = BUILTIN_DEMO_FLOW_NAMES.every((name) =>
      allFlows.some((f) => f.name === name),
    );
    const rows = this.filteredFlows();
    const loading = Boolean(s?.flows.loading.get());

    return html`
      <h1>${s?.i18n.t("nav.flows") ?? "Flows"}</h1>

      <div class="toolbar">
        <search>
          <form class="filters" @submit=${(e: SubmitEvent) => e.preventDefault()}>
            <jc-input
              type="search"
              label="Search flows"
              placeholder="Name, group, or tag..."
              .value=${this.query}
              @jc-input=${(e: CustomEvent<{ value: string }>) => (this.query = e.detail.value)}
            ></jc-input>
            <jc-select
              label="State"
              .value=${this.enabledFilter}
              .options=${[
                { value: "all", label: "All" },
                { value: "enabled", label: "Enabled" },
                { value: "disabled", label: "Disabled" },
              ]}
              @jc-change=${(e: CustomEvent<{ value: "all" | "enabled" | "disabled" }>) =>
                (this.enabledFilter = e.detail.value)}
            ></jc-select>
            <jc-button variant="ghost" @click=${() => void s?.flows.list()}>
              <jc-icon name="refresh" .size=${14}></jc-icon>
              <span>Refresh</span>
            </jc-button>
          </form>
        </search>

        <jc-can permission="flow:write">
          <div class="actions">
            ${!demosInstalled
              ? html`
                  <jc-button
                    variant="secondary"
                    ?loading=${this.demoBusy}
                    @click=${() => void this.onInstallDemos()}
                  >
                    <jc-icon name="play" .size=${14}></jc-icon>
                    <span>Install Demo Flows</span>
                  </jc-button>
                `
              : nothing}
            <jc-button variant="secondary" @click=${() => (this.importOpen = true)}>
              <jc-icon name="download" .size=${14}></jc-icon>
              <span>${s?.i18n.t("flows.import") ?? "Import YAML"}</span>
            </jc-button>
            <jc-button variant="primary" @click=${() => (this.createOpen = true)}>
              <jc-icon name="plus" .size=${14}></jc-icon>
              <span>${s?.i18n.t("flows.create") ?? "New Flow"}</span>
            </jc-button>
          </div>
        </jc-can>
      </div>

      ${loading && rows.length === 0
        ? html`<jc-skeleton .lines=${5}></jc-skeleton>`
        : html`<jc-table
            caption=${s?.i18n.t("flows.count", { count: rows.length }) ?? "Flows"}
            .columns=${[
              { key: "name", header: "Name" },
              { key: "group", header: "Group" },
              { key: "tags", header: "Tags" },
              {
                key: "enabled",
                header: "Status",
                render: (row: Record<string, unknown>) =>
                  html`<jc-led state=${row.enabled ? "running" : "stopped"} label=${row.enabled ? "Enabled" : "Disabled"}></jc-led>`,
              },
              { key: "initial_state", header: "Initial State" },
              { key: "revision", header: "Rev" },
              {
                key: "actions",
                header: "Actions",
                render: (row: Record<string, unknown>) => {
                  const fl = row._flow as Flow;
                  return html`<jc-can permission="flow:delete">
                    <jc-button
                      size="sm"
                      variant="ghost"
                      label="Delete flow"
                      @click=${(e: Event) => {
                        e.stopPropagation();
                        this.deleteTarget = fl;
                      }}
                    >
                      <jc-icon name="trash" .size=${14}></jc-icon>
                    </jc-button>
                  </jc-can>`;
                },
              },
            ]}
            .rows=${rows.map((f) => ({
              id: f.id,
              name: f.name,
              group: f.group || "-",
              tags: (f.tags ?? []).join(", ") || "-",
              enabled: f.enabled,
              initial_state: f.spec?.initial_state === "stopped" ? "Stopped" : "Started",
              revision: f.revision,
              _flow: f,
            }))}
            emptyText="No matching flows found."
            @jc-row-activate=${(e: CustomEvent<{ row: { id: string } }>) => {
              void s?.router.navigate(`/flows/${encodeURIComponent(e.detail.row.id)}`);
            }}
          ></jc-table>`}

      <jc-dialog
        heading=${s?.i18n.t("flows.create") ?? "New Flow"}
        .open=${this.createOpen}
        @jc-close=${() => (this.createOpen = false)}
      >
        <form id="new-flow-form" class="dialog-form" @submit=${this.onCreateSubmit}>
          <jc-input
            label="Flow Name"
            hint="Lowercase identifier, e.g. adt-ingress"
            .value=${this.newName}
            required
            @jc-input=${(e: CustomEvent<{ value: string }>) => (this.newName = e.detail.value)}
          ></jc-input>
          <jc-input
            label="Group"
            .value=${this.newGroup}
            @jc-input=${(e: CustomEvent<{ value: string }>) => (this.newGroup = e.detail.value)}
          ></jc-input>
          <jc-input
            label="Tags (comma-separated)"
            hint="Used for RBAC tag scoping (e.g. dev, adt)"
            .value=${this.newTags}
            @jc-input=${(e: CustomEvent<{ value: string }>) => (this.newTags = e.detail.value)}
          ></jc-input>
          <jc-select
            label="Storage Preset"
            hint="Controls which message payloads and stages are persisted for inspection and reprocessing."
            .value=${this.newPreset}
            .options=${STORAGE_PRESET_OPTIONS}
            @jc-change=${(e: CustomEvent<{ value: string }>) => (this.newPreset = e.detail.value)}
          ></jc-select>
          <div class="preset-help">
            ${getStoragePresetSummary(this.newPreset)}
          </div>
          <jc-select
            label="Initial State"
            hint="Runtime state entered automatically when this flow is deployed."
            .value=${this.newInitialState}
            .options=${INITIAL_STATE_OPTIONS}
            @jc-change=${(e: CustomEvent<{ value: "started" | "stopped" }>) =>
              (this.newInitialState = e.detail.value)}
          ></jc-select>
        </form>
        <jc-button slot="footer" @click=${() => (this.createOpen = false)}>Cancel</jc-button>
        <jc-button
          slot="footer"
          variant="primary"
          @click=${() => this.shadowRoot?.querySelector<HTMLFormElement>("#new-flow-form")?.requestSubmit()}
        >
          Create
        </jc-button>
      </jc-dialog>

      <jc-dialog
        heading=${s?.i18n.t("flows.import") ?? "Import Flow YAML"}
        .open=${this.importOpen}
        @jc-close=${() => (this.importOpen = false)}
      >
        <form id="import-yaml-form" class="dialog-form" @submit=${this.onImportSubmit}>
          <jc-textarea
            label="GitOps Flow YAML"
            .rows=${10}
            monospace
            .value=${this.importYAMLText}
            @jc-input=${(e: CustomEvent<{ value: string }>) => (this.importYAMLText = e.detail.value)}
          ></jc-textarea>
          <jc-checkbox
            label="Upsert existing flow by name"
            .checked=${this.importUpsert}
            @jc-change=${(e: CustomEvent<{ checked: boolean }>) => (this.importUpsert = e.detail.checked)}
          ></jc-checkbox>
        </form>
        <jc-button slot="footer" @click=${() => (this.importOpen = false)}>Cancel</jc-button>
        <jc-button
          slot="footer"
          variant="primary"
          @click=${() => this.shadowRoot?.querySelector<HTMLFormElement>("#import-yaml-form")?.requestSubmit()}
        >
          Import
        </jc-button>
      </jc-dialog>

      <jc-dialog
        heading="Delete Flow?"
        .open=${this.deleteTarget !== null}
        @jc-close=${() => (this.deleteTarget = null)}
      >
        ${this.deleteTarget
          ? html`<p>Delete flow <strong>${this.deleteTarget.name}</strong> (revision ${this.deleteTarget.revision})?</p>`
          : nothing}
        <jc-button slot="footer" @click=${() => (this.deleteTarget = null)}>Cancel</jc-button>
        <jc-button slot="footer" variant="danger" @click=${this.confirmDelete}>Delete</jc-button>
      </jc-dialog>
    `;
  }
}

if (!customElements.get("jc-flow-list-view")) {
  customElements.define("jc-flow-list-view", JcFlowListView);
}
