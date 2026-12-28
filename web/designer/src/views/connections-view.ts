// SPDX-License-Identifier: MPL-2.0

import { consume } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html } from "lit";
import {
  appServicesContext,
  type AppServices,
  type ConnectionGrantRecord,
  type ConnectionProfileRecord,
  type ConnectionTestResult,
} from "../../../packages/core/src/index.js";

export class JcConnectionsView extends SignalWatcher(LitElement) {
  @consume({ context: appServicesContext, subscribe: true })
  accessor services!: AppServices;

  static properties = {
    profiles: { state: true },
    grants: { state: true },
    testOutput: { state: true },
    errorMsg: { state: true },
    newName: { state: true },
    newKind: { state: true },
    newConfigText: { state: true },
  };

  declare profiles: ConnectionProfileRecord[];
  declare grants: ConnectionGrantRecord[];
  declare testOutput: ConnectionTestResult | null;
  declare errorMsg: string;
  declare newName: string;
  declare newKind: string;
  declare newConfigText: string;

  static styles = css`
    :host { display: grid; gap: var(--jc-space-4, 16px); }
    h1, h2 { margin: 0; }
    .panel {
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      padding: 16px;
      display: grid;
      gap: 12px;
    }
    .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 8px; border-bottom: 1px solid var(--jc-border); }
    textarea, input, select {
      background: var(--jc-surface-alt, #fff);
      color: var(--jc-text);
      border: 1px solid var(--jc-border);
      border-radius: 4px;
      padding: 6px 8px;
      font: inherit;
    }
    textarea { width: 100%; min-height: 76px; font-family: monospace; }
    .err { color: var(--jc-danger, #b91c1c); font-size: 13px; }
    .ok { color: var(--jc-success, #15803d); font-size: 13px; }
  `;

  constructor() {
    super();
    this.profiles = [];
    this.grants = [];
    this.testOutput = null;
    this.errorMsg = "";
    this.newName = "";
    this.newKind = "http";
    this.newConfigText = '{"base_url":"https://api.example.org"}';
  }

  connectedCallback() {
    super.connectedCallback();
    void this.refresh();
  }

  private async refresh() {
    this.errorMsg = "";
    try {
      const [pRes, gRes] = await Promise.all([
        this.services.api.listConnections(),
        this.services.api.listGrants(),
      ]);
      this.profiles = pRes.items ?? [];
      this.grants = gRes.items ?? [];
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    }
  }

  private async saveProfile() {
    this.errorMsg = "";
    try {
      const parsed = JSON.parse(this.newConfigText) as Record<string, unknown>;
      await this.services.api.upsertConnection({
        name: this.newName.trim(),
        kind: this.newKind,
        enabled: true,
        config: parsed,
      });
      this.newName = "";
      await this.refresh();
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    }
  }

  private async runProbe(name: string) {
    this.errorMsg = "";
    try {
      this.testOutput = await this.services.api.testConnection(name);
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    }
  }

  private async removeProfile(name: string) {
    try {
      await this.services.api.deleteConnection(name);
      await this.refresh();
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    }
  }

  private async approve(id: string) {
    try {
      await this.services.api.approveGrant(id);
      await this.refresh();
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    }
  }

  render() {
    const t = (k: Parameters<AppServices["i18n"]["t"]>[0]) => this.services?.i18n.t(k) ?? k;
    return html`
      <h1>${t("connections.title")}</h1>
      <div class="panel">
        <h2>Connection Profiles</h2>
        ${this.errorMsg ? html`<div class="err">${this.errorMsg}</div>` : null}
        ${this.testOutput
          ? html`<div class=${this.testOutput.ok ? "ok" : "err"}>
              ${this.testOutput.profile} (${this.testOutput.kind}): ${this.testOutput.message}
              (${this.testOutput.latency_ms} ms)
            </div>`
          : null}
        <div class="row">
          <input
            placeholder="profile_name"
            .value=${this.newName}
            @input=${(e: Event) => {
              this.newName = (e.target as HTMLInputElement).value;
            }}
          />
          <select
            .value=${this.newKind}
            @change=${(e: Event) => {
              this.newKind = (e.target as HTMLSelectElement).value;
            }}
          >
            <option value="http">http</option>
            <option value="fhir">fhir</option>
            <option value="db">db</option>
            <option value="smtp">smtp</option>
            <option value="dicom_ae">dicom_ae</option>
            <option value="file">file</option>
          </select>
          <button type="button" @click=${() => void this.saveProfile()}>${t("connections.create")}</button>
        </div>
        <textarea
          .value=${this.newConfigText}
          @input=${(e: Event) => {
            this.newConfigText = (e.target as HTMLTextAreaElement).value;
          }}
        ></textarea>
        <table>
          <thead>
            <tr><th>Name</th><th>Kind</th><th>Rev</th><th>Updated By</th><th>Actions</th></tr>
          </thead>
          <tbody>
            ${this.profiles.map(
              (p) => html`
                <tr>
                  <td>${p.name}</td>
                  <td>${p.kind}</td>
                  <td>${p.revision}</td>
                  <td>${p.updated_by ?? "-"}</td>
                  <td class="row">
                    <button type="button" @click=${() => void this.runProbe(p.name)}>${t("connections.test")}</button>
                    <button type="button" @click=${() => void this.removeProfile(p.name)}>${t("connections.delete")}</button>
                  </td>
                </tr>
              `,
            )}
          </tbody>
        </table>
      </div>

      <div class="panel">
        <h2>Flow Grants</h2>
        <table>
          <thead>
            <tr><th>Flow</th><th>Profile</th><th>Capabilities</th><th>Approved By</th><th>Action</th></tr>
          </thead>
          <tbody>
            ${this.grants.map(
              (g) => html`
                <tr>
                  <td>${g.flow_id}</td>
                  <td>${g.profile_name}</td>
                  <td>${g.capabilities.join(", ")}</td>
                  <td>${g.approved_by || "pending"}</td>
                  <td>
                    ${!g.approved_by
                      ? html`<button type="button" @click=${() => void this.approve(g.id)}>${t("connections.approveGrant")}</button>`
                      : html`<span>OK</span>`}
                  </td>
                </tr>
              `,
            )}
          </tbody>
        </table>
      </div>
    `;
  }
}

if (!customElements.get("jc-connections-view")) {
  customElements.define("jc-connections-view", JcConnectionsView);
}
