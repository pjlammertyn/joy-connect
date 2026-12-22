// SPDX-License-Identifier: MPL-2.0

import { consume } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html } from "lit";
import {
  appServicesContext,
  type AppServices,
  type LibraryTestResult,
  type LibraryVersionRecord,
} from "../../../packages/core/src/index.js";

export class JcLibrariesView extends SignalWatcher(LitElement) {
  @consume({ context: appServicesContext, subscribe: true })
  accessor services!: AppServices;

  static properties = {
    versions: { state: true },
    testResult: { state: true },
    errorMsg: { state: true },
    draftName: { state: true },
    draftVersion: { state: true },
    draftCode: { state: true },
    draftTests: { state: true },
  };

  declare versions: LibraryVersionRecord[];
  declare testResult: LibraryTestResult | null;
  declare errorMsg: string;
  declare draftName: string;
  declare draftVersion: string;
  declare draftCode: string;
  declare draftTests: string;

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
    .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    textarea, input {
      background: var(--jc-surface-alt, #fff);
      color: var(--jc-text);
      border: 1px solid var(--jc-border);
      border-radius: 4px;
      padding: 6px 8px;
      font: inherit;
    }
    textarea { width: 100%; min-height: 76px; font-family: monospace; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 8px; border-bottom: 1px solid var(--jc-border); }
    .err { color: var(--jc-danger, #b91c1c); }
    .ok { color: var(--jc-success, #15803d); }
  `;

  constructor() {
    super();
    this.versions = [];
    this.testResult = null;
    this.errorMsg = "";
    this.draftName = "acme.helpers";
    this.draftVersion = "1.0.0";
    this.draftCode = "local M = {}\nfunction M.ping() return 'pong' end\nreturn M";
    this.draftTests = "local h = require('acme.helpers')\nassert(h.ping() == 'pong')";
  }

  connectedCallback() {
    super.connectedCallback();
    void this.refresh();
  }

  private async refresh() {
    try {
      const res = await this.services.api.listLibraryVersions();
      this.versions = res.items ?? [];
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    }
  }

  private async saveDraft() {
    this.errorMsg = "";
    try {
      await this.services.api.saveLibraryVersion({
        name: this.draftName.trim(),
        version: this.draftVersion.trim(),
        code: this.draftCode,
        test_code: this.draftTests,
      });
      await this.refresh();
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    }
  }

  private async publish(name: string, version: string) {
    this.errorMsg = "";
    try {
      await this.services.api.publishLibraryVersion(name, version);
      await this.refresh();
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    }
  }

  private async runTests(name: string, version: string) {
    this.errorMsg = "";
    try {
      this.testResult = await this.services.api.testLibraryVersion(name, version);
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    }
  }

  render() {
    const t = (k: Parameters<AppServices["i18n"]["t"]>[0]) => this.services?.i18n.t(k) ?? k;
    return html`
      <div class="panel">
        <h2>${t("libraries.title")}</h2>
        ${this.errorMsg ? html`<div class="err">${this.errorMsg}</div>` : null}
        ${this.testResult
          ? html`<div class=${this.testResult.passed ? "ok" : "err"}>
              ${this.testResult.name}@${this.testResult.version}:
              ${this.testResult.passed ? "PASS" : this.testResult.error || "FAIL"}
              (${this.testResult.duration_ms} ms)
            </div>`
          : null}
        <div class="row">
          <input
            .value=${this.draftName}
            @input=${(e: Event) => {
              this.draftName = (e.target as HTMLInputElement).value;
            }}
          />
          <input
            .value=${this.draftVersion}
            @input=${(e: Event) => {
              this.draftVersion = (e.target as HTMLInputElement).value;
            }}
          />
          <button type="button" @click=${() => void this.saveDraft()}>${t("libraries.saveDraft")}</button>
        </div>
        <textarea
          .value=${this.draftCode}
          @input=${(e: Event) => {
            this.draftCode = (e.target as HTMLTextAreaElement).value;
          }}
        ></textarea>
        <textarea
          .value=${this.draftTests}
          @input=${(e: Event) => {
            this.draftTests = (e.target as HTMLTextAreaElement).value;
          }}
        ></textarea>
        <table>
          <thead>
            <tr><th>Name</th><th>Version</th><th>State</th><th>SHA-256</th><th>Actions</th></tr>
          </thead>
          <tbody>
            ${this.versions.map(
              (v) => html`
                <tr>
                  <td>${v.name}${v.read_only ? " (std)" : ""}</td>
                  <td>${v.version}</td>
                  <td>${v.published ? "published" : "draft"}</td>
                  <td>${v.sha256.slice(0, 12)}</td>
                  <td class="row">
                    <button type="button" @click=${() => void this.runTests(v.name, v.version)}>
                      ${t("libraries.runTests")}
                    </button>
                    ${!v.published && !v.read_only
                      ? html`<button type="button" @click=${() => void this.publish(v.name, v.version)}>
                          ${t("libraries.publish")}
                        </button>`
                      : null}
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

if (!customElements.get("jc-libraries-view")) {
  customElements.define("jc-libraries-view", JcLibrariesView);
}
