// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html } from "lit";
import {
  appServicesContext,
  type AlertEventRecord,
  type AlertRuleRecord,
  type AppServices,
  type ApprovalRecord,
  type DicomConformanceRecord,
  type SecretMetadataRecord,
  type StorageFileRecord,
} from "../../../packages/core/src/index.js";

type AdminTab = "secrets" | "storage" | "approvals" | "alerts" | "dicom";

function formatBytes(bytes: number): string {
  const n = Number.isFinite(bytes) && bytes > 0 ? bytes : 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

export class JcAdminView extends SignalWatcher(LitElement) {
  static properties = {
    tab: { type: String, state: true },
    loading: { type: Boolean, state: true },
    secrets: { attribute: false },
    storageFiles: { attribute: false },
    approvals: { attribute: false },
    alertRules: { attribute: false },
    alertEvents: { attribute: false },
    dicomConformance: { attribute: false },
    secretName: { type: String, state: true },
    secretValue: { type: String, state: true },
    secretDesc: { type: String, state: true },
    storageFlowFilter: { type: String, state: true },
    approvalAction: { type: String, state: true },
    approvalReason: { type: String, state: true },
    approvalNote: { type: String, state: true },
    ruleName: { type: String, state: true },
    ruleCondition: { type: String, state: true },
    ruleThreshold: { type: String, state: true },
    ruleSeverity: { type: String, state: true },
  };

  declare tab: AdminTab;
  declare loading: boolean;
  declare secrets: SecretMetadataRecord[];
  declare storageFiles: StorageFileRecord[];
  declare approvals: ApprovalRecord[];
  declare alertRules: AlertRuleRecord[];
  declare alertEvents: AlertEventRecord[];
  declare dicomConformance: DicomConformanceRecord | null;
  declare secretName: string;
  declare secretValue: string;
  declare secretDesc: string;
  declare storageFlowFilter: string;
  declare approvalAction: string;
  declare approvalReason: string;
  declare approvalNote: string;
  declare ruleName: string;
  declare ruleCondition: string;
  declare ruleThreshold: string;
  declare ruleSeverity: string;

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
    section.panel {
      display: grid;
      gap: 12px;
      padding: var(--jc-space-4, 16px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
    }
    .tabs,
    .row {
      display: flex;
      flex-wrap: wrap;
      align-items: flex-end;
      gap: 10px;
    }
    .info-banner {
      padding: 10px 14px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 5px);
      background: var(--jc-surface-2);
      font-size: 13px;
      line-height: 1.5;
      color: var(--jc-text-muted);
    }
    .info-banner p {
      margin: 0;
    }
    .info-banner p + p {
      margin-block-start: 4px;
    }
    .info-banner strong {
      color: var(--jc-text);
    }
    .info-banner code {
      font-family: var(--jc-font-mono, monospace);
      font-size: 12px;
      padding: 1px 4px;
      border-radius: 3px;
      background: var(--jc-surface);
      border: 1px solid var(--jc-border);
    }
  `;

  constructor() {
    super();
    this.tab = "secrets";
    this.loading = false;
    this.secrets = [];
    this.storageFiles = [];
    this.approvals = [];
    this.alertRules = [];
    this.alertEvents = [];
    this.dicomConformance = null;
    this.secretName = "";
    this.secretValue = "";
    this.secretDesc = "";
    this.storageFlowFilter = "";
    this.approvalAction = "library:publish";
    this.approvalReason = "";
    this.approvalNote = "";
    this.ruleName = "";
    this.ruleCondition = "error_count";
    this.ruleThreshold = "10";
    this.ruleSeverity = "warning";
  }

  private get services(): AppServices | undefined {
    return this.svc.value;
  }

  connectedCallback() {
    super.connectedCallback();
    void this.refreshTab();
  }

  private async switchTab(tab: AdminTab) {
    this.tab = tab;
    await this.refreshTab();
  }

  private async refreshTab() {
    const s = this.services;
    if (!s || !s.session.isAuthenticated.get()) return;
    this.loading = true;
    try {
      if (this.tab === "secrets") {
        const res = await s.api.listSecrets();
        this.secrets = res.items ?? [];
      } else if (this.tab === "storage") {
        const res = await s.api.listStorageFiles(this.storageFlowFilter.trim() || undefined);
        this.storageFiles = res.items ?? [];
      } else if (this.tab === "approvals") {
        const res = await s.api.listApprovals();
        this.approvals = res.items ?? [];
      } else if (this.tab === "alerts") {
        const [rules, events] = await Promise.all([s.api.listAlertRules(), s.api.listAlertEvents()]);
        this.alertRules = rules.items ?? [];
        this.alertEvents = events.items ?? [];
      } else if (this.tab === "dicom") {
        this.dicomConformance = await s.api.getDicomConformance();
      }
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Failed to load admin data", "err");
    } finally {
      this.loading = false;
    }
  }

  private async saveSecret() {
    const s = this.services;
    if (!s || !this.secretName.trim() || !this.secretValue) return;
    try {
      await s.api.putSecret({
        name: this.secretName.trim(),
        value: this.secretValue,
        description: this.secretDesc.trim() || undefined,
      });
      this.secretName = "";
      this.secretValue = "";
      this.secretDesc = "";
      s.toasts.push("Secret saved.", "ok");
      await this.refreshTab();
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Failed to save secret", "err");
    }
  }

  private async removeSecret(name: string) {
    const s = this.services;
    if (!s) return;
    try {
      await s.api.deleteSecret(name);
      s.toasts.push(`Deleted secret ${name}.`, "ok");
      await this.refreshTab();
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Delete failed", "err");
    }
  }

  private async runFlush() {
    const s = this.services;
    if (!s) return;
    try {
      await s.api.triggerStorageFlush({ flow_id: this.storageFlowFilter.trim() || undefined });
      s.toasts.push("Storage flush complete.", "ok");
      await this.refreshTab();
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Flush failed", "err");
    }
  }

  private async runCompact() {
    const s = this.services;
    const flowId = this.storageFlowFilter.trim();
    if (!s || !flowId) {
      s?.toasts.push("Enter a Flow ID to compact.", "err");
      return;
    }
    try {
      const res = await s.api.triggerStorageCompact({ flow_id: flowId });
      s.toasts.push(`Compacted ${res.compacted_files} files (${res.rows_kept} kept, ${res.rows_purged} purged).`, "ok");
      await this.refreshTab();
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Compact failed", "err");
    }
  }

  private async runRescan() {
    const s = this.services;
    if (!s) return;
    try {
      const res = await s.api.triggerStorageRescan({ flow_id: this.storageFlowFilter.trim() || undefined });
      s.toasts.push(`Rescanned ${res.rescanned_files} files.`, "ok");
      await this.refreshTab();
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Rescan failed", "err");
    }
  }

  private async submitApproval() {
    const s = this.services;
    if (!s || !this.approvalAction.trim()) return;
    try {
      await s.api.createApproval({
        action: this.approvalAction.trim(),
        reason: this.approvalReason.trim() || undefined,
      });
      this.approvalReason = "";
      s.toasts.push("Approval requested.", "ok");
      await this.refreshTab();
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Approval request failed", "err");
    }
  }

  private async decideApproval(id: string, approve: boolean) {
    const s = this.services;
    if (!s) return;
    const note = this.approvalNote.trim() || (approve ? "approved" : "rejected");
    try {
      if (approve) {
        await s.api.approveRequest(id, note);
      } else {
        await s.api.rejectRequest(id, note);
      }
      s.toasts.push(approve ? "Approved request." : "Rejected request.", "ok");
      await this.refreshTab();
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Decision failed", "err");
    }
  }

  private async addAlertRule() {
    const s = this.services;
    if (!s || !this.ruleName.trim()) return;
    try {
      await s.api.createAlertRule({
        name: this.ruleName.trim(),
        condition_type: this.ruleCondition,
        threshold: Number(this.ruleThreshold) || 1,
        severity: this.ruleSeverity,
      });
      this.ruleName = "";
      s.toasts.push("Alert rule created.", "ok");
      await this.refreshTab();
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Create alert rule failed", "err");
    }
  }

  private async removeAlertRule(id: string) {
    const s = this.services;
    if (!s) return;
    try {
      await s.api.deleteAlertRule(id);
      s.toasts.push("Alert rule deleted.", "ok");
      await this.refreshTab();
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Delete rule failed", "err");
    }
  }

  private async ackEvent(id: string) {
    const s = this.services;
    if (!s) return;
    try {
      await s.api.ackAlertEvent(id);
      s.toasts.push("Alert acknowledged.", "ok");
      await this.refreshTab();
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Ack failed", "err");
    }
  }

  render() {
    const s = this.services;
    return html`
      <h1>${s?.i18n.t("admin.title") ?? "Administration"}</h1>
      <section class="panel">
        <div class="tabs">
          <jc-button
            variant=${this.tab === "secrets" ? "primary" : "secondary"}
            @click=${() => void this.switchTab("secrets")}
          >
            ${s?.i18n.t("admin.tabs.secrets") ?? "Secrets"}
          </jc-button>
          <jc-button
            variant=${this.tab === "storage" ? "primary" : "secondary"}
            @click=${() => void this.switchTab("storage")}
          >
            ${s?.i18n.t("admin.tabs.storage") ?? "Storage"}
          </jc-button>
          <jc-button
            variant=${this.tab === "approvals" ? "primary" : "secondary"}
            @click=${() => void this.switchTab("approvals")}
          >
            ${s?.i18n.t("admin.tabs.approvals") ?? "Approvals"}
          </jc-button>
          <jc-button
            variant=${this.tab === "alerts" ? "primary" : "secondary"}
            @click=${() => void this.switchTab("alerts")}
          >
            ${s?.i18n.t("admin.tabs.alerts") ?? "Alerts"}
          </jc-button>
          <jc-button
            variant=${this.tab === "dicom" ? "primary" : "secondary"}
            @click=${() => void this.switchTab("dicom")}
          >
            DICOM Conformance
          </jc-button>
          <jc-button variant="ghost" ?loading=${this.loading} @click=${() => void this.refreshTab()}>
            Refresh
          </jc-button>
        </div>
      </section>

      ${this.tab === "secrets"
        ? html`
            <section class="panel">
              <div class="info-banner" role="note">
                <p>
                  <strong>Encrypted Secrets Vault:</strong> Store credentials (passwords, API keys, private keys, and TLS keys) encrypted with <strong>AES-256-GCM</strong> envelope encryption wrapped by the engine master key.
                </p>
                <p>
                  Secrets are <strong>write-only</strong>: you can create, rotate (overwrite using the same name), or delete them here, and plaintext values are never returned to the browser, exported in YAML, or logged. Reference them in <strong>Connections</strong>, <strong>Flows</strong>, or engine config as <code>\${secret:name}</code> (for example <code>\${secret:sftp_prod_pass}</code>); the engine decrypts them only at runtime.
                </p>
              </div>
              <jc-can permission="secret:write">
                <div class="row">
                  <jc-input
                    label=${s?.i18n.t("admin.secrets.name") ?? "Secret name"}
                    placeholder="sftp_prod_pass"
                    .value=${this.secretName}
                    @jc-input=${(e: CustomEvent<{ value: string }>) => (this.secretName = e.detail.value)}
                  ></jc-input>
                  <jc-input
                    type="password"
                    label=${s?.i18n.t("admin.secrets.value") ?? "Secret value (write-only)"}
                    .value=${this.secretValue}
                    @jc-input=${(e: CustomEvent<{ value: string }>) => (this.secretValue = e.detail.value)}
                  ></jc-input>
                  <jc-input
                    label="Description"
                    .value=${this.secretDesc}
                    @jc-input=${(e: CustomEvent<{ value: string }>) => (this.secretDesc = e.detail.value)}
                  ></jc-input>
                  <jc-button variant="primary" @click=${() => void this.saveSecret()}>
                    ${s?.i18n.t("admin.secrets.add") ?? "Store Secret"}
                  </jc-button>
                </div>
              </jc-can>
              <jc-table
                caption="Encrypted Secrets (Metadata Only)"
                emptyText="No secrets stored yet."
                .columns=${[
                  { key: "name", header: "Name" },
                  { key: "key_id", header: "Key ID" },
                  { key: "description", header: "Description" },
                  { key: "updated_by", header: "Updated By" },
                  {
                    key: "actions",
                    header: "Actions",
                    render: (row: Record<string, unknown>) => html`
                      <jc-can permission="secret:write">
                        <jc-button
                          size="sm"
                          variant="danger"
                          @click=${() => void this.removeSecret(String(row.name))}
                        >
                          Delete
                        </jc-button>
                      </jc-can>
                    `,
                  },
                ]}
                .rows=${this.secrets.map((sec) => ({
                  name: sec.name,
                  key_id: sec.key_id,
                  description: sec.description ?? "",
                  updated_by: sec.updated_by ?? "",
                }))}
              ></jc-table>
            </section>
          `
        : this.tab === "storage"
          ? html`
              <section class="panel">
                <div class="row">
                  <jc-input
                    label="Flow ID (optional)"
                    .value=${this.storageFlowFilter}
                    @jc-input=${(e: CustomEvent<{ value: string }>) => (this.storageFlowFilter = e.detail.value)}
                  ></jc-input>
                  <jc-button variant="secondary" @click=${() => void this.refreshTab()}>Filter</jc-button>
                  <jc-can permission="storage:admin">
                    <jc-button variant="primary" @click=${() => void this.runFlush()}>
                      ${s?.i18n.t("admin.storage.flush") ?? "Flush Live to Parquet"}
                    </jc-button>
                    <jc-button variant="secondary" @click=${() => void this.runCompact()}>
                      ${s?.i18n.t("admin.storage.compact") ?? "Compact Flow Archive"}
                    </jc-button>
                    <jc-button variant="ghost" @click=${() => void this.runRescan()}>
                      ${s?.i18n.t("admin.storage.rescan") ?? "Rescan Archive Files"}
                    </jc-button>
                  </jc-can>
                </div>
                <jc-table
                  caption="Parquet Archive Catalog"
                  .columns=${[
                    { key: "file_id", header: "File ID" },
                    { key: "flow_id", header: "Flow ID" },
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
                    { key: "enc_key_id", header: "Key ID" },
                  ]}
                  .rows=${this.storageFiles.map((f) => ({
                    file_id: f.file_id,
                    flow_id: f.flow_id,
                    rows: f.rows ?? 0,
                    size_bytes: f.size_bytes ?? 0,
                    enc_key_id: f.enc_key_id ? String(f.enc_key_id) : "plaintext",
                  }))}
                ></jc-table>
              </section>
            `
          : this.tab === "dicom"
            ? html`
                <section class="panel">
                  ${this.dicomConformance
                    ? html`
                        <h2>${this.dicomConformance.product_name}</h2>
                        <div>Implementation UID: ${this.dicomConformance.implementation_class_uid}</div>
                        <div>DIMSE: ${this.dicomConformance.supported_dimse_operations.join(", ")}</div>
                        <div>Charsets: ${this.dicomConformance.supported_character_sets.join(", ")}</div>
                      `
                    : html`<p>DICOM conformance details are not available yet.</p>`}
                </section>
              `
            : this.tab === "approvals"
            ? html`
                <section class="panel">
                  <div class="info-banner" role="note">
                    <p>
                      <strong>Four-Eyes Approvals (One-Time Administrative Sign-Offs):</strong> Require a second authorized user to review and approve sensitive administrative or operational API actions configured under <code>security.four_eyes</code> (such as <code>flow.deploy</code>, <code>secret.write</code>, <code>role.write</code>, <code>message.erase</code>, <code>library:publish</code>, or <code>grant:approve</code>).
                    </p>
                    <p>
                      Each ticket is bound to the action and request payload, expires after 24 hours by default, <strong>blocks self-approval</strong> (decider ≠ requester), and is consumed once by passing its ID in the <code>X-Approval-Id</code> header.
                    </p>
                    <p>
                      <strong>Not the same as Connections → Flow Grants:</strong> Approvals are single-use tickets for human or API operations. Standing runtime permissions allowing a flow's scripts or connectors to reach a Connection Profile are managed under <strong>Connections → Flow Grants</strong>.
                    </p>
                  </div>
                  <jc-can permission="grant:approve">
                    <div class="row">
                      <jc-input
                        label="Action"
                        .value=${this.approvalAction}
                        @jc-input=${(e: CustomEvent<{ value: string }>) => (this.approvalAction = e.detail.value)}
                      ></jc-input>
                      <jc-input
                        label="Reason"
                        .value=${this.approvalReason}
                        @jc-input=${(e: CustomEvent<{ value: string }>) => (this.approvalReason = e.detail.value)}
                      ></jc-input>
                      <jc-button variant="primary" @click=${() => void this.submitApproval()}>
                        ${s?.i18n.t("admin.approvals.request") ?? "Submit Approval"}
                      </jc-button>
                      <jc-input
                        label="Decision note"
                        .value=${this.approvalNote}
                        @jc-input=${(e: CustomEvent<{ value: string }>) => (this.approvalNote = e.detail.value)}
                      ></jc-input>
                    </div>
                  </jc-can>
                  <jc-table
                    caption="Four-Eyes Approval Requests"
                    emptyText="No approval requests found."
                    .columns=${[
                      { key: "id", header: "ID" },
                      { key: "action", header: "Action" },
                      { key: "status", header: "Status" },
                      { key: "requested_by", header: "Requester" },
                      { key: "decided_by", header: "Decider" },
                      {
                        key: "actions",
                        header: "Decision",
                        render: (row: Record<string, unknown>) =>
                          row.status === "pending"
                            ? html`
                                <jc-can permission="grant:approve">
                                  <div class="row">
                                    <jc-button
                                      size="sm"
                                      variant="primary"
                                      @click=${() => void this.decideApproval(String(row.id), true)}
                                    >
                                      ${s?.i18n.t("admin.approvals.approve") ?? "Approve"}
                                    </jc-button>
                                    <jc-button
                                      size="sm"
                                      variant="danger"
                                      @click=${() => void this.decideApproval(String(row.id), false)}
                                    >
                                      ${s?.i18n.t("admin.approvals.reject") ?? "Reject"}
                                    </jc-button>
                                  </div>
                                </jc-can>
                              `
                            : html`<span>${String(row.status)}</span>`,
                      },
                    ]}
                    .rows=${this.approvals.map((a) => ({
                      id: a.id,
                      action: a.action,
                      status: a.status,
                      requested_by: a.requested_by,
                      decided_by: a.decided_by ?? "",
                    }))}
                  ></jc-table>
                </section>
              `
            : html`
                <section class="panel">
                  <jc-can permission="alert:write">
                    <div class="row">
                      <jc-input
                        label="Rule name"
                        .value=${this.ruleName}
                        @jc-input=${(e: CustomEvent<{ value: string }>) => (this.ruleName = e.detail.value)}
                      ></jc-input>
                      <jc-select
                        label="Condition"
                        .value=${this.ruleCondition}
                        .options=${[
                          { value: "error_count", label: "error_count" },
                          { value: "queue_depth", label: "queue_depth" },
                          { value: "flow_degraded", label: "flow_degraded" },
                          { value: "storage_bytes", label: "storage_bytes" },
                        ]}
                        @jc-change=${(e: CustomEvent<{ value: string }>) => (this.ruleCondition = e.detail.value)}
                      ></jc-select>
                      <jc-input
                        label="Threshold"
                        .value=${this.ruleThreshold}
                        @jc-input=${(e: CustomEvent<{ value: string }>) => (this.ruleThreshold = e.detail.value)}
                      ></jc-input>
                      <jc-select
                        label="Severity"
                        .value=${this.ruleSeverity}
                        .options=${[
                          { value: "info", label: "info" },
                          { value: "warning", label: "warning" },
                          { value: "critical", label: "critical" },
                        ]}
                        @jc-change=${(e: CustomEvent<{ value: string }>) => (this.ruleSeverity = e.detail.value)}
                      ></jc-select>
                      <jc-button variant="primary" @click=${() => void this.addAlertRule()}>
                        ${s?.i18n.t("admin.alerts.createRule") ?? "Add Alert Rule"}
                      </jc-button>
                    </div>
                  </jc-can>
                  <jc-table
                    caption="Alert Rules"
                    .columns=${[
                      { key: "name", header: "Rule" },
                      { key: "condition_type", header: "Condition" },
                      { key: "threshold", header: "Threshold" },
                      { key: "severity", header: "Severity" },
                      {
                        key: "actions",
                        header: "Actions",
                        render: (row: Record<string, unknown>) => html`
                          <jc-can permission="alert:write">
                            <jc-button
                              size="sm"
                              variant="danger"
                              @click=${() => void this.removeAlertRule(String(row.id))}
                            >
                              Delete
                            </jc-button>
                          </jc-can>
                        `,
                      },
                    ]}
                    .rows=${this.alertRules.map((r) => ({
                      id: r.id,
                      name: r.name,
                      condition_type: r.condition_type,
                      threshold: r.threshold,
                      severity: r.severity,
                    }))}
                  ></jc-table>
                  <jc-table
                    caption="Alert Events"
                    .columns=${[
                      { key: "rule_name", header: "Rule" },
                      { key: "severity", header: "Severity" },
                      { key: "message", header: "Message" },
                      { key: "status", header: "Status" },
                      {
                        key: "actions",
                        header: "Actions",
                        render: (row: Record<string, unknown>) =>
                          row.status === "open"
                            ? html`
                                <jc-can permission="alert:write">
                                  <jc-button
                                    size="sm"
                                    variant="secondary"
                                    @click=${() => void this.ackEvent(String(row.id))}
                                  >
                                    ${s?.i18n.t("admin.alerts.ack") ?? "Acknowledge"}
                                  </jc-button>
                                </jc-can>
                              `
                            : html`<span>${String(row.status)}</span>`,
                      },
                    ]}
                    .rows=${this.alertEvents.map((ev) => ({
                      id: ev.id,
                      rule_name: ev.rule_name,
                      severity: ev.severity,
                      message: ev.message,
                      status: ev.status,
                    }))}
                  ></jc-table>
                </section>
              `}
    `;
  }
}

if (!customElements.get("jc-admin-view")) {
  customElements.define("jc-admin-view", JcAdminView);
}
