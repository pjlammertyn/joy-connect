// SPDX-License-Identifier: MPL-2.0

import { consume } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import {
  appServicesContext,
  type AppServices,
  type ConnectionGrantRecord,
  type ConnectionProfileRecord,
  type ConnectionTestResult,
  type Flow,
  type SecretMetadataRecord,
} from "../../../packages/core/src/index.js";
import {
  buildCleanConfig,
  capabilitiesForKind,
  CONNECTION_FIELD_SCHEMAS,
  CONNECTION_KINDS,
  connectionKindLabel,
  defaultConfigForKind,
  extractUnknownConfigEntries,
  formatProfileEndpoint,
  formatTimestampNs,
  isValidConnectionKind,
  luaSnippetForProfile,
  validateConnectionDraft,
  type ConnectionFieldDef,
  type ConnectionFieldSection,
  type ConnectionKind,
} from "./connections-helper.js";

type ConnectionsTab = "profiles" | "grants";
type GrantStatusFilter = "all" | "pending" | "approved";

interface PendingConfirm {
  heading: string;
  message: string;
  confirmLabel: string;
  variant: "danger" | "primary";
  action: () => Promise<void>;
}

const SECTION_ORDER: ConnectionFieldSection[] = ["Endpoint", "Auth & Security", "Options"];

export class JcConnectionsView extends SignalWatcher(LitElement) {
  @consume({ context: appServicesContext, subscribe: true })
  accessor services!: AppServices;

  static properties = {
    activeTab: { type: String, state: true },
    loading: { type: Boolean, state: true },
    busy: { type: Boolean, state: true },
    errorMsg: { type: String, state: true },
    profiles: { attribute: false },
    grants: { attribute: false },
    flows: { attribute: false },
    secrets: { attribute: false },
    testOutput: { attribute: false },
    testingProfile: { type: String, state: true },

    // Profiles filters
    profileQuery: { type: String, state: true },
    profileKindFilter: { type: String, state: true },

    // Grants filters
    grantQuery: { type: String, state: true },
    grantStatusFilter: { type: String, state: true },
    grantProfileFilter: { type: String, state: true },

    // Profile editor dialog
    editorOpen: { type: Boolean, state: true },
    editorMode: { type: String, state: true },
    editorDirty: { type: Boolean, state: true },
    editorError: { type: String, state: true },
    draftName: { type: String, state: true },
    draftKind: { type: String, state: true },
    draftDescription: { type: String, state: true },
    draftEnabled: { type: Boolean, state: true },
    draftConfig: { attribute: false },
    fieldErrors: { attribute: false },

    // Grant request dialog
    grantDlgOpen: { type: Boolean, state: true },
    grantDlgError: { type: String, state: true },
    grantFlowId: { type: String, state: true },
    grantProfileName: { type: String, state: true },
    grantCapabilities: { attribute: false },

    // Confirm dialog
    confirmState: { attribute: false },
  };

  declare activeTab: ConnectionsTab;
  declare loading: boolean;
  declare busy: boolean;
  declare errorMsg: string;
  declare profiles: ConnectionProfileRecord[];
  declare grants: ConnectionGrantRecord[];
  declare flows: Flow[];
  declare secrets: SecretMetadataRecord[];
  declare testOutput: ConnectionTestResult | null;
  declare testingProfile: string;

  declare profileQuery: string;
  declare profileKindFilter: string;

  declare grantQuery: string;
  declare grantStatusFilter: GrantStatusFilter;
  declare grantProfileFilter: string;

  declare editorOpen: boolean;
  declare editorMode: "create" | "edit";
  declare editorDirty: boolean;
  declare editorError: string;
  declare draftName: string;
  declare draftKind: ConnectionKind;
  declare draftDescription: string;
  declare draftEnabled: boolean;
  declare draftConfig: Record<string, unknown>;
  declare fieldErrors: Record<string, string>;

  declare grantDlgOpen: boolean;
  declare grantDlgError: string;
  declare grantFlowId: string;
  declare grantProfileName: string;
  declare grantCapabilities: string[];

  declare confirmState: PendingConfirm | null;

  static styles = css`
    :host {
      display: flex;
      flex-direction: column;
      gap: var(--jc-space-3, 12px);
      flex: 1 1 auto;
      min-block-size: 0;
      block-size: 100%;
    }
    .page-head {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: baseline;
      justify-content: space-between;
      gap: 4px 16px;
    }
    h1 {
      margin: 0;
      font-size: var(--jc-text-xl, 22px);
      line-height: 1.2;
    }
    .subtitle {
      margin: 0;
      font-size: 13px;
      color: var(--jc-text-muted);
    }
    .panel {
      flex: 1 1 auto;
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      overflow: hidden;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      padding: 12px 16px;
      gap: 10px;
    }
    jc-tabs {
      flex: 1 1 auto;
      min-block-size: 0;
    }
    .tab-body {
      flex: 1 1 auto;
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .toolbar {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 12px;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }
    .search-input {
      inline-size: min(260px, 100%);
    }
    .table-scroll {
      flex: 1 1 auto;
      min-block-size: 0;
      overflow: auto;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }
    thead th {
      position: sticky;
      inset-block-start: 0;
      z-index: 1;
      background: var(--jc-surface-2);
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid var(--jc-border);
      font-size: 12px;
      font-weight: 600;
      color: var(--jc-text-muted);
      white-space: nowrap;
    }
    tbody td {
      padding: 8px 10px;
      border-bottom: 1px solid var(--jc-border);
      vertical-align: middle;
    }
    tbody tr:last-child td {
      border-bottom: none;
    }
    tbody tr:hover td {
      background: color-mix(in srgb, var(--jc-surface-2) 55%, transparent);
    }
    .empty-row td {
      text-align: center;
      padding: 28px 12px;
      color: var(--jc-text-muted);
    }
    .mono {
      font-family: var(--jc-font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
      font-size: 12px;
    }
    .cell-main {
      font-weight: 600;
      color: var(--jc-text);
    }
    .cell-sub {
      font-size: 12px;
      color: var(--jc-text-muted);
      margin-top: 2px;
    }
    .actions-cell {
      white-space: nowrap;
    }
    .actions-wrap {
      display: inline-flex;
      align-items: center;
      gap: 4px;
    }
    .cap-list {
      display: flex;
      flex-wrap: wrap;
      gap: 4px;
    }
    .chip-btn {
      font: inherit;
      font-size: 12px;
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
      color: var(--jc-text);
      cursor: pointer;
    }
    .chip-btn:hover {
      border-color: var(--jc-accent);
      color: var(--jc-accent);
    }
    .filter-pill {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 2px 8px;
      border-radius: 999px;
      border: 1px solid color-mix(in srgb, var(--jc-accent) 40%, var(--jc-border));
      background: color-mix(in srgb, var(--jc-accent) 10%, var(--jc-surface));
      color: var(--jc-accent);
      font-size: 12px;
    }
    .filter-pill button {
      border: 0;
      background: transparent;
      color: inherit;
      cursor: pointer;
      padding: 0 2px;
      font-weight: 700;
      line-height: 1;
    }
    .seg {
      display: inline-flex;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      overflow: hidden;
    }
    .seg-btn {
      font: inherit;
      font-size: 12px;
      padding: 5px 10px;
      border: 0;
      background: var(--jc-surface);
      color: var(--jc-text-muted);
      cursor: pointer;
    }
    .seg-btn + .seg-btn {
      border-inline-start: 1px solid var(--jc-border);
    }
    .seg-btn.active {
      background: var(--jc-accent);
      color: var(--jc-accent-text, #fff);
      font-weight: 600;
    }
    select,
    .ctrl-input {
      font: inherit;
      font-size: 13px;
      color: var(--jc-text);
      background: var(--jc-surface);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      padding: 5px 8px;
      min-block-size: 30px;
      box-sizing: border-box;
    }
    select:focus-visible,
    .ctrl-input:focus-visible {
      outline: 2px solid var(--jc-accent);
      outline-offset: -1px;
    }
    select:disabled,
    .ctrl-input:disabled {
      opacity: 0.65;
      cursor: not-allowed;
    }
    .banner {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 8px 12px;
      border-radius: var(--jc-radius-sm, 4px);
      font-size: 13px;
      border: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
    }
    .banner-err {
      border-color: color-mix(in srgb, var(--jc-err, #b91c1c) 45%, var(--jc-border));
      background: color-mix(in srgb, var(--jc-err, #b91c1c) 10%, var(--jc-surface));
      color: var(--jc-err, #b91c1c);
    }
    .banner-ok {
      border-color: color-mix(in srgb, var(--jc-ok, #15803d) 45%, var(--jc-border));
      background: color-mix(in srgb, var(--jc-ok, #15803d) 10%, var(--jc-surface));
    }
    .info-banner {
      flex-shrink: 0;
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
    .detail-chips {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-top: 4px;
    }
    .dlg-form {
      display: grid;
      gap: 12px;
    }
    .form-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px 12px;
    }
    .span-2 {
      grid-column: 1 / -1;
    }
    .field {
      display: grid;
      gap: 3px;
      align-content: start;
    }
    .field-check {
      display: flex;
      align-items: center;
      min-block-size: 30px;
      padding-top: 16px;
    }
    .field-label {
      font-size: 12px;
      font-weight: 600;
      color: var(--jc-text);
    }
    .req {
      color: var(--jc-err, #b91c1c);
      margin-inline-start: 2px;
    }
    .field-hint {
      font-size: 11px;
      color: var(--jc-text-muted);
    }
    .field-err {
      font-size: 11px;
      color: var(--jc-err, #b91c1c);
    }
    .section-box {
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      padding: 10px 12px;
      display: grid;
      gap: 8px;
      background: color-mix(in srgb, var(--jc-surface-2) 35%, var(--jc-surface));
    }
    .section-title {
      margin: 0;
      font-size: 12px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--jc-text-muted);
    }
    .snippet-box {
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      background: var(--jc-surface-2);
      padding: 8px 10px;
      display: grid;
      gap: 6px;
    }
    .snippet-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    pre {
      margin: 0;
      font-family: var(--jc-font-mono, ui-monospace, SFMono-Regular, Menlo, monospace);
      font-size: 12px;
      line-height: 1.45;
      overflow-x: auto;
      white-space: pre-wrap;
    }
    .cap-grid {
      display: flex;
      flex-wrap: wrap;
      gap: 8px 14px;
      padding: 8px 10px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      background: var(--jc-surface-2);
    }
    .note-box {
      padding: 8px 10px;
      border-radius: var(--jc-radius-sm, 4px);
      border: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
      font-size: 12px;
      color: var(--jc-text-muted);
    }
    .warn-text {
      color: var(--jc-warn, #b45309);
      font-size: 12px;
      font-weight: 500;
    }
    .muted {
      color: var(--jc-text-muted);
      font-size: 12px;
    }
    @media (max-width: 640px) {
      .form-grid {
        grid-template-columns: 1fr;
      }
      .field-check {
        padding-top: 0;
      }
    }
  `;

  constructor() {
    super();
    this.activeTab = "profiles";
    this.loading = false;
    this.busy = false;
    this.errorMsg = "";
    this.profiles = [];
    this.grants = [];
    this.flows = [];
    this.secrets = [];
    this.testOutput = null;
    this.testingProfile = "";

    this.profileQuery = "";
    this.profileKindFilter = "all";

    this.grantQuery = "";
    this.grantStatusFilter = "all";
    this.grantProfileFilter = "";

    this.editorOpen = false;
    this.editorMode = "create";
    this.editorDirty = false;
    this.editorError = "";
    this.draftName = "";
    this.draftKind = "http";
    this.draftDescription = "";
    this.draftEnabled = true;
    this.draftConfig = defaultConfigForKind("http");
    this.fieldErrors = {};

    this.grantDlgOpen = false;
    this.grantDlgError = "";
    this.grantFlowId = "";
    this.grantProfileName = "";
    this.grantCapabilities = [];

    this.confirmState = null;
  }

  connectedCallback() {
    super.connectedCallback();
    void this.refresh();
  }

  private currentUserId(): string {
    return this.services?.session?.user?.get()?.id ?? "";
  }

  private toast(tone: "ok" | "err" | "info" | "warn", message: string) {
    this.services?.toasts?.push?.(message, tone);
  }

  private flowName(flowId: string): string {
    return this.flows.find((f) => f.id === flowId)?.name ?? flowId;
  }

  private profileKind(profileName: string): string {
    return this.profiles.find((p) => p.name === profileName)?.kind ?? "";
  }

  private grantCountForProfile(profileName: string): number {
    return this.grants.filter((g) => g.profile_name === profileName).length;
  }

  private async refresh() {
    this.loading = true;
    this.errorMsg = "";
    try {
      const [pRes, gRes, fRes, sRes] = await Promise.allSettled([
        this.services.api.listConnections(),
        this.services.api.listGrants(),
        this.services.api.listFlows({ limit: 200 }),
        this.services.api.listSecrets(),
      ]);

      const errs: string[] = [];
      if (pRes.status === "fulfilled") {
        this.profiles = pRes.value.items ?? [];
      } else {
        errs.push(pRes.reason instanceof Error ? pRes.reason.message : String(pRes.reason));
      }
      if (gRes.status === "fulfilled") {
        this.grants = gRes.value.items ?? [];
      } else {
        errs.push(gRes.reason instanceof Error ? gRes.reason.message : String(gRes.reason));
      }
      if (fRes.status === "fulfilled") {
        this.flows = fRes.value.items ?? [];
      }
      if (sRes.status === "fulfilled") {
        this.secrets = sRes.value.items ?? [];
      }
      if (errs.length > 0) {
        this.errorMsg = errs.join(" · ");
      }
    } finally {
      this.loading = false;
    }
  }

  private filteredProfiles(): ConnectionProfileRecord[] {
    const q = this.profileQuery.trim().toLowerCase();
    return this.profiles.filter((p) => {
      if (this.profileKindFilter !== "all" && p.kind !== this.profileKindFilter) return false;
      if (!q) return true;
      const endpoint = formatProfileEndpoint(p).toLowerCase();
      return (
        p.name.toLowerCase().includes(q) ||
        p.kind.toLowerCase().includes(q) ||
        (p.description ?? "").toLowerCase().includes(q) ||
        endpoint.includes(q)
      );
    });
  }

  private filteredGrants(): ConnectionGrantRecord[] {
    const q = this.grantQuery.trim().toLowerCase();
    return this.grants.filter((g) => {
      if (this.grantProfileFilter && g.profile_name !== this.grantProfileFilter) return false;
      const approved = g.approved_by.trim() !== "";
      if (this.grantStatusFilter === "pending" && approved) return false;
      if (this.grantStatusFilter === "approved" && !approved) return false;
      if (!q) return true;
      const fname = this.flowName(g.flow_id).toLowerCase();
      return (
        fname.includes(q) ||
        g.flow_id.toLowerCase().includes(q) ||
        g.profile_name.toLowerCase().includes(q) ||
        g.capabilities.some((c) => c.toLowerCase().includes(q))
      );
    });
  }

  private openCreateProfile() {
    this.editorMode = "create";
    this.draftName = "";
    this.draftKind = "http";
    this.draftDescription = "";
    this.draftEnabled = true;
    this.draftConfig = defaultConfigForKind("http");
    this.fieldErrors = {};
    this.editorError = "";
    this.editorDirty = false;
    this.editorOpen = true;
  }

  private openEditProfile(profile: ConnectionProfileRecord) {
    this.editorMode = "edit";
    this.draftName = profile.name;
    this.draftKind = isValidConnectionKind(profile.kind) ? profile.kind : "http";
    this.draftDescription = profile.description ?? "";
    this.draftEnabled = profile.enabled;
    this.draftConfig = { ...defaultConfigForKind(this.draftKind), ...(profile.config ?? {}) };
    this.fieldErrors = {};
    this.editorError = "";
    this.editorDirty = false;
    this.editorOpen = true;
  }

  private setDraftKind(kind: string) {
    if (!isValidConnectionKind(kind) || kind === this.draftKind) return;
    this.draftKind = kind;
    this.draftConfig = defaultConfigForKind(kind);
    this.fieldErrors = {};
    this.editorDirty = true;
  }

  private setDraftField(key: string, value: unknown) {
    this.draftConfig = { ...this.draftConfig, [key]: value };
    if (this.fieldErrors[key]) {
      const next = { ...this.fieldErrors };
      delete next[key];
      this.fieldErrors = next;
    }
    this.editorDirty = true;
  }

  private async saveProfile() {
    const cleanConfig = buildCleanConfig(this.draftKind, this.draftConfig);
    const check = validateConnectionDraft({
      name: this.draftName,
      kind: this.draftKind,
      config: cleanConfig,
    });
    if (!check.valid) {
      this.fieldErrors = check.errors;
      this.editorError = "Please fix the highlighted fields before saving.";
      return;
    }

    this.busy = true;
    this.editorError = "";
    try {
      await this.services.api.upsertConnection({
        name: this.draftName.trim(),
        kind: this.draftKind,
        description: this.draftDescription.trim() || undefined,
        enabled: this.draftEnabled,
        config: cleanConfig,
      });
      this.editorDirty = false;
      this.editorOpen = false;
      this.toast("ok", `Saved connection profile "${this.draftName.trim()}".`);
      await this.refresh();
    } catch (e) {
      this.editorError = e instanceof Error ? e.message : String(e);
    } finally {
      this.busy = false;
    }
  }

  private async runProbe(name: string) {
    this.errorMsg = "";
    this.testingProfile = name;
    try {
      this.testOutput = await this.services.api.testConnection(name);
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
    } finally {
      this.testingProfile = "";
    }
  }

  private requestDeleteProfile(profile: ConnectionProfileRecord) {
    const count = this.grantCountForProfile(profile.name);
    const extra = count > 0 ? ` This will also remove ${count} associated flow grant(s).` : "";
    this.confirmState = {
      heading: "Delete Connection Profile",
      message: `Delete connection profile "${profile.name}"?${extra}`,
      confirmLabel: "Delete Profile",
      variant: "danger",
      action: async () => {
        await this.services.api.deleteConnection(profile.name);
        if (this.testOutput?.profile === profile.name) {
          this.testOutput = null;
        }
        this.toast("ok", `Deleted connection profile "${profile.name}".`);
        await this.refresh();
      },
    };
  }

  private openProfileGrants(profileName: string) {
    this.grantProfileFilter = profileName;
    this.grantStatusFilter = "all";
    this.activeTab = "grants";
  }

  private openRequestGrantDialog() {
    const firstFlow = this.flows[0]?.id ?? "";
    const firstProfile = this.profiles[0]?.name ?? "";
    const firstKind = firstProfile ? this.profileKind(firstProfile) : "http";
    this.grantFlowId = firstFlow;
    this.grantProfileName = firstProfile;
    this.grantCapabilities = firstKind ? [capabilitiesForKind(firstKind)[0] ?? "read"] : [];
    this.grantDlgError = "";
    this.grantDlgOpen = true;
  }

  private onGrantProfileChange(profileName: string) {
    this.grantProfileName = profileName;
    const kind = this.profileKind(profileName);
    const available = capabilitiesForKind(kind);
    this.grantCapabilities = available.length > 0 ? [available[0]] : [];
  }

  private toggleGrantCapability(cap: string, checked: boolean) {
    const next = new Set(this.grantCapabilities);
    if (checked) next.add(cap);
    else next.delete(cap);
    this.grantCapabilities = [...next];
  }

  private async submitGrantRequest() {
    const flowId = this.grantFlowId.trim();
    const profileName = this.grantProfileName.trim();
    if (!flowId) {
      this.grantDlgError = "Select a flow.";
      return;
    }
    if (!profileName) {
      this.grantDlgError = "Select a connection profile.";
      return;
    }
    if (this.grantCapabilities.length === 0) {
      this.grantDlgError = "Select at least one capability.";
      return;
    }

    this.busy = true;
    this.grantDlgError = "";
    try {
      await this.services.api.requestGrant({
        flow_id: flowId,
        profile_name: profileName,
        capabilities: this.grantCapabilities,
      });
      this.grantDlgOpen = false;
      this.toast("ok", `Requested grant for "${this.flowName(flowId)}" → "${profileName}".`);
      await this.refresh();
    } catch (e) {
      this.grantDlgError = e instanceof Error ? e.message : String(e);
    } finally {
      this.busy = false;
    }
  }

  private requestApproveGrant(g: ConnectionGrantRecord) {
    const selfRequested = Boolean(g.requested_by && g.requested_by === this.currentUserId());
    const note = selfRequested
      ? " Note: you requested this grant; the server enforces four-eyes approval by a different administrator."
      : "";
    this.confirmState = {
      heading: "Approve Flow Grant",
      message: `Approve grant for flow "${this.flowName(g.flow_id)}" to access "${g.profile_name}" (${g.capabilities.join(", ")})?${note}`,
      confirmLabel: "Approve Grant",
      variant: "primary",
      action: async () => {
        await this.services.api.approveGrant(g.id);
        this.toast("ok", `Approved grant for "${this.flowName(g.flow_id)}" → "${g.profile_name}".`);
        await this.refresh();
      },
    };
  }

  private requestRevokeGrant(g: ConnectionGrantRecord) {
    this.confirmState = {
      heading: "Revoke Flow Grant",
      message: `Revoke grant allowing "${this.flowName(g.flow_id)}" to access "${g.profile_name}"?`,
      confirmLabel: "Revoke Grant",
      variant: "danger",
      action: async () => {
        await this.services.api.deleteGrant(g.id);
        this.toast("ok", `Revoked grant for "${this.flowName(g.flow_id)}" → "${g.profile_name}".`);
        await this.refresh();
      },
    };
  }

  private async runConfirm() {
    if (!this.confirmState) return;
    const action = this.confirmState.action;
    this.busy = true;
    this.errorMsg = "";
    try {
      await action();
      this.confirmState = null;
    } catch (e) {
      this.errorMsg = e instanceof Error ? e.message : String(e);
      this.confirmState = null;
    } finally {
      this.busy = false;
    }
  }

  private async copySnippet(snippet: string) {
    try {
      await navigator.clipboard?.writeText(snippet);
      this.toast("ok", "Copied Lua snippet to clipboard.");
    } catch {
      this.toast("warn", "Could not copy to clipboard.");
    }
  }

  private renderProbeBanner() {
    if (!this.testOutput) return nothing;
    const res = this.testOutput;
    const details = res.details ? Object.entries(res.details) : [];
    return html`
      <div class="banner ${res.ok ? "banner-ok" : "banner-err"}" role="status">
        <div>
          <div class="row">
            <jc-badge tone=${res.ok ? "ok" : "err"}>${res.ok ? "OK" : "Failed"}</jc-badge>
            <strong>${res.profile}</strong>
            <jc-badge tone="info">${connectionKindLabel(res.kind)}</jc-badge>
            <span>${res.message}</span>
            <span class="muted">${res.latency_ms} ms</span>
          </div>
          ${details.length > 0
            ? html`
                <div class="detail-chips">
                  ${details.map(([k, v]) => html`<jc-badge tone="neutral">${k}: ${v}</jc-badge>`)}
                </div>
              `
            : nothing}
        </div>
        <jc-button
          variant="ghost"
          size="sm"
          label="Dismiss test result"
          @click=${() => {
            this.testOutput = null;
          }}
        >
          <jc-icon name="x" .size=${14}></jc-icon>
        </jc-button>
      </div>
    `;
  }

  private renderProfilesTab(t: (k: Parameters<AppServices["i18n"]["t"]>[0]) => string) {
    const rows = this.filteredProfiles();
    return html`
      <div class="tab-body">
        <div class="toolbar">
          <div class="row">
            <jc-input
              class="search-input"
              compact
              placeholder="Search name, endpoint, description..."
              .value=${this.profileQuery}
              @jc-input=${(e: Event) => {
                this.profileQuery = (e as CustomEvent<{ value: string }>).detail.value;
              }}
            ></jc-input>
            <select
              aria-label="Filter by kind"
              .value=${this.profileKindFilter}
              @change=${(e: Event) => {
                this.profileKindFilter = (e.target as HTMLSelectElement).value;
              }}
            >
              <option value="all">All kinds</option>
              ${CONNECTION_KINDS.map((k) => html`<option value=${k.id}>${k.label}</option>`)}
            </select>
            <jc-button size="sm" ?disabled=${this.loading} @click=${() => void this.refresh()}>
              <jc-icon name="refresh" .size=${14}></jc-icon>
              Refresh
            </jc-button>
          </div>
          <jc-button variant="primary" size="sm" @click=${() => this.openCreateProfile()}>
            <jc-icon name="plus" .size=${14}></jc-icon>
            New Profile
          </jc-button>
        </div>

        ${this.renderProbeBanner()}

        <div class="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Kind</th>
                <th>Target / Endpoint</th>
                <th>Status</th>
                <th>Used By</th>
                <th>Rev / Updated</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${rows.length === 0
                ? html`
                    <tr class="empty-row">
                      <td colspan="7">
                        ${this.loading
                          ? "Loading connection profiles..."
                          : "No connection profiles match the current filter."}
                      </td>
                    </tr>
                  `
                : rows.map((p) => {
                    const count = this.grantCountForProfile(p.name);
                    const isDbReadOnly = p.kind === "db" && p.config?.read_only !== false;
                    return html`
                      <tr>
                        <td>
                          <div class="row">
                            <span class="cell-main mono">${p.name}</span>
                            ${isDbReadOnly ? html`<jc-badge tone="neutral">read-only</jc-badge>` : nothing}
                          </div>
                          ${p.description ? html`<div class="cell-sub">${p.description}</div>` : nothing}
                        </td>
                        <td>
                          <jc-badge tone="info">${connectionKindLabel(p.kind)}</jc-badge>
                        </td>
                        <td class="mono">${formatProfileEndpoint(p)}</td>
                        <td>
                          <jc-badge tone=${p.enabled ? "ok" : "neutral"}>
                            ${p.enabled ? "Enabled" : "Disabled"}
                          </jc-badge>
                        </td>
                        <td>
                          <button
                            type="button"
                            class="chip-btn"
                            title="View grants for ${p.name}"
                            @click=${() => this.openProfileGrants(p.name)}
                          >
                            ${count} ${count === 1 ? "grant" : "grants"}
                          </button>
                        </td>
                        <td>
                          <div>r${p.revision} · ${p.updated_by || "-"}</div>
                          <div class="cell-sub">${formatTimestampNs(p.updated_at_ns)}</div>
                        </td>
                        <td class="actions-cell">
                          <div class="actions-wrap">
                            <jc-button
                              size="sm"
                              ?loading=${this.testingProfile === p.name}
                              ?disabled=${this.testingProfile !== ""}
                              @click=${() => void this.runProbe(p.name)}
                            >
                              ${t("connections.test")}
                            </jc-button>
                            <jc-button size="sm" @click=${() => this.openEditProfile(p)}>
                              <jc-icon name="edit" .size=${13}></jc-icon>
                              Edit
                            </jc-button>
                            <jc-button
                              size="sm"
                              variant="ghost"
                              label="Delete ${p.name}"
                              @click=${() => this.requestDeleteProfile(p)}
                            >
                              <jc-icon name="trash" .size=${13}></jc-icon>
                            </jc-button>
                          </div>
                        </td>
                      </tr>
                    `;
                  })}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  private renderGrantsTab(t: (k: Parameters<AppServices["i18n"]["t"]>[0]) => string) {
    const rows = this.filteredGrants();
    const currentId = this.currentUserId();
    return html`
      <div class="tab-body">
        <div class="info-banner" role="note">
          <p>
            <strong>Flow Grants (Standing Runtime Permissions):</strong> Authorize a specific <strong>Flow</strong> (and its Lua scripts or connectors) to access a named <strong>Connection Profile</strong> with scoped capabilities (for example <code>read</code>, <code>write</code>, <code>send</code>, or <code>c_echo</code>). Once approved by a second user (<code>approved_by ≠ requested_by</code>), a grant remains active at runtime until explicitly revoked.
          </p>
          <p>
            <strong>Not the same as Administration → Approvals:</strong> Flow Grants control <em>which external systems a running flow may reach</em>. One-time four-eyes sign-off tickets for administrative or operational API actions (configured under <code>security.four_eyes</code>) are managed under <strong>Administration → Approvals</strong>.
          </p>
        </div>
        <div class="toolbar">
          <div class="row">
            <jc-input
              class="search-input"
              compact
              placeholder="Search flow, profile, capability..."
              .value=${this.grantQuery}
              @jc-input=${(e: Event) => {
                this.grantQuery = (e as CustomEvent<{ value: string }>).detail.value;
              }}
            ></jc-input>
            <div class="seg" role="group" aria-label="Grant status filter">
              ${(["all", "pending", "approved"] as GrantStatusFilter[]).map(
                (st) => html`
                  <button
                    type="button"
                    class="seg-btn ${this.grantStatusFilter === st ? "active" : ""}"
                    @click=${() => {
                      this.grantStatusFilter = st;
                    }}
                  >
                    ${st === "all" ? "All" : st === "pending" ? "Pending" : "Approved"}
                  </button>
                `,
              )}
            </div>
            ${this.grantProfileFilter
              ? html`
                  <span class="filter-pill">
                    profile: ${this.grantProfileFilter}
                    <button
                      type="button"
                      aria-label="Clear profile filter"
                      @click=${() => {
                        this.grantProfileFilter = "";
                      }}
                    >
                      ×
                    </button>
                  </span>
                `
              : nothing}
            <jc-button size="sm" ?disabled=${this.loading} @click=${() => void this.refresh()}>
              <jc-icon name="refresh" .size=${14}></jc-icon>
              Refresh
            </jc-button>
          </div>
          <jc-button
            variant="primary"
            size="sm"
            ?disabled=${this.profiles.length === 0}
            @click=${() => this.openRequestGrantDialog()}
          >
            <jc-icon name="plus" .size=${14}></jc-icon>
            Request Grant
          </jc-button>
        </div>

        <div class="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Flow</th>
                <th>Profile</th>
                <th>Capabilities</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              ${rows.length === 0
                ? html`
                    <tr class="empty-row">
                      <td colspan="5">
                        ${this.loading
                          ? "Loading flow grants..."
                          : "No flow grants match the current filter."}
                      </td>
                    </tr>
                  `
                : rows.map((g) => {
                    const approved = g.approved_by.trim() !== "";
                    const kind = this.profileKind(g.profile_name);
                    const selfRequested = Boolean(!approved && g.requested_by && g.requested_by === currentId);
                    return html`
                      <tr>
                        <td title=${g.flow_id}>
                          <div class="cell-main">${this.flowName(g.flow_id)}</div>
                          ${this.flowName(g.flow_id) !== g.flow_id
                            ? html`<div class="cell-sub mono">${g.flow_id}</div>`
                            : nothing}
                        </td>
                        <td>
                          <div class="row">
                            <span class="cell-main mono">${g.profile_name}</span>
                            ${kind ? html`<jc-badge tone="info">${connectionKindLabel(kind)}</jc-badge>` : nothing}
                          </div>
                        </td>
                        <td>
                          <div class="cap-list">
                            ${g.capabilities.map((c) => html`<jc-badge tone="neutral">${c}</jc-badge>`)}
                          </div>
                        </td>
                        <td>
                          ${approved
                            ? html`
                                <div class="row">
                                  <jc-badge tone="ok">Approved</jc-badge>
                                  <span class="muted">by ${g.approved_by}</span>
                                </div>
                              `
                            : html`
                                <div class="row">
                                  <jc-badge tone="warn">Pending</jc-badge>
                                  ${g.requested_by
                                    ? html`<span class="muted">req. by ${g.requested_by}</span>`
                                    : nothing}
                                  ${selfRequested
                                    ? html`<span class="warn-text">Requires other admin</span>`
                                    : nothing}
                                </div>
                              `}
                          <div class="cell-sub">${formatTimestampNs(g.created_at_ns)}</div>
                        </td>
                        <td class="actions-cell">
                          <div class="actions-wrap">
                            ${!approved
                              ? html`
                                  <jc-button
                                    size="sm"
                                    variant="primary"
                                    @click=${() => this.requestApproveGrant(g)}
                                  >
                                    ${t("connections.approveGrant")}
                                  </jc-button>
                                `
                              : nothing}
                            <jc-button
                              size="sm"
                              variant="ghost"
                              @click=${() => this.requestRevokeGrant(g)}
                            >
                              Revoke
                            </jc-button>
                          </div>
                        </td>
                      </tr>
                    `;
                  })}
            </tbody>
          </table>
        </div>
      </div>
    `;
  }

  private renderField(field: ConnectionFieldDef) {
    const val = this.draftConfig[field.key];
    const err = this.fieldErrors[field.key];
    if (field.type === "boolean") {
      const checked = typeof val === "boolean" ? val : Boolean(field.defaultValue);
      return html`
        <div class="field-check">
          <jc-checkbox
            variant="switch"
            label=${field.label}
            .checked=${checked}
            @jc-change=${(e: Event) => {
              this.setDraftField(field.key, (e as CustomEvent<{ checked: boolean }>).detail.checked);
            }}
          ></jc-checkbox>
        </div>
      `;
    }
    if (field.type === "select") {
      const selected = typeof val === "string" ? val : String(field.defaultValue ?? "");
      return html`
        <label class="field">
          <span class="field-label">
            ${field.label}${field.required ? html`<span class="req">*</span>` : nothing}
          </span>
          <select
            .value=${selected}
            @change=${(e: Event) => {
              this.setDraftField(field.key, (e.target as HTMLSelectElement).value);
            }}
          >
            ${(field.options ?? []).map((opt) => html`<option value=${opt.value}>${opt.label}</option>`)}
          </select>
          ${field.hint ? html`<span class="field-hint">${field.hint}</span>` : nothing}
          ${err ? html`<span class="field-err">${err}</span>` : nothing}
        </label>
      `;
    }
    const strVal = val === undefined || val === null ? "" : String(val);
    return html`
      <label class="field">
        <span class="field-label">
          ${field.label}${field.required ? html`<span class="req">*</span>` : nothing}
        </span>
        <input
          class="ctrl-input ${field.type === "secret_ref" ? "mono" : ""}"
          type=${field.type === "number" ? "number" : "text"}
          list=${field.type === "secret_ref" ? "jc-secret-refs" : nothing}
          placeholder=${field.placeholder ?? ""}
          .value=${strVal}
          @input=${(e: Event) => {
            this.setDraftField(field.key, (e.target as HTMLInputElement).value);
          }}
        />
        ${field.hint ? html`<span class="field-hint">${field.hint}</span>` : nothing}
        ${field.type === "secret_ref" && !field.hint
          ? html`<span class="field-hint">Reference as secret:&lt;name&gt; or \${secret:&lt;name&gt;}.</span>`
          : nothing}
        ${err ? html`<span class="field-err">${err}</span>` : nothing}
      </label>
    `;
  }

  private renderEditorDialog() {
    const schema = CONNECTION_FIELD_SCHEMAS[this.draftKind] ?? [];
    const unknownEntries = extractUnknownConfigEntries(this.draftKind, this.draftConfig);
    const snippet = luaSnippetForProfile({
      name: this.draftName.trim() || "profile_name",
      kind: this.draftKind,
    });

    return html`
      <jc-dialog
        size="lg"
        ?open=${this.editorOpen}
        .dirty=${this.editorDirty}
        heading=${this.editorMode === "create"
          ? "New Connection Profile"
          : `Edit Profile: ${this.draftName}`}
        @jc-close=${() => {
          this.editorOpen = false;
          this.editorDirty = false;
        }}
      >
        <div class="dlg-form">
          ${this.editorError ? html`<div class="banner banner-err">${this.editorError}</div>` : nothing}

          <div class="form-grid">
            <label class="field">
              <span class="field-label">Profile Name<span class="req">*</span></span>
              <input
                class="ctrl-input mono"
                type="text"
                placeholder="hisdb"
                ?disabled=${this.editorMode === "edit"}
                .value=${this.draftName}
                @input=${(e: Event) => {
                  this.draftName = (e.target as HTMLInputElement).value;
                  this.editorDirty = true;
                  if (this.fieldErrors.name) {
                    const next = { ...this.fieldErrors };
                    delete next.name;
                    this.fieldErrors = next;
                  }
                }}
              />
              <span class="field-hint">Lowercase identifier: a-z, 0-9, _ or -.</span>
              ${this.fieldErrors.name ? html`<span class="field-err">${this.fieldErrors.name}</span>` : nothing}
            </label>

            <label class="field">
              <span class="field-label">Connection Kind<span class="req">*</span></span>
              <select
                ?disabled=${this.editorMode === "edit"}
                .value=${this.draftKind}
                @change=${(e: Event) => this.setDraftKind((e.target as HTMLSelectElement).value)}
              >
                ${CONNECTION_KINDS.map((k) => html`<option value=${k.id}>${k.label}</option>`)}
              </select>
              <span class="field-hint">
                ${CONNECTION_KINDS.find((k) => k.id === this.draftKind)?.description ?? ""}
              </span>
            </label>

            <label class="field">
              <span class="field-label">Description</span>
              <input
                class="ctrl-input"
                type="text"
                placeholder="Optional note about target system"
                .value=${this.draftDescription}
                @input=${(e: Event) => {
                  this.draftDescription = (e.target as HTMLInputElement).value;
                  this.editorDirty = true;
                }}
              />
            </label>

            <div class="field-check">
              <jc-checkbox
                variant="switch"
                label="Profile enabled"
                .checked=${this.draftEnabled}
                @jc-change=${(e: Event) => {
                  this.draftEnabled = (e as CustomEvent<{ checked: boolean }>).detail.checked;
                  this.editorDirty = true;
                }}
              ></jc-checkbox>
            </div>
          </div>

          <datalist id="jc-secret-refs">
            ${this.secrets.map((s) => html`<option value=${`secret:${s.name}`}></option>`)}
          </datalist>

          ${SECTION_ORDER.map((section) => {
            const fields = schema.filter(
              (f) => f.section === section && (!f.showWhen || f.showWhen(this.draftConfig)),
            );
            if (fields.length === 0) return nothing;
            return html`
              <div class="section-box">
                <h3 class="section-title">${section}</h3>
                <div class="form-grid">${fields.map((f) => this.renderField(f))}</div>
              </div>
            `;
          })}

          ${unknownEntries.length > 0
            ? html`
                <div class="note-box">
                  Preserved extra config keys:
                  <span class="mono">${unknownEntries.map(([k]) => k).join(", ")}</span>
                </div>
              `
            : nothing}

          <div class="snippet-box">
            <div class="snippet-head">
              <span class="section-title">Lua Usage</span>
              <jc-button size="sm" variant="ghost" @click=${() => void this.copySnippet(snippet)}>
                <jc-icon name="copy" .size=${13}></jc-icon>
                Copy
              </jc-button>
            </div>
            <pre>${snippet}</pre>
          </div>
        </div>

        <jc-button
          slot="footer"
          variant="secondary"
          @click=${() => {
            this.editorOpen = false;
            this.editorDirty = false;
          }}
        >
          Cancel
        </jc-button>
        <jc-button
          slot="footer"
          variant="primary"
          ?loading=${this.busy}
          @click=${() => void this.saveProfile()}
        >
          Save Profile
        </jc-button>
      </jc-dialog>
    `;
  }

  private renderRequestGrantDialog() {
    const selectedKind = this.grantProfileName ? this.profileKind(this.grantProfileName) : "http";
    const availableCaps = capabilitiesForKind(selectedKind);

    return html`
      <jc-dialog
        ?open=${this.grantDlgOpen}
        heading="Request Flow Grant"
        @jc-close=${() => {
          this.grantDlgOpen = false;
        }}
      >
        <div class="dlg-form">
          ${this.grantDlgError ? html`<div class="banner banner-err">${this.grantDlgError}</div>` : nothing}

          <label class="field">
            <span class="field-label">Flow<span class="req">*</span></span>
            ${this.flows.length > 0
              ? html`
                  <select
                    .value=${this.grantFlowId}
                    @change=${(e: Event) => {
                      this.grantFlowId = (e.target as HTMLSelectElement).value;
                    }}
                  >
                    ${this.flows.map((f) => html`<option value=${f.id}>${f.name}</option>`)}
                  </select>
                `
              : html`
                  <input
                    class="ctrl-input mono"
                    type="text"
                    placeholder="flow_id"
                    .value=${this.grantFlowId}
                    @input=${(e: Event) => {
                      this.grantFlowId = (e.target as HTMLInputElement).value;
                    }}
                  />
                `}
          </label>

          <label class="field">
            <span class="field-label">Connection Profile<span class="req">*</span></span>
            <select
              .value=${this.grantProfileName}
              @change=${(e: Event) => this.onGrantProfileChange((e.target as HTMLSelectElement).value)}
            >
              ${this.profiles.map(
                (p) => html`<option value=${p.name}>${p.name} (${connectionKindLabel(p.kind)})</option>`,
              )}
            </select>
          </label>

          <div class="field">
            <span class="field-label">Capabilities<span class="req">*</span></span>
            <div class="cap-grid">
              ${availableCaps.map(
                (cap) => html`
                  <jc-checkbox
                    label=${cap}
                    .checked=${this.grantCapabilities.includes(cap)}
                    @jc-change=${(e: Event) => {
                      this.toggleGrantCapability(
                        cap,
                        (e as CustomEvent<{ checked: boolean }>).detail.checked,
                      );
                    }}
                  ></jc-checkbox>
                `,
              )}
            </div>
          </div>

          <div class="note-box">
            Grants start in <strong>Pending</strong> status and must be approved by a different administrator
            (four-eyes rule) before flows can use the profile.
          </div>
        </div>

        <jc-button
          slot="footer"
          variant="secondary"
          @click=${() => {
            this.grantDlgOpen = false;
          }}
        >
          Cancel
        </jc-button>
        <jc-button
          slot="footer"
          variant="primary"
          ?loading=${this.busy}
          @click=${() => void this.submitGrantRequest()}
        >
          Request Grant
        </jc-button>
      </jc-dialog>
    `;
  }

  private renderConfirmDialog() {
    const state = this.confirmState;
    return html`
      <jc-dialog
        ?open=${state !== null}
        heading=${state?.heading ?? ""}
        @jc-close=${() => {
          if (!this.busy) this.confirmState = null;
        }}
      >
        <p>${state?.message ?? ""}</p>
        <jc-button
          slot="footer"
          variant="secondary"
          ?disabled=${this.busy}
          @click=${() => {
            this.confirmState = null;
          }}
        >
          Cancel
        </jc-button>
        <jc-button
          slot="footer"
          variant=${state?.variant ?? "danger"}
          ?loading=${this.busy}
          @click=${() => void this.runConfirm()}
        >
          ${state?.confirmLabel ?? "Confirm"}
        </jc-button>
      </jc-dialog>
    `;
  }

  render() {
    const t = (k: Parameters<AppServices["i18n"]["t"]>[0]) => this.services?.i18n.t(k) ?? k;
    const pendingCount = this.grants.filter((g) => g.approved_by.trim() === "").length;
    const tabs = [
      { id: "profiles", label: `Connection Profiles (${this.profiles.length})` },
      {
        id: "grants",
        label:
          pendingCount > 0
            ? `Flow Grants (${this.grants.length} · ${pendingCount} pending)`
            : `Flow Grants (${this.grants.length})`,
      },
    ];

    return html`
      <div class="page-head">
        <h1>${t("connections.title")}</h1>
        <p class="subtitle">Reusable external endpoints and standing runtime Flow → Connection access grants (no inline secrets).</p>
      </div>

      <div class="panel">
        ${this.errorMsg ? html`<div class="banner banner-err">${this.errorMsg}</div>` : nothing}

        <jc-tabs
          label="Connections and grants sections"
          .tabs=${tabs}
          .activeId=${this.activeTab}
          @jc-tab-change=${(e: Event) => {
            this.activeTab = (e as CustomEvent<{ id: ConnectionsTab }>).detail.id;
          }}
        >
          ${this.activeTab === "profiles" ? this.renderProfilesTab(t) : this.renderGrantsTab(t)}
        </jc-tabs>
      </div>

      ${this.renderEditorDialog()}
      ${this.renderRequestGrantDialog()}
      ${this.renderConfirmDialog()}
    `;
  }
}

if (!customElements.get("jc-connections-view")) {
  customElements.define("jc-connections-view", JcConnectionsView);
}
