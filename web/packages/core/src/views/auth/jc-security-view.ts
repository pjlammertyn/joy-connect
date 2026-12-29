// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import type {
  AdminSessionView,
  Binding,
  Role,
  SessionHistoryEntry,
  SessionView,
  User,
} from "../../api/generated.js";
import {
  DEFAULT_DATA_TABLE_PAGE_SIZE,
  formatTableTimestamp,
  loadDataTablePrefs,
  type DataTableColumn,
  type DataTableSortDir,
} from "../../components/jc-data-table-helper.js";
import { appServicesContext, type AppServices } from "../../context/app-context.js";

const HISTORY_STORAGE_KEY = "jc:core:session-history-table:v1";

interface HistoryTableRow extends Record<string, unknown> {
  id: number;
  ts_ns: string;
  actor_name: string;
  action: string;
  action_label: string;
  outcome: string;
  ip: string;
  user_agent_class: string;
  detail: string;
}

const HISTORY_COLUMNS: readonly DataTableColumn<HistoryTableRow>[] = [
  {
    id: "ts_ns",
    label: "Time",
    defaultWidth: 175,
    sortable: true,
    render: (row) => formatTableTimestamp(row.ts_ns),
    title: (row) => row.ts_ns || "—",
  },
  {
    id: "actor_name",
    label: "User",
    defaultWidth: 150,
    sortable: true,
    render: (row) => html`<strong>${row.actor_name}</strong>`,
  },
  {
    id: "action",
    label: "Event",
    defaultWidth: 190,
    sortable: true,
    render: (row) => row.action_label,
    title: (row) => row.action,
  },
  {
    id: "outcome",
    label: "Outcome",
    defaultWidth: 110,
    sortable: true,
    render: (row) => {
      const tone = row.outcome === "success" ? "ok" : row.outcome === "denied" ? "warn" : "err";
      return html`<jc-badge tone=${tone}>${row.outcome}</jc-badge>`;
    },
  },
  { id: "ip", label: "IP", defaultWidth: 130, sortable: true },
  { id: "user_agent_class", label: "Client", defaultWidth: 120, sortable: true },
  { id: "detail", label: "Details", defaultWidth: 240, sortable: true },
];

type SecurityTab = "sessions" | "history" | "users";
type ScopeMode = "all" | "mine";

interface PendingConfirm {
  heading: string;
  message: string;
  confirmLabel: string;
  variant: "danger" | "primary";
  action: () => Promise<void>;
}

const ACTION_LABELS: Record<string, string> = {
  "auth.login": "Sign in",
  "auth.logout": "Sign out",
  "auth.session_revoke": "Session revoked",
  "session.revoke_all": "All sessions revoked",
  "auth.webauthn.login": "WebAuthn sign in",
  "auth.oidc.login": "OIDC sign in",
  "auth.ldap.login": "LDAP sign in",
  "auth.bootstrap": "Initial admin bootstrap",
  "auth.password_change": "Password changed",
  "user.revoke_sessions": "User sessions revoked",
  "user.revoke_all": "User sessions & tokens revoked",
};

function formatDateTime(raw?: string): string {
  if (!raw) return "-";
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toLocaleString();
}

function formatDetails(detail?: Record<string, unknown>): string {
  if (!detail) return "-";
  const entries = Object.entries(detail).filter(([, v]) => v !== undefined && v !== null && v !== "");
  if (entries.length === 0) return "-";
  return entries.map(([k, v]) => `${k}: ${String(v)}`).join(", ");
}

function isUserLocked(u: User): boolean {
  if (!u.locked_until) return false;
  return new Date(u.locked_until).getTime() > Date.now();
}

export class JcSecurityView extends SignalWatcher(LitElement) {
  static properties = {
    activeTab: { type: String, state: true },
    sessionScope: { type: String, state: true },
    historyScope: { type: String, state: true },
    historyQuery: { type: String, state: true },
    historyPage: { type: Number, state: true },
    historyPageSize: { type: Number, state: true },
    historyTotal: { type: Number, state: true },
    historySortKey: { type: String, state: true },
    historySortDir: { type: String, state: true },
    loading: { type: Boolean, state: true },
    mySessions: { attribute: false },
    allSessions: { attribute: false },
    history: { attribute: false },
    users: { attribute: false },
    roles: { attribute: false },
    userBindings: { attribute: false },
    addUserOpen: { type: Boolean, state: true },
    newUsername: { type: String, state: true },
    newPassword: { type: String, state: true },
    newRoles: { attribute: false },
    newMustChange: { type: Boolean, state: true },
    addUserError: { type: String, state: true },
    editRolesUser: { attribute: false },
    editRolesSelection: { attribute: false },
    editRolesError: { type: String, state: true },
    busy: { type: Boolean, state: true },
    confirmState: { attribute: false },
  };

  declare activeTab: SecurityTab;
  declare sessionScope: ScopeMode;
  declare historyScope: ScopeMode;
  declare historyQuery: string;
  declare historyPage: number;
  declare historyPageSize: number;
  declare historyTotal: number;
  declare historySortKey: string;
  declare historySortDir: DataTableSortDir;
  declare loading: boolean;
  declare mySessions: SessionView[];
  declare allSessions: AdminSessionView[];
  declare history: SessionHistoryEntry[];
  declare users: User[];
  declare roles: Role[];
  declare userBindings: Record<string, Binding[]>;
  declare addUserOpen: boolean;
  declare newUsername: string;
  declare newPassword: string;
  declare newRoles: string[];
  declare newMustChange: boolean;
  declare addUserError: string;
  declare editRolesUser: User | null;
  declare editRolesSelection: string[];
  declare editRolesError: string;
  declare busy: boolean;
  declare confirmState: PendingConfirm | null;

  private historySearchTimer: ReturnType<typeof setTimeout> | null = null;

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

  static styles = css`
    :host {
      display: flex;
      flex-direction: column;
      gap: var(--jc-space-4, 16px);
      flex: 1 1 auto;
      min-block-size: 0;
    }
    h1 {
      margin: 0;
      flex-shrink: 0;
    }
    .panel {
      flex: 1 1 auto;
      min-block-size: 0;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
      padding: 12px 16px;
      display: flex;
      flex-direction: column;
      gap: 10px;
      overflow: hidden;
    }
    jc-tabs {
      flex: 1 1 auto;
      min-block-size: 0;
    }
    .tab-fill {
      flex: 1 1 auto;
      min-block-size: 0;
      display: flex;
      flex-direction: column;
      gap: 10px;
      overflow: hidden;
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
    .table-scroll {
      flex: 1 1 auto;
      min-block-size: 0;
      overflow: auto;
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
      padding: 4px 10px;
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
    .notice {
      flex-shrink: 0;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 8px 12px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 5px);
      background: var(--jc-surface-2);
      font-size: 13px;
    }
    .muted {
      margin: 0;
      font-size: 13px;
      color: var(--jc-text-muted);
    }
    .err-box {
      padding: 6px 10px;
      border-radius: var(--jc-radius-sm, 4px);
      border: 1px solid color-mix(in srgb, var(--jc-danger, #b91c1c) 40%, var(--jc-border));
      background: color-mix(in srgb, var(--jc-danger, #b91c1c) 10%, var(--jc-surface));
      color: var(--jc-danger, #b91c1c);
      font-size: 12px;
    }
    .dlg-form {
      display: grid;
      gap: 12px;
    }
    .field-label {
      font-size: 13px;
      font-weight: 500;
      color: var(--jc-text);
    }
    .select-ctrl {
      display: grid;
      gap: 4px;
    }
    select {
      font: inherit;
      font-size: 13px;
      color: var(--jc-text);
      background: var(--jc-surface);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      padding: 6px 8px;
    }
    table.sec-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }
    table.sec-table th,
    table.sec-table td {
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid var(--jc-border);
      vertical-align: middle;
    }
    table.sec-table th {
      position: sticky;
      inset-block-start: 0;
      background: var(--jc-surface-2);
      color: var(--jc-text-muted);
      font-size: 12px;
      font-weight: 600;
      z-index: 1;
    }
    .ua-cell {
      max-inline-size: 220px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .history-search {
      inline-size: 240px;
      max-inline-size: 100%;
    }
    jc-data-table {
      flex: 1 1 auto;
      min-block-size: 200px;
    }
    .btn-icon {
      margin-inline-end: 4px;
    }
    .role-list {
      display: grid;
      gap: 6px;
      max-block-size: 220px;
      overflow: auto;
      padding: 8px;
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-sm, 4px);
      background: var(--jc-surface);
    }
    .role-item {
      display: flex;
      align-items: flex-start;
      gap: 8px;
      font-size: 13px;
      cursor: pointer;
    }
    .role-meta {
      display: grid;
      gap: 1px;
    }
    .role-desc {
      font-size: 12px;
      color: var(--jc-text-muted);
    }
    .role-badges {
      display: flex;
      flex-wrap: wrap;
      gap: 4px;
    }
  `;

  constructor() {
    super();
    const prefs = loadDataTablePrefs(
      HISTORY_STORAGE_KEY,
      HISTORY_COLUMNS,
      "ts_ns",
      "desc",
      DEFAULT_DATA_TABLE_PAGE_SIZE,
    );
    this.activeTab = "sessions";
    this.sessionScope = "all";
    this.historyScope = "all";
    this.historyQuery = "";
    this.historyPage = 1;
    this.historyPageSize = prefs.pageSize;
    this.historyTotal = 0;
    this.historySortKey = prefs.sortKey;
    this.historySortDir = prefs.sortDir;
    this.loading = false;
    this.mySessions = [];
    this.allSessions = [];
    this.history = [];
    this.users = [];
    this.roles = [];
    this.userBindings = {};
    this.addUserOpen = false;
    this.newUsername = "";
    this.newPassword = "";
    this.newRoles = ["viewer"];
    this.newMustChange = false;
    this.addUserError = "";
    this.editRolesUser = null;
    this.editRolesSelection = [];
    this.editRolesError = "";
    this.busy = false;
    this.confirmState = null;
  }

  disconnectedCallback() {
    if (this.historySearchTimer) {
      clearTimeout(this.historySearchTimer);
      this.historySearchTimer = null;
    }
    super.disconnectedCallback();
  }

  private get services(): AppServices | undefined {
    return this.svc.value;
  }

  private get canReadUsers(): boolean {
    return Boolean(this.services?.session.can("user:read"));
  }

  private get canWriteUsers(): boolean {
    return Boolean(this.services?.session.can("user:write"));
  }

  private get canWriteRoles(): boolean {
    return Boolean(this.services?.session.can("role:write"));
  }

  private get canRevokeAnySession(): boolean {
    return Boolean(this.services?.session.can("session:revoke_any"));
  }

  private get localAuthEnabled(): boolean {
    return Boolean(this.services?.session.me.get()?.local_auth_enabled);
  }

  connectedCallback() {
    super.connectedCallback();
    if (!this.canReadUsers) {
      this.sessionScope = "mine";
      this.historyScope = "mine";
    }
    void this.refreshActiveTab();
  }

  private async switchTab(tab: SecurityTab) {
    this.activeTab = tab;
    await this.refreshActiveTab();
  }

  private async refreshActiveTab() {
    const s = this.services;
    if (!s || !s.session.isAuthenticated.get()) return;
    this.loading = true;
    try {
      if (this.activeTab === "sessions") {
        if (this.canReadUsers && this.sessionScope === "all") {
          const res = await s.api.listAllSessions();
          this.allSessions = res.items ?? [];
        } else {
          const res = await s.api.listMySessions();
          this.mySessions = res.items ?? [];
        }
      } else if (this.activeTab === "history") {
        const params = {
          limit: this.historyPageSize,
          offset: Math.max(0, (this.historyPage - 1) * this.historyPageSize),
          sort_by: this.historySortKey,
          sort_dir: this.historySortDir,
          q: this.historyQuery.trim() || undefined,
        };
        const res =
          this.canReadUsers && this.historyScope === "all"
            ? await s.api.listSessionHistory(params)
            : await s.api.listMySessionHistory(params);
        const items = res.items ?? [];
        this.history = items;
        this.historyTotal = typeof res.total === "number" ? res.total : items.length;
      } else if (this.activeTab === "users" && this.canReadUsers) {
        const [usersRes, rolesRes] = await Promise.all([
          s.api.listUsers(),
          s.api.listRoles().catch(() => ({ items: [] })),
        ]);
        const users = usersRes.items ?? [];
        this.users = users;
        this.roles = rolesRes.items ?? [];
        const bindingEntries = await Promise.all(
          users.map(async (u) => {
            if (typeof s.api.getUserBindings !== "function") {
              return [u.id, [] as Binding[]] as const;
            }
            const res = await s.api.getUserBindings(u.id).catch(() => ({ items: [] as Binding[] }));
            return [u.id, res.items ?? []] as const;
          }),
        );
        this.userBindings = Object.fromEntries(bindingEntries);
      }
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Failed to load security data", "err");
    } finally {
      this.loading = false;
    }
  }

  private requestRevokeSession(id: string, isCurrent: boolean, isOwn: boolean, username?: string) {
    const s = this.services;
    if (!s) return;
    const label = isCurrent ? "Sign out" : "Revoke Session";
    this.confirmState = {
      heading: isCurrent ? "Sign out of current session" : `Revoke session${username ? ` for ${username}` : ""}`,
      message: isCurrent
        ? "This will end your current session and return you to the sign-in screen."
        : "The target session will be terminated immediately.",
      confirmLabel: label,
      variant: "danger",
      action: async () => {
        try {
          if (isOwn) {
            await s.api.revokeMySession(id);
          } else {
            await s.api.revokeAnySession(id);
          }
          if (isCurrent) {
            s.events.disconnect();
            s.flows.clear();
            s.session.clear();
            await s.router.navigate("/login", true);
            return;
          }
          await this.refreshActiveTab();
          s.toasts.push("Session revoked.", "ok");
        } catch (err) {
          s.toasts.push(err instanceof Error ? err.message : "Failed to revoke session", "err");
        }
      },
    };
  }

  private toggleRoleInList(list: string[], roleName: string, checked: boolean): string[] {
    if (checked) {
      return list.includes(roleName) ? list : [...list, roleName];
    }
    return list.filter((r) => r !== roleName);
  }

  private openAddUserDialog() {
    this.newUsername = "";
    this.newPassword = "";
    this.newRoles = this.roles.some((r) => r.name === "viewer") ? ["viewer"] : [];
    this.newMustChange = false;
    this.addUserError = "";
    this.addUserOpen = true;
  }

  private openEditRolesDialog(u: User) {
    const existing = this.userBindings[u.id] ?? [];
    this.editRolesUser = u;
    this.editRolesSelection = existing
      .filter((b) => !b.scope_kind || b.scope_kind === "global")
      .map((b) => b.role_name);
    this.editRolesError = "";
  }

  private async submitEditRoles(e?: Event) {
    e?.preventDefault();
    const s = this.services;
    const u = this.editRolesUser;
    if (!s || !u) return;
    this.busy = true;
    this.editRolesError = "";
    try {
      const existing = this.userBindings[u.id] ?? [];
      const preservedScoped = existing
        .filter((b) => b.scope_kind && b.scope_kind !== "global")
        .map((b) => ({
          role_name: b.role_name,
          scope_kind: b.scope_kind,
          scope_value: b.scope_value,
          flow_ids: b.flow_ids,
        }));
      const globalBindings = this.editRolesSelection.map((role_name) => ({
        role_name,
        scope_kind: "global",
      }));
      await s.api.putUserBindings(u.id, [...preservedScoped, ...globalBindings]);
      this.editRolesUser = null;
      this.editRolesSelection = [];
      await this.refreshActiveTab();
      s.toasts.push(`Updated roles for ${u.username}.`, "ok");
    } catch (err) {
      this.editRolesError = err instanceof Error ? err.message : "Failed to update roles.";
    } finally {
      this.busy = false;
    }
  }

  private async submitAddUser(e?: Event) {
    e?.preventDefault();
    const s = this.services;
    if (!s) return;
    const username = this.newUsername.trim();
    if (!username) {
      this.addUserError = "Username is required.";
      return;
    }
    if (this.newPassword.length < 12) {
      this.addUserError = "Password must be at least 12 characters.";
      return;
    }
    this.busy = true;
    this.addUserError = "";
    try {
      const created = await s.api.createUser({
        username,
        principal_type: "user",
        password: this.newPassword,
        must_change_password: this.newMustChange,
      });
      if (this.newRoles.length > 0 && this.canWriteRoles) {
        try {
          await s.api.putUserBindings(
            created.id,
            this.newRoles.map((role_name) => ({ role_name, scope_kind: "global" })),
          );
        } catch (bindErr) {
          s.toasts.push(
            bindErr instanceof Error ? `User created, but role binding failed: ${bindErr.message}` : "User created, role binding failed.",
            "warn",
          );
        }
      }
      this.addUserOpen = false;
      this.newUsername = "";
      this.newPassword = "";
      await this.refreshActiveTab();
      s.toasts.push(`Created user ${created.username}.`, "ok");
    } catch (err) {
      this.addUserError = err instanceof Error ? err.message : "Failed to create user.";
    } finally {
      this.busy = false;
    }
  }

  private requestDeleteUser(u: User) {
    const s = this.services;
    if (!s) return;
    this.confirmState = {
      heading: `Delete user "${u.username}"`,
      message: `Permanently remove user "${u.username}" and revoke all of their sessions and tokens? This cannot be undone.`,
      confirmLabel: "Delete User",
      variant: "danger",
      action: async () => {
        try {
          await s.api.deleteUser(u.id);
          await this.refreshActiveTab();
          s.toasts.push(`Deleted user ${u.username}.`, "ok");
        } catch (err) {
          s.toasts.push(err instanceof Error ? err.message : "Delete failed", "err");
        }
      },
    };
  }

  private requestToggleUserStatus(u: User) {
    const s = this.services;
    if (!s) return;
    const disabling = u.status === "active";
    this.confirmState = {
      heading: disabling ? `Disable user "${u.username}"` : `Enable user "${u.username}"`,
      message: disabling
        ? `Disabling "${u.username}" immediately revokes all active sessions and prevents sign-in.`
        : `Re-enable "${u.username}" so they can sign in again?`,
      confirmLabel: disabling ? "Disable" : "Enable",
      variant: disabling ? "danger" : "primary",
      action: async () => {
        try {
          if (disabling) {
            await s.api.disableUser(u.id);
          } else {
            await s.api.enableUser(u.id);
          }
          await this.refreshActiveTab();
          s.toasts.push(`User ${u.username} ${disabling ? "disabled" : "enabled"}.`, "ok");
        } catch (err) {
          s.toasts.push(err instanceof Error ? err.message : "Status update failed", "err");
        }
      },
    };
  }

  private async unlockUser(u: User) {
    const s = this.services;
    if (!s) return;
    try {
      await s.api.unlockUser(u.id);
      await this.refreshActiveTab();
      s.toasts.push(`Unlocked user ${u.username}.`, "ok");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Unlock failed", "err");
    }
  }

  private requestRevokeUserSessions(u: User) {
    const s = this.services;
    if (!s) return;
    this.confirmState = {
      heading: `Revoke all sessions for "${u.username}"`,
      message: `All active GUI sessions and API tokens for "${u.username}" will be revoked immediately.`,
      confirmLabel: "Revoke All",
      variant: "danger",
      action: async () => {
        try {
          await s.api.revokeUserSessions(u.id);
          await this.refreshActiveTab();
          s.toasts.push(`Revoked sessions for ${u.username}.`, "ok");
        } catch (err) {
          s.toasts.push(err instanceof Error ? err.message : "Revoke failed", "err");
        }
      },
    };
  }

  private renderSessionsTab() {
    const me = this.services?.session.me.get();
    const showAll = this.canReadUsers && this.sessionScope === "all";
    const rows = showAll
      ? this.allSessions
      : this.mySessions.map((sess) => ({
          ...sess,
          user_id: me?.principal_id ?? "",
          username: me?.username ?? "",
        }));

    return html`
      <div class="tab-fill">
        <div class="toolbar">
          <div class="row">
            ${this.canReadUsers
              ? html`
                  <div class="seg" role="group" aria-label="Session scope">
                    <button
                      type="button"
                      class=${this.sessionScope === "all" ? "seg-btn active" : "seg-btn"}
                      @click=${() => {
                        this.sessionScope = "all";
                        void this.refreshActiveTab();
                      }}
                    >
                      All Users
                    </button>
                    <button
                      type="button"
                      class=${this.sessionScope === "mine" ? "seg-btn active" : "seg-btn"}
                      @click=${() => {
                        this.sessionScope = "mine";
                        void this.refreshActiveTab();
                      }}
                    >
                      My Sessions
                    </button>
                  </div>
                `
              : nothing}
            <span class="muted">${rows.length} active session${rows.length === 1 ? "" : "s"}</span>
          </div>
          <jc-button size="sm" @click=${() => void this.refreshActiveTab()}>
            <jc-icon class="btn-icon" name="refresh" .size=${13}></jc-icon>Refresh
          </jc-button>
        </div>

        <div class="table-scroll">
          ${this.loading
            ? html`<jc-skeleton .lines=${4}></jc-skeleton>`
            : html`
                <table class="sec-table">
                  <thead>
                    <tr>
                      ${showAll ? html`<th>User</th>` : nothing}
                      <th>App</th>
                      <th>Auth</th>
                      <th>MFA</th>
                      <th>IP</th>
                      <th>Client</th>
                      <th>Created</th>
                      <th>Last Seen</th>
                      <th>Expires</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${rows.length === 0
                      ? html`<tr>
                          <td colspan=${showAll ? 10 : 9} class="muted">No active sessions.</td>
                        </tr>`
                      : rows.map((sess) => {
                          const isOwn = !showAll || sess.user_id === me?.principal_id;
                          const canRevoke = isOwn || this.canRevokeAnySession;
                          return html`
                            <tr>
                              ${showAll ? html`<td><strong>${sess.username}</strong></td>` : nothing}
                              <td>
                                <div class="row">
                                  <span>${sess.app}</span>
                                  ${sess.current ? html`<jc-badge tone="info">Current</jc-badge>` : nothing}
                                </div>
                              </td>
                              <td>${sess.auth_method}</td>
                              <td>
                                <jc-badge tone=${sess.mfa_satisfied ? "ok" : "warn"}>
                                  ${sess.mfa_satisfied ? "yes" : "no"}
                                </jc-badge>
                              </td>
                              <td>${sess.ip || "-"}</td>
                              <td class="ua-cell" title=${sess.user_agent || ""}>${sess.user_agent || "-"}</td>
                              <td>${formatDateTime(sess.created_at)}</td>
                              <td>${formatDateTime(sess.last_seen_at)}</td>
                              <td>${formatDateTime(sess.expires_at)}</td>
                              <td>
                                ${canRevoke
                                  ? html`<jc-button
                                      size="sm"
                                      variant="secondary"
                                      @click=${() =>
                                        this.requestRevokeSession(
                                          sess.id,
                                          sess.current,
                                          isOwn,
                                          showAll ? sess.username : undefined,
                                        )}
                                    >
                                      ${sess.current ? "Sign out" : "Revoke"}
                                    </jc-button>`
                                  : html`<span class="muted">-</span>`}
                              </td>
                            </tr>
                          `;
                        })}
                  </tbody>
                </table>
              `}
        </div>
      </div>
    `;
  }

  private renderHistoryTab() {
    const rows: HistoryTableRow[] = this.history.map((ev) => ({
      id: ev.id,
      ts_ns: ev.timestamp || "",
      actor_name: ev.actor_name || ev.actor_id || "-",
      action: ev.action,
      action_label: ACTION_LABELS[ev.action] ?? ev.action,
      outcome: ev.outcome,
      ip: ev.ip || "-",
      user_agent_class: ev.user_agent_class || "-",
      detail: formatDetails(ev.detail),
    }));

    return html`
      <div class="tab-fill">
        <div class="toolbar">
          <div class="row">
            ${this.canReadUsers
              ? html`
                  <div class="seg" role="group" aria-label="History scope">
                    <button
                      type="button"
                      class=${this.historyScope === "all" ? "seg-btn active" : "seg-btn"}
                      @click=${() => {
                        this.historyScope = "all";
                        this.historyPage = 1;
                        void this.refreshActiveTab();
                      }}
                    >
                      All Users
                    </button>
                    <button
                      type="button"
                      class=${this.historyScope === "mine" ? "seg-btn active" : "seg-btn"}
                      @click=${() => {
                        this.historyScope = "mine";
                        this.historyPage = 1;
                        void this.refreshActiveTab();
                      }}
                    >
                      My History
                    </button>
                  </div>
                `
              : nothing}
            <form
              @submit=${(e: SubmitEvent) => {
                e.preventDefault();
                if (this.historySearchTimer) {
                  clearTimeout(this.historySearchTimer);
                  this.historySearchTimer = null;
                }
                this.historyPage = 1;
                void this.refreshActiveTab();
              }}
            >
              <jc-input
                compact
                class="history-search"
                type="search"
                placeholder="Filter user, event, IP..."
                .value=${this.historyQuery}
                @jc-input=${(e: CustomEvent<{ value: string }>) => {
                  this.historyQuery = e.detail.value;
                  if (this.historySearchTimer) clearTimeout(this.historySearchTimer);
                  this.historySearchTimer = setTimeout(() => {
                    this.historySearchTimer = null;
                    this.historyPage = 1;
                    void this.refreshActiveTab();
                  }, 250);
                }}
              ></jc-input>
            </form>
            <span class="muted">${this.historyTotal} event${this.historyTotal === 1 ? "" : "s"}</span>
          </div>
          <jc-button size="sm" @click=${() => void this.refreshActiveTab()}>
            <jc-icon class="btn-icon" name="refresh" .size=${13}></jc-icon>Refresh
          </jc-button>
        </div>

        <jc-data-table
          caption="Session History"
          storageKey=${HISTORY_STORAGE_KEY}
          defaultSortKey="ts_ns"
          defaultSortDir="desc"
          rowKey="id"
          .columns=${HISTORY_COLUMNS as DataTableColumn<Record<string, unknown>>[]}
          .rows=${rows}
          .total=${this.historyTotal}
          .page=${this.historyPage}
          .pageSize=${this.historyPageSize}
          .sortKey=${this.historySortKey}
          .sortDir=${this.historySortDir}
          .loading=${this.loading}
          emptyText="No session history events found."
          @jc-sort-change=${(e: CustomEvent<{ sortKey: string; sortDir: DataTableSortDir }>) => {
            this.historySortKey = e.detail.sortKey;
            this.historySortDir = e.detail.sortDir;
            this.historyPage = 1;
            void this.refreshActiveTab();
          }}
          @jc-page-change=${(e: CustomEvent<{ page: number; pageSize: number }>) => {
            this.historyPage = e.detail.page;
            this.historyPageSize = e.detail.pageSize;
            void this.refreshActiveTab();
          }}
        ></jc-data-table>
      </div>
    `;
  }

  private renderUsersTab() {
    const s = this.services;
    const me = s?.session.me.get();
    const localOn = this.localAuthEnabled;
    const oidcOn = Boolean(me?.oidc_enabled);
    const ldapOn = Boolean(me?.ldap_enabled);
    const canManageLocal = localOn && this.canWriteUsers;

    return html`
      <div class="tab-fill">
        <div class="notice">
          <div class="row">
            <strong>Identity Providers:</strong>
            <jc-badge tone=${localOn ? "ok" : "info"}>
              Local DB: ${localOn ? "enabled" : "disabled"}
            </jc-badge>
            ${oidcOn ? html`<jc-badge tone="info">OIDC</jc-badge>` : nothing}
            ${ldapOn ? html`<jc-badge tone="info">LDAP</jc-badge>` : nothing}
          </div>
          ${!localOn
            ? html`<span class="muted">Accounts are managed externally; local user creation and removal are disabled.</span>`
            : nothing}
        </div>

        <div class="toolbar">
          <span class="muted">${this.users.length} user${this.users.length === 1 ? "" : "s"}</span>
          <div class="row">
            <jc-button size="sm" @click=${() => void this.refreshActiveTab()}>
              <jc-icon class="btn-icon" name="refresh" .size=${13}></jc-icon>Refresh
            </jc-button>
            ${canManageLocal
              ? html`<jc-button size="sm" variant="primary" @click=${() => this.openAddUserDialog()}>
                  <jc-icon class="btn-icon" name="plus" .size=${13}></jc-icon>Add User
                </jc-button>`
              : nothing}
          </div>
        </div>

        <div class="table-scroll">
          ${this.loading
            ? html`<jc-skeleton .lines=${4}></jc-skeleton>`
            : html`
                <table class="sec-table">
                  <thead>
                    <tr>
                      <th>Username</th>
                      <th>Auth Source</th>
                      <th>Roles</th>
                      <th>Status</th>
                      <th>MFA</th>
                      <th>Last Login</th>
                      <th>Created</th>
                      ${this.canWriteUsers || this.canWriteRoles || this.canRevokeAnySession ? html`<th>Actions</th>` : nothing}
                    </tr>
                  </thead>
                  <tbody>
                    ${this.users.length === 0
                      ? html`<tr>
                          <td colspan="8" class="muted">No users found.</td>
                        </tr>`
                      : this.users.map((u) => {
                          const isSelf = u.id === me?.principal_id;
                          const locked = isUserLocked(u);
                          const isLocal = u.auth_source === "local";
                          const bindings = this.userBindings[u.id] ?? [];
                          return html`
                            <tr>
                              <td>
                                <div class="row">
                                  <strong>${u.username}</strong>
                                  ${isSelf ? html`<jc-badge tone="info">You</jc-badge>` : nothing}
                                  ${u.principal_type === "service"
                                    ? html`<jc-badge tone="info">service</jc-badge>`
                                    : nothing}
                                </div>
                              </td>
                              <td><jc-badge tone="neutral">${u.auth_source}</jc-badge></td>
                              <td>
                                ${bindings.length === 0
                                  ? html`<span class="muted">None</span>`
                                  : html`<div class="role-badges">
                                      ${bindings.map(
                                        (b) => html`<jc-badge tone="info">
                                          ${b.role_name}${b.scope_kind && b.scope_kind !== "global" ? ` (${b.scope_kind})` : ""}
                                        </jc-badge>`,
                                      )}
                                    </div>`}
                              </td>
                              <td>
                                <div class="row">
                                  <jc-badge tone=${u.status === "disabled" ? "err" : "ok"}>${u.status}</jc-badge>
                                  ${locked ? html`<jc-badge tone="warn">Locked</jc-badge>` : nothing}
                                </div>
                              </td>
                              <td>
                                <jc-badge tone=${u.mfa_enabled ? "ok" : "warn"}>
                                  ${u.mfa_enabled ? "enabled" : "off"}
                                </jc-badge>
                              </td>
                              <td>${formatDateTime(u.last_login_at)}</td>
                              <td>${formatDateTime(u.created_at)}</td>
                              ${this.canWriteUsers || this.canWriteRoles || this.canRevokeAnySession
                                ? html`<td>
                                    <div class="row">
                                      ${localOn && this.canWriteRoles
                                        ? html`<jc-button
                                            size="sm"
                                            variant="secondary"
                                            @click=${() => this.openEditRolesDialog(u)}
                                          >
                                            Edit Roles
                                          </jc-button>`
                                        : nothing}
                                      ${this.canWriteUsers && locked
                                        ? html`<jc-button size="sm" variant="secondary" @click=${() => void this.unlockUser(u)}>
                                            Unlock
                                          </jc-button>`
                                        : nothing}
                                      ${this.canWriteUsers && !isSelf
                                        ? html`<jc-button
                                            size="sm"
                                            variant="secondary"
                                            @click=${() => this.requestToggleUserStatus(u)}
                                          >
                                            ${u.status === "active" ? "Disable" : "Enable"}
                                          </jc-button>`
                                        : nothing}
                                      ${this.canRevokeAnySession
                                        ? html`<jc-button
                                            size="sm"
                                            variant="secondary"
                                            @click=${() => this.requestRevokeUserSessions(u)}
                                          >
                                            Revoke Sessions
                                          </jc-button>`
                                        : nothing}
                                      ${canManageLocal && isLocal && !isSelf
                                        ? html`<jc-button
                                            size="sm"
                                            variant="danger"
                                            @click=${() => this.requestDeleteUser(u)}
                                          >
                                            <jc-icon class="btn-icon" name="trash" .size=${13}></jc-icon>Delete
                                          </jc-button>`
                                        : nothing}
                                    </div>
                                  </td>`
                                : nothing}
                            </tr>
                          `;
                        })}
                  </tbody>
                </table>
              `}
        </div>
      </div>
    `;
  }

  render() {
    const s = this.services;
    const tabs = [
      { id: "sessions", label: s?.i18n.t("security.tabs.sessions") ?? "Active Sessions" },
      { id: "history", label: s?.i18n.t("security.tabs.history") ?? "Session History" },
      ...(this.canReadUsers
        ? [{ id: "users", label: s?.i18n.t("security.tabs.users") ?? "Users" }]
        : []),
    ];

    return html`
      <h1>${s?.i18n.t("security.title") ?? "Security"}</h1>
      <div class="panel">
        <jc-tabs
          label="Security tabs"
          .tabs=${tabs}
          .activeId=${this.activeTab}
          @jc-tab-change=${(e: CustomEvent<{ id: SecurityTab }>) => void this.switchTab(e.detail.id)}
        >
          ${this.activeTab === "sessions" ? this.renderSessionsTab() : nothing}
          ${this.activeTab === "history" ? this.renderHistoryTab() : nothing}
          ${this.activeTab === "users" && this.canReadUsers ? this.renderUsersTab() : nothing}
        </jc-tabs>
      </div>

      <jc-dialog
        heading="Add Local User"
        ?open=${this.addUserOpen}
        @jc-close=${() => {
          this.addUserOpen = false;
        }}
      >
        <form id="add-user-form" class="dlg-form" @submit=${(e: Event) => void this.submitAddUser(e)}>
          <jc-input
            label="Username"
            placeholder="jdoe"
            .value=${this.newUsername}
            required
            @jc-input=${(e: CustomEvent<{ value: string }>) => {
              this.newUsername = e.detail.value;
              this.addUserError = "";
            }}
          ></jc-input>
          <jc-input
            label="Password"
            type="password"
            hint="Minimum 12 characters."
            .minlength=${12}
            .value=${this.newPassword}
            required
            @jc-input=${(e: CustomEvent<{ value: string }>) => {
              this.newPassword = e.detail.value;
              this.addUserError = "";
            }}
          ></jc-input>
          ${this.roles.length > 0 && this.canWriteRoles
            ? html`
                <div class="select-ctrl">
                  <span class="field-label">Roles (global)</span>
                  <div class="role-list" role="group" aria-label="Roles for new user">
                    ${this.roles.map(
                      (r) => html`
                        <label class="role-item">
                          <input
                            type="checkbox"
                            .checked=${this.newRoles.includes(r.name)}
                            @change=${(e: Event) => {
                              const checked = (e.target as HTMLInputElement).checked;
                              this.newRoles = this.toggleRoleInList(this.newRoles, r.name, checked);
                            }}
                          />
                          <span class="role-meta">
                            <strong>${r.name}</strong>
                            ${r.description ? html`<span class="role-desc">${r.description}</span>` : nothing}
                          </span>
                        </label>
                      `,
                    )}
                  </div>
                </div>
              `
            : nothing}
          <jc-checkbox
            label="Require password change on next login"
            .checked=${this.newMustChange}
            @jc-change=${(e: CustomEvent<{ checked: boolean }>) => {
              this.newMustChange = e.detail.checked;
            }}
          ></jc-checkbox>
          ${this.addUserError ? html`<div class="err-box" role="alert">${this.addUserError}</div>` : nothing}
        </form>
        <jc-button slot="footer" @click=${() => (this.addUserOpen = false)}>Cancel</jc-button>
        <jc-button
          slot="footer"
          variant="primary"
          ?disabled=${this.busy}
          @click=${() => {
            const f = this.shadowRoot?.querySelector<HTMLFormElement>("#add-user-form");
            f?.requestSubmit();
          }}
        >
          Create User
        </jc-button>
      </jc-dialog>

      <jc-dialog
        heading=${this.editRolesUser ? `Edit Roles — ${this.editRolesUser.username}` : "Edit Roles"}
        ?open=${Boolean(this.editRolesUser)}
        @jc-close=${() => {
          this.editRolesUser = null;
        }}
      >
        <form id="edit-roles-form" class="dlg-form" @submit=${(e: Event) => void this.submitEditRoles(e)}>
          <div class="select-ctrl">
            <span class="field-label">Roles (global)</span>
            <div class="role-list" role="group" aria-label="Roles for user">
              ${this.roles.length === 0
                ? html`<span class="muted">No roles available.</span>`
                : this.roles.map(
                    (r) => html`
                      <label class="role-item">
                        <input
                          type="checkbox"
                          .checked=${this.editRolesSelection.includes(r.name)}
                          @change=${(e: Event) => {
                            const checked = (e.target as HTMLInputElement).checked;
                            this.editRolesSelection = this.toggleRoleInList(
                              this.editRolesSelection,
                              r.name,
                              checked,
                            );
                          }}
                        />
                        <span class="role-meta">
                          <strong>${r.name}</strong>
                          ${r.description ? html`<span class="role-desc">${r.description}</span>` : nothing}
                        </span>
                      </label>
                    `,
                  )}
            </div>
          </div>
          ${this.editRolesError ? html`<div class="err-box" role="alert">${this.editRolesError}</div>` : nothing}
        </form>
        <jc-button slot="footer" @click=${() => (this.editRolesUser = null)}>Cancel</jc-button>
        <jc-button
          slot="footer"
          variant="primary"
          ?disabled=${this.busy}
          @click=${() => {
            const f = this.shadowRoot?.querySelector<HTMLFormElement>("#edit-roles-form");
            f?.requestSubmit();
          }}
        >
          Save Roles
        </jc-button>
      </jc-dialog>

      <jc-dialog
        heading=${this.confirmState?.heading ?? "Confirm"}
        ?open=${Boolean(this.confirmState)}
        @jc-close=${() => (this.confirmState = null)}
      >
        <p class="muted">${this.confirmState?.message ?? ""}</p>
        <jc-button slot="footer" @click=${() => (this.confirmState = null)}>Cancel</jc-button>
        <jc-button
          slot="footer"
          variant=${this.confirmState?.variant ?? "primary"}
          @click=${() => {
            const fn = this.confirmState?.action;
            this.confirmState = null;
            if (fn) void fn();
          }}
        >
          ${this.confirmState?.confirmLabel ?? "Confirm"}
        </jc-button>
      </jc-dialog>
    `;
  }
}

if (!customElements.get("jc-security-view")) {
  customElements.define("jc-security-view", JcSecurityView);
}
