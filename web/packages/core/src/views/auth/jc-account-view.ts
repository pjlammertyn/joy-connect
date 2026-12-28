// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import type { APIToken, TOTPEnrollResponse } from "../../api/generated.js";
import { appServicesContext, type AppServices } from "../../context/app-context.js";

interface PendingConfirm {
  heading: string;
  message: string;
  confirmLabel: string;
  variant: "danger" | "primary";
  action: () => Promise<void>;
}

export class JcAccountView extends SignalWatcher(LitElement) {
  static properties = {
    tokens: { attribute: false },
    pendingTOTP: { attribute: false },
    totpConfirmCode: { type: String, state: true },
    recoveryCodes: { attribute: false },
    currentPassword: { type: String, state: true },
    newPassword: { type: String, state: true },
    tokenDialogOpen: { type: Boolean, state: true },
    newTokenName: { type: String, state: true },
    newTokenScopes: { type: String, state: true },
    newTokenDays: { type: String, state: true },
    revealedToken: { type: String, state: true },
    confirmState: { attribute: false },
    loading: { type: Boolean, state: true },
  };

  declare tokens: APIToken[];
  declare pendingTOTP: TOTPEnrollResponse | null;
  declare totpConfirmCode: string;
  declare recoveryCodes: string[];
  declare currentPassword: string;
  declare newPassword: string;
  declare tokenDialogOpen: boolean;
  declare newTokenName: string;
  declare newTokenScopes: string;
  declare newTokenDays: string;
  declare revealedToken: string;
  declare confirmState: PendingConfirm | null;
  declare loading: boolean;

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

  static styles = css`
    :host {
      display: grid;
      gap: var(--jc-space-4, 16px);
      align-content: start;
    }
    section {
      display: grid;
      gap: var(--jc-space-3, 12px);
      padding: var(--jc-space-4, 16px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
    }
    h1,
    h2 {
      margin: 0;
    }
    form {
      display: grid;
      gap: 10px;
      max-inline-size: 420px;
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }
    .profile-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 12px;
    }
    .profile-field {
      display: grid;
      gap: 3px;
    }
    .field-label {
      font-size: 11px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--jc-text-muted);
    }
    .field-value {
      font-size: 14px;
      font-weight: 600;
    }
    .mono-box {
      padding: 10px 12px;
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-border);
      background: var(--jc-surface-2);
      font-family: var(--jc-font-mono);
      font-size: var(--jc-text-xs, 12px);
      overflow-wrap: anywhere;
    }
    .alert {
      padding: 10px 14px;
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-warn);
      color: var(--jc-warn);
      font-weight: 600;
    }
    .muted {
      margin: 0;
      font-size: 13px;
      color: var(--jc-text-muted);
    }
  `;

  constructor() {
    super();
    this.tokens = [];
    this.pendingTOTP = null;
    this.totpConfirmCode = "";
    this.recoveryCodes = [];
    this.currentPassword = "";
    this.newPassword = "";
    this.tokenDialogOpen = false;
    this.newTokenName = "";
    this.newTokenScopes = "";
    this.newTokenDays = "30";
    this.revealedToken = "";
    this.confirmState = null;
    this.loading = false;
  }

  private get services(): AppServices | undefined {
    return this.svc.value;
  }

  connectedCallback() {
    super.connectedCallback();
    void this.loadAccountData();
  }

  private async loadAccountData() {
    const s = this.services;
    if (!s || !s.session.isAuthenticated.get()) return;
    this.loading = true;
    try {
      if (s.session.can("token:own")) {
        const tokResp = await s.api.listMyTokens();
        this.tokens = tokResp.items ?? [];
      }
    } catch {
      // Restricted sessions may omit tokens; silently keep available panels.
    } finally {
      this.loading = false;
    }
  }

  private async beginTOTP() {
    const s = this.services;
    if (!s) return;
    try {
      this.pendingTOTP = await s.api.beginTOTPEnrollment();
      this.recoveryCodes = [];
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "TOTP start failed", "err");
    }
  }

  private async confirmTOTP(e: SubmitEvent) {
    e.preventDefault();
    const s = this.services;
    if (!s) return;
    try {
      const res = await s.api.confirmTOTPEnrollment(this.totpConfirmCode.trim());
      this.recoveryCodes = res.recovery_codes ?? [];
      this.pendingTOTP = null;
      this.totpConfirmCode = "";
      await s.session.refreshMe();
      await this.loadAccountData();
      s.toasts.push("TOTP enrolled. Store recovery codes safely.", "ok");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "TOTP verification failed", "err");
    }
  }

  private requestDisableTOTP() {
    const s = this.services;
    if (!s) return;
    this.confirmState = {
      heading: "Disable TOTP MFA",
      message: "Disabling TOTP removes your second-factor authentication requirement for future logins. Continue?",
      confirmLabel: "Disable TOTP",
      variant: "danger",
      action: async () => {
        try {
          await s.api.disableTOTP();
          this.recoveryCodes = [];
          await s.session.refreshMe();
          s.toasts.push("TOTP disabled.", "info");
        } catch (err) {
          s.toasts.push(err instanceof Error ? err.message : "Disable TOTP failed", "err");
        }
      },
    };
  }

  private async changePassword(e: SubmitEvent) {
    e.preventDefault();
    const s = this.services;
    if (!s) return;
    try {
      await s.api.changePassword({
        current_password: this.currentPassword,
        new_password: this.newPassword,
      });
      this.currentPassword = "";
      this.newPassword = "";
      s.toasts.push("Password updated.", "ok");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Password change failed", "err");
    }
  }

  private async createToken(e: SubmitEvent) {
    e.preventDefault();
    const s = this.services;
    if (!s) return;
    const scopes = this.newTokenScopes
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean);
    const ttl = Number(this.newTokenDays) || 30;
    try {
      const res = await s.api.createMyToken({
        name: this.newTokenName.trim(),
        scopes,
        ttl_days: ttl,
      });
      this.revealedToken = res.token_value;
      this.tokenDialogOpen = false;
      this.newTokenName = "";
      this.newTokenScopes = "";
      await this.loadAccountData();
      s.toasts.push("API token created. Copy the secret now; it is shown only once.", "ok");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Token creation failed", "err");
    }
  }

  private requestRevokeToken(id: string, name: string) {
    const s = this.services;
    if (!s) return;
    this.confirmState = {
      heading: `Revoke API Token "${name}"`,
      message: "Any integration using this token will immediately lose access. This cannot be undone.",
      confirmLabel: "Revoke Token",
      variant: "danger",
      action: async () => {
        try {
          await s.api.revokeMyToken(id);
          await this.loadAccountData();
          s.toasts.push("Token revoked.", "info");
        } catch (err) {
          s.toasts.push(err instanceof Error ? err.message : "Revoke failed", "err");
        }
      },
    };
  }

  private copyText(text: string, label: string) {
    void navigator.clipboard?.writeText(text).catch(() => undefined);
    this.services?.toasts.push(`${label} copied to clipboard.`, "ok");
  }

  render() {
    const s = this.services;
    const me = s?.session.me.get();
    const user = s?.session.user.get();
    const restricted = Boolean(s?.session.restricted.get());
    const authSource = user?.auth_source || me?.auth_method || "local";
    const isLocalUser = authSource === "local";
    const roles = (me?.bindings ?? []).map((b) =>
      b.scope_kind && b.scope_kind !== "global" ? `${b.role_name} (${b.scope_kind}:${b.scope_value ?? ""})` : b.role_name,
    );

    return html`
      <h1>${s?.i18n.t("nav.account") ?? "Account"}</h1>
      ${restricted
        ? html`<div class="alert" role="alert">
            ${s?.i18n.t("auth.restricted.banner") ?? "MFA enrollment required."}
          </div>`
        : nothing}

      <section>
        <div class="row">
          <h2>Profile</h2>
          <jc-button size="sm" variant="ghost" @click=${() => void s?.router.navigate("/security")}>
            View Security &amp; Sessions
          </jc-button>
        </div>
        <div class="profile-grid">
          <div class="profile-field">
            <span class="field-label">Username</span>
            <span class="field-value">${me?.username || user?.username || "-"}</span>
          </div>
          <div class="profile-field">
            <span class="field-label">Principal Type</span>
            <span class="field-value">${me?.principal_type || user?.principal_type || "user"}</span>
          </div>
          <div class="profile-field">
            <span class="field-label">Auth Source</span>
            <span><jc-badge tone="info">${authSource}</jc-badge></span>
          </div>
          <div class="profile-field">
            <span class="field-label">Status</span>
            <span>
              <jc-badge tone=${user?.status === "disabled" ? "err" : "ok"}>
                ${user?.status || "active"}
              </jc-badge>
            </span>
          </div>
          <div class="profile-field">
            <span class="field-label">Assigned Roles</span>
            <div class="row">
              ${roles.length === 0
                ? html`<span class="muted">None</span>`
                : roles.map((r) => html`<jc-badge tone="info">${r}</jc-badge>`)}
            </div>
          </div>
        </div>
      </section>

      <section>
        <h2>${s?.i18n.t("auth.mfa.title") ?? "Multi-Factor Authentication (TOTP)"}</h2>
        <div class="row">
          <jc-badge tone=${user?.mfa_enabled ? "ok" : "warn"}>
            ${user?.mfa_enabled ? "TOTP Enabled" : "TOTP Not Enrolled"}
          </jc-badge>
          ${!user?.mfa_enabled && !this.pendingTOTP
            ? html`<jc-button variant="primary" @click=${this.beginTOTP}>
                ${s?.i18n.t("auth.mfa.enroll") ?? "Enroll TOTP"}
              </jc-button>`
            : nothing}
          ${user?.mfa_enabled
            ? html`<jc-button variant="danger" @click=${() => this.requestDisableTOTP()}>
                ${s?.i18n.t("auth.mfa.disable") ?? "Disable TOTP"}
              </jc-button>`
            : nothing}
        </div>

        ${this.pendingTOTP
          ? html`
              <div class="mono-box">
                <div>Manual secret: ${this.pendingTOTP.secret}</div>
                <div>URI: ${this.pendingTOTP.otpauth_uri}</div>
              </div>
              <div class="row">
                <jc-button
                  size="sm"
                  @click=${() => this.copyText(this.pendingTOTP?.secret ?? "", "TOTP secret")}
                >
                  Copy Secret
                </jc-button>
                <jc-button
                  size="sm"
                  @click=${() => this.copyText(this.pendingTOTP?.otpauth_uri ?? "", "otpauth URI")}
                >
                  Copy otpauth URI
                </jc-button>
              </div>
              <form @submit=${this.confirmTOTP}>
                <jc-input
                  name="totp_confirm"
                  label=${s?.i18n.t("auth.mfa.code") ?? "Verification code (6 digits)"}
                  inputmode="numeric"
                  autocomplete="one-time-code"
                  pattern="[0-9]{6}"
                  .value=${this.totpConfirmCode}
                  required
                  @jc-input=${(e: CustomEvent<{ value: string }>) => (this.totpConfirmCode = e.detail.value)}
                ></jc-input>
                <jc-button type="submit" variant="primary">
                  ${s?.i18n.t("auth.mfa.confirm") ?? "Confirm TOTP"}
                </jc-button>
              </form>
            `
          : nothing}

        ${this.recoveryCodes.length > 0
          ? html`
              <div class="mono-box" role="status">
                <strong>Recovery codes (shown once):</strong>
                <div>${this.recoveryCodes.join("  ")}</div>
              </div>
              <jc-button
                size="sm"
                @click=${() => this.copyText(this.recoveryCodes.join("\n"), "Recovery codes")}
              >
                Copy Recovery Codes
              </jc-button>
            `
          : nothing}
      </section>

      <section>
        <h2>${s?.i18n.t("auth.password.change") ?? "Change password"}</h2>
        ${isLocalUser
          ? html`
              <form @submit=${this.changePassword}>
                <jc-input
                  name="current_password"
                  type="password"
                  label=${s?.i18n.t("auth.password.current") ?? "Current password"}
                  autocomplete="current-password"
                  .value=${this.currentPassword}
                  required
                  @jc-input=${(e: CustomEvent<{ value: string }>) => (this.currentPassword = e.detail.value)}
                ></jc-input>
                <jc-input
                  name="new_password"
                  type="password"
                  label=${s?.i18n.t("auth.password.new") ?? "New password"}
                  hint="Use at least 12 characters with mixed case, numbers, and symbols."
                  autocomplete="new-password"
                  .minlength=${12}
                  .value=${this.newPassword}
                  required
                  @jc-input=${(e: CustomEvent<{ value: string }>) => (this.newPassword = e.detail.value)}
                ></jc-input>
                <jc-button type="submit" variant="secondary">
                  ${s?.i18n.t("auth.password.change") ?? "Change password"}
                </jc-button>
              </form>
            `
          : html`<p class="muted">
              Your password is managed by your external identity provider (${authSource.toUpperCase()}).
            </p>`}
      </section>

      <jc-can permission="token:own">
        <section>
          <div class="row">
            <h2>${s?.i18n.t("auth.tokens") ?? "Personal API Tokens"}</h2>
            <jc-button
              variant="primary"
              size="sm"
              @click=${() => {
                this.newTokenScopes = s?.session.permissions.get().filter((p) => !p.startsWith("gui:")).join(", ") ?? "";
                this.tokenDialogOpen = true;
              }}
            >
              Create Token
            </jc-button>
          </div>
          ${this.revealedToken
            ? html`<div class="mono-box" role="status">
                <strong>New Token (shown once):</strong> ${this.revealedToken}
                <jc-button size="sm" @click=${() => this.copyText(this.revealedToken, "API token")}>
                  Copy
                </jc-button>
              </div>`
            : nothing}
          ${this.loading
            ? html`<jc-skeleton .lines=${3}></jc-skeleton>`
            : html`<jc-table
                caption="Personal API Tokens"
                .columns=${[
                  { key: "name", header: "Name" },
                  { key: "expires_at", header: "Expires" },
                  {
                    key: "actions",
                    header: "Actions",
                    render: (row: Record<string, unknown>) =>
                      html`<jc-button
                        size="sm"
                        variant="danger"
                        @click=${() => this.requestRevokeToken(String(row.id), String(row.name))}
                      >
                        Revoke
                      </jc-button>`,
                  },
                ]}
                .rows=${this.tokens.map((t) => ({
                  id: t.id,
                  name: t.name,
                  expires_at: t.expires_at || "never",
                }))}
                emptyText="No personal API tokens created."
              ></jc-table>`}

          <jc-dialog
            heading="Create Personal API Token"
            .open=${this.tokenDialogOpen}
            @jc-close=${() => (this.tokenDialogOpen = false)}
          >
            <form id="create-tok-form" @submit=${this.createToken}>
              <jc-input
                label="Token name"
                .value=${this.newTokenName}
                required
                @jc-input=${(e: CustomEvent<{ value: string }>) => (this.newTokenName = e.detail.value)}
              ></jc-input>
              <jc-input
                label="Scopes (comma-separated)"
                hint="gui:* scopes are forbidden on API tokens."
                .value=${this.newTokenScopes}
                required
                @jc-input=${(e: CustomEvent<{ value: string }>) => (this.newTokenScopes = e.detail.value)}
              ></jc-input>
              <jc-input
                label="TTL (days)"
                inputmode="numeric"
                .value=${this.newTokenDays}
                required
                @jc-input=${(e: CustomEvent<{ value: string }>) => (this.newTokenDays = e.detail.value)}
              ></jc-input>
            </form>
            <jc-button slot="footer" @click=${() => (this.tokenDialogOpen = false)}>Cancel</jc-button>
            <jc-button
              slot="footer"
              variant="primary"
              @click=${() => {
                const f = this.shadowRoot?.querySelector<HTMLFormElement>("#create-tok-form");
                f?.requestSubmit();
              }}
            >
              Create Token
            </jc-button>
          </jc-dialog>
        </section>
      </jc-can>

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

if (!customElements.get("jc-account-view")) {
  customElements.define("jc-account-view", JcAccountView);
}
