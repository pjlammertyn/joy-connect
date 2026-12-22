// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import type { APIToken, SessionView, TOTPEnrollResponse } from "../../api/generated.js";
import { appServicesContext, type AppServices } from "../../context/app-context.js";

export class JcAccountView extends SignalWatcher(LitElement) {
  static properties = {
    sessions: { attribute: false },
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
    loading: { type: Boolean, state: true },
  };

  declare sessions: SessionView[];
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
  declare loading: boolean;

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

  static styles = css`
    :host {
      display: grid;
      gap: var(--jc-space-5, 20px);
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
  `;

  constructor() {
    super();
    this.sessions = [];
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
      const sessResp = await s.api.listMySessions();
      this.sessions = sessResp.items ?? [];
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

  private async disableTOTP() {
    const s = this.services;
    if (!s) return;
    try {
      await s.api.disableTOTP();
      this.recoveryCodes = [];
      await s.session.refreshMe();
      s.toasts.push("TOTP disabled.", "info");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Disable TOTP failed", "err");
    }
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

  private async revokeSession(id: string) {
    const s = this.services;
    if (!s) return;
    try {
      await s.api.revokeMySession(id);
      await this.loadAccountData();
      s.toasts.push("Session revoked.", "info");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Revoke failed", "err");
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

  private async revokeToken(id: string) {
    const s = this.services;
    if (!s) return;
    try {
      await s.api.revokeMyToken(id);
      await this.loadAccountData();
      s.toasts.push("Token revoked.", "info");
    } catch (err) {
      s.toasts.push(err instanceof Error ? err.message : "Revoke failed", "err");
    }
  }

  private copyText(text: string, label: string) {
    void navigator.clipboard?.writeText(text).catch(() => undefined);
    this.services?.toasts.push(`${label} copied to clipboard.`, "ok");
  }

  render() {
    const s = this.services;
    const user = s?.session.user.get();
    const restricted = Boolean(s?.session.restricted.get());

    return html`
      <h1>${s?.i18n.t("nav.account") ?? "Account & Security"}</h1>
      ${restricted
        ? html`<div class="alert" role="alert">
            ${s?.i18n.t("auth.restricted.banner") ?? "MFA enrollment required."}
          </div>`
        : nothing}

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
            ? html`<jc-button variant="danger" @click=${this.disableTOTP}>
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
      </section>

      <section>
        <h2>${s?.i18n.t("auth.sessions") ?? "Active Sessions"}</h2>
        ${this.loading
          ? html`<jc-skeleton .lines=${3}></jc-skeleton>`
          : html`<jc-table
              caption="My Active Sessions"
              .columns=${[
                { key: "app", header: "App" },
                { key: "ip", header: "IP" },
                { key: "mfa_satisfied", header: "MFA" },
                {
                  key: "actions",
                  header: "Actions",
                  render: (row: Record<string, unknown>) =>
                    html`<jc-button
                      size="sm"
                      variant="ghost"
                      @click=${() => void this.revokeSession(String(row.id))}
                    >
                      ${row.current ? "Sign out" : "Revoke"}
                    </jc-button>`,
                },
              ]}
              .rows=${this.sessions.map((sess) => ({
                id: sess.id,
                app: sess.app + (sess.current ? " (current)" : ""),
                ip: sess.ip || "-",
                mfa_satisfied: sess.mfa_satisfied ? "yes" : "no",
                current: sess.current,
              }))}
              emptyText="No active sessions."
            ></jc-table>`}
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
          <jc-table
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
                    @click=${() => void this.revokeToken(String(row.id))}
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
          ></jc-table>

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
            <jc-button slot="footer" variant="primary" @click=${() => {
              const f = this.shadowRoot?.querySelector<HTMLFormElement>("#create-tok-form");
              f?.requestSubmit();
            }}>
              Create Token
            </jc-button>
          </jc-dialog>
        </section>
      </jc-can>
    `;
  }
}

if (!customElements.get("jc-account-view")) {
  customElements.define("jc-account-view", JcAccountView);
}
