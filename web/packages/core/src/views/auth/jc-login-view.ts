// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import { sanitizeReturnURL } from "../../auth/redirect.js";
import { appServicesContext, type AppServices } from "../../context/app-context.js";

export class JcLoginView extends SignalWatcher(LitElement) {
  static properties = {
    username: { type: String, state: true },
    password: { type: String, state: true },
    totpCode: { type: String, state: true },
    recoveryCode: { type: String, state: true },
    mfaRequired: { type: Boolean, state: true },
    useRecovery: { type: Boolean, state: true },
    errorMsg: { type: String, state: true },
    submitting: { type: Boolean, state: true },
  };

  declare username: string;
  declare password: string;
  declare totpCode: string;
  declare recoveryCode: string;
  declare mfaRequired: boolean;
  declare useRecovery: boolean;
  declare errorMsg: string;
  declare submitting: boolean;

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

  static styles = css`
    :host {
      display: grid;
      place-items: start center;
      padding-block-start: var(--jc-space-6, 24px);
    }
    .card {
      inline-size: 100%;
      max-inline-size: 420px;
      display: grid;
      gap: var(--jc-space-4, 16px);
      padding: var(--jc-space-6, 24px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-lg, 10px);
      background: var(--jc-surface);
      box-shadow: var(--jc-shadow-sm);
    }
    h1,
    h2 {
      margin: 0;
      font-size: var(--jc-text-xl, 20px);
    }
    form {
      display: grid;
      gap: var(--jc-space-3, 12px);
    }
    .err-banner {
      padding: 10px 12px;
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-err);
      color: var(--jc-err);
      font-size: var(--jc-text-sm, 13px);
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
  `;

  constructor() {
    super();
    this.username = "";
    this.password = "";
    this.totpCode = "";
    this.recoveryCode = "";
    this.mfaRequired = false;
    this.useRecovery = false;
    this.errorMsg = "";
    this.submitting = false;
  }

  private get services(): AppServices | undefined {
    return this.svc.value;
  }

  private async onSubmit(e: SubmitEvent) {
    e.preventDefault();
    const s = this.services;
    if (!s || this.submitting) return;
    this.errorMsg = "";
    this.submitting = true;

    try {
      const res = await s.session.login({
        username: this.username.trim(),
        password: this.password,
        totp_code: this.mfaRequired && !this.useRecovery ? this.totpCode.trim() : undefined,
        recovery_code: this.mfaRequired && this.useRecovery ? this.recoveryCode.trim() : undefined,
      });

      if (res.mfa_required) {
        this.mfaRequired = true;
        this.updateComplete.then(() => {
          this.shadowRoot?.querySelector<HTMLElement>("#mfa-step-heading")?.focus();
        });
        return;
      }

      this.password = "";
      this.totpCode = "";
      this.recoveryCode = "";
      s.events.connect();
      void s.flows.list().catch(() => undefined);
      if (res.restricted || s.session.restricted.get()) {
        await s.router.navigate("/account", true);
        return;
      }

      const cur = s.router.current.get();
      const params = new URLSearchParams(cur?.search ?? "");
      const fallback = s.app === "designer" ? "/flows" : "/";
      const target = sanitizeReturnURL(params.get("return"), fallback);
      await s.router.navigate(target, true);
    } catch (err) {
      this.errorMsg = err instanceof Error ? err.message : "Authentication failed.";
      if (this.mfaRequired) {
        this.totpCode = "";
        this.recoveryCode = "";
      } else {
        this.password = "";
      }
    } finally {
      this.submitting = false;
    }
  }

  render() {
    const s = this.services;
    const appLabel = s?.app === "designer" ? s.i18n.t("app.designer") : s?.i18n.t("app.viewer") ?? "Viewer";

    return html`
      <section class="card" aria-labelledby="login-heading">
        <h1 id="login-heading">${s?.i18n.t("auth.login") ?? "Sign in"} — ${appLabel}</h1>
        ${this.errorMsg
          ? html`<div class="err-banner" role="alert">${this.errorMsg}</div>`
          : nothing}
        <form @submit=${this.onSubmit}>
          <jc-input
            name="username"
            label=${s?.i18n.t("auth.username") ?? "Username"}
            .value=${this.username}
            autocomplete="username"
            required
            ?disabled=${this.mfaRequired}
            @jc-input=${(e: CustomEvent<{ value: string }>) => (this.username = e.detail.value)}
          ></jc-input>
          <jc-input
            name="password"
            type="password"
            label=${s?.i18n.t("auth.password") ?? "Password"}
            .value=${this.password}
            autocomplete="current-password"
            required
            ?disabled=${this.mfaRequired}
            @jc-input=${(e: CustomEvent<{ value: string }>) => (this.password = e.detail.value)}
          ></jc-input>

          ${this.mfaRequired
            ? html`
                <h2 id="mfa-step-heading" tabindex="-1">${s?.i18n.t("auth.mfa.title") ?? "Multi-Factor Verification"}</h2>
                ${this.useRecovery
                  ? html`<jc-input
                      name="recovery_code"
                      label=${s?.i18n.t("auth.mfa.recovery") ?? "Recovery code"}
                      .value=${this.recoveryCode}
                      required
                      @jc-input=${(e: CustomEvent<{ value: string }>) => (this.recoveryCode = e.detail.value)}
                    ></jc-input>`
                  : html`<jc-input
                      name="totp_code"
                      label=${s?.i18n.t("auth.mfa.code") ?? "Verification code (6 digits)"}
                      hint="Enter the 6-digit code from your authenticator app."
                      inputmode="numeric"
                      autocomplete="one-time-code"
                      pattern="[0-9]{6}"
                      .value=${this.totpCode}
                      required
                      @jc-input=${(e: CustomEvent<{ value: string }>) => (this.totpCode = e.detail.value)}
                    ></jc-input>`}
                <jc-button
                  variant="ghost"
                  size="sm"
                  @click=${() => (this.useRecovery = !this.useRecovery)}
                >
                  ${this.useRecovery ? "Use authenticator code" : "Use a recovery code instead"}
                </jc-button>
              `
            : nothing}

          <div class="actions">
            <jc-button type="submit" variant="primary" ?loading=${this.submitting}>
              ${s?.i18n.t("auth.login") ?? "Sign in"}
            </jc-button>
            ${s?.app === "designer"
              ? html`<jc-button
                  variant="ghost"
                  size="sm"
                  @click=${() => void s.router.navigate("/setup")}
                >
                  ${s.i18n.t("auth.setup")}
                </jc-button>`
              : nothing}
          </div>
        </form>
      </section>
    `;
  }
}

if (!customElements.get("jc-login-view")) {
  customElements.define("jc-login-view", JcLoginView);
}
