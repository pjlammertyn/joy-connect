// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import { appServicesContext, type AppServices } from "../../context/app-context.js";

export class JcSetupView extends SignalWatcher(LitElement) {
  static properties = {
    setupToken: { type: String, state: true },
    username: { type: String, state: true },
    password: { type: String, state: true },
    errorMsg: { type: String, state: true },
    submitting: { type: Boolean, state: true },
  };

  declare setupToken: string;
  declare username: string;
  declare password: string;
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
      max-inline-size: 460px;
      display: grid;
      gap: var(--jc-space-4, 16px);
      padding: var(--jc-space-6, 24px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-lg, 10px);
      background: var(--jc-surface);
    }
    h1 {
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
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
  `;

  constructor() {
    super();
    this.setupToken = "";
    this.username = "admin";
    this.password = "";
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
      await s.api.bootstrap({
        setup_token: this.setupToken.trim(),
        username: this.username.trim(),
        password: this.password,
      });
      s.toasts.push("Initial administrator created. Please sign in.", "ok");
      await s.router.navigate("/login", true);
    } catch (err) {
      this.errorMsg = err instanceof Error ? err.message : "Bootstrap failed.";
    } finally {
      this.submitting = false;
    }
  }

  render() {
    const s = this.services;
    return html`
      <section class="card" aria-labelledby="setup-heading">
        <h1 id="setup-heading">${s?.i18n.t("auth.setup") ?? "Initial Setup"}</h1>
        <p>Enter the one-time bootstrap setup token printed on first engine start.</p>
        ${this.errorMsg ? html`<div class="err-banner" role="alert">${this.errorMsg}</div>` : nothing}
        <form @submit=${this.onSubmit}>
          <jc-input
            name="setup_token"
            label=${s?.i18n.t("auth.setup.token") ?? "Bootstrap Setup Token"}
            .value=${this.setupToken}
            required
            @jc-input=${(e: CustomEvent<{ value: string }>) => (this.setupToken = e.detail.value)}
          ></jc-input>
          <jc-input
            name="username"
            label=${s?.i18n.t("auth.username") ?? "Username"}
            .value=${this.username}
            autocomplete="username"
            required
            @jc-input=${(e: CustomEvent<{ value: string }>) => (this.username = e.detail.value)}
          ></jc-input>
          <jc-input
            name="password"
            type="password"
            label=${s?.i18n.t("auth.password") ?? "Password"}
            hint="Use at least 12 characters with mixed case, numbers, and symbols."
            .value=${this.password}
            autocomplete="new-password"
            .minlength=${12}
            required
            @jc-input=${(e: CustomEvent<{ value: string }>) => (this.password = e.detail.value)}
          ></jc-input>
          <div class="actions">
            <jc-button type="submit" variant="primary" ?loading=${this.submitting}>
              Create Administrator
            </jc-button>
            <jc-button variant="ghost" size="sm" @click=${() => void s?.router.navigate("/login")}>
              Back to Sign in
            </jc-button>
          </div>
        </form>
      </section>
    `;
  }
}

if (!customElements.get("jc-setup-view")) {
  customElements.define("jc-setup-view", JcSetupView);
}
