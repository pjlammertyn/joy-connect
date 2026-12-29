// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html } from "lit";
import type { IconName } from "../components/jc-icon.js";
import { appServicesContext, type AppServices } from "../context/app-context.js";
import type { MessageKey } from "../i18n/i18n.js";

export interface NavItem {
  id: string;
  path: string;
  icon: IconName;
  labelKey: MessageKey;
  permission?: string;
  role?: string;
}

export class JcAppShell extends SignalWatcher(LitElement) {
  static properties = {
    navItems: { attribute: false },
  };

  declare navItems: NavItem[];

  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

  static styles = css`
    :host {
      position: relative;
      display: flex;
      flex-direction: column;
      block-size: 100%;
      overflow: hidden;
      overflow: clip;
      background: var(--jc-bg);
      color: var(--jc-text);
    }
    header {
      flex-shrink: 0;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: var(--jc-space-3, 12px);
      padding: var(--jc-space-2, 8px) var(--jc-space-4, 16px);
      background: var(--jc-surface);
      border-block-end: 1px solid var(--jc-border);
      position: sticky;
      inset-block-start: 0;
      z-index: var(--jc-z-sticky, 10);
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 700;
    }
    .top-actions {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .account-btn[aria-current="page"] {
      border-radius: var(--jc-radius-md, 6px);
      background: color-mix(in srgb, var(--jc-accent) 14%, transparent);
    }
    .offline-banner {
      flex-shrink: 0;
      padding: 6px 16px;
      background: var(--jc-warn);
      color: #111111;
      font-size: var(--jc-text-xs, 12px);
      font-weight: 600;
    }
    .body {
      position: relative;
      flex: 1 1 auto;
      display: grid;
      grid-template-columns: 220px minmax(0, 1fr);
      grid-template-rows: minmax(0, 1fr);
      min-block-size: 0;
      overflow: hidden;
      overflow: clip;
    }
    nav {
      display: flex;
      flex-direction: column;
      gap: 4px;
      padding: var(--jc-space-3, 12px);
      border-inline-end: 1px solid var(--jc-border);
      background: var(--jc-surface);
      min-block-size: 0;
      overflow: auto;
      overscroll-behavior: contain;
    }
    nav a {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 8px 10px;
      border-radius: var(--jc-radius-md, 6px);
      color: var(--jc-text);
      text-decoration: none;
      font-size: var(--jc-text-sm, 13px);
      font-weight: 500;
    }
    nav a:hover {
      background: var(--jc-surface-2);
    }
    nav a[aria-current="page"] {
      background: var(--jc-accent);
      color: var(--jc-accent-text);
    }
    main {
      position: relative;
      display: flex;
      flex-direction: column;
      min-block-size: 0;
      padding: 10px 16px;
      overflow: auto;
      overscroll-behavior: contain;
    }
    @media (max-width: 760px) {
      .body {
        grid-template-columns: minmax(0, 1fr);
        grid-template-rows: auto minmax(0, 1fr);
      }
      nav {
        flex-direction: row;
        flex-wrap: wrap;
        border-inline-end: none;
        border-block-end: 1px solid var(--jc-border);
      }
    }
  `;

  constructor() {
    super();
    this.navItems = [];
  }

  private get services(): AppServices | undefined {
    return this.svc.value;
  }

  private onNavClick(e: Event, targetPath: string) {
    e.preventDefault();
    void this.services?.router.navigate(targetPath);
  }

  private toggleLocale() {
    const i18n = this.services?.i18n;
    if (!i18n) return;
    i18n.setLocale(i18n.locale.get() === "en" ? "nl" : "en");
  }

  render() {
    const s = this.services;
    if (!s) return html`<slot></slot>`;

    const current = s.router.current.get();
    const curPath = current?.pathname ?? "/";
    const streamState = s.events.state.get();
    const me = s.session.me.get();
    const theme = s.theme.theme.get();
    const loc = s.i18n.locale.get();

    const visibleNav = this.navItems.filter(
      (item) =>
        (!item.permission || s.session.can(item.permission)) &&
        (!item.role || s.session.hasRole(item.role)),
    );

    return html`
      <header>
        <div class="brand">
          <jc-icon name="flow" .size=${20}></jc-icon>
          <span>${s.i18n.t("app.name")}</span>
          <jc-badge tone="info">
            ${s.app === "designer" ? s.i18n.t("app.designer") : s.i18n.t("app.viewer")}
          </jc-badge>
        </div>
        <div class="top-actions">
          <jc-led
            state=${streamState === "connected"
              ? "running"
              : streamState === "reconnecting" || streamState === "connecting"
                ? "deploying"
                : "stopped"}
            label=${streamState === "connected"
              ? s.i18n.t("sse.connected")
              : streamState === "reconnecting"
                ? s.i18n.t("sse.reconnecting")
                : s.i18n.t("sse.disconnected")}
          ></jc-led>
          <jc-button
            size="sm"
            variant="ghost"
            label=${`${theme} theme (toggle)`}
            @click=${() => s.theme.cycleTheme()}
          >
            <jc-icon name=${theme === "dark" ? "moon" : "sun"} .size=${15}></jc-icon>
            <span>${theme}</span>
          </jc-button>
          <jc-button size="sm" variant="ghost" @click=${this.toggleLocale}>
            ${loc.toUpperCase()}
          </jc-button>
          ${me
            ? html`<jc-button
                  class="account-btn"
                  size="sm"
                  variant="ghost"
                  title=${s.i18n.t("nav.account")}
                  aria-current=${curPath === "/account" ? "page" : "false"}
                  @click=${() => void s.router.navigate("/account")}
                >
                  <jc-icon name="user" .size=${14}></jc-icon>
                  <span>${me.username || me.user?.username || "Account"}</span>
                </jc-button>
                <jc-button
                  size="sm"
                  variant="ghost"
                  label=${s.i18n.t("auth.logout")}
                  @click=${async () => {
                    s.events.disconnect();
                    s.flows.clear();
                    await s.session.logout();
                    await s.router.navigate("/login", true);
                  }}
                >
                  <jc-icon name="logout" .size=${15}></jc-icon>
                </jc-button>`
            : html`<jc-button
                size="sm"
                variant="primary"
                @click=${() => void s.router.navigate("/login")}
              >
                ${s.i18n.t("auth.login")}
              </jc-button>`}
        </div>
      </header>

      ${s.session.restricted.get()
        ? html`<div class="offline-banner" role="alert">
            ${s.i18n.t("auth.restricted.banner")}
          </div>`
        : ""}
      ${streamState === "reconnecting"
        ? html`<div class="offline-banner" role="status">${s.i18n.t("error.offline")}</div>`
        : ""}

      <div class="body">
        <nav aria-label="Primary navigation">
          ${visibleNav.map((item) => {
            const active =
              item.path === "/"
                ? curPath === "/"
                : curPath === item.path || curPath.startsWith(item.path + "/");
            return html`<a
              href=${item.path}
              aria-current=${active ? "page" : "false"}
              @click=${(e: Event) => this.onNavClick(e, item.path)}
            >
              <jc-icon .name=${item.icon} .size=${16}></jc-icon>
              <span>${s.i18n.t(item.labelKey)}</span>
            </a>`;
          })}
        </nav>
        <main id="main-content" tabindex="-1">
          <slot></slot>
        </main>
      </div>

      <jc-toast-host></jc-toast-host>
    `;
  }
}

if (!customElements.get("jc-app-shell")) {
  customElements.define("jc-app-shell", JcAppShell);
}
