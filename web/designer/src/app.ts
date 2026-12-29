// SPDX-License-Identifier: MPL-2.0

import { ContextProvider, type Context } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html, nothing } from "lit";
import {
  appServicesContext,
  createAppServices,
  type AppServices,
  type NavItem,
  type RouteDef,
  type RouteMatch,
} from "../../packages/core/src/index.js";

export const DESIGNER_NAV: NavItem[] = [
  { id: "workspaces", path: "/workspaces", icon: "map", labelKey: "nav.workspaces" },
  { id: "flows", path: "/flows", icon: "flow", labelKey: "nav.flows" },
  { id: "libraries", path: "/libraries", icon: "library", labelKey: "nav.libraries", permission: "library:read" },
  { id: "connections", path: "/connections", icon: "connection", labelKey: "nav.connections", permission: "connection:read" },
  { id: "admin", path: "/admin", icon: "settings", labelKey: "nav.admin", permission: "user:read" },
  { id: "audit", path: "/audit", icon: "audit", labelKey: "nav.audit", permission: "audit:read", role: "admin" },
  { id: "security", path: "/security", icon: "shield", labelKey: "nav.security", role: "admin" },
];

const PUBLIC_ROUTES = new Set(["login", "setup"]);

export class JcDesignerApp extends SignalWatcher(LitElement) {
  private readonly services: AppServices;
  private readonly provider: ContextProvider<Context<unknown, AppServices>, this>;

  static styles = css`
    :host {
      display: block;
      block-size: 100%;
    }
    section.stub {
      display: grid;
      gap: 8px;
      padding: var(--jc-space-4, 16px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
    }
  `;

  constructor() {
    super();
    const authGuard = (to: RouteMatch): boolean | string => {
      if (!this.services.session.initialized.get()) return true;
      if (PUBLIC_ROUTES.has(to.route.id)) return true;
      if (!this.services.session.isAuthenticated.get()) {
        return `/login?return=${encodeURIComponent(to.pathname + to.search)}`;
      }
      if (this.services.session.restricted.get() && to.route.id !== "account") {
        return "/account";
      }
      return true;
    };

    const adminGuard = (to: RouteMatch): boolean | string => {
      const auth = authGuard(to);
      if (auth !== true) return auth;
      if (!this.services.session.initialized.get()) return true;
      if (!this.services.session.hasRole("admin")) return "/flows";
      if (to.route.id === "audit" && !this.services.session.can("audit:read")) return "/flows";
      return true;
    };

    const routes: RouteDef[] = [
      { id: "home", path: "/", title: "Flows", guard: () => "/flows" },
      {
        id: "flows",
        path: "/flows",
        title: "Flows",
        guard: authGuard,
        load: () => import("./views/flow-list-view.js"),
      },
      {
        id: "flowDetail",
        path: "/flows/:id",
        title: "Flow Editor",
        guard: authGuard,
        load: () => import("./views/flow-editor-view.js"),
      },
      {
        id: "workspaces",
        path: "/workspaces",
        title: "Workspace Map",
        guard: authGuard,
        load: () => import("./views/workspaces-view.js"),
      },
      {
        id: "libraries",
        path: "/libraries",
        title: "Libraries",
        guard: authGuard,
        load: () => import("./views/libraries-view.js"),
      },
      {
        id: "connections",
        path: "/connections",
        title: "Connections",
        guard: authGuard,
        load: () => import("./views/connections-view.js"),
      },
      {
        id: "admin",
        path: "/admin",
        title: "Administration",
        guard: authGuard,
        load: () => import("./views/admin-view.js"),
      },
      {
        id: "audit",
        path: "/audit",
        title: "Audit Trail",
        guard: adminGuard,
        load: () => import("./views/audit-view.js"),
      },
      {
        id: "security",
        path: "/security",
        title: "Security",
        guard: adminGuard,
        load: () => import("../../packages/core/src/views/auth/jc-security-view.js"),
      },
      {
        id: "account",
        path: "/account",
        title: "Account",
        guard: authGuard,
        load: () => import("../../packages/core/src/views/auth/jc-account-view.js"),
      },
      {
        id: "login",
        path: "/login",
        title: "Sign In",
        load: () => import("../../packages/core/src/views/auth/jc-login-view.js"),
      },
      {
        id: "setup",
        path: "/setup",
        title: "Initial Setup",
        load: () => import("../../packages/core/src/views/auth/jc-setup-view.js"),
      },
      {
        id: "gallery",
        path: "/dev/gallery",
        title: "Component Gallery",
        load: () => import("../../packages/core/src/components/gallery.js"),
      },
      { id: "fallback", path: "*", title: "Flows", guard: () => "/flows" },
    ];
    this.services = createAppServices({ app: "designer", routes });
    this.provider = new ContextProvider(this, {
      context: appServicesContext,
      initialValue: this.services,
    });

    this.services.shortcuts.register({
      id: "go-flows",
      chord: "mod+1",
      description: "Go to Flows",
      handler: () => void this.services.router.navigate("/flows"),
    });
  }

  connectedCallback() {
    super.connectedCallback();
    void this.boot();
    window.addEventListener("keydown", this.onGlobalKey);
  }

  disconnectedCallback() {
    super.disconnectedCallback();
    window.removeEventListener("keydown", this.onGlobalKey);
    this.services.router.stop();
    this.services.events.disconnect();
  }

  private async boot() {
    await this.services.router.start();
    const me = await this.services.session.refreshMe();
    const cur = this.services.router.current.get();
    if (me) {
      this.services.events.connect();
      if (me.restricted && cur?.route.id !== "account") {
        await this.services.router.navigate("/account", true);
        return;
      }
      if (
        (cur?.route.id === "audit" &&
          (!this.services.session.hasRole("admin") || !this.services.session.can("audit:read"))) ||
        (cur?.route.id === "security" && !this.services.session.hasRole("admin"))
      ) {
        await this.services.router.navigate("/flows", true);
        return;
      }
      if (cur?.route.id === "flows") {
        void this.services.flows.list().catch(() => undefined);
      }
    } else if (cur && !PUBLIC_ROUTES.has(cur.route.id)) {
      await this.services.router.navigate(`/login?return=${encodeURIComponent(cur.pathname + cur.search)}`, true);
    }
  }

  private readonly onGlobalKey = (e: KeyboardEvent) => {
    this.services.shortcuts.handleKeyEvent(e);
  };

  private renderView() {
    const match = this.services.router.current.get();
    const routeID = match?.route.id ?? "flows";

    switch (routeID) {
      case "login":
        return html`<jc-login-view></jc-login-view>`;
      case "setup":
        return html`<jc-setup-view></jc-setup-view>`;
      case "account":
        return html`<jc-account-view></jc-account-view>`;
      case "security":
        if (!this.services.session.hasRole("admin")) {
          return html`<jc-flow-list-view></jc-flow-list-view>`;
        }
        return html`<jc-security-view></jc-security-view>`;
      case "flows":
        return html`<jc-flow-list-view></jc-flow-list-view>`;
      case "flowDetail":
        return html`<jc-flow-editor-view .flowId=${match?.params.id ?? ""}></jc-flow-editor-view>`;
      case "workspaces":
        return html`<jc-workspaces-view></jc-workspaces-view>`;
      case "libraries":
        return html`<jc-libraries-view></jc-libraries-view>`;
      case "connections":
        return html`<jc-connections-view></jc-connections-view>`;
      case "admin":
        return html`<jc-admin-view></jc-admin-view>`;
      case "audit":
        if (!this.services.session.hasRole("admin") || !this.services.session.can("audit:read")) {
          return html`<jc-flow-list-view></jc-flow-list-view>`;
        }
        return html`<jc-audit-view></jc-audit-view>`;
      case "gallery":
        return html`<jc-dev-gallery></jc-dev-gallery>`;
      default:
        return html`<section class="stub">
          <h1>${match?.route.title ?? "Designer"}</h1>
          <jc-empty-state
            heading="Scheduled for G1"
            description="Flow List, Outline/YAML/Revision Editor, Auth/MFA/Tokens, and Component Gallery are active in G0."
          ></jc-empty-state>
        </section>`;
    }
  }

  render() {
    void this.provider;
    return html`<jc-app-shell .navItems=${DESIGNER_NAV}>${this.renderView() ?? nothing}</jc-app-shell>`;
  }
}

if (!customElements.get("jc-designer-app")) {
  customElements.define("jc-designer-app", JcDesignerApp);
}
