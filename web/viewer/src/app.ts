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

const VIEWER_NAV: NavItem[] = [
  { id: "dashboard", path: "/", icon: "dashboard", labelKey: "nav.dashboard" },
  { id: "workspaces", path: "/workspaces", icon: "map", labelKey: "nav.workspaces" },
  { id: "flows", path: "/flows", icon: "flow", labelKey: "nav.flows" },
  { id: "messages", path: "/messages", icon: "message", labelKey: "nav.messages", permission: "message:read_meta" },
  { id: "operations", path: "/operations", icon: "warn", labelKey: "nav.operations" },
  { id: "audit", path: "/audit", icon: "audit", labelKey: "nav.audit", permission: "audit:read" },
  { id: "security", path: "/security", icon: "shield", labelKey: "nav.security" },
];

const PUBLIC_ROUTES = new Set(["login"]);

export class JcViewerApp extends SignalWatcher(LitElement) {
  private readonly services: AppServices;
  private readonly provider: ContextProvider<Context<unknown, AppServices>, this>;

  static styles = css`
    :host {
      display: block;
      block-size: 100%;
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

    const routes: RouteDef[] = [
      {
        id: "dashboard",
        path: "/",
        title: "Operations Dashboard",
        guard: authGuard,
        load: () => import("./views/viewer-dashboard-view.js"),
      },
      {
        id: "flows",
        path: "/flows",
        title: "Read-Only Flows",
        guard: authGuard,
        load: () => import("./views/viewer-flows-view.js"),
      },
      {
        id: "flowDetail",
        path: "/flows/:id",
        title: "Flow Topology (Read-Only)",
        guard: authGuard,
        load: () => import("./views/viewer-flows-view.js"),
      },
      {
        id: "workspaces",
        path: "/workspaces",
        title: "Workspace Map (Read-Only)",
        guard: authGuard,
        load: () => import("./views/viewer-workspaces-view.js"),
      },
      {
        id: "operations",
        path: "/operations",
        title: "Operations & Storage (Read-Only)",
        guard: authGuard,
        load: () => import("./views/operations-view.js"),
      },
      {
        id: "messages",
        path: "/messages",
        title: "Live Message Browser",
        guard: authGuard,
        load: () => import("./views/messages-view.js"),
      },
      {
        id: "flowMessages",
        path: "/flows/:id/messages",
        title: "Flow Live Messages",
        guard: authGuard,
        load: () => import("./views/viewer-flows-view.js"),
      },
      {
        id: "audit",
        path: "/audit",
        title: "Audit Trail",
        guard: authGuard,
        load: () => import("./views/audit-view.js"),
      },
      {
        id: "security",
        path: "/security",
        title: "Security",
        guard: authGuard,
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
        id: "gallery",
        path: "/dev/gallery",
        title: "Component Gallery",
        load: () => import("../../packages/core/src/components/gallery.js"),
      },
      { id: "fallback", path: "*", title: "Dashboard", guard: () => "/" },
    ];
    this.services = createAppServices({ app: "viewer", routes });
    this.provider = new ContextProvider(this, {
      context: appServicesContext,
      initialValue: this.services,
    });

    this.services.shortcuts.register({
      id: "go-dashboard",
      chord: "mod+1",
      description: "Go to Dashboard",
      handler: () => void this.services.router.navigate("/"),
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
      if (cur?.route.id === "flows" || cur?.route.id === "dashboard") {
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
    const routeID = match?.route.id ?? "dashboard";

    switch (routeID) {
      case "login":
        return html`<jc-login-view></jc-login-view>`;
      case "account":
        return html`<jc-account-view></jc-account-view>`;
      case "security":
        return html`<jc-security-view></jc-security-view>`;
      case "flows":
        return html`<jc-viewer-flows-view></jc-viewer-flows-view>`;
      case "flowDetail":
        return html`<jc-viewer-flows-view .flowId=${match?.params.id ?? ""} .initialTab=${"canvas"}></jc-viewer-flows-view>`;
      case "workspaces":
        return html`<jc-viewer-workspaces-view></jc-viewer-workspaces-view>`;
      case "operations":
        return html`<jc-operations-view></jc-operations-view>`;
      case "messages":
        return html`<jc-messages-view></jc-messages-view>`;
      case "flowMessages":
        return html`<jc-viewer-flows-view .flowId=${match?.params.id ?? ""} .initialTab=${"messages"}></jc-viewer-flows-view>`;
      case "audit":
        return html`<jc-audit-view></jc-audit-view>`;
      case "gallery":
        return html`<jc-dev-gallery></jc-dev-gallery>`;
      default:
        return html`<jc-viewer-dashboard-view></jc-viewer-dashboard-view>`;
    }
  }

  render() {
    void this.provider;
    return html`<jc-app-shell .navItems=${VIEWER_NAV}>${this.renderView() ?? nothing}</jc-app-shell>`;
  }
}

if (!customElements.get("jc-viewer-app")) {
  customElements.define("jc-viewer-app", JcViewerApp);
}
