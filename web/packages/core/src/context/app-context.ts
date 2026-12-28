// SPDX-License-Identifier: MPL-2.0

import { createContext } from "@lit/context";
import { ApiClient } from "../api/client.js";
import { EventStream } from "../api/events.js";
import { I18nService } from "../i18n/i18n.js";
import { Router, type RouteDef } from "../router/router.js";
import { ShortcutsRegistry } from "../shortcuts/shortcuts.js";
import { FlowsStore } from "../stores/flows.js";
import { SessionStore } from "../stores/session.js";
import { ThemeStore } from "../stores/theme.js";
import { ToastStore } from "../stores/toasts.js";

export type AppKind = "designer" | "viewer";

export interface AppServices {
  readonly app: AppKind;
  readonly api: ApiClient;
  readonly events: EventStream;
  readonly session: SessionStore;
  readonly flows: FlowsStore;
  readonly toasts: ToastStore;
  readonly theme: ThemeStore;
  readonly i18n: I18nService;
  readonly shortcuts: ShortcutsRegistry;
  readonly router: Router;
}

export const appServicesContext = createContext<AppServices>("jc-app-services");

export function createAppServices(opts: {
  app: AppKind;
  routes: RouteDef[];
}): AppServices {
  let routerRef: Router | null = null;
  const api = new ApiClient({
    onUnauthorized: () => {
      events.disconnect();
      flows.clear();
      session.clear();
      const loc =
        typeof window !== "undefined" ? `${window.location.pathname}${window.location.search}` : "/";
      if (!loc.startsWith("/login") && routerRef) {
        void routerRef.navigate(`/login?return=${encodeURIComponent(loc)}`, true);
      }
    },
  });
  const session = new SessionStore(api);
  const events = new EventStream();
  const flows = new FlowsStore(api, { deployedOnly: opts.app === "viewer" });
  const toasts = new ToastStore();
  const theme = new ThemeStore();
  const i18n = new I18nService();
  const shortcuts = new ShortcutsRegistry();
  const router = new Router(opts.routes);
  routerRef = router;

  events.subscribe("resync", () => {
    flows.markStale();
  });
  events.subscribe("flow.created", (p) => flows.applyEvent("flow.created", p));
  events.subscribe("flow.updated", (p) => flows.applyEvent("flow.updated", p));
  events.subscribe("flow.deleted", (p) => flows.applyEvent("flow.deleted", p));
  events.subscribe("flow.deployed", (p) => flows.applyEvent("flow.deployed", p));
  events.subscribe("flow.undeployed", (p) => flows.applyEvent("flow.undeployed", p));

  return {
    app: opts.app,
    api,
    events,
    session,
    flows,
    toasts,
    theme,
    i18n,
    shortcuts,
    router,
  };
}
