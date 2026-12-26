// SPDX-License-Identifier: MPL-2.0

import { ContextProvider } from "@lit/context";
import { LitElement, html } from "lit";
import { describe, expect, it, vi } from "vitest";
import "../../../packages/core/src/components/index.js";
import {
  ApiClient,
  EventStream,
  FlowsStore,
  I18nService,
  Router,
  SessionStore,
  ShortcutsRegistry,
  ThemeStore,
  ToastStore,
  appServicesContext,
  type AppServices,
} from "../../../packages/core/src/index.js";
import "./viewer-dashboard-view.js";

function makeViewerServices(permissions: string[]): { services: AppServices; navigateSpy: ReturnType<typeof vi.fn> } {
  const api = new ApiClient({
    fetchFn: async (input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/system/info")) {
        return new Response(
          JSON.stringify({ server_id: "node-1", component: "engine", version: "1.0.0" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/system/health")) {
        return new Response(
          JSON.stringify({ status: "ok", sqlite: "ok", audit: "ok" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/api/v1/alerts/events")) {
        return new Response(
          JSON.stringify({
            items: [
              { id: "a1", rule_id: "r1", rule_name: "Lag", severity: "warning", message: "lag", value: 12, status: "open", fired_at_ns: 1 },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/api/v1/flows")) {
        return new Response(
          JSON.stringify({
            items: [
              { id: "f1", name: "ADT In", enabled: true, revision: 2, ui_revision: 1, definition_hash: "h1", created_at: "", updated_at: "", spec: { storage: {} } },
              { id: "f2", name: "Lab Out", enabled: false, revision: 1, ui_revision: 1, definition_hash: "h2", created_at: "", updated_at: "", spec: { storage: {} } },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
    },
  });

  const session = new SessionStore(api);
  session.me.set({
    principal_id: "u1",
    username: "viewer",
    principal_type: "user",
    auth_method: "session",
    restricted: false,
    csrf_token: "csrf",
    permissions,
  });
  session.permissions.set(permissions);
  const router = new Router([]);
  const navigateSpy = vi.spyOn(router, "navigate").mockResolvedValue(null);

  return {
    navigateSpy,
    services: {
      app: "viewer",
      api,
      events: new EventStream(),
      session,
      flows: new FlowsStore(api),
      toasts: new ToastStore(),
      theme: new ThemeStore(),
      i18n: new I18nService(),
      shortcuts: new ShortcutsRegistry(),
      router,
    },
  };
}

class DashboardTestHost extends LitElement {
  services!: AppServices;
  private provider!: ContextProvider<typeof appServicesContext>;

  override connectedCallback() {
    super.connectedCallback();
    if (!this.provider) {
      this.provider = new ContextProvider(this, {
        context: appServicesContext,
        initialValue: this.services,
      });
    }
  }

  override render() {
    return html`<jc-viewer-dashboard-view></jc-viewer-dashboard-view>`;
  }
}

if (!customElements.get("jc-dashboard-test-host")) {
  customElements.define("jc-dashboard-test-host", DashboardTestHost);
}

async function flush() {
  await Promise.resolve();
  await new Promise((r) => setTimeout(r, 20));
}

describe("jc-viewer-dashboard-view", () => {
  it("loads and renders metrics, LED health states, open alerts, and navigates on button clicks", async () => {
    const { services, navigateSpy } = makeViewerServices(["system:read", "audit:read", "flow:read"]);
    const host = document.createElement("jc-dashboard-test-host") as DashboardTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-viewer-dashboard-view") as LitElement;
    await flush();
    await view.updateComplete;

    const text = view.shadowRoot!.textContent ?? "";
    expect(text).toContain("Visible Flows");
    expect(text).toContain("1 enabled");
    expect(text).toContain("Status: ok");
    expect(text).toContain("node-1");
    expect(text).toContain("1 active");

    const leds = Array.from(view.shadowRoot!.querySelectorAll("jc-led"));
    expect(leds.length).toBe(2);
    expect(leds[0].getAttribute("state")).toBe("running");
    expect(leds[1].getAttribute("state")).toBe("running");

    // Trigger navigation buttons including audit button under jc-can
    const buttons = Array.from(view.shadowRoot!.querySelectorAll<HTMLElement>("jc-button"));
    const flowsBtn = buttons.find((b) => b.textContent?.includes("View Read-Only Flows"))!;
    const wsBtn = buttons.find((b) => b.textContent?.includes("Workspace"))!;
    const opsBtn = buttons.find((b) => b.textContent?.includes("Operations"))!;
    const auditBtn = buttons.find((b) => b.textContent?.includes("Open Audit Trail"))!;

    flowsBtn.click();
    wsBtn.click();
    opsBtn.click();
    auditBtn.click();

    expect(navigateSpy).toHaveBeenCalledWith("/flows");
    expect(navigateSpy).toHaveBeenCalledWith("/workspaces");
    expect(navigateSpy).toHaveBeenCalledWith("/operations");
    expect(navigateSpy).toHaveBeenCalledWith("/audit");
  });

  it("handles restricted accounts without system:read or audit:read gracefully", async () => {
    const { services } = makeViewerServices(["flow:read"]);
    const host = document.createElement("jc-dashboard-test-host") as DashboardTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-viewer-dashboard-view") as LitElement;
    await flush();
    await view.updateComplete;

    const text = view.shadowRoot!.textContent ?? "";
    expect(text).toContain("Status: restricted");

    const leds = Array.from(view.shadowRoot!.querySelectorAll("jc-led"));
    expect(leds[0].getAttribute("state")).toBe("undeployed");

    const can = view.shadowRoot!.querySelector("jc-can") as LitElement;
    await can.updateComplete;
    expect(can.shadowRoot!.querySelector("slot")).toBeNull();
  });
});
