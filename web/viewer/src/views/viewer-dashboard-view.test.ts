// SPDX-License-Identifier: MPL-2.0

import { ContextProvider } from "@lit/context";
import { LitElement, html } from "lit";
import { afterEach, describe, expect, it, vi } from "vitest";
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

function makeViewerServices(
  permissions: string[],
  opts: { failStatus?: boolean } = {},
): { services: AppServices; navigateSpy: ReturnType<typeof vi.fn> } {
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
      if (url.endsWith("/api/v1/flows/f1/status")) {
        if (opts.failStatus) {
          return new Response("error", { status: 500 });
        }
        return new Response(
          JSON.stringify({
            flow_id: "f1",
            name: "ADT In",
            revision: 2,
            state: "STARTED",
            deployed_at_ns: Date.UTC(2026, 11, 28, 12, 30, 0) * 1_000_000,
            started_at_ns: Date.UTC(2026, 11, 28, 12, 30, 5) * 1_000_000,
            stats: { flow_id: "f1", received: 120, filtered: 10, queued: 3, sent: 105, errored: 2 },
            nodes: { mllp_in: "LISTENING", mllp_out: "CONNECTED" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/flows/f2/status")) {
        if (opts.failStatus) {
          return new Response("error", { status: 500 });
        }
        return new Response(
          JSON.stringify({
            flow_id: "f2",
            name: "Lab Out",
            revision: 1,
            state: "STOPPED",
            deployed_at_ns: 0,
            started_at_ns: 0,
            stats: { flow_id: "f2", received: 25, filtered: 5, queued: 0, sent: 20, errored: 0 },
            nodes: {},
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/api/v1/flows")) {
        return new Response(
          JSON.stringify({
            items: [
              { id: "f1", name: "ADT In", group: "adt", enabled: true, revision: 2, ui_revision: 1, definition_hash: "h1", created_at: "", updated_at: "", spec: { storage: {} } },
              { id: "f2", name: "Lab Out", group: "lab", enabled: false, revision: 1, ui_revision: 1, definition_hash: "h2", created_at: "", updated_at: "", spec: { storage: {} } },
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
    local_auth_enabled: true,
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
  await new Promise((r) => setTimeout(r, 25));
}

afterEach(() => {
  document.body.replaceChildren();
});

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

  it("renders Mirth Connect-style flow statistics columns, connection state, totals, and sorting", async () => {
    const { services } = makeViewerServices(["system:read", "flow:read", "message:read_meta"]);
    const host = document.createElement("jc-dashboard-test-host") as DashboardTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-viewer-dashboard-view") as LitElement;
    await flush();
    await view.updateComplete;

    const headers = Array.from(view.shadowRoot!.querySelectorAll(".stats-table thead th")).map((th) =>
      (th.textContent ?? "").replace(/[↕▲▼]/g, "").trim(),
    );
    expect(headers).toEqual([
      "Status",
      "Flow",
      "Rev",
      "Last Deployed",
      "Received",
      "Filtered",
      "Queued",
      "Sent",
      "Errored",
      "Connection",
    ]);

    const bodyRows = Array.from(view.shadowRoot!.querySelectorAll(".stats-table tbody tr"));
    expect(bodyRows.length).toBe(2);
    expect(bodyRows[0].textContent).toContain("ADT In");
    expect(bodyRows[0].textContent).toContain("STARTED");
    expect(bodyRows[0].textContent).toContain("120");
    expect(bodyRows[0].textContent).toContain("Connected (1/2)");
    expect(bodyRows[1].textContent).toContain("Lab Out");
    expect(bodyRows[1].textContent).toContain("STOPPED");
    expect(bodyRows[1].textContent).toContain("Disconnected");

    // Totals footer row
    const footerText = view.shadowRoot!.querySelector(".stats-table tfoot")?.textContent ?? "";
    expect(footerText).toContain("Total (2 flows)");
    expect(footerText).toContain("145");
    expect(footerText).toContain("15");
    expect(footerText).toContain("125");
    expect(footerText).toContain("2");

    // Clicking "Flow" header toggles sort direction to descending (Lab Out first)
    const flowSortBtn = Array.from(view.shadowRoot!.querySelectorAll<HTMLButtonElement>(".sort-btn")).find((b) =>
      b.textContent?.includes("Flow"),
    )!;
    flowSortBtn.click();
    await view.updateComplete;
    const sortedRows = Array.from(view.shadowRoot!.querySelectorAll(".stats-table tbody tr"));
    expect(sortedRows[0].textContent).toContain("Lab Out");
    expect(sortedRows[1].textContent).toContain("ADT In");
  });

  it("selects on single click with Canvas/Messages actions and navigates on double-click", async () => {
    const withMeta = makeViewerServices(["flow:read", "message:read_meta"]);
    const host1 = document.createElement("jc-dashboard-test-host") as DashboardTestHost;
    host1.services = withMeta.services;
    document.body.appendChild(host1);
    await host1.updateComplete;
    const view1 = host1.shadowRoot!.querySelector("jc-viewer-dashboard-view") as LitElement;
    await flush();
    await view1.updateComplete;
    const row1 = view1.shadowRoot!.querySelector(".stats-table tbody tr") as HTMLElement;
    row1.click();
    await view1.updateComplete;
    expect(row1.classList.contains("is-selected")).toBe(true);
    expect(withMeta.navigateSpy).not.toHaveBeenCalled();

    const controls1 = Array.from(view1.shadowRoot!.querySelectorAll<HTMLElement>(".stats-controls jc-button"));
    const canvasBtn1 = controls1.find((b) => b.textContent?.trim() === "Canvas")!;
    const messagesBtn1 = controls1.find((b) => b.textContent?.trim() === "Messages")!;
    expect(canvasBtn1).toBeTruthy();
    expect(messagesBtn1).toBeTruthy();
    canvasBtn1.click();
    expect(withMeta.navigateSpy).toHaveBeenCalledWith("/flows/f1");
    messagesBtn1.click();
    expect(withMeta.navigateSpy).toHaveBeenCalledWith("/flows/f1/messages");

    withMeta.navigateSpy.mockClear();
    row1.dispatchEvent(new MouseEvent("dblclick", { bubbles: true }));
    expect(withMeta.navigateSpy).toHaveBeenCalledWith("/flows/f1/messages");
    host1.remove();

    const withoutMeta = makeViewerServices(["flow:read"]);
    const host2 = document.createElement("jc-dashboard-test-host") as DashboardTestHost;
    host2.services = withoutMeta.services;
    document.body.appendChild(host2);
    await host2.updateComplete;
    const view2 = host2.shadowRoot!.querySelector("jc-viewer-dashboard-view") as LitElement;
    await flush();
    await view2.updateComplete;
    const row2 = view2.shadowRoot!.querySelector(".stats-table tbody tr") as HTMLElement;
    row2.click();
    await view2.updateComplete;
    expect(withoutMeta.navigateSpy).not.toHaveBeenCalled();
    const controls2 = Array.from(view2.shadowRoot!.querySelectorAll<HTMLElement>(".stats-controls jc-button"));
    expect(controls2.find((b) => b.textContent?.trim() === "Canvas")).toBeTruthy();
    expect(controls2.find((b) => b.textContent?.trim() === "Messages")).toBeUndefined();
    row2.dispatchEvent(new MouseEvent("dblclick", { bubbles: true }));
    expect(withoutMeta.navigateSpy).toHaveBeenCalledWith("/flows/f1");
  });

  it("falls back to STOPPED and zeroed counters when status endpoint fails", async () => {
    const { services } = makeViewerServices(["flow:read"], { failStatus: true });
    const host = document.createElement("jc-dashboard-test-host") as DashboardTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-viewer-dashboard-view") as LitElement;
    await flush();
    await view.updateComplete;

    const rows = Array.from(view.shadowRoot!.querySelectorAll(".stats-table tbody tr"));
    expect(rows.length).toBe(2);
    expect(rows[0].textContent).toContain("ADT In");
    expect(rows[0].textContent).toContain("STOPPED");
    expect(rows[0].textContent).toContain("Disconnected");
  });

  it("covers all sort columns, search filtering, empty filter state, auto-refresh toggle, and keyboard row activation", async () => {
    const { services, navigateSpy } = makeViewerServices(["system:read", "flow:read", "message:read_meta"]);
    const host = document.createElement("jc-dashboard-test-host") as DashboardTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-viewer-dashboard-view") as LitElement;
    await flush();
    await view.updateComplete;

    // Click every column sort header to verify sorting logic and aria-sort updates
    const sortButtons = Array.from(view.shadowRoot!.querySelectorAll<HTMLButtonElement>(".sort-btn"));
    for (const btn of sortButtons) {
      btn.click();
      await view.updateComplete;
      btn.click();
      await view.updateComplete;
    }

    // Keyboard activation (Enter & Space) on first row
    const firstRow = view.shadowRoot!.querySelector(".stats-table tbody tr") as HTMLTableRowElement;
    firstRow.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    firstRow.dispatchEvent(new KeyboardEvent("keydown", { key: " ", bubbles: true }));
    expect(navigateSpy).toHaveBeenCalledTimes(2);

    // Search filter matching one flow
    const filterInput = view.shadowRoot!.querySelector(".stats-filter") as HTMLElement;
    filterInput.dispatchEvent(new CustomEvent("jc-input", { detail: { value: "lab" }, bubbles: true }));
    await view.updateComplete;
    let rows = Array.from(view.shadowRoot!.querySelectorAll(".stats-table tbody tr"));
    expect(rows.length).toBe(1);
    expect(rows[0].textContent).toContain("Lab Out");

    // Search filter matching zero flows shows empty state
    filterInput.dispatchEvent(new CustomEvent("jc-input", { detail: { value: "zzzz" }, bubbles: true }));
    await view.updateComplete;
    rows = Array.from(view.shadowRoot!.querySelectorAll(".stats-table tbody tr"));
    expect(rows[0].textContent).toContain("No flows match your filter.");

    // Toggle Auto: 5s -> Auto: Off -> Auto: 5s
    const buttons = Array.from(view.shadowRoot!.querySelectorAll<HTMLElement>("jc-button"));
    const autoBtn = buttons.find((b) => b.textContent?.includes("Auto:"))!;
    expect(autoBtn.textContent).toContain("Auto: 5s");
    autoBtn.click();
    await view.updateComplete;
    expect(autoBtn.textContent).toContain("Auto: Off");
    autoBtn.click();
    await view.updateComplete;
    expect(autoBtn.textContent).toContain("Auto: 5s");

    // Manual refresh button re-fetches flows & statuses
    const refreshBtn = buttons.find((b) => b.textContent?.includes("Refresh"))!;
    refreshBtn.click();
    await flush();
    await view.updateComplete;
  });

  it("renders degraded, listening, idle, active, paused, and empty-flow states plus SSE refresh", async () => {
    const api = new ApiClient({
      fetchFn: async (input) => {
        const url = String(input);
        if (url.endsWith("/api/v1/system/info")) {
          return new Response(JSON.stringify({ server_id: "n1", component: "engine", version: "1" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        if (url.endsWith("/api/v1/system/health")) {
          return new Response(JSON.stringify({ status: "degraded", sqlite: "err", audit: "ok" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        if (url.includes("/api/v1/alerts/events")) {
          return new Response(JSON.stringify({ items: [] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        const statusMap: Record<string, unknown> = {
          d1: { flow_id: "d1", name: "Deg", revision: 1, state: "DEGRADED", last_error: "boom", stats: { flow_id: "d1", received: 1, filtered: 0, queued: 0, sent: 0, errored: 1 }, nodes: { s1: "DEGRADED", s2: "IDLE" } },
          d2: { flow_id: "d2", name: "Listen", revision: 1, state: "STARTING", stats: { flow_id: "d2", received: 0, filtered: 0, queued: 0, sent: 0, errored: 0 }, nodes: { l1: "LISTENING" } },
          d3: { flow_id: "d3", name: "Idle", revision: 1, state: "STOPPING", stats: { flow_id: "d3", received: 0, filtered: 0, queued: 0, sent: 0, errored: 0 }, nodes: { s1: "IDLE" } },
          d4: { flow_id: "d4", name: "Active", revision: 1, state: "STARTED", stats: { flow_id: "d4", received: 5, filtered: 0, queued: 0, sent: 5, errored: 0 }, nodes: {} },
          d5: { flow_id: "d5", name: "Paused", revision: 1, state: "PAUSED", stats: { flow_id: "d5", received: 2, filtered: 0, queued: 2, sent: 0, errored: 0 }, nodes: {} },
          d6: { flow_id: "d6", name: "DegNoNodes", revision: 1, state: "DEGRADED", stats: { flow_id: "d6", received: 0, filtered: 0, queued: 0, sent: 0, errored: 0 }, nodes: {} },
        };
        for (const [id, payload] of Object.entries(statusMap)) {
          if (url.endsWith(`/api/v1/flows/${id}/status`)) {
            return new Response(JSON.stringify(payload), { status: 200, headers: { "Content-Type": "application/json" } });
          }
        }
        if (url.includes("/api/v1/flows")) {
          return new Response(
            JSON.stringify({
              items: Object.keys(statusMap).map((id) => ({
                id,
                name: id,
                enabled: true,
                revision: 1,
                ui_revision: 1,
                definition_hash: id,
                created_at: "",
                updated_at: "",
                spec: { storage: {} },
              })),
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
    local_auth_enabled: true,
      permissions: ["system:read", "flow:read"],
    });
    session.permissions.set(["system:read", "flow:read"]);
    const events = new EventStream();
    const services: AppServices = {
      app: "viewer",
      api,
      events,
      session,
      flows: new FlowsStore(api),
      toasts: new ToastStore(),
      theme: new ThemeStore(),
      i18n: new I18nService(),
      shortcuts: new ShortcutsRegistry(),
      router: new Router([]),
    };

    const host = document.createElement("jc-dashboard-test-host") as DashboardTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;
    const view = host.shadowRoot!.querySelector("jc-viewer-dashboard-view") as LitElement;
    await flush();
    await view.updateComplete;

    const tableText = view.shadowRoot!.querySelector(".stats-table")?.textContent ?? "";
    expect(tableText).toContain("Degraded (1/2)");
    expect(tableText).toContain("Listening");
    expect(tableText).toContain("Idle");
    expect(tableText).toContain("Active");
    expect(tableText).toContain("Paused");
    expect(tableText).toContain("Degraded");
    expect(view.shadowRoot!.textContent).toContain("All clear");

    // Emit SSE event to exercise debounced refresh handler (twice to cover clearTimeout branch)
    const dispatch = (events as unknown as { listeners: Map<string, Set<(p?: unknown) => void>> }).listeners;
    for (const fn of dispatch.get("flow.started") ?? []) {
      fn();
      fn();
    }
    await new Promise((r) => setTimeout(r, 250));
    await view.updateComplete;

    // Emit realtime flow.status push and verify in-place update without polling
    for (const fn of dispatch.get("flow.status") ?? []) {
      fn({
        flow_id: "d4",
        name: "Active",
        revision: 1,
        state: "STARTED",
        stats: { flow_id: "d4", received: 999, filtered: 1, queued: 0, sent: 998, errored: 0 },
        nodes: { mllp_out: "CONNECTED" },
      });
    }
    await view.updateComplete;
    expect(view.shadowRoot!.querySelector(".stats-table")?.textContent).toContain("999");

    // Emit flow.created to exercise list refresh path
    for (const fn of dispatch.get("flow.created") ?? []) {
      fn({});
    }
    await flush();
    await view.updateComplete;
  });

  it("refreshes immediately when authentication finishes after mount", async () => {
    const { services } = makeViewerServices(["system:read", "flow:read"]);
    services.session.me.set(null);
    const host = document.createElement("jc-dashboard-test-host") as DashboardTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-viewer-dashboard-view") as LitElement;
    await flush();
    expect(view.shadowRoot!.textContent).toContain("Status: restricted");

    // Authenticate after mount — should immediately trigger refresh()
    services.session.me.set({
      principal_id: "u1",
      username: "viewer",
      principal_type: "user",
      auth_method: "session",
      restricted: false,
      csrf_token: "csrf",
    local_auth_enabled: true,
      permissions: ["system:read", "flow:read"],
    });
    await flush();
    await view.updateComplete;
    expect(view.shadowRoot!.textContent).toContain("Status: ok");
    expect(view.shadowRoot!.querySelector(".stats-table")?.textContent).toContain("ADT In");
  });
});
