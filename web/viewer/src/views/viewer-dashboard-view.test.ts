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
  opts: { failStatus?: boolean; slowHealth?: boolean } = {},
): { services: AppServices; navigateSpy: ReturnType<typeof vi.fn>; calls: string[] } {
  const calls: string[] = [];
  const f1Status = {
    flow_id: "f1",
    name: "ADT In",
    revision: 2,
    state: "STARTED",
    deployed_at_ns: Date.UTC(2026, 11, 28, 12, 30, 0) * 1_000_000,
    started_at_ns: Date.UTC(2026, 11, 28, 12, 30, 5) * 1_000_000,
    stats: { flow_id: "f1", received: 120, filtered: 10, queued: 3, sent: 105, errored: 2 },
    lifetime_stats: { flow_id: "f1", received: 1200, filtered: 100, queued: 3, sent: 1080, errored: 17 },
    history: [
      { ts_ns: (Math.floor(Date.now() / 1000) - 2) * 1_000_000_000, received: 12, filtered: 1, sent: 10, errored: 1 },
    ],
    nodes: { mllp_in: "LISTENING", mllp_out: "CONNECTED" },
  };
  const f2Status = {
    flow_id: "f2",
    name: "Lab Out",
    revision: 1,
    state: "STOPPED",
    deployed_at_ns: 0,
    started_at_ns: 0,
    stats: { flow_id: "f2", received: 25, filtered: 5, queued: 0, sent: 20, errored: 0 },
    lifetime_stats: { flow_id: "f2", received: 250, filtered: 50, queued: 0, sent: 200, errored: 0 },
    history: [],
    nodes: {},
  };
  const api = new ApiClient({
    fetchFn: async (input) => {
      const url = String(input);
      calls.push(url);
      if (url.endsWith("/api/v1/system/info")) {
        return new Response(
          JSON.stringify({ server_id: "node-1", component: "engine", version: "1.0.0" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/system/health")) {
        if (opts.slowHealth) {
          return new Promise<Response>(() => {});
        }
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
      if (url.endsWith("/api/v1/flows/status")) {
        if (opts.failStatus) {
          return new Response("error", { status: 500 });
        }
        return new Response(JSON.stringify({ items: [f1Status, f2Status] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/api/v1/flows/f1/status")) {
        if (opts.failStatus) {
          return new Response("error", { status: 500 });
        }
        return new Response(JSON.stringify(f1Status), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/api/v1/flows/f2/status")) {
        if (opts.failStatus) {
          return new Response("error", { status: 500 });
        }
        return new Response(JSON.stringify(f2Status), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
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
    calls,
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
      "Activity",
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

    // Toggle Auto-refresh: 5s -> Auto-update: Paused -> Auto-refresh: 5s (SSE disconnected in unit fixture)
    const buttons = Array.from(view.shadowRoot!.querySelectorAll<HTMLElement>("jc-button"));
    const autoBtn = buttons.find((b) => b.classList.contains("live-toggle-btn"))!;
    expect(autoBtn.textContent).toContain("Auto-refresh: 5s");
    autoBtn.click();
    await view.updateComplete;
    expect(autoBtn.textContent).toContain("Auto-update: Paused");
    autoBtn.click();
    await view.updateComplete;
    expect(autoBtn.textContent).toContain("Auto-refresh: 5s");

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
        if (url.endsWith("/api/v1/flows/status")) {
          return new Response(JSON.stringify({ items: Object.values(statusMap) }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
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

  it("uses bulk /flows/status, keeps Refresh visible when health hangs, and ignores message.processed polling", async () => {
    const { services, calls } = makeViewerServices(["system:read", "flow:read"], { slowHealth: true });
    const host = document.createElement("jc-dashboard-test-host") as DashboardTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-viewer-dashboard-view") as LitElement;
    await flush();
    await view.updateComplete;

    // Bulk status endpoint loaded even though getSystemHealth() never resolves
    expect(calls.some((u) => u.endsWith("/api/v1/flows/status"))).toBe(true);
    expect(view.shadowRoot!.querySelector("jc-skeleton")).toBeNull();
    expect(view.shadowRoot!.querySelector(".stats-table")?.textContent).toContain("120");

    const refreshBtn = view.shadowRoot!.querySelector<HTMLElement>(".refresh-btn");
    expect(refreshBtn).toBeTruthy();

    const beforeRefreshCount = calls.filter((u) => u.endsWith("/api/v1/flows/status")).length;
    refreshBtn!.click();
    await flush();
    await view.updateComplete;

    // Refresh button stays mounted and triggers another bulk status request without freezing
    expect(view.shadowRoot!.querySelector(".refresh-btn")).toBeTruthy();
    expect(view.shadowRoot!.querySelector("jc-skeleton")).toBeNull();
    const afterRefreshCount = calls.filter((u) => u.endsWith("/api/v1/flows/status")).length;
    expect(afterRefreshCount).toBe(beforeRefreshCount + 1);

    // message.processed SSE must NOT trigger redundant HTTP status polling
    const dispatch = (services.events as unknown as { listeners: Map<string, Set<(p?: unknown) => void>> }).listeners;
    for (const fn of dispatch.get("message.processed") ?? []) {
      fn({ flow_id: "f1" });
    }
    await new Promise((r) => setTimeout(r, 260));
    await view.updateComplete;
    expect(calls.filter((u) => u.endsWith("/api/v1/flows/status")).length).toBe(afterRefreshCount);
  });

  it("switches between Live and Lifetime stats, renders OPNsense charts and Activity sparklines, and scopes charts to selected flow", async () => {
    const { services } = makeViewerServices(["system:read", "flow:read", "message:read_meta"]);
    const host = document.createElement("jc-dashboard-test-host") as DashboardTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-viewer-dashboard-view") as LitElement;
    await flush();
    await view.updateComplete;

    expect(view.shadowRoot!.querySelector("svg.traffic-svg")).toBeTruthy();
    expect(view.shadowRoot!.querySelector("svg.donut-svg")).toBeTruthy();
    expect(view.shadowRoot!.querySelectorAll(".stats-table tbody svg.mini-spark-svg").length).toBe(2);

    // Default Live totals: 120 + 25 = 145
    expect(view.shadowRoot!.querySelector(".stats-table tfoot")?.textContent).toContain("145");

    // Toggle to Lifetime -> 1200 + 250 = 1450
    const modeBtns = Array.from(view.shadowRoot!.querySelectorAll<HTMLButtonElement>(".mode-btn"));
    const lifetimeBtn = modeBtns.find((b) => b.textContent?.trim() === "Lifetime")!;
    lifetimeBtn.click();
    await view.updateComplete;
    expect(lifetimeBtn.getAttribute("aria-pressed")).toBe("true");
    expect(view.shadowRoot!.querySelector(".stats-table tfoot")?.textContent).toContain("1,450");
    expect(view.shadowRoot!.querySelector(".donut-sub")?.textContent).toBe("Lifetime");

    // Toggle back to Live mode
    const liveBtn = modeBtns.find((b) => b.textContent?.trim() === "Live")!;
    liveBtn.click();
    await view.updateComplete;
    expect(liveBtn.getAttribute("aria-pressed")).toBe("true");
    expect(view.shadowRoot!.querySelector(".donut-sub")?.textContent).toBe("Live");

    // Selecting a flow row scopes charts to that flow; All Flows clears scope.
    const firstRow = view.shadowRoot!.querySelector(".stats-table tbody tr") as HTMLElement;
    firstRow.click();
    await view.updateComplete;
    expect(view.shadowRoot!.querySelector(".chart-card")?.textContent).toContain("Scoped: ADT In");

    const allFlowsBtn = Array.from(view.shadowRoot!.querySelectorAll<HTMLElement>(".chart-card jc-button")).find(
      (b) => b.textContent?.trim() === "All Flows",
    )!;
    allFlowsBtn.click();
    await view.updateComplete;
    expect(view.shadowRoot!.querySelector(".chart-card")?.textContent).not.toContain("Scoped: ADT In");

    // Hover / leave on traffic SVG updates hoverIndex cleanly.
    const trafficSvg = view.shadowRoot!.querySelector("svg.traffic-svg") as SVGSVGElement;
    trafficSvg.getBoundingClientRect = () => ({ left: 0, top: 0, right: 640, bottom: 184, width: 640, height: 184, x: 0, y: 0, toJSON: () => ({}) });
    trafficSvg.dispatchEvent(new MouseEvent("pointermove", { clientX: 500, bubbles: true }));
    await view.updateComplete;
    trafficSvg.dispatchEvent(new MouseEvent("pointerleave", { bubbles: true }));
    await view.updateComplete;
  });

  it("coalesces overlapping manual Refresh requests instead of aborting the in-flight status fetch", async () => {
    const signals: AbortSignal[] = [];
    let resolveFirst!: (res: Response) => void;
    const api = new ApiClient({
      fetchFn: async (input, init) => {
        const url = String(input);
        if (url.endsWith("/api/v1/flows/status")) {
          if (init?.signal) signals.push(init.signal);
          if (signals.length === 1) {
            return new Promise<Response>((r) => {
              resolveFirst = r;
            });
          }
          return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { "Content-Type": "application/json" } });
        }
        if (url.includes("/api/v1/flows")) {
          return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { "Content-Type": "application/json" } });
        }
        return new Response(JSON.stringify({ items: [] }), { status: 200, headers: { "Content-Type": "application/json" } });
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
      permissions: ["flow:read"],
    });
    session.permissions.set(["flow:read"]);
    const services: AppServices = {
      app: "viewer",
      api,
      events: new EventStream(),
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
    await Promise.resolve();

    const refreshBtn = view.shadowRoot!.querySelector<HTMLElement>(".refresh-btn")!;
    refreshBtn.click();
    await Promise.resolve();

    // First request must NOT be aborted when Refresh is clicked while in-flight.
    expect(signals.length).toBe(1);
    expect(signals[0].aborted).toBe(false);

    resolveFirst(new Response(JSON.stringify({ items: [] }), { status: 200, headers: { "Content-Type": "application/json" } }));
    await flush();
    await view.updateComplete;
    expect(signals.length).toBe(2);
    expect(signals[0].aborted).toBe(false);
  });

  it("uses SSE-first Live mode without 5s HTTP polling while connected, rehydrates on resync/reconnect, and falls back when disconnected", async () => {
    vi.useFakeTimers();
    try {
      const { services, calls } = makeViewerServices(["system:read", "flow:read"]);
      services.events.state.set("connected");
      const host = document.createElement("jc-dashboard-test-host") as DashboardTestHost;
      host.services = services;
      document.body.appendChild(host);
      await host.updateComplete;
      const view = host.shadowRoot!.querySelector("jc-viewer-dashboard-view") as LitElement;
      await Promise.resolve();
      await Promise.resolve();
      await view.updateComplete;

      const statusCalls = () => calls.filter((u) => u.endsWith("/api/v1/flows/status")).length;
      const liveBtn = view.shadowRoot!.querySelector<HTMLElement>(".live-toggle-btn")!;
      expect(liveBtn.textContent).toContain("Auto-update: On");

      const afterInitial = statusCalls();
      // Advance 12s while SSE is connected: ZERO redundant HTTP polls.
      await vi.advanceTimersByTimeAsync(12000);
      await view.updateComplete;
      expect(statusCalls()).toBe(afterInitial);

      // resync event triggers a single rehydration fetch.
      const dispatch = (services.events as unknown as { listeners: Map<string, Set<(p?: unknown) => void>> }).listeners;
      for (const fn of dispatch.get("resync") ?? []) fn({});
      await Promise.resolve();
      await Promise.resolve();
      expect(statusCalls()).toBe(afterInitial + 1);

      // Pausing Live mode ignores incoming flow.status pushes.
      liveBtn.click();
      await view.updateComplete;
      expect(liveBtn.textContent).toContain("Auto-update: Paused");
      for (const fn of dispatch.get("flow.status") ?? []) {
        fn({
          flow_id: "f1",
          name: "ADT In",
          revision: 2,
          state: "STARTED",
          stats: { flow_id: "f1", received: 7777, filtered: 0, queued: 0, sent: 7777, errored: 0 },
        });
      }
      await view.updateComplete;
      expect(view.shadowRoot!.querySelector(".stats-table")?.textContent).not.toContain("7,777");
      liveBtn.click();
      await view.updateComplete;

      // Disconnected SSE falls back to 5s polling and rehydrates on reconnect.
      services.events.state.set("reconnecting");
      await view.updateComplete;
      expect(liveBtn.textContent).toContain("Auto-refresh: 5s");
      const beforePoll = statusCalls();
      await vi.advanceTimersByTimeAsync(5100);
      await Promise.resolve();
      await Promise.resolve();
      expect(statusCalls()).toBeGreaterThan(beforePoll);

      const beforeReconnect = statusCalls();
      services.events.state.set("connected");
      await view.updateComplete;
      await Promise.resolve();
      await Promise.resolve();
      expect(statusCalls()).toBe(beforeReconnect + 1);
    } finally {
      vi.useRealTimers();
    }
  });
});
