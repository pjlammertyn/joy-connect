// SPDX-License-Identifier: MPL-2.0

import { ContextProvider } from "@lit/context";
import { LitElement, html } from "lit";
import { afterEach, describe, expect, it } from "vitest";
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
import "./viewer-flows-view.js";

function makeFlowViewerServices(
  requestedUrls: string[],
  permissions: string[] = ["flow:read"],
): AppServices {
  const api = new ApiClient({
    fetchFn: async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.endsWith("/api/v1/flows/f1/revisions")) {
        return new Response(
          JSON.stringify({
            items: [{ revision: 2, comment: "Updated", created_at: "2026-12-28T10:00:00Z" }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/flows/f1/search")) {
        return new Response(
          JSON.stringify({ rows: [], stats: { live_rows: 0, files_opened: 0, files_considered: 0, elapsed_ns: 0 } }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/flows/f1")) {
        return new Response(
          JSON.stringify({
            id: "f1",
            name: "ADT In",
            enabled: true,
            revision: 2,
            ui_revision: 1,
            definition_hash: "h1",
            created_at: "",
            updated_at: "",
            spec: { storage: { preset: "production" }, nodes: [], edges: [] },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/api/v1/flows/status")) {
        return new Response(
          JSON.stringify({
            items: [
              {
                flow_id: "f1",
                name: "ADT In",
                revision: 2,
                state: "STARTED",
                stats: { flow_id: "f1", received: 12, filtered: 1, queued: 0, sent: 11, errored: 0 },
                lifetime_stats: { flow_id: "f1", received: 420, filtered: 10, queued: 0, sent: 410, errored: 0 },
                history: [{ ts_ns: Math.floor(Date.now() / 1000) * 1_000_000_000, received: 5, filtered: 0, sent: 5, errored: 0 }],
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/api/v1/flows")) {
        return new Response(
          JSON.stringify({
            items: [
              {
                id: "f1",
                name: "ADT In",
                enabled: true,
                revision: 2,
                ui_revision: 1,
                definition_hash: "h1",
                created_at: "",
                updated_at: "",
                spec: { storage: { preset: "production" }, nodes: [], edges: [] },
              },
            ],
          }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          },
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
    local_auth_enabled: true,
  });
  session.permissions.set(permissions);

  return {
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
}

class FlowsViewTestHost extends LitElement {
  services!: AppServices;
  flowId = "f1";
  initialTab = "canvas";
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
    return html`<jc-viewer-flows-view .flowId=${this.flowId} .initialTab=${this.initialTab}></jc-viewer-flows-view>`;
  }
}

if (!customElements.get("jc-flows-view-test-host")) {
  customElements.define("jc-flows-view-test-host", FlowsViewTestHost);
}

async function flush() {
  await Promise.resolve();
  await new Promise((r) => setTimeout(r, 25));
}

afterEach(() => {
  document.body.replaceChildren();
});

describe("jc-viewer-flows-view", () => {
  it("does not fetch or render YAML snapshots on flow detail", async () => {
    const requestedUrls: string[] = [];
    const services = makeFlowViewerServices(requestedUrls);
    const host = document.createElement("jc-flows-view-test-host") as FlowsViewTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-viewer-flows-view") as LitElement;
    await flush();
    await view.updateComplete;

    const text = view.shadowRoot!.textContent ?? "";
    expect(text).toContain("ADT In");
    expect(text).toContain("Revisions (1)");
    expect(text).not.toContain("YAML Snapshot");
    expect(requestedUrls.some((u) => u.includes("/export/yaml"))).toBe(false);
  });

  it("switches between Canvas and embedded Messages when message:read_meta is granted", async () => {
    const requestedUrls: string[] = [];
    const services = makeFlowViewerServices(requestedUrls, ["flow:read", "message:read_meta"]);
    const host = document.createElement("jc-flows-view-test-host") as FlowsViewTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-viewer-flows-view") as LitElement;
    await flush();
    await view.updateComplete;

    expect(view.shadowRoot!.querySelector("jc-flow-canvas")).toBeTruthy();
    const buttons = Array.from(view.shadowRoot!.querySelectorAll<HTMLElement>("jc-button"));
    const messagesBtn = buttons.find((b) => b.textContent?.trim() === "Messages")!;
    const canvasBtn = buttons.find((b) => b.textContent?.trim() === "Canvas")!;
    expect(messagesBtn).toBeTruthy();

    messagesBtn.click();
    await flush();
    await view.updateComplete;

    const msgView = view.shadowRoot!.querySelector("jc-messages-view") as LitElement & {
      embedded: boolean;
      flowId: string;
    };
    expect(msgView).toBeTruthy();
    expect(msgView.embedded).toBe(true);
    expect(msgView.flowId).toBe("f1");
    expect(view.shadowRoot!.querySelector("jc-flow-canvas")).toBeNull();
    // Embedded mode omits duplicate heading and Flow selector
    expect(msgView.shadowRoot!.querySelector("h1")).toBeNull();

    canvasBtn.click();
    await view.updateComplete;
    expect(view.shadowRoot!.querySelector("jc-flow-canvas")).toBeTruthy();
    expect(view.shadowRoot!.querySelector("jc-messages-view")).toBeNull();
  });

  it("opens directly on Messages with initialTab='messages' and allows switching to Canvas", async () => {
    const requestedUrls: string[] = [];
    const services = makeFlowViewerServices(requestedUrls, ["flow:read", "message:read_meta"]);
    const host = document.createElement("jc-flows-view-test-host") as FlowsViewTestHost;
    host.services = services;
    host.initialTab = "messages";
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-viewer-flows-view") as LitElement;
    await flush();
    await view.updateComplete;

    expect(view.shadowRoot!.querySelector("jc-messages-view")).toBeTruthy();
    expect(view.shadowRoot!.querySelector("jc-flow-canvas")).toBeNull();
    expect(view.shadowRoot!.textContent).not.toContain("Outline Tables");

    const canvasBtn = Array.from(view.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find(
      (b) => b.textContent?.trim() === "Canvas",
    )!;
    canvasBtn.click();
    await view.updateComplete;
    expect(view.shadowRoot!.querySelector("jc-flow-canvas")).toBeTruthy();
  });

  it("hides Messages tab and falls back to Canvas when message:read_meta is missing", async () => {
    const requestedUrls: string[] = [];
    const services = makeFlowViewerServices(requestedUrls, ["flow:read"]);
    const host = document.createElement("jc-flows-view-test-host") as FlowsViewTestHost;
    host.services = services;
    host.initialTab = "messages";
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-viewer-flows-view") as LitElement;
    await flush();
    await view.updateComplete;

    const messagesBtn = Array.from(view.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find(
      (b) => b.textContent?.trim() === "Messages",
    );
    expect(messagesBtn).toBeUndefined();
    expect(view.shadowRoot!.querySelector("jc-flow-canvas")).toBeTruthy();
    expect(view.shadowRoot!.querySelector("jc-messages-view")).toBeNull();
  });

  it("renders Activity mini-graph and Live / Lifetime counts in the Viewer flows list", async () => {
    const requestedUrls: string[] = [];
    const services = makeFlowViewerServices(requestedUrls, ["flow:read"]);
    const host = document.createElement("jc-flows-view-test-host") as FlowsViewTestHost;
    host.services = services;
    host.flowId = "";
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-viewer-flows-view") as LitElement;
    await flush();
    await view.updateComplete;

    const table = view.shadowRoot!.querySelector("jc-table") as LitElement;
    await table.updateComplete;
    const tableText = table.shadowRoot!.textContent ?? "";
    expect(tableText).toContain("Activity");
    expect(tableText).toContain("12 / 420");
    const mini = table.shadowRoot!.querySelector("svg.mini-spark-svg");
    expect(mini).toBeTruthy();
    expect(mini?.getAttribute("width")).toBe("96");
    expect(mini?.getAttribute("height")).toBe("26");
    const miniLine = mini?.querySelector("polyline.mini-line");
    expect(miniLine?.getAttribute("fill")).toBe("none");
    expect(miniLine?.getAttribute("stroke")).toBeTruthy();
    const miniArea = mini?.querySelector("path.mini-area");
    expect(miniArea?.getAttribute("fill")).toBeTruthy();
    expect(miniArea?.getAttribute("fill-opacity")).toBeTruthy();
  });
});
