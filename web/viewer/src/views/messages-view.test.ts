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
import "./messages-view.js";

const HL7_RAW = "MSH|^~\\&|SIM_EHR|DEMO_HOSP|JOY_CONNECT|ENGINE|20261228120000||ADT^A01|MSG1|P|2.5.1\rPID|1||MRN1||Doe^Jane";
const JSON_RAW = '{"patient":{"id":"P123","active":true},"tags":["a","b"]}';

function makeMessageServices(requestedUrls: string[]): AppServices {
  const api = new ApiClient({
    fetchFn: async (input) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.endsWith("/api/v1/flows/f1/search")) {
        return new Response(
          JSON.stringify({
            rows: [
              { flow_id: "f1", message_id: 101, node_id: "in_mllp", node_kind: "input", node_seq: 0, message_type: "ADT^A01", status: "SENT", source: "live", ts_ns: 1735387200000000000 },
              { flow_id: "f1", message_id: 102, node_id: "in_json", node_kind: "input", node_seq: 0, message_type: "JSON", status: "ERROR", source: "live", ts_ns: 1735387201000000000 },
            ],
            stats: { live_rows: 2, files_opened: 0, files_considered: 0, elapsed_ns: 1000000 },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/api/v1/flows/f1/messages/101/related")) {
        return new Response(JSON.stringify({ correlation_id: "", items: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("/api/v1/flows/f1/messages/102/related")) {
        return new Response(JSON.stringify({ correlation_id: "", items: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("/api/v1/flows/f1/messages/101")) {
        const withContent = url.includes("include_content=true");
        return new Response(
          JSON.stringify({
            envelope: {
              flow_id: "f1",
              message_id: 101,
              received_at_ns: 1735387200000000000,
              source_node_id: "in_mllp",
              message_type: "ADT^A01",
              status: "SENT",
            },
            nodes: [
              {
                node_id: "in_mllp",
                node_kind: "input",
                node_seq: 0,
                status: "TRANSFORMED",
                send_attempts: 2,
                metadata: { patient_id: "MRN1" },
                content: withContent ? { raw: { data_type: "hl7v2", payload: HL7_RAW } } : undefined,
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/api/v1/flows/f1/messages/102")) {
        const withContent = url.includes("include_content=true");
        return new Response(
          JSON.stringify({
            envelope: {
              flow_id: "f1",
              message_id: 102,
              received_at_ns: 1735387201000000000,
              source_node_id: "in_json",
              message_type: "JSON",
              status: "ERROR",
            },
            nodes: [
              {
                node_id: "in_json",
                node_kind: "input",
                node_seq: 0,
                status: "ERROR",
                send_attempts: 1,
                error_text: "connection refused",
                metadata: { format: "json" },
                content: withContent ? { raw: { data_type: "json", payload: JSON_RAW } } : undefined,
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/api/v1/flows")) {
        return new Response(
          JSON.stringify({
            items: [{ id: "f1", name: "ADT In", enabled: true, revision: 1, ui_revision: 1, definition_hash: "h1", created_at: "", updated_at: "", spec: { storage: {} } }],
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
    permissions: ["flow:read", "message:read_meta", "message:read_content"],
    local_auth_enabled: true,
  });
  session.permissions.set(["flow:read", "message:read_meta", "message:read_content"]);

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

class MessagesViewTestHost extends LitElement {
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
    return html`<jc-messages-view .flowId=${"f1"} .embedded=${true}></jc-messages-view>`;
  }
}

if (!customElements.get("jc-messages-view-test-host")) {
  customElements.define("jc-messages-view-test-host", MessagesViewTestHost);
}

async function flush() {
  await Promise.resolve();
  await new Promise((r) => setTimeout(r, 25));
}

afterEach(() => {
  document.body.replaceChildren();
});

describe("jc-messages-view", () => {
  it("updates bottom panel on row click and provides Metadata and Content (Text default / Tree View) tabs", async () => {
    const requestedUrls: string[] = [];
    const services = makeMessageServices(requestedUrls);
    const host = document.createElement("jc-messages-view-test-host") as MessagesViewTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-messages-view") as LitElement;
    await flush();
    await view.updateComplete;

    const table = view.shadowRoot!.querySelector("jc-table") as LitElement;
    await table.updateComplete;
    const rows = Array.from(table.shadowRoot!.querySelectorAll<HTMLTableRowElement>("tbody tr"));
    expect(rows.length).toBe(2);

    // Click row 1 (message #101) directly — should update bottom panel on Metadata tab
    rows[0].click();
    await flush();
    await view.updateComplete;

    expect(view.shadowRoot!.textContent).toContain("Message #101");
    expect(view.shadowRoot!.textContent).toContain("Attempts: 2");
    expect(view.shadowRoot!.textContent).toContain("MRN1");

    // Switch to Content tab — should auto-fetch include_content=true and default to Text view
    const contentTab = Array.from(view.shadowRoot!.querySelectorAll<HTMLButtonElement>('[role="tab"]')).find((b) =>
      b.textContent?.includes("Content"),
    )!;
    contentTab.click();
    await flush();
    await view.updateComplete;

    expect(requestedUrls.some((u) => u.includes("/messages/101?include_content=true"))).toBe(true);
    expect(view.shadowRoot!.querySelector("jc-hl7-viewer")).toBeNull();
    const textPre = view.shadowRoot!.querySelector("pre.code")!;
    expect(textPre.textContent).toContain("MSH|^~\\&|SIM_EHR");
    expect(textPre.textContent).toContain("\nPID|1||MRN1");

    // Toggle to Tree View -> renders jc-hl7-viewer for HL7 payload
    const treeBtn = Array.from(view.shadowRoot!.querySelectorAll<HTMLButtonElement>(".mode-btn")).find((b) =>
      b.textContent?.includes("Tree View"),
    )!;
    treeBtn.click();
    await view.updateComplete;
    expect(view.shadowRoot!.querySelector("jc-hl7-viewer")).toBeTruthy();

    // Click row 2 while on Content tab -> fetches #102 with include_content=true and renders JSON tree
    rows[1].click();
    await flush();
    await view.updateComplete;
    expect(view.shadowRoot!.textContent).toContain("Message #102");
    expect(requestedUrls.some((u) => u.includes("/messages/102?include_content=true"))).toBe(true);
    expect(view.shadowRoot!.querySelector(".tree-root")).toBeTruthy();
    expect(view.shadowRoot!.querySelector(".tree-root")?.textContent).toContain("P123");
  });
});
