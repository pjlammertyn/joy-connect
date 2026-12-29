// SPDX-License-Identifier: MPL-2.0

import { ContextProvider } from "@lit/context";
import { LitElement, html } from "lit";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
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
  type SearchQueryRequest,
} from "../../../packages/core/src/index.js";
import "./messages-view.js";

const HL7_RAW = "MSH|^~\\&|SIM_EHR|DEMO_HOSP|JOY_CONNECT|ENGINE|20261228120000||ADT^A01|MSG1|P|2.5.1\rPID|1||MRN1||Doe^Jane";
const JSON_RAW = '{"patient":{"id":"P123","active":true},"tags":["a","b"]}';

function makeMemoryStorage() {
  const data = new Map<string, string>();
  return {
    getItem: (k: string) => data.get(k) ?? null,
    setItem: (k: string, v: string) => {
      data.set(k, v);
    },
    removeItem: (k: string) => {
      data.delete(k);
    },
    clear: () => {
      data.clear();
    },
  };
}

function makeMessageServices(
  requestedUrls: string[],
  searchBodies: SearchQueryRequest[] = [],
): AppServices {
  const api = new ApiClient({
    fetchFn: async (input, init) => {
      const url = String(input);
      requestedUrls.push(url);
      if (url.endsWith("/api/v1/flows/f1/search")) {
        const body = init?.body ? (JSON.parse(String(init.body)) as SearchQueryRequest) : ({} as SearchQueryRequest);
        searchBodies.push(body);
        if (body.cursor === "page-2") {
          return new Response(
            JSON.stringify({
              rows: [
                {
                  flow_id: "f1",
                  message_id: 100,
                  node_id: "in_mllp",
                  node_kind: "input",
                  node_seq: 0,
                  node_name: "in_mllp",
                  message_type: "ADT^A04",
                  status: "SENT",
                  source: "live",
                  ts_ns: 1735387190000000000,
                  metadata: { patient_id: { type: "string", s: "MRN0" } },
                },
              ],
              total_messages: 3,
              stats: { live_rows: 1, files_opened: 0, files_considered: 0, elapsed_ns: 500000 },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response(
          JSON.stringify({
            rows: [
              // Message 102: chained input -> transform -> output
              {
                flow_id: "f1",
                message_id: 102,
                node_id: "in_json",
                node_kind: "input",
                node_seq: 0,
                node_name: "in_json",
                message_type: "JSON",
                status: "TRANSFORMED",
                source: "live",
                ts_ns: 1735387201000000000,
                metadata: { patient_id: { type: "string", s: "P123" } },
              },
              {
                flow_id: "f1",
                message_id: 102,
                node_id: "out_http",
                node_kind: "output",
                node_seq: 1,
                node_name: "out_http",
                message_type: "JSON",
                status: "ERROR",
                source: "live",
                ts_ns: 1735387201500000000,
                metadata: { patient_id: { type: "string", s: "P123" } },
              },
              // Message 101: input -> transform -> 2 fanned-out outputs
              {
                flow_id: "f1",
                message_id: 101,
                node_id: "in_mllp",
                node_kind: "input",
                node_seq: 0,
                node_name: "in_mllp",
                message_type: "ADT^A01",
                status: "RECEIVED",
                source: "live",
                ts_ns: 1735387200000000000,
                metadata: { patient_id: { type: "string", s: "MRN1" } },
              },
              {
                flow_id: "f1",
                message_id: 101,
                node_id: "xform",
                node_kind: "internal",
                node_seq: 1,
                node_name: "xform",
                message_type: "ADT^A01",
                status: "TRANSFORMED",
                source: "live",
                ts_ns: 1735387200100000000,
              },
              {
                flow_id: "f1",
                message_id: 101,
                node_id: "out_mllp",
                node_kind: "output",
                node_seq: 2,
                node_name: "out_mllp",
                message_type: "ADT^A01",
                status: "SENT",
                source: "live",
                ts_ns: 1735387200200000000,
              },
              {
                flow_id: "f1",
                message_id: 101,
                node_id: "out_http",
                node_kind: "output",
                node_seq: 3,
                node_name: "out_http",
                message_type: "ADT^A01",
                status: "SENT",
                source: "live",
                ts_ns: 1735387200300000000,
              },
            ],
              next_cursor: "page-2",
              total_messages: 3,
              metadata_keys: ["message_control_id", "patient_id", "sending_facility"],
              stats: { live_rows: 6, files_opened: 0, files_considered: 0, elapsed_ns: 1000000 },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/api/v1/flows/f1/messages/101/related") || url.includes("/api/v1/flows/f1/messages/102/related") || url.includes("/api/v1/flows/f1/messages/100/related")) {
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
                maps: {
                  source: {
                    connection_id: "01CONN",
                    remote_addr: "127.0.0.1",
                    tls: "false",
                  },
                },
                content: withContent ? { raw: { data_type: "hl7v2", payload: HL7_RAW } } : undefined,
              },
              {
                node_id: "xform",
                node_kind: "internal",
                node_seq: 1,
                status: "TRANSFORMED",
                send_attempts: 1,
              },
              {
                node_id: "out_mllp",
                node_kind: "output",
                node_seq: 2,
                status: "SENT",
                send_attempts: 1,
              },
              {
                node_id: "out_http",
                node_kind: "output",
                node_seq: 3,
                status: "SENT",
                send_attempts: 1,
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
                metadata: { format: "json", patient_id: "P123" },
                content: withContent ? { raw: { data_type: "json", payload: JSON_RAW } } : undefined,
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/api/v1/flows/f1/messages/100")) {
        return new Response(
          JSON.stringify({
            envelope: {
              flow_id: "f1",
              message_id: 100,
              received_at_ns: 1735387190000000000,
              source_node_id: "in_mllp",
              message_type: "ADT^A04",
              status: "SENT",
            },
            nodes: [{ node_id: "in_mllp", node_kind: "input", node_seq: 0, status: "SENT", send_attempts: 1 }],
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
                revision: 1,
                ui_revision: 1,
                definition_hash: "h1",
                created_at: "",
                updated_at: "",
                spec: {
                  storage: { metadata_columns: [{ name: "patient_id", type: "string", indexed: true }] },
                  nodes: [
                    { id: "in_mllp", name: "MLLP Recv", kind: "input", type: "mllp" },
                    { id: "in_json", name: "JSON In", kind: "input", type: "http" },
                    { id: "xform", name: "Transform", kind: "internal", type: "script" },
                    { id: "out_mllp", name: "MLLP Send", kind: "output", type: "mllp" },
                    { id: "out_http", name: "HTTP Send", kind: "output", type: "http" },
                  ],
                  edges: [
                    { from: "in_mllp", to: "xform" },
                    { from: "xform", to: "out_mllp" },
                    { from: "xform", to: "out_http" },
                    { from: "in_json", to: "out_http" },
                  ],
                },
              },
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
  await new Promise((r) => setTimeout(r, 30));
}

beforeEach(() => {
  Object.defineProperty(globalThis, "localStorage", {
    value: makeMemoryStorage(),
    configurable: true,
    writable: true,
  });
});

afterEach(() => {
  document.body.replaceChildren();
});

describe("jc-messages-view", () => {
  it("groups rows per message, removes Tier/Inspect, expands connectors, and shows content and metadata list side-by-side", async () => {
    const requestedUrls: string[] = [];
    const searchBodies: SearchQueryRequest[] = [];
    const services = makeMessageServices(requestedUrls, searchBodies);
    const host = document.createElement("jc-messages-view-test-host") as MessagesViewTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-messages-view") as LitElement;
    await flush();
    await view.updateComplete;

    // Sends group_by_message: true
    expect(searchBodies[0]?.group_by_message).toBe(true);

    // Header has ID, Timestamp, Connector, Type, Status (NO Tier, NO Inspect)
    const headers = Array.from(view.shadowRoot!.querySelectorAll("thead th")).map((th) =>
      th.textContent?.replace(/[▲▼↕]/g, "").trim(),
    );
    expect(headers).toContain("Timestamp");
    expect(headers).not.toContain("Tier");
    expect(headers).not.toContain("Inspect");

    // Only 2 parent rows (102 and 101) despite 6 connector hits
    const parentRows = Array.from(view.shadowRoot!.querySelectorAll<HTMLTableRowElement>("tbody tr.parent-row"));
    expect(parentRows.length).toBe(2);
    expect(parentRows[0].textContent).toContain("102");
    expect(parentRows[1].textContent).toContain("101");

    // Click + on message 101 -> shows 4 connector sub-rows (input -> xform -> 2 outputs)
    const expand101 = parentRows[1].querySelector<HTMLButtonElement>(".expand-btn")!;
    expand101.click();
    await flush();
    await view.updateComplete;
    const subRows = Array.from(view.shadowRoot!.querySelectorAll<HTMLTableRowElement>("tbody tr.sub-row"));
    expect(subRows.length).toBe(4);
    expect(subRows.map((r) => r.textContent).join(" | ")).toContain("Transform → MLLP Send");
    expect(subRows.map((r) => r.textContent).join(" | ")).toContain("Transform → HTTP Send");

    // Click parent row 101 directly — loads both Content and Metadata side-by-side (no tabs)
    parentRows[1].click();
    await flush();
    await view.updateComplete;
    expect(view.shadowRoot!.textContent).toContain("Message #101");
    expect(view.shadowRoot!.textContent).toContain("Attempts: 2");
    expect(view.shadowRoot!.querySelector('[role="tablist"]')).toBeNull();
    expect(requestedUrls.some((u) => u.includes("/messages/101?include_content=true"))).toBe(true);

    const split = view.shadowRoot!.querySelector(".detail-split")!;
    const contentPane = split.querySelector('[aria-label="Message content"]')!;
    const metadataPane = split.querySelector('[aria-label="Message metadata"]')!;
    expect(contentPane).toBeTruthy();
    expect(metadataPane).toBeTruthy();
    // Content appears to the left (before metadata in DOM order)
    expect(contentPane.compareDocumentPosition(metadataPane) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

    // Content defaults to syntax-highlighted Text view
    expect(contentPane.querySelector("jc-hl7-viewer")).toBeNull();
    expect(contentPane.querySelector("pre.code")!.textContent).toContain("MSH|^~\\&|SIM_EHR");
    expect(contentPane.querySelector("pre.code .tok-seg")?.textContent).toBe("MSH");
    expect(contentPane.querySelector("pre.code .tok-sep")).toBeTruthy();

    // Metadata and Maps render as structured <dl class="kv-list"> entries (no raw JSON <pre>)
    expect(metadataPane.querySelector("pre")).toBeNull();
    const metaKvLists = metadataPane.querySelectorAll("dl.kv-list");
    expect(metaKvLists.length).toBe(2);
    expect(metadataPane.textContent).toContain("patient_id");
    expect(metadataPane.textContent).toContain("MRN1");
    expect(metadataPane.textContent).toContain("Map: source");
    expect(metadataPane.textContent).toContain("connection_id");
    expect(metadataPane.textContent).toContain("01CONN");
    expect(metadataPane.textContent).toContain("remote_addr");
    expect(metadataPane.textContent).toContain("127.0.0.1");

    // Toggle to Tree View -> renders jc-hl7-viewer
    const treeBtn = Array.from(contentPane.querySelectorAll<HTMLButtonElement>(".mode-btn")).find((b) =>
      b.textContent?.includes("Tree View"),
    )!;
    treeBtn.click();
    await view.updateComplete;
    expect(contentPane.querySelector("jc-hl7-viewer")).toBeTruthy();

    // ArrowUp moves back to row 102 and updates both Content and Metadata panes
    parentRows[1].dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowUp", bubbles: true }));
    await flush();
    await view.updateComplete;
    expect(view.shadowRoot!.textContent).toContain("Message #102");
    expect(requestedUrls.some((u) => u.includes("/messages/102?include_content=true"))).toBe(true);
    expect(view.shadowRoot!.querySelector('[aria-label="Message content"] .tree-root')?.textContent).toContain("P123");
    const updatedMetaPane = view.shadowRoot!.querySelector('[aria-label="Message metadata"]')!;
    expect(updatedMetaPane.querySelector("pre")).toBeNull();
    expect(updatedMetaPane.textContent).toContain("format");
    expect(updatedMetaPane.textContent).toContain("json");
    expect(updatedMetaPane.textContent).toContain("P123");
  });

  it("supports pagination, metadata column management, keyboard resize, reorder, and per-flow localStorage", async () => {
    const requestedUrls: string[] = [];
    const searchBodies: SearchQueryRequest[] = [];
    const services = makeMessageServices(requestedUrls, searchBodies);
    const host = document.createElement("jc-messages-view-test-host") as MessagesViewTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-messages-view") as LitElement;
    await flush();
    await view.updateComplete;

    // Pagination range + Next page
    expect(view.shadowRoot!.querySelector(".pager")?.textContent).toContain("Showing 1–2 of 3 messages");
    const nextBtn = Array.from(view.shadowRoot!.querySelectorAll<HTMLElement>(".pager jc-button")).find((b) =>
      b.textContent?.includes("Next"),
    )!;
    nextBtn.click();
    await flush();
    await view.updateComplete;
    expect(searchBodies.some((b) => b.cursor === "page-2")).toBe(true);
    expect(view.shadowRoot!.querySelector("tbody tr.parent-row")?.textContent).toContain("100");

    // Open Columns panel and quick-add patient_id metadata column
    const colsBtn = Array.from(view.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("Columns"),
    )!;
    colsBtn.click();
    await view.updateComplete;

    const chip = Array.from(view.shadowRoot!.querySelectorAll<HTMLButtonElement>(".chip-btn")).find((b) =>
      b.textContent?.includes("patient_id"),
    )!;
    chip.click();
    await view.updateComplete;
    expect(view.shadowRoot!.querySelector("thead th[data-col-id='meta:patient_id']")).toBeTruthy();
    expect(view.shadowRoot!.querySelector("tbody")?.textContent).toContain("MRN0");

    // Reorder via Columns panel move-left button
    const moveLeft = view.shadowRoot!.querySelector<HTMLButtonElement>('button[aria-label="Move patient_id left"]')!;
    moveLeft.click();
    await view.updateComplete;

    // Keyboard resize on ID column resizer
    const resizer = view.shadowRoot!.querySelector<HTMLElement>('div.col-resizer[aria-label="Resize ID column"]')!;
    resizer.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
    await view.updateComplete;

    // Verify preferences persisted per flow in localStorage
    const savedRaw = localStorage.getItem("jc:viewer:messages-table:v1:f1");
    expect(savedRaw).toBeTruthy();
    const saved = JSON.parse(savedRaw!);
    expect(saved.metadataColumns).toContain("patient_id");
    expect(saved.widths.message_id).toBe(100);
    expect(saved.order.indexOf("meta:patient_id")).toBeLessThan(saved.order.length - 1);
  });

  it("streams message.processed SSE updates in place, pauses with pending counter, and unsubscribes on disconnect", async () => {
    const requestedUrls: string[] = [];
    const services = makeMessageServices(requestedUrls);
    services.events.state.set("connected");
    const host = document.createElement("jc-messages-view-test-host") as MessagesViewTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-messages-view") as LitElement;
    await flush();
    await view.updateComplete;

    const searchCountBefore = requestedUrls.filter((u) => u.endsWith("/api/v1/flows/f1/search")).length;
    const liveBtn = view.shadowRoot!.querySelector<HTMLElement>(".live-stream-btn")!;
    expect(liveBtn.textContent).toContain("Auto-update: On");

    const dispatch = (services.events as unknown as { listeners: Map<string, Set<(p?: unknown) => void>> }).listeners;
    // Emit new message 103 over SSE: must prepend without issuing HTTP search request.
    for (const fn of dispatch.get("message.processed") ?? []) {
      fn({
        flow_id: "f1",
        message_id: 103,
        ts_ns: 1735387205000000000,
        source_node_id: "in_mllp",
        message_type: "ADT^A01",
        status: "QUEUED",
        nodes: [
          { node_id: "in_mllp", node_kind: "input", node_seq: 0, status: "TRANSFORMED", metadata: { patient_id: "MRN9" } },
          { node_id: "out_mllp", node_kind: "output", node_seq: 1, status: "QUEUED" },
        ],
      });
    }
    await view.updateComplete;
    expect(requestedUrls.filter((u) => u.endsWith("/api/v1/flows/f1/search")).length).toBe(searchCountBefore);
    expect(view.shadowRoot!.querySelector("tbody tr.parent-row")?.textContent).toContain("103");

    // Emit follow-up worker status update for message 103 -> out_mllp SENT.
    for (const fn of dispatch.get("message.processed") ?? []) {
      fn({
        flow_id: "f1",
        message_id: 103,
        ts_ns: 1735387206000000000,
        source_node_id: "",
        status: "SENT",
        nodes: [{ node_id: "out_mllp", node_kind: "output", node_seq: 1, status: "SENT" }],
      });
    }
    await view.updateComplete;
    expect(view.shadowRoot!.querySelector("tbody tr.parent-row")?.textContent).toContain("SENT");

    // Pause live stream -> incoming SSE increments +N new button instead of mutating table.
    liveBtn.click();
    await view.updateComplete;
    expect(liveBtn.textContent).toContain("Auto-update: Paused");
    for (const fn of dispatch.get("message.processed") ?? []) {
      fn({
        flow_id: "f1",
        message_id: 104,
        ts_ns: 1735387207000000000,
        source_node_id: "in_mllp",
        status: "SENT",
      });
    }
    await view.updateComplete;
    const pendingBtn = view.shadowRoot!.querySelector<HTMLElement>(".pending-live-btn")!;
    expect(pendingBtn.textContent).toContain("+1 new");

    // Clicking +1 new resumes live mode and reloads page 1.
    pendingBtn.click();
    await flush();
    await view.updateComplete;
    expect(requestedUrls.filter((u) => u.endsWith("/api/v1/flows/f1/search")).length).toBe(searchCountBefore + 1);
    expect(view.shadowRoot!.querySelector(".pending-live-btn")).toBeNull();

    // Unsubscribes cleanly on disconnect.
    host.remove();
    expect(dispatch.get("message.processed")?.size ?? 0).toBe(0);
  });

  it("supports collapsible advanced search with metadata key dropdown, OR/AND logic, typed values, and draft SSE safety", async () => {
    const requestedUrls: string[] = [];
    const searchBodies: SearchQueryRequest[] = [];
    const services = makeMessageServices(requestedUrls, searchBodies);
    services.events.state.set("connected");
    const host = document.createElement("jc-messages-view-test-host") as MessagesViewTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-messages-view") as LitElement;
    await flush();
    await view.updateComplete;

    // Advanced Search panel starts collapsed
    expect(view.shadowRoot!.querySelector(".advanced-panel")).toBeNull();
    const toggleBtn = view.shadowRoot!.querySelector<HTMLElement>(".adv-toggle-btn")!;
    expect(toggleBtn.textContent).toContain("Advanced Search");
    toggleBtn.click();
    await view.updateComplete;

    const panel = view.shadowRoot!.querySelector(".advanced-panel")!;
    expect(panel).toBeTruthy();

    // Metadata Key is a <select> dropdown containing discovered metadata_keys
    const firstKeySelect = panel.querySelector<HTMLSelectElement>('select[aria-label="Metadata key"]')!;
    const keyOpts = Array.from(firstKeySelect.options).map((o) => o.value).filter(Boolean);
    expect(keyOpts).toContain("message_control_id");
    expect(keyOpts).toContain("patient_id");
    expect(keyOpts).toContain("sending_facility");

    // Draft edits MUST NOT trigger SSE scheduleLiveReload
    const searchCountBefore = searchBodies.length;
    firstKeySelect.value = "patient_id";
    firstKeySelect.dispatchEvent(new Event("change", { bubbles: true }));
    const firstValInput = panel.querySelector<HTMLInputElement>('input[aria-label="Metadata value"]')!;
    firstValInput.value = "MRN1";
    firstValInput.dispatchEvent(new Event("input", { bubbles: true }));
    await view.updateComplete;

    const dispatch = (services.events as unknown as { listeners: Map<string, Set<(p?: unknown) => void>> }).listeners;
    for (const fn of dispatch.get("message.processed") ?? []) {
      fn({ flow_id: "f1", message_id: 199, ts_ns: 1735387210000000000, source_node_id: "in_mllp", status: "SENT" });
    }
    await new Promise((r) => setTimeout(r, 700));
    expect(searchBodies.length).toBe(searchCountBefore);

    // Add second condition, switch combinator to OR, choose contains on sending_facility
    const addBtn = Array.from(panel.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("+ Add Condition"),
    )!;
    addBtn.click();
    await view.updateComplete;

    const orBtn = Array.from(panel.querySelectorAll<HTMLButtonElement>(".mode-btn")).find((b) =>
      b.textContent?.trim() === "OR",
    )!;
    orBtn.click();
    await view.updateComplete;

    const rows = panel.querySelectorAll(".cond-row");
    expect(rows.length).toBe(2);
    expect(rows[1].querySelector(".cond-logic")?.textContent?.trim()).toBe("OR");

    const secondKey = rows[1].querySelector<HTMLSelectElement>('select[aria-label="Metadata key"]')!;
    secondKey.value = "sending_facility";
    secondKey.dispatchEvent(new Event("change", { bubbles: true }));
    const secondOp = rows[1].querySelector<HTMLSelectElement>('select[aria-label="Operator"]')!;
    secondOp.value = "contains";
    secondOp.dispatchEvent(new Event("change", { bubbles: true }));
    const secondVal = rows[1].querySelector<HTMLInputElement>('input[aria-label="Metadata value"]')!;
    secondVal.value = "DEMO";
    secondVal.dispatchEvent(new Event("input", { bubbles: true }));
    await view.updateComplete;

    // Submit Search -> sends pred_logic: "or" and structured msglog.Value objects
    const searchBtn = Array.from(view.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.trim() === "Search",
    )!;
    searchBtn.click();
    await flush();
    await view.updateComplete;

    const lastQuery = searchBodies[searchBodies.length - 1];
    expect(lastQuery.pred_logic).toBe("or");
    expect(lastQuery.preds).toEqual([
      { field: "patient_id", op: "eq", values: [{ type: "string", s: "MRN1" }] },
      { field: "sending_facility", op: "contains", values: [{ type: "string", s: "DEMO" }] },
    ]);
    expect(toggleBtn.textContent).toContain("Advanced Search (2)");

    // Clear removes conditions and resets count
    const clearBtn = Array.from(panel.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("Clear Filters"),
    )!;
    clearBtn.click();
    await flush();
    await view.updateComplete;
    expect(toggleBtn.textContent).toContain("Advanced Search");
    expect(toggleBtn.textContent).not.toContain("(2)");
    expect(searchBodies[searchBodies.length - 1].preds).toBeUndefined();

    // Test "not_null" disables value input and sends op: "not_null" (never "exists")
    const condRow = view.shadowRoot!.querySelector(".cond-row")!;
    const keySel = condRow.querySelector<HTMLSelectElement>('select[aria-label="Metadata key"]')!;
    keySel.value = "message_control_id";
    keySel.dispatchEvent(new Event("change", { bubbles: true }));
    const opSel = condRow.querySelector<HTMLSelectElement>('select[aria-label="Operator"]')!;
    opSel.value = "not_null";
    opSel.dispatchEvent(new Event("change", { bubbles: true }));
    await view.updateComplete;
    expect(condRow.querySelector<HTMLInputElement>('input[aria-label="Metadata value"]')!.disabled).toBe(true);
    searchBtn.click();
    await flush();
    expect(searchBodies[searchBodies.length - 1].preds).toEqual([{ field: "message_control_id", op: "not_null" }]);
  });

  it("shows Slow badge on payload search, search duration, Start/End Time (with All day), and defaults payload stage to all", async () => {
    const requestedUrls: string[] = [];
    const searchBodies: SearchQueryRequest[] = [];
    const services = makeMessageServices(requestedUrls, searchBodies);
    const host = document.createElement("jc-messages-view-test-host") as MessagesViewTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-messages-view") as LitElement;
    await flush();
    await view.updateComplete;

    // Slow indicator badge is visible on Payload contains
    const slowBadge = view.shadowRoot!.querySelector(".slow-badge");
    expect(slowBadge?.textContent?.trim()).toBe("Slow");

    // Prominent search duration renders after initial load
    const durBadge = view.shadowRoot!.querySelector(".search-duration");
    expect(durBadge?.textContent).toContain("Search took");

    // Open Advanced Search and verify Payload stage defaults to "all"
    const toggleBtn = view.shadowRoot!.querySelector<HTMLElement>(".adv-toggle-btn")!;
    toggleBtn.click();
    await view.updateComplete;
    const stageSel = view.shadowRoot!.querySelector<HTMLSelectElement>("#adv-payload-stage")!;
    expect(stageSel.value).toBe("all");

    // Enter Start Time, End Time, and Payload contains
    const startInput = view.shadowRoot!.querySelector<HTMLInputElement>("#msg-start-time")!;
    startInput.value = "2026-12-29T08:00:00";
    startInput.dispatchEvent(new Event("input", { bubbles: true }));
    const endInput = view.shadowRoot!.querySelector<HTMLInputElement>("#msg-end-time")!;
    endInput.value = "2026-12-29T09:00:00";
    endInput.dispatchEvent(new Event("input", { bubbles: true }));
    const payloadInput = view.shadowRoot!.querySelector<HTMLInputElement>("#msg-payload-contains")!;
    payloadInput.value = "Anderson";
    payloadInput.dispatchEvent(new Event("input", { bubbles: true }));
    await view.updateComplete;

    const searchBtn = Array.from(view.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.trim() === "Search",
    )!;
    searchBtn.click();
    await flush();
    await view.updateComplete;

    const last = searchBodies[searchBodies.length - 1];
    expect(last.from_ns).toBe(Date.parse("2026-12-29T08:00:00") * 1_000_000);
    expect(last.to_ns).toBe(Date.parse("2026-12-29T09:00:00") * 1_000_000);
    expect(last.payload).toEqual({ stage: "all", contains: "Anderson", case_insensitive: true });

    // All day checkbox disables End Time and sends full-day range
    const allDayCb = view.shadowRoot!.querySelector<HTMLInputElement>(".all-day-label input[type='checkbox']")!;
    allDayCb.click();
    await view.updateComplete;
    expect(endInput.disabled).toBe(true);
    searchBtn.click();
    await flush();
    const allDayQuery = searchBodies[searchBodies.length - 1];
    const expectedStart = Date.parse("2026-12-29T00:00:00") * 1_000_000;
    expect(allDayQuery.from_ns).toBe(expectedStart);
    expect(allDayQuery.to_ns).toBe(expectedStart + 86_400_000 * 1_000_000);
  });

  it("moves Message Type into Metadata Filters and supports Mirth-inspired filters, Current Search chips, Count, and hop-specific sub-rows", async () => {
    const requestedUrls: string[] = [];
    const searchBodies: SearchQueryRequest[] = [];
    const services = makeMessageServices(requestedUrls, searchBodies);
    const host = document.createElement("jc-messages-view-test-host") as MessagesViewTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const view = host.shadowRoot!.querySelector("jc-messages-view") as LitElement;
    await flush();
    await view.updateComplete;

    // Message Type is NOT in the top bar.
    const topInputs = Array.from(view.shadowRoot!.querySelectorAll("jc-input")).map((el) =>
      el.getAttribute("label"),
    );
    expect(topInputs).not.toContain("Message Type");

    // Open Advanced Search.
    view.shadowRoot!.querySelector<HTMLElement>(".adv-toggle-btn")!.click();
    await view.updateComplete;
    const panel = view.shadowRoot!.querySelector(".advanced-panel")!;

    // message_type is present in the Metadata Filters dropdown.
    const keySelect = panel.querySelector<HTMLSelectElement>('select[aria-label="Metadata key"]')!;
    const keyOpts = Array.from(keySelect.options).map((o) => o.value);
    expect(keyOpts).toContain("message_type");
    keySelect.value = "message_type";
    keySelect.dispatchEvent(new Event("change", { bubbles: true }));
    const metaVal = panel.querySelector<HTMLInputElement>('input[aria-label="Metadata value"]')!;
    metaVal.value = "adt^a01";
    metaVal.dispatchEvent(new Event("input", { bubbles: true }));
    const ignoreCb = panel.querySelector<HTMLInputElement>('input[aria-label="Ignore case"]')!;
    ignoreCb.click();

    // Message ID, Original ID, Send Attempts ranges, Has Error, Has Attachment.
    const setVal = (sel: string, val: string) => {
      const el = panel.querySelector<HTMLInputElement>(sel)!;
      el.value = val;
      el.dispatchEvent(new Event("input", { bubbles: true }));
    };
    setVal('input[aria-label="Minimum message ID"]', "10");
    setVal('input[aria-label="Maximum message ID"]', "200");
    setVal('input[aria-label="Minimum original ID"]', "5");
    setVal('input[aria-label="Minimum send attempts"]', "1");
    setVal('input[aria-label="Maximum send attempts"]', "3");

    const checkByLabel = (text: string) => {
      const lbl = Array.from(panel.querySelectorAll<HTMLLabelElement>("label")).find(
        (l) => l.textContent?.trim() === text,
      )!;
      lbl.querySelector("input")!.click();
    };
    checkByLabel("Has Error");
    checkByLabel("Has Attachment");

    // Multi-stage content search row.
    const addContentBtn = Array.from(panel.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("+ Add Content Filter"),
    )!;
    addContentBtn.click();
    await view.updateComplete;
    const contentRow = panel.querySelector("[data-content-cond-id]")!;
    const cStage = contentRow.querySelector<HTMLSelectElement>('select[aria-label="Content stage"]')!;
    cStage.value = "transformed";
    cStage.dispatchEvent(new Event("change", { bubbles: true }));
    const cText = contentRow.querySelector<HTMLInputElement>('input[aria-label="Content contains"]')!;
    cText.value = "OBX|";
    cText.dispatchEvent(new Event("input", { bubbles: true }));

    // Toggle connectors: Deselect All, then check out_mllp only.
    const deselectAll = Array.from(panel.querySelectorAll<HTMLButtonElement>(".link-btn")).find(
      (b) => b.textContent?.trim() === "Deselect All",
    )!;
    deselectAll.click();
    await view.updateComplete;
    const mllpCb = Array.from(panel.querySelectorAll<HTMLLabelElement>(".connector-check")).find((l) =>
      l.textContent?.includes("MLLP Send"),
    )?.querySelector("input");
    expect(mllpCb).toBeTruthy();
    mllpCb!.click();
    await view.updateComplete;

    // Submit Search.
    const searchBtn = Array.from(view.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.trim() === "Search",
    )!;
    searchBtn.click();
    await flush();
    await view.updateComplete;

    const q = searchBodies[searchBodies.length - 1];
    expect(q.message_type).toBeUndefined();
    expect(q.skip_count).toBe(true);
    expect(q.connector).toEqual(["out_mllp"]);
    expect(q.min_message_id).toBe(10);
    expect(q.max_message_id).toBe(200);
    expect(q.min_original_message_id).toBe(5);
    expect(q.min_send_attempts).toBe(1);
    expect(q.max_send_attempts).toBe(3);
    expect(q.has_error).toBe(true);
    expect(q.has_attachment).toBe(true);
    expect(q.preds).toEqual([
      { field: "message_type", op: "eq", values: [{ type: "string", s: "adt^a01" }], ignore_case: true },
    ]);
    expect(q.payloads).toEqual([
      { stage: "transformed", contains: "OBX|", case_insensitive: true },
    ]);

    // Current Search chips bar shows active filters and lets user remove one chip.
    const chipsBar = view.shadowRoot!.querySelector(".active-filters-bar")!;
    expect(chipsBar.textContent).toContain("Has Error");
    expect(chipsBar.textContent).toContain("Has Attachment");
    expect(chipsBar.textContent).toContain('message_type eq "adt^a01" (i)');
    const removeErrChip = chipsBar.querySelector<HTMLButtonElement>('[data-chip-id="has-error"] .filter-chip-remove')!;
    removeErrChip.click();
    await flush();
    await view.updateComplete;
    expect(searchBodies[searchBodies.length - 1].has_error).toBeUndefined();

    // On-demand Count button executes limit: 1 search without skip_count.
    const countBtn = view.shadowRoot!.querySelector<HTMLElement>(".count-btn")!;
    countBtn.click();
    await flush();
    await view.updateComplete;
    expect(searchBodies[searchBodies.length - 1].limit).toBe(1);
    expect(searchBodies[searchBodies.length - 1].skip_count).toBeUndefined();

    // Sub-row renders hop-specific details (— for unchanged parent metadata).
    const expandBtn = view.shadowRoot!.querySelector<HTMLButtonElement>("tbody tr.parent-row .expand-btn")!;
    expandBtn.click();
    await flush();
    await view.updateComplete;
    const subRows = view.shadowRoot!.querySelectorAll("tbody tr.sub-row");
    expect(subRows.length).toBeGreaterThan(0);
    expect(subRows[0].textContent).toContain("input");
  });

  it("gates Reprocess and Erase (Tombstone) behind confirmation dialogs with reason inputs", async () => {
    const requestedUrls: string[] = [];
    const actions: Array<{ url: string; reasonHeader: string | null; body: string | null }> = [];
    const baseServices = makeMessageServices(requestedUrls);
    const baseApi = baseServices.api;
    const wrappedApi = new ApiClient({
      baseUrl: "http://localhost:8445",
      fetchFn: async (input, init) => {
        const url = String(input);
        const hdrs = new Headers(init?.headers);
        if (url.endsWith("/reprocess")) {
          actions.push({ url, reasonHeader: hdrs.get("X-Access-Reason"), body: init?.body ? String(init.body) : null });
          return new Response(JSON.stringify({ message_id: 999, status: "SENT" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        if (url.endsWith("/tombstone")) {
          actions.push({ url, reasonHeader: hdrs.get("X-Access-Reason"), body: init?.body ? String(init.body) : null });
          return new Response(JSON.stringify({ tombstoned: true, message_id: 102 }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return (baseApi as unknown as { fetchFn: typeof fetch }).fetchFn(input, init);
      },
    });
    wrappedApi.setCSRF("csrf");
    const services: AppServices = { ...baseServices, api: wrappedApi };
    services.session.permissions.set([
      "flow:read",
      "message:read_meta",
      "message:read_content",
      "message:reprocess",
      "message:erase",
    ]);
    services.session.me.set({
      ...services.session.me.get()!,
      permissions: ["flow:read", "message:read_meta", "message:read_content", "message:reprocess", "message:erase"],
    });

    const host = document.createElement("jc-messages-view-test-host") as MessagesViewTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;
    const view = host.shadowRoot!.querySelector("jc-messages-view")! as LitElement & {
      updateComplete: Promise<boolean>;
    };
    await flush();
    await view.updateComplete;

    // Select first message row (#102)
    const firstRow = view.shadowRoot!.querySelector<HTMLElement>("tbody tr.parent-row")!;
    firstRow.click();
    await flush();
    await view.updateComplete;

    // Inline erasure reason input must be removed from the detail header
    const header = view.shadowRoot!.querySelector(".detail-header")!;
    expect(header.querySelector("jc-input")).toBeNull();

    // 1. Reprocess opens confirmation popup without firing API call
    const reprocBtn = Array.from(header.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("Reprocess"),
    )!;
    reprocBtn.click();
    await view.updateComplete;
    expect(actions.length).toBe(0);
    const reprocDlg = view.shadowRoot!.querySelector<HTMLElement & { open: boolean; updateComplete: Promise<boolean> }>(
      'jc-dialog[data-dialog="reprocess-confirm"]',
    )!;
    expect(reprocDlg.open).toBe(true);
    const reprocReasonInput = reprocDlg.querySelector("jc-input")!;
    reprocReasonInput.dispatchEvent(new CustomEvent("jc-input", { detail: { value: "Ticket INC-42" }, bubbles: true, composed: true }));
    await view.updateComplete;
    const confirmReprocBtn = Array.from(reprocDlg.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("Confirm Reprocess"),
    )!;
    confirmReprocBtn.click();
    await flush();
    await view.updateComplete;
    expect(actions.length).toBe(1);
    expect(actions[0].url).toContain("/messages/102/reprocess");
    expect(actions[0].reasonHeader).toBe("Ticket INC-42");
    expect(reprocDlg.open).toBe(false);

    // 2. Erase opens confirmation popup; Cancel aborts; Confirm Erase sends { reason }
    const eraseBtn = Array.from(header.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("Erase (Tombstone)"),
    )!;
    eraseBtn.click();
    await view.updateComplete;
    const eraseDlg = view.shadowRoot!.querySelector<HTMLElement & { open: boolean; updateComplete: Promise<boolean> }>(
      'jc-dialog[data-dialog="erase-confirm"]',
    )!;
    expect(eraseDlg.open).toBe(true);
    const cancelEraseBtn = Array.from(eraseDlg.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("Cancel"),
    )!;
    cancelEraseBtn.click();
    await view.updateComplete;
    expect(eraseDlg.open).toBe(false);
    expect(actions.length).toBe(1);

    eraseBtn.click();
    await view.updateComplete;
    const eraseReasonInput = eraseDlg.querySelector("jc-input")!;
    eraseReasonInput.dispatchEvent(new CustomEvent("jc-input", { detail: { value: "GDPR req 7" }, bubbles: true, composed: true }));
    await view.updateComplete;
    const confirmEraseBtn = Array.from(eraseDlg.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("Confirm Erase"),
    )!;
    confirmEraseBtn.click();
    await flush();
    await view.updateComplete;
    expect(actions.length).toBe(2);
    expect(actions[1].url).toContain("/messages/102/tombstone");
    expect(JSON.parse(actions[1].body!)).toEqual({ reason: "GDPR req 7" });
  });

  it("re-queries the server with sort_by and direction when column headers are clicked", async () => {
    const requestedUrls: string[] = [];
    const searchBodies: SearchQueryRequest[] = [];
    const services = makeMessageServices(requestedUrls, searchBodies);
    const host = document.createElement("jc-messages-view-test-host") as MessagesViewTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;
    const view = host.shadowRoot!.querySelector("jc-messages-view")! as LitElement & {
      updateComplete: Promise<boolean>;
    };
    await flush();
    await view.updateComplete;

    const initialCount = searchBodies.length;
    expect(searchBodies[initialCount - 1].sort_by).toBe("ts_ns");
    expect(searchBodies[initialCount - 1].direction).toBe("desc");

    const idHeaderBtn = Array.from(view.shadowRoot!.querySelectorAll<HTMLButtonElement>("thead th button.sort-btn")).find(
      (b) => b.textContent?.trim().startsWith("ID"),
    )!;
    idHeaderBtn.click();
    await flush();
    await view.updateComplete;
    expect(searchBodies.length).toBe(initialCount + 1);
    expect(searchBodies[searchBodies.length - 1].sort_by).toBe("message_id");
    expect(searchBodies[searchBodies.length - 1].direction).toBe("desc");

    // Clicking ID again toggles direction to asc and re-queries from page 1.
    idHeaderBtn.click();
    await flush();
    await view.updateComplete;
    expect(searchBodies.length).toBe(initialCount + 2);
    expect(searchBodies[searchBodies.length - 1].sort_by).toBe("message_id");
    expect(searchBodies[searchBodies.length - 1].direction).toBe("asc");
    expect(searchBodies[searchBodies.length - 1].cursor).toBeUndefined();
  });

  it("renders full-height messages-panel without 540px cap and splits with detail-panel on selection", async () => {
    const requestedUrls: string[] = [];
    const services = makeMessageServices(requestedUrls);
    const host = document.createElement("jc-messages-view-test-host") as MessagesViewTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;
    const view = host.shadowRoot!.querySelector("jc-messages-view")! as LitElement & {
      updateComplete: Promise<boolean>;
    };
    await flush();
    await view.updateComplete;

    const panel = view.shadowRoot!.querySelector("section.messages-panel");
    expect(panel).toBeTruthy();
    expect(panel!.classList.contains("has-detail")).toBe(false);
    expect(view.shadowRoot!.querySelector("section.detail-panel")).toBeNull();

    const stylesText = (view.constructor as unknown as { styles: { cssText?: string } }).styles.cssText ?? "";
    expect(stylesText).not.toContain("540px");

    const firstRow = view.shadowRoot!.querySelector<HTMLTableRowElement>("tbody tr.parent-row")!;
    firstRow.click();
    await flush();
    await view.updateComplete;

    expect(view.shadowRoot!.querySelector("section.messages-panel")!.classList.contains("has-detail")).toBe(true);
    expect(view.shadowRoot!.querySelector("section.detail-panel")).toBeTruthy();
  });
});
