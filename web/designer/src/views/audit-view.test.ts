// SPDX-License-Identifier: MPL-2.0

import { ContextProvider } from "@lit/context";
import { signal } from "@lit-labs/signals";
import { afterEach, describe, expect, it, vi } from "vitest";
import "../../../packages/core/src/components/index.js";
import {
  I18nService,
  ToastStore,
  appServicesContext,
  type AppServices,
  type JcDataTable,
} from "../../../packages/core/src/index.js";
import "./audit-view.js";
import type { JcAuditView } from "./audit-view.js";

afterEach(() => {
  document.body.replaceChildren();
  localStorage.clear();
});

function makeAuditServices() {
  const api = {
    queryAudit: vi.fn().mockResolvedValue({
      items: [
        {
          id: 42,
          ts_ns: Date.UTC(2026, 11, 29, 10, 15, 0) * 1_000_000,
          actor_type: "user",
          actor_id: "u1",
          actor_name: "admin",
          ip: "127.0.0.1",
          user_agent_class: "browser",
          request_id: "req-xyz-123",
          action: "audit.export",
          target_type: "flow",
          target_id: "f1",
          flow_id: "f1",
          reason: "Compliance review",
          outcome: "success",
          detail_json: JSON.stringify({ format: "csv", limit: 500 }),
          prev_hash: "PREVHASH000011112222",
          hash: "ABCDEFGH1234567890FULLHASH",
        },
      ],
      total: 55,
      limit: 25,
      offset: 0,
    }),
    verifyAudit: vi.fn().mockResolvedValue({ valid: true, verified_events: 55, last_id: 55 }),
    exportAudit: vi.fn().mockResolvedValue(""),
  };

  const services = {
    app: "designer",
    api,
    i18n: new I18nService(),
    toasts: new ToastStore(),
    session: {
      isAuthenticated: signal(true),
      can: (p: string) => p === "audit:read" || p === "audit:export",
    },
  } as unknown as AppServices;

  return { services, api };
}

async function mountAuditView(services: AppServices): Promise<JcAuditView> {
  const host = document.createElement("div");
  new ContextProvider(host, { context: appServicesContext, initialValue: services });
  const el = document.createElement("jc-audit-view") as JcAuditView;
  host.appendChild(el);
  document.body.appendChild(host);
  await el.updateComplete;
  await new Promise((r) => setTimeout(r, 0));
  await el.updateComplete;
  return el;
}

describe("jc-audit-view", () => {
  it("loads audit events sorted by timestamp descending, shows Timestamp column, and supports pagination & sorting", async () => {
    const { services, api } = makeAuditServices();
    const el = await mountAuditView(services);

    expect(api.queryAudit).toHaveBeenCalledWith({
      limit: 25,
      offset: 0,
      sort_by: "ts_ns",
      sort_dir: "desc",
      action: undefined,
      flow_id: undefined,
      q: undefined,
    });

    const dt = el.shadowRoot!.querySelector("jc-data-table") as JcDataTable;
    await dt.updateComplete;
    const headerLabels = Array.from(dt.shadowRoot!.querySelectorAll("thead th .th-label")).map((n) =>
      n.textContent?.trim(),
    );
    expect(headerLabels).toContain("Timestamp");
    expect(headerLabels[0]).toBe("Timestamp");
    expect(dt.shadowRoot!.textContent).toContain("Showing 1–1 of 55");

    // Next page sends offset=25
    const nextBtn = dt.shadowRoot!.querySelector<HTMLButtonElement>('button[aria-label="Next page"]')!;
    nextBtn.click();
    await new Promise((r) => setTimeout(r, 0));
    expect(api.queryAudit).toHaveBeenLastCalledWith({
      limit: 25,
      offset: 25,
      sort_by: "ts_ns",
      sort_dir: "desc",
      action: undefined,
      flow_id: undefined,
      q: undefined,
    });

    // Sort by Action resets to page 1 (offset 0)
    const actionSort = dt.shadowRoot!.querySelector<HTMLButtonElement>('th[data-col-id="action"] button.th-sort')!;
    actionSort.click();
    await new Promise((r) => setTimeout(r, 0));
    expect(api.queryAudit).toHaveBeenLastCalledWith({
      limit: 25,
      offset: 0,
      sort_by: "action",
      sort_dir: "desc",
      action: undefined,
      flow_id: undefined,
      q: undefined,
    });

    // Click row to open Audit Event Details inspector
    await el.updateComplete;
    await dt.updateComplete;
    const row = dt.shadowRoot!.querySelector<HTMLTableRowElement>('tbody tr[data-row="42"]')!;
    row.click();
    await el.updateComplete;
    await dt.updateComplete;

    expect(row.getAttribute("data-selected")).toBe("true");
    const panel = el.shadowRoot!.querySelector(".detail-panel")!;
    expect(panel).toBeTruthy();
    const panelText = panel.textContent ?? "";
    expect(panelText).toContain("Audit Event #42");
    expect(panelText).toContain("req-xyz-123");
    expect(panelText).toContain("browser");
    expect(panelText).toContain("Compliance review");
    expect(panelText).toContain("ABCDEFGH1234567890FULLHASH");
    expect(panelText).toContain("PREVHASH000011112222");
    expect(panelText).toContain("format");
    expect(panelText).toContain("csv");
    expect(panelText).toContain("500");

    // Toggle to Raw JSON view -> syntax highlighted tokens
    const rawBtn = Array.from(panel.querySelectorAll<HTMLButtonElement>(".seg-btn")).find(
      (b) => b.textContent?.trim() === "Raw JSON",
    )!;
    rawBtn.click();
    await el.updateComplete;
    expect(panel.querySelector("pre.code span.tok-key")).toBeTruthy();

    // Close detail panel
    const closeBtn = panel.querySelector<HTMLElement>('jc-button[aria-label="Close audit event details"]')!;
    closeBtn.click();
    await el.updateComplete;
    expect(el.shadowRoot!.querySelector(".detail-panel")).toBeNull();
  });
});
