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
} from "../../../packages/core/src/index.js";
import "./operations-view.js";
import type { JcOperationsView } from "./operations-view.js";

afterEach(() => {
  document.body.replaceChildren();
});

describe("jc-operations-view", () => {
  it("renders parquet rows, formatted size_bytes, alert rules, and alert events", async () => {
    const api = {
      listStorageFiles: vi.fn().mockResolvedValue({
        items: [
          {
            file_id: "pq-1",
            flow_id: "flow-1",
            path: "flow_id=flow-1/date=2026-12-29/part-1.parquet",
            rows: 1234,
            messages: 500,
            size_bytes: 2 * 1024 * 1024,
            min_ts: 1,
            max_ts: 2,
          },
        ],
      }),
      listAlertRules: vi.fn().mockResolvedValue({
        items: [
          {
            id: "r1",
            name: "High errors",
            condition_type: "error_count",
            threshold: 5,
            severity: "critical",
            enabled: true,
          },
        ],
      }),
      listAlertEvents: vi.fn().mockResolvedValue({
        items: [
          {
            id: "e1",
            rule_id: "r1",
            rule_name: "High errors",
            severity: "critical",
            status: "open",
            value: 7,
            message: "7 errors observed",
          },
        ],
      }),
    };

    const services = {
      app: "viewer",
      api,
      i18n: new I18nService(),
      toasts: new ToastStore(),
      session: {
        isAuthenticated: signal(true),
        can: () => true,
      },
    } as unknown as AppServices;

    const host = document.createElement("div");
    new ContextProvider(host, { context: appServicesContext, initialValue: services });
    const el = document.createElement("jc-operations-view") as JcOperationsView;
    host.appendChild(el);
    document.body.appendChild(host);
    await el.updateComplete;
    await new Promise((r) => setTimeout(r, 0));
    await el.updateComplete;

    const refreshBtn = el.shadowRoot?.querySelector("jc-button");
    expect(refreshBtn?.getAttribute("variant")).toBe("secondary");

    const tables = Array.from(el.shadowRoot?.querySelectorAll("jc-table") ?? []) as Array<
      HTMLElement & { updateComplete: Promise<boolean> }
    >;
    expect(tables.length).toBe(3);
    for (const t of tables) {
      await t.updateComplete;
    }

    const eventsText = tables[0]!.shadowRoot?.textContent ?? "";
    expect(eventsText).toContain("High errors");
    expect(eventsText).toContain("7 errors observed");

    const rulesText = tables[1]!.shadowRoot?.textContent ?? "";
    expect(rulesText).toContain("High errors");
    expect(rulesText).toContain("error_count");
    expect(rulesText).toContain("yes");

    const filesText = tables[2]!.shadowRoot?.textContent ?? "";
    expect(filesText).toContain((1234).toLocaleString());
    expect(filesText).toContain("2.00 MiB");
    expect(tables[2]!.shadowRoot?.querySelector("span[title]")?.getAttribute("title")).toBe(
      `${(2 * 1024 * 1024).toLocaleString()} bytes`,
    );
  });
});
