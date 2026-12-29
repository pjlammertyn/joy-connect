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
import "./admin-view.js";
import type { JcAdminView } from "./admin-view.js";

afterEach(() => {
  document.body.replaceChildren();
});

function makeAdminServices(permissions: string[]) {
  const api = {
    listSecrets: vi.fn().mockResolvedValue({
      items: [{ name: "sftp_prod_pass", key_id: "1", description: "Prod SFTP", updated_by: "admin" }],
    }),
    putSecret: vi.fn().mockResolvedValue({ name: "db_pass", stored: true }),
    deleteSecret: vi.fn().mockResolvedValue(undefined),
    listStorageFiles: vi.fn().mockResolvedValue({ items: [] }),
    listApprovals: vi.fn().mockResolvedValue({
      items: [
        {
          id: "ap-1",
          action: "library:publish",
          status: "pending",
          requested_by: "u-alice",
        },
      ],
    }),
    createApproval: vi.fn().mockResolvedValue({ id: "ap-2" }),
    approveRequest: vi.fn().mockResolvedValue({ id: "ap-1", status: "approved" }),
    rejectRequest: vi.fn().mockResolvedValue({ id: "ap-1", status: "rejected" }),
    listAlertRules: vi.fn().mockResolvedValue({ items: [] }),
    listAlertEvents: vi.fn().mockResolvedValue({ items: [] }),
    getDicomConformance: vi.fn().mockResolvedValue(null),
  };

  const services = {
    app: "designer",
    api,
    i18n: new I18nService(),
    toasts: new ToastStore(),
    session: {
      isAuthenticated: signal(true),
      can: (p: string) => permissions.includes(p),
    },
  } as unknown as AppServices;

  return { services, api };
}

async function mountAdminView(services: AppServices): Promise<JcAdminView> {
  const host = document.createElement("div");
  new ContextProvider(host, { context: appServicesContext, initialValue: services });
  const el = document.createElement("jc-admin-view") as JcAdminView;
  host.appendChild(el);
  document.body.appendChild(host);
  await el.updateComplete;
  await new Promise((r) => setTimeout(r, 0));
  await el.updateComplete;
  return el;
}

describe("jc-admin-view secrets and approvals", () => {
  it("shows explanation, Store Secret form, and Delete button when user has secret:write", async () => {
    const { services, api } = makeAdminServices(["config:read", "secret:write"]);
    const el = await mountAdminView(services);

    const banner = el.shadowRoot?.querySelector(".info-banner")?.textContent ?? "";
    expect(banner).toContain("AES-256-GCM");
    expect(banner).toContain("write-only");
    expect(banner).toContain("${secret:name}");

    const storeCan = el.shadowRoot?.querySelector('jc-can[permission="secret:write"]');
    expect(storeCan).toBeTruthy();

    el.secretName = "db_pass";
    el.secretValue = "Sup3rSecret!";
    el.secretDesc = "Database password";
    await el.updateComplete;

    const storeBtn = Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("Store Secret"),
    )!;
    expect(storeBtn).toBeTruthy();
    storeBtn.click();
    await new Promise((r) => setTimeout(r, 0));
    expect(api.putSecret).toHaveBeenCalledWith({
      name: "db_pass",
      value: "Sup3rSecret!",
      description: "Database password",
    });

    const table = el.shadowRoot!.querySelector("jc-table") as HTMLElement & { updateComplete: Promise<boolean> };
    await table.updateComplete;
    expect(table.shadowRoot!.querySelector('jc-can[permission="secret:write"]')).toBeTruthy();
    expect(table.shadowRoot!.textContent).toContain("Delete");
  });

  it("hides Store Secret form and Delete button when user lacks secret:write", async () => {
    const { services } = makeAdminServices(["config:read"]);
    const el = await mountAdminView(services);

    const formCan = el.shadowRoot!.querySelector('jc-can[permission="secret:write"]') as HTMLElement & {
      updateComplete: Promise<boolean>;
    };
    await formCan.updateComplete;
    expect(formCan.shadowRoot?.querySelector("slot")).toBeNull();

    const table = el.shadowRoot!.querySelector("jc-table") as HTMLElement & { updateComplete: Promise<boolean> };
    await table.updateComplete;
    const rowCan = table.shadowRoot!.querySelector('jc-can[permission="secret:write"]') as HTMLElement & {
      updateComplete: Promise<boolean>;
    };
    await rowCan.updateComplete;
    expect(rowCan.shadowRoot?.querySelector("slot")).toBeNull();
  });

  it("shows Approvals explanation and Approve/Reject buttons when user has grant:approve", async () => {
    const { services, api } = makeAdminServices(["grant:approve"]);
    const el = await mountAdminView(services);

    const approvalsTab = Array.from(el.shadowRoot!.querySelectorAll<HTMLElement>(".tabs jc-button")).find((b) =>
      b.textContent?.includes("Approvals"),
    )!;
    approvalsTab.click();
    await new Promise((r) => setTimeout(r, 0));
    await el.updateComplete;

    const banner = el.shadowRoot?.querySelector(".info-banner")?.textContent ?? "";
    expect(banner).toContain("One-Time Administrative Sign-Offs");
    expect(banner).toContain("X-Approval-Id");
    expect(banner).toContain("Connections → Flow Grants");

    expect(el.shadowRoot?.querySelector('jc-can[permission="grant:approve"]')).toBeTruthy();
    const table = el.shadowRoot!.querySelector("jc-table") as HTMLElement & { updateComplete: Promise<boolean> };
    await table.updateComplete;

    const approveBtn = Array.from(table.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("Approve"),
    )!;
    const rejectBtn = Array.from(table.shadowRoot!.querySelectorAll<HTMLElement>("jc-button")).find((b) =>
      b.textContent?.includes("Reject"),
    )!;
    expect(approveBtn).toBeTruthy();
    expect(rejectBtn).toBeTruthy();

    approveBtn.click();
    await new Promise((r) => setTimeout(r, 0));
    expect(api.approveRequest).toHaveBeenCalledWith("ap-1", "approved");
  });
});
