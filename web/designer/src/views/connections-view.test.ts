// SPDX-License-Identifier: MPL-2.0

import { signal } from "@lit-labs/signals";
import { describe, expect, it, vi } from "vitest";
import { I18nService } from "../../../packages/core/src/i18n/i18n.js";
import "../../../packages/core/src/components/jc-badge.js";
import "../../../packages/core/src/components/jc-button.js";
import "../../../packages/core/src/components/jc-checkbox.js";
import "../../../packages/core/src/components/jc-dialog.js";
import "../../../packages/core/src/components/jc-icon.js";
import "../../../packages/core/src/components/jc-input.js";
import "../../../packages/core/src/components/jc-tabs.js";
import "./connections-view.js";
import type { JcConnectionsView } from "./connections-view.js";

function flushMicrotasks(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function makeMockServices() {
  const api = {
    listConnections: vi.fn().mockResolvedValue({
      items: [
        {
          name: "hisdb",
          kind: "db",
          description: "Hospital EHR read replica",
          enabled: true,
          config: { driver: "postgres", host: "db1.local", port: 5432, database: "ehr", read_only: true },
          revision: 2,
          created_at_ns: 1_700_000_000_000_000_000,
          updated_at_ns: 1_700_000_000_000_000_000,
          updated_by: "alice",
        },
        {
          name: "fhir_r4",
          kind: "fhir",
          enabled: false,
          config: { base_url: "https://fhir.local/r4", version: "R4" },
          revision: 1,
          created_at_ns: 1_700_000_000_000_000_000,
          updated_at_ns: 1_700_000_000_000_000_000,
          updated_by: "bob",
        },
      ],
    }),
    listGrants: vi.fn().mockResolvedValue({
      items: [
        {
          id: "g1",
          flow_id: "01FLOW_ADT",
          profile_name: "hisdb",
          capabilities: ["read"],
          requested_by: "bob",
          approved_by: "",
          created_at_ns: 1_700_000_000_000_000_000,
        },
        {
          id: "g2",
          flow_id: "01FLOW_LAB",
          profile_name: "fhir_r4",
          capabilities: ["read", "write"],
          requested_by: "bob",
          approved_by: "alice",
          created_at_ns: 1_700_000_000_000_000_000,
        },
      ],
    }),
    listFlows: vi.fn().mockResolvedValue({
      items: [
        { id: "01FLOW_ADT", name: "ADT Ingress" },
        { id: "01FLOW_LAB", name: "Lab Results" },
      ],
    }),
    listSecrets: vi.fn().mockResolvedValue({
      items: [{ name: "hisdb_password" }],
    }),
    upsertConnection: vi.fn().mockResolvedValue({ name: "api_main" }),
    deleteConnection: vi.fn().mockResolvedValue(undefined),
    testConnection: vi.fn().mockResolvedValue({
      profile: "hisdb",
      kind: "db",
      ok: true,
      latency_ms: 14,
      message: "SELECT 1 succeeded",
      details: { tls: "TLS 1.3", server: "PostgreSQL 16" },
    }),
    requestGrant: vi.fn().mockResolvedValue({ id: "g3" }),
    approveGrant: vi.fn().mockResolvedValue({ id: "g1", approved_by: "alice" }),
    deleteGrant: vi.fn().mockResolvedValue(undefined),
  };

  return {
    app: "designer" as const,
    api,
    i18n: new I18nService(),
    session: {
      user: signal({ id: "alice", username: "alice" }),
      can: () => true,
    },
    toasts: {
      push: vi.fn(),
    },
  };
}

describe("jc-connections-view", () => {
  it("renders profiles table with endpoints, read-only badge, and used-by grant counts", async () => {
    const services = makeMockServices();
    const el = document.createElement("jc-connections-view") as JcConnectionsView;
    el.services = services as unknown as JcConnectionsView["services"];
    document.body.appendChild(el);
    await flushMicrotasks();
    await el.updateComplete;

    const text = el.shadowRoot?.textContent ?? "";
    expect(text).toContain("Connections & Grants");
    expect(text).toContain("hisdb");
    expect(text).toContain("postgres://db1.local:5432/ehr");
    expect(text).toContain("read-only");
    expect(text).toContain("1 grant");
    expect(text).toContain("fhir_r4");

    // Probe banner shows negotiated details
    const testBtn = Array.from(el.shadowRoot?.querySelectorAll<HTMLElement>("jc-button") ?? []).find((b) =>
      b.textContent?.includes("Test"),
    );
    expect(testBtn).toBeTruthy();
    testBtn?.click();
    await flushMicrotasks();
    await el.updateComplete;

    const afterTestText = el.shadowRoot?.textContent ?? "";
    expect(afterTestText).toContain("SELECT 1 succeeded");
    expect(afterTestText).toContain("tls: TLS 1.3");
    expect(services.api.testConnection).toHaveBeenCalledWith("hisdb");

    // Clicking Used By navigates to Flow Grants filtered to hisdb
    const usedByBtn = el.shadowRoot?.querySelector<HTMLButtonElement>(".chip-btn");
    usedByBtn?.click();
    await el.updateComplete;

    expect(el.activeTab).toBe("grants");
    expect(el.grantProfileFilter).toBe("hisdb");
    const grantText = el.shadowRoot?.querySelector("table")?.textContent ?? "";
    expect(grantText).toContain("ADT Ingress");
    expect(grantText).not.toContain("Lab Results");

    el.remove();
  });

  it("opens structured profile editor and saves validated HTTP profile", async () => {
    const services = makeMockServices();
    const el = document.createElement("jc-connections-view") as JcConnectionsView;
    el.services = services as unknown as JcConnectionsView["services"];
    document.body.appendChild(el);
    await flushMicrotasks();
    await el.updateComplete;

    const newBtn = Array.from(el.shadowRoot?.querySelectorAll<HTMLElement>("jc-button") ?? []).find((b) =>
      b.textContent?.includes("New Profile"),
    );
    newBtn?.click();
    await el.updateComplete;

    expect(el.editorOpen).toBe(true);
    expect(el.shadowRoot?.querySelector("datalist#jc-secret-refs option")?.getAttribute("value")).toBe(
      "secret:hisdb_password",
    );

    // Trigger validation failure on empty name / missing base_url
    el.draftName = "BadName";
    await (el as unknown as { saveProfile: () => Promise<void> }).saveProfile();
    await el.updateComplete;
    expect(el.fieldErrors.name).toBeDefined();
    expect(services.api.upsertConnection).not.toHaveBeenCalled();

    // Fix fields and save cleanly
    el.draftName = "api_main";
    el.draftConfig = { ...el.draftConfig, base_url: "https://api.example.org" };
    await (el as unknown as { saveProfile: () => Promise<void> }).saveProfile();
    await flushMicrotasks();
    await el.updateComplete;

    expect(services.api.upsertConnection).toHaveBeenCalledWith(
      expect.objectContaining({
        name: "api_main",
        kind: "http",
        enabled: true,
        config: expect.objectContaining({ base_url: "https://api.example.org" }),
      }),
    );
    expect(el.editorOpen).toBe(false);

    el.remove();
  });

  it("requires confirmation for approve, revoke, and delete actions", async () => {
    const services = makeMockServices();
    const el = document.createElement("jc-connections-view") as JcConnectionsView;
    el.services = services as unknown as JcConnectionsView["services"];
    document.body.appendChild(el);
    await flushMicrotasks();
    await el.updateComplete;

    // Delete profile requires confirmation
    const delBtn = el.shadowRoot?.querySelector<HTMLElement>('jc-button[label="Delete hisdb"]');
    delBtn?.click();
    await el.updateComplete;
    expect(el.confirmState?.heading).toBe("Delete Connection Profile");
    expect(el.confirmState?.message).toContain("1 associated flow grant");
    expect(services.api.deleteConnection).not.toHaveBeenCalled();

    await (el as unknown as { runConfirm: () => Promise<void> }).runConfirm();
    expect(services.api.deleteConnection).toHaveBeenCalledWith("hisdb");

    // Switch to grants tab and confirm approve
    el.activeTab = "grants";
    await el.updateComplete;
    const approveBtn = Array.from(el.shadowRoot?.querySelectorAll<HTMLElement>("jc-button") ?? []).find((b) =>
      b.textContent?.includes("Approve Grant"),
    );
    approveBtn?.click();
    await el.updateComplete;
    expect(el.confirmState?.heading).toBe("Approve Flow Grant");
    expect(services.api.approveGrant).not.toHaveBeenCalled();

    await (el as unknown as { runConfirm: () => Promise<void> }).runConfirm();
    expect(services.api.approveGrant).toHaveBeenCalledWith("g1");
    await flushMicrotasks();
    await el.updateComplete;

    // Revoke grant requires confirmation
    const revokeBtn = Array.from(el.shadowRoot?.querySelectorAll<HTMLElement>("jc-button") ?? []).find((b) =>
      b.textContent?.includes("Revoke"),
    );
    expect(revokeBtn).toBeTruthy();
    revokeBtn?.click();
    await el.updateComplete;
    expect(el.confirmState?.heading).toBe("Revoke Flow Grant");
    await (el as unknown as { runConfirm: () => Promise<void> }).runConfirm();
    expect(services.api.deleteGrant).toHaveBeenCalledWith("g1");

    el.remove();
  });

  it("submits a new flow grant request", async () => {
    const services = makeMockServices();
    const el = document.createElement("jc-connections-view") as JcConnectionsView;
    el.services = services as unknown as JcConnectionsView["services"];
    document.body.appendChild(el);
    await flushMicrotasks();
    await el.updateComplete;

    el.activeTab = "grants";
    await el.updateComplete;

    const reqBtn = Array.from(el.shadowRoot?.querySelectorAll<HTMLElement>("jc-button") ?? []).find((b) =>
      b.textContent?.includes("Request Grant"),
    );
    reqBtn?.click();
    await el.updateComplete;
    expect(el.grantDlgOpen).toBe(true);
    expect(el.grantFlowId).toBe("01FLOW_ADT");
    expect(el.grantProfileName).toBe("hisdb");
    expect(el.grantCapabilities).toEqual(["read"]);

    await (el as unknown as { submitGrantRequest: () => Promise<void> }).submitGrantRequest();
    expect(services.api.requestGrant).toHaveBeenCalledWith({
      flow_id: "01FLOW_ADT",
      profile_name: "hisdb",
      capabilities: ["read"],
    });
    expect(el.grantDlgOpen).toBe(false);

    el.remove();
  });

  it("shows explanatory banner distinguishing Flow Grants from Administration → Approvals", async () => {
    const services = makeMockServices();
    const el = document.createElement("jc-connections-view") as JcConnectionsView;
    el.services = services as unknown as JcConnectionsView["services"];
    document.body.appendChild(el);
    await flushMicrotasks();
    await el.updateComplete;

    el.activeTab = "grants";
    await el.updateComplete;

    const banner = el.shadowRoot?.querySelector(".info-banner")?.textContent ?? "";
    expect(banner).toContain("Flow Grants (Standing Runtime Permissions)");
    expect(banner).toContain("revoked");
    expect(banner).toContain("Administration → Approvals");

    el.remove();
  });
});
