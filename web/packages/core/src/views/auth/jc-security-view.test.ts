// SPDX-License-Identifier: MPL-2.0

import { ContextProvider } from "@lit/context";
import { signal } from "@lit-labs/signals";
import { expect, test, vi } from "vitest";
import "../../components/index.js";
import { appServicesContext, type AppServices } from "../../context/app-context.js";
import { I18nService } from "../../i18n/i18n.js";
import { ToastStore } from "../../stores/toasts.js";
import "./jc-security-view.js";
import type { JcSecurityView } from "./jc-security-view.js";

function makeMockServices(opts: {
  app?: "designer" | "viewer";
  permissions?: string[];
  localAuthEnabled?: boolean;
}) {
  const perms = opts.permissions ?? ["user:read", "user:write", "session:revoke_any"];
  const me = {
    principal_id: "u-admin",
    username: "admin",
    principal_type: "user",
    auth_method: "local",
    restricted: false,
    permissions: perms,
    local_auth_enabled: opts.localAuthEnabled ?? true,
    oidc_enabled: false,
    ldap_enabled: false,
  };
  const api = {
    listAllSessions: vi.fn().mockResolvedValue({
      items: [
        {
          id: "sh-1",
          user_id: "u-admin",
          username: "admin",
          app: "designer",
          auth_method: "local",
          mfa_satisfied: true,
          restricted: false,
          ip: "127.0.0.1",
          user_agent: "Mozilla/5.0",
          created_at: "2026-12-28T10:00:00Z",
          last_seen_at: "2026-12-28T10:05:00Z",
          expires_at: "2026-12-28T18:00:00Z",
          current: true,
        },
        {
          id: "sh-2",
          user_id: "u-bob",
          username: "bob",
          app: "viewer",
          auth_method: "local",
          mfa_satisfied: false,
          restricted: false,
          ip: "10.0.0.5",
          user_agent: "Chrome",
          created_at: "2026-12-28T09:00:00Z",
          last_seen_at: "2026-12-28T09:30:00Z",
          expires_at: "2026-12-28T17:00:00Z",
          current: false,
        },
      ],
    }),
    listMySessions: vi.fn().mockResolvedValue({ items: [] }),
    listSessionHistory: vi.fn().mockResolvedValue({
      items: [
        {
          id: 42,
          timestamp: "2026-12-28T10:00:00Z",
          actor_id: "u-admin",
          actor_name: "admin",
          action: "auth.login",
          outcome: "success",
          ip: "127.0.0.1",
          user_agent_class: "browser",
        },
      ],
    }),
    listMySessionHistory: vi.fn().mockResolvedValue({ items: [] }),
    listUsers: vi.fn().mockResolvedValue({
      items: [
        {
          id: "u-admin",
          username: "admin",
          principal_type: "user",
          auth_source: "local",
          status: "active",
          must_change_password: false,
          mfa_enabled: true,
          failed_attempts: 0,
          created_at: "2026-12-01T00:00:00Z",
          updated_at: "2026-12-01T00:00:00Z",
        },
        {
          id: "u-bob",
          username: "bob",
          principal_type: "user",
          auth_source: "local",
          status: "active",
          must_change_password: false,
          mfa_enabled: false,
          failed_attempts: 0,
          created_at: "2026-12-02T00:00:00Z",
          updated_at: "2026-12-02T00:00:00Z",
        },
      ],
    }),
    listRoles: vi.fn().mockResolvedValue({
      items: [{ name: "viewer", description: "", built_in: true, permissions: [], revision: 1 }],
    }),
    createUser: vi.fn(),
    deleteUser: vi.fn().mockResolvedValue(undefined),
    disableUser: vi.fn().mockResolvedValue(undefined),
    enableUser: vi.fn().mockResolvedValue(undefined),
    unlockUser: vi.fn().mockResolvedValue(undefined),
    revokeAnySession: vi.fn().mockResolvedValue(undefined),
    revokeMySession: vi.fn().mockResolvedValue(undefined),
    revokeUserSessions: vi.fn().mockResolvedValue(undefined),
    putUserBindings: vi.fn().mockResolvedValue({ items: [] }),
  };

  const services = {
    app: opts.app ?? "designer",
    api,
    i18n: new I18nService(),
    toasts: new ToastStore(),
    session: {
      isAuthenticated: signal(true),
      me: signal(me),
      user: signal(null),
      permissions: signal(perms),
      restricted: signal(false),
      can: (p: string) => perms.includes(p),
      clear: vi.fn(),
    },
    events: { disconnect: vi.fn() },
    flows: { clear: vi.fn() },
    router: { navigate: vi.fn().mockResolvedValue(undefined) },
  } as unknown as AppServices;

  return { services, api };
}

async function mountSecurityView(services: AppServices): Promise<JcSecurityView> {
  const host = document.createElement("div");
  new ContextProvider(host, { context: appServicesContext, initialValue: services });
  const el = document.createElement("jc-security-view") as JcSecurityView;
  host.appendChild(el);
  document.body.appendChild(host);
  await el.updateComplete;
  await new Promise((r) => setTimeout(r, 0));
  await el.updateComplete;
  return el;
}

test("jc-security-view shows active sessions, session history, and local user management in designer", async () => {
  const { services, api } = makeMockServices({ app: "designer", localAuthEnabled: true });
  const el = await mountSecurityView(services);

  expect(api.listAllSessions).toHaveBeenCalledTimes(1);
  expect(el.shadowRoot?.textContent).toContain("admin");
  expect(el.shadowRoot?.textContent).toContain("bob");

  // Switch to Session History
  el.activeTab = "history";
  await el.updateComplete;
  const tabs = el.shadowRoot?.querySelector("jc-tabs");
  tabs?.dispatchEvent(new CustomEvent("jc-tab-change", { detail: { id: "history" }, bubbles: true, composed: true }));
  await new Promise((r) => setTimeout(r, 0));
  await el.updateComplete;
  expect(api.listSessionHistory).toHaveBeenCalledTimes(1);
  expect(el.shadowRoot?.textContent).toContain("Sign in");

  // Switch to Users tab (local DB enabled -> Add User button present)
  tabs?.dispatchEvent(new CustomEvent("jc-tab-change", { detail: { id: "users" }, bubbles: true, composed: true }));
  await new Promise((r) => setTimeout(r, 0));
  await el.updateComplete;
  expect(api.listUsers).toHaveBeenCalledTimes(1);
  expect(el.shadowRoot?.textContent).toContain("Add User");
  expect(el.shadowRoot?.textContent).toContain("Local DB: enabled");

  el.parentElement?.remove();
});

test("jc-security-view disables local add/delete user actions when local auth is off or in viewer", async () => {
  const ext = makeMockServices({ app: "designer", localAuthEnabled: false });
  const elExt = await mountSecurityView(ext.services);
  const tabsExt = elExt.shadowRoot?.querySelector("jc-tabs");
  tabsExt?.dispatchEvent(new CustomEvent("jc-tab-change", { detail: { id: "users" }, bubbles: true, composed: true }));
  await new Promise((r) => setTimeout(r, 0));
  await elExt.updateComplete;
  expect(elExt.shadowRoot?.textContent).toContain("Local DB: disabled");
  expect(elExt.shadowRoot?.textContent).not.toContain("Add User");
  elExt.parentElement?.remove();

  const viewer = makeMockServices({ app: "viewer", localAuthEnabled: true });
  const elViewer = await mountSecurityView(viewer.services);
  const tabsViewer = elViewer.shadowRoot?.querySelector("jc-tabs");
  tabsViewer?.dispatchEvent(new CustomEvent("jc-tab-change", { detail: { id: "users" }, bubbles: true, composed: true }));
  await new Promise((r) => setTimeout(r, 0));
  await elViewer.updateComplete;
  expect(elViewer.shadowRoot?.textContent).toContain("Read-only in Viewer");
  expect(elViewer.shadowRoot?.textContent).not.toContain("Add User");
  elViewer.parentElement?.remove();
});
