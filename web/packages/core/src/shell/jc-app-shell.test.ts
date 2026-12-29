// SPDX-License-Identifier: MPL-2.0

import { ContextProvider } from "@lit/context";
import { afterEach, describe, expect, it } from "vitest";
import "../components/index.js";
import { ApiClient } from "../api/client.js";
import { appServicesContext, createAppServices } from "../context/app-context.js";
import "./jc-app-shell.js";
import type { JcAppShell, NavItem } from "./jc-app-shell.js";

const TEST_NAV: NavItem[] = [
  { id: "dashboard", path: "/", icon: "dashboard", labelKey: "nav.dashboard" },
  { id: "flows", path: "/flows", icon: "flow", labelKey: "nav.flows" },
  { id: "audit", path: "/audit", icon: "audit", labelKey: "nav.audit", permission: "audit:read", role: "admin" },
  { id: "security", path: "/security", icon: "shield", labelKey: "nav.security", role: "admin" },
];

afterEach(() => {
  document.body.replaceChildren();
});

async function mountShell(opts: {
  permissions: string[];
  bindings: Array<{ id: string; principal_id: string; role_name: string; scope_kind: string }>;
}): Promise<JcAppShell> {
  const api = new ApiClient({
    fetchFn: async () => new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } }),
  });
  const services = createAppServices({ app: "viewer", routes: [] });
  // Populate session directly with test bindings & permissions.
  void api;
  services.session.me.set({
    principal_id: "u1",
    username: "tester",
    principal_type: "user",
    auth_method: "session",
    restricted: false,
    permissions: opts.permissions,
    bindings: opts.bindings,
    local_auth_enabled: true,
  });
  services.session.permissions.set(opts.permissions);

  const host = document.createElement("div");
  new ContextProvider(host, { context: appServicesContext, initialValue: services });
  const shell = document.createElement("jc-app-shell") as JcAppShell;
  shell.navItems = TEST_NAV;
  host.appendChild(shell);
  document.body.appendChild(host);
  await shell.updateComplete;
  return shell;
}

describe("jc-app-shell role gating", () => {
  it.each([
    { role: "viewer", perms: ["gui:viewer", "flow:read"] },
    { role: "operator", perms: ["gui:viewer", "flow:read", "flow:deploy"] },
    { role: "flow-developer", perms: ["gui:designer", "flow:read", "flow:write"] },
    { role: "auditor", perms: ["gui:viewer", "flow:read", "audit:read", "audit:export"] },
  ])("hides audit and security menus for non-admin role $role", async ({ role, perms }) => {
    const shell = await mountShell({
      permissions: perms,
      bindings: [{ id: "b1", principal_id: "u1", role_name: role, scope_kind: "global" }],
    });
    const hrefs = Array.from(shell.shadowRoot!.querySelectorAll("nav a")).map((a) => a.getAttribute("href"));
    expect(hrefs).toContain("/");
    expect(hrefs).toContain("/flows");
    expect(hrefs).not.toContain("/audit");
    expect(hrefs).not.toContain("/security");
  });

  it("hides audit and security menus for group-scoped admin", async () => {
    const shell = await mountShell({
      permissions: ["gui:viewer", "audit:read"],
      bindings: [{ id: "b1", principal_id: "u1", role_name: "admin", scope_kind: "group" }],
    });
    const hrefs = Array.from(shell.shadowRoot!.querySelectorAll("nav a")).map((a) => a.getAttribute("href"));
    expect(hrefs).not.toContain("/audit");
    expect(hrefs).not.toContain("/security");
  });

  it("shows audit and security menus for global admin with audit:read", async () => {
    const shell = await mountShell({
      permissions: ["gui:viewer", "flow:read", "audit:read", "user:read"],
      bindings: [{ id: "b1", principal_id: "u1", role_name: "admin", scope_kind: "global" }],
    });
    const hrefs = Array.from(shell.shadowRoot!.querySelectorAll("nav a")).map((a) => a.getAttribute("href"));
    expect(hrefs).toContain("/audit");
    expect(hrefs).toContain("/security");
  });
});
