// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "vitest";
import { ApiClient } from "../api/client.js";
import { ShortcutsRegistry } from "../shortcuts/shortcuts.js";
import { FlowsStore } from "./flows.js";
import { SessionStore } from "./session.js";
import { ToastStore } from "./toasts.js";

test("SessionStore signals update permissions and auth state", async () => {
  const api = new ApiClient({
    fetchFn: async () =>
      new Response(
        JSON.stringify({
          principal_id: "u-adm",
          username: "adm",
          principal_type: "user",
          auth_method: "session",
          restricted: false,
          csrf_token: "c1",
          permissions: ["flow:read", "flow:write"],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
  });
  const sess = new SessionStore(api);
  expect(sess.isAuthenticated.get()).toBe(false);
  await sess.refreshMe();
  expect(sess.isAuthenticated.get()).toBe(true);
  expect(sess.can("flow:write")).toBe(true);
  expect(sess.can("user:write")).toBe(false);
  expect(sess.hasRole("admin")).toBe(false);
  expect(sess.isAdmin.get()).toBe(false);
  sess.clear();
  expect(sess.isAuthenticated.get()).toBe(false);
});

test("SessionStore.hasRole and isAdmin require global admin binding", async () => {
  const makeSession = (bindings: Array<{ id: string; principal_id: string; role_name: string; scope_kind: string }>) =>
    new SessionStore(
      new ApiClient({
        fetchFn: async () =>
          new Response(
            JSON.stringify({
              principal_id: "u1",
              username: "u1",
              principal_type: "user",
              auth_method: "session",
              restricted: false,
              permissions: ["audit:read", "flow:read"],
              bindings,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
      }),
    );

  // Global admin
  const adminSess = makeSession([{ id: "b1", principal_id: "u1", role_name: "admin", scope_kind: "global" }]);
  await adminSess.refreshMe();
  expect(adminSess.hasRole("admin")).toBe(true);
  expect(adminSess.isAdmin.get()).toBe(true);

  // Empty scope_kind counts as global (matches backend hasAdminBinding)
  const adminImplicitSess = makeSession([{ id: "b2", principal_id: "u1", role_name: "admin", scope_kind: "" }]);
  await adminImplicitSess.refreshMe();
  expect(adminImplicitSess.hasRole("admin")).toBe(true);

  // Non-global scoped admin is NOT global admin
  const scopedAdminSess = makeSession([{ id: "b3", principal_id: "u1", role_name: "admin", scope_kind: "group" }]);
  await scopedAdminSess.refreshMe();
  expect(scopedAdminSess.hasRole("admin")).toBe(false);
  expect(scopedAdminSess.isAdmin.get()).toBe(false);

  // Auditor (even with audit:read) is NOT admin
  const auditorSess = makeSession([{ id: "b4", principal_id: "u1", role_name: "auditor", scope_kind: "global" }]);
  await auditorSess.refreshMe();
  expect(auditorSess.hasRole("admin")).toBe(false);
  expect(auditorSess.hasRole("auditor")).toBe(true);
  expect(auditorSess.isAdmin.get()).toBe(false);

  // Viewer is NOT admin
  const viewerSess = makeSession([{ id: "b5", principal_id: "u1", role_name: "viewer", scope_kind: "global" }]);
  await viewerSess.refreshMe();
  expect(viewerSess.hasRole("admin")).toBe(false);
  expect(viewerSess.isAdmin.get()).toBe(false);

  // Unauthenticated
  viewerSess.clear();
  expect(viewerSess.hasRole("admin")).toBe(false);
  expect(viewerSess.isAdmin.get()).toBe(false);
});

test("FlowsStore reacts to SSE flow.deleted and resync events", () => {
  const api = new ApiClient({ fetchFn: async () => new Response("{}", { status: 200 }) });
  const flows = new FlowsStore(api);
  flows.items.set([
    {
      id: "fl_1",
      name: "adt",
      enabled: true,
      revision: 1,
      ui_revision: 1,
      definition_hash: "h",
      created_at: "",
      updated_at: "",
      spec: { storage: {} },
    },
  ]);
  flows.applyEvent("flow.deleted", { id: "fl_1" });
  expect(flows.items.get().length).toBe(0);
  flows.applyEvent("resync", {});
  expect(flows.stale.get()).toBe(true);
});

test("FlowsStore deployedOnly filters list, ignores undeployed creates, removes on undeploy, and reloads on deploy", async () => {
  const seenUrls: string[] = [];
  const api = new ApiClient({
    fetchFn: async (input) => {
      seenUrls.push(String(input));
      return new Response(
        JSON.stringify({
          items: [
            {
              id: "fl_dep",
              name: "deployed-flow",
              enabled: true,
              revision: 1,
              ui_revision: 1,
              definition_hash: "h",
              created_at: "",
              updated_at: "",
              spec: { storage: {} },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    },
  });
  const flows = new FlowsStore(api, { deployedOnly: true });
  await flows.list();
  expect(seenUrls[0]).toContain("deployed=true");
  expect(flows.items.get().map((f) => f.id)).toEqual(["fl_dep"]);

  // Undeployed flow.created must not appear in viewer store.
  flows.applyEvent("flow.created", {
    flow: {
      id: "fl_draft",
      name: "draft-flow",
      enabled: false,
      revision: 1,
      ui_revision: 1,
      definition_hash: "h2",
      created_at: "",
      updated_at: "",
      spec: { storage: {} },
    },
  });
  expect(flows.items.get().map((f) => f.id)).toEqual(["fl_dep"]);

  // Undeploy immediately removes flow.
  flows.applyEvent("flow.undeployed", { flow_id: "fl_dep" });
  expect(flows.items.get().length).toBe(0);

  // Deploy reloads from API.
  flows.applyEvent("flow.deployed", { flow_id: "fl_dep" });
  await new Promise((r) => setTimeout(r, 15));
  expect(seenUrls.length).toBe(2);
  expect(flows.items.get().map((f) => f.id)).toEqual(["fl_dep"]);
});

test("ToastStore manages notifications and ShortcutsRegistry detects conflicts", () => {
  const toasts = new ToastStore();
  const id = toasts.push("Saved flow", "ok", 0);
  expect(toasts.items.get().length).toBe(1);
  toasts.dismiss(id);
  expect(toasts.items.get().length).toBe(0);

  const reg = new ShortcutsRegistry();
  let triggered = 0;
  reg.register({ id: "palette", chord: "Ctrl+K", description: "Command palette", handler: () => triggered++ });
  expect(() =>
    reg.register({ id: "dup", chord: "mod+k", description: "Duplicate", handler: () => {} }),
  ).toThrow();
  expect(reg.handleKeyEvent({ key: "k", ctrlKey: true })).toBe(true);
  expect(triggered).toBe(1);
  expect(
    reg.handleKeyEvent({ key: "k", ctrlKey: true, target: { tagName: "INPUT" } as unknown as EventTarget }),
  ).toBe(false);
});
