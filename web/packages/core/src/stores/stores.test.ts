// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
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
  assert.equal(sess.isAuthenticated.get(), false);
  await sess.refreshMe();
  assert.equal(sess.isAuthenticated.get(), true);
  assert.equal(sess.can("flow:write"), true);
  assert.equal(sess.can("user:write"), false);
  sess.clear();
  assert.equal(sess.isAuthenticated.get(), false);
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
  assert.equal(flows.items.get().length, 0);
  flows.applyEvent("resync", {});
  assert.equal(flows.stale.get(), true);
});

test("ToastStore manages notifications and ShortcutsRegistry detects conflicts", () => {
  const toasts = new ToastStore();
  const id = toasts.push("Saved flow", "ok", 0);
  assert.equal(toasts.items.get().length, 1);
  toasts.dismiss(id);
  assert.equal(toasts.items.get().length, 0);

  const reg = new ShortcutsRegistry();
  let triggered = 0;
  reg.register({ id: "palette", chord: "Ctrl+K", description: "Command palette", handler: () => triggered++ });
  assert.throws(() =>
    reg.register({ id: "dup", chord: "mod+k", description: "Duplicate", handler: () => {} }),
  );
  assert.equal(reg.handleKeyEvent({ key: "k", ctrlKey: true }), true);
  assert.equal(triggered, 1);
  assert.equal(
    reg.handleKeyEvent({ key: "k", ctrlKey: true, target: { tagName: "INPUT" } as unknown as EventTarget }),
    false,
  );
});
