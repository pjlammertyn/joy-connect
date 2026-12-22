// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { Router, matchPattern, type HistoryAdapter } from "./router.js";

function memoryHistory(initial = "/"): {
  adapter: HistoryAdapter;
  stack: string[];
  triggerPop(url: string): void;
} {
  const stack = [initial];
  let idx = 0;
  let listener: (() => void) | null = null;
  return {
    stack,
    adapter: {
      getURL: () => stack[idx],
      pushState: (url) => {
        stack.splice(idx + 1);
        stack.push(url);
        idx = stack.length - 1;
      },
      replaceState: (url) => {
        stack[idx] = url;
      },
      listenPopState: (fn) => {
        listener = fn;
        return () => {
          listener = null;
        };
      },
    },
    triggerPop(url: string) {
      stack[idx] = url;
      listener?.();
    },
  };
}

test("matchPattern extracts route params and decodes URI segments", () => {
  assert.deepEqual(matchPattern("/flows/:id", "/flows/adt%201"), { id: "adt 1" });
  assert.deepEqual(matchPattern("/flows/{id}/revisions", "/flows/fl_9/revisions"), { id: "fl_9" });
  assert.equal(matchPattern("/flows/:id", "/flows"), null);
  assert.deepEqual(matchPattern("*", "/anything/here"), {});
});

test("Router supports guards, lazy modules, beforeLeave veto, and popstate", async () => {
  let authed = false;
  let lazyLoaded = false;
  let dirty = false;
  const mem = memoryHistory("/flows/fl_42?tab=edit#node=in");

  const router = new Router(
    [
      {
        id: "flowDetail",
        path: "/flows/:id",
        title: "Flow",
        guard: (to) => (authed ? true : `/login?return=${encodeURIComponent(to.pathname)}`),
        load: async () => {
          lazyLoaded = true;
        },
      },
      { id: "login", path: "/login", title: "Login" },
      { id: "flows", path: "/flows", title: "Flows" },
    ],
    mem.adapter,
  );

  // Guard redirects unauthenticated user to /login?return=...
  const initial = await router.start();
  assert.equal(initial?.route.id, "login");
  assert.equal(initial?.search, "?return=%2Fflows%2Ffl_42");
  assert.equal(lazyLoaded, false);

  // Authenticated navigation loads lazy chunk and preserves params/query/hash
  authed = true;
  const loaded = await router.navigate("/flows/fl_42?tab=yaml#node=in");
  assert.equal(loaded?.route.id, "flowDetail");
  assert.equal(loaded?.params.id, "fl_42");
  assert.equal(loaded?.hash, "#node=in");
  assert.equal(lazyLoaded, true);

  // Unsaved-changes veto blocks navigation
  dirty = true;
  const removeHook = router.addBeforeLeave(() => !dirty);
  const blocked = await router.navigate("/flows");
  assert.equal(blocked?.route.id, "flowDetail");

  // Releasing veto allows navigation and popstate resolves back
  dirty = false;
  removeHook();
  const listMatch = await router.navigate("/flows");
  assert.equal(listMatch?.route.id, "flows");

  mem.triggerPop("/flows/fl_99");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(router.current.get()?.params.id, "fl_99");
  router.stop();
});
