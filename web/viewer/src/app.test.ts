// SPDX-License-Identifier: MPL-2.0

import { afterEach, describe, expect, it, vi } from "vitest";
import "../../packages/core/src/components/index.js";
import { VIEWER_NAV, type JcViewerApp } from "./app.js";

const origFetch = globalThis.fetch;
const origEventSource = globalThis.EventSource;

class FakeEventSource {
  addEventListener() {}
  removeEventListener() {}
  close() {}
}

afterEach(() => {
  globalThis.fetch = origFetch;
  globalThis.EventSource = origEventSource;
  document.body.replaceChildren();
  window.history.replaceState(null, "", "/");
  vi.restoreAllMocks();
});

describe("jc-viewer-app Designer-only route isolation", () => {
  it("excludes audit and security from viewer nav", () => {
    expect(VIEWER_NAV.find((n) => n.id === "audit")).toBeUndefined();
    expect(VIEWER_NAV.find((n) => n.id === "security")).toBeUndefined();
  });

  it("redirects even admin users away from /audit and /security to /", async () => {
    globalThis.EventSource = FakeEventSource as unknown as typeof EventSource;
    for (const target of ["/audit", "/security"]) {
      window.history.replaceState(null, "", target);
      globalThis.fetch = vi.fn(async (input) => {
        const url = String(input);
        if (url.includes("/api/v1/me")) {
          return new Response(
            JSON.stringify({
              principal_id: "u-adm",
              username: "admin",
              principal_type: "user",
              auth_method: "session",
              restricted: false,
              permissions: ["gui:viewer", "flow:read", "audit:read", "user:read"],
              bindings: [{ id: "b1", principal_id: "u-adm", role_name: "admin", scope_kind: "global" }],
              local_auth_enabled: true,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ items: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      });

      const app = document.createElement("jc-viewer-app") as JcViewerApp;
      document.body.appendChild(app);
      await vi.waitFor(() => {
        expect(window.location.pathname).toBe("/");
      }, { timeout: 3000 });
      await app.updateComplete;

      expect(app.shadowRoot!.querySelector("jc-audit-view")).toBeNull();
      expect(app.shadowRoot!.querySelector("jc-security-view")).toBeNull();
      app.remove();
    }
  });
});
