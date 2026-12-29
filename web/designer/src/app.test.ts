// SPDX-License-Identifier: MPL-2.0

import { afterEach, describe, expect, it, vi } from "vitest";
import "../../packages/core/src/components/index.js";
import { DESIGNER_NAV, type JcDesignerApp } from "./app.js";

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

describe("jc-designer-app admin gating", () => {
  it("requires admin role on audit and security nav items", () => {
    const auditItem = DESIGNER_NAV.find((n) => n.id === "audit");
    const secItem = DESIGNER_NAV.find((n) => n.id === "security");
    expect(auditItem?.role).toBe("admin");
    expect(auditItem?.permission).toBe("audit:read");
    expect(secItem?.role).toBe("admin");
  });

  it("redirects non-admin flow-developer away from /audit and /security to /flows", async () => {
    globalThis.EventSource = FakeEventSource as unknown as typeof EventSource;
    for (const target of ["/audit", "/security"]) {
      window.history.replaceState(null, "", target);
      globalThis.fetch = vi.fn(async (input) => {
        const url = String(input);
        if (url.includes("/api/v1/me")) {
          return new Response(
            JSON.stringify({
              principal_id: "u-dev",
              username: "dev",
              principal_type: "user",
              auth_method: "session",
              restricted: false,
              permissions: ["gui:designer", "flow:read", "flow:write", "audit:read"],
              bindings: [{ id: "b1", principal_id: "u-dev", role_name: "flow-developer", scope_kind: "global" }],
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

      const app = document.createElement("jc-designer-app") as JcDesignerApp;
      document.body.appendChild(app);
      await vi.waitFor(() => {
        expect(window.location.pathname).toBe("/flows");
      }, { timeout: 3000 });
      await app.updateComplete;

      expect(app.shadowRoot!.querySelector("jc-audit-view")).toBeNull();
      expect(app.shadowRoot!.querySelector("jc-security-view")).toBeNull();
      app.remove();
    }
  });
});
