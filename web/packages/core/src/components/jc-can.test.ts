// SPDX-License-Identifier: MPL-2.0

import { ContextProvider } from "@lit/context";
import { LitElement, html } from "lit";
import { describe, expect, it } from "vitest";
import { ApiClient } from "../api/client.js";
import { EventStream } from "../api/events.js";
import { appServicesContext, type AppServices } from "../context/app-context.js";
import { I18nService } from "../i18n/i18n.js";
import { Router } from "../router/router.js";
import { ShortcutsRegistry } from "../shortcuts/shortcuts.js";
import { FlowsStore } from "../stores/flows.js";
import { SessionStore } from "../stores/session.js";
import { ThemeStore } from "../stores/theme.js";
import { ToastStore } from "../stores/toasts.js";
import "./index.js";
import "./jc-can.js";

function makeServices(permissions: string[]): AppServices {
  const api = new ApiClient({ fetchFn: async () => new Response("{}", { status: 200 }) });
  const session = new SessionStore(api);
  session.me.set({
    principal_id: "u1",
    username: "tester",
    principal_type: "user",
    auth_method: "session",
    restricted: false,
    csrf_token: "csrf",
    permissions,
    local_auth_enabled: true,
  });
  session.permissions.set(permissions);
  return {
    app: "designer",
    api,
    events: new EventStream(),
    session,
    flows: new FlowsStore(api),
    toasts: new ToastStore(),
    theme: new ThemeStore(),
    i18n: new I18nService(),
    shortcuts: new ShortcutsRegistry(),
    router: new Router([]),
  };
}

class CanTestHost extends LitElement {
  static properties = {
    permission: { type: String },
    mode: { type: String },
    reason: { type: String },
  };
  declare permission: string;
  declare mode: "hide" | "disable";
  declare reason: string;
  services!: AppServices;
  private provider!: ContextProvider<typeof appServicesContext>;

  constructor() {
    super();
    this.permission = "";
    this.mode = "hide";
    this.reason = "Needs write access";
  }

  override connectedCallback() {
    super.connectedCallback();
    if (!this.provider) {
      this.provider = new ContextProvider(this, {
        context: appServicesContext,
        initialValue: this.services,
      });
    }
  }

  override render() {
    return html`<jc-can
      .permission=${this.permission}
      .mode=${this.mode}
      .reason=${this.reason}
      ><span>Secret Action</span></jc-can
    >`;
  }
}

if (!customElements.get("jc-can-test-host")) {
  customElements.define("jc-can-test-host", CanTestHost);
}

describe("jc-can", () => {
  it("renders slot when permission is empty or granted", async () => {
    const host = document.createElement("jc-can-test-host") as CanTestHost;
    host.services = makeServices(["flow:read"]);
    host.permission = "";
    document.body.appendChild(host);
    await host.updateComplete;

    const can = host.shadowRoot!.querySelector("jc-can") as LitElement;
    await can.updateComplete;
    expect(can.shadowRoot!.querySelector("slot")).not.toBeNull();

    host.permission = "flow:read";
    await host.updateComplete;
    await can.updateComplete;
    expect(can.shadowRoot!.querySelector("slot")).not.toBeNull();
  });

  it("hides slot when permission is missing in hide mode and updates reactively", async () => {
    const services = makeServices(["flow:read"]);
    const host = document.createElement("jc-can-test-host") as CanTestHost;
    host.services = services;
    host.permission = "flow:write";
    host.mode = "hide";
    document.body.appendChild(host);
    await host.updateComplete;

    const can = host.shadowRoot!.querySelector("jc-can") as LitElement;
    await can.updateComplete;
    expect(can.shadowRoot!.querySelector("slot")).toBeNull();
    expect(can.shadowRoot!.querySelector(".disabled-wrap")).toBeNull();

    // Grant permission reactively via SessionStore signal
    services.session.permissions.set(["flow:read", "flow:write"]);
    await can.updateComplete;
    expect(can.shadowRoot!.querySelector("slot")).not.toBeNull();
  });

  it("renders disabled wrapper and tooltip when permission is missing in disable mode", async () => {
    const host = document.createElement("jc-can-test-host") as CanTestHost;
    host.services = makeServices([]);
    host.permission = "user:write";
    host.mode = "disable";
    host.reason = "Admin only";
    document.body.appendChild(host);
    await host.updateComplete;

    const can = host.shadowRoot!.querySelector("jc-can") as LitElement;
    await can.updateComplete;
    const wrap = can.shadowRoot!.querySelector(".disabled-wrap") as HTMLElement;
    expect(wrap).not.toBeNull();
    expect(wrap.getAttribute("aria-disabled")).toBe("true");
    expect(wrap.getAttribute("title")).toBe("Admin only");
    expect(wrap.querySelector("jc-tooltip")).not.toBeNull();
  });
});
