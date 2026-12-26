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
import "./jc-toast.js";

function makeServices(): AppServices {
  const api = new ApiClient({ fetchFn: async () => new Response("{}", { status: 200 }) });
  return {
    app: "designer",
    api,
    events: new EventStream(),
    session: new SessionStore(api),
    flows: new FlowsStore(api),
    toasts: new ToastStore(),
    theme: new ThemeStore(),
    i18n: new I18nService(),
    shortcuts: new ShortcutsRegistry(),
    router: new Router([]),
  };
}

class ToastTestHost extends LitElement {
  services!: AppServices;
  private provider!: ContextProvider<typeof appServicesContext>;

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
    return html`<jc-toast-host></jc-toast-host>`;
  }
}

if (!customElements.get("jc-toast-test-host")) {
  customElements.define("jc-toast-test-host", ToastTestHost);
}

describe("jc-toast-host", () => {
  it("renders status/alert toasts reactively and dismisses on button click", async () => {
    const services = makeServices();
    const host = document.createElement("jc-toast-test-host") as ToastTestHost;
    host.services = services;
    document.body.appendChild(host);
    await host.updateComplete;

    const toastHost = host.shadowRoot!.querySelector("jc-toast-host") as LitElement;
    await toastHost.updateComplete;
    expect(toastHost.shadowRoot!.querySelectorAll(".toast").length).toBe(0);

    services.toasts.push("Flow saved", "ok", 0);
    services.toasts.push("Deploy failed", "err", 0);
    await toastHost.updateComplete;

    const items = Array.from(toastHost.shadowRoot!.querySelectorAll<HTMLElement>(".toast"));
    expect(items.length).toBe(2);

    expect(items[0].dataset.tone).toBe("ok");
    expect(items[0].getAttribute("role")).toBe("status");
    expect(items[0].getAttribute("aria-live")).toBe("polite");
    expect(items[0].textContent).toContain("Flow saved");

    expect(items[1].dataset.tone).toBe("err");
    expect(items[1].getAttribute("role")).toBe("alert");
    expect(items[1].getAttribute("aria-live")).toBe("assertive");
    expect(items[1].textContent).toContain("Deploy failed");

    const dismissBtn = items[0].querySelector("jc-button") as HTMLElement;
    dismissBtn.click();
    await toastHost.updateComplete;

    expect(services.toasts.items.get().length).toBe(1);
    expect(toastHost.shadowRoot!.querySelectorAll(".toast").length).toBe(1);
    expect(toastHost.shadowRoot!.querySelector(".toast")?.textContent).toContain("Deploy failed");
  });
});
