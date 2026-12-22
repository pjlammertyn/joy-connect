// SPDX-License-Identifier: MPL-2.0

import { ContextConsumer } from "@lit/context";
import { SignalWatcher } from "@lit-labs/signals";
import { LitElement, css, html } from "lit";
import { appServicesContext, type AppServices } from "../context/app-context.js";

export class JcToastHost extends SignalWatcher(LitElement) {
  private readonly svc = new ContextConsumer(this, {
    context: appServicesContext,
    subscribe: true,
  });

  static styles = css`
    :host {
      position: fixed;
      inset-block-end: var(--jc-space-4, 16px);
      inset-inline-end: var(--jc-space-4, 16px);
      z-index: var(--jc-z-toast, 60);
      display: grid;
      gap: 8px;
      max-inline-size: min(400px, 92vw);
    }
    .toast {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 10px 14px;
      border-radius: var(--jc-radius-md, 6px);
      border: 1px solid var(--jc-border);
      background: var(--jc-surface);
      color: var(--jc-text);
      box-shadow: var(--jc-shadow-md);
      font-size: var(--jc-text-sm, 13px);
    }
    .toast[data-tone="ok"] {
      border-inline-start: 4px solid var(--jc-ok);
    }
    .toast[data-tone="warn"] {
      border-inline-start: 4px solid var(--jc-warn);
    }
    .toast[data-tone="err"] {
      border-inline-start: 4px solid var(--jc-err);
    }
    .toast[data-tone="info"] {
      border-inline-start: 4px solid var(--jc-info);
    }
  `;

  private get services(): AppServices | undefined {
    return this.svc.value;
  }

  render() {
    const items = this.services?.toasts.items.get() ?? [];
    return html`${items.map(
      (t) => html`<div
        class="toast"
        data-tone=${t.tone}
        role=${t.tone === "err" ? "alert" : "status"}
        aria-live=${t.tone === "err" ? "assertive" : "polite"}
      >
        <span>${t.message}</span>
        <jc-button
          variant="ghost"
          size="sm"
          label="Dismiss notification"
          @click=${() => this.services?.toasts.dismiss(t.id)}
        >
          <jc-icon name="x" .size=${13}></jc-icon>
        </jc-button>
      </div>`,
    )}`;
  }
}

if (!customElements.get("jc-toast-host")) {
  customElements.define("jc-toast-host", JcToastHost);
}
