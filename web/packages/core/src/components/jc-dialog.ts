// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html } from "lit";

let nextDialogTitleID = 0;

export class JcDialog extends LitElement {
  static properties = {
    open: { type: Boolean, reflect: true },
    heading: { type: String },
    dirty: { type: Boolean },
    confirmClose: { type: Boolean, state: true },
  };

  declare open: boolean;
  declare heading: string;
  declare dirty: boolean;
  declare confirmClose: boolean;

  private readonly titleID = `jc-dlg-${++nextDialogTitleID}`;
  private readonly dirtyNoteID = `${this.titleID}-dirty`;

  static styles = css`
    :host {
      position: fixed;
    }
    :host(:not([open])) {
      display: none;
    }
    dialog {
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-lg, 10px);
      background: var(--jc-surface);
      color: var(--jc-text);
      padding: 0;
      max-inline-size: min(560px, 94vw);
      inline-size: 100%;
      box-shadow: var(--jc-shadow-md);
    }
    :host([size="lg"]) dialog {
      max-inline-size: min(780px, 94vw);
    }
    :host([size="xl"]) dialog {
      max-inline-size: min(1040px, 96vw);
    }
    :host([size="full"]) dialog {
      box-sizing: border-box;
      inline-size: 90vw;
      inline-size: 90dvw;
      max-inline-size: 90vw;
      max-inline-size: 90dvw;
      block-size: 90vh;
      block-size: 90dvh;
      max-block-size: 90vh;
      max-block-size: 90dvh;
    }
    :host([size="full"]) dialog[open] {
      grid-template-rows: auto minmax(0, 1fr) auto auto;
    }
    :host([size="full"]) .body {
      max-block-size: none;
      min-block-size: 0;
      display: flex;
      flex-direction: column;
    }
    dialog[open] {
      display: grid;
    }
    dialog:modal {
      overscroll-behavior: contain;
    }
    dialog::backdrop {
      background: rgb(15 23 42 / 0.55);
      overflow: hidden;
      overscroll-behavior: contain;
    }
    .head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 10px 16px;
      border-block-end: 1px solid var(--jc-border);
    }
    h1 {
      margin: 0;
      font-size: var(--jc-text-lg, 16px);
    }
    .body {
      padding: 12px 16px;
      max-block-size: min(86dvh, 880px);
      overflow: auto;
      scrollbar-gutter: stable;
    }
    .foot {
      display: flex;
      justify-content: flex-end;
      gap: 8px;
      padding: 10px 16px;
      border-block-start: 1px solid var(--jc-border);
    }
    .dirty-banner {
      padding: 4px 16px;
      color: var(--jc-warn);
      font-size: var(--jc-text-xs, 12px);
      visibility: hidden;
    }
    .dirty-banner[data-visible="true"] {
      visibility: visible;
    }
  `;

  constructor() {
    super();
    this.open = false;
    this.heading = "";
    this.dirty = false;
    this.confirmClose = false;
  }

  updated(changed: Map<string, unknown>) {
    if (changed.has("open")) {
      const dlg = this.shadowRoot?.querySelector("dialog");
      if (!dlg) return;
      if (this.open && !dlg.open) {
        this.confirmClose = false;
        dlg.showModal();
      } else if (!this.open && dlg.open) {
        dlg.close("");
      }
    }
  }

  private requestDismiss() {
    const dlg = this.shadowRoot?.querySelector("dialog") as
      | (HTMLDialogElement & { requestClose?: (returnValue?: string) => void })
      | null;
    if (!dlg) return;
    if (typeof dlg.requestClose === "function") {
      dlg.requestClose("cancel");
    } else if (this.dirty && !this.confirmClose) {
      this.confirmClose = true;
    } else {
      dlg.close("cancel");
    }
  }

  private onCancel(e: Event) {
    if (this.dirty && !this.confirmClose) {
      e.preventDefault();
      this.confirmClose = true;
      this.updateComplete.then(() => {
        const discardBtn = this.shadowRoot?.querySelector<HTMLButtonElement>(".discard-btn");
        discardBtn?.focus();
      });
    }
  }

  private onClose(e: Event) {
    const dlg = e.target as HTMLDialogElement;
    const reason = dlg.returnValue || "";
    dlg.returnValue = "";
    this.open = false;
    this.confirmClose = false;
    this.dispatchEvent(
      new CustomEvent("jc-close", { detail: { returnValue: reason }, bubbles: true, composed: true }),
    );
  }

  private forceDiscard() {
    const dlg = this.shadowRoot?.querySelector("dialog");
    this.dirty = false;
    dlg?.close("discard");
  }

  render() {
    return html`<dialog
      aria-labelledby=${this.titleID}
      closedby=${this.dirty ? "none" : "closerequest"}
      @cancel=${this.onCancel}
      @close=${this.onClose}
    >
      <div class="head">
        <h1 id=${this.titleID}>${this.heading}</h1>
        <jc-button variant="ghost" size="sm" label="Close dialog" @click=${this.requestDismiss}>
          <jc-icon name="x" .size=${14}></jc-icon>
        </jc-button>
      </div>
      <div class="body"><slot></slot></div>
      <div
        id=${this.dirtyNoteID}
        class="dirty-banner"
        data-visible=${this.confirmClose ? "true" : "false"}
      >
        Unsaved changes will be lost. Confirm discard or keep editing.
      </div>
      <div class="foot">
        ${this.confirmClose
          ? html`<jc-button
              class="discard-btn"
              variant="danger"
              aria-describedby=${this.dirtyNoteID}
              @click=${this.forceDiscard}
            >
              Discard changes
            </jc-button>`
          : ""}
        <slot name="footer"></slot>
      </div>
    </dialog>`;
  }
}

if (!customElements.get("jc-dialog")) {
  customElements.define("jc-dialog", JcDialog);
}
