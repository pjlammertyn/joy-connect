// SPDX-License-Identifier: MPL-2.0

import { LitElement, css, html } from "lit";
import { createDefaultDefinition } from "../flows/outline.js";
import type { SchemaFieldDef } from "./jc-schema-form.js";
import "./index.js";

const SAMPLE_SCHEMA_FIELDS: SchemaFieldDef[] = [
  { name: "listen_address", type: "string", label: "Listen Address", required: true, default: "127.0.0.1" },
  { name: "port", type: "integer", label: "Port", required: true, default: 6661 },
  { name: "ack_policy", type: "enum", label: "ACK Policy", enum: ["ON_RECEIPT_STORED", "AFTER_ALL_DESTINATIONS"], default: "ON_RECEIPT_STORED" },
  { name: "tls_enabled", type: "boolean", label: "Require TLS", default: true },
];

export class JcDevGallery extends LitElement {
  static properties = {
    dialogOpen: { type: Boolean, state: true },
    switchVal: { type: Boolean, state: true },
    activeTab: { type: String, state: true },
  };

  declare dialogOpen: boolean;
  declare switchVal: boolean;
  declare activeTab: string;

  static styles = css`
    :host {
      display: grid;
      gap: var(--jc-space-5, 20px);
    }
    section {
      display: grid;
      gap: var(--jc-space-3, 12px);
      padding: var(--jc-space-4, 16px);
      border: 1px solid var(--jc-border);
      border-radius: var(--jc-radius-md, 6px);
      background: var(--jc-surface);
    }
    h2 {
      margin: 0;
      font-size: var(--jc-text-lg, 16px);
    }
    .row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
    }
  `;

  constructor() {
    super();
    this.dialogOpen = false;
    this.switchVal = true;
    this.activeTab = "general";
  }

  render() {
    return html`
      <h1>Joy Connect Component Gallery</h1>

      <section>
        <h2>Buttons, Badges &amp; Status LEDs</h2>
        <div class="row">
          <jc-button variant="primary">Primary</jc-button>
          <jc-button variant="secondary">Secondary</jc-button>
          <jc-button variant="ghost">Ghost</jc-button>
          <jc-button variant="danger">Danger</jc-button>
          <jc-badge tone="ok">Healthy</jc-badge>
          <jc-badge tone="warn">Pending</jc-badge>
          <jc-badge tone="err">Error</jc-badge>
        </div>
        <div class="row">
          <jc-led state="running"></jc-led>
          <jc-led state="paused"></jc-led>
          <jc-led state="stopped"></jc-led>
          <jc-led state="error"></jc-led>
          <jc-led state="deploying"></jc-led>
          <jc-led state="undeployed"></jc-led>
        </div>
      </section>

      <section>
        <h2>Form Controls &amp; Tooltips</h2>
        <div class="row">
          <jc-input label="Flow Name" placeholder="adt-ingress"></jc-input>
          <jc-select
            label="Preset"
            value="production"
            .options=${[
              { value: "production", label: "Production" },
              { value: "high-throughput", label: "High throughput" },
            ]}
          ></jc-select>
          <jc-checkbox
            variant="switch"
            label="Enabled"
            .checked=${this.switchVal}
            @jc-change=${(e: CustomEvent<{ checked: boolean }>) => {
              this.switchVal = e.detail.checked;
            }}
          ></jc-checkbox>
          <jc-tooltip text="Hint popovers support hover, focus, and Esc dismissal."></jc-tooltip>
        </div>
      </section>

      <section>
        <h2>Tabs, Dialog &amp; Splitter</h2>
        <jc-tabs
          .tabs=${[
            { id: "general", label: "General" },
            { id: "security", label: "Security" },
          ]}
          .activeId=${this.activeTab}
          @jc-tab-change=${(e: CustomEvent<{ id: string }>) => {
            this.activeTab = e.detail.id;
          }}
        >
          <p>Active tab: ${this.activeTab}</p>
        </jc-tabs>
        <div class="row">
          <jc-button variant="primary" @click=${() => (this.dialogOpen = true)}>Open Modal Dialog</jc-button>
          <jc-menu
            label="Actions"
            .items=${[
              { id: "validate", label: "Validate DAG" },
              { id: "export", label: "Export YAML" },
            ]}
          ></jc-menu>
        </div>
        <jc-dialog
          heading="Sample Confirmation"
          .open=${this.dialogOpen}
          @jc-close=${() => (this.dialogOpen = false)}
        >
          <p>Native modal dialog using top-layer focus handling.</p>
          <jc-button slot="footer" @click=${() => (this.dialogOpen = false)}>Close</jc-button>
        </jc-dialog>
        <jc-splitter .ratio=${45}>
          <div slot="start"><jc-skeleton .lines=${2}></jc-skeleton></div>
          <div slot="end"><jc-empty-state heading="Preview pane" description="Drag splitter or use arrow keys."></jc-empty-state></div>
        </jc-splitter>
      </section>

      <section>
        <h2>Responsive Table</h2>
        <jc-table
          caption="Sample Connectors"
          .columns=${[
            { key: "name", header: "Connector" },
            { key: "kind", header: "Kind" },
            { key: "status", header: "Status" },
          ]}
          .rows=${[
            { name: "mllp-in", kind: "Input", status: "Running" },
            { name: "fhir-out", kind: "Output", status: "Paused" },
          ]}
        ></jc-table>
      </section>

      <section>
        <h2>Flow Canvas, Schema Form &amp; Sparklines</h2>
        <div class="row">
          <span>Throughput trend:</span>
          <jc-sparkline label="Throughput" tone="ok" .values=${[4, 7, 5, 12, 9, 15, 13]}></jc-sparkline>
          <span>Error rate:</span>
          <jc-sparkline label="Errors" tone="err" .values=${[2, 1, 3, 1, 0, 1, 0]}></jc-sparkline>
        </div>
        <jc-schema-form
          .fields=${SAMPLE_SCHEMA_FIELDS}
          .value=${{ listen_address: "127.0.0.1", port: 6661, ack_policy: "ON_RECEIPT_STORED", tls_enabled: true }}
        ></jc-schema-form>
        <jc-flow-canvas .definition=${createDefaultDefinition()} .readonly=${true}></jc-flow-canvas>
      </section>

      <section>
        <h2>Visual HL7 v2 Viewer</h2>
        <jc-hl7-viewer
          .raw=${"MSH|^~\\&|LAB|HOSP|EMR|HOSP|20261212120000||ADT^A01|MSG001|P|2.5.1\rPID|1||MRN100^^^HOSP^MR||Doe^Jane^A||19850505|F\rPV1|1|I|ICU^101^A"}
        ></jc-hl7-viewer>
      </section>
    `;
  }
}

if (!customElements.get("jc-dev-gallery")) {
  customElements.define("jc-dev-gallery", JcDevGallery);
}
