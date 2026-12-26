// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import "./index.js";
import "./jc-schema-form.js";
import type { JcSchemaForm, SchemaFieldDef } from "./jc-schema-form.js";

describe("jc-schema-form", () => {
  const fields: SchemaFieldDef[] = [
    { name: "host", type: "string", label: "Host", required: true, help: "Target hostname" },
    { name: "port", type: "integer", label: "Port", default: 2575 },
    { name: "tls", type: "boolean", label: "Enable TLS", default: false, help: "Use TLS 1.3" },
    { name: "mode", type: "enum", label: "Mode", enum: ["fast", "safe"], default: "fast", help: "Delivery mode" },
    { name: "notes", type: "text", label: "Notes", help: "Optional notes" },
    { name: "token", type: "secret-ref", label: "API Token" },
  ];

  it("renders all field types with defaults, required markers, and help text", async () => {
    const el = document.createElement("jc-schema-form") as JcSchemaForm;
    el.fields = fields;
    el.value = { host: "mllp.local" };
    document.body.appendChild(el);
    await el.updateComplete;

    const inputs = el.shadowRoot!.querySelectorAll("jc-input");
    expect(inputs.length).toBe(3); // host, port, token
    expect((inputs[0] as unknown as { label: string; value: string }).label).toBe("Host *");
    expect((inputs[0] as unknown as { value: string }).value).toBe("mllp.local");
    expect((inputs[1] as unknown as { type: string; value: string }).type).toBe("number");
    expect((inputs[1] as unknown as { value: string }).value).toBe("2575");
    expect((inputs[2] as unknown as { placeholder: string }).placeholder).toBe("${secret:my_key}");

    expect(el.shadowRoot!.querySelectorAll("jc-checkbox").length).toBe(1);
    expect(el.shadowRoot!.querySelectorAll("jc-select").length).toBe(1);
    expect(el.shadowRoot!.querySelectorAll("jc-textarea").length).toBe(1);

    const helps = Array.from(el.shadowRoot!.querySelectorAll(".help")).map((n) => n.textContent?.trim());
    expect(helps).toEqual(["Target hostname", "Use TLS 1.3", "Delivery mode", "Optional notes"]);
  });

  it("emits jc-schema-change with merged values and numeric conversion for integers", async () => {
    const el = document.createElement("jc-schema-form") as JcSchemaForm;
    el.fields = fields;
    el.value = { host: "old.local" };
    document.body.appendChild(el);
    await el.updateComplete;

    const events: Array<{ field: string; value: Record<string, unknown> }> = [];
    el.addEventListener("jc-schema-change", (e) => {
      events.push((e as CustomEvent<{ field: string; value: Record<string, unknown> }>).detail);
    });

    const inputs = el.shadowRoot!.querySelectorAll("jc-input");
    inputs[0].dispatchEvent(new CustomEvent("jc-input", { detail: { value: "new.local" }, bubbles: true, composed: true }));
    inputs[1].dispatchEvent(new CustomEvent("jc-input", { detail: { value: "6661" }, bubbles: true, composed: true }));

    const checkbox = el.shadowRoot!.querySelector("jc-checkbox")!;
    checkbox.dispatchEvent(new CustomEvent("jc-change", { detail: { checked: true }, bubbles: true, composed: true }));

    const select = el.shadowRoot!.querySelector("jc-select")!;
    select.dispatchEvent(new CustomEvent("jc-change", { detail: { value: "safe" }, bubbles: true, composed: true }));

    const textarea = el.shadowRoot!.querySelector("jc-textarea")!;
    textarea.dispatchEvent(new CustomEvent("jc-input", { detail: { value: "hello" }, bubbles: true, composed: true }));

    expect(events).toEqual([
      { field: "host", value: { host: "new.local" } },
      { field: "port", value: { host: "old.local", port: 6661 } },
      { field: "tls", value: { host: "old.local", tls: true } },
      { field: "mode", value: { host: "old.local", mode: "safe" } },
      { field: "notes", value: { host: "old.local", notes: "hello" } },
    ]);
  });

  it("disables controls and suppresses jc-schema-change when readonly is true", async () => {
    const el = document.createElement("jc-schema-form") as JcSchemaForm;
    el.fields = fields;
    el.readonly = true;
    document.body.appendChild(el);
    await el.updateComplete;

    let fired = 0;
    el.addEventListener("jc-schema-change", () => {
      fired++;
    });

    const input = el.shadowRoot!.querySelector("jc-input")!;
    expect(input.hasAttribute("disabled")).toBe(true);
    input.dispatchEvent(new CustomEvent("jc-input", { detail: { value: "blocked" }, bubbles: true, composed: true }));

    const checkbox = el.shadowRoot!.querySelector("jc-checkbox")!;
    expect(checkbox.hasAttribute("disabled")).toBe(true);

    expect(fired).toBe(0);
  });
});
