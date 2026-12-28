// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import "./index.js";
import "./jc-schema-form.js";
import { getByPath, setByPath } from "./jc-schema-form.js";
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

  it("renders radio fields, nested dot paths, visibility conditions, group headings, and security warnings", async () => {
    const tlsFields: SchemaFieldDef[] = [
      {
        name: "tls.enabled",
        type: "radio",
        label: "MLLP over TLS",
        default: true,
        group: "TLS & Security",
        options: [
          { value: true, label: "Enabled" },
          { value: false, label: "Disabled" },
        ],
        warning_when: [{ field: "tls.enabled", values: [false] }],
        warning_message: "Security warning: plaintext TCP is insecure.",
      },
      {
        name: "tls.cert_ref",
        type: "secret-ref",
        label: "Server Certificate",
        required: true,
        group: "TLS & Security",
        visible_when: [{ field: "tls.enabled", values: [true] }],
      },
      {
        name: "tls.client_auth",
        type: "radio",
        label: "Mutual TLS",
        default: "none",
        group: "TLS & Security",
        options: [
          { value: "none", label: "Disabled" },
          { value: "require", label: "Required" },
        ],
        visible_when: [{ field: "tls.enabled", values: [true] }],
      },
      {
        name: "tls.client_ca_ref",
        type: "secret-ref",
        label: "Client CA Bundle",
        group: "TLS & Security",
        visible_when: [
          { field: "tls.enabled", values: [true] },
          { field: "tls.client_auth", values: ["require"] },
        ],
      },
    ];

    const el = document.createElement("jc-schema-form") as JcSchemaForm;
    el.fields = tlsFields;
    el.value = {}; // legacy node with no tls block -> defaults to enabled=true, client_auth="none"
    document.body.appendChild(el);
    await el.updateComplete;

    // Single group heading rendered, TLS cert visible, Client CA hidden, no warning.
    expect(el.shadowRoot!.querySelectorAll(".group-heading").length).toBe(1);
    expect(el.shadowRoot!.querySelectorAll("fieldset.radio-group").length).toBe(2);
    expect(el.shadowRoot!.querySelectorAll("jc-input").length).toBe(1);
    expect(el.shadowRoot!.querySelector('[role="alert"]')).toBeNull();

    const radios = el.shadowRoot!.querySelectorAll<HTMLInputElement>('input[type="radio"]');
    expect(radios[0].checked).toBe(true); // tls.enabled = true
    expect(radios[1].checked).toBe(false);

    // Editing nested cert_ref materializes default tls.enabled=true.
    const changes: Array<{ field: string; value: Record<string, unknown> }> = [];
    el.addEventListener("jc-schema-change", (e) => {
      changes.push((e as CustomEvent<{ field: string; value: Record<string, unknown> }>).detail);
    });
    const certInput = el.shadowRoot!.querySelector("jc-input")!;
    certInput.dispatchEvent(
      new CustomEvent("jc-input", { detail: { value: "${secret:srv_cert}" }, bubbles: true, composed: true }),
    );
    expect(changes[0]).toEqual({
      field: "tls.cert_ref",
      value: { tls: { cert_ref: "${secret:srv_cert}", enabled: true } },
    });

    // Switch tls.client_auth to "require" -> reveals Client CA Bundle.
    radios[3].checked = true;
    radios[3].dispatchEvent(new Event("change", { bubbles: true }));
    expect(changes[1]?.field).toBe("tls.client_auth");
    el.value = changes[1].value;
    await el.updateComplete;
    expect(el.shadowRoot!.querySelectorAll("jc-input").length).toBe(2);

    // Switch tls.enabled to false -> hides TLS/mTLS fields and displays role="alert" security warning.
    radios[1].checked = true;
    radios[1].dispatchEvent(new Event("change", { bubbles: true }));
    el.value = changes[2].value;
    await el.updateComplete;
    expect(el.shadowRoot!.querySelectorAll("jc-input").length).toBe(0);
    expect(el.shadowRoot!.querySelectorAll("fieldset.radio-group").length).toBe(1);
    const alert = el.shadowRoot!.querySelector('[role="alert"]');
    expect(alert?.textContent).toContain("Security warning: plaintext TCP is insecure.");

    // Readonly disables radio controls.
    el.readonly = true;
    await el.updateComplete;
    expect(el.shadowRoot!.querySelector<HTMLInputElement>('input[type="radio"]')?.disabled).toBe(true);
  });

  it("handles dot-path helpers safely on missing and non-object intermediates", () => {
    expect(getByPath({ a: { b: 2 } }, "a.b")).toBe(2);
    expect(getByPath({ a: "scalar" }, "a.b")).toBeUndefined();
    expect(getByPath({ a: [1, 2] }, "a.0")).toBeUndefined();
    expect(setByPath({ a: "scalar" }, "a.b", true)).toEqual({ a: { b: true } });
    expect(setByPath({ x: 1 }, "y", 2)).toEqual({ x: 1, y: 2 });
  });

  it("supports custom renderCodeField for code fields and falls back to tall monospace textarea", async () => {
    const codeFields: SchemaFieldDef[] = [
      { name: "code", type: "code", label: "Lua Script", required: true },
    ];

    // Fallback when renderCodeField is omitted.
    const fallbackEl = document.createElement("jc-schema-form") as JcSchemaForm;
    fallbackEl.fields = codeFields;
    fallbackEl.value = { code: "return true" };
    document.body.appendChild(fallbackEl);
    await fallbackEl.updateComplete;
    const ta = fallbackEl.shadowRoot!.querySelector("jc-textarea") as
      | (HTMLElement & { rows: number; monospace: boolean })
      | null;
    expect(ta).not.toBeNull();
    expect(ta!.rows).toBe(14);
    expect(ta!.monospace).toBe(true);

    // Custom renderer hook.
    const customEl = document.createElement("jc-schema-form") as JcSchemaForm;
    let triggerChange: ((next: string) => void) | null = null;
    let capturedLabel = "";
    customEl.fields = codeFields;
    customEl.value = { code: "local x = 1" };
    customEl.renderCodeField = (f, val, onChange) => {
      capturedLabel = `${f.label}:${val}`;
      triggerChange = onChange;
      const marker = document.createElement("div");
      marker.className = "custom-code-editor";
      return marker;
    };
    document.body.appendChild(customEl);
    await customEl.updateComplete;

    expect(capturedLabel).toBe("Lua Script:local x = 1");
    expect(customEl.shadowRoot!.querySelector(".custom-code-editor")).not.toBeNull();
    expect(customEl.shadowRoot!.querySelector("jc-textarea")).toBeNull();

    const emitted: Array<{ field: string; value: Record<string, unknown> }> = [];
    customEl.addEventListener("jc-schema-change", (e) => {
      emitted.push((e as CustomEvent<{ field: string; value: Record<string, unknown> }>).detail);
    });
    triggerChange!("local x = 2");
    expect(emitted).toEqual([{ field: "code", value: { code: "local x = 2" } }]);
  });

  it("uses flex fill layout when fill-code is set and a code field is visible", async () => {
    const el = document.createElement("jc-schema-form") as JcSchemaForm;
    el.fillCode = true;
    el.fields = [
      { name: "interval_ms", type: "integer", label: "Interval (ms)", default: 500 },
      { name: "code", type: "code", label: "Lua Script" },
    ];
    el.value = { interval_ms: 500, code: "function poll(ctx) end" };
    document.body.appendChild(el);
    await el.updateComplete;

    expect(el.hasAttribute("fill-code")).toBe(true);
    const fillRoot = el.shadowRoot!.querySelector(".form-fill-layout");
    expect(fillRoot).not.toBeNull();
    expect(fillRoot!.querySelectorAll(":scope > .form-grid").length).toBe(1);
    expect(fillRoot!.querySelectorAll(":scope > .field.field-code").length).toBe(1);
  });
});
