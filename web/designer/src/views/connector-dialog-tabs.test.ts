// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import type {
  ConnectorFieldSchemaRecord,
  DataTypeDescriptorRecord,
  FlowsNode,
  SchemaFieldDef,
} from "../../../packages/core/src/index.js";
import { partitionConnectorDialog } from "./connector-dialog-tabs.js";

const toSchemaFields = (raw?: ConnectorFieldSchemaRecord[]): SchemaFieldDef[] =>
  (raw ?? []).map((f) => ({
    name: f.name,
    type: f.type,
    label: f.label,
    required: f.required,
    default: f.default,
    enum: f.enum,
    options: f.options,
    group: f.group,
    help: f.help,
    visible_when: f.visible_when,
    warning_when: f.warning_when,
    warning_message: f.warning_message,
  }));

const hl7DataType: DataTypeDescriptorRecord = {
  type: "hl7v2",
  label: "HL7 v2.x",
  description: "HL7 v2",
  inbound_fields: [
    { name: "convert_line_breaks", type: "boolean", label: "Convert Line Breaks", group: "Serialization" },
    { name: "ack_mode", type: "enum", label: "ACK Mode", group: "Response Generation" },
    { name: "ack_success_code", type: "enum", label: "Success Code", group: "Response Generation" },
  ],
  outbound_fields: [
    { name: "segment_delimiter", type: "string", label: "Segment Delimiter", group: "Serialization" },
  ],
};

describe("connector-dialog-tabs", () => {
  it("partitions MLLP input fields and surfaces security warning when TLS is disabled", () => {
    const node: FlowsNode = {
      id: "mllp-in",
      kind: "input",
      type: "mllp",
      inbound_type: "hl7v2",
      properties: { tls: { enabled: false } },
    };
    const fields: SchemaFieldDef[] = [
      { name: "listen_address", type: "string", label: "Listen Address", group: "Listener Settings" },
      { name: "ack_policy", type: "enum", label: "ACK Policy", group: "HL7 v2 ACK Settings" },
      {
        name: "tls.enabled",
        type: "radio",
        label: "MLLP over TLS",
        default: true,
        group: "TLS & Security",
        warning_when: [{ field: "tls.enabled", values: [false] }],
        warning_message: "Plaintext TCP",
      },
      { name: "tls.cert_ref", type: "secret-ref", label: "Cert", group: "TLS & Security" },
    ];

    const part = partitionConnectorDialog(node, fields, hl7DataType, toSchemaFields);
    expect(part.tabs.map((t) => t.id)).toEqual(["settings", "security", "ack", "datatype"]);
    expect(part.tabs.find((t) => t.id === "security")?.label).toBe("Security ⚠");
    expect(part.hasSecurityWarning).toBe(true);
    expect(part.settingsFields.map((f) => f.name)).toEqual(["listen_address"]);
    expect(part.securityFields.map((f) => f.name)).toEqual(["tls.enabled", "tls.cert_ref"]);
    expect(part.ackFields.map((f) => f.name)).toEqual(["ack_policy"]);
    expect(part.ackDataTypeFields.map((f) => f.name)).toEqual(["ack_mode", "ack_success_code"]);
    expect(part.dataTypeFields.map((f) => f.name)).toEqual(["convert_line_breaks"]);
  });

  it("partitions MLLP output fields with Response Transformer and custom template badges", () => {
    const node: FlowsNode = {
      id: "mllp-out",
      kind: "output",
      type: "mllp",
      outbound_type: "hl7v2",
      template: "WRAP:${message.toString()}",
      response_transformer: { language: "lua", script: "function transform_response() end" },
      properties: { tls: { enabled: true } },
    };
    const fields: SchemaFieldDef[] = [
      { name: "host", type: "string", label: "Host", group: "Connection Settings" },
      { name: "on_ae", type: "enum", label: "On AE", group: "ACK Handling" },
      {
        name: "tls.enabled",
        type: "radio",
        label: "MLLP over TLS",
        default: true,
        group: "TLS & Security",
        warning_when: [{ field: "tls.enabled", values: [false] }],
        warning_message: "Plaintext TCP",
      },
    ];

    const part = partitionConnectorDialog(node, fields, hl7DataType, toSchemaFields);
    expect(part.tabs.map((t) => t.id)).toEqual(["settings", "security", "ack", "queue", "template", "datatype"]);
    expect(part.tabs.find((t) => t.id === "security")?.label).toBe("Security");
    expect(part.tabs.find((t) => t.id === "ack")?.label).toBe("ACK & Response •");
    expect(part.tabs.find((t) => t.id === "template")?.label).toBe("Outbound Template •");
    expect(part.dataTypeFields.map((f) => f.name)).toEqual(["segment_delimiter"]);
  });

  it("moves connector-specific outbound templates and auth/encryption into dedicated tabs", () => {
    const soapNode: FlowsNode = { id: "soap-1", kind: "output", type: "soap-sender" };
    const soapFields: SchemaFieldDef[] = [
      { name: "url", type: "string", label: "URL", group: "Web Service Sender Settings" },
      { name: "envelope_template", type: "text", label: "Envelope", group: "Web Service Sender Settings" },
      { name: "auth_type", type: "enum", label: "Auth", group: "Authentication & WS-Security" },
    ];
    const soapPart = partitionConnectorDialog(soapNode, soapFields, undefined, toSchemaFields);
    expect(soapPart.settingsFields.map((f) => f.name)).toEqual(["url"]);
    expect(soapPart.templateFields.map((f) => f.name)).toEqual(["envelope_template"]);
    expect(soapPart.securityFields.map((f) => f.name)).toEqual(["auth_type"]);
    expect(soapPart.tabs.find((t) => t.id === "ack")?.label).toBe("Response");

    const smtpNode: FlowsNode = { id: "smtp-1", kind: "output", type: "smtp-sender", properties: { encryption: "none" } };
    const smtpFields: SchemaFieldDef[] = [
      { name: "host", type: "string", label: "Host", group: "Server & Transport" },
      {
        name: "encryption",
        type: "radio",
        label: "Encryption",
        default: "starttls",
        group: "Server & Transport",
        warning_when: [{ field: "encryption", values: ["none"] }],
        warning_message: "Plaintext SMTP",
      },
      { name: "body_template", type: "text", label: "Body", group: "Message Settings" },
    ];
    const smtpPart = partitionConnectorDialog(smtpNode, smtpFields, undefined, toSchemaFields);
    expect(smtpPart.hasSecurityWarning).toBe(true);
    expect(smtpPart.securityFields.map((f) => f.name)).toEqual(["encryption"]);
    expect(smtpPart.templateFields.map((f) => f.name)).toEqual(["body_template"]);

    const docNode: FlowsNode = { id: "doc-1", kind: "output", type: "document-writer" };
    const docFields: SchemaFieldDef[] = [
      { name: "output", type: "radio", label: "Output", group: "Document Writer Settings" },
      { name: "html_template", type: "text", label: "HTML Template", group: "Document Writer Settings" },
    ];
    const docPart = partitionConnectorDialog(docNode, docFields, undefined, toSchemaFields);
    expect(docPart.settingsFields.map((f) => f.name)).toEqual(["output"]);
    expect(docPart.templateFields.map((f) => f.name)).toEqual(["html_template"]);
  });

  it("keeps DB credentials with driver in Settings while moving encrypt to Security", () => {
    const dbNode: FlowsNode = { id: "db-1", kind: "input", type: "db-reader" };
    const dbFields: SchemaFieldDef[] = [
      { name: "driver", type: "enum", label: "Driver", group: "Database Connection" },
      { name: "username", type: "string", label: "Username", group: "Database Connection" },
      { name: "password_ref", type: "secret-ref", label: "Password", group: "Database Connection" },
      { name: "encrypt", type: "radio", label: "TLS / Encryption", default: true, group: "Database Connection" },
    ];
    const part = partitionConnectorDialog(dbNode, dbFields, undefined, toSchemaFields);
    expect(part.settingsFields.map((f) => f.name)).toEqual(["driver", "username", "password_ref"]);
    expect(part.securityFields.map((f) => f.name)).toEqual(["encrypt"]);
    expect(
      part.settingsFields.length + part.securityFields.length + part.ackFields.length + part.templateFields.length,
    ).toBe(dbFields.length);
  });

  it("omits empty Security tab for script connectors", () => {
    const srcNode: FlowsNode = { id: "src-1", kind: "input", type: "script-source" };
    const srcFields: SchemaFieldDef[] = [
      { name: "interval_ms", type: "integer", label: "Interval" },
      { name: "code", type: "code", label: "Lua Script" },
    ];
    const srcPart = partitionConnectorDialog(srcNode, srcFields, undefined, toSchemaFields);
    expect(srcPart.tabs.map((t) => t.id)).toEqual(["settings", "datatype"]);
    expect(srcPart.settingsFields.map((f) => f.name)).toEqual(["interval_ms", "code"]);

    const dstNode: FlowsNode = { id: "dst-1", kind: "output", type: "script-dest" };
    const dstFields: SchemaFieldDef[] = [{ name: "code", type: "code", label: "Lua Script" }];
    const dstPart = partitionConnectorDialog(dstNode, dstFields, undefined, toSchemaFields);
    expect(dstPart.tabs.map((t) => t.id)).toEqual(["settings", "ack", "queue", "template", "datatype"]);
  });

  it("omits empty Settings tab when connector has no settings fields", () => {
    const internalNode: FlowsNode = { id: "scr-1", kind: "internal", type: "script" };
    const part = partitionConnectorDialog(internalNode, [], undefined, toSchemaFields);
    expect(part.tabs.map((t) => t.id)).toEqual(["datatype"]);
  });
});
