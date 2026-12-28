// SPDX-License-Identifier: MPL-2.0

import {
  getByPath,
  type ConnectorFieldSchemaRecord,
  type DataTypeDescriptorRecord,
  type FlowsNode,
  type SchemaFieldDef,
} from "../../../packages/core/src/index.js";

export type ConnectorDialogTabId = "settings" | "security" | "ack" | "queue" | "template" | "datatype";

export interface ConnectorDialogPartition {
  tabs: Array<{ id: ConnectorDialogTabId; label: string }>;
  settingsFields: SchemaFieldDef[];
  securityFields: SchemaFieldDef[];
  ackFields: SchemaFieldDef[];
  ackDataTypeFields: SchemaFieldDef[];
  templateFields: SchemaFieldDef[];
  dataTypeFields: SchemaFieldDef[];
  hasSecurityWarning: boolean;
  hasActiveResponseTransformer: boolean;
  hasCustomTemplate: boolean;
}

const SECURITY_GROUPS = new Set([
  "TLS & Security",
  "Authentication",
  "HTTP Authentication",
  "WS-Security",
  "Authentication & WS-Security",
]);

const SECURITY_FIELD_NAMES = new Set(["encrypt", "encryption"]);

const ACK_GROUPS = new Set([
  "HL7 v2 ACK Settings",
  "ACK Handling",
  "Response Settings",
]);

const TEMPLATE_FIELD_NAMES = new Set([
  "envelope_template",
  "body_template",
  "html_template",
]);

export function isDefaultPayloadTemplate(template?: string): boolean {
  const trimmed = (template ?? "").trim();
  return trimmed === "" || trimmed === "${message.toString()}";
}

function fieldTriggersWarning(
  field: SchemaFieldDef,
  allFields: readonly SchemaFieldDef[],
  props: Record<string, unknown>,
): boolean {
  if (!field.warning_message || !field.warning_when?.length) {
    return false;
  }
  return field.warning_when.every((cond) => {
    const raw = getByPath(props, cond.field);
    const actual = raw !== undefined ? raw : allFields.find((f) => f.name === cond.field)?.default;
    return cond.values.some((expected) => expected === actual);
  });
}

export function partitionConnectorDialog(
  node: FlowsNode,
  fields: readonly SchemaFieldDef[],
  dtDesc: DataTypeDescriptorRecord | undefined,
  toSchemaFields: (raw?: ConnectorFieldSchemaRecord[]) => SchemaFieldDef[],
): ConnectorDialogPartition {
  const settingsFields: SchemaFieldDef[] = [];
  const securityFields: SchemaFieldDef[] = [];
  const ackFields: SchemaFieldDef[] = [];
  const templateFields: SchemaFieldDef[] = [];

  for (const field of fields) {
    const group = field.group ?? "";
    if (SECURITY_GROUPS.has(group) || SECURITY_FIELD_NAMES.has(field.name)) {
      securityFields.push(field);
    } else if (ACK_GROUPS.has(group)) {
      ackFields.push(field);
    } else if (node.kind === "output" && TEMPLATE_FIELD_NAMES.has(field.name)) {
      templateFields.push(field);
    } else {
      settingsFields.push(field);
    }
  }

  let ackDataTypeFields: SchemaFieldDef[] = [];
  let dataTypeFields: SchemaFieldDef[] = [];
  if (node.kind === "input") {
    const inbound = toSchemaFields(dtDesc?.inbound_fields);
    ackDataTypeFields = inbound.filter((f) => f.group === "Response Generation");
    dataTypeFields = inbound.filter((f) => f.group !== "Response Generation");
  } else {
    dataTypeFields = toSchemaFields(dtDesc?.outbound_fields);
  }

  const props = (node.properties ?? {}) as Record<string, unknown>;
  const hasSecurityWarning = securityFields.some((f) => fieldTriggersWarning(f, securityFields, props));
  const hasActiveResponseTransformer = Boolean(node.response_transformer?.script?.trim());
  const hasCustomTemplate = !isDefaultPayloadTemplate(node.template);

  const tabs: Array<{ id: ConnectorDialogTabId; label: string }> = [];

  if (settingsFields.length > 0) {
    tabs.push({ id: "settings", label: "Settings" });
  }

  if (securityFields.length > 0) {
    tabs.push({ id: "security", label: hasSecurityWarning ? "Security ⚠" : "Security" });
  }

  const hasAckFields = ackFields.length > 0 || ackDataTypeFields.length > 0;
  if (hasAckFields || node.kind === "output") {
    const baseAckLabel = hasAckFields ? "ACK & Response" : "Response";
    tabs.push({
      id: "ack",
      label: hasActiveResponseTransformer ? `${baseAckLabel} •` : baseAckLabel,
    });
  }

  if (node.kind === "output") {
    tabs.push({ id: "queue", label: "Queue & Retries" });
    tabs.push({
      id: "template",
      label: hasCustomTemplate ? "Outbound Template •" : "Outbound Template",
    });
  }

  tabs.push({ id: "datatype", label: "Data Type" });

  if (tabs.length === 0) {
    tabs.push({ id: "settings", label: "Settings" });
  }

  return {
    tabs,
    settingsFields,
    securityFields,
    ackFields,
    ackDataTypeFields,
    templateFields,
    dataTypeFields,
    hasSecurityWarning,
    hasActiveResponseTransformer,
    hasCustomTemplate,
  };
}
