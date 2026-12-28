// SPDX-License-Identifier: MPL-2.0

import type { ConnectionProfileRecord } from "../../../packages/core/src/index.js";

export type ConnectionKind =
  | "http"
  | "fhir"
  | "db"
  | "smtp"
  | "dicom_ae"
  | "file"
  | "grpc_descriptors"
  | "wsdl";

export type ConnectionFieldType = "text" | "number" | "boolean" | "select" | "secret_ref";

export type ConnectionFieldSection = "Endpoint" | "Auth & Security" | "Options";

export interface ConnectionFieldOption {
  value: string;
  label: string;
}

export interface ConnectionFieldDef {
  key: string;
  label: string;
  type: ConnectionFieldType;
  required?: boolean;
  defaultValue?: string | number | boolean;
  placeholder?: string;
  hint?: string;
  options?: ConnectionFieldOption[];
  section: ConnectionFieldSection;
  showWhen?: (config: Record<string, unknown>) => boolean;
}

export interface ConnectionKindMeta {
  id: ConnectionKind;
  label: string;
  description: string;
  capabilities: string[];
}

export const CONNECTION_NAME_PATTERN = /^[a-z][a-z0-9_-]{0,62}$/;

const PLAINTEXT_SECRET_SUBSTRINGS = [
  "password",
  "passwd",
  "client_secret",
  "api_key",
  "apikey",
  "private_key",
  "privatekey",
  "bearer_token",
  "access_key",
  "signing_key",
  "client_key",
  "secret",
  "passphrase",
  "credential",
  "authorization",
  "cookie",
  "token",
];

const SAFE_SECRET_REF_SUFFIXES = [
  "_ref",
  "_file",
  "_path",
  "_env",
  "_name",
  "_id",
  "_type",
  "_mode",
  "_header",
  "_url",
  "_endpoint",
  "_ttl",
  "_seconds",
  "_enabled",
  "_scheme",
  "_format",
  "_param",
  "_claim",
  "_field",
];

export const CONNECTION_KINDS: ConnectionKindMeta[] = [
  {
    id: "http",
    label: "HTTP / REST",
    description: "Outbound HTTP/REST API endpoint with TLS, auth, and egress policy.",
    capabilities: ["request"],
  },
  {
    id: "fhir",
    label: "FHIR",
    description: "HL7 FHIR server endpoint with SMART/OAuth and version settings.",
    capabilities: ["read", "write", "operation"],
  },
  {
    id: "db",
    label: "Database",
    description: "SQL database profile (defaults to read-only for safety).",
    capabilities: ["read", "write"],
  },
  {
    id: "smtp",
    label: "SMTP",
    description: "Outbound mail relay with STARTTLS/implicit TLS.",
    capabilities: ["send"],
  },
  {
    id: "dicom_ae",
    label: "DICOM AE",
    description: "Remote DICOM Application Entity peer for DIMSE operations.",
    capabilities: ["c_echo", "c_find", "c_move", "c_get", "c_store", "worklist"],
  },
  {
    id: "file",
    label: "File / SFTP / SMB",
    description: "Local directory, SFTP, or SMB share profile.",
    capabilities: ["read", "write", "delete"],
  },
  {
    id: "grpc_descriptors",
    label: "gRPC Descriptors",
    description: "gRPC endpoint and compiled descriptor set reference.",
    capabilities: ["call"],
  },
  {
    id: "wsdl",
    label: "WSDL / SOAP",
    description: "SOAP web service endpoint and WSDL operation catalog.",
    capabilities: ["call"],
  },
];

const KIND_META_MAP = new Map<string, ConnectionKindMeta>(
  CONNECTION_KINDS.map((meta) => [meta.id, meta]),
);

const AUTH_TYPE_OPTIONS: ConnectionFieldOption[] = [
  { value: "none", label: "None" },
  { value: "basic", label: "Basic Auth" },
  { value: "bearer", label: "Bearer Token" },
  { value: "api_key", label: "API Key" },
  { value: "oauth2_client", label: "OAuth2 Client Credentials" },
  { value: "mtls", label: "Mutual TLS (mTLS)" },
];

const isAuthType = (expected: string) => (cfg: Record<string, unknown>) =>
  str(cfg.auth_type) === expected;

const isDbDriver = (expected: string) => (cfg: Record<string, unknown>) =>
  (str(cfg.driver) || "postgres") === expected;

const isNotSqlite = (cfg: Record<string, unknown>) =>
  (str(cfg.driver) || "postgres") !== "sqlite";

const isFileScheme = (...schemes: string[]) => (cfg: Record<string, unknown>) =>
  schemes.includes(str(cfg.scheme) || "sftp");

export const CONNECTION_FIELD_SCHEMAS: Record<ConnectionKind, ConnectionFieldDef[]> = {
  http: [
    {
      key: "base_url",
      label: "Base URL",
      type: "text",
      required: true,
      placeholder: "https://api.example.org",
      hint: "Must start with http:// or https:// (no embedded credentials).",
      section: "Endpoint",
    },
    {
      key: "test_path",
      label: "Test Path",
      type: "text",
      placeholder: "/health",
      section: "Endpoint",
    },
    {
      key: "timeout_ms",
      label: "Timeout (ms)",
      type: "number",
      defaultValue: 10000,
      placeholder: "10000",
      section: "Options",
    },
    {
      key: "auth_type",
      label: "Auth Type",
      type: "select",
      defaultValue: "none",
      options: AUTH_TYPE_OPTIONS,
      section: "Auth & Security",
    },
    {
      key: "username",
      label: "Username",
      type: "text",
      placeholder: "service-account",
      section: "Auth & Security",
      showWhen: isAuthType("basic"),
    },
    {
      key: "password_ref",
      label: "Password Secret Ref",
      type: "secret_ref",
      placeholder: "secret:http_password",
      section: "Auth & Security",
      showWhen: isAuthType("basic"),
    },
    {
      key: "token_ref",
      label: "Token Secret Ref",
      type: "secret_ref",
      placeholder: "secret:http_token",
      section: "Auth & Security",
      showWhen: isAuthType("bearer"),
    },
    {
      key: "api_key_header",
      label: "API Key Header",
      type: "text",
      defaultValue: "X-API-Key",
      placeholder: "X-API-Key",
      section: "Auth & Security",
      showWhen: isAuthType("api_key"),
    },
    {
      key: "api_key_ref",
      label: "API Key Secret Ref",
      type: "secret_ref",
      placeholder: "secret:http_api_key",
      section: "Auth & Security",
      showWhen: isAuthType("api_key"),
    },
    {
      key: "token_url",
      label: "Token URL",
      type: "text",
      placeholder: "https://auth.example.org/oauth/token",
      section: "Auth & Security",
      showWhen: isAuthType("oauth2_client"),
    },
    {
      key: "client_id",
      label: "Client ID",
      type: "text",
      placeholder: "joy-connect-client",
      section: "Auth & Security",
      showWhen: isAuthType("oauth2_client"),
    },
    {
      key: "client_secret_ref",
      label: "Client Secret Ref",
      type: "secret_ref",
      placeholder: "secret:oauth_client_secret",
      section: "Auth & Security",
      showWhen: isAuthType("oauth2_client"),
    },
    {
      key: "ca_ref",
      label: "CA Cert Secret Ref",
      type: "secret_ref",
      placeholder: "secret:internal_ca",
      section: "Auth & Security",
    },
    {
      key: "tls_verify",
      label: "Verify TLS certificate",
      type: "boolean",
      defaultValue: true,
      section: "Auth & Security",
    },
    {
      key: "deny_private",
      label: "Deny private IP egress",
      type: "boolean",
      defaultValue: true,
      section: "Options",
    },
  ],
  fhir: [
    {
      key: "base_url",
      label: "Base URL",
      type: "text",
      required: true,
      placeholder: "https://fhir.example.org/r4",
      hint: "Must start with http:// or https:// (no embedded credentials).",
      section: "Endpoint",
    },
    {
      key: "version",
      label: "FHIR Version",
      type: "select",
      defaultValue: "R4",
      options: [
        { value: "R4", label: "R4" },
        { value: "R4B", label: "R4B" },
        { value: "R5", label: "R5" },
        { value: "STU3", label: "STU3" },
      ],
      section: "Endpoint",
    },
    {
      key: "validator_url",
      label: "Validator URL",
      type: "text",
      placeholder: "https://validator.example.org",
      section: "Options",
    },
    {
      key: "prefer",
      label: "Prefer Header",
      type: "select",
      defaultValue: "return=representation",
      options: [
        { value: "return=representation", label: "return=representation" },
        { value: "return=minimal", label: "return=minimal" },
        { value: "return=OperationOutcome", label: "return=OperationOutcome" },
      ],
      section: "Options",
    },
    {
      key: "auth_type",
      label: "Auth Type",
      type: "select",
      defaultValue: "none",
      options: AUTH_TYPE_OPTIONS,
      section: "Auth & Security",
    },
    {
      key: "username",
      label: "Username",
      type: "text",
      placeholder: "fhir-client",
      section: "Auth & Security",
      showWhen: isAuthType("basic"),
    },
    {
      key: "password_ref",
      label: "Password Secret Ref",
      type: "secret_ref",
      placeholder: "secret:fhir_password",
      section: "Auth & Security",
      showWhen: isAuthType("basic"),
    },
    {
      key: "token_ref",
      label: "Token Secret Ref",
      type: "secret_ref",
      placeholder: "secret:fhir_token",
      section: "Auth & Security",
      showWhen: isAuthType("bearer"),
    },
    {
      key: "api_key_header",
      label: "API Key Header",
      type: "text",
      defaultValue: "X-API-Key",
      placeholder: "X-API-Key",
      section: "Auth & Security",
      showWhen: isAuthType("api_key"),
    },
    {
      key: "api_key_ref",
      label: "API Key Secret Ref",
      type: "secret_ref",
      placeholder: "secret:fhir_api_key",
      section: "Auth & Security",
      showWhen: isAuthType("api_key"),
    },
    {
      key: "token_url",
      label: "Token URL",
      type: "text",
      placeholder: "https://auth.example.org/oauth/token",
      section: "Auth & Security",
      showWhen: isAuthType("oauth2_client"),
    },
    {
      key: "client_id",
      label: "Client ID",
      type: "text",
      placeholder: "smart-client",
      section: "Auth & Security",
      showWhen: isAuthType("oauth2_client"),
    },
    {
      key: "client_secret_ref",
      label: "Client Secret Ref",
      type: "secret_ref",
      placeholder: "secret:fhir_client_secret",
      section: "Auth & Security",
      showWhen: isAuthType("oauth2_client"),
    },
    {
      key: "ca_ref",
      label: "CA Cert Secret Ref",
      type: "secret_ref",
      placeholder: "secret:fhir_ca",
      section: "Auth & Security",
    },
    {
      key: "tls_verify",
      label: "Verify TLS certificate",
      type: "boolean",
      defaultValue: true,
      section: "Auth & Security",
    },
  ],
  db: [
    {
      key: "driver",
      label: "Driver",
      type: "select",
      required: true,
      defaultValue: "postgres",
      options: [
        { value: "postgres", label: "PostgreSQL" },
        { value: "mysql", label: "MySQL / MariaDB" },
        { value: "mssql", label: "SQL Server (MSSQL)" },
        { value: "sqlite", label: "SQLite" },
      ],
      section: "Endpoint",
    },
    {
      key: "host",
      label: "Host",
      type: "text",
      required: true,
      placeholder: "db.internal.local",
      section: "Endpoint",
      showWhen: isNotSqlite,
    },
    {
      key: "port",
      label: "Port",
      type: "number",
      placeholder: "5432",
      section: "Endpoint",
      showWhen: isNotSqlite,
    },
    {
      key: "database",
      label: "Database",
      type: "text",
      placeholder: "clinical",
      section: "Endpoint",
      showWhen: isNotSqlite,
    },
    {
      key: "path",
      label: "Database File Path",
      type: "text",
      required: true,
      placeholder: "/data/lookup.db",
      hint: "SQLite requires database or path.",
      section: "Endpoint",
      showWhen: isDbDriver("sqlite"),
    },
    {
      key: "username",
      label: "Username",
      type: "text",
      placeholder: "jc_reader",
      section: "Auth & Security",
      showWhen: isNotSqlite,
    },
    {
      key: "password_ref",
      label: "Password Secret Ref",
      type: "secret_ref",
      placeholder: "secret:hisdb_password",
      section: "Auth & Security",
      showWhen: isNotSqlite,
    },
    {
      key: "ca_ref",
      label: "CA Cert Secret Ref",
      type: "secret_ref",
      placeholder: "secret:db_ca",
      section: "Auth & Security",
      showWhen: isNotSqlite,
    },
    {
      key: "encrypt",
      label: "Encrypt connection (TLS)",
      type: "boolean",
      defaultValue: true,
      section: "Auth & Security",
      showWhen: isNotSqlite,
    },
    {
      key: "verify",
      label: "Verify TLS certificate",
      type: "boolean",
      defaultValue: true,
      section: "Auth & Security",
      showWhen: isNotSqlite,
    },
    {
      key: "read_only",
      label: "Read-only profile",
      type: "boolean",
      defaultValue: true,
      hint: "Required to be off before flows can execute write grants.",
      section: "Options",
    },
    {
      key: "max_open",
      label: "Max Open Conns",
      type: "number",
      defaultValue: 5,
      placeholder: "5",
      section: "Options",
    },
    {
      key: "max_idle",
      label: "Max Idle Conns",
      type: "number",
      defaultValue: 2,
      placeholder: "2",
      section: "Options",
    },
    {
      key: "timezone",
      label: "Timezone",
      type: "text",
      placeholder: "UTC",
      section: "Options",
    },
    {
      key: "application_name",
      label: "Application Name",
      type: "text",
      placeholder: "joy-connect",
      section: "Options",
    },
  ],
  smtp: [
    {
      key: "host",
      label: "SMTP Host",
      type: "text",
      required: true,
      placeholder: "smtp.internal.local",
      section: "Endpoint",
    },
    {
      key: "port",
      label: "Port",
      type: "number",
      defaultValue: 587,
      placeholder: "587",
      section: "Endpoint",
    },
    {
      key: "from",
      label: "From Address",
      type: "text",
      placeholder: "noreply@hospital.local",
      section: "Endpoint",
    },
    {
      key: "security",
      label: "Security Mode",
      type: "select",
      defaultValue: "starttls",
      options: [
        { value: "starttls", label: "STARTTLS" },
        { value: "implicit", label: "Implicit TLS (SMTPS)" },
        { value: "none", label: "None (plaintext)" },
      ],
      section: "Auth & Security",
    },
    {
      key: "username",
      label: "Username",
      type: "text",
      placeholder: "smtp-user",
      section: "Auth & Security",
    },
    {
      key: "password_ref",
      label: "Password Secret Ref",
      type: "secret_ref",
      placeholder: "secret:smtp_password",
      section: "Auth & Security",
    },
    {
      key: "ca_ref",
      label: "CA Cert Secret Ref",
      type: "secret_ref",
      placeholder: "secret:smtp_ca",
      section: "Auth & Security",
    },
    {
      key: "tls_verify",
      label: "Verify TLS certificate",
      type: "boolean",
      defaultValue: true,
      section: "Auth & Security",
    },
    {
      key: "allowed_recipient_domains",
      label: "Allowed Recipient Domains",
      type: "text",
      placeholder: "hospital.local, example.org",
      section: "Options",
    },
  ],
  dicom_ae: [
    {
      key: "ae_title",
      label: "Remote AE Title",
      type: "text",
      required: true,
      placeholder: "PACS_SCP",
      section: "Endpoint",
    },
    {
      key: "host",
      label: "Host",
      type: "text",
      required: true,
      placeholder: "pacs.internal.local",
      section: "Endpoint",
    },
    {
      key: "port",
      label: "Port",
      type: "number",
      defaultValue: 11112,
      placeholder: "11112",
      section: "Endpoint",
    },
    {
      key: "calling_ae",
      label: "Local Calling AE",
      type: "text",
      placeholder: "JOY_CONNECT",
      section: "Endpoint",
    },
    {
      key: "tls_enabled",
      label: "Enable DICOM TLS",
      type: "boolean",
      defaultValue: true,
      section: "Auth & Security",
    },
    {
      key: "ca_ref",
      label: "CA Cert Secret Ref",
      type: "secret_ref",
      placeholder: "secret:dicom_ca",
      section: "Auth & Security",
    },
    {
      key: "user_identity_ref",
      label: "User Identity Secret Ref",
      type: "secret_ref",
      placeholder: "secret:dicom_identity",
      section: "Auth & Security",
    },
    {
      key: "max_pdu",
      label: "Max PDU Length",
      type: "number",
      defaultValue: 65536,
      placeholder: "65536",
      section: "Options",
    },
    {
      key: "timeout_ms",
      label: "Timeout (ms)",
      type: "number",
      defaultValue: 15000,
      placeholder: "15000",
      section: "Options",
    },
  ],
  file: [
    {
      key: "scheme",
      label: "Protocol Scheme",
      type: "select",
      required: true,
      defaultValue: "sftp",
      options: [
        { value: "local", label: "Local Filesystem" },
        { value: "sftp", label: "SFTP" },
        { value: "smb", label: "SMB / CIFS" },
      ],
      section: "Endpoint",
    },
    {
      key: "host",
      label: "Host",
      type: "text",
      placeholder: "files.internal.local",
      section: "Endpoint",
      showWhen: isFileScheme("sftp", "smb"),
    },
    {
      key: "port",
      label: "Port",
      type: "number",
      placeholder: "22",
      section: "Endpoint",
      showWhen: isFileScheme("sftp", "smb"),
    },
    {
      key: "share",
      label: "SMB Share",
      type: "text",
      placeholder: "interfaces",
      section: "Endpoint",
      showWhen: isFileScheme("smb"),
    },
    {
      key: "domain",
      label: "Domain",
      type: "text",
      placeholder: "CORP",
      section: "Auth & Security",
      showWhen: isFileScheme("smb"),
    },
    {
      key: "base_dir",
      label: "Base Directory",
      type: "text",
      placeholder: "/outbound",
      section: "Endpoint",
    },
    {
      key: "username",
      label: "Username",
      type: "text",
      placeholder: "jc-sftp",
      section: "Auth & Security",
      showWhen: isFileScheme("sftp", "smb"),
    },
    {
      key: "password_ref",
      label: "Password Secret Ref",
      type: "secret_ref",
      placeholder: "secret:sftp_password",
      section: "Auth & Security",
      showWhen: isFileScheme("sftp", "smb"),
    },
    {
      key: "private_key_ref",
      label: "SSH Key Secret Ref",
      type: "secret_ref",
      placeholder: "secret:sftp_private_key",
      section: "Auth & Security",
      showWhen: isFileScheme("sftp"),
    },
    {
      key: "read_only",
      label: "Read-only profile",
      type: "boolean",
      defaultValue: false,
      section: "Options",
    },
  ],
  grpc_descriptors: [
    {
      key: "endpoint",
      label: "Endpoint",
      type: "text",
      placeholder: "grpc.internal.local:50051",
      section: "Endpoint",
    },
    {
      key: "service_name",
      label: "Service Name",
      type: "text",
      placeholder: "clinical.v1.OrderService",
      section: "Endpoint",
    },
    {
      key: "descriptor_path",
      label: "Descriptor Set Path",
      type: "text",
      placeholder: "/etc/joy-connect/descriptors/orders.protoset",
      section: "Endpoint",
    },
    {
      key: "tls_enabled",
      label: "Enable TLS",
      type: "boolean",
      defaultValue: true,
      section: "Auth & Security",
    },
    {
      key: "ca_ref",
      label: "CA Cert Secret Ref",
      type: "secret_ref",
      placeholder: "secret:grpc_ca",
      section: "Auth & Security",
    },
    {
      key: "token_ref",
      label: "Token Secret Ref",
      type: "secret_ref",
      placeholder: "secret:grpc_token",
      section: "Auth & Security",
    },
    {
      key: "timeout_ms",
      label: "Timeout (ms)",
      type: "number",
      defaultValue: 10000,
      placeholder: "10000",
      section: "Options",
    },
  ],
  wsdl: [
    {
      key: "wsdl_url",
      label: "WSDL URL",
      type: "text",
      placeholder: "https://soap.example.org/service?wsdl",
      section: "Endpoint",
    },
    {
      key: "endpoint_url",
      label: "Endpoint URL",
      type: "text",
      placeholder: "https://soap.example.org/service",
      section: "Endpoint",
    },
    {
      key: "service_name",
      label: "Service Name",
      type: "text",
      placeholder: "PatientDemographicsService",
      section: "Endpoint",
    },
    {
      key: "username",
      label: "Username",
      type: "text",
      placeholder: "soap-user",
      section: "Auth & Security",
    },
    {
      key: "password_ref",
      label: "Password Secret Ref",
      type: "secret_ref",
      placeholder: "secret:soap_password",
      section: "Auth & Security",
    },
    {
      key: "ca_ref",
      label: "CA Cert Secret Ref",
      type: "secret_ref",
      placeholder: "secret:soap_ca",
      section: "Auth & Security",
    },
    {
      key: "tls_verify",
      label: "Verify TLS certificate",
      type: "boolean",
      defaultValue: true,
      section: "Auth & Security",
    },
    {
      key: "timeout_ms",
      label: "Timeout (ms)",
      type: "number",
      defaultValue: 15000,
      placeholder: "15000",
      section: "Options",
    },
  ],
};

function str(value: unknown): string {
  if (typeof value === "string") return value.trim();
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return "";
}

export function isValidConnectionKind(kind: string): kind is ConnectionKind {
  return KIND_META_MAP.has(kind);
}

export function connectionKindLabel(kind: string): string {
  return KIND_META_MAP.get(kind)?.label ?? kind;
}

export function capabilitiesForKind(kind: string): string[] {
  const meta = KIND_META_MAP.get(kind);
  return meta ? [...meta.capabilities] : ["read"];
}

export function defaultConfigForKind(kind: string): Record<string, unknown> {
  if (!isValidConnectionKind(kind)) return {};
  const cfg: Record<string, unknown> = {};
  for (const field of CONNECTION_FIELD_SCHEMAS[kind]) {
    if (field.defaultValue !== undefined) {
      cfg[field.key] = field.defaultValue;
    }
  }
  return cfg;
}

export function isSensitiveConfigKey(key: string): boolean {
  const lk = key.trim().toLowerCase();
  for (const sfx of SAFE_SECRET_REF_SUFFIXES) {
    if (lk.endsWith(sfx)) return false;
  }
  for (const needle of PLAINTEXT_SECRET_SUBSTRINGS) {
    if (lk.includes(needle)) return true;
  }
  return false;
}

export function isSecretRefValue(value: string): boolean {
  return value.startsWith("secret:") || value.startsWith("${secret:");
}

export function hasUrlUserinfo(value: string): boolean {
  if (!value.includes("://")) return false;
  try {
    const u = new URL(value);
    return u.username !== "" || u.password !== "";
  } catch {
    return false;
  }
}

export function validateConnectionName(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) return "Profile name is required.";
  if (!CONNECTION_NAME_PATTERN.test(trimmed)) {
    return "Must start with a lowercase letter and contain only a-z, 0-9, _ or - (max 63 chars).";
  }
  return null;
}

export function validateConnectionDraft(draft: {
  name: string;
  kind: string;
  config: Record<string, unknown>;
}): { valid: boolean; errors: Record<string, string> } {
  const errors: Record<string, string> = {};

  const nameErr = validateConnectionName(draft.name);
  if (nameErr) errors.name = nameErr;

  if (!isValidConnectionKind(draft.kind)) {
    errors.kind = `Unsupported connection kind "${draft.kind}".`;
    return { valid: false, errors };
  }

  const cfg = draft.config;

  // Reject plaintext secrets and URL userinfo on all keys (matching backend Validate).
  for (const [key, val] of Object.entries(cfg)) {
    if (typeof val === "string") {
      const trimmed = val.trim();
      if (trimmed && isSensitiveConfigKey(key) && !isSecretRefValue(trimmed)) {
        errors[key] = `Must reference a secret (use secret:<name> or \${secret:<name>}).`;
      } else if (trimmed && hasUrlUserinfo(trimmed)) {
        errors[key] = "URL must not contain embedded username/password credentials.";
      }
    }
  }

  // Validate secret_ref fields if non-empty.
  for (const field of CONNECTION_FIELD_SCHEMAS[draft.kind]) {
    if (field.type !== "secret_ref") continue;
    if (field.showWhen && !field.showWhen(cfg)) continue;
    const val = str(cfg[field.key]);
    if (val && !isSecretRefValue(val)) {
      errors[field.key] = "Use secret:<name> or ${secret:<name>}.";
    }
  }

  switch (draft.kind) {
    case "db": {
      const drv = str(cfg.driver);
      if (!["postgres", "mysql", "mssql", "sqlite"].includes(drv)) {
        errors.driver = "Select a supported driver (postgres, mysql, mssql, sqlite).";
      } else if (drv === "sqlite") {
        if (!str(cfg.path) && !str(cfg.database)) {
          errors.path = "SQLite profile requires a database file path.";
        }
      } else if (!str(cfg.host)) {
        errors.host = "Database host is required.";
      }
      break;
    }
    case "http":
    case "fhir": {
      const baseUrl = str(cfg.base_url);
      if (!baseUrl.startsWith("http://") && !baseUrl.startsWith("https://")) {
        errors.base_url = "Base URL must start with http:// or https://.";
      }
      break;
    }
    case "smtp": {
      if (!str(cfg.host)) {
        errors.host = "SMTP host is required.";
      }
      break;
    }
    case "dicom_ae": {
      if (!str(cfg.ae_title)) {
        errors.ae_title = "Remote AE Title is required.";
      }
      if (!str(cfg.host)) {
        errors.host = "DICOM host is required.";
      }
      break;
    }
    case "file": {
      if (!str(cfg.scheme)) {
        errors.scheme = "Protocol scheme is required.";
      }
      break;
    }
    case "grpc_descriptors":
    case "wsdl":
      break;
  }

  return { valid: Object.keys(errors).length === 0, errors };
}

export function buildCleanConfig(
  kind: string,
  draftConfig: Record<string, unknown>,
): Record<string, unknown> {
  if (!isValidConnectionKind(kind)) return { ...draftConfig };
  const schema = CONNECTION_FIELD_SCHEMAS[kind];
  const schemaMap = new Map(schema.map((f) => [f.key, f]));
  const out: Record<string, unknown> = {};

  // Preserve any extra keys not represented in the form schema.
  for (const [k, v] of Object.entries(draftConfig)) {
    if (!schemaMap.has(k) && v !== undefined && v !== "") {
      out[k] = v;
    }
  }

  for (const field of schema) {
    if (field.showWhen && !field.showWhen(draftConfig)) {
      continue;
    }
    const raw = draftConfig[field.key];
    if (field.type === "boolean") {
      if (typeof raw === "boolean") {
        out[field.key] = raw;
      } else if (field.defaultValue !== undefined) {
        out[field.key] = field.defaultValue;
      }
      continue;
    }
    if (field.type === "number") {
      if (typeof raw === "number" && Number.isFinite(raw)) {
        out[field.key] = raw;
      } else if (typeof raw === "string" && raw.trim() !== "") {
        const parsed = Number(raw);
        if (Number.isFinite(parsed)) {
          out[field.key] = parsed;
        }
      }
      continue;
    }
    const s = str(raw);
    if (s !== "") {
      out[field.key] = s;
    }
  }

  return out;
}

export function extractUnknownConfigEntries(
  kind: string,
  config: Record<string, unknown>,
): [string, unknown][] {
  if (!isValidConnectionKind(kind)) return Object.entries(config);
  const known = new Set(CONNECTION_FIELD_SCHEMAS[kind].map((f) => f.key));
  return Object.entries(config).filter(([k]) => !known.has(k));
}

export function formatProfileEndpoint(
  profile: Pick<ConnectionProfileRecord, "kind" | "config">,
): string {
  const cfg = profile.config ?? {};
  switch (profile.kind) {
    case "http":
    case "fhir":
      return str(cfg.base_url) || "-";
    case "db": {
      const drv = str(cfg.driver) || "db";
      if (drv === "sqlite") {
        return `sqlite:${str(cfg.path) || str(cfg.database) || "-"}`;
      }
      const host = str(cfg.host) || "-";
      const port = str(cfg.port);
      const db = str(cfg.database);
      return `${drv}://${host}${port ? `:${port}` : ""}${db ? `/${db}` : ""}`;
    }
    case "smtp": {
      const host = str(cfg.host) || "-";
      const port = str(cfg.port);
      const sec = str(cfg.security);
      return `${host}${port ? `:${port}` : ""}${sec ? ` (${sec})` : ""}`;
    }
    case "dicom_ae": {
      const ae = str(cfg.ae_title) || "?";
      const host = str(cfg.host) || "-";
      const port = str(cfg.port);
      return `${ae}@${host}${port ? `:${port}` : ""}`;
    }
    case "file": {
      const scheme = str(cfg.scheme) || "file";
      const host = str(cfg.host);
      const port = str(cfg.port);
      const share = str(cfg.share);
      const dir = str(cfg.base_dir);
      if (scheme === "local") return `local:${dir || "/"}`;
      const auth = host ? `${host}${port ? `:${port}` : ""}` : "";
      const pathPart = `${share ? `/${share}` : ""}${dir ? (dir.startsWith("/") ? dir : `/${dir}`) : ""}`;
      return `${scheme}://${auth}${pathPart || "/"}`;
    }
    case "grpc_descriptors":
      return str(cfg.endpoint) || str(cfg.service_name) || str(cfg.descriptor_path) || "-";
    case "wsdl":
      return str(cfg.endpoint_url) || str(cfg.wsdl_url) || str(cfg.service_name) || "-";
    default:
      return str(cfg.base_url) || str(cfg.host) || "-";
  }
}

export function luaSnippetForProfile(profile: { name: string; kind: string }): string {
  const name = profile.name || "my_profile";
  switch (profile.kind) {
    case "http":
      return `local client = http.open("${name}")\nlocal res = client:get("/path")\nlog.info("status=" .. tostring(res.status))`;
    case "fhir":
      return `local server = fhir.open("${name}")\nlocal patient = server:read("Patient", "123")\nreturn patient`;
    case "db":
      return `local conn = db.open("${name}")\nlocal rows = conn:query("SELECT 1 AS ok")\nreturn rows`;
    case "smtp":
      return `local mailer = mail.open("${name}")\nmailer:send({ to = "ops@example.org", subject = "Alert", body = "Check flow" })`;
    case "dicom_ae":
      return `local ae = dicom.open("${name}")\nlocal ok = ae:echo()\nreturn ok`;
    case "file":
      return `local fs = file.open("${name}")\nlocal entries = fs:list(".")\nreturn entries`;
    case "grpc_descriptors":
      return `local svc = grpc.open("${name}")\nlocal resp = svc:call("MethodName", { id = "1" })\nreturn resp`;
    case "wsdl":
      return `local ws = soap.open("${name}")\nlocal resp = ws:call("OperationName", {})\nreturn resp`;
    default:
      return `-- Requires an approved grant for "${name}"`;
  }
}

export function formatTimestampNs(ns?: number): string {
  if (!ns || ns <= 0) return "-";
  const d = new Date(Math.floor(ns / 1_000_000));
  if (Number.isNaN(d.getTime())) return "-";
  return d.toLocaleString();
}
