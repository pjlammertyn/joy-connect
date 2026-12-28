// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import {
  buildCleanConfig,
  capabilitiesForKind,
  CONNECTION_KINDS,
  defaultConfigForKind,
  extractUnknownConfigEntries,
  formatProfileEndpoint,
  hasUrlUserinfo,
  isSensitiveConfigKey,
  luaSnippetForProfile,
  validateConnectionDraft,
  validateConnectionName,
} from "./connections-helper.js";

describe("connections-helper", () => {
  it("exposes all 8 backend connection kinds", () => {
    const ids = CONNECTION_KINDS.map((k) => k.id);
    expect(ids).toEqual([
      "http",
      "fhir",
      "db",
      "smtp",
      "dicom_ae",
      "file",
      "grpc_descriptors",
      "wsdl",
    ]);
  });

  it("validates profile names against backend regex", () => {
    expect(validateConnectionName("hisdb")).toBeNull();
    expect(validateConnectionName("pacs_main-01")).toBeNull();
    expect(validateConnectionName("")).not.toBeNull();
    expect(validateConnectionName("HisDB")).not.toBeNull();
    expect(validateConnectionName("1db")).not.toBeNull();
    expect(validateConnectionName("a".repeat(64))).not.toBeNull();
  });

  it("detects sensitive keys and URL userinfo", () => {
    expect(isSensitiveConfigKey("password")).toBe(true);
    expect(isSensitiveConfigKey("client_secret")).toBe(true);
    expect(isSensitiveConfigKey("password_ref")).toBe(false);
    expect(isSensitiveConfigKey("token_url")).toBe(false);
    expect(hasUrlUserinfo("https://user:pass@api.example.org")).toBe(true);
    expect(hasUrlUserinfo("https://api.example.org/v1")).toBe(false);
  });

  it("validates per-kind required fields and rejects plaintext secrets", () => {
    expect(
      validateConnectionDraft({
        name: "api_main",
        kind: "http",
        config: { base_url: "ftp://bad.example.org" },
      }).errors.base_url,
    ).toBeDefined();

    expect(
      validateConnectionDraft({
        name: "api_main",
        kind: "http",
        config: { base_url: "https://api.example.org", auth_type: "bearer", token_ref: "raw-token" },
      }).errors.token_ref,
    ).toBeDefined();

    expect(
      validateConnectionDraft({
        name: "api_main",
        kind: "http",
        config: {
          base_url: "https://api.example.org",
          auth_type: "bearer",
          token_ref: "secret:api_token",
        },
      }).valid,
    ).toBe(true);

    expect(
      validateConnectionDraft({
        name: "local_db",
        kind: "db",
        config: { driver: "sqlite" },
      }).errors.path,
    ).toBeDefined();

    expect(
      validateConnectionDraft({
        name: "local_db",
        kind: "db",
        config: { driver: "sqlite", path: "/data/lookup.db" },
      }).valid,
    ).toBe(true);

    expect(
      validateConnectionDraft({
        name: "pg_db",
        kind: "db",
        config: { driver: "postgres", password: "inline-password" },
      }).errors,
    ).toMatchObject({
      host: expect.any(String),
      password: expect.any(String),
    });

    expect(
      validateConnectionDraft({
        name: "pacs",
        kind: "dicom_ae",
        config: { host: "pacs.local" },
      }).errors.ae_title,
    ).toBeDefined();
  });

  it("builds clean configs, drops hidden conditional fields, and preserves unknown keys", () => {
    const clean = buildCleanConfig("db", {
      driver: "sqlite",
      host: "should-be-dropped",
      path: " /data/a.db ",
      read_only: true,
      max_open: "10",
      custom_flag: "keep-me",
    });
    expect(clean).toEqual({
      driver: "sqlite",
      path: "/data/a.db",
      read_only: true,
      max_open: 10,
      custom_flag: "keep-me",
    });
    expect(extractUnknownConfigEntries("db", clean)).toEqual([["custom_flag", "keep-me"]]);
  });

  it("returns default db config with read_only true and accurate capabilities", () => {
    expect(defaultConfigForKind("db").read_only).toBe(true);
    expect(capabilitiesForKind("db")).toEqual(["read", "write"]);
    expect(capabilitiesForKind("dicom_ae")).toContain("c_echo");
    expect(capabilitiesForKind("fhir")).toEqual(["read", "write", "operation"]);
    expect(capabilitiesForKind("wsdl")).toEqual(["call"]);
  });

  it("formats readable endpoint summaries and Lua usage snippets", () => {
    expect(formatProfileEndpoint({ kind: "http", config: { base_url: "https://api.example.org" } })).toBe(
      "https://api.example.org",
    );
    expect(
      formatProfileEndpoint({ kind: "db", config: { driver: "postgres", host: "db1", port: 5432, database: "ehr" } }),
    ).toBe("postgres://db1:5432/ehr");
    expect(
      formatProfileEndpoint({ kind: "dicom_ae", config: { ae_title: "PACS", host: "10.0.0.5", port: 11112 } }),
    ).toBe("PACS@10.0.0.5:11112");
    expect(
      formatProfileEndpoint({ kind: "file", config: { scheme: "sftp", host: "files", port: 22, base_dir: "/out" } }),
    ).toBe("sftp://files:22/out");
    expect(luaSnippetForProfile({ name: "hisdb", kind: "db" })).toContain('db.open("hisdb")');
    expect(luaSnippetForProfile({ name: "fhir_r4", kind: "fhir" })).toContain('fhir.open("fhir_r4")');
  });
});
