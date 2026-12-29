// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "vitest";
import { findMissingKeys } from "../i18n/i18n.js";
import { ApiClient, ApiError } from "./client.js";

function jsonResp(status: number, body: unknown, extraHeaders: Record<string, string> = {}): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": status >= 400 ? "application/problem+json" : "application/json",
      ...extraHeaders,
    },
  });
}

test("ApiClient sends CSRF, Idempotency-Key, caches ETag for If-Match, and maps ApiError", async () => {
  const seenHeaders: Record<string, string>[] = [];
  let unauthCount = 0;

  const client = new ApiClient({
    baseUrl: "https://bff.local",
    retryDelayMs: 0,
    onUnauthorized: () => {
      unauthCount++;
    },
    fetchFn: async (input, init) => {
      const hdrs = (init?.headers ?? {}) as Record<string, string>;
      seenHeaders.push(hdrs);
      const url = String(input);
      if (url.endsWith("/auth/me")) {
        return jsonResp(200, { principal_id: "u1", username: "adm", principal_type: "user", auth_method: "session", restricted: false, csrf_token: "csrf-123" });
      }
      if (url.endsWith("/flows/fl_1") && init?.method === "GET") {
        return jsonResp(200, { id: "fl_1", name: "adt", enabled: true, revision: 1, ui_revision: 1, definition_hash: "h1", created_at: "", updated_at: "", spec: { storage: {} } }, { ETag: '"1"' });
      }
      if (url.endsWith("/flows/fl_1") && init?.method === "PUT") {
        if (hdrs["If-Match"] === '"stale"') {
          return jsonResp(412, { type: "https://joy-connect.invalid/problems/precondition_failed", title: "Precondition failed", status: 412, detail: "etag mismatch" });
        }
        return jsonResp(200, { id: "fl_1", name: "adt", enabled: true, revision: 2, ui_revision: 1, definition_hash: "h2", created_at: "", updated_at: "", spec: { storage: {} } }, { ETag: '"2"' });
      }
      if (url.endsWith("/flows") && init?.method === "POST") {
        return jsonResp(201, { id: "fl_2", name: "lab", enabled: false, revision: 1, ui_revision: 1, definition_hash: "h3", created_at: "", updated_at: "", spec: { storage: {} } });
      }
      return jsonResp(401, { type: "about:blank", title: "Unauthorized", status: 401 });
    },
  });

  await client.getMe();
  await client.createFlow({ name: "lab", enabled: false, spec: { storage: {} } }, "idem-1");
  expect(seenHeaders[1]["X-CSRF-Token"]).toBe("csrf-123");
  expect(seenHeaders[1]["Idempotency-Key"]).toBe("idem-1");

  await client.getFlow("fl_1");
  expect(client.getETag("flow:fl_1")).toBe('"1"');
  await client.updateFlow("fl_1", { name: "adt", enabled: true, spec: { storage: {} } });
  expect(seenHeaders[3]["If-Match"]).toBe('"1"');
  expect(client.getETag("flow:fl_1")).toBe('"2"');

  await expect(
    client.updateFlow("fl_1", { name: "adt", enabled: true, spec: { storage: {} } }, '"stale"'),
  ).rejects.toSatisfy(
    (err: unknown) => err instanceof ApiError && err.status === 412 && err.detail === "etag mismatch",
  );

  await expect(client.request("/api/v1/secret-check")).rejects.toThrow();
  expect(unauthCount).toBe(1);
});

test("ApiClient retries transient 503 on idempotent GET and respects AbortSignal", async () => {
  let calls = 0;
  const client = new ApiClient({
    retryDelayMs: 1,
    fetchFn: async () => {
      calls++;
      if (calls === 1) {
        return jsonResp(503, { type: "about:blank", title: "Busy", status: 503 });
      }
      return jsonResp(200, { status: "ok", sqlite: "ok", audit: "ok" });
    },
  });
  const res = await client.getSystemHealth();
  expect(res.status).toBe("ok");
  expect(calls).toBe(2);

  const ac = new AbortController();
  ac.abort(new Error("cancelled"));
  await expect(
    client.request("/api/v1/system/health", { signal: ac.signal }),
  ).rejects.toThrow();
});

test("ApiClient supports account password, TOTP MFA, sessions, tokens, and audit export", async () => {
  const calls: { url: string; method: string; headers: Record<string, string> }[] = [];
  const client = new ApiClient({
    fetchFn: async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      calls.push({ url, method, headers: (init?.headers ?? {}) as Record<string, string> });
      if (url.endsWith("/me/password")) {
        return jsonResp(200, { csrf_token: "csrf-pw" });
      }
      if (url.endsWith("/me/mfa/totp") && method === "POST") {
        return jsonResp(200, { secret: "JBSWY3DPEHPK3PXP", otpauth_uri: "otpauth://totp/Joy:adm" });
      }
      if (url.endsWith("/me/mfa/totp/confirm")) {
        return jsonResp(200, { recovery_codes: ["ABCD-1234"], csrf_token: "csrf-mfa" });
      }
      if (url.endsWith("/me/mfa/totp") && method === "DELETE") {
        return jsonResp(204, undefined);
      }
      if (url.endsWith("/me/sessions") && method === "GET") {
        return jsonResp(200, { items: [{ id: "s1", app: "designer", auth_method: "local", mfa_satisfied: true, restricted: false, current: true, created_at: "", last_seen_at: "", expires_at: "" }] });
      }
      if (url.endsWith("/me/sessions/s1") && method === "DELETE") {
        return jsonResp(204, undefined);
      }
      if (url.endsWith("/me/tokens") && method === "GET") {
        return jsonResp(200, { items: [] });
      }
      if (url.endsWith("/me/tokens") && method === "POST") {
        return jsonResp(201, { token: { id: "t1", user_id: "u1", name: "ci", created_at: "" }, token_value: "jc_tok_secret" });
      }
      if (url.endsWith("/me/tokens/t1") && method === "DELETE") {
        return jsonResp(204, undefined);
      }
      if (url.endsWith("/audit/export") && method === "POST") {
        return new Response("id,action\n1,flow.create\n", {
          status: 200,
          headers: { "Content-Type": "text/csv; charset=utf-8" },
        });
      }
      return jsonResp(404, { type: "about:blank", title: "Not found", status: 404 });
    },
  });

  client.setCSRF("csrf-init");
  await client.changePassword({ current_password: "old", new_password: "NewPassword#2026!" });
  const totp = await client.beginTOTPEnrollment();
  expect(totp.secret).toBe("JBSWY3DPEHPK3PXP");
  expect(calls[1].headers["X-CSRF-Token"]).toBe("csrf-pw");

  const rec = await client.confirmTOTPEnrollment("123456");
  expect(rec.recovery_codes).toEqual(["ABCD-1234"]);
  expect(calls[2].headers["X-CSRF-Token"]).toBe("csrf-pw");

  const sess = await client.listMySessions();
  expect(sess.items?.length).toBe(1);
  await client.revokeMySession("s1");
  expect(calls[4].headers["X-CSRF-Token"]).toBe("csrf-mfa");

  const tokList = await client.listMyTokens();
  expect(tokList.items?.length).toBe(0);
  const created = await client.createMyToken({ name: "ci", scopes: ["flow:read"] }, "idem-tok");
  expect(created.token_value).toBe("jc_tok_secret");
  await client.revokeMyToken("t1");
  await client.disableTOTP();

  const csv = await client.exportAudit({ format: "csv" });
  expect(csv).toContain("flow.create");
});

test("ApiClient supports M3-M5 search, storage, secrets, approvals, alerts and EN/NL i18n parity", async () => {
  const seen: string[] = [];
  const client = new ApiClient({
    fetchFn: async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      seen.push(`${method} ${url}`);
      if (url.endsWith("/flows/f1/search") && method === "POST") {
        return jsonResp(200, {
          rows: [{ flow_id: "f1", message_id: 9, node_seq: 0, node_id: "in1", node_kind: "input", node_name: "in1", ts_ns: 1000, status: "SENT", source: "archive" }],
          stats: { live_rows: 0, files_considered: 1, files_pruned_time: 0, files_pruned_status: 0, files_pruned_field: 0, files_pruned_bloom: 0, files_pruned_trigram: 0, files_opened: 1, rows_matched_meta: 1, rows_matched_payload: 1, elapsed_ns: 500000 },
        });
      }
      if (url.endsWith("/flows/f1/messages/9/tombstone")) {
        return jsonResp(200, { tombstoned: true, message_id: 9 });
      }
      if (url.endsWith("/flows/f1/messages/9/reprocess")) {
        const hdrs = new Headers(init?.headers);
        expect(hdrs.get("X-Access-Reason")).toBe("downstream recovered");
        return jsonResp(200, { message_id: 10, status: "SENT" });
      }
      if (url.includes("/storage/files")) {
        return jsonResp(200, { items: [{ file_id: "pq1", flow_id: "f1", path: "a.parquet", rows: 1, messages: 1, size_bytes: 128, min_ts: 1, max_ts: 2 }] });
      }
      if (url.endsWith("/storage/flush")) {
        return jsonResp(200, { results: [{ messages_flushed: 1, rows_written: 2 }] });
      }
      if (url.endsWith("/storage/compact")) {
        return jsonResp(200, { compacted_files: 1, rows_kept: 2, rows_purged: 0 });
      }
      if (url.endsWith("/storage/rescan")) {
        return jsonResp(200, { rescanned_files: 1 });
      }
      if (url.endsWith("/secrets") && method === "GET") {
        return jsonResp(200, { items: [{ name: "sftp_pw", key_id: "1", created_at_ns: 1, updated_at_ns: 1 }] });
      }
      if (url.endsWith("/secrets") && method === "POST") {
        return jsonResp(201, { name: "sftp_pw", stored: true });
      }
      if (url.endsWith("/secrets/sftp_pw") && method === "DELETE") {
        return jsonResp(204, undefined);
      }
      if (url.endsWith("/approvals") && method === "GET") {
        return jsonResp(200, { items: [{ id: "ap1", action: "library:publish", resource_kind: "library", status: "pending", requested_by: "u1", created_at_ns: 1, expires_at_ns: 2 }] });
      }
      if (url.endsWith("/approvals") && method === "POST") {
        return jsonResp(201, { id: "ap1", action: "library:publish", resource_kind: "library", status: "pending", requested_by: "u1", created_at_ns: 1, expires_at_ns: 2 });
      }
      if (url.endsWith("/approvals/ap1/approve") || url.endsWith("/approvals/ap1/reject")) {
        return jsonResp(200, { id: "ap1", action: "library:publish", resource_kind: "library", status: "approved", requested_by: "u1", decided_by: "u2", created_at_ns: 1, expires_at_ns: 2 });
      }
      if (url.endsWith("/alerts/rules") && method === "GET") {
        return jsonResp(200, { items: [] });
      }
      if (url.endsWith("/alerts/rules") && method === "POST") {
        return jsonResp(201, { id: "r1", name: "err", condition_type: "error_count", threshold: 5, window_seconds: 60, cooldown_seconds: 60, severity: "warning", enabled: true, created_at_ns: 1, updated_at_ns: 1 });
      }
      if (url.endsWith("/alerts/rules/r1") && method === "DELETE") {
        return jsonResp(204, undefined);
      }
      if (url.endsWith("/alerts/events") && method === "GET") {
        return jsonResp(200, { items: [{ id: "e1", rule_id: "r1", rule_name: "err", severity: "warning", message: "hi", value: 6, status: "open", fired_at_ns: 1 }] });
      }
      if (url.endsWith("/api/v1/flows/status") && method === "GET") {
        return jsonResp(200, { items: [{ flow_id: "f1", name: "ADT In", revision: 1, state: "STARTED", stats: { flow_id: "f1", received: 10, filtered: 0, transformed: 10, queued: 0, sent: 10, errored: 0, updated_at_ns: 1 } }] });
      }
      if (url.endsWith("/alerts/events/e1/ack")) {
        return jsonResp(200, { id: "e1", rule_id: "r1", rule_name: "err", severity: "warning", message: "hi", value: 6, status: "acked", fired_at_ns: 1 });
      }
      if (url.endsWith("/api/v1/connections") && method === "GET") {
        return jsonResp(200, { items: [{ name: "hisdb", kind: "db", enabled: true, config: {}, revision: 1, created_at_ns: 1, updated_at_ns: 1 }] });
      }
      if (url.endsWith("/api/v1/connections") && method === "POST") {
        return jsonResp(200, { name: "hisdb", kind: "db", enabled: true, config: {}, revision: 1, created_at_ns: 1, updated_at_ns: 1 });
      }
      if (url.endsWith("/api/v1/connections/hisdb/test")) {
        return jsonResp(200, { profile: "hisdb", kind: "db", ok: true, latency_ms: 2, message: "ok" });
      }
      if (url.endsWith("/api/v1/grants") && method === "GET") {
        return jsonResp(200, { items: [{ id: "g1", flow_id: "f1", profile_name: "hisdb", capabilities: ["read"], requested_by: "dev1", approved_by: "", created_at_ns: 1 }] });
      }
      if (url.endsWith("/api/v1/grants") && method === "POST") {
        return jsonResp(201, { id: "g2", flow_id: "f1", profile_name: "hisdb", capabilities: ["read"], requested_by: "dev1", approved_by: "", created_at_ns: 2 });
      }
      if (url.endsWith("/api/v1/grants/g1/approve")) {
        return jsonResp(200, { id: "g1", flow_id: "f1", profile_name: "hisdb", capabilities: ["read"], requested_by: "dev1", approved_by: "admin", created_at_ns: 1 });
      }
      if (url.endsWith("/api/v1/grants/g1") && method === "DELETE") {
        return new Response(null, { status: 204 });
      }
      if (url.endsWith("/api/v1/library-versions") && method === "GET") {
        return jsonResp(200, { items: [{ id: "std:std.v2tofhir", library_id: "std.v2tofhir", name: "std.v2tofhir", kind: "module", version: "1.0.0", code: "return {}", published: true, sha256: "a", created_at_ns: 1, read_only: true }] });
      }
      if (url.endsWith("/api/v1/library-versions/std.v2tofhir/1.0.0/test")) {
        return jsonResp(200, { name: "std.v2tofhir", version: "1.0.0", passed: true, duration_ms: 4 });
      }
      if (url.endsWith("/api/v1/library-versions/acme.helpers/1.0.0") && method === "DELETE") {
        return new Response(null, { status: 204 });
      }
      if (url.endsWith("/api/v1/library-versions/acme.helpers") && method === "DELETE") {
        return new Response(null, { status: 204 });
      }
      if (url.endsWith("/api/v1/dicom/conformance")) {
        return jsonResp(200, { product_name: "Joy Connect DICOM", implementation_class_uid: "2.25.1", implementation_version: "1", default_max_pdu_length: 65536, supported_sop_classes: [], supported_transfer_syntaxes: [], supported_character_sets: [], supported_dimse_operations: [] });
      }
      return jsonResp(404, { type: "about:blank", title: "Not found", status: 404 });
    },
  });

  client.setCSRF("csrf-m5");
  const sres = await client.searchFlowMessages("f1", { limit: 10 });
  expect(sres.rows[0]?.source).toBe("archive");
  const tomb = await client.tombstoneMessage("f1", 9, { reason: "gdpr" });
  expect(tomb.tombstoned).toBe(true);
  const reproc = await client.reprocessFlowMessage("f1", 9, "downstream recovered");
  expect(reproc.message_id).toBe(10);
  expect((await client.listStorageFiles("f1")).items?.length).toBe(1);
  expect((await client.triggerStorageFlush({ flow_id: "f1" })).results[0]?.messages_flushed).toBe(1);
  expect((await client.triggerStorageCompact({ flow_id: "f1" })).compacted_files).toBe(1);
  expect((await client.triggerStorageRescan({ flow_id: "f1" })).rescanned_files).toBe(1);
  expect((await client.putSecret({ name: "sftp_pw", value: "pw" })).stored).toBe(true);
  expect((await client.listSecrets()).items?.[0]?.name).toBe("sftp_pw");
  await client.deleteSecret("sftp_pw");
  expect((await client.createApproval({ action: "library:publish" })).id).toBe("ap1");
  expect((await client.listApprovals()).items?.length).toBe(1);
  expect((await client.approveRequest("ap1", "ok")).status).toBe("approved");
  await client.rejectRequest("ap1", "no");
  expect((await client.createAlertRule({ name: "err", condition_type: "error_count", threshold: 5 })).id).toBe("r1");
  await client.listAlertRules();
  await client.deleteAlertRule("r1");
  expect((await client.listAlertEvents()).items?.[0]?.status).toBe("open");
  expect((await client.listFlowStatuses()).items?.[0]?.flow_id).toBe("f1");
  expect((await client.ackAlertEvent("e1")).status).toBe("acked");
  expect((await client.listConnections()).items?.[0]?.name).toBe("hisdb");
  await client.deleteLibraryVersion("acme.helpers", "1.0.0");
  await client.deleteLibraryAllVersions("acme.helpers");
  expect((await client.upsertConnection({ name: "hisdb", kind: "db", enabled: true, config: {} })).name).toBe("hisdb");
  expect((await client.testConnection("hisdb")).ok).toBe(true);
  expect((await client.listGrants()).items?.[0]?.id).toBe("g1");
  expect((await client.requestGrant({ flow_id: "f1", profile_name: "hisdb", capabilities: ["read"] })).id).toBe("g2");
  expect((await client.approveGrant("g1")).approved_by).toBe("admin");
  await client.deleteGrant("g1");
  expect((await client.listLibraryVersions()).items?.[0]?.name).toBe("std.v2tofhir");
  expect((await client.testLibraryVersion("std.v2tofhir", "1.0.0")).passed).toBe(true);
  expect((await client.getDicomConformance()).product_name).toBe("Joy Connect DICOM");
  expect(seen.length).toBeGreaterThanOrEqual(25);
  expect(findMissingKeys()).toEqual([]);
});

test("ApiClient covers G2-G4 connectors, workspaces, flow-links, trace, and client-errors", async () => {
  const calls: string[] = [];
  const client = new ApiClient({
    fetchFn: async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      calls.push(`${method} ${url}`);
      if (url.includes("/api/v1/connectors/fhir-sender/schema")) {
        return jsonResp(200, { type: "fhir-sender", kind: "output", label: "FHIR Sender", category: "FHIR", description: "Send", fields: [] });
      }
      if (url.includes("/api/v1/connectors")) {
        return jsonResp(200, { items: [{ type: "mllp", kind: "input", label: "MLLP", category: "HL7 v2", description: "Recv", fields: [] }] });
      }
      if (url.endsWith("/api/v1/datatypes")) {
        return jsonResp(200, { items: [{ type: "hl7v2", label: "HL7 v2.x", description: "HL7", inbound_fields: [], outbound_fields: [] }] });
      }
      if (url.endsWith("/api/v1/workspaces") && method === "GET") {
        return jsonResp(200, { items: [{ id: "all", name: "All flows", owner: "system", shared: true, layout: {}, revision: 1, updated_at: "2026-05-01T00:00:00Z" }] });
      }
      if (url.endsWith("/api/v1/workspaces") && method === "POST") {
        return jsonResp(201, { id: "ws1", name: "Core", owner: "adm", shared: true, layout: {}, revision: 1, updated_at: "2026-05-01T00:00:00Z" });
      }
      if (url.endsWith("/api/v1/workspaces/ws1") && method === "PUT") {
        return jsonResp(200, { id: "ws1", name: "Core v2", owner: "adm", shared: true, layout: {}, revision: 2, updated_at: "2026-05-01T00:00:00Z" });
      }
      if (url.endsWith("/api/v1/workspaces/ws1") && method === "DELETE") {
        return jsonResp(204, undefined);
      }
      if (url.endsWith("/api/v1/flow-links") && method === "POST") {
        return jsonResp(201, { link_id: "f1:to-f2", from_flow_id: "f1", from_revision: 2, to_flow_id: "f2", to_revision: 2, writer_node_id: "to-f2" });
      }
      if (url.endsWith("/api/v1/flow-links/f1%3Ato-f2") && method === "DELETE") {
        return jsonResp(204, undefined);
      }
      if (url.endsWith("/api/v1/flows/f1/messages/7/related")) {
        return jsonResp(200, { correlation_id: "c-7", items: [{ flow_id: "f1", flow_name: "ADT", message_id: 7, correlation_id: "c-7", status: "SENT", received_at_ns: 1 }] });
      }
      if (url.endsWith("/api/v1/client-errors")) {
        return jsonResp(202, undefined);
      }
      return jsonResp(404, { type: "about:blank", title: "Not found", status: 404 });
    },
  });

  client.setCSRF("csrf-g5");
  expect((await client.listConnectors("input")).items?.[0]?.type).toBe("mllp");
  expect((await client.getConnectorSchema("fhir-sender")).kind).toBe("output");
  expect((await client.listDataTypes()).items?.[0]?.type).toBe("hl7v2");
  expect((await client.listWorkspaces()).items?.[0]?.id).toBe("all");
  const created = await client.createWorkspace({ name: "Core", shared: true, layout: {} });
  expect(created.id).toBe("ws1");
  expect((await client.updateWorkspace("ws1", { name: "Core v2", shared: true, layout: {} })).revision).toBe(2);
  await client.deleteWorkspace("ws1");
  const link = await client.createFlowLink({ from: "f1", to: "f2", ensure_target_reader: true });
  expect(link.link_id).toBe("f1:to-f2");
  await client.deleteFlowLink(link.link_id);
  const trace = await client.getRelatedMessages("f1", 7);
  expect(trace.correlation_id).toBe("c-7");
  await client.reportClientError({ route: "/flows", code: "UI_ERR", message: "test" });
  expect(calls.length).toBe(11);
  expect(findMissingKeys()).toEqual([]);
});

test("ApiClient supports §5.7 interactive Lua debug and DAG simulation endpoints", async () => {
  const client = new ApiClient({
    fetchFn: async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/api/v1/flows/f1/debug/sessions") && method === "POST") {
        return jsonResp(201, {
          id: "dbg-1",
          flow_id: "f1",
          state: "paused",
          input_node_id: "in1",
          breakpoints: [{ scope: "node", node_id: "tr1", role: "transformer", line: 3, enabled: true }],
          created_at: "2026-12-13T09:00:00Z",
          updated_at: "2026-12-13T09:00:00Z",
        });
      }
      if (url.endsWith("/api/v1/debug/sessions/dbg-1/eval") && method === "POST") {
        return jsonResp(200, { type: "string", value: "DOE" });
      }
      if (url.endsWith("/api/v1/debug/sessions/dbg-1/breakpoints") && method === "PUT") {
        return jsonResp(200, { id: "dbg-1", flow_id: "f1", state: "paused", input_node_id: "in1", breakpoints: [], created_at: "", updated_at: "" });
      }
      if (url.endsWith("/api/v1/debug/sessions/dbg-1/command") && method === "POST") {
        return jsonResp(200, { id: "dbg-1", flow_id: "f1", state: "completed", input_node_id: "in1", breakpoints: [], created_at: "", updated_at: "" });
      }
      if (url.endsWith("/api/v1/debug/sessions/dbg-1") && method === "DELETE") {
        return jsonResp(200, { id: "dbg-1", flow_id: "f1", state: "stopped", input_node_id: "in1", breakpoints: [], created_at: "", updated_at: "" });
      }
      if (url.endsWith("/api/v1/debug/library-sessions") && method === "POST") {
        return jsonResp(201, {
          id: "dbg-lib-1",
          flow_id: "library:acme.helpers",
          state: "completed",
          input_node_id: "harness",
          breakpoints: [],
          final_outputs: { result: '"pong"' },
          created_at: "",
          updated_at: "",
        });
      }
      return jsonResp(404, { type: "about:blank", title: "Not found", status: 404 });
    },
  });

  client.setCSRF("csrf-dbg");
  const started = await client.startDebugSession("f1", {
    payload: "MSH|^~\\&|A|B",
    breakpoints: [{ scope: "node", node_id: "tr1", role: "transformer", line: 3, enabled: true }],
  });
  expect(started.id).toBe("dbg-1");
  expect(started.state).toBe("paused");
  expect((await client.evalDebugExpression("dbg-1", "pid")).value).toBe("DOE");
  expect((await client.updateDebugBreakpoints("dbg-1", [])).breakpoints.length).toBe(0);
  expect((await client.sendDebugCommand("dbg-1", "continue")).state).toBe("completed");
  expect((await client.stopDebugSession("dbg-1")).state).toBe("stopped");
  const libDbg = await client.startLibraryDebugSession({
    name: "acme.helpers",
    version: "1.0.0",
    harness_code: "local m = require('acme.helpers')\nreturn m.ping()",
  });
  expect(libDbg.id).toBe("dbg-lib-1");
  expect(libDbg.final_outputs?.result).toBe('"pong"');
});
