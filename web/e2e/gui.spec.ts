// SPDX-License-Identifier: MPL-2.0

import { AxeBuilder } from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import * as fs from "node:fs";
import * as http from "node:http";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DESIGNER_DIST = path.resolve(HERE, "../../cmd/joy-connect-designer/dist");
const VIEWER_DIST = path.resolve(HERE, "../../cmd/joy-connect-viewer/dist");

const ALL_PERMISSIONS = [
  "flow:read",
  "flow:write",
  "flow:deploy",
  "flow:operate",
  "message:read_meta",
  "message:read_content",
  "message:reprocess",
  "message:retry",
  "message:erase",
  "library:read",
  "connection:read",
  "user:read",
  "audit:read",
  "workspace:read",
  "storage:read",
  "alert:read",
];

const SAMPLE_HL7 =
  "MSH|^~\\&|HIS_APP|MAIN_FAC|JC|LAB|20261213090000||ADT^A01^ADT_A01|MSG001|P|2.5.1\r" +
  "PID|1||MRN100^^^HOSP~MRN200^^^NAT||Doe^Jane^Q||19850505|F\r" +
  "PV1|1|I|ICU^101^A";

const SAMPLE_FLOW = {
  id: "fl-1",
  name: "ADT Admission Intake",
  description: "HL7 ADT intake and normalization pipeline",
  group: "admissions",
  tags: ["hl7", "adt"],
  enabled: true,
  revision: 3,
  created_at: "2026-12-13T08:00:00Z",
  updated_at: "2026-12-13T08:15:00Z",
  spec: {
    schema_version: 1,
    nodes: [
      { id: "in_mllp", kind: "input", type: "mllp_server", name: "MLLP Listener", inbound_type: "hl7v2", outbound_type: "hl7v2", properties: { port: 6661 } },
      {
        id: "tr_lua",
        kind: "internal",
        type: "script",
        name: "Normalize PID",
        inbound_type: "hl7v2",
        outbound_type: "hl7v2",
        transformer: {
          language: "lua",
          script: "function transform(msg, ctx)\n  local mrn = msg:get(\"PID.3.1\")\n  return msg\nend",
        },
        properties: {},
      },
      {
        id: "out_fhir",
        kind: "output",
        type: "http_client",
        name: "FHIR Sink",
        response_transformer: {
          language: "lua",
          script: "function transform_response(resp, ctx)\n  return \"SENT\"\nend",
        },
        properties: { url: "http://127.0.0.1:8080/Patient" },
      },
    ],
    edges: [
      { from: "in_mllp", to: "tr_lua" },
      { from: "tr_lua", to: "out_fhir" },
    ],
  },
  ui: {
    nodes: {
      in_mllp: { x: 60, y: 120 },
      tr_lua: { x: 320, y: 120 },
      out_fhir: { x: 580, y: 120 },
    },
  },
};

function mimeTypeFor(filePath: string): string {
  if (filePath.endsWith(".html")) return "text/html; charset=utf-8";
  if (filePath.endsWith(".js")) return "application/javascript; charset=utf-8";
  if (filePath.endsWith(".css")) return "text/css; charset=utf-8";
  if (filePath.endsWith(".svg")) return "image/svg+xml";
  if (filePath.endsWith(".json")) return "application/json; charset=utf-8";
  return "application/octet-stream";
}

interface FixtureServer {
  baseUrl: string;
  getLastBootstrap(): Record<string, unknown> | null;
  close(): Promise<void>;
}

async function startFixtureServer(distDir: string): Promise<FixtureServer> {
  const sseClients = new Set<http.ServerResponse>();
  let lastBootstrap: Record<string, unknown> | null = null;
  let debugState: Record<string, unknown> = {
    id: "dbg-e2e",
    flow_id: "fl-1",
    state: "paused",
    input_node_id: "in_mllp",
    breakpoints: [],
    trace: [{ node_id: "in_mllp", node_kind: "input", role: "filter", status: "ACCEPTED" }],
    paused: {
      target: { scope: "node", node_id: "tr_lua", role: "transformer", line: 2, enabled: true },
      call_stack: [{ level: 1, function: "transform", source: "node:tr_lua:transformer", scope: "node", node_id: "tr_lua", role: "transformer", line: 2 }],
      locals: [{ name: "mrn", type: "string", value: "MRN100" }],
      upvalues: [],
      message_raw: SAMPLE_HL7,
      message_type: "hl7v2",
      reason: "breakpoint",
    },
    created_at: "2026-12-13T09:00:00Z",
    updated_at: "2026-12-13T09:00:00Z",
  };

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = reqUrl.pathname;
    const method = (req.method ?? "GET").toUpperCase();

    if (pathname === "/api/v1/events") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });
      res.write("event: heartbeat\ndata: {}\n\n");
      sseClients.add(res);
      req.on("close", () => sseClients.delete(res));
      return;
    }

    if (pathname.startsWith("/api/v1/")) {
      const json = (status: number, body: unknown) => {
        res.writeHead(status, {
          "Content-Type": "application/json; charset=utf-8",
          ETag: '"rev-3"',
        });
        res.end(JSON.stringify(body));
      };

      if (pathname === "/api/v1/auth/bootstrap" && method === "POST") {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as Record<string, unknown>;
          lastBootstrap = body;
          json(201, { id: "u-1", username: String(body.username ?? "admin"), role: "admin" });
        });
        return;
      }
      if (pathname === "/api/v1/auth/me") {
        return json(200, {
          user: { id: "u-1", username: "admin", email: "admin@example.local", role: "admin" },
          principal_id: "u-1",
          username: "admin",
          principal_type: "user",
          auth_method: "session",
          permissions: ALL_PERMISSIONS,
          restricted: false,
          csrf_token: "test-csrf",
        });
      }
      if (pathname === "/api/v1/system/health") {
        return json(200, { status: "ok", checks: { sqlite: "ok" } });
      }
      if (pathname === "/api/v1/system/info") {
        return json(200, { version: "0.1.0-test", commit: "test", build_time: "2026-12-13T08:00:00Z" });
      }
      if (pathname === "/api/v1/flows" && method === "GET") {
        return json(200, { items: [SAMPLE_FLOW] });
      }
      if (pathname === "/api/v1/flows/fl-1" && method === "GET") {
        return json(200, SAMPLE_FLOW);
      }
      if (pathname === "/api/v1/flows/fl-1/revisions") {
        return json(200, { items: [{ flow_id: "fl-1", revision: 3, comment: "Initial pipeline", created_at: "2026-12-13T08:15:00Z", created_by: "admin", spec: SAMPLE_FLOW.spec }] });
      }
      if (pathname === "/api/v1/flows/fl-1/status") {
        return json(200, {
          flow_id: "fl-1",
          name: SAMPLE_FLOW.name,
          revision: 3,
          state: "STARTED",
          stats: { flow_id: "fl-1", received: 18, filtered: 2, sent: 16, queued: 0, errored: 0 },
          nodes: { in_mllp: "STARTED", tr_lua: "STARTED", out_fhir: "STARTED" },
        });
      }
      if (pathname === "/api/v1/connectors") {
        return json(200, {
          items: [
            {
              type: "mllp_server",
              kind: "input",
              label: "MLLP Server",
              category: "HL7",
              description: "Listen for HL7 v2 MLLP frames",
              fields: [{ name: "port", type: "integer", label: "Port", required: true, default: 6661 }],
            },
            {
              type: "script",
              kind: "internal",
              label: "Lua Script",
              category: "Transform",
              description: "Run Lua filter or transform",
              fields: [],
            },
            {
              type: "http_client",
              kind: "output",
              label: "HTTP Client",
              category: "HTTP",
              description: "Send payload via HTTP",
              fields: [{ name: "url", type: "string", label: "Target URL", required: true }],
            },
          ],
        });
      }
      if (pathname === "/api/v1/workspaces") {
        return json(200, {
          items: [
            {
              id: "ws-1",
              name: "Admissions Overview",
              owner: "admin",
              shared: true,
              revision: 1,
              updated_at: "2026-12-13T08:10:00Z",
              layout: { cards: [{ flow_id: "fl-1", x: 40, y: 40 }] },
            },
          ],
        });
      }
      if (pathname === "/api/v1/flow-links") {
        return json(200, { items: [] });
      }
      if (pathname === "/api/v1/scripts/lint" && method === "POST") {
        return json(200, { valid: true, findings: [] });
      }
      if (pathname === "/api/v1/scripts/test" && method === "POST") {
        return json(200, { accepted: true, output: SAMPLE_HL7, metadata: { mrn: "MRN100" }, logs: ["ok"] });
      }
      if (pathname === "/api/v1/flows/fl-1/search" && method === "POST") {
        return json(200, {
          rows: [
            {
              flow_id: "fl-1",
              message_id: 1,
              node_seq: 1,
              node_id: "in_mllp",
              node_kind: "input",
              node_name: "MLLP Listener",
              ts_ns: 1797150000000000000,
              status: "SENT",
              message_type: "ADT^A01",
              source: "live",
              metadata: { mrn: "MRN100" },
            },
          ],
          stats: {
            live_rows: 1,
            files_considered: 1,
            files_opened: 0,
            files_pruned_time: 0,
            files_pruned_status: 0,
            files_pruned_field: 0,
            files_pruned_bloom: 0,
            files_pruned_trigram: 0,
            elapsed_ns: 1200000,
          },
        });
      }
      if (pathname === "/api/v1/flows/fl-1/messages/1") {
        const includeContent = reqUrl.searchParams.get("include_content") === "true";
        return json(200, {
          envelope: {
            flow_id: "fl-1",
            message_id: 1,
            received_at_ns: 1797150000000000000,
            source_node_id: "in_mllp",
            inbound_type: "hl7v2",
            message_type: "ADT^A01",
            status: "SENT",
            metadata: { mrn: "MRN100" },
          },
          nodes: [
            {
              flow_id: "fl-1",
              message_id: 1,
              node_id: "in_mllp",
              node_kind: "input",
              node_seq: 1,
              status: "SENT",
              attempts: 1,
              max_attempts: 3,
              created_at_ns: 1797150000000000000,
              updated_at_ns: 1797150000000000000,
              metadata: { mrn: "MRN100" },
              content: includeContent ? { raw: SAMPLE_HL7 } : undefined,
            },
          ],
        });
      }
      if (pathname === "/api/v1/flows/fl-1/messages/1/related") {
        return json(200, {
          correlation_id: "corr-adt-1",
          items: [
            {
              flow_id: "fl-2",
              flow_name: "EMR Outbound",
              message_id: 9,
              correlation_id: "corr-adt-1",
              status: "SENT",
              received_at_ns: 1797150001000000000,
            },
          ],
        });
      }
      if (pathname === "/api/v1/storage/files") {
        return json(200, { items: [] });
      }
      if (pathname === "/api/v1/alerts/rules" || pathname === "/api/v1/alerts/events") {
        return json(200, { items: [] });
      }
      if (pathname === "/api/v1/libraries") {
        return json(200, {
          items: [
            {
              id: "lib-1",
              name: "lib.norm",
              code: "local M = {}\nfunction M.clean(s)\n  return s\nend\nreturn M",
              draft_version: 1,
              published_version: 1,
              updated_at_ns: 1,
            },
          ],
        });
      }
      if (pathname === "/api/v1/flows/fl-1/debug/sessions" && method === "POST") {
        debugState = {
          ...debugState,
          state: "paused",
          paused: {
            target: { scope: "node", node_id: "tr_lua", role: "transformer", line: 2, enabled: true },
            call_stack: [{ level: 1, function: "transform", source: "node:tr_lua:transformer", scope: "node", node_id: "tr_lua", role: "transformer", line: 2 }],
            locals: [{ name: "mrn", type: "string", value: "MRN100" }],
            upvalues: [],
            message_raw: SAMPLE_HL7,
            message_type: "hl7v2",
            reason: "breakpoint",
          },
          trace: [{ node_id: "in_mllp", node_kind: "input", role: "filter", status: "ACCEPTED" }],
        };
        return json(201, debugState);
      }
      if (pathname === "/api/v1/debug/sessions/dbg-e2e/breakpoints" && method === "PUT") {
        return json(200, debugState);
      }
      if (pathname === "/api/v1/debug/sessions/dbg-e2e/eval" && method === "POST") {
        return json(200, { type: "string", value: "MRN100-DBG" });
      }
      if (pathname === "/api/v1/debug/sessions/dbg-e2e/command" && method === "POST") {
        debugState = {
          ...debugState,
          state: "completed",
          paused: undefined,
          trace: [
            { node_id: "in_mllp", node_kind: "input", role: "filter", status: "ACCEPTED" },
            { node_id: "tr_lua", node_kind: "internal", role: "transformer", status: "TRANSFORMED" },
            { node_id: "out_fhir", node_kind: "output", role: "output", status: "SIMULATED_SENT", output_preview: "OK" },
          ],
        };
        return json(200, debugState);
      }
      if (pathname === "/api/v1/debug/sessions/dbg-e2e" && method === "DELETE") {
        return json(200, { ...debugState, state: "stopped", paused: undefined });
      }
      if (pathname === "/api/v1/client-errors") {
        return json(204, {});
      }
      return json(200, { items: [] });
    }

    // Static assets + SPA fallback
    const safeRel = path.normalize(pathname).replace(/^(\.\.[/\\])+/, "").replace(/^[/\\]+/, "");
    let candidate = path.join(distDir, safeRel || "index.html");
    if (!fs.existsSync(candidate) || fs.statSync(candidate).isDirectory()) {
      candidate = path.join(distDir, "index.html");
    }
    const bytes = fs.readFileSync(candidate);
    res.writeHead(200, { "Content-Type": mimeTypeFor(candidate) });
    res.end(bytes);
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("Expected ephemeral TCP port");
  }

  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    getLastBootstrap: () => lastBootstrap,
    async close() {
      for (const client of sseClients) {
        client.end();
      }
      sseClients.clear();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function attachErrorTracker(page: Page): () => void {
  const errors: string[] = [];
  page.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      errors.push(`console.error: ${msg.text()}`);
    }
  });
  return () => {
    expect(errors, `Unexpected browser errors:\n${errors.join("\n")}`).toEqual([]);
  };
}

async function assertWcagAA(page: Page, contextLabel: string): Promise<void> {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  const severe = results.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  expect(
    severe,
    `Axe WCAG 2.1 AA serious/critical violations on ${contextLabel}:\n${JSON.stringify(severe, null, 2)}`,
  ).toEqual([]);
}

let designerServer: FixtureServer;
let viewerServer: FixtureServer;

test.beforeAll(async () => {
  designerServer = await startFixtureServer(DESIGNER_DIST);
  viewerServer = await startFixtureServer(VIEWER_DIST);
});

test.afterAll(async () => {
  await Promise.all([designerServer?.close(), viewerServer?.close()]);
});

test("Designer gallery, CodeMirror 6 Lua editor, breakpoint gutter, rule builder, HL7 viewer, and WCAG 2.1 AA", async ({
  page,
}) => {
  const assertNoErrors = attachErrorTracker(page);

  await page.goto(`${designerServer.baseUrl}/dev/gallery`, { waitUntil: "networkidle" });
  await expect(page.locator("jc-hl7-viewer")).toBeVisible();
  await expect(page.locator("jc-hl7-viewer").getByRole("button", { name: /MSH\[1\]/ }).first()).toBeVisible();
  await assertWcagAA(page, "designer /dev/gallery");

  await page.goto(`${designerServer.baseUrl}/flows/fl-1`, { waitUntil: "networkidle" });
  await expect(page.getByRole("heading", { name: /ADT Admission Intake/ })).toBeVisible();

  await page.getByRole("tab", { name: /Test & Debug/i }).first().click();
  await page.getByRole("tab", { name: /Script & Breakpoints/i }).first().click();

  const cmEditor = page.locator("jc-code-editor .cm-editor");
  await expect(cmEditor).toBeVisible();

  // Toggle a breakpoint on line 1 in CodeMirror breakpoint gutter
  const bpGutter = page.locator("jc-code-editor .cm-breakpoint-gutter");
  await bpGutter.click({ position: { x: 10, y: 10 } });
  await expect(page.getByRole("tab", { name: /Script & Breakpoints \(1\)/i })).toBeVisible();
  await expect(page.getByRole("button", { name: /Debug \(1\)/i })).toBeVisible();

  // Switch Script target to out_fhir Response Transformer and toggle a second breakpoint
  await page.getByLabel("Script target").selectOption("node:out_fhir:response_transformer");
  await bpGutter.click({ position: { x: 10, y: 10 } });
  await expect(page.getByRole("tab", { name: /Script & Breakpoints \(2\)/i })).toBeVisible();
  await expect(page.getByRole("button", { name: /Debug \(2\)/i })).toBeVisible();

  // Switch sample payload view to HL7 Tree and verify expandable tree
  await page.getByRole("button", { name: "HL7 Tree" }).click();
  const hl7Viewer = page.locator("jc-hl7-viewer").first();
  await expect(hl7Viewer).toBeVisible();
  await hl7Viewer.getByRole("button", { name: "Expand All" }).click();
  await expect(hl7Viewer.getByRole("button", { name: "PID.5", exact: true })).toBeVisible();

  // Start DAG Simulation & Interactive Lua Debugger
  await page.getByRole("button", { name: /Debug \(2\)/i }).click();
  await expect(page.getByText("Paused line 2")).toBeVisible();
  await expect(page.locator("jc-code-editor .cm-debug-active-line")).toBeVisible();
  await expect(page.getByText('"MRN100"')).toBeVisible();

  // Evaluate watch expression in paused frame and continue DAG simulation to completion
  await page.getByLabel("Watch expression").fill('mrn .. "-DBG"');
  await page.getByRole("button", { name: "Eval", exact: true }).click();
  await expect(page.getByText("MRN100-DBG")).toBeVisible();

  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByText("completed", { exact: true })).toBeVisible();
  await expect(page.getByText("SIMULATED_SENT")).toBeVisible();

  // Open an edge editor via Script & Breakpoints -> Edit in Flow, test Rule Builder -> Convert to Script
  await page.getByRole("tab", { name: /Script & Breakpoints/i }).first().click();
  await page.getByLabel("Script target").selectOption("edge:in_mllp->tr_lua:transformer");
  await page.getByRole("button", { name: "Edit in Flow" }).first().click();
  await expect(page.getByRole("dialog")).toBeVisible();
  const edgeDialog = page.locator("jc-dialog[open]").last();
  await edgeDialog.getByRole("button", { name: "Rules", exact: true }).click();
  await expect(edgeDialog.locator("jc-rule-builder")).toBeVisible();
  await edgeDialog.getByRole("button", { name: "Convert to Script" }).click();
  await expect(edgeDialog.locator("jc-code-editor .cm-editor")).toContainText("function transform(msg, ctx)");
  await edgeDialog.getByRole("button", { name: "Cancel", exact: true }).click();

  await assertWcagAA(page, "designer /flows/fl-1 Test & Debug tab");

  // Global keyboard shortcut (mod+1 -> /flows)
  await page.getByRole("heading", { name: /ADT Admission Intake/ }).click();
  await page.keyboard.press("Control+1");
  await expect(page).toHaveURL(/\/flows$/);

  assertNoErrors();
});

test("Viewer dashboard, read-only topology, workspaces, message HL7 viewer, Cross-Flow Trace, and WCAG 2.1 AA", async ({
  page,
}) => {
  const assertNoErrors = attachErrorTracker(page);

  await page.goto(`${viewerServer.baseUrl}/`, { waitUntil: "networkidle" });
  await assertWcagAA(page, "viewer /");

  await page.goto(`${viewerServer.baseUrl}/flows/fl-1`, { waitUntil: "networkidle" });
  await expect(page.locator("jc-flow-canvas")).toBeVisible();
  await assertWcagAA(page, "viewer /flows/fl-1");

  await page.goto(`${viewerServer.baseUrl}/workspaces`, { waitUntil: "networkidle" });
  await expect(page.locator("jc-workspace-canvas")).toBeVisible();
  await expect(page.getByLabel("Workspace", { exact: true })).toHaveValue("ws-1");
  await assertWcagAA(page, "viewer /workspaces");

  await page.goto(`${viewerServer.baseUrl}/operations`, { waitUntil: "networkidle" });
  await assertWcagAA(page, "viewer /operations");

  await page.goto(`${viewerServer.baseUrl}/messages`, { waitUntil: "networkidle" });
  const firstMsgRow = page.locator("jc-messages-view tbody tr").first();
  await expect(firstMsgRow).toBeVisible();
  await firstMsgRow.click();

  await expect(page.getByRole("heading", { name: /Cross-Flow Trace/i })).toBeVisible();
  await expect(page.getByText("EMR Outbound")).toBeVisible();

  // Clicking a row auto-loads content when message:read_content is granted
  await expect(page.getByRole("button", { name: /Reload Content|Load Payload Content/i })).toBeVisible();
  await page.getByRole("button", { name: "Tree View", exact: true }).click();
  await expect(page.locator("jc-hl7-viewer")).toBeVisible();
  await expect(page.locator("jc-hl7-viewer").getByText("Patient Name")).toBeVisible();
  await assertWcagAA(page, "viewer /messages detail");

  assertNoErrors();
});

test("Designer initial setup form submits via jc-button and redirects to /login", async ({ page }) => {
  const assertNoErrors = attachErrorTracker(page);

  await page.goto(`${designerServer.baseUrl}/setup`, { waitUntil: "networkidle" });
  await page.getByLabel("Bootstrap Setup Token").fill("test-bootstrap-token-123");
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password", { exact: true }).fill("DevAdmin!ChangeMe1");
  await page.getByRole("button", { name: "Create Administrator" }).click();

  await expect(page).toHaveURL(/\/login$/);
  expect(designerServer.getLastBootstrap()).toEqual({
    setup_token: "test-bootstrap-token-123",
    username: "admin",
    password: "DevAdmin!ChangeMe1",
  });

  assertNoErrors();
});
