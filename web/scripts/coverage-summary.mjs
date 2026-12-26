// SPDX-License-Identifier: MPL-2.0

import fs from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webDir = path.resolve(__dirname, "..");
const summaryPath = path.resolve(
  webDir,
  process.argv[2] || "coverage/coverage-summary.json",
);

const GUARDED_FILES = [
  "packages/core/src/api/client.ts",
  "packages/core/src/api/events.ts",
  "packages/core/src/auth/redirect.ts",
  "packages/core/src/flows/canvas-layout.ts",
  "packages/core/src/flows/jc-flow-core.ts",
  "packages/core/src/flows/outline.ts",
  "packages/core/src/flows/rule-compiler.ts",
  "packages/core/src/hl7/hl7-parser.ts",
  "packages/core/src/i18n/i18n.ts",
  "packages/core/src/router/router.ts",
  "packages/core/src/shortcuts/shortcuts.ts",
  "packages/core/src/stores/session.ts",
  "packages/core/src/stores/flows.ts",
  "packages/core/src/stores/toasts.ts",
  "packages/core/src/stores/theme.ts",
  "packages/core/src/components/jc-dialog.ts",
  "packages/core/src/components/jc-tabs.ts",
  "packages/core/src/components/jc-schema-form.ts",
  "packages/core/src/components/jc-can.ts",
  "packages/core/src/components/jc-toast.ts",
  "packages/core/src/components/jc-hl7-viewer.ts",
  "designer/src/views/dag-debug-helper.ts",
  "designer/src/components/jc-rule-builder.ts",
  "viewer/src/views/viewer-dashboard-view.ts",
];

function fmtPct(metric) {
  if (!metric || typeof metric.pct !== "number") return "—";
  return `${metric.pct.toFixed(1)}%`;
}

function findEntry(summary, relPath) {
  const normRel = relPath.replace(/\\/g, "/");
  for (const [key, val] of Object.entries(summary)) {
    if (key === "total") continue;
    const normKey = key.replace(/\\/g, "/");
    if (normKey === normRel || normKey.endsWith(`/${normRel}`)) {
      return val;
    }
  }
  return null;
}

let raw;
try {
  raw = await fs.readFile(summaryPath, "utf8");
} catch (err) {
  console.error(`Coverage summary not found at ${summaryPath}: ${err.message}`);
  process.exit(1);
}

const summary = JSON.parse(raw);
const total = summary.total;

const lines = [
  "### Frontend Test Coverage (Vitest V8)",
  "",
  "| Scope | Lines | Statements | Functions | Branches |",
  "| :--- | :---: | :---: | :---: | :---: |",
  `| **All files** | ${fmtPct(total?.lines)} | ${fmtPct(total?.statements)} | ${fmtPct(total?.functions)} | ${fmtPct(total?.branches)} |`,
];

for (const file of GUARDED_FILES) {
  const entry = findEntry(summary, file);
  if (!entry) continue;
  lines.push(
    `| \`${file}\` | ${fmtPct(entry.lines)} | ${fmtPct(entry.statements)} | ${fmtPct(entry.functions)} | ${fmtPct(entry.branches)} |`,
  );
}

lines.push("");
const markdown = lines.join("\n");

if (process.env.GITHUB_STEP_SUMMARY) {
  await fs.appendFile(process.env.GITHUB_STEP_SUMMARY, `${markdown}\n`, "utf8");
} else {
  process.stdout.write(`${markdown}\n`);
}
