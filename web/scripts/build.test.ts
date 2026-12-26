// SPDX-License-Identifier: MPL-2.0
// @vitest-environment node

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "vitest";
import { buildAll } from "./build.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, "..");
const SHELL_GZIP_BUDGET_BYTES = 150 * 1024;

function hashTree(dir: string, base = dir, map = new Map<string, string>()): Map<string, string> {
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of entries) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      hashTree(full, base, map);
    } else if (ent.isFile()) {
      const rel = path.relative(base, full).replace(/\\/g, "/");
      const sha = crypto.createHash("sha256").update(fs.readFileSync(full)).digest("hex");
      map.set(rel, sha);
    }
  }
  return map;
}

test("buildAll produces deterministic SHA-256 outputs within shell gzip budget", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jc-web-repro-"));
  try {
    const outA = path.join(tmpDir, "repro-a");
    const outB = path.join(tmpDir, "repro-b");

    const summariesA = await buildAll({ outRoot: outA });
    const summariesB = await buildAll({ outRoot: outB });

    const names = summariesA.map((s) => s.name).sort();
    expect(names).toEqual(["designer", "viewer"]);
    expect(summariesB.map((s) => s.name).sort()).toEqual(["designer", "viewer"]);

    for (const s of summariesA) {
      expect(s.jsHref).toMatch(/^\/assets\/.+\.js$/);
      expect(s.shellGzipBytes).toBeLessThanOrEqual(SHELL_GZIP_BUDGET_BYTES);
    }

    const treeA = hashTree(outA);
    const treeB = hashTree(outB);
    const keysA = [...treeA.keys()];
    const keysB = [...treeB.keys()];
    expect(keysA.length).toBeGreaterThan(0);
    expect(keysA).toEqual(keysB);

    for (const k of keysA) {
      expect(treeA.get(k), `hash mismatch for ${k}`).toBe(treeB.get(k));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("coverage-summary.mjs renders markdown table from coverage-summary.json fixture", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jc-web-cov-"));
  try {
    const fixturePath = path.join(tmpDir, "coverage-summary.json");
    const fixture = {
      total: {
        lines: { pct: 80.5 },
        statements: { pct: 79.25 },
        functions: { pct: 75.0 },
        branches: { pct: 65.1 },
      },
      [path.join(webRoot, "packages/core/src/auth/redirect.ts")]: {
        lines: { pct: 100 },
        statements: { pct: 100 },
        functions: { pct: 100 },
        branches: { pct: 95.5 },
      },
    };
    fs.writeFileSync(fixturePath, JSON.stringify(fixture), "utf8");

    const scriptPath = path.join(webRoot, "scripts", "coverage-summary.mjs");
    const env = { ...process.env };
    delete env.GITHUB_STEP_SUMMARY;
    const output = execFileSync(process.execPath, [scriptPath, fixturePath], {
      encoding: "utf8",
      env,
    });

    expect(output).toContain("### Frontend Test Coverage (Vitest V8)");
    expect(output).toContain("| **All files** | 80.5% | 79.3% | 75.0% | 65.1% |");
    expect(output).toContain("| `packages/core/src/auth/redirect.ts` | 100.0% | 100.0% | 100.0% | 95.5% |");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
