// SPDX-License-Identifier: MPL-2.0
// Runs unit tests (*.test.ts) via esbuild + node --test, plus build reproducibility hash check.

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";
import { buildAll } from "./build.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, "..");

function findTests(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      findTests(full, out);
    } else if (ent.isFile() && ent.name.endsWith(".test.ts")) {
      out.push(full);
    }
  }
  return out;
}

function hashTree(dir, base = dir, map = new Map()) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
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

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "jc-web-test-"));
try {
  const testEntries = findTests(path.join(webRoot, "packages"));
  if (testEntries.length === 0) {
    throw new Error("no *.test.ts files found under web/packages");
  }

  const unitOutDir = path.join(tmpDir, "unit");
  const res = await esbuild.build({
    absWorkingDir: webRoot,
    entryPoints: testEntries.map((p) => path.relative(webRoot, p)),
    outdir: unitOutDir,
    outbase: path.join(webRoot, "packages"),
    bundle: true,
    platform: "node",
    format: "esm",
    target: ["node22"],
    outExtension: { ".js": ".mjs" },
  });
  if (res.errors.length > 0) {
    throw new Error("test compilation failed");
  }

  const builtTests = [];
  for (const ent of testEntries) {
    const rel = path.relative(path.join(webRoot, "packages"), ent).replace(/\.ts$/, ".mjs");
    builtTests.push(path.join(unitOutDir, rel));
  }

  const run = spawnSync(process.execPath, ["--test", ...builtTests], {
    stdio: "inherit",
  });
  if (run.status !== 0) {
    process.exit(run.status || 1);
  }

  // Verify build reproducibility: two builds to separate temp dirs produce identical SHA-256 digests.
  const outA = path.join(tmpDir, "repro-a");
  const outB = path.join(tmpDir, "repro-b");
  await buildAll({ outRoot: outA });
  await buildAll({ outRoot: outB });

  const treeA = hashTree(outA);
  const treeB = hashTree(outB);
  const keysA = [...treeA.keys()];
  const keysB = [...treeB.keys()];
  if (JSON.stringify(keysA) !== JSON.stringify(keysB)) {
    throw new Error(`Reproducibility file mismatch: ${JSON.stringify(keysA)} vs ${JSON.stringify(keysB)}`);
  }
  for (const k of keysA) {
    if (treeA.get(k) !== treeB.get(k)) {
      throw new Error(`Reproducibility hash mismatch for ${k}: ${treeA.get(k)} != ${treeB.get(k)}`);
    }
  }
  console.log(`web reproducibility OK (${keysA.length} files matched SHA-256)`);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
