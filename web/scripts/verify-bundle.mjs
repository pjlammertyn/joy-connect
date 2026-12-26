// SPDX-License-Identifier: MPL-2.0
// Verifies built Designer and Viewer dist bundles (structure, CSP hygiene, shell budget, isolation).

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..");
const SHELL_GZIP_BUDGET_BYTES = 150 * 1024;

const APPS = [
  {
    name: "designer",
    dir: path.join(repoRoot, "cmd", "joy-connect-designer", "dist"),
    rootTag: "jc-designer-app",
    forbiddenInJS: ["jc-viewer-app"],
  },
  {
    name: "viewer",
    dir: path.join(repoRoot, "cmd", "joy-connect-viewer", "dist"),
    rootTag: "jc-viewer-app",
    forbiddenInJS: ["jc-designer-app", "cm-editor"],
  },
];

function collectJSFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      collectJSFiles(full, out);
    } else if (ent.isFile() && ent.name.endsWith(".js")) {
      out.push(full);
    }
  }
  return out;
}

const errors = [];

for (const app of APPS) {
  const indexPath = path.join(app.dir, "index.html");
  if (!fs.existsSync(indexPath)) {
    errors.push(`${app.name}: missing ${path.relative(repoRoot, indexPath)}`);
    continue;
  }

  const html = fs.readFileSync(indexPath, "utf8");
  if (!html.includes(`<${app.rootTag}>`)) {
    errors.push(`${app.name}: index.html missing <${app.rootTag}> root element`);
  }
  if (/<script(?![^>]*\bsrc=)[^>]*>/i.test(html)) {
    errors.push(`${app.name}: index.html contains forbidden inline <script>`);
  }
  if (/\b(?:href|src)\s*=\s*["']https?:\/\//i.test(html)) {
    errors.push(`${app.name}: index.html contains forbidden external URL`);
  }

  const refs = [];
  for (const m of html.matchAll(/\b(?:src|href)="(\/assets\/[^"]+)"/g)) {
    refs.push(m[1]);
  }
  const hasEntryJS = refs.some((r) => r.endsWith(".js"));
  if (!hasEntryJS) {
    errors.push(`${app.name}: index.html missing /assets/*.js entry script`);
  }

  let shellGzipBytes = 0;
  for (const ref of refs) {
    const filePath = path.join(app.dir, ref.slice(1));
    if (!fs.existsSync(filePath)) {
      errors.push(`${app.name}: missing referenced asset ${ref}`);
      continue;
    }
    const buf = fs.readFileSync(filePath);
    if (buf.length === 0) {
      errors.push(`${app.name}: empty referenced asset ${ref}`);
      continue;
    }
    shellGzipBytes += zlib.gzipSync(buf).length;
  }

  if (shellGzipBytes > SHELL_GZIP_BUDGET_BYTES) {
    errors.push(
      `${app.name}: shell gzip ${shellGzipBytes} B exceeds ${SHELL_GZIP_BUDGET_BYTES} B budget`,
    );
  }

  const jsFiles = collectJSFiles(path.join(app.dir, "assets"));
  if (jsFiles.length === 0) {
    errors.push(`${app.name}: no JS files under assets/`);
  }
  for (const jsFile of jsFiles) {
    const content = fs.readFileSync(jsFile, "utf8");
    for (const marker of app.forbiddenInJS) {
      if (content.includes(marker)) {
        errors.push(
          `${app.name}: isolation violation in ${path.relative(app.dir, jsFile)} (found "${marker}")`,
        );
      }
    }
  }

  console.log(
    `verified ${app.name}: ${refs.length} entry asset(s), ${(shellGzipBytes / 1024).toFixed(1)} KiB gzip / 150.0 KiB max`,
  );
}

if (errors.length > 0) {
  console.error("bundle verification failed:\n" + errors.map((e) => `- ${e}`).join("\n"));
  process.exit(1);
}
