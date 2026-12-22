// SPDX-License-Identifier: MPL-2.0
// Static security & CSP linter for web/ sources (no unsafe sinks, inline styles, or CDNs).

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, "..");

const SCAN_ROOTS = ["packages", "designer", "viewer"];
const EXTENSIONS = new Set([".ts", ".html"]);

const RULES = [
  { name: "innerHTML", re: /\.\s*innerHTML\b/ },
  { name: "outerHTML", re: /\.\s*outerHTML\b/ },
  { name: "unsafeHTML", re: /\bunsafeHTML\b/ },
  { name: "document.write", re: /\bdocument\.write\s*\(/ },
  { name: "eval", re: /\beval\s*\(/ },
  { name: "new Function", re: /\bnew\s+Function\s*\(/ },
  { name: "inline style attribute", re: /<[^>]*\sstyle\s*=/ },
  { name: "inline script tag", re: /<script(?![^>]*\bsrc=)[^>]*>/i },
  { name: "external CDN URL", re: /\b(?:href|src)\s*=\s*["']https?:\/\//i },
];

function walk(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (ent.name === "node_modules" || ent.name === "dist") continue;
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      walk(full, out);
    } else if (ent.isFile() && EXTENSIONS.has(path.extname(ent.name))) {
      out.push(full);
    }
  }
  return out;
}

const files = SCAN_ROOTS.flatMap((rel) => walk(path.join(webRoot, rel)));
const findings = [];

for (const file of files) {
  if (file.endsWith(path.join("api", "generated.ts"))) continue;
  const lines = fs.readFileSync(file, "utf8").split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trimStart().startsWith("//")) continue;
    for (const rule of RULES) {
      if (rule.re.test(line)) {
        findings.push(`${path.relative(webRoot, file)}:${i + 1}: forbidden ${rule.name}`);
      }
    }
  }
}

if (findings.length > 0) {
  console.error("web lint failed:\n" + findings.join("\n"));
  process.exit(1);
}
console.log(`web lint OK (${files.length} files scanned)`);
