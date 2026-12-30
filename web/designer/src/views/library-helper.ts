// SPDX-License-Identifier: MPL-2.0

import type { LibraryVersionRecord } from "../../../packages/core/src/index.js";

export type LibraryLanguage = "lua" | "js";

export function normalizeLibraryLanguage(lang?: string): LibraryLanguage {
  const norm = (lang ?? "").trim().toLowerCase();
  if (norm === "js" || norm === "javascript") return "js";
  return "lua";
}

export interface LibraryGroup {
  name: string;
  readOnly: boolean;
  versions: LibraryVersionRecord[];
  latest: LibraryVersionRecord;
  hasDraft: boolean;
  hasPublished: boolean;
}

export interface LuaExportedFunction {
  name: string;
  params: string[];
  line: number;
}

const VALID_LIB_NAME_RE = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$/;
const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$/;

function compareSemverDesc(a: string, b: string): number {
  const ma = SEMVER_RE.exec(a.trim());
  const mb = SEMVER_RE.exec(b.trim());
  if (ma && mb) {
    for (let i = 1; i <= 3; i++) {
      const diff = Number(mb[i]) - Number(ma[i]);
      if (diff !== 0) return diff;
    }
  }
  return b.localeCompare(a);
}

/**
 * Validates a Lua library namespace (matches backend `library.ValidateName`).
 * Returns an error message string if invalid, or `null` when valid.
 */
export function validateLibraryName(name: string): string | null {
  const trimmed = name.trim();
  if (!trimmed) {
    return "Library name is required.";
  }
  if (trimmed.startsWith("std.")) {
    return "Names starting with 'std.' are reserved for built-in read-only packs.";
  }
  if (!VALID_LIB_NAME_RE.test(trimmed)) {
    return "Use lowercase dot-separated identifiers (e.g. acme.helpers).";
  }
  return null;
}

/**
 * Groups flat LibraryVersionRecord rows by name, separating custom libraries
 * from read-only built-in `std.*` packs. Versions within each group are sorted
 * newest-first (by created_at_ns descending, then semver descending).
 */
export function groupLibraries(records: readonly LibraryVersionRecord[]): {
  custom: LibraryGroup[];
  builtIn: LibraryGroup[];
} {
  const byName = new Map<string, LibraryVersionRecord[]>();
  for (const rec of records) {
    const bucket = byName.get(rec.name);
    if (bucket) {
      bucket.push(rec);
    } else {
      byName.set(rec.name, [rec]);
    }
  }

  const custom: LibraryGroup[] = [];
  const builtIn: LibraryGroup[] = [];

  for (const [name, list] of byName.entries()) {
    const versions = [...list].sort((a, b) => {
      if (b.created_at_ns !== a.created_at_ns) {
        return b.created_at_ns - a.created_at_ns;
      }
      return compareSemverDesc(a.version, b.version);
    });
    const latest = versions[0]!;
    const readOnly = Boolean(latest.read_only) || name.startsWith("std.");
    const group: LibraryGroup = {
      name,
      readOnly,
      versions,
      latest,
      hasDraft: versions.some((v) => !v.published && !v.read_only),
      hasPublished: versions.some((v) => v.published),
    };
    if (readOnly) {
      builtIn.push(group);
    } else {
      custom.push(group);
    }
  }

  custom.sort((a, b) => a.name.localeCompare(b.name));
  builtIn.sort((a, b) => a.name.localeCompare(b.name));
  return { custom, builtIn };
}

/**
 * Suggests the next patch semver string (e.g. `1.0.0` -> `1.0.1`), ensuring it
 * does not collide with any existing version string.
 */
export function suggestNextVersion(existingVersions: readonly string[]): string {
  const existing = new Set(existingVersions.map((v) => v.trim()));
  let best: [number, number, number] | null = null;
  for (const raw of existingVersions) {
    const m = SEMVER_RE.exec(raw.trim());
    if (!m) continue;
    const tuple: [number, number, number] = [Number(m[1]), Number(m[2]), Number(m[3])];
    if (
      !best ||
      tuple[0] > best[0] ||
      (tuple[0] === best[0] && tuple[1] > best[1]) ||
      (tuple[0] === best[0] && tuple[1] === best[1] && tuple[2] > best[2])
    ) {
      best = tuple;
    }
  }
  if (!best) {
    return existing.has("1.0.0") ? "1.0.1" : "1.0.0";
  }
  let patch = best[2] + 1;
  while (existing.has(`${best[0]}.${best[1]}.${patch}`)) {
    patch++;
  }
  return `${best[0]}.${best[1]}.${patch}`;
}

/**
 * Extracts exported Lua functions (`function M.foo(a, b)` or `M.foo = function(a, b)`)
 * using the module's returned table name (or defaulting to `M`).
 */
export function extractLuaExportedFunctions(code: string): LuaExportedFunction[] {
  const lines = code.split(/\r?\n/);
  let moduleIdent = "M";
  for (let i = lines.length - 1; i >= 0; i--) {
    const retMatch = /^\s*return\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:--.*)?$/.exec(lines[i]!);
    if (retMatch) {
      moduleIdent = retMatch[1]!;
      break;
    }
  }

  const escaped = moduleIdent.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const fnDeclRe = new RegExp(`^\\s*function\\s+${escaped}\\.([A-Za-z_][A-Za-z0-9_]*)\\s*\\(([^)]*)\\)`);
  const fnAssignRe = new RegExp(`^\\s*${escaped}\\.([A-Za-z_][A-Za-z0-9_]*)\\s*=\\s*function\\s*\\(([^)]*)\\)`);

  const seen = new Set<string>();
  const out: LuaExportedFunction[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const m = fnDeclRe.exec(line) ?? fnAssignRe.exec(line);
    if (!m) continue;
    const fnName = m[1]!;
    if (seen.has(fnName)) continue;
    seen.add(fnName);
    const params = m[2]!
      .split(",")
      .map((p) => p.trim())
      .filter((p) => p.length > 0 && p !== "...");
    out.push({ name: fnName, params, line: i + 1 });
  }
  return out;
}

/**
 * Extracts exported JavaScript functions (`exports.foo = function(a, b)`,
 * `module.exports.foo = (a, b) =>`, or top-level `function foo(a, b)`).
 */
export function extractJSExportedFunctions(code: string): LuaExportedFunction[] {
  const lines = code.split(/\r?\n/);
  const reExportsFn = /^\s*(?:module\.)?exports\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?function\s*\(([^)]*)\)/;
  const reExportsArrow = /^\s*(?:module\.)?exports\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?\(([^)]*)\)\s*=>/;
  const reFnDecl = /^\s*(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)/;

  const seen = new Set<string>();
  const out: LuaExportedFunction[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const m = reExportsFn.exec(line) ?? reExportsArrow.exec(line) ?? reFnDecl.exec(line);
    if (!m) continue;
    const fnName = m[1]!;
    if (seen.has(fnName)) continue;
    seen.add(fnName);
    const params = m[2]!
      .split(",")
      .map((p) => p.trim().replace(/^\.\.\./, ""))
      .filter((p) => p.length > 0);
    out.push({ name: fnName, params, line: i + 1 });
  }
  return out;
}

export function extractExportedFunctions(
  code: string,
  language: LibraryLanguage = "lua",
): LuaExportedFunction[] {
  return language === "js" ? extractJSExportedFunctions(code) : extractLuaExportedFunctions(code);
}

function sampleArgForParam(param: string, language: LibraryLanguage = "lua"): string {
  const lower = param.toLowerCase();
  if (lower.includes("num") || lower === "a" || lower === "b" || lower === "n" || lower === "x" || lower === "y" || lower.includes("count") || lower.includes("id")) {
    return "1";
  }
  if (lower.startsWith("is_") || lower.startsWith("has_") || lower.includes("flag") || lower.includes("enabled")) {
    return "true";
  }
  if (lower.includes("list") || lower.includes("items") || lower.includes("tbl") || lower.includes("table") || lower.includes("opts") || lower.includes("cfg")) {
    return language === "js" && (lower.includes("list") || lower.includes("items")) ? "[]" : "{}";
  }
  return `'${param}'`;
}

/**
 * Generates a runnable Lua or JavaScript harness snippet for simulating/debugging a library function.
 */
export function buildSimulateHarness(
  libName: string,
  fn?: LuaExportedFunction,
  language: LibraryLanguage = "lua",
): string {
  const alias = "mod";
  if (language === "js") {
    if (!fn) {
      return `const ${alias} = require("${libName}");\nreturn ${alias};`;
    }
    const args = fn.params.map((p) => sampleArgForParam(p, "js")).join(", ");
    return `const ${alias} = require("${libName}");\nreturn ${alias}.${fn.name}(${args});`;
  }
  if (!fn) {
    return `local ${alias} = require("${libName}")\nreturn ${alias}`;
  }
  const args = fn.params.map((p) => sampleArgForParam(p, "lua")).join(", ");
  return `local ${alias} = require("${libName}")\nreturn ${alias}.${fn.name}(${args})`;
}

export function starterLibraryCode(name: string, language: LibraryLanguage = "lua"): string {
  if (language === "js") {
    return [
      `// Library: ${name}`,
      `exports.greet = function (name) {`,
      `  const target = name || "world";`,
      `  return "hello, " + String(target);`,
      `};`,
    ].join("\n");
  }
  return [
    `-- Library: ${name}`,
    `local M = {}`,
    ``,
    `function M.greet(name)`,
    `  local target = name or "world"`,
    `  return "hello, " .. tostring(target)`,
    `end`,
    ``,
    `return M`,
  ].join("\n");
}

export function starterLibraryTests(name: string, language: LibraryLanguage = "lua"): string {
  if (language === "js") {
    return [
      `const mod = require("${name}");`,
      `assert(mod.greet("joy") === "hello, joy", "unexpected greeting");`,
    ].join("\n");
  }
  return [
    `local mod = require("${name}")`,
    `assert(mod.greet("joy") == "hello, joy", "unexpected greeting")`,
  ].join("\n");
}
