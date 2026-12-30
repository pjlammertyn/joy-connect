// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "vitest";
import type { LibraryVersionRecord } from "../../../packages/core/src/index.js";
import {
  buildSimulateHarness,
  extractExportedFunctions,
  extractJSExportedFunctions,
  extractLuaExportedFunctions,
  groupLibraries,
  normalizeLibraryLanguage,
  starterLibraryCode,
  starterLibraryTests,
  suggestNextVersion,
  validateLibraryName,
} from "./library-helper.js";

function rec(overrides: Partial<LibraryVersionRecord>): LibraryVersionRecord {
  return {
    id: overrides.id ?? "id1",
    library_id: overrides.library_id ?? overrides.name ?? "acme.helpers",
    name: overrides.name ?? "acme.helpers",
    kind: overrides.kind ?? "module",
    version: overrides.version ?? "1.0.0",
    code: overrides.code ?? "return {}",
    test_code: overrides.test_code ?? "",
    doc: overrides.doc ?? "",
    published: overrides.published ?? false,
    sha256: overrides.sha256 ?? "abc123",
    created_at_ns: overrides.created_at_ns ?? 1,
    created_by: overrides.created_by ?? "dev",
    read_only: overrides.read_only ?? false,
  };
}

test("validateLibraryName enforces namespace syntax and reserves std.*", () => {
  expect(validateLibraryName("")).toBeTruthy();
  expect(validateLibraryName("Bad.Name")).toBeTruthy();
  expect(validateLibraryName("std.hl7util")).toMatch(/reserved/i);
  expect(validateLibraryName("acme.helpers")).toBeNull();
  expect(validateLibraryName("team_a.fmt.v2")).toBeNull();
});

test("groupLibraries separates custom and built-in packs and sorts newest first", () => {
  const { custom, builtIn } = groupLibraries([
    rec({ name: "std.hl7util", version: "1.0.0", published: true, read_only: true, created_at_ns: 1 }),
    rec({ name: "acme.z", version: "1.0.0", published: true, created_at_ns: 10 }),
    rec({ name: "acme.z", version: "1.0.1", published: false, created_at_ns: 20 }),
    rec({ name: "acme.a", version: "0.1.0", published: false, created_at_ns: 5 }),
  ]);

  expect(builtIn.map((g) => g.name)).toEqual(["std.hl7util"]);
  expect(custom.map((g) => g.name)).toEqual(["acme.a", "acme.z"]);
  expect(custom[1]!.latest.version).toBe("1.0.1");
  expect(custom[1]!.hasDraft).toBe(true);
  expect(custom[1]!.hasPublished).toBe(true);
});

test("suggestNextVersion bumps highest patch and avoids collisions", () => {
  expect(suggestNextVersion([])).toBe("1.0.0");
  expect(suggestNextVersion(["1.0.0"])).toBe("1.0.1");
  expect(suggestNextVersion(["1.0.0", "1.2.3", "1.2.1"])).toBe("1.2.4");
  expect(suggestNextVersion(["custom"])).toBe("1.0.0");
});

test("extractLuaExportedFunctions parses both declaration and assignment styles", () => {
  const code = `
local lib = {}
function lib.add(a, b)
  return a + b
end
lib.format_mrn = function(mrn, prefix)
  return (prefix or "") .. mrn
end
local function helper() end
return lib
`;
  const fns = extractLuaExportedFunctions(code);
  expect(fns).toEqual([
    { name: "add", params: ["a", "b"], line: 3 },
    { name: "format_mrn", params: ["mrn", "prefix"], line: 6 },
  ]);

  expect(buildSimulateHarness("acme.math", fns[0])).toBe(
    'local mod = require("acme.math")\nreturn mod.add(1, 1)',
  );
  expect(buildSimulateHarness("acme.math")).toBe(
    'local mod = require("acme.math")\nreturn mod',
  );
});

test("starter templates reference library name and export greet", () => {
  const code = starterLibraryCode("acme.demo");
  const tests = starterLibraryTests("acme.demo");
  expect(extractLuaExportedFunctions(code)[0]?.name).toBe("greet");
  expect(tests).toContain('require("acme.demo")');

  const jsCode = starterLibraryCode("acme.jsdemo", "js");
  const jsTests = starterLibraryTests("acme.jsdemo", "js");
  expect(extractJSExportedFunctions(jsCode)[0]?.name).toBe("greet");
  expect(jsTests).toContain('require("acme.jsdemo")');
});

test("JS helper extracts exports, arrow functions, declarations, and builds JS harness", () => {
  expect(normalizeLibraryLanguage("javascript")).toBe("js");
  expect(normalizeLibraryLanguage("js")).toBe("js");
  expect(normalizeLibraryLanguage("")).toBe("lua");

  const code = `
exports.add = function(a, b) { return a + b; };
module.exports.format = (items, enabled) => String(items);
function helper(name) { return name; }
`;
  const fns = extractExportedFunctions(code, "js");
  expect(fns.map((f) => f.name)).toEqual(["add", "format", "helper"]);
  expect(buildSimulateHarness("acme.jsmath", fns[0], "js")).toBe(
    'const mod = require("acme.jsmath");\nreturn mod.add(1, 1);',
  );
  expect(buildSimulateHarness("acme.jsmath", fns[1], "js")).toBe(
    'const mod = require("acme.jsmath");\nreturn mod.format([], true);',
  );
  expect(buildSimulateHarness("acme.jsmath", undefined, "js")).toBe(
    'const mod = require("acme.jsmath");\nreturn mod;',
  );
});
