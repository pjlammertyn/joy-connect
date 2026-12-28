// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import {
  LUA_REFERENCE_SNIPPETS,
  LUA_SNIPPET_CATEGORIES,
  filterLuaSnippets,
  variablesForContext,
} from "./lua-reference-snippets.js";

describe("lua-reference-snippets", () => {
  it("exposes non-empty categorized snippets using real Joy Connect APIs", () => {
    expect(LUA_REFERENCE_SNIPPETS.length).toBeGreaterThan(40);
    for (const cat of LUA_SNIPPET_CATEGORIES) {
      expect(filterLuaSnippets(cat, "").length).toBeGreaterThan(0);
    }
    const ids = new Set(LUA_REFERENCE_SNIPPETS.map((s) => s.id));
    expect(ids.size).toBe(LUA_REFERENCE_SNIPPETS.length);
  });

  it("filters by category and search query case-insensitively", () => {
    const dbOnly = filterLuaSnippets("Database", "");
    expect(dbOnly.length).toBeGreaterThanOrEqual(3);
    expect(dbOnly.every((s) => s.category === "Database")).toBe(true);

    const xmlMatches = filterLuaSnippets("All", "hl7_to_xml");
    expect(xmlMatches.some((s) => s.id === "conv-hl7-xml")).toBe(true);

    expect(filterLuaSnippets("Database", "hl7_to_xml")).toEqual([]);
  });

  it("returns context-appropriate available variables", () => {
    const srcVars = variablesForContext("script_source").map((v) => v.label);
    expect(srcVars).toContain("ctx.emit()");
    expect(srcVars).toContain("ctx.cursor");
    expect(srcVars).not.toContain("msg");

    const xformVars = variablesForContext("transformer").map((v) => v.label);
    expect(xformVars).toContain("msg");
    expect(xformVars).toContain("msg:to_string()");
    expect(xformVars).not.toContain("ctx.emit()");

    const respVars = variablesForContext("response_transformer").map((v) => v.label);
    expect(respVars).toContain("resp.status");
    expect(respVars).toContain("resp.text");

    const preVars = variablesForContext("preprocess").map((v) => v.label);
    expect(preVars).toContain("raw");

    const libVars = variablesForContext("library");
    expect(libVars).toEqual([]);
  });
});
