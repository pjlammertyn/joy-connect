// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "vitest";
import { compileFilterRulesToLua, compileTransformRulesToLua, quoteLuaString } from "./rule-compiler.js";

test("compileTransformRulesToLua compiles all rule kinds safely and checks declared metadata columns", () => {
  const res = compileTransformRulesToLua(
    [
      { kind: "map", srcPath: "PID.3.1", dstPath: "OUT.1", defaultValue: "UNK" },
      { kind: "constant", dstPath: "MSH.4.1", value: 'FAC"1\nline2' },
      { kind: "copy_to_map", srcPath: "PID.5.1", key: "family" },
      { kind: "metadata", srcPath: "PID.3.1", key: "patient_id" },
      { kind: "lookup", srcPath: "PID.8", dstPath: "PID.8", table: "gender_map", defaultValue: "U" },
      { kind: "replace", dstPath: "PID.5.1", pattern: "[^A-Z]", replacement: "" },
      { kind: "case_trim", dstPath: "PID.5.1", caseOp: "upper" },
      { kind: "date_reformat", dstPath: "PID.7", toLayout: "2006-01-02" },
      { kind: "delete", dstPath: "NTE" },
    ],
    ["patient_id", "ward"],
  );
  expect(res.errors).toEqual([]);
  expect(res.code).toContain("function transform(msg, ctx)");
  expect(res.code).toContain('msg:set("OUT.1", msg:get("PID.3.1") or "UNK")');
  expect(res.code).toContain('msg:set("MSH.4.1", "FAC\\"1\\nline2")');
  expect(res.code).toContain('ctx.metadata:set("patient_id"');
  expect(res.code).toContain('lookup.get("gender_map"');
  expect(res.code).toContain('msg:delete("NTE")');

  const badMeta = compileTransformRulesToLua([{ kind: "metadata", srcPath: "PID.3.1", key: "undeclared" }], ["patient_id"]);
  expect(badMeta.errors.length).toBe(1);
  expect(badMeta.errors[0]!).toMatch(/undeclared metadata column/);
});

test("compileFilterRulesToLua supports all/any combinators and operators", () => {
  const f1 = compileFilterRulesToLua(
    [
      { path: "MSH.9.2", op: "in", values: ["A01", "A04", "A08"] },
      { path: "PID.3.1", op: "exists", values: [] },
    ],
    "all",
  );
  expect(f1.errors).toEqual([]);
  expect(f1.code).toContain('msg:get("MSH.9.2") or "") == "A01"');
  expect(f1.code).toContain('and msg:exists("PID.3.1")');

  const f2 = compileFilterRulesToLua(
    [
      { path: "PV1.2", op: "eq", values: ["I"] },
      { path: "PV1.2", op: "matches", values: ["^(E|O)$"] },
    ],
    "any",
  );
  expect(f2.errors).toEqual([]);
  expect(f2.code).toContain("\n    or ");
  expect(quoteLuaString('a\\b"c')).toBe('"a\\\\b\\"c"');
});
