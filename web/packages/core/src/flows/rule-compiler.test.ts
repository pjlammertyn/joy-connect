// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "vitest";
import {
  compileFilterRulesToJS,
  compileFilterRulesToLua,
  compileTransformRulesToJS,
  compileTransformRulesToLua,
  quoteJSString,
  quoteLuaString,
} from "./rule-compiler.js";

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

test("compileTransformRulesToJS compiles all rule kinds and validates metadata/required fields", () => {
  const res = compileTransformRulesToJS(
    [
      { kind: "map", srcPath: "PID.3.1", dstPath: "OUT.1", defaultValue: "UNK" },
      { kind: "constant", dstPath: "MSH.4.1", value: 'FAC"1\nline2' },
      { kind: "copy_to_map", srcPath: "PID.5.1", key: "family" },
      { kind: "metadata", srcPath: "PID.3.1", key: "patient_id" },
      { kind: "lookup", srcPath: "PID.8", dstPath: "PID.8", table: "gender_map", defaultValue: "U" },
      { kind: "replace", dstPath: "PID.5.1", pattern: "[^A-Z]", replacement: "" },
      { kind: "case_trim", dstPath: "PID.5.1", caseOp: "upper" },
      { kind: "case_trim", dstPath: "PID.5.2", caseOp: "lower" },
      { kind: "case_trim", dstPath: "PID.5.3", caseOp: "trim" },
      { kind: "date_reformat", dstPath: "PID.7", fromLayout: "20060102", toLayout: "2006-01-02" },
      { kind: "date_reformat", dstPath: "MSH.7", toLayout: "2006-01-02" },
      { kind: "delete", dstPath: "NTE" },
    ],
    ["patient_id", "ward"],
  );
  expect(res.errors).toEqual([]);
  expect(res.code).toContain("function transform(msg, ctx) {");
  expect(res.code).toContain('msg.set("OUT.1", msg.get("PID.3.1") || "UNK");');
  expect(res.code).toContain('msg.set("MSH.4.1", "FAC\\"1\\nline2");');
  expect(res.code).toContain('ctx.flow_map.set("family"');
  expect(res.code).toContain('ctx.metadata.set("patient_id"');
  expect(res.code).toContain('lookup.get("gender_map"');
  expect(res.code).toContain('regexp.gsub("[^A-Z]"');
  expect(res.code).toContain(".toUpperCase()");
  expect(res.code).toContain(".toLowerCase()");
  expect(res.code).toContain(".trim()");
  expect(res.code).toContain('time.parse(msg.get("PID.7") || "", "20060102")');
  expect(res.code).toContain('hl7.datetime(msg.get("MSH.7") || "")');
  expect(res.code).toContain('msg.delete("NTE");');

  const badMeta = compileTransformRulesToJS(
    [
      { kind: "metadata", srcPath: "PID.3.1", key: "undeclared" },
      { kind: "map", srcPath: "", dstPath: "" },
      { kind: "lookup", srcPath: "PID.8", dstPath: "PID.8", table: "" },
      { kind: "replace", dstPath: "PID.5.1", pattern: "" },
    ],
    ["patient_id"],
  );
  expect(badMeta.errors.length).toBeGreaterThanOrEqual(4);
  expect(quoteJSString('a\\b"c')).toBe('"a\\\\b\\"c"');
});

test("compileFilterRulesToJS supports all/any combinators and all operators", () => {
  const f1 = compileFilterRulesToJS(
    [
      { path: "MSH.9.2", op: "in", values: ["A01", "A04"] },
      { path: "PID.3.1", op: "exists", values: [] },
      { path: "PID.5.1", op: "empty", values: [] },
      { path: "PID.8", op: "ne", values: ["U"] },
    ],
    "all",
  );
  expect(f1.errors).toEqual([]);
  expect(f1.code).toContain('msg.get("MSH.9.2") || "") === "A01"');
  expect(f1.code).toContain('&& msg.exists("PID.3.1")');
  expect(f1.code).toContain('&& (msg.get("PID.5.1") || "") === ""');
  expect(f1.code).toContain('&& (msg.get("PID.8") || "") !== "U"');

  const f2 = compileFilterRulesToJS(
    [
      { path: "PV1.2", op: "eq", values: ["I"] },
      { path: "PV1.2", op: "matches", values: ["^(E|O)$"] },
    ],
    "any",
  );
  expect(f2.errors).toEqual([]);
  expect(f2.code).toContain("\n    || ");
  expect(f2.code).toContain('regexp.test("^(E|O)$"');

  const badIn = compileFilterRulesToJS([{ path: "PV1.2", op: "in", values: [] }]);
  expect(badIn.errors.length).toBe(1);
});
