// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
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
  assert.deepEqual(res.errors, []);
  assert.ok(res.code.includes("function transform(msg, ctx)"));
  assert.ok(res.code.includes('msg:set("OUT.1", msg:get("PID.3.1") or "UNK")'));
  assert.ok(res.code.includes('msg:set("MSH.4.1", "FAC\\"1\\nline2")'));
  assert.ok(res.code.includes('ctx.metadata:set("patient_id"'));
  assert.ok(res.code.includes('lookup.get("gender_map"'));
  assert.ok(res.code.includes('msg:delete("NTE")'));

  const badMeta = compileTransformRulesToLua([{ kind: "metadata", srcPath: "PID.3.1", key: "undeclared" }], ["patient_id"]);
  assert.equal(badMeta.errors.length, 1);
  assert.match(badMeta.errors[0]!, /undeclared metadata column/);
});

test("compileFilterRulesToLua supports all/any combinators and operators", () => {
  const f1 = compileFilterRulesToLua(
    [
      { path: "MSH.9.2", op: "in", values: ["A01", "A04", "A08"] },
      { path: "PID.3.1", op: "exists", values: [] },
    ],
    "all",
  );
  assert.deepEqual(f1.errors, []);
  assert.ok(f1.code.includes('msg:get("MSH.9.2") or "") == "A01"'));
  assert.ok(f1.code.includes('and msg:exists("PID.3.1")'));

  const f2 = compileFilterRulesToLua(
    [
      { path: "PV1.2", op: "eq", values: ["I"] },
      { path: "PV1.2", op: "matches", values: ["^(E|O)$"] },
    ],
    "any",
  );
  assert.deepEqual(f2.errors, []);
  assert.ok(f2.code.includes("\n    or "));
  assert.equal(quoteLuaString('a\\b"c'), '"a\\\\b\\"c"');
});
