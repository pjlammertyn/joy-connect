// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { decodeHL7Escapes, isLikelyHL7, lookupHL7FieldName, parseHL7Message } from "./hl7-parser.js";

test("parseHL7Message parses MSH delimiters, escapes, repetitions, and multi-occurrence canonical paths", () => {
  const sample = [
    "MSH|^~\\&|HIS_APP|MAIN_FAC|JC|LAB|20261213090000||ADT^A01^ADT_A01|MSG001|P|2.5.1",
    "PID|1||MRN100^^^HOSP~MRN200^^^NAT||Doe^Jane^Q||19850505|F|||Main St\\F\\Suite 2\\S\\Floor 3",
    "OBX|1|NM|8480-6^Systolic||120|mmHg",
    "OBX|2|TX|NOTE||First line\\.br\\Second line\\E\\backslash",
  ].join("\r");

  assert.equal(isLikelyHL7(sample), true);
  assert.equal(isLikelyHL7('{"resourceType":"Patient"}'), false);

  const msg = parseHL7Message(sample);
  assert.equal(msg.segments.length, 4);

  const msh = msg.segments[0]!;
  assert.equal(msh.fields[0]?.path, "MSH.1");
  assert.equal(msh.fields[0]?.value, "|");
  assert.equal(msh.fields[1]?.path, "MSH.2");
  assert.equal(msh.fields[1]?.value, "^~\\&");
  assert.equal(msh.fields[8]?.path, "MSH.9");
  assert.equal(msh.fields[8]?.name, "Message Type");

  const pid = msg.segments[1]!;
  const pid3 = pid.fields.find((f) => f.index === 3)!;
  assert.equal(pid3.name, "Patient Identifier List");
  assert.equal(pid3.repetitions.length, 2);
  assert.equal(pid3.repetitions[0]?.path, "PID.3[1]");
  assert.equal(pid3.repetitions[1]?.components[0]?.path, "PID.3[2].1");
  assert.equal(pid3.repetitions[1]?.components[0]?.value, "MRN200");

  const pid11 = pid.fields.find((f) => f.index === 11)!;
  assert.equal(pid11.value, "Main St|Suite 2^Floor 3");

  const obx2 = msg.segments[3]!;
  const obx5 = obx2.fields.find((f) => f.index === 5)!;
  assert.equal(obx5.path, "OBX[2].5");
  assert.equal(obx5.value, "First line\nSecond line\\backslash");
  assert.equal(lookupHL7FieldName("PID", 5), "Patient Name");
});

test("parseHL7Message handles custom delimiters and hex escapes", () => {
  const custom = "MSH#*!%@#APP#FAC";
  const parsed = parseHL7Message(custom);
  assert.equal(parsed.delimiters.field, "#");
  assert.equal(parsed.delimiters.component, "*");
  assert.equal(parsed.delimiters.escape, "%");
  assert.equal(parsed.delimiters.subcomponent, "@");
  assert.equal(decodeHL7Escapes("A%F%B%X4142%", parsed.delimiters), "A#BAB");
});
