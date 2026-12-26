// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "vitest";
import { decodeHL7Escapes, isLikelyHL7, lookupHL7FieldName, parseHL7Message } from "./hl7-parser.js";

test("parseHL7Message parses MSH delimiters, escapes, repetitions, and multi-occurrence canonical paths", () => {
  const sample = [
    "MSH|^~\\&|HIS_APP|MAIN_FAC|JC|LAB|20261213090000||ADT^A01^ADT_A01|MSG001|P|2.5.1",
    "PID|1||MRN100^^^HOSP~MRN200^^^NAT||Doe^Jane^Q||19850505|F|||Main St\\F\\Suite 2\\S\\Floor 3",
    "OBX|1|NM|8480-6^Systolic||120|mmHg",
    "OBX|2|TX|NOTE||First line\\.br\\Second line\\E\\backslash",
  ].join("\r");

  expect(isLikelyHL7(sample)).toBe(true);
  expect(isLikelyHL7('{"resourceType":"Patient"}')).toBe(false);

  const msg = parseHL7Message(sample);
  expect(msg.segments.length).toBe(4);

  const msh = msg.segments[0]!;
  expect(msh.fields[0]?.path).toBe("MSH.1");
  expect(msh.fields[0]?.value).toBe("|");
  expect(msh.fields[1]?.path).toBe("MSH.2");
  expect(msh.fields[1]?.value).toBe("^~\\&");
  expect(msh.fields[8]?.path).toBe("MSH.9");
  expect(msh.fields[8]?.name).toBe("Message Type");

  const pid = msg.segments[1]!;
  const pid3 = pid.fields.find((f) => f.index === 3)!;
  expect(pid3.name).toBe("Patient Identifier List");
  expect(pid3.repetitions.length).toBe(2);
  expect(pid3.repetitions[0]?.path).toBe("PID.3[1]");
  expect(pid3.repetitions[1]?.components[0]?.path).toBe("PID.3[2].1");
  expect(pid3.repetitions[1]?.components[0]?.value).toBe("MRN200");

  const pid11 = pid.fields.find((f) => f.index === 11)!;
  expect(pid11.value).toBe("Main St|Suite 2^Floor 3");

  const obx2 = msg.segments[3]!;
  const obx5 = obx2.fields.find((f) => f.index === 5)!;
  expect(obx5.path).toBe("OBX[2].5");
  expect(obx5.value).toBe("First line\nSecond line\\backslash");
  expect(lookupHL7FieldName("PID", 5)).toBe("Patient Name");
});

test("parseHL7Message handles custom delimiters and hex escapes", () => {
  const custom = "MSH#*!%@#APP#FAC";
  const parsed = parseHL7Message(custom);
  expect(parsed.delimiters.field).toBe("#");
  expect(parsed.delimiters.component).toBe("*");
  expect(parsed.delimiters.escape).toBe("%");
  expect(parsed.delimiters.subcomponent).toBe("@");
  expect(decodeHL7Escapes("A%F%B%X4142%", parsed.delimiters)).toBe("A#BAB");
});
