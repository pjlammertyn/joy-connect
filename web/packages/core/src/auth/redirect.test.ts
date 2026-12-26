// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "vitest";
import { sanitizeReturnURL } from "./redirect.js";

test("sanitizeReturnURL allows safe internal paths and blocks open redirects", () => {
  expect(sanitizeReturnURL("/flows/fl_1?view=outline#n=1")).toBe("/flows/fl_1?view=outline#n=1");
  expect(sanitizeReturnURL("  /audit  ")).toBe("/audit");
  expect(sanitizeReturnURL(null, "/flows")).toBe("/flows");
  expect(sanitizeReturnURL("", "/flows")).toBe("/flows");
  expect(sanitizeReturnURL("//evil.example/phish", "/flows")).toBe("/flows");
  expect(sanitizeReturnURL("/\\evil.example", "/flows")).toBe("/flows");
  expect(sanitizeReturnURL("https://evil.example/login", "/flows")).toBe("/flows");
  expect(sanitizeReturnURL("javascript:alert(1)", "/flows")).toBe("/flows");
  expect(sanitizeReturnURL("/flows\r\nSet-Cookie: a=b", "/flows")).toBe("/flows");
  expect(sanitizeReturnURL("/login?return=/flows", "/flows")).toBe("/flows");
});
