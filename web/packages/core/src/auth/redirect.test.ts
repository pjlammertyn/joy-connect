// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { sanitizeReturnURL } from "./redirect.js";

test("sanitizeReturnURL allows safe internal paths and blocks open redirects", () => {
  assert.equal(sanitizeReturnURL("/flows/fl_1?view=outline#n=1"), "/flows/fl_1?view=outline#n=1");
  assert.equal(sanitizeReturnURL("  /audit  "), "/audit");
  assert.equal(sanitizeReturnURL(null, "/flows"), "/flows");
  assert.equal(sanitizeReturnURL("", "/flows"), "/flows");
  assert.equal(sanitizeReturnURL("//evil.example/phish", "/flows"), "/flows");
  assert.equal(sanitizeReturnURL("/\\evil.example", "/flows"), "/flows");
  assert.equal(sanitizeReturnURL("https://evil.example/login", "/flows"), "/flows");
  assert.equal(sanitizeReturnURL("javascript:alert(1)", "/flows"), "/flows");
  assert.equal(sanitizeReturnURL("/flows\r\nSet-Cookie: a=b", "/flows"), "/flows");
  assert.equal(sanitizeReturnURL("/login?return=/flows", "/flows"), "/flows");
});
