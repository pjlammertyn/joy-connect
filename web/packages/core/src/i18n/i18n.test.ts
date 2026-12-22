// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { I18nService, findMissingKeys, formatMessage, toPseudoLocale } from "./i18n.js";

test("all en and nl catalog keys match with zero missing translations", () => {
  assert.deepEqual(findMissingKeys(), []);
});

test("i18n formats plurals, parameters, locale switching, and pseudo-locale", () => {
  assert.equal(formatMessage("{count, plural, one {# flow} other {# flows}}", { count: 1 }), "1 flow");
  assert.equal(formatMessage("{count, plural, one {# flow} other {# flows}}", { count: 4 }), "4 flows");

  const svc = new I18nService();
  assert.equal(svc.t("greeting.node", { node: "prod-1" }), "Server node: prod-1");

  svc.setLocale("nl");
  assert.equal(svc.t("flows.count", { count: 2 }), "2 stromen");

  svc.setLocale("pseudo");
  const pseudo = svc.t("auth.login");
  assert.ok(pseudo.startsWith("[!! ") && pseudo.length > "Sign in".length);
  assert.equal(toPseudoLocale("abc"), "[!! àbc !!]");
});
