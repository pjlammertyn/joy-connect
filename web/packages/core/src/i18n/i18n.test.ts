// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "vitest";
import { I18nService, findMissingKeys, formatMessage, toPseudoLocale } from "./i18n.js";

test("all en and nl catalog keys match with zero missing translations", () => {
  expect(findMissingKeys()).toEqual([]);
});

test("i18n formats plurals, parameters, locale switching, and pseudo-locale", () => {
  expect(formatMessage("{count, plural, one {# flow} other {# flows}}", { count: 1 })).toBe("1 flow");
  expect(formatMessage("{count, plural, one {# flow} other {# flows}}", { count: 4 })).toBe("4 flows");

  const svc = new I18nService();
  expect(svc.t("greeting.node", { node: "prod-1" })).toBe("Server node: prod-1");

  svc.setLocale("nl");
  expect(svc.t("flows.count", { count: 2 })).toBe("2 stromen");

  svc.setLocale("pseudo");
  const pseudo = svc.t("auth.login");
  expect(pseudo.startsWith("[!! ")).toBe(true);
  expect(pseudo.length).toBeGreaterThan("Sign in".length);
  expect(toPseudoLocale("abc")).toBe("[!! àbc !!]");
});
