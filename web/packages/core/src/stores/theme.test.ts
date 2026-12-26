// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import { ThemeStore } from "./theme.js";

describe("ThemeStore", () => {
  it("defaults to system theme and comfortable density", () => {
    const store = new ThemeStore();
    expect(store.theme.get()).toBe("system");
    expect(store.density.get()).toBe("comfortable");
    expect(document.documentElement.dataset.theme).toBeUndefined();
    expect(document.documentElement.dataset.density).toBe("comfortable");
  });

  it("sets theme, cycles theme, sets density, and persists to localStorage", () => {
    const store = new ThemeStore();

    store.setTheme("dark");
    expect(store.theme.get()).toBe("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(localStorage.getItem("jc.theme")).toBe("dark");

    store.setTheme("light");
    expect(store.theme.get()).toBe("light");
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(localStorage.getItem("jc.theme")).toBe("light");

    // cycle: light -> dark -> system -> light
    store.cycleTheme();
    expect(store.theme.get()).toBe("dark");
    store.cycleTheme();
    expect(store.theme.get()).toBe("system");
    expect(document.documentElement.dataset.theme).toBeUndefined();
    store.cycleTheme();
    expect(store.theme.get()).toBe("light");

    store.setDensity("compact");
    expect(store.density.get()).toBe("compact");
    expect(document.documentElement.dataset.density).toBe("compact");
    expect(localStorage.getItem("jc.density")).toBe("compact");
  });

  it("restores saved valid theme and density values from localStorage", () => {
    localStorage.setItem("jc.theme", "dark");
    localStorage.setItem("jc.density", "compact");

    const restored = new ThemeStore();
    expect(restored.theme.get()).toBe("dark");
    expect(restored.density.get()).toBe("compact");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(document.documentElement.dataset.density).toBe("compact");
  });

  it("ignores invalid localStorage values", () => {
    localStorage.setItem("jc.theme", "neon");
    localStorage.setItem("jc.density", "huge");

    const store = new ThemeStore();
    expect(store.theme.get()).toBe("system");
    expect(store.density.get()).toBe("comfortable");
  });
});
