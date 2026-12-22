// SPDX-License-Identifier: MPL-2.0

import { signal, type Signal } from "@lit-labs/signals";

export type ThemeMode = "system" | "light" | "dark";
export type DensityMode = "comfortable" | "compact";

const THEME_KEY = "jc.theme";
const DENSITY_KEY = "jc.density";

export class ThemeStore {
  readonly theme: Signal.State<ThemeMode> = signal<ThemeMode>("system");
  readonly density: Signal.State<DensityMode> = signal<DensityMode>("comfortable");

  constructor() {
    if (typeof localStorage !== "undefined") {
      const savedTheme = localStorage.getItem(THEME_KEY);
      if (savedTheme === "system" || savedTheme === "light" || savedTheme === "dark") {
        this.theme.set(savedTheme);
      }
      const savedDensity = localStorage.getItem(DENSITY_KEY);
      if (savedDensity === "comfortable" || savedDensity === "compact") {
        this.density.set(savedDensity);
      }
    }
    this.applyToDOM();
  }

  setTheme(mode: ThemeMode) {
    this.theme.set(mode);
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(THEME_KEY, mode);
    }
    this.applyToDOM();
  }

  cycleTheme() {
    const cur = this.theme.get();
    const next: ThemeMode = cur === "system" ? "light" : cur === "light" ? "dark" : "system";
    this.setTheme(next);
  }

  setDensity(d: DensityMode) {
    this.density.set(d);
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(DENSITY_KEY, d);
    }
    this.applyToDOM();
  }

  private applyToDOM() {
    if (typeof document === "undefined" || !document.documentElement) return;
    const root = document.documentElement;
    const mode = this.theme.get();
    if (mode === "system") {
      delete root.dataset.theme;
    } else {
      root.dataset.theme = mode;
    }
    root.dataset.density = this.density.get();
  }
}
