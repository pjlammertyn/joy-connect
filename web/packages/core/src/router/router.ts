// SPDX-License-Identifier: MPL-2.0

import { signal, type Signal } from "@lit-labs/signals";

export interface RouteDef {
  id: string;
  path: string;
  title: string;
  guard?: (to: RouteMatch) => boolean | string;
  load?: () => Promise<unknown>;
}

export interface RouteMatch {
  route: RouteDef;
  pathname: string;
  search: string;
  hash: string;
  params: Record<string, string>;
}

export interface HistoryAdapter {
  getURL(): string;
  pushState(url: string): void;
  replaceState(url: string): void;
  listenPopState(fn: () => void): () => void;
}

export class Router {
  readonly current: Signal.State<RouteMatch | null> = signal<RouteMatch | null>(null);
  private readonly routes: RouteDef[];
  private readonly adapter: HistoryAdapter;
  private readonly beforeLeaveHooks = new Set<() => boolean | Promise<boolean>>();
  private unlisten: (() => void) | null = null;

  constructor(routes: RouteDef[], adapter?: HistoryAdapter) {
    this.routes = routes;
    this.adapter = adapter ?? createBrowserHistoryAdapter();
  }

  start(): Promise<RouteMatch | null> {
    this.unlisten = this.adapter.listenPopState(() => {
      void this.resolveURL(this.adapter.getURL(), "pop");
    });
    return this.resolveURL(this.adapter.getURL(), "replace");
  }

  stop() {
    this.unlisten?.();
    this.unlisten = null;
  }

  addBeforeLeave(hook: () => boolean | Promise<boolean>): () => void {
    this.beforeLeaveHooks.add(hook);
    return () => {
      this.beforeLeaveHooks.delete(hook);
    };
  }

  async navigate(url: string, replace = false): Promise<RouteMatch | null> {
    for (const hook of this.beforeLeaveHooks) {
      const ok = await hook();
      if (!ok) return this.current.get();
    }
    return this.resolveURL(url, replace ? "replace" : "push");
  }

  private async resolveURL(rawURL: string, mode: "push" | "replace" | "pop"): Promise<RouteMatch | null> {
    const parsed = parsePath(rawURL);
    const matched = this.matchRoute(parsed.pathname, parsed.search, parsed.hash);
    if (!matched) {
      this.current.set(null);
      return null;
    }

    if (matched.route.guard) {
      const verdict = matched.route.guard(matched);
      if (verdict === false) return this.current.get();
      if (typeof verdict === "string" && verdict !== matched.pathname) {
        return this.resolveURL(verdict, "replace");
      }
    }

    if (matched.route.load) {
      await matched.route.load();
    }

    if (mode === "push") {
      this.adapter.pushState(rawURL);
    } else if (mode === "replace") {
      this.adapter.replaceState(rawURL);
    }
    this.current.set(matched);
    return matched;
  }

  matchRoute(pathname: string, search = "", hash = ""): RouteMatch | null {
    for (const route of this.routes) {
      const params = matchPattern(route.path, pathname);
      if (params !== null) {
        return { route, pathname, search, hash, params };
      }
    }
    return null;
  }
}

export function matchPattern(pattern: string, pathname: string): Record<string, string> | null {
  if (pattern === "*") return {};
  const pSegs = trimSlashes(pattern).split("/").filter(Boolean);
  const uSegs = trimSlashes(pathname).split("/").filter(Boolean);
  if (pSegs.length !== uSegs.length) return null;

  const params: Record<string, string> = {};
  for (let i = 0; i < pSegs.length; i++) {
    const p = pSegs[i];
    const u = decodeURIComponent(uSegs[i]);
    if (p.startsWith(":")) {
      params[p.slice(1)] = u;
    } else if (p.startsWith("{") && p.endsWith("}")) {
      params[p.slice(1, -1)] = u;
    } else if (p !== u) {
      return null;
    }
  }
  return params;
}

function trimSlashes(s: string): string {
  return s.replace(/^\/+|\/+$/g, "");
}

function parsePath(raw: string): { pathname: string; search: string; hash: string } {
  const u = new URL(raw, "https://joy-connect.local");
  return { pathname: u.pathname, search: u.search, hash: u.hash };
}

function createBrowserHistoryAdapter(): HistoryAdapter {
  return {
    getURL() {
      return `${window.location.pathname}${window.location.search}${window.location.hash}`;
    },
    pushState(url: string) {
      window.history.pushState(null, "", url);
    },
    replaceState(url: string) {
      window.history.replaceState(null, "", url);
    },
    listenPopState(fn: () => void) {
      window.addEventListener("popstate", fn);
      return () => window.removeEventListener("popstate", fn);
    },
  };
}
