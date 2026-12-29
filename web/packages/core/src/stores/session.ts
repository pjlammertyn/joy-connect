// SPDX-License-Identifier: MPL-2.0

import { computed, signal, type Signal } from "@lit-labs/signals";
import type { ApiClient } from "../api/client.js";
import type { LoginRequest, LoginResponse, MeResponse, User } from "../api/generated.js";

export class SessionStore {
  readonly user: Signal.State<User | null> = signal<User | null>(null);
  readonly me: Signal.State<MeResponse | null> = signal<MeResponse | null>(null);
  readonly permissions: Signal.State<string[]> = signal<string[]>([]);
  readonly csrfToken: Signal.State<string> = signal<string>("");
  readonly restricted: Signal.State<boolean> = signal<boolean>(false);
  readonly loading: Signal.State<boolean> = signal<boolean>(false);
  readonly initialized: Signal.State<boolean> = signal<boolean>(false);
  readonly error: Signal.State<string> = signal<string>("");

  readonly isAuthenticated = computed(() => this.me.get() !== null);
  readonly isAdmin = computed(() => this.hasRole("admin"));

  constructor(private readonly api: ApiClient) {}

  can(permission: string): boolean {
    return this.permissions.get().includes(permission);
  }

  hasRole(roleName: string): boolean {
    const bindings = this.me.get()?.bindings ?? [];
    return bindings.some(
      (b) => b.role_name === roleName && (!b.scope_kind || b.scope_kind === "global"),
    );
  }

  async refreshMe(signalArg?: AbortSignal): Promise<MeResponse | null> {
    this.loading.set(true);
    this.error.set("");
    try {
      const me = await this.api.getMe(signalArg);
      this.me.set(me);
      this.user.set(me.user ?? null);
      this.permissions.set(me.permissions ?? []);
      this.restricted.set(me.restricted);
      if (me.csrf_token) {
        this.csrfToken.set(me.csrf_token);
        this.api.setCSRF(me.csrf_token);
      }
      this.initialized.set(true);
      return me;
    } catch (err) {
      this.clear();
      this.initialized.set(true);
      this.error.set(err instanceof Error ? err.message : "Failed to load session");
      return null;
    } finally {
      this.loading.set(false);
    }
  }

  async login(req: LoginRequest): Promise<LoginResponse> {
    this.loading.set(true);
    this.error.set("");
    try {
      const res = await this.api.login(req);
      if (!res.mfa_required) {
        this.user.set(res.user);
        this.permissions.set(res.permissions ?? []);
        this.restricted.set(Boolean(res.restricted));
        if (res.csrf_token) {
          this.csrfToken.set(res.csrf_token);
        }
        await this.refreshMe();
      }
      return res;
    } catch (err) {
      this.error.set(err instanceof Error ? err.message : "Login failed");
      throw err;
    } finally {
      this.loading.set(false);
    }
  }

  async logout(): Promise<void> {
    try {
      await this.api.logout();
    } finally {
      this.clear();
    }
  }

  clear() {
    this.me.set(null);
    this.user.set(null);
    this.permissions.set([]);
    this.csrfToken.set("");
    this.restricted.set(false);
    this.api.setCSRF("");
  }
}
