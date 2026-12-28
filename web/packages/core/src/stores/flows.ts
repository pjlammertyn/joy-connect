// SPDX-License-Identifier: MPL-2.0

import { signal, type Signal } from "@lit-labs/signals";
import type { ApiClient } from "../api/client.js";
import type { CreateFlowRequest, Flow } from "../api/generated.js";

export class FlowsStore {
  readonly items: Signal.State<Flow[]> = signal<Flow[]>([]);
  readonly selected: Signal.State<Flow | null> = signal<Flow | null>(null);
  readonly nextCursor: Signal.State<string> = signal<string>("");
  readonly loading: Signal.State<boolean> = signal<boolean>(false);
  readonly stale: Signal.State<boolean> = signal<boolean>(false);
  readonly error: Signal.State<string> = signal<string>("");

  constructor(
    private readonly api: ApiClient,
    private readonly opts: { deployedOnly?: boolean } = {},
  ) {}

  markStale() {
    this.stale.set(true);
  }

  clear() {
    this.items.set([]);
    this.selected.set(null);
    this.nextCursor.set("");
    this.stale.set(false);
    this.error.set("");
  }

  async list(cursor = "", signalArg?: AbortSignal): Promise<Flow[]> {
    this.loading.set(true);
    this.error.set("");
    try {
      const res = await this.api.listFlows(
        { cursor, limit: 100, deployed: this.opts.deployedOnly ? true : undefined },
        signalArg,
      );
      const list = res.items ?? [];
      this.items.set(cursor ? [...this.items.get(), ...list] : list);
      this.nextCursor.set(res.next_cursor ?? "");
      this.stale.set(false);
      return list;
    } catch (err) {
      this.error.set(err instanceof Error ? err.message : "Failed to load flows");
      throw err;
    } finally {
      this.loading.set(false);
    }
  }

  async loadOne(id: string, signalArg?: AbortSignal): Promise<Flow> {
    this.loading.set(true);
    this.error.set("");
    try {
      const fl = await this.api.getFlow(id, signalArg);
      this.selected.set(fl);
      this.upsertItem(fl);
      return fl;
    } catch (err) {
      this.error.set(err instanceof Error ? err.message : "Failed to load flow");
      throw err;
    } finally {
      this.loading.set(false);
    }
  }

  async create(req: CreateFlowRequest, idempotencyKey?: string): Promise<Flow> {
    const fl = await this.api.createFlow(req, idempotencyKey);
    this.upsertItem(fl);
    return fl;
  }

  async update(id: string, req: CreateFlowRequest, ifMatch?: string): Promise<Flow> {
    const fl = await this.api.updateFlow(id, req, ifMatch);
    this.upsertItem(fl);
    if (this.selected.get()?.id === fl.id) {
      this.selected.set(fl);
    }
    return fl;
  }

  applyEvent(eventType: string, payload: unknown) {
    if (eventType === "resync") {
      this.markStale();
      return;
    }
    if (!payload || typeof payload !== "object") return;
    const obj = payload as { id?: string; flow_id?: string; flow?: Flow };
    const id = obj.id ?? obj.flow_id;
    if (eventType === "flow.deleted" && id) {
      this.items.set(this.items.get().filter((f) => f.id !== id));
      if (this.selected.get()?.id === id) {
        this.selected.set(null);
      }
      return;
    }
    if (eventType === "flow.undeployed" && this.opts.deployedOnly) {
      if (id) {
        this.items.set(this.items.get().filter((f) => f.id !== id));
        if (this.selected.get()?.id === id) {
          this.selected.set(null);
        }
      } else {
        this.markStale();
      }
      return;
    }
    if (eventType === "flow.deployed" && this.opts.deployedOnly) {
      void this.list().catch(() => undefined);
      return;
    }
    if ((eventType === "flow.created" || eventType === "flow.updated") && obj.flow) {
      if (this.opts.deployedOnly && !this.items.get().some((f) => f.id === obj.flow!.id)) {
        return;
      }
      this.upsertItem(obj.flow);
      return;
    }
    this.markStale();
  }

  private upsertItem(fl: Flow) {
    const cur = this.items.get();
    const idx = cur.findIndex((x) => x.id === fl.id);
    if (idx >= 0) {
      const next = [...cur];
      next[idx] = fl;
      this.items.set(next);
    } else {
      this.items.set([...cur, fl]);
    }
  }
}
