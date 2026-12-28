// SPDX-License-Identifier: MPL-2.0

import { signal, type Signal } from "@lit-labs/signals";

export type StreamConnectionState = "disconnected" | "connecting" | "connected" | "reconnecting";

export interface SSEMessageEvent {
  type: string;
  lastEventId?: string;
  data: string;
}

export interface EventSourceLike {
  onopen: (() => void) | null;
  onerror: (() => void) | null;
  addEventListener(type: string, listener: (evt: SSEMessageEvent) => void): void;
  close(): void;
}

export interface EventStreamOptions {
  url?: string;
  eventSourceFactory?: (url: string) => EventSourceLike;
  baseDelayMs?: number;
  maxDelayMs?: number;
}

const DEFAULT_EVENTS = [
  "heartbeat",
  "resync",
  "flow.created",
  "flow.updated",
  "flow.deleted",
  "flow.deployed",
  "flow.undeployed",
  "flow.started",
  "flow.stopped",
  "flow.paused",
  "flow.rolled_back",
  "flow.status",
  "message.processed",
  "alert.fired",
  "debug.paused",
  "debug.resumed",
  "debug.completed",
  "debug.error",
  "debug.stopped",
];

export type StreamListener = (payload: unknown, rawEvent: SSEMessageEvent) => void;

export class EventStream {
  readonly state: Signal.State<StreamConnectionState> = signal<StreamConnectionState>("disconnected");
  readonly lastEventId: Signal.State<string | null> = signal<string | null>(null);

  private readonly url: string;
  private readonly factory?: (url: string) => EventSourceLike;
  private readonly baseDelayMs: number;
  private readonly maxDelayMs: number;
  private readonly listeners = new Map<string, Set<StreamListener>>();
  private readonly attachedEvents = new Set<string>();
  private source: EventSourceLike | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private attempt = 0;
  private stopped = true;

  constructor(opts: EventStreamOptions = {}) {
    this.url = opts.url ?? "/api/v1/events";
    this.factory = opts.eventSourceFactory;
    this.baseDelayMs = opts.baseDelayMs ?? 1000;
    this.maxDelayMs = opts.maxDelayMs ?? 15000;
  }

  subscribe(eventType: string, fn: StreamListener): () => void {
    let set = this.listeners.get(eventType);
    if (!set) {
      set = new Set();
      this.listeners.set(eventType, set);
    }
    set.add(fn);
    if (this.source && eventType !== "*" && !this.attachedEvents.has(eventType)) {
      this.attachedEvents.add(eventType);
      this.source.addEventListener(eventType, (raw) => this.dispatchEvent(eventType, raw));
    }
    return () => {
      set?.delete(fn);
    };
  }

  connect() {
    this.stopped = false;
    this.openSocket();
  }

  disconnect() {
    this.stopped = true;
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.source) {
      this.source.close();
      this.source = null;
    }
    this.attempt = 0;
    this.state.set("disconnected");
  }

  private openSocket() {
    if (this.stopped) return;
    if (this.source) {
      this.source.close();
      this.source = null;
    }

    this.state.set(this.attempt === 0 ? "connecting" : "reconnecting");
    const lastID = this.lastEventId.get();
    const targetUrl = lastID
      ? `${this.url}${this.url.includes("?") ? "&" : "?"}last_event_id=${encodeURIComponent(lastID)}`
      : this.url;

    const es = this.createSource(targetUrl);
    this.source = es;

    es.onopen = () => {
      this.attempt = 0;
      this.state.set("connected");
    };

    es.onerror = () => {
      es.close();
      if (this.source === es) {
        this.source = null;
      }
      if (this.stopped) return;
      this.scheduleReconnect();
    };

    this.attachedEvents.clear();
    const eventNames = new Set([...DEFAULT_EVENTS, ...this.listeners.keys()]);
    for (const evtName of eventNames) {
      if (evtName === "*") continue;
      this.attachedEvents.add(evtName);
      es.addEventListener(evtName, (raw) => this.dispatchEvent(evtName, raw));
    }
  }

  private dispatchEvent(eventType: string, raw: SSEMessageEvent) {
    if (raw.lastEventId) {
      this.lastEventId.set(raw.lastEventId);
    }
    let parsed: unknown = raw.data;
    if (raw.data) {
      try {
        parsed = JSON.parse(raw.data);
      } catch {
        parsed = raw.data;
      }
    }
    for (const fn of this.listeners.get(eventType) ?? []) {
      fn(parsed, raw);
    }
    for (const fn of this.listeners.get("*") ?? []) {
      fn(parsed, raw);
    }
  }

  private scheduleReconnect() {
    this.attempt++;
    this.state.set("reconnecting");
    const wait = Math.min(this.maxDelayMs, this.baseDelayMs * Math.pow(2, this.attempt - 1));
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.openSocket();
    }, wait);
  }

  private createSource(url: string): EventSourceLike {
    if (this.factory) {
      return this.factory(url);
    }
    if (typeof EventSource === "undefined") {
      throw new Error("EventSource is not available in this environment");
    }
    return new EventSource(url, { withCredentials: true }) as unknown as EventSourceLike;
  }
}
