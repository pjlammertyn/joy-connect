// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { EventStream, type EventSourceLike, type SSEMessageEvent } from "./events.js";

class FakeEventSource implements EventSourceLike {
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  readonly url: string;
  closed = false;
  private handlers = new Map<string, ((evt: SSEMessageEvent) => void)[]>();

  constructor(url: string) {
    this.url = url;
  }

  addEventListener(type: string, listener: (evt: SSEMessageEvent) => void) {
    const arr = this.handlers.get(type) ?? [];
    arr.push(listener);
    this.handlers.set(type, arr);
  }

  emit(type: string, data: unknown, lastEventId?: string) {
    const raw: SSEMessageEvent = {
      type,
      data: typeof data === "string" ? data : JSON.stringify(data),
      lastEventId,
    };
    for (const fn of this.handlers.get(type) ?? []) {
      fn(raw);
    }
  }

  close() {
    this.closed = true;
  }
}

test("EventStream multiplexes topics, tracks Last-Event-ID, and reconnects with resume cursor", async () => {
  const created: FakeEventSource[] = [];
  const stream = new EventStream({
    url: "/api/v1/events",
    baseDelayMs: 5,
    eventSourceFactory: (url) => {
      const es = new FakeEventSource(url);
      created.push(es);
      return es;
    },
  });

  const events: unknown[] = [];
  let resynced = 0;
  stream.subscribe("flow.created", (p) => events.push(p));
  stream.subscribe("resync", () => {
    resynced++;
  });

  stream.connect();
  assert.equal(stream.state.get(), "connecting");
  assert.equal(created[0].url, "/api/v1/events");

  created[0].onopen?.();
  assert.equal(stream.state.get(), "connected");

  created[0].emit("flow.created", { id: "fl_1" }, "42");
  created[0].emit("resync", { reason: "lagged" }, "43");
  assert.equal(events.length, 1);
  assert.equal(resynced, 1);
  assert.equal(stream.lastEventId.get(), "43");

  // Simulate disconnect -> automatic reconnect with ?last_event_id=43
  created[0].onerror?.();
  assert.equal(stream.state.get(), "reconnecting");
  assert.equal(created[0].closed, true);

  await new Promise((r) => setTimeout(r, 25));
  assert.equal(created.length, 2);
  assert.equal(created[1].url, "/api/v1/events?last_event_id=43");

  created[1].onopen?.();
  assert.equal(stream.state.get(), "connected");
  stream.disconnect();
  assert.equal(stream.state.get(), "disconnected");
});
