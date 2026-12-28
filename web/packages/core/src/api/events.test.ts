// SPDX-License-Identifier: MPL-2.0

import { expect, test } from "vitest";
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
  expect(stream.state.get()).toBe("connecting");
  expect(created[0].url).toBe("/api/v1/events");

  created[0].onopen?.();
  expect(stream.state.get()).toBe("connected");

  created[0].emit("flow.created", { id: "fl_1" }, "42");
  created[0].emit("resync", { reason: "lagged" }, "43");
  expect(events.length).toBe(1);
  expect(resynced).toBe(1);
  expect(stream.lastEventId.get()).toBe("43");

  // Simulate disconnect -> automatic reconnect with ?last_event_id=43
  created[0].onerror?.();
  expect(stream.state.get()).toBe("reconnecting");
  expect(created[0].closed).toBe(true);

  await new Promise((r) => setTimeout(r, 25));
  expect(created.length).toBe(2);
  expect(created[1].url).toBe("/api/v1/events?last_event_id=43");

  created[1].onopen?.();
  expect(stream.state.get()).toBe("connected");
  stream.disconnect();
  expect(stream.state.get()).toBe("disconnected");
});

test("EventStream delivers custom events subscribed after connect()", () => {
  const created: FakeEventSource[] = [];
  const stream = new EventStream({
    url: "/api/v1/events",
    eventSourceFactory: (url) => {
      const es = new FakeEventSource(url);
      created.push(es);
      return es;
    },
  });

  stream.connect();
  created[0].onopen?.();

  const received: unknown[] = [];
  stream.subscribe("custom.late", (p) => received.push(p));
  created[0].emit("custom.late", { ok: true }, "99");
  expect(received).toEqual([{ ok: true }]);
  stream.disconnect();
});
