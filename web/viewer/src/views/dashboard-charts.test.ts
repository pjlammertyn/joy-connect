// SPDX-License-Identifier: MPL-2.0

import { render } from "lit";
import { describe, expect, it } from "vitest";
import type { FlowRuntimeStatus } from "../../../packages/core/src/index.js";
import {
  aggregateWindowSeries,
  bucketsToSamples,
  buildWindowSeries,
  recordStatusDelta,
  renderMiniActivitySVG,
  renderOutcomeDonutSVG,
  renderTrafficGraphSVG,
} from "./dashboard-charts.js";

function makeStatus(overrides: Partial<FlowRuntimeStatus>): FlowRuntimeStatus {
  return {
    flow_id: "f1",
    name: "Flow 1",
    revision: 1,
    state: "STARTED",
    stats: { flow_id: "f1", received: 0, filtered: 0, queued: 0, sent: 0, errored: 0 },
    ...overrides,
  };
}

describe("dashboard-charts helpers", () => {
  const nowMs = Date.UTC(2026, 11, 28, 23, 0, 0);
  const nowSec = Math.floor(nowMs / 1000);

  it("converts backend buckets and prunes entries older than window", () => {
    const samples = bucketsToSamples(
      [
        { ts_ns: (nowSec - 120) * 1_000_000_000, received: 99, filtered: 0, sent: 99, errored: 0 },
        { ts_ns: (nowSec - 5) * 1_000_000_000, received: 3, filtered: 1, sent: 2, errored: 0 },
        { ts_ns: (nowSec - 5) * 1_000_000_000, received: 2, filtered: 0, sent: 1, errored: 1 },
      ],
      nowMs,
      60,
    );
    expect(samples.length).toBe(1);
    expect(samples[0]).toEqual({ tsSec: nowSec - 5, received: 5, filtered: 1, sent: 3, errored: 1 });
  });

  it("records SSE counter deltas and resets cleanly when live counters drop on redeploy", () => {
    const prev = makeStatus({
      stats: { flow_id: "f1", received: 10, filtered: 1, queued: 0, sent: 9, errored: 0 },
    });
    const next = makeStatus({
      stats: { flow_id: "f1", received: 14, filtered: 2, queued: 0, sent: 11, errored: 1 },
    });
    const s1 = recordStatusDelta(prev, next, [], nowMs, 60);
    expect(s1).toEqual([{ tsSec: nowSec, received: 4, filtered: 1, sent: 2, errored: 1 }]);

    // Another update in the same second accumulates.
    const next2 = makeStatus({
      stats: { flow_id: "f1", received: 16, filtered: 2, queued: 0, sent: 13, errored: 1 },
    });
    const s2 = recordStatusDelta(next, next2, s1, nowMs, 60);
    expect(s2).toEqual([{ tsSec: nowSec, received: 6, filtered: 1, sent: 4, errored: 1 }]);

    // Redeploy resets live stats lower than prev -> clears series.
    const reset = makeStatus({
      stats: { flow_id: "f1", received: 0, filtered: 0, queued: 0, sent: 0, errored: 0 },
    });
    expect(recordStatusDelta(next2, reset, s2, nowMs, 60)).toEqual([]);
  });

  it("builds dense 60s window and aggregates across multiple flows", () => {
    const a = [{ tsSec: nowSec - 2, received: 5, filtered: 1, sent: 4, errored: 0 }];
    const b = [{ tsSec: nowSec - 2, received: 3, filtered: 0, sent: 2, errored: 1 }];
    const dense = buildWindowSeries(a, nowMs, 10);
    expect(dense.length).toBe(10);
    expect(dense[7].received).toBe(5);
    expect(dense[0].received).toBe(0);

    const agg = aggregateWindowSeries(["f1", "f2"], { f1: a, f2: b }, nowMs, 10);
    expect(agg[7]).toEqual({ tsSec: nowSec - 2, received: 8, filtered: 1, sent: 6, errored: 1 });
  });

  it("renders traffic graph, outcome donut with accessible legend, and mini activity SVG", () => {
    const series = buildWindowSeries(
      [
        { tsSec: nowSec - 3, received: 10, filtered: 2, sent: 7, errored: 1 },
        { tsSec: nowSec - 1, received: 4, filtered: 0, sent: 4, errored: 0 },
      ],
      nowMs,
      10,
    );

    const root = document.createElement("div");
    render(renderTrafficGraphSVG(series, { label: "Traffic", hoverIndex: 7 }), root);
    expect(root.querySelector("svg.traffic-svg")?.getAttribute("aria-label")).toBe("Traffic");
    expect(root.querySelector(".hover-guide")).toBeTruthy();

    render(
      renderOutcomeDonutSVG(
        { received: 14, filtered: 2, queued: 1, sent: 10, errored: 1 },
        { label: "Breakdown", modeLabel: "Live" },
      ),
      root,
    );
    expect(root.querySelector("svg.donut-svg")?.getAttribute("aria-label")).toBe("Breakdown");
    expect(root.querySelector("dl.donut-legend")?.textContent).toContain("Sent");
    expect(root.querySelector(".donut-pct")?.textContent).toBe("86%");

    render(renderMiniActivitySVG(series, { label: "ADT In" }), root);
    const mini = root.querySelector("svg.mini-spark-svg");
    expect(mini?.classList.contains("is-err")).toBe(true);
    expect(mini?.getAttribute("width")).toBe("96");
    expect(mini?.getAttribute("height")).toBe("26");
    expect(mini?.querySelector("line.mini-baseline")).toBeTruthy();

    const miniArea = mini?.querySelector("path.mini-area");
    expect(miniArea?.getAttribute("fill")).toBe("var(--jc-err, #dc2626)");
    expect(miniArea?.getAttribute("fill-opacity")).toBe("0.14");

    const miniLine = mini?.querySelector("polyline.mini-line");
    expect(miniLine?.getAttribute("fill")).toBe("none");
    expect(miniLine?.getAttribute("stroke")).toBe("var(--jc-accent, #2563eb)");

    const miniErrLine = mini?.querySelector("polyline.mini-err-line");
    expect(miniErrLine?.getAttribute("fill")).toBe("none");
    expect(miniErrLine?.getAttribute("stroke")).toBe("var(--jc-err, #dc2626)");

    // Idle state uses fill="none" on area.
    const idleSeries = buildWindowSeries([], nowMs, 10);
    render(renderMiniActivitySVG(idleSeries, { label: "Idle" }), root);
    const idleMini = root.querySelector("svg.mini-spark-svg");
    expect(idleMini?.classList.contains("is-idle")).toBe(true);
    expect(idleMini?.querySelector("path.mini-area")?.getAttribute("fill")).toBe("none");
    expect(idleMini?.querySelector("path.mini-area")?.getAttribute("fill-opacity")).toBe("0");

    // 60-sample window is downsampled to 20 plotted points while preserving raw tooltip totals/peak.
    const longSamples = Array.from({ length: 60 }, (_, i) => ({
      tsSec: nowSec - 59 + i,
      received: i === 59 ? 5 : 1,
      filtered: 0,
      sent: i === 59 ? 5 : 1,
      errored: 0,
    }));
    render(renderMiniActivitySVG(longSamples, { label: "Long" }), root);
    const longMini = root.querySelector("svg.mini-spark-svg");
    expect(longMini?.getAttribute("aria-label")).toBe("Long: 64 recv, 0 err (peak 5/s)");
    const pts = longMini?.querySelector("polyline.mini-line")?.getAttribute("points")?.trim().split(/\s+/) ?? [];
    expect(pts.length).toBe(20);
  });
});
