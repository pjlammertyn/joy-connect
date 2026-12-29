// SPDX-License-Identifier: MPL-2.0
// OPNsense-inspired SVG charts & throughput ring-buffer helpers for Viewer Dashboard & Flows list.
// Zero inline style= attributes (strict CSP compatibility with web/scripts/lint.mjs).

import { html, nothing, svg, type TemplateResult } from "lit";
import type { FlowRuntimeStatus, StatsBucket } from "../../../packages/core/src/index.js";

export const HISTORY_WINDOW_SEC = 60;

export interface ThroughputSample {
  tsSec: number;
  received: number;
  filtered: number;
  sent: number;
  errored: number;
}

export interface OutcomeTotals {
  received: number;
  filtered: number;
  queued: number;
  sent: number;
  errored: number;
}

function nowSecond(nowMs: number = Date.now()): number {
  return Math.floor(nowMs / 1000);
}

function pruneSamples(samples: ThroughputSample[], nowSec: number, windowSec = HISTORY_WINDOW_SEC): ThroughputSample[] {
  const cutoff = nowSec - windowSec + 1;
  const filtered = samples.filter((s) => s.tsSec >= cutoff && s.tsSec <= nowSec + 1);
  if (filtered.length <= windowSec) return filtered;
  return filtered.slice(filtered.length - windowSec);
}

/**
 * Converts backend per-second StatsBucket entries into normalized ThroughputSample records.
 */
export function bucketsToSamples(
  buckets: StatsBucket[] | undefined,
  nowMs: number = Date.now(),
  windowSec = HISTORY_WINDOW_SEC,
): ThroughputSample[] {
  if (!buckets || buckets.length === 0) return [];
  const nowSec = nowSecond(nowMs);
  const bySec = new Map<number, ThroughputSample>();
  for (const b of buckets) {
    if (!b || !Number.isFinite(b.ts_ns) || b.ts_ns <= 0) continue;
    const tsSec = Math.floor(b.ts_ns / 1_000_000_000);
    const cur = bySec.get(tsSec);
    if (cur) {
      cur.received += Math.max(0, Number(b.received) || 0);
      cur.filtered += Math.max(0, Number(b.filtered) || 0);
      cur.sent += Math.max(0, Number(b.sent) || 0);
      cur.errored += Math.max(0, Number(b.errored) || 0);
    } else {
      bySec.set(tsSec, {
        tsSec,
        received: Math.max(0, Number(b.received) || 0),
        filtered: Math.max(0, Number(b.filtered) || 0),
        sent: Math.max(0, Number(b.sent) || 0),
        errored: Math.max(0, Number(b.errored) || 0),
      });
    }
  }
  const sorted = Array.from(bySec.values()).sort((a, b) => a.tsSec - b.tsSec);
  return pruneSamples(sorted, nowSec, windowSec);
}

/**
 * Updates a flow's rolling 60s history from either a bulk status response (with `history`)
 * or a compact SSE `flow.status` update (computing non-negative counter deltas).
 */
export function recordStatusDelta(
  prev: FlowRuntimeStatus | undefined,
  next: FlowRuntimeStatus,
  existing: ThroughputSample[] | undefined,
  nowMs: number = Date.now(),
  windowSec = HISTORY_WINDOW_SEC,
): ThroughputSample[] {
  const nowSec = nowSecond(nowMs);
  if (Array.isArray(next.history)) {
    return bucketsToSamples(next.history, nowMs, windowSec);
  }
  const curSamples = pruneSamples(existing ? existing.map((s) => ({ ...s })) : [], nowSec, windowSec);
  if (!prev || !prev.stats || !next.stats) {
    return curSamples;
  }
  // If live stats reset (e.g. after redeploy), reset the live series cleanly.
  if (next.stats.received < prev.stats.received) {
    return [];
  }
  const dReceived = Math.max(0, (Number(next.stats.received) || 0) - (Number(prev.stats.received) || 0));
  const dFiltered = Math.max(0, (Number(next.stats.filtered) || 0) - (Number(prev.stats.filtered) || 0));
  const dSent = Math.max(0, (Number(next.stats.sent) || 0) - (Number(prev.stats.sent) || 0));
  const dErrored = Math.max(0, (Number(next.stats.errored) || 0) - (Number(prev.stats.errored) || 0));
  if (dReceived === 0 && dFiltered === 0 && dSent === 0 && dErrored === 0) {
    return curSamples;
  }
  const last = curSamples[curSamples.length - 1];
  if (last && last.tsSec === nowSec) {
    last.received += dReceived;
    last.filtered += dFiltered;
    last.sent += dSent;
    last.errored += dErrored;
  } else {
    curSamples.push({
      tsSec: nowSec,
      received: dReceived,
      filtered: dFiltered,
      sent: dSent,
      errored: dErrored,
    });
  }
  return pruneSamples(curSamples, nowSec, windowSec);
}

/**
 * Produces a dense window array of length `windowSec` ending at `nowSec`.
 */
export function buildWindowSeries(
  samples: ThroughputSample[] | undefined,
  nowMs: number = Date.now(),
  windowSec = HISTORY_WINDOW_SEC,
): ThroughputSample[] {
  const nowSec = nowSecond(nowMs);
  const startSec = nowSec - windowSec + 1;
  const bySec = new Map<number, ThroughputSample>();
  if (samples) {
    for (const s of samples) {
      if (s.tsSec >= startSec && s.tsSec <= nowSec) {
        bySec.set(s.tsSec, s);
      }
    }
  }
  const out: ThroughputSample[] = [];
  for (let i = 0; i < windowSec; i++) {
    const tsSec = startSec + i;
    const hit = bySec.get(tsSec);
    out.push(
      hit
        ? { ...hit }
        : { tsSec, received: 0, filtered: 0, sent: 0, errored: 0 },
    );
  }
  return out;
}

/**
 * Sums per-second throughput across multiple flow IDs into a single dense window series.
 */
export function aggregateWindowSeries(
  flowIds: string[],
  seriesByFlow: Record<string, ThroughputSample[]>,
  nowMs: number = Date.now(),
  windowSec = HISTORY_WINDOW_SEC,
): ThroughputSample[] {
  const agg = buildWindowSeries(undefined, nowMs, windowSec);
  if (agg.length === 0 || flowIds.length === 0) return agg;
  const startSec = agg[0].tsSec;
  const endSec = agg[agg.length - 1].tsSec;
  for (const id of flowIds) {
    const samples = seriesByFlow[id];
    if (!samples) continue;
    for (const s of samples) {
      if (s.tsSec < startSec || s.tsSec > endSec) continue;
      const idx = s.tsSec - startSec;
      const slot = agg[idx];
      if (!slot) continue;
      slot.received += s.received;
      slot.filtered += s.filtered;
      slot.sent += s.sent;
      slot.errored += s.errored;
    }
  }
  return agg;
}

export function summarizeSeries(series: ThroughputSample[]): {
  peak: number;
  totalReceived: number;
  totalSent: number;
  totalFiltered: number;
  totalErrored: number;
  currentRate: number;
} {
  let peak = 0;
  let totalReceived = 0;
  let totalSent = 0;
  let totalFiltered = 0;
  let totalErrored = 0;
  for (const s of series) {
    totalReceived += s.received;
    totalSent += s.sent;
    totalFiltered += s.filtered;
    totalErrored += s.errored;
    peak = Math.max(peak, s.received, s.sent, s.filtered, s.errored);
  }
  const tail = series.slice(-5);
  const tailSum = tail.reduce((acc, s) => acc + s.received, 0);
  const currentRate = tail.length > 0 ? Math.round((tailSum / tail.length) * 10) / 10 : 0;
  return { peak, totalReceived, totalSent, totalFiltered, totalErrored, currentRate };
}

function niceAxisMax(rawMax: number): number {
  if (rawMax <= 0) return 4;
  if (rawMax <= 4) return 4;
  if (rawMax <= 10) return Math.ceil(rawMax / 2) * 2;
  const pow = Math.pow(10, Math.floor(Math.log10(rawMax)));
  const norm = rawMax / pow;
  if (norm <= 1.2) return Math.ceil(1.2 * pow);
  if (norm <= 2) return 2 * pow;
  if (norm <= 4) return 4 * pow;
  if (norm <= 5) return 5 * pow;
  if (norm <= 8) return 8 * pow;
  return 10 * pow;
}

function buildLineAndAreaPaths(
  values: number[],
  padLeft: number,
  padTop: number,
  plotW: number,
  plotH: number,
  yMax: number,
): { points: string; areaD: string } {
  const n = values.length;
  if (n === 0) return { points: "", areaD: "" };
  const denom = Math.max(1, n - 1);
  const baseY = padTop + plotH;
  const coords = values.map((v, i) => {
    const x = Math.round((padLeft + (i / denom) * plotW) * 10) / 10;
    const clamped = Math.max(0, Math.min(yMax, v));
    const y = Math.round((baseY - (clamped / yMax) * plotH) * 10) / 10;
    return [x, y] as const;
  });
  const points = coords.map(([x, y]) => `${x},${y}`).join(" ");
  const first = coords[0];
  const last = coords[coords.length - 1];
  const areaD = `M ${first[0]} ${baseY} L ${coords.map(([x, y]) => `${x} ${y}`).join(" L ")} L ${last[0]} ${baseY} Z`;
  return { points, areaD };
}

/**
 * Renders an OPNsense 24.7-style multi-series SVG area + line throughput graph.
 */
export function renderTrafficGraphSVG(
  series: ThroughputSample[],
  opts: {
    label: string;
    hoverIndex?: number | null;
    onHover?: (idx: number | null) => void;
  },
): TemplateResult {
  const width = 640;
  const height = 184;
  const padLeft = 40;
  const padRight = 14;
  const padTop = 14;
  const padBottom = 26;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;
  const baseY = padTop + plotH;

  const { peak } = summarizeSeries(series);
  const yMax = niceAxisMax(peak);
  const ticks = [0, 0.25, 0.5, 0.75, 1];

  const received = buildLineAndAreaPaths(series.map((s) => s.received), padLeft, padTop, plotW, plotH, yMax);
  const sent = buildLineAndAreaPaths(series.map((s) => s.sent), padLeft, padTop, plotW, plotH, yMax);
  const filtered = buildLineAndAreaPaths(series.map((s) => s.filtered), padLeft, padTop, plotW, plotH, yMax);
  const errored = buildLineAndAreaPaths(series.map((s) => s.errored), padLeft, padTop, plotW, plotH, yMax);

  const count = series.length;
  const denom = Math.max(1, count - 1);
  const xLabels: Array<{ idx: number; text: string; anchor: string }> = [
    { idx: 0, text: `-${count}s`, anchor: "start" },
    { idx: Math.floor(count * 0.5), text: `-${Math.floor(count * 0.5)}s`, anchor: "middle" },
    { idx: Math.floor(count * 0.75), text: `-${Math.floor(count * 0.25)}s`, anchor: "middle" },
    { idx: Math.max(0, count - 1), text: "now", anchor: "end" },
  ];

  const hoverIdx =
    opts.hoverIndex != null && opts.hoverIndex >= 0 && opts.hoverIndex < count
      ? opts.hoverIndex
      : null;
  const hoverX = hoverIdx !== null ? Math.round((padLeft + (hoverIdx / denom) * plotW) * 10) / 10 : 0;
  const hoverSample = hoverIdx !== null ? series[hoverIdx] : null;
  const hoverY = (v: number) =>
    Math.round((baseY - (Math.max(0, Math.min(yMax, v)) / yMax) * plotH) * 10) / 10;

  const onMove = (e: PointerEvent) => {
    if (!opts.onHover || count === 0) return;
    const target = e.currentTarget as SVGSVGElement;
    const rect = target.getBoundingClientRect();
    if (rect.width <= 0) return;
    const svgX = ((e.clientX - rect.left) / rect.width) * width;
    const rel = (svgX - padLeft) / plotW;
    const idx = Math.max(0, Math.min(count - 1, Math.round(rel * denom)));
    opts.onHover(idx);
  };

  return html`
    <svg
      class="traffic-svg"
      viewBox="0 0 ${width} ${height}"
      role="img"
      aria-label=${opts.label}
      @pointermove=${onMove}
      @pointerleave=${() => opts.onHover?.(null)}
    >
      ${ticks.map((frac) => {
        const y = Math.round((baseY - frac * plotH) * 10) / 10;
        const val = Math.round(frac * yMax);
        return svg`
          <line class="grid-line" x1=${padLeft} y1=${y} x2=${width - padRight} y2=${y}></line>
          <text class="axis-label" x=${padLeft - 6} y=${y + 3.5} text-anchor="end">${val}</text>
        `;
      })}
      <path class="area-received" d=${received.areaD}></path>
      <path class="area-sent" d=${sent.areaD}></path>
      <path class="area-errored" d=${errored.areaD}></path>
      <polyline class="line-received" points=${received.points}></polyline>
      <polyline class="line-sent" points=${sent.points}></polyline>
      <polyline class="line-filtered" points=${filtered.points}></polyline>
      <polyline class="line-errored" points=${errored.points}></polyline>
      ${xLabels.map((xl) => {
        const x = Math.round((padLeft + (xl.idx / denom) * plotW) * 10) / 10;
        return svg`
          <text class="axis-label" x=${x} y=${height - 6} text-anchor=${xl.anchor}>${xl.text}</text>
        `;
      })}
      ${hoverSample !== null
        ? svg`
            <line class="hover-guide" x1=${hoverX} y1=${padTop} x2=${hoverX} y2=${baseY}></line>
            <circle class="dot-received" cx=${hoverX} cy=${hoverY(hoverSample.received)} r="3.5"></circle>
            <circle class="dot-sent" cx=${hoverX} cy=${hoverY(hoverSample.sent)} r="3.5"></circle>
            <circle class="dot-filtered" cx=${hoverX} cy=${hoverY(hoverSample.filtered)} r="3"></circle>
            <circle class="dot-errored" cx=${hoverX} cy=${hoverY(hoverSample.errored)} r="3"></circle>
          `
        : nothing}
    </svg>
  `;
}

/**
 * Renders an OPNsense-style multi-segment radial SVG donut paired with an accessible <dl> breakdown.
 */
export function renderOutcomeDonutSVG(
  totals: OutcomeTotals,
  opts: { label: string; modeLabel: string },
): TemplateResult {
  const sent = Math.max(0, totals.sent);
  const filtered = Math.max(0, totals.filtered);
  const queued = Math.max(0, totals.queued);
  const errored = Math.max(0, totals.errored);
  const sum = sent + filtered + queued + errored;
  const r = 46;
  const circumference = 2 * Math.PI * r;

  const segments = [
    { key: "sent", label: "Sent", value: sent, cls: "seg-sent" },
    { key: "filtered", label: "Filtered", value: filtered, cls: "seg-filtered" },
    { key: "queued", label: "Queued", value: queued, cls: "seg-queued" },
    { key: "errored", label: "Errored", value: errored, cls: "seg-errored" },
  ];

  let offset = 0;
  const renderedSegs = sum > 0
    ? segments
        .filter((seg) => seg.value > 0)
        .map((seg) => {
          const len = (seg.value / sum) * circumference;
          const dashOffset = -offset;
          offset += len;
          return { ...seg, dashArray: `${len.toFixed(2)} ${circumference.toFixed(2)}`, dashOffset: dashOffset.toFixed(2) };
        })
    : [];

  const deliveredPct = sum > 0 ? Math.round(((sent + filtered) / sum) * 100) : 0;

  return html`
    <div class="donut-wrap">
      <svg class="donut-svg" viewBox="0 0 120 120" role="img" aria-label=${opts.label}>
        <circle class="donut-track" cx="60" cy="60" r=${r}></circle>
        ${renderedSegs.map(
          (seg) => svg`
            <circle
              class="donut-seg ${seg.cls}"
              cx="60"
              cy="60"
              r=${r}
              stroke-dasharray=${seg.dashArray}
              stroke-dashoffset=${seg.dashOffset}
              transform="rotate(-90 60 60)"
            ></circle>
          `,
        )}
        <text class="donut-pct" x="60" y="57" text-anchor="middle">${sum > 0 ? `${deliveredPct}%` : "—"}</text>
        <text class="donut-sub" x="60" y="73" text-anchor="middle">${opts.modeLabel}</text>
      </svg>
      <dl class="donut-legend">
        ${segments.map((seg) => {
          const pct = sum > 0 ? Math.round((seg.value / sum) * 100) : 0;
          return html`
            <div class="legend-item">
              <dt><span class="legend-swatch ${seg.cls}" aria-hidden="true"></span>${seg.label}</dt>
              <dd>${seg.value.toLocaleString()} <span class="legend-pct">(${pct}%)</span></dd>
            </div>
          `;
        })}
      </dl>
    </div>
  `;
}

function downsampleMiniSeries(series: ThroughputSample[], targetBuckets = 20): ThroughputSample[] {
  if (series.length <= 24) return series;
  const out: ThroughputSample[] = [];
  for (let i = 0; i < targetBuckets; i++) {
    const start = Math.floor((i * series.length) / targetBuckets);
    const end = Math.floor(((i + 1) * series.length) / targetBuckets);
    if (end <= start) continue;
    let received = 0;
    let filtered = 0;
    let sent = 0;
    let errored = 0;
    for (let j = start; j < end; j++) {
      const s = series[j];
      received += s.received;
      filtered += s.filtered;
      sent += s.sent;
      errored += s.errored;
    }
    out.push({
      tsSec: series[end - 1].tsSec,
      received,
      filtered,
      sent,
      errored,
    });
  }
  return out;
}

/**
 * Renders a compact 96×26 inline SVG activity sparkline for table rows.
 * Uses explicit SVG presentation attributes so it styles cleanly inside
 * Shadow-DOM-encapsulated hosts such as <jc-table> without inline style=.
 */
export function renderMiniActivitySVG(
  series: ThroughputSample[],
  opts: { label: string; hasErrors?: boolean },
): TemplateResult {
  const w = 96;
  const h = 26;
  const padX = 2;
  const padY = 3;
  const plotW = w - padX * 2;
  const plotH = h - padY * 2;
  const { peak, totalReceived, totalErrored } = summarizeSeries(series);
  const hasErr = Boolean(opts.hasErrors || totalErrored > 0);
  const isIdle = peak === 0;
  const plotSeries = downsampleMiniSeries(series);
  const plotPeak = plotSeries.reduce((m, s) => Math.max(m, s.received, s.errored), 0);
  const yMax = Math.max(1, plotPeak);
  const recvValues = plotSeries.length > 0 ? plotSeries.map((s) => s.received) : [0, 0];
  const errValues = plotSeries.length > 0 ? plotSeries.map((s) => s.errored) : [0, 0];
  const recvPath = buildLineAndAreaPaths(recvValues, padX, padY, plotW, plotH, yMax);
  const errPath = buildLineAndAreaPaths(errValues, padX, padY, plotW, plotH, yMax);
  const stateCls = isIdle ? "is-idle" : hasErr ? "is-err" : "is-ok";
  const areaFill = isIdle ? "none" : hasErr ? "var(--jc-err, #dc2626)" : "var(--jc-ok, #16a34a)";
  const areaOpacity = isIdle ? "0" : hasErr ? "0.14" : "0.16";
  const lineStroke = isIdle
    ? "var(--jc-border, #d3dbe7)"
    : hasErr
      ? "var(--jc-accent, #2563eb)"
      : "var(--jc-ok, #16a34a)";
  const tip = isIdle
    ? `${opts.label}: no traffic in last ${series.length || HISTORY_WINDOW_SEC}s`
    : `${opts.label}: ${totalReceived} recv, ${totalErrored} err (peak ${peak}/s)`;

  return html`
    <svg
      class="mini-spark-svg ${stateCls}"
      width=${w}
      height=${h}
      viewBox="0 0 ${w} ${h}"
      role="img"
      aria-label=${tip}
    >
      <title>${tip}</title>
      <line
        class="mini-baseline"
        x1=${padX}
        y1=${h - padY}
        x2=${w - padX}
        y2=${h - padY}
        stroke="var(--jc-border, #d3dbe7)"
        stroke-width="1"
        stroke-opacity="0.7"
        fill="none"
      ></line>
      <path
        class="mini-area"
        d=${recvPath.areaD}
        fill=${areaFill}
        fill-opacity=${areaOpacity}
        stroke="none"
      ></path>
      <polyline
        class="mini-line"
        points=${recvPath.points}
        fill="none"
        stroke=${lineStroke}
        stroke-width="1.75"
        stroke-linecap="round"
        stroke-linejoin="round"
      ></polyline>
      ${totalErrored > 0
        ? svg`<polyline
            class="mini-err-line"
            points=${errPath.points}
            fill="none"
            stroke="var(--jc-err, #dc2626)"
            stroke-width="1.5"
            stroke-linecap="round"
            stroke-linejoin="round"
          ></polyline>`
        : nothing}
    </svg>
  `;
}
