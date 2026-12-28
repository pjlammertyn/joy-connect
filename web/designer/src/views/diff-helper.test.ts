// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import {
  computeInlineSpans,
  computeSideBySideDiff,
  foldUnchangedRows,
} from "./diff-helper.js";

describe("diff-helper", () => {
  it("reports equal rows and zero counts for identical text", () => {
    const res = computeSideBySideDiff("line1\nline2\nline3", "line1\nline2\nline3");
    expect(res.addedCount).toBe(0);
    expect(res.removedCount).toBe(0);
    expect(res.hunkStartIndices).toEqual([]);
    expect(res.rows.every((r) => r.kind === "equal")).toBe(true);
    expect(res.rows.map((r) => r.leftLineNo)).toEqual([1, 2, 3]);
    expect(res.rows.map((r) => r.rightLineNo)).toEqual([1, 2, 3]);
  });

  it("handles pure additions and removals with line numbers", () => {
    const addRes = computeSideBySideDiff("a\nc", "a\nb\nc");
    expect(addRes.addedCount).toBe(1);
    expect(addRes.removedCount).toBe(0);
    expect(addRes.hunkStartIndices).toEqual([1]);
    expect(addRes.rows[1]).toMatchObject({
      kind: "add",
      leftLineNo: null,
      rightLineNo: 2,
      leftText: "",
      rightText: "b",
    });

    const remRes = computeSideBySideDiff("a\nb\nc", "a\nc");
    expect(remRes.addedCount).toBe(0);
    expect(remRes.removedCount).toBe(1);
    expect(remRes.rows[1]).toMatchObject({
      kind: "remove",
      leftLineNo: 2,
      rightLineNo: null,
      leftText: "b",
      rightText: "",
    });
  });

  it("pairs modified lines into change rows with inline token spans", () => {
    const res = computeSideBySideDiff(
      '{\n  "port": 25760,\n  "enabled": false\n}',
      '{\n  "port": 25761,\n  "enabled": true\n}',
    );
    expect(res.addedCount).toBe(2);
    expect(res.removedCount).toBe(2);
    expect(res.hunkStartIndices).toEqual([1]);

    const portRow = res.rows[1];
    expect(portRow.kind).toBe("change");
    expect(portRow.leftSpans?.some((s) => s.changed && s.text.includes("25760"))).toBe(true);
    expect(portRow.rightSpans?.some((s) => s.changed && s.text.includes("25761"))).toBe(true);

    const enabledRow = res.rows[2];
    expect(enabledRow.kind).toBe("change");
    expect(enabledRow.leftSpans?.some((s) => s.changed && s.text === "false")).toBe(true);
    expect(enabledRow.rightSpans?.some((s) => s.changed && s.text === "true")).toBe(true);
  });

  it("tracks multiple separated hunks accurately", () => {
    const left = ["1", "oldA", "3", "4", "5", "6", "oldB", "8"].join("\n");
    const right = ["1", "newA", "3", "4", "5", "6", "newB", "8"].join("\n");
    const res = computeSideBySideDiff(left, right);
    expect(res.hunkStartIndices).toEqual([1, 6]);
    expect(res.addedCount).toBe(2);
    expect(res.removedCount).toBe(2);
  });

  it("handles large common prefixes/suffixes cleanly and folds unchanged context", () => {
    const lines = Array.from({ length: 500 }, (_, i) => `  "line_${i}": ${i},`);
    const edited = [...lines];
    edited[250] = `  "line_250": 9999,`;

    const res = computeSideBySideDiff(lines.join("\n"), edited.join("\n"));
    expect(res.addedCount).toBe(1);
    expect(res.removedCount).toBe(1);
    expect(res.rows[250]).toMatchObject({
      kind: "change",
      leftLineNo: 251,
      rightLineNo: 251,
    });

    const folded = foldUnchangedRows(res.rows, 2);
    expect(folded[0]).toEqual({ kind: "hunk-sep", hiddenCount: 248 });
    expect(folded[folded.length - 1]).toEqual({ kind: "hunk-sep", hiddenCount: 247 });
    const visibleCodeRows = folded.filter((r) => r.kind !== "hunk-sep");
    expect(visibleCodeRows).toHaveLength(5);
  });

  it("computes inline spans for equal lines and large token fallback", () => {
    const eq = computeInlineSpans("same text", "same text");
    expect(eq.leftSpans).toEqual([{ text: "same text", changed: false }]);
    expect(eq.rightSpans).toEqual([{ text: "same text", changed: false }]);

    const bigLeft = "prefix " + Array.from({ length: 220 }, (_, i) => `a${i}`).join(" ") + " suffix";
    const bigRight = "prefix " + Array.from({ length: 220 }, (_, i) => `b${i}`).join(" ") + " suffix";
    const big = computeInlineSpans(bigLeft, bigRight);
    expect(big.leftSpans[0]).toEqual({ text: "prefix ", changed: false });
    expect(big.leftSpans[big.leftSpans.length - 1]).toEqual({ text: " suffix", changed: false });
    expect(big.leftSpans.some((s) => s.changed)).toBe(true);
    expect(big.rightSpans.some((s) => s.changed)).toBe(true);
  });

  it("collapses everything when folding identical rows", () => {
    const res = computeSideBySideDiff("a\nb\nc", "a\nb\nc");
    expect(foldUnchangedRows(res.rows, 3)).toEqual([{ kind: "hunk-sep", hiddenCount: 3 }]);
    expect(foldUnchangedRows([], 3)).toEqual([]);
  });
});
