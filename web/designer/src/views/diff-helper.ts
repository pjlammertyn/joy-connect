// SPDX-License-Identifier: MPL-2.0

export interface DiffSpan {
  text: string;
  changed: boolean;
}

export interface SideBySideRow {
  kind: "equal" | "change" | "add" | "remove";
  leftLineNo: number | null;
  rightLineNo: number | null;
  leftText: string;
  rightText: string;
  leftSpans?: DiffSpan[];
  rightSpans?: DiffSpan[];
}

export type DiffDisplayRow =
  | SideBySideRow
  | { kind: "hunk-sep"; hiddenCount: number };

export interface SideBySideDiffResult {
  rows: SideBySideRow[];
  addedCount: number;
  removedCount: number;
  hunkStartIndices: number[];
}

const TOKEN_RE = /[A-Za-z0-9_]+|\s+|[^\sA-Za-z0-9_]/g;

function tokenize(text: string): string[] {
  return text.match(TOKEN_RE) ?? [];
}

function pushSpan(spans: DiffSpan[], text: string, changed: boolean): void {
  if (!text) return;
  const last = spans[spans.length - 1];
  if (last && last.changed === changed) {
    last.text += text;
  } else {
    spans.push({ text, changed });
  }
}

export function computeInlineSpans(
  left: string,
  right: string,
): { leftSpans: DiffSpan[]; rightSpans: DiffSpan[] } {
  if (left === right) {
    return {
      leftSpans: left ? [{ text: left, changed: false }] : [],
      rightSpans: right ? [{ text: right, changed: false }] : [],
    };
  }
  const a = tokenize(left);
  const b = tokenize(right);

  let prefix = 0;
  const maxPrefix = Math.min(a.length, b.length);
  while (prefix < maxPrefix && a[prefix] === b[prefix]) {
    prefix++;
  }

  let suffix = 0;
  const maxSuffix = Math.min(a.length - prefix, b.length - prefix);
  while (
    suffix < maxSuffix &&
    a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
  ) {
    suffix++;
  }

  const aMid = a.slice(prefix, a.length - suffix);
  const bMid = b.slice(prefix, b.length - suffix);
  const leftSpans: DiffSpan[] = [];
  const rightSpans: DiffSpan[] = [];

  for (let i = 0; i < prefix; i++) {
    pushSpan(leftSpans, a[i], false);
    pushSpan(rightSpans, b[i], false);
  }

  const m = aMid.length;
  const n = bMid.length;
  if (m === 0 && n === 0) {
    // Nothing in the middle.
  } else if (m > 200 || n > 200) {
    pushSpan(leftSpans, aMid.join(""), true);
    pushSpan(rightSpans, bMid.join(""), true);
  } else {
    const stride = n + 1;
    const dp = new Int32Array((m + 1) * stride);
    for (let i = m - 1; i >= 0; i--) {
      for (let j = n - 1; j >= 0; j--) {
        if (aMid[i] === bMid[j]) {
          dp[i * stride + j] = 1 + dp[(i + 1) * stride + (j + 1)];
        } else {
          const down = dp[(i + 1) * stride + j];
          const rightVal = dp[i * stride + (j + 1)];
          dp[i * stride + j] = down >= rightVal ? down : rightVal;
        }
      }
    }
    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (aMid[i] === bMid[j]) {
        pushSpan(leftSpans, aMid[i], false);
        pushSpan(rightSpans, bMid[j], false);
        i++;
        j++;
      } else if (dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)]) {
        pushSpan(leftSpans, aMid[i], true);
        i++;
      } else {
        pushSpan(rightSpans, bMid[j], true);
        j++;
      }
    }
    while (i < m) pushSpan(leftSpans, aMid[i++], true);
    while (j < n) pushSpan(rightSpans, bMid[j++], true);
  }

  for (let i = 0; i < suffix; i++) {
    pushSpan(leftSpans, a[a.length - suffix + i], false);
    pushSpan(rightSpans, b[b.length - suffix + i], false);
  }

  return { leftSpans, rightSpans };
}

interface RawOp {
  kind: "equal" | "remove" | "add";
  leftLineNo: number | null;
  rightLineNo: number | null;
  text: string;
}

function flushPendingOps(
  removes: RawOp[],
  adds: RawOp[],
  out: SideBySideRow[],
): void {
  const paired = Math.min(removes.length, adds.length);
  for (let k = 0; k < paired; k++) {
    const r = removes[k];
    const a = adds[k];
    const { leftSpans, rightSpans } = computeInlineSpans(r.text, a.text);
    out.push({
      kind: "change",
      leftLineNo: r.leftLineNo,
      rightLineNo: a.rightLineNo,
      leftText: r.text,
      rightText: a.text,
      leftSpans,
      rightSpans,
    });
  }
  for (let k = paired; k < removes.length; k++) {
    const r = removes[k];
    out.push({
      kind: "remove",
      leftLineNo: r.leftLineNo,
      rightLineNo: null,
      leftText: r.text,
      rightText: "",
    });
  }
  for (let k = paired; k < adds.length; k++) {
    const a = adds[k];
    out.push({
      kind: "add",
      leftLineNo: null,
      rightLineNo: a.rightLineNo,
      leftText: "",
      rightText: a.text,
    });
  }
  removes.length = 0;
  adds.length = 0;
}

export function computeSideBySideDiff(
  leftText: string,
  rightText: string,
): SideBySideDiffResult {
  const a = leftText.split(/\r?\n/);
  const b = rightText.split(/\r?\n/);

  let prefix = 0;
  const maxPrefix = Math.min(a.length, b.length);
  while (prefix < maxPrefix && a[prefix] === b[prefix]) {
    prefix++;
  }

  let suffix = 0;
  const maxSuffix = Math.min(a.length - prefix, b.length - prefix);
  while (
    suffix < maxSuffix &&
    a[a.length - 1 - suffix] === b[b.length - 1 - suffix]
  ) {
    suffix++;
  }

  const rows: SideBySideRow[] = [];

  for (let i = 0; i < prefix; i++) {
    rows.push({
      kind: "equal",
      leftLineNo: i + 1,
      rightLineNo: i + 1,
      leftText: a[i],
      rightText: b[i],
    });
  }

  const aMid = a.slice(prefix, a.length - suffix);
  const bMid = b.slice(prefix, b.length - suffix);
  const m = aMid.length;
  const n = bMid.length;

  const removes: RawOp[] = [];
  const adds: RawOp[] = [];

  if (m === 0 && n === 0) {
    // Identical middle slice.
  } else if (m > 1200 || n > 1200) {
    for (let i = 0; i < m; i++) {
      removes.push({ kind: "remove", leftLineNo: prefix + i + 1, rightLineNo: null, text: aMid[i] });
    }
    for (let j = 0; j < n; j++) {
      adds.push({ kind: "add", leftLineNo: null, rightLineNo: prefix + j + 1, text: bMid[j] });
    }
    flushPendingOps(removes, adds, rows);
  } else {
    const stride = n + 1;
    const dp = new Int32Array((m + 1) * stride);
    for (let i = m - 1; i >= 0; i--) {
      for (let j = n - 1; j >= 0; j--) {
        if (aMid[i] === bMid[j]) {
          dp[i * stride + j] = 1 + dp[(i + 1) * stride + (j + 1)];
        } else {
          const down = dp[(i + 1) * stride + j];
          const rightVal = dp[i * stride + (j + 1)];
          dp[i * stride + j] = down >= rightVal ? down : rightVal;
        }
      }
    }

    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (aMid[i] === bMid[j]) {
        flushPendingOps(removes, adds, rows);
        rows.push({
          kind: "equal",
          leftLineNo: prefix + i + 1,
          rightLineNo: prefix + j + 1,
          leftText: aMid[i],
          rightText: bMid[j],
        });
        i++;
        j++;
      } else if (dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)]) {
        removes.push({ kind: "remove", leftLineNo: prefix + i + 1, rightLineNo: null, text: aMid[i] });
        i++;
      } else {
        adds.push({ kind: "add", leftLineNo: null, rightLineNo: prefix + j + 1, text: bMid[j] });
        j++;
      }
    }
    while (i < m) {
      removes.push({ kind: "remove", leftLineNo: prefix + i + 1, rightLineNo: null, text: aMid[i] });
      i++;
    }
    while (j < n) {
      adds.push({ kind: "add", leftLineNo: null, rightLineNo: prefix + j + 1, text: bMid[j] });
      j++;
    }
    flushPendingOps(removes, adds, rows);
  }

  for (let i = 0; i < suffix; i++) {
    const leftIdx = a.length - suffix + i;
    const rightIdx = b.length - suffix + i;
    rows.push({
      kind: "equal",
      leftLineNo: leftIdx + 1,
      rightLineNo: rightIdx + 1,
      leftText: a[leftIdx],
      rightText: b[rightIdx],
    });
  }

  let addedCount = 0;
  let removedCount = 0;
  const hunkStartIndices: number[] = [];
  let inHunk = false;
  for (let idx = 0; idx < rows.length; idx++) {
    const r = rows[idx];
    if (r.kind === "equal") {
      inHunk = false;
      continue;
    }
    if (!inHunk) {
      hunkStartIndices.push(idx);
      inHunk = true;
    }
    if (r.kind === "add" || r.kind === "change") addedCount++;
    if (r.kind === "remove" || r.kind === "change") removedCount++;
  }

  return { rows, addedCount, removedCount, hunkStartIndices };
}

export function foldUnchangedRows(
  rows: readonly SideBySideRow[],
  contextLines = 3,
): DiffDisplayRow[] {
  const n = rows.length;
  if (n === 0) return [];
  const keep = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    if (rows[i].kind !== "equal") {
      const start = Math.max(0, i - contextLines);
      const end = Math.min(n - 1, i + contextLines);
      for (let k = start; k <= end; k++) {
        keep[k] = 1;
      }
    }
  }

  const out: DiffDisplayRow[] = [];
  let hidden = 0;
  for (let i = 0; i < n; i++) {
    if (keep[i]) {
      if (hidden > 0) {
        out.push({ kind: "hunk-sep", hiddenCount: hidden });
        hidden = 0;
      }
      out.push(rows[i]);
    } else {
      hidden++;
    }
  }
  if (hidden > 0) {
    out.push({ kind: "hunk-sep", hiddenCount: hidden });
  }
  return out;
}
