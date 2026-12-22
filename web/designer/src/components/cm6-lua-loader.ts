// SPDX-License-Identifier: MPL-2.0

import {
  autocompletion,
  completionKeymap,
  type Completion,
  type CompletionContext,
  type CompletionResult,
} from "@codemirror/autocomplete";
import { defaultKeymap, history, historyKeymap } from "@codemirror/commands";
import { bracketMatching, defaultHighlightStyle, StreamLanguage, syntaxHighlighting } from "@codemirror/language";
import { lua } from "@codemirror/legacy-modes/mode/lua";
import { lintGutter, linter, setDiagnostics, type Diagnostic } from "@codemirror/lint";
import {
  Compartment,
  EditorState,
  RangeSet,
  RangeSetBuilder,
  StateEffect,
  StateField,
} from "@codemirror/state";
import {
  Decoration,
  EditorView,
  gutter,
  GutterMarker,
  highlightActiveLine,
  keymap,
  lineNumbers,
  type DecorationSet,
  type ViewUpdate,
} from "@codemirror/view";
import type { LintScriptFinding } from "../../../packages/core/src/index.js";

export const JOY_CONNECT_COMPLETIONS: readonly Completion[] = [
  { label: "msg:get", type: "method", info: "Read segment/field/component by canonical path, e.g. msg:get(\"PID.5.1\")" },
  { label: "msg:set", type: "method", info: "Set segment/field/component value, e.g. msg:set(\"PID.5.1\", \"SMITH\")" },
  { label: "msg:get_all", type: "method", info: "Read all repeated occurrences at path as an array" },
  { label: "msg:delete", type: "method", info: "Delete field or segment at path" },
  { label: "msg:exists", type: "method", info: "Check whether path exists and is non-empty" },
  { label: "msg:count", type: "method", info: "Count repeated segments or fields at path" },
  { label: "msg:each", type: "method", info: "Iterate segments matching prefix" },
  { label: "msg:clone", type: "method", info: "Clone current message instance" },
  { label: "msg:to_string", type: "method", info: "Serialize message to wire format" },
  { label: "msg:add_segment", type: "method", info: "Append a new segment, e.g. msg:add_segment(\"NTE\")" },
  { label: "msg:remove_segment", type: "method", info: "Remove segment by name/index" },
  { label: "ctx.message_id", type: "property", info: "Current ULID message identifier" },
  { label: "ctx.flow_id", type: "property", info: "Current flow identifier" },
  { label: "ctx.source_map:get", type: "method", info: "Read immutable source map entry" },
  { label: "ctx.flow_map:get", type: "method", info: "Read flow-scoped KV map entry" },
  { label: "ctx.flow_map:set", type: "method", info: "Write flow-scoped KV map entry" },
  { label: "ctx.node_map:get", type: "method", info: "Read node-scoped KV map entry" },
  { label: "ctx.node_map:set", type: "method", info: "Write node-scoped KV map entry" },
  { label: "ctx.metadata:set", type: "method", info: "Set declared indexed metadata column value" },
  { label: "ctx.log:info", type: "method", info: "Emit structured info log message" },
  { label: "ctx.log:warn", type: "method", info: "Emit structured warning log message" },
  { label: "ctx.log:error", type: "method", info: "Emit structured error log message" },
  { label: "lookup.get", type: "function", info: "Query read-only lookup table row" },
  { label: "json.decode", type: "function", info: "Decode JSON string to Lua table" },
  { label: "json.encode", type: "function", info: "Encode Lua table to JSON string" },
  { label: "xml.parse", type: "function", info: "Parse XML document" },
  { label: "xml.xpath", type: "function", info: "Evaluate XPath expression on parsed XML" },
  { label: "hl7.datetime", type: "function", info: "Format/parse HL7 TS timestamp" },
  { label: "convert.hl7_to_xml", type: "function", info: "Convert HL7 v2 message into XML" },
  { label: "convert.hl7_to_json", type: "function", info: "Convert HL7 v2 message into JSON" },
  { label: "regexp.match", type: "function", info: "Match RE2 regular expression" },
  { label: "regexp.gsub", type: "function", info: "Replace RE2 regular expression matches" },
  { label: "time.now", type: "function", info: "Current UTC timestamp from deterministic clock" },
  { label: "time.format", type: "function", info: "Format timestamp string" },
  { label: "utf8.sub", type: "function", info: "UTF-8 safe substring" },
  { label: "base64.encode", type: "function", info: "Base64 encode string" },
  { label: "hash.sha256", type: "function", info: "Compute SHA-256 hex digest" },
  { label: "uuid.v4", type: "function", info: "Generate deterministic/random UUID v4" },
  { label: "fhir.validate", type: "function", info: "Validate FHIR resource" },
  { label: "dicom.deidentify", type: "function", info: "Apply DICOM Basic Application Confidentiality Profile" },
  { label: "dicom.worklist", type: "function", info: "Query/build DICOM Modality Worklist items" },
  { label: "db.query", type: "function", info: "Execute allow-listed SQL query via resource connector" },
  { label: "http.get", type: "function", info: "Perform allow-listed HTTP GET request" },
];

function joyConnectCompletionSource(context: CompletionContext): CompletionResult | null {
  const word = context.matchBefore(/[\w.:]+/);
  if (!word || (word.from === word.to && !context.explicit)) {
    return null;
  }
  return {
    from: word.from,
    options: [...JOY_CONNECT_COMPLETIONS],
  };
}

class BreakpointMarker extends GutterMarker {
  override toDOM(): Node {
    const el = document.createElement("span");
    el.className = "cm-bp-dot";
    el.textContent = "●";
    el.title = "Toggle breakpoint";
    el.setAttribute("aria-label", "Lua breakpoint");
    return el;
  }
}

const breakpointMarker = new BreakpointMarker();
const setBreakpointsEffect = StateEffect.define<readonly number[]>();
const setActiveLineEffect = StateEffect.define<number | null>();
const activeLineDeco = Decoration.line({ class: "cm-debug-active-line" });

function buildActiveLineSet(state: EditorState, lineNo: number | null): DecorationSet {
  if (!lineNo || lineNo < 1 || lineNo > state.doc.lines) {
    return Decoration.none;
  }
  const line = state.doc.line(lineNo);
  return Decoration.set([activeLineDeco.range(line.from)]);
}

const activeLineField = StateField.define<DecorationSet>({
  create() {
    return Decoration.none;
  },
  update(value, tr) {
    let next = value.map(tr.changes);
    for (const effect of tr.effects) {
      if (effect.is(setActiveLineEffect)) {
        next = buildActiveLineSet(tr.state, effect.value);
      }
    }
    return next;
  },
  provide: (f) => EditorView.decorations.from(f),
});

function buildBreakpointSet(state: EditorState, lines: readonly number[]): RangeSet<GutterMarker> {
  const builder = new RangeSetBuilder<GutterMarker>();
  const uniqueSorted = [...new Set(lines.filter((n) => Number.isInteger(n) && n >= 1))].sort((a, b) => a - b);
  for (const lineNo of uniqueSorted) {
    if (lineNo <= state.doc.lines) {
      const line = state.doc.line(lineNo);
      builder.add(line.from, line.from, breakpointMarker);
    }
  }
  return builder.finish();
}

const breakpointField = StateField.define<RangeSet<GutterMarker>>({
  create() {
    return RangeSet.empty;
  },
  update(value, tr) {
    let next = value.map(tr.changes);
    for (const effect of tr.effects) {
      if (effect.is(setBreakpointsEffect)) {
        next = buildBreakpointSet(tr.state, effect.value);
      }
    }
    return next;
  },
});

const editorTheme = EditorView.theme({
  "&": {
    fontSize: "13px",
    fontFamily: "var(--jc-font-mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace)",
    border: "1px solid var(--jc-border, #d0d7de)",
    borderRadius: "var(--jc-radius-md, 6px)",
    backgroundColor: "var(--jc-surface, #ffffff)",
    color: "var(--jc-text, #1f2328)",
  },
  ".cm-scroller": {
    minHeight: "220px",
    maxHeight: "460px",
    overflow: "auto",
  },
  ".cm-gutters": {
    backgroundColor: "var(--jc-surface-muted, #f6f8fa)",
    borderRight: "1px solid var(--jc-border, #d0d7de)",
    color: "var(--jc-text-muted, #57606a)",
  },
  ".cm-breakpoint-gutter": {
    width: "20px",
    cursor: "pointer",
  },
  ".cm-breakpoint-gutter .cm-gutterElement": {
    display: "flex",
    alignItems: "center",
    justifyContent: "center",
    padding: "0 2px",
  },
  ".cm-bp-dot": {
    color: "var(--jc-danger, #cf222e)",
    fontSize: "12px",
    lineHeight: "1",
  },
  ".cm-debug-active-line": {
    backgroundColor: "rgba(217, 119, 6, 0.22)",
  },
  "&.cm-focused": {
    outline: "2px solid var(--jc-accent, #0969da)",
    outlineOffset: "1px",
  },
});

export interface LuaEditorOptions {
  parent: HTMLElement;
  root?: ShadowRoot | Document;
  value: string;
  readonly?: boolean;
  ariaLabel?: string;
  breakpoints?: readonly number[];
  activeLine?: number | null;
  findings?: readonly LintScriptFinding[];
  onChange?: (value: string) => void;
  onToggleBreakpoint?: (line: number) => void;
}

export interface LuaEditorHandle {
  updateDoc(value: string): void;
  setReadOnly(readonly: boolean): void;
  setBreakpoints(lines: readonly number[]): void;
  setActiveLine(line: number | null): void;
  setDiagnostics(findings: readonly LintScriptFinding[]): void;
  insertAtCursor(snippet: string): void;
  destroy(): void;
}

function mapFindingsToDiagnostics(state: EditorState, findings: readonly LintScriptFinding[]): Diagnostic[] {
  const result: Diagnostic[] = [];
  for (const f of findings) {
    const lineNo = Math.max(1, Math.min(state.doc.lines, Number.isFinite(f.line) && f.line > 0 ? Math.floor(f.line) : 1));
    const line = state.doc.line(lineNo);
    const colOffset = typeof f.col === "number" && f.col > 0 ? Math.min(f.col - 1, line.length) : 0;
    const from = line.from + colOffset;
    const to = Math.max(from, line.to);
    const sev = f.severity === "error" || f.severity === "warning" || f.severity === "info" || f.severity === "hint"
      ? f.severity
      : "error";
    result.push({
      from,
      to,
      severity: sev,
      source: f.code || "lua-lint",
      message: f.message,
    });
  }
  return result;
}

export function mountLuaEditor(options: LuaEditorOptions): LuaEditorHandle {
  const readOnlyCompartment = new Compartment();
  let syncingExternal = false;

  const state = EditorState.create({
    doc: options.value,
    extensions: [
      editorTheme,
      breakpointField,
      activeLineField,
      gutter({
        class: "cm-breakpoint-gutter",
        markers: (view) => view.state.field(breakpointField),
        initialSpacer: () => breakpointMarker,
        domEventHandlers: {
          mousedown(view, line) {
            const lineInfo = view.state.doc.lineAt(line.from);
            options.onToggleBreakpoint?.(lineInfo.number);
            return true;
          },
        },
      }),
      lineNumbers(),
      highlightActiveLine(),
      history(),
      bracketMatching(),
      StreamLanguage.define(lua),
      syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
      autocompletion({ override: [joyConnectCompletionSource] }),
      linter(null),
      lintGutter(),
      keymap.of([...defaultKeymap, ...historyKeymap, ...completionKeymap]),
      EditorView.contentAttributes.of({
        "aria-label": options.ariaLabel ?? "Lua script editor",
      }),
      readOnlyCompartment.of(EditorState.readOnly.of(Boolean(options.readonly))),
      EditorView.updateListener.of((update: ViewUpdate) => {
        if (update.docChanged && !syncingExternal) {
          options.onChange?.(update.state.doc.toString());
        }
      }),
    ],
  });

  const view = new EditorView({
    state,
    parent: options.parent,
    root: options.root,
  });

  if (options.breakpoints && options.breakpoints.length > 0) {
    view.dispatch({ effects: setBreakpointsEffect.of(options.breakpoints) });
  }
  if (options.activeLine && options.activeLine > 0) {
    view.dispatch({ effects: setActiveLineEffect.of(options.activeLine) });
  }
  if (options.findings && options.findings.length > 0) {
    view.dispatch(setDiagnostics(view.state, mapFindingsToDiagnostics(view.state, options.findings)));
  }

  return {
    updateDoc(value: string) {
      const current = view.state.doc.toString();
      if (current === value) {
        return;
      }
      syncingExternal = true;
      try {
        view.dispatch({
          changes: { from: 0, to: current.length, insert: value },
        });
      } finally {
        syncingExternal = false;
      }
    },
    setReadOnly(readonly: boolean) {
      view.dispatch({
        effects: readOnlyCompartment.reconfigure(EditorState.readOnly.of(readonly)),
      });
    },
    setBreakpoints(lines: readonly number[]) {
      view.dispatch({
        effects: setBreakpointsEffect.of(lines),
      });
    },
    setActiveLine(line: number | null) {
      const effects = [setActiveLineEffect.of(line)];
      if (line && line >= 1 && line <= view.state.doc.lines) {
        const lineInfo = view.state.doc.line(line);
        view.dispatch({
          effects,
          selection: { anchor: lineInfo.from },
        });
        return;
      }
      view.dispatch({ effects });
    },
    setDiagnostics(findings: readonly LintScriptFinding[]) {
      view.dispatch(setDiagnostics(view.state, mapFindingsToDiagnostics(view.state, findings)));
    },
    insertAtCursor(snippet: string) {
      const sel = view.state.selection.main;
      view.dispatch({
        changes: { from: sel.from, to: sel.to, insert: snippet },
        selection: { anchor: sel.from + snippet.length },
      });
      view.focus();
    },
    destroy() {
      view.destroy();
    },
  };
}
