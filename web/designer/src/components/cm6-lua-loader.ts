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
import { javascript } from "@codemirror/legacy-modes/mode/javascript";
import { lua } from "@codemirror/legacy-modes/mode/lua";
import { yaml } from "@codemirror/legacy-modes/mode/yaml";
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
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
  type DecorationSet,
  type ViewUpdate,
} from "@codemirror/view";
import type { LintScriptFinding } from "../../../packages/core/src/index.js";

export const JC_LUA_SNIPPET_MIME = "application/x-jc-lua-snippet";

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
  { label: "hl7.parse", type: "function", info: "Parse raw HL7 v2 string into a document" },
  { label: "hl7.ack", type: "function", info: "Build HL7 v2 ACK/NACK document: hl7.ack(doc, \"AA\"|\"AE\"|\"AR\", text)" },
  { label: "hl7.now", type: "function", info: "Current UTC timestamp as HL7 TS object" },
  { label: "hl7.format", type: "function", info: "Format datetime or unix timestamp as HL7 TS string" },
  { label: "hl7.datetime", type: "function", info: "Format/parse HL7 TS timestamp" },
  { label: "kv.get", type: "function", info: "Read persistent flow-scoped KV value" },
  { label: "kv.set", type: "function", info: "Write persistent flow-scoped KV value" },
  { label: "kv.incr", type: "function", info: "Atomically increment persistent flow-scoped counter" },
  { label: "kv.delete", type: "function", info: "Delete persistent flow-scoped KV entry" },
  { label: "ctx.cursor", type: "property", info: "Persistent script-source checkpoint cursor table" },
  { label: "ctx.emit", type: "method", info: "Emit a message from script-source poll(ctx)" },
  { label: "ctx.commit", type: "method", info: "Persist checkpoint cursor table from script-source poll(ctx)" },
  { label: "ctx.set_interval_ms", type: "method", info: "Override next script-source poll interval in ms (10..3600000)" },
  { label: "convert.hl7_to_xml", type: "function", info: "Convert HL7 v2 message into XML" },
  { label: "convert.xml_to_hl7", type: "function", info: "Convert XML document into HL7 v2" },
  { label: "convert.hl7_to_json", type: "function", info: "Convert HL7 v2 message into JSON" },
  { label: "convert.xml_to_json", type: "function", info: "Convert XML document into JSON" },
  { label: "convert.json_to_xml", type: "function", info: "Convert JSON document into XML" },
  { label: "csv.parse", type: "function", info: "Parse CSV/delimited string into Lua table rows" },
  { label: "csv.encode", type: "function", info: "Encode 2D Lua array table to CSV string" },
  { label: "text.trim", type: "function", info: "Trim leading and trailing whitespace" },
  { label: "text.split", type: "function", info: "Split string by delimiter" },
  { label: "validate.not_empty", type: "function", info: "Return true if string has non-whitespace text" },
  { label: "template.render", type: "function", info: "Render ${key|default} template with Lua table" },
  { label: "regexp.match", type: "function", info: "Match RE2 regular expression" },
  { label: "regexp.gsub", type: "function", info: "Replace RE2 regular expression matches" },
  { label: "time.now", type: "function", info: "Current UTC timestamp from deterministic clock" },
  { label: "time.format", type: "function", info: "Format timestamp string" },
  { label: "utf8.sub", type: "function", info: "UTF-8 safe substring" },
  { label: "base64.encode", type: "function", info: "Base64 encode string" },
  { label: "hash.sha256", type: "function", info: "Compute SHA-256 hex digest" },
  { label: "uuid.v4", type: "function", info: "Generate deterministic/random UUID v4" },
  { label: "alert.emit", type: "function", info: "Emit operational alert: alert.emit(severity, code, message)" },
  { label: "metrics.inc", type: "function", info: "Increment custom counter metric" },
  { label: "fhir.validate", type: "function", info: "Validate FHIR resource" },
  { label: "dicom.deidentify", type: "function", info: "Apply DICOM Basic Application Confidentiality Profile" },
  { label: "dicom.worklist", type: "function", info: "Query/build DICOM Modality Worklist items" },
  { label: "db.open", type: "function", info: "Open granted database connection profile" },
  { label: "http.request", type: "function", info: "Perform allow-listed HTTP request via profile" },
  { label: "soap.call", type: "function", info: "Invoke SOAP action via granted profile" },
  { label: "graphql.query", type: "function", info: "Execute GraphQL query via granted HTTP profile" },
  { label: "mail.send", type: "function", info: "Send email via granted SMTP profile" },
  { label: "file.read", type: "function", info: "Read file relative to granted file profile" },
  { label: "file.write", type: "function", info: "Write file relative to granted file profile" },
];

export const JOY_CONNECT_JS_COMPLETIONS: readonly Completion[] = [
  { label: "msg.get", type: "method", info: 'Read segment/field/component by canonical path, e.g. msg.get("PID.5.1")' },
  { label: "msg.set", type: "method", info: 'Set segment/field/component value, e.g. msg.set("PID.5.1", "SMITH")' },
  { label: "msg.get_all", type: "method", info: "Read all repeated occurrences at path as an array" },
  { label: "msg.delete", type: "method", info: "Delete field or segment at path" },
  { label: "msg.exists", type: "method", info: "Check whether path exists and is non-empty" },
  { label: "msg.count", type: "method", info: "Count repeated segments or fields at path" },
  { label: "msg.each", type: "method", info: "Iterate segments matching prefix" },
  { label: "msg.clone", type: "method", info: "Clone current message instance" },
  { label: "msg.to_string", type: "method", info: "Serialize message to wire format" },
  { label: "msg.add_segment", type: "method", info: 'Append a new segment, e.g. msg.add_segment("NTE")' },
  { label: "msg.remove_segment", type: "method", info: "Remove segment by name/index" },
  { label: "msg.ack", type: "method", info: 'Build HL7 v2 ACK document, e.g. msg.ack("AA", "Accepted")' },
  { label: "msg.to_object", type: "method", info: "Convert JSON document to plain JavaScript object" },
  { label: "msg.from_object", type: "method", info: "Replace JSON document content from plain JavaScript object" },
  { label: "ctx.message_id", type: "property", info: "Current message identifier" },
  { label: "ctx.flow_id", type: "property", info: "Current flow identifier" },
  { label: "ctx.flow_name", type: "property", info: "Current flow display name" },
  { label: "ctx.connector_name", type: "property", info: "Current connector/node identifier" },
  { label: "ctx.source_map.get", type: "method", info: "Read immutable source map entry" },
  { label: "ctx.flow_map.get", type: "method", info: "Read flow-scoped map entry" },
  { label: "ctx.flow_map.set", type: "method", info: "Write flow-scoped map entry" },
  { label: "ctx.connector_map.get", type: "method", info: "Read connector-scoped map entry" },
  { label: "ctx.connector_map.set", type: "method", info: "Write connector-scoped map entry" },
  { label: "ctx.global_flow_map.get", type: "method", info: "Read shared in-memory flow map entry" },
  { label: "ctx.global_flow_map.set", type: "method", info: "Write shared in-memory flow map entry" },
  { label: "ctx.metadata.set", type: "method", info: "Set declared indexed metadata column value" },
  { label: "ctx.log.debug", type: "method", info: "Emit structured debug log message" },
  { label: "ctx.log.info", type: "method", info: "Emit structured info log message" },
  { label: "ctx.log.warn", type: "method", info: "Emit structured warning log message" },
  { label: "ctx.log.error", type: "method", info: "Emit structured error log message" },
  { label: "ctx.cursor", type: "property", info: "Persistent script-source checkpoint cursor object" },
  { label: "ctx.emit", type: "method", info: "Emit a message from script-source poll(ctx)" },
  { label: "ctx.commit", type: "method", info: "Persist checkpoint cursor object from script-source poll(ctx)" },
  { label: "ctx.set_interval_ms", type: "method", info: "Override next script-source poll interval in ms (10..3600000)" },
  { label: "lookup.get", type: "function", info: "Query read-only lookup table row" },
  { label: "lookup.has", type: "function", info: "Check whether lookup table contains key" },
  { label: "json.decode", type: "function", info: "Decode JSON string to JS value" },
  { label: "json.encode", type: "function", info: "Encode JS value to JSON string" },
  { label: "xml.parse", type: "function", info: "Parse XML document" },
  { label: "xml.serialize", type: "function", info: "Serialize XML document" },
  { label: "xml.xpath", type: "function", info: "Evaluate XPath expression on parsed XML" },
  { label: "hl7.parse", type: "function", info: "Parse raw HL7 v2 string into a document" },
  { label: "hl7.new", type: "function", info: "Create a new empty HL7 v2 document" },
  { label: "hl7.ack", type: "function", info: 'Build HL7 v2 ACK/NACK document: hl7.ack(doc, "AA"|"AE"|"AR", text)' },
  { label: "hl7.now", type: "function", info: "Current UTC timestamp as HL7 TS object" },
  { label: "hl7.format", type: "function", info: "Format datetime or unix timestamp as HL7 TS string" },
  { label: "hl7.datetime", type: "function", info: "Format/parse HL7 TS timestamp" },
  { label: "convert.hl7_to_xml", type: "function", info: "Convert HL7 v2 message into XML" },
  { label: "convert.xml_to_hl7", type: "function", info: "Convert XML document into HL7 v2" },
  { label: "convert.hl7_to_json", type: "function", info: "Convert HL7 v2 message into JSON" },
  { label: "convert.xml_to_json", type: "function", info: "Convert XML document into JSON" },
  { label: "convert.json_to_xml", type: "function", info: "Convert JSON document into XML" },
  { label: "regexp.match", type: "function", info: "Match RE2 regular expression and return capture object" },
  { label: "regexp.find_all", type: "function", info: "Find all RE2 regular expression matches" },
  { label: "regexp.gsub", type: "function", info: "Replace RE2 regular expression matches" },
  { label: "regexp.test", type: "function", info: "Test whether RE2 regular expression matches" },
  { label: "time.now", type: "function", info: "Current UTC timestamp from deterministic clock" },
  { label: "time.parse", type: "function", info: "Parse timestamp string with layout" },
  { label: "time.zone", type: "function", info: "Load IANA timezone location" },
  { label: "utf8.len", type: "function", info: "UTF-8 rune length" },
  { label: "utf8.upper", type: "function", info: "Unicode uppercase transform" },
  { label: "utf8.lower", type: "function", info: "Unicode lowercase transform" },
  { label: "base64.encode", type: "function", info: "Base64 encode string" },
  { label: "base64.decode", type: "function", info: "Base64 decode string" },
  { label: "hex.encode", type: "function", info: "Hex encode string" },
  { label: "hex.decode", type: "function", info: "Hex decode string" },
  { label: "hash.sha256", type: "function", info: "Compute SHA-256 hex digest" },
  { label: "hash.hmac_sha256", type: "function", info: "Compute HMAC-SHA256 hex digest" },
  { label: "uuid.v4", type: "function", info: "Generate random UUID v4" },
  { label: "uuid.v7", type: "function", info: "Generate time-ordered UUID v7" },
  { label: "template.render", type: "function", info: "Render ${key|default} template with object" },
  { label: "require", type: "function", info: "Import published JavaScript library module" },
];

function makeCompletionSource(lang: "lua" | "js") {
  const options = lang === "js" ? JOY_CONNECT_JS_COMPLETIONS : JOY_CONNECT_COMPLETIONS;
  return (context: CompletionContext): CompletionResult | null => {
    const word = context.matchBefore(/[\w.:]+/);
    if (!word || (word.from === word.to && !context.explicit)) {
      return null;
    }
    return {
      from: word.from,
      options: [...options],
    };
  };
}

function modeForLanguage(lang: "lua" | "js" | "yaml") {
  if (lang === "yaml") return yaml;
  if (lang === "js") return javascript;
  return lua;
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
    height: "var(--jc-editor-height, 420px)",
    minHeight: "var(--jc-editor-min-height, 280px)",
    maxHeight: "var(--jc-editor-max-height, 78dvh)",
    flex: "var(--jc-editor-flex, 0 0 auto)",
    resize: "var(--jc-editor-resize, vertical)",
    overflow: "hidden",
    display: "flex",
    flexDirection: "column",
    fontSize: "13px",
    fontFamily: "var(--jc-font-mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace)",
    border: "1px solid var(--jc-border, #d0d7de)",
    borderRadius: "var(--jc-radius-md, 6px)",
    backgroundColor: "var(--jc-surface, #ffffff)",
    color: "var(--jc-text, #1f2328)",
  },
  ".cm-scroller": {
    flex: "1 1 auto",
    minHeight: "0",
    overflow: "auto",
    lineHeight: "1.5",
  },
  ".cm-gutters": {
    backgroundColor: "var(--jc-surface-2, #edf1f7)",
    borderRight: "1px solid var(--jc-border, #d0d7de)",
    color: "var(--jc-text-muted, #57606a)",
    userSelect: "none",
  },
  ".cm-lineNumbers .cm-gutterElement": {
    padding: "0 10px 0 8px",
    minWidth: "3.2em",
    fontVariantNumeric: "tabular-nums",
  },
  ".cm-activeLine": {
    backgroundColor: "color-mix(in srgb, var(--jc-accent, #0f5bd8) 6%, transparent)",
  },
  ".cm-activeLineGutter": {
    backgroundColor: "color-mix(in srgb, var(--jc-accent, #0f5bd8) 10%, transparent)",
    color: "var(--jc-text, #131b29)",
    fontWeight: "600",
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
  ".cm-breakpoint-gutter .cm-gutterElement:empty:hover::after": {
    content: '"●"',
    color: "color-mix(in srgb, var(--jc-danger, #cf222e) 40%, transparent)",
    fontSize: "12px",
    lineHeight: "1",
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
  "&.cm-drop-target": {
    outline: "2px dashed var(--jc-accent, #0f5bd8)",
    outlineOffset: "-2px",
    backgroundColor: "color-mix(in srgb, var(--jc-accent, #0f5bd8) 5%, var(--jc-surface, #ffffff))",
  },
});

function indentSnippetForLine(view: EditorView, pos: number, snippet: string): string {
  if (!snippet.includes("\n")) return snippet;
  const line = view.state.doc.lineAt(pos);
  const leadingMatch = /^[ \t]*/.exec(line.text);
  const indent = leadingMatch ? leadingMatch[0] : "";
  if (!indent) return snippet;
  const parts = snippet.split("\n");
  return parts
    .map((part, idx) => (idx === 0 || part.length === 0 ? part : indent + part))
    .join("\n");
}

function hasSnippetMime(event: DragEvent): boolean {
  const types = event.dataTransfer?.types;
  if (!types) return false;
  return Array.from(types).includes(JC_LUA_SNIPPET_MIME);
}

export interface LuaEditorOptions {
  parent: HTMLElement;
  root?: ShadowRoot | Document;
  value: string;
  language?: "lua" | "js" | "yaml";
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
  setLanguage(language: "lua" | "js" | "yaml"): void;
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
  const initialLang: "lua" | "js" | "yaml" = options.language ?? "lua";
  const isYaml = initialLang === "yaml";
  const readOnlyCompartment = new Compartment();
  const languageCompartment = new Compartment();
  const completionCompartment = new Compartment();
  let syncingExternal = false;

  const extensions = [
    editorTheme,
    ...(isYaml
      ? [lineNumbers()]
      : [
          breakpointField,
          activeLineField,
          EditorView.theme({
            ".cm-lineNumbers .cm-gutterElement": {
              cursor: "pointer",
            },
          }),
          gutter({
            class: "cm-breakpoint-gutter",
            renderEmptyElements: true,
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
          lineNumbers({
            domEventHandlers: {
              mousedown(view, line) {
                const lineInfo = view.state.doc.lineAt(line.from);
                options.onToggleBreakpoint?.(lineInfo.number);
                return true;
              },
            },
          }),
        ]),
    highlightActiveLineGutter(),
    highlightActiveLine(),
    bracketMatching(),
    languageCompartment.of(StreamLanguage.define(modeForLanguage(initialLang))),
    syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
    ...(isYaml
      ? []
      : [
          history(),
          completionCompartment.of(
            autocompletion({ override: [makeCompletionSource(initialLang === "js" ? "js" : "lua")] }),
          ),
          linter(null),
          lintGutter(),
          keymap.of([...defaultKeymap, ...historyKeymap, ...completionKeymap]),
        ]),
    EditorView.contentAttributes.of({
      "aria-label":
        options.ariaLabel ??
        (isYaml ? "YAML configuration" : initialLang === "js" ? "JavaScript script editor" : "Lua script editor"),
    }),
    ...(isYaml
      ? []
      : [
          EditorView.domEventHandlers({
            dragover(event, view) {
              if (view.state.readOnly || !hasSnippetMime(event)) {
                return false;
              }
              event.preventDefault();
              if (event.dataTransfer) {
                event.dataTransfer.dropEffect = "copy";
              }
              view.dom.classList.add("cm-drop-target");
              const pos = view.posAtCoords({ x: event.clientX, y: event.clientY });
              if (pos !== null && view.state.selection.main.head !== pos) {
                view.dispatch({ selection: { anchor: pos } });
              }
              return true;
            },
            dragleave(event, view) {
              const related = event.relatedTarget as Node | null;
              if (!related || !view.dom.contains(related)) {
                view.dom.classList.remove("cm-drop-target");
              }
              return false;
            },
            drop(event, view) {
              view.dom.classList.remove("cm-drop-target");
              if (view.state.readOnly || !hasSnippetMime(event)) {
                return false;
              }
              const raw = event.dataTransfer?.getData(JC_LUA_SNIPPET_MIME) ?? "";
              if (!raw) {
                return false;
              }
              event.preventDefault();
              event.stopPropagation();
              const dropPos = view.posAtCoords({ x: event.clientX, y: event.clientY }) ?? view.state.selection.main.from;
              const inserted = indentSnippetForLine(view, dropPos, raw);
              view.dispatch({
                changes: { from: dropPos, to: dropPos, insert: inserted },
                selection: { anchor: dropPos + inserted.length },
              });
              view.focus();
              return true;
            },
          }),
        ]),
    readOnlyCompartment.of(EditorState.readOnly.of(Boolean(options.readonly))),
    EditorView.updateListener.of((update: ViewUpdate) => {
      if (update.docChanged && !syncingExternal) {
        options.onChange?.(update.state.doc.toString());
      }
    }),
  ];

  const state = EditorState.create({
    doc: options.value,
    extensions,
  });

  const view = new EditorView({
    state,
    parent: options.parent,
    root: options.root,
  });

  if (!isYaml && options.breakpoints && options.breakpoints.length > 0) {
    view.dispatch({ effects: setBreakpointsEffect.of(options.breakpoints) });
  }
  if (!isYaml && options.activeLine && options.activeLine > 0) {
    view.dispatch({ effects: setActiveLineEffect.of(options.activeLine) });
  }
  if (!isYaml && options.findings && options.findings.length > 0) {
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
    setLanguage(language: "lua" | "js" | "yaml") {
      const effects = [languageCompartment.reconfigure(StreamLanguage.define(modeForLanguage(language)))];
      if (!isYaml && language !== "yaml") {
        effects.push(
          completionCompartment.reconfigure(
            autocompletion({ override: [makeCompletionSource(language === "js" ? "js" : "lua")] }),
          ),
        );
      }
      view.dispatch({ effects });
    },
    setReadOnly(readonly: boolean) {
      view.dispatch({
        effects: readOnlyCompartment.reconfigure(EditorState.readOnly.of(readonly)),
      });
    },
    setBreakpoints(lines: readonly number[]) {
      if (isYaml) return;
      view.dispatch({
        effects: setBreakpointsEffect.of(lines),
      });
    },
    setActiveLine(line: number | null) {
      if (isYaml) return;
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
      if (isYaml) return;
      view.dispatch(setDiagnostics(view.state, mapFindingsToDiagnostics(view.state, findings)));
    },
    insertAtCursor(snippet: string) {
      const sel = view.state.selection.main;
      const inserted = indentSnippetForLine(view, sel.from, snippet);
      view.dispatch({
        changes: { from: sel.from, to: sel.to, insert: inserted },
        selection: { anchor: sel.from + inserted.length },
      });
      view.focus();
    },
    destroy() {
      view.destroy();
    },
  };
}
