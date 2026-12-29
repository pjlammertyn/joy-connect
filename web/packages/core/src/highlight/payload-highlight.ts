// SPDX-License-Identifier: MPL-2.0
// Zero-dependency, CSP-safe syntax highlighter for Viewer message payloads.
// Returns pure tokens rendered via Lit auto-escaped text nodes (no innerHTML/unsafeHTML).

import { isLikelyHL7 } from "../hl7/hl7-parser.js";

export type PayloadFormat = "hl7v2" | "json" | "xml" | "yaml" | "edi" | "csv" | "http" | "raw";

export type TokenKind =
  | "plain"
  | "seg"
  | "key"
  | "tag"
  | "attr"
  | "keyword"
  | "string"
  | "number"
  | "sep"
  | "subsep"
  | "punct"
  | "comment"
  | "match";

export interface HighlightToken {
  kind: TokenKind;
  text: string;
  match?: boolean;
}

export const MAX_HIGHLIGHT_CHARS = 100_000;
const MAX_MATCH_SPLITS = 400;

export function detectPayloadFormat(text: string, dataType?: string): PayloadFormat {
  const dt = (dataType ?? "").trim().toLowerCase();
  const trimmed = text.trimStart();

  if (dt) {
    if (dt.includes("hl7")) return "hl7v2";
    if (dt.includes("json")) return "json";
    if (dt.includes("xml") || dt.includes("soap") || dt.includes("cda")) return "xml";
    if (dt.includes("yaml") || dt.includes("yml")) return "yaml";
    if (dt.includes("edi") || dt.includes("x12") || dt.includes("edifact")) return "edi";
    if (dt.includes("csv") || dt.includes("tsv") || dt.includes("delimited")) return "csv";
    if (dt.includes("http")) return "http";
    if (dt.includes("fhir")) return trimmed.startsWith("<") ? "xml" : "json";
  }

  if (trimmed.length === 0) return "raw";
  if (isLikelyHL7(text) || /^MSH[^A-Za-z0-9\s]/.test(trimmed)) return "hl7v2";
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) return "json";
  if (trimmed.startsWith("<")) return "xml";
  if (/^(?:ISA\*|UNA|UNB\+)/.test(trimmed)) return "edi";
  if (/^(?:HTTP\/\d(?:\.\d)?\s+\d{3}|(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+\s+HTTP\/)/.test(trimmed)) {
    return "http";
  }
  if (looksLikeYaml(trimmed)) return "yaml";
  return "raw";
}

function looksLikeYaml(trimmed: string): boolean {
  if (/^---\s*(?:\r?\n|$)/.test(trimmed)) return true;
  const lines = trimmed.split(/\r?\n/, 12);
  let kvCount = 0;
  for (const line of lines) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    if (/^[A-Za-z_][A-Za-z0-9_.-]*\s*:(?:\s|$)/.test(t)) {
      kvCount++;
      if (kvCount >= 2) return true;
    }
  }
  return false;
}

function pushToken(out: HighlightToken[], kind: TokenKind, text: string): void {
  if (!text) return;
  const prev = out[out.length - 1];
  if (prev && prev.kind === kind && !prev.match) {
    prev.text += text;
    return;
  }
  out.push({ kind, text });
}

function tokenizeHL7(text: string): HighlightToken[] {
  const out: HighlightToken[] = [];
  const trimmed = text.trimStart();
  const hasMSH = trimmed.startsWith("MSH") && trimmed.length >= 4;
  const fieldSep = hasMSH ? trimmed[3]! : "|";
  let subSeps = "^~\\&";
  if (hasMSH && trimmed.length >= 8) {
    const encEnd = trimmed.indexOf(fieldSep, 4);
    const enc = encEnd > 4 ? trimmed.slice(4, encEnd) : trimmed.slice(4, 8);
    if (enc.length > 0 && enc.length <= 8 && !enc.includes("\n") && !enc.includes("\r")) {
      subSeps = enc;
    }
  }

  let i = 0;
  const len = text.length;
  while (i < len) {
    let lineEnd = len;
    const nl = text.indexOf("\n", i);
    const cr = text.indexOf("\r", i);
    if (nl >= 0 && (cr < 0 || nl < cr)) lineEnd = nl;
    else if (cr >= 0) lineEnd = cr;

    const line = text.slice(i, lineEnd);
    tokenizeHL7Line(out, line, fieldSep, subSeps);

    if (lineEnd < len) {
      if (text[lineEnd] === "\r" && text[lineEnd + 1] === "\n") {
        pushToken(out, "plain", "\r\n");
        i = lineEnd + 2;
      } else {
        pushToken(out, "plain", text[lineEnd]!);
        i = lineEnd + 1;
      }
    } else {
      i = len;
    }
  }
  return out;
}

function tokenizeHL7Line(out: HighlightToken[], line: string, fieldSep: string, subSeps: string): void {
  if (!line) return;
  let pos = 0;
  const segMatch = /^[A-Z][A-Z0-9]{2}/.exec(line);
  const isMSH = segMatch !== null && segMatch[0] === "MSH";
  if (segMatch && (line.length === 3 || line[3] === fieldSep)) {
    pushToken(out, "seg", segMatch[0]);
    pos = 3;
  }

  // Handle MSH-1 (field sep) and MSH-2 (encoding characters) specially.
  if (isMSH && pos < line.length && line[pos] === fieldSep) {
    pushToken(out, "sep", fieldSep);
    pos++;
    const nextSep = line.indexOf(fieldSep, pos);
    if (nextSep > pos && nextSep - pos <= 8) {
      pushToken(out, "keyword", line.slice(pos, nextSep));
      pos = nextSep;
    }
  }

  let runStart = pos;
  const flushRun = (end: number) => {
    if (end <= runStart) return;
    const chunk = line.slice(runStart, end);
    if (/^\d+(?:\.\d+)?$/.test(chunk)) {
      pushToken(out, "number", chunk);
    } else {
      pushToken(out, "plain", chunk);
    }
  };

  while (pos < line.length) {
    const ch = line[pos]!;
    if (ch === fieldSep) {
      flushRun(pos);
      pushToken(out, "sep", ch);
      pos++;
      runStart = pos;
    } else if (subSeps.includes(ch)) {
      flushRun(pos);
      pushToken(out, "subsep", ch);
      pos++;
      runStart = pos;
    } else {
      pos++;
    }
  }
  flushRun(pos);
}

function isDigitCode(c: number): boolean {
  return c >= 48 && c <= 57;
}

function isIdentStart(c: number): boolean {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
}

function isIdentChar(c: number): boolean {
  return isIdentStart(c) || isDigitCode(c) || c === 45;
}

function scanQuotedString(text: string, start: number, quote: string): number {
  let i = start + 1;
  const len = text.length;
  while (i < len) {
    const ch = text[i]!;
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === quote) return i + 1;
    i++;
  }
  return len;
}

function tokenizeJSON(text: string): HighlightToken[] {
  const out: HighlightToken[] = [];
  let i = 0;
  const len = text.length;
  while (i < len) {
    const ch = text[i]!;
    if (ch === '"') {
      const end = scanQuotedString(text, i, '"');
      let look = end;
      while (look < len && (text[look] === " " || text[look] === "\t" || text[look] === "\r" || text[look] === "\n")) {
        look++;
      }
      pushToken(out, text[look] === ":" ? "key" : "string", text.slice(i, end));
      i = end;
      continue;
    }
    if (ch === "{" || ch === "}" || ch === "[" || ch === "]" || ch === ":" || ch === ",") {
      pushToken(out, "punct", ch);
      i++;
      continue;
    }
    if (ch === "-" || isDigitCode(ch.charCodeAt(0))) {
      let end = i + 1;
      while (end < len && /[0-9.eE+-]/.test(text[end]!)) end++;
      const num = text.slice(i, end);
      if (/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(num)) {
        pushToken(out, "number", num);
      } else {
        pushToken(out, "plain", num);
      }
      i = end;
      continue;
    }
    if (isIdentStart(ch.charCodeAt(0))) {
      let end = i + 1;
      while (end < len && isIdentChar(text.charCodeAt(end))) end++;
      const word = text.slice(i, end);
      pushToken(out, word === "true" || word === "false" || word === "null" ? "keyword" : "plain", word);
      i = end;
      continue;
    }
    let end = i + 1;
    while (end < len && text[end] === " ") end++;
    pushToken(out, "plain", text.slice(i, end));
    i = end;
  }
  return out;
}

function tokenizeXML(text: string): HighlightToken[] {
  const out: HighlightToken[] = [];
  let i = 0;
  const len = text.length;
  while (i < len) {
    if (text.startsWith("<!--", i)) {
      const endIdx = text.indexOf("-->", i + 4);
      const end = endIdx >= 0 ? endIdx + 3 : len;
      pushToken(out, "comment", text.slice(i, end));
      i = end;
      continue;
    }
    if (text.startsWith("<![CDATA[", i)) {
      const endIdx = text.indexOf("]]>", i + 9);
      const end = endIdx >= 0 ? endIdx + 3 : len;
      pushToken(out, "string", text.slice(i, end));
      i = end;
      continue;
    }
    if (text.startsWith("<?", i)) {
      const endIdx = text.indexOf("?>", i + 2);
      const end = endIdx >= 0 ? endIdx + 2 : len;
      pushToken(out, "keyword", text.slice(i, end));
      i = end;
      continue;
    }
    if (text.startsWith("<!", i)) {
      const endIdx = text.indexOf(">", i + 2);
      const end = endIdx >= 0 ? endIdx + 1 : len;
      pushToken(out, "keyword", text.slice(i, end));
      i = end;
      continue;
    }
    if (text[i] === "<") {
      if (text[i + 1] === "/") {
        pushToken(out, "punct", "</");
        i += 2;
      } else {
        pushToken(out, "punct", "<");
        i++;
      }
      // Tag name
      let nameEnd = i;
      while (nameEnd < len && /[^\s/>=]/.test(text[nameEnd]!)) nameEnd++;
      if (nameEnd > i) {
        pushToken(out, "tag", text.slice(i, nameEnd));
        i = nameEnd;
      }
      // Attributes until > or />
      while (i < len) {
        const ch = text[i]!;
        if (ch === ">") {
          pushToken(out, "punct", ">");
          i++;
          break;
        }
        if (ch === "/" && text[i + 1] === ">") {
          pushToken(out, "punct", "/>");
          i += 2;
          break;
        }
        if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
          let wsEnd = i + 1;
          while (wsEnd < len && /\s/.test(text[wsEnd]!)) wsEnd++;
          pushToken(out, "plain", text.slice(i, wsEnd));
          i = wsEnd;
          continue;
        }
        if (ch === "=") {
          pushToken(out, "punct", "=");
          i++;
          continue;
        }
        if (ch === '"' || ch === "'") {
          const end = scanQuotedString(text, i, ch);
          pushToken(out, "string", text.slice(i, end));
          i = end;
          continue;
        }
        let attrEnd = i + 1;
        while (attrEnd < len && /[^\s=/>"']/.test(text[attrEnd]!)) attrEnd++;
        pushToken(out, "attr", text.slice(i, attrEnd));
        i = attrEnd;
      }
      continue;
    }
    if (text[i] === "&") {
      const semi = text.indexOf(";", i + 1);
      if (semi > i + 1 && semi - i <= 12 && /^&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);$/.test(text.slice(i, semi + 1))) {
        pushToken(out, "keyword", text.slice(i, semi + 1));
        i = semi + 1;
        continue;
      }
    }
    let next = i + 1;
    while (next < len && text[next] !== "<" && text[next] !== "&") next++;
    pushToken(out, "plain", text.slice(i, next));
    i = next;
  }
  return out;
}

function tokenizeYamlScalar(out: HighlightToken[], raw: string): void {
  if (!raw) return;
  let commentIdx = -1;
  let inQuote = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (inQuote) {
      if (ch === "\\" && inQuote === '"') {
        i++;
      } else if (ch === inQuote) {
        inQuote = "";
      }
    } else if (ch === '"' || ch === "'") {
      inQuote = ch;
    } else if (ch === "#" && (i === 0 || raw[i - 1] === " " || raw[i - 1] === "\t")) {
      commentIdx = i;
      break;
    }
  }
  const valuePart = commentIdx >= 0 ? raw.slice(0, commentIdx) : raw;
  const commentPart = commentIdx >= 0 ? raw.slice(commentIdx) : "";

  const leadLen = valuePart.length - valuePart.trimStart().length;
  const lead = valuePart.slice(0, leadLen);
  const rest = valuePart.slice(leadLen);
  const trailStart = rest.trimEnd().length;
  const core = rest.slice(0, trailStart);
  const trail = rest.slice(trailStart);

  pushToken(out, "plain", lead);
  if (core) {
    if ((core.startsWith('"') && core.endsWith('"')) || (core.startsWith("'") && core.endsWith("'"))) {
      pushToken(out, "string", core);
    } else if (/^(?:true|false|null|yes|no|~)$/i.test(core)) {
      pushToken(out, "keyword", core);
    } else if (/^-?\d+(?:\.\d+)?$/.test(core)) {
      pushToken(out, "number", core);
    } else {
      pushToken(out, "plain", core);
    }
  }
  pushToken(out, "plain", trail);
  if (commentPart) pushToken(out, "comment", commentPart);
}

function tokenizeYAML(text: string): HighlightToken[] {
  const out: HighlightToken[] = [];
  const lines = text.split(/(\r?\n)/);
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx]!;
    if (idx % 2 === 1) {
      pushToken(out, "plain", line);
      continue;
    }
    if (!line) continue;
    if (/^\s*(?:---|\.\.\.)\s*$/.test(line)) {
      pushToken(out, "punct", line);
      continue;
    }
    if (/^\s*#/.test(line)) {
      pushToken(out, "comment", line);
      continue;
    }
    let rem = line;
    const indentMatch = /^(\s*)(-\s+)?/.exec(rem);
    if (indentMatch) {
      pushToken(out, "plain", indentMatch[1] ?? "");
      if (indentMatch[2]) pushToken(out, "punct", indentMatch[2]);
      rem = rem.slice(indentMatch[0].length);
    }
    const kvMatch = /^([^:\s][^:]*?)(:)(?=\s|$)(.*)$/.exec(rem);
    if (kvMatch) {
      pushToken(out, "key", kvMatch[1]!);
      pushToken(out, "punct", ":");
      tokenizeYamlScalar(out, kvMatch[3] ?? "");
    } else {
      tokenizeYamlScalar(out, rem);
    }
  }
  return out;
}

function tokenizeEDI(text: string): HighlightToken[] {
  const out: HighlightToken[] = [];
  const trimmed = text.trimStart();
  const isX12 = trimmed.startsWith("ISA") && trimmed.length >= 4;
  const elemSep = isX12 ? trimmed[3]! : "+";
  const segTerm = isX12 ? "~" : "'";
  const compSep = isX12 ? (trimmed.length >= 105 ? trimmed[104]! : ":") : ":";

  let atSegStart = true;
  let i = 0;
  const len = text.length;
  while (i < len) {
    const ch = text[i]!;
    if (ch === "\r" || ch === "\n") {
      pushToken(out, "plain", ch);
      atSegStart = true;
      i++;
      continue;
    }
    if (ch === segTerm) {
      pushToken(out, "sep", ch);
      atSegStart = true;
      i++;
      continue;
    }
    if (ch === elemSep) {
      pushToken(out, "sep", ch);
      atSegStart = false;
      i++;
      continue;
    }
    if (ch === compSep) {
      pushToken(out, "subsep", ch);
      atSegStart = false;
      i++;
      continue;
    }
    let end = i + 1;
    while (
      end < len &&
      text[end] !== "\r" &&
      text[end] !== "\n" &&
      text[end] !== segTerm &&
      text[end] !== elemSep &&
      text[end] !== compSep
    ) {
      end++;
    }
    const chunk = text.slice(i, end);
    if (atSegStart && /^[A-Z][A-Z0-9]{1,3}$/.test(chunk)) {
      pushToken(out, "seg", chunk);
    } else if (/^\d+(?:\.\d+)?$/.test(chunk)) {
      pushToken(out, "number", chunk);
    } else {
      pushToken(out, "plain", chunk);
    }
    atSegStart = false;
    i = end;
  }
  return out;
}

function detectCsvDelim(firstLine: string, dataType?: string): string {
  const dt = (dataType ?? "").toLowerCase();
  if (dt.includes("tsv")) return "\t";
  let commas = 0;
  let semis = 0;
  let tabs = 0;
  for (let i = 0; i < firstLine.length; i++) {
    const ch = firstLine[i];
    if (ch === ",") commas++;
    else if (ch === ";") semis++;
    else if (ch === "\t") tabs++;
  }
  if (tabs >= commas && tabs >= semis && tabs > 0) return "\t";
  if (semis > commas) return ";";
  return ",";
}

function tokenizeCSV(text: string, dataType?: string): HighlightToken[] {
  const out: HighlightToken[] = [];
  const firstNl = text.search(/\r?\n/);
  const firstLine = firstNl >= 0 ? text.slice(0, firstNl) : text;
  const delim = detectCsvDelim(firstLine, dataType);
  let rowIdx = 0;
  let i = 0;
  const len = text.length;
  while (i < len) {
    const ch = text[i]!;
    if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && text[i + 1] === "\n") {
        pushToken(out, "plain", "\r\n");
        i += 2;
      } else {
        pushToken(out, "plain", ch);
        i++;
      }
      rowIdx++;
      continue;
    }
    if (ch === delim) {
      pushToken(out, "sep", ch);
      i++;
      continue;
    }
    if (ch === '"') {
      let end = i + 1;
      while (end < len) {
        if (text[end] === '"') {
          if (text[end + 1] === '"') {
            end += 2;
            continue;
          }
          end++;
          break;
        }
        end++;
      }
      pushToken(out, rowIdx === 0 ? "key" : "string", text.slice(i, end));
      i = end;
      continue;
    }
    let end = i + 1;
    while (end < len && text[end] !== delim && text[end] !== "\r" && text[end] !== "\n") end++;
    const cell = text.slice(i, end);
    if (rowIdx === 0) {
      pushToken(out, "key", cell);
    } else if (/^-?\d+(?:\.\d+)?$/.test(cell.trim())) {
      pushToken(out, "number", cell);
    } else {
      pushToken(out, "plain", cell);
    }
    i = end;
  }
  return out;
}

function tokenizeHTTP(text: string): HighlightToken[] {
  const out: HighlightToken[] = [];
  const parts = text.split(/(\r?\n)/);
  let inBody = false;
  let lineIdx = 0;
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i]!;
    if (i % 2 === 1) {
      pushToken(out, "plain", part);
      continue;
    }
    if (!inBody && part === "") {
      inBody = true;
      continue;
    }
    if (lineIdx === 0) {
      const sp = part.indexOf(" ");
      if (sp > 0) {
        pushToken(out, "keyword", part.slice(0, sp));
        pushToken(out, "plain", part.slice(sp));
      } else {
        pushToken(out, "keyword", part);
      }
    } else if (!inBody) {
      const colon = part.indexOf(":");
      if (colon > 0) {
        pushToken(out, "key", part.slice(0, colon));
        pushToken(out, "punct", ":");
        pushToken(out, "plain", part.slice(colon + 1));
      } else {
        pushToken(out, "plain", part);
      }
    } else {
      const bodyFormat = detectPayloadFormat(parts.slice(i).join(""));
      if (bodyFormat !== "raw" && bodyFormat !== "http") {
        const bodyTokens = tokenizeByFormat(parts.slice(i).join(""), bodyFormat);
        for (const bt of bodyTokens) out.push(bt);
        break;
      }
      pushToken(out, "plain", part);
    }
    lineIdx++;
  }
  return out;
}

function tokenizeByFormat(text: string, format: PayloadFormat, dataType?: string): HighlightToken[] {
  switch (format) {
    case "hl7v2":
      return tokenizeHL7(text);
    case "json":
      return tokenizeJSON(text);
    case "xml":
      return tokenizeXML(text);
    case "yaml":
      return tokenizeYAML(text);
    case "edi":
      return tokenizeEDI(text);
    case "csv":
      return tokenizeCSV(text, dataType);
    case "http":
      return tokenizeHTTP(text);
    default:
      return [{ kind: "plain", text }];
  }
}

function applySearchHighlights(tokens: HighlightToken[], searchTerms: string[]): HighlightToken[] {
  const needles = Array.from(
    new Set(searchTerms.map((t) => t.trim().toLowerCase()).filter((t) => t.length > 0)),
  ).sort((a, b) => b.length - a.length);
  if (needles.length === 0) return tokens;

  const out: HighlightToken[] = [];
  let splits = 0;
  for (const tok of tokens) {
    if (splits >= MAX_MATCH_SPLITS) {
      out.push(tok);
      continue;
    }
    const lower = tok.text.toLowerCase();
    let pos = 0;
    let foundAny = false;
    while (pos < tok.text.length && splits < MAX_MATCH_SPLITS) {
      let bestIdx = -1;
      let bestLen = 0;
      for (const n of needles) {
        const idx = lower.indexOf(n, pos);
        if (idx >= 0 && (bestIdx < 0 || idx < bestIdx || (idx === bestIdx && n.length > bestLen))) {
          bestIdx = idx;
          bestLen = n.length;
        }
      }
      if (bestIdx < 0) break;
      foundAny = true;
      if (bestIdx > pos) {
        out.push({ kind: tok.kind, text: tok.text.slice(pos, bestIdx) });
      }
      out.push({ kind: tok.kind, text: tok.text.slice(bestIdx, bestIdx + bestLen), match: true });
      splits++;
      pos = bestIdx + bestLen;
    }
    if (!foundAny) {
      out.push(tok);
    } else if (pos < tok.text.length) {
      out.push({ kind: tok.kind, text: tok.text.slice(pos) });
    }
  }
  return out;
}

export function tokenizePayload(text: string, dataType?: string, searchTerms?: string[]): HighlightToken[] {
  if (!text) return [];
  const head = text.length > MAX_HIGHLIGHT_CHARS ? text.slice(0, MAX_HIGHLIGHT_CHARS) : text;
  const tail = text.length > MAX_HIGHLIGHT_CHARS ? text.slice(MAX_HIGHLIGHT_CHARS) : "";
  const format = detectPayloadFormat(head, dataType);
  const tokens = tokenizeByFormat(head, format, dataType);
  if (tail) {
    pushToken(tokens, "plain", tail);
  }
  if (searchTerms && searchTerms.length > 0) {
    return applySearchHighlights(tokens, searchTerms);
  }
  return tokens;
}
