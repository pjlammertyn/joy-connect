// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import {
  detectPayloadFormat,
  MAX_HIGHLIGHT_CHARS,
  tokenizePayload,
} from "./payload-highlight.js";

function joinTokens(tokens: { text: string }[]): string {
  return tokens.map((t) => t.text).join("");
}

describe("detectPayloadFormat", () => {
  it("respects explicit dataType hints", () => {
    expect(detectPayloadFormat("anything", "hl7v2")).toBe("hl7v2");
    expect(detectPayloadFormat("anything", "application/json")).toBe("json");
    expect(detectPayloadFormat("anything", "soap+xml")).toBe("xml");
    expect(detectPayloadFormat("anything", "cda")).toBe("xml");
    expect(detectPayloadFormat("anything", "yaml")).toBe("yaml");
    expect(detectPayloadFormat("anything", "x12")).toBe("edi");
    expect(detectPayloadFormat("anything", "edifact")).toBe("edi");
    expect(detectPayloadFormat("anything", "csv")).toBe("csv");
    expect(detectPayloadFormat("anything", "tsv")).toBe("csv");
    expect(detectPayloadFormat('{"resourceType":"Patient"}', "fhir")).toBe("json");
    expect(detectPayloadFormat("<Patient/>", "fhir")).toBe("xml");
  });

  it("sniffs formats from payload content when dataType is missing or raw", () => {
    expect(detectPayloadFormat("MSH|^~\\&|A|B|C|D|20261229||ADT^A01|1|P|2.5.1\rPID|1||MRN1")).toBe("hl7v2");
    expect(detectPayloadFormat('{"ok": true}')).toBe("json");
    expect(detectPayloadFormat('[{"id": 1}]')).toBe("json");
    expect(detectPayloadFormat('<?xml version="1.0"?><root/>')).toBe("xml");
    expect(detectPayloadFormat("ISA*00*          *00*          ~")).toBe("edi");
    expect(detectPayloadFormat("UNA:+.? 'UNB+UNOA:1'")).toBe("edi");
    expect(detectPayloadFormat("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhi")).toBe("http");
    expect(detectPayloadFormat("host: localhost\nport: 8080\n")).toBe("yaml");
    expect(detectPayloadFormat("---\na: 1\n")).toBe("yaml");
    expect(detectPayloadFormat("plain free-form text message")).toBe("raw");
  });
});

describe("tokenizePayload", () => {
  it("preserves exact text and classifies HL7 v2 segments, encoding chars, delimiters, and numbers", () => {
    const hl7 = "MSH|^~\\&|SIM_EHR|HOSP|JC|ENG|20261229093054||ORU^R01|CTRL1|P|2.5.1\nPID|1||MRN801475^^^DEMO^MR||<xss>&\"'";
    const tokens = tokenizePayload(hl7, "hl7v2");
    expect(joinTokens(tokens)).toBe(hl7);
    expect(tokens.some((t) => t.kind === "seg" && t.text === "MSH")).toBe(true);
    expect(tokens.some((t) => t.kind === "seg" && t.text === "PID")).toBe(true);
    expect(tokens.some((t) => t.kind === "keyword" && t.text === "^~\\&")).toBe(true);
    expect(tokens.some((t) => t.kind === "sep" && t.text.includes("|"))).toBe(true);
    expect(tokens.some((t) => t.kind === "subsep" && t.text.includes("^"))).toBe(true);
    expect(tokens.some((t) => t.kind === "number" && t.text === "20261229093054")).toBe(true);
  });

  it("classifies JSON keys, strings, numbers, booleans, null, and punctuation", () => {
    const json = '{\n  "id": 42,\n  "name": "Alice <xss>",\n  "active": true,\n  "note": null\n}';
    const tokens = tokenizePayload(json, "json");
    expect(joinTokens(tokens)).toBe(json);
    expect(tokens.some((t) => t.kind === "key" && t.text === '"id"')).toBe(true);
    expect(tokens.some((t) => t.kind === "number" && t.text === "42")).toBe(true);
    expect(tokens.some((t) => t.kind === "string" && t.text === '"Alice <xss>"')).toBe(true);
    expect(tokens.some((t) => t.kind === "keyword" && t.text === "true")).toBe(true);
    expect(tokens.some((t) => t.kind === "keyword" && t.text === "null")).toBe(true);
    expect(tokens.some((t) => t.kind === "punct" && t.text.includes(":"))).toBe(true);
  });

  it("classifies XML tags, attributes, values, comments, CDATA, and entities", () => {
    const xml = '<?xml version="1.0"?><!-- note --><msg id="7">Tom &amp; Jerry<![CDATA[<b>hi</b>]]></msg>';
    const tokens = tokenizePayload(xml, "xml");
    expect(joinTokens(tokens)).toBe(xml);
    expect(tokens.some((t) => t.kind === "keyword" && t.text.startsWith("<?xml"))).toBe(true);
    expect(tokens.some((t) => t.kind === "comment" && t.text === "<!-- note -->")).toBe(true);
    expect(tokens.some((t) => t.kind === "tag" && t.text === "msg")).toBe(true);
    expect(tokens.some((t) => t.kind === "attr" && t.text === "id")).toBe(true);
    expect(tokens.some((t) => t.kind === "string" && t.text === '"7"')).toBe(true);
    expect(tokens.some((t) => t.kind === "keyword" && t.text === "&amp;")).toBe(true);
    expect(tokens.some((t) => t.kind === "string" && t.text === "<![CDATA[<b>hi</b>]]>")).toBe(true);
  });

  it("classifies YAML, EDI/X12, CSV, and HTTP payloads while round-tripping text", () => {
    const yaml = "# header\n---\nenabled: true\nport: 8080\nname: 'demo'\n";
    const yamlTokens = tokenizePayload(yaml, "yaml");
    expect(joinTokens(yamlTokens)).toBe(yaml);
    expect(yamlTokens.some((t) => t.kind === "comment" && t.text === "# header")).toBe(true);
    expect(yamlTokens.some((t) => t.kind === "key" && t.text === "port")).toBe(true);
    expect(yamlTokens.some((t) => t.kind === "keyword" && t.text === "true")).toBe(true);
    expect(yamlTokens.some((t) => t.kind === "number" && t.text === "8080")).toBe(true);
    expect(yamlTokens.some((t) => t.kind === "string" && t.text === "'demo'")).toBe(true);

    const edi = "ISA*00*          *00*01~\nST*837*0001~";
    const ediTokens = tokenizePayload(edi, "x12");
    expect(joinTokens(ediTokens)).toBe(edi);
    expect(ediTokens.some((t) => t.kind === "seg" && t.text === "ISA")).toBe(true);
    expect(ediTokens.some((t) => t.kind === "seg" && t.text === "ST")).toBe(true);
    expect(ediTokens.some((t) => t.kind === "sep" && t.text.includes("*"))).toBe(true);

    const csv = 'id,name,score\n1,"Alice, B",98.5';
    const csvTokens = tokenizePayload(csv, "csv");
    expect(joinTokens(csvTokens)).toBe(csv);
    expect(csvTokens.some((t) => t.kind === "key" && t.text === "name")).toBe(true);
    expect(csvTokens.some((t) => t.kind === "string" && t.text === '"Alice, B"')).toBe(true);
    expect(csvTokens.some((t) => t.kind === "number" && t.text === "98.5")).toBe(true);

    const http = 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"ok":true}';
    const httpTokens = tokenizePayload(http, "http");
    expect(joinTokens(httpTokens)).toBe(http);
    expect(httpTokens.some((t) => t.kind === "key" && t.text === "Content-Type")).toBe(true);
    expect(httpTokens.some((t) => t.kind === "key" && t.text === '"ok"')).toBe(true);
  });

  it("overlays case-insensitive search term matches while preserving token kind and text", () => {
    const json = '{"patient_name":"Grace Thomas","mrn":"MRN801475"}';
    const tokens = tokenizePayload(json, "json", ["grace", "MRN"]);
    expect(joinTokens(tokens)).toBe(json);
    expect(tokens.some((t) => t.match && t.kind === "string" && t.text === "Grace")).toBe(true);
    expect(tokens.some((t) => t.match && t.kind === "key" && t.text === "mrn")).toBe(true);
    expect(tokens.some((t) => t.match && t.kind === "string" && t.text === "MRN")).toBe(true);
  });

  it("caps highlighting at MAX_HIGHLIGHT_CHARS and keeps the full tail verbatim", () => {
    const huge = '{"k":1}\n'.repeat(Math.ceil((MAX_HIGHLIGHT_CHARS + 500) / 8));
    const tokens = tokenizePayload(huge, "json");
    expect(joinTokens(tokens)).toBe(huge);
    const last = tokens[tokens.length - 1]!;
    expect(last.kind).toBe("plain");
    expect(last.text.length).toBeGreaterThanOrEqual(500);
  });
});
