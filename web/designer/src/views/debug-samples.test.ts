// SPDX-License-Identifier: MPL-2.0

import { describe, expect, it } from "vitest";
import {
  DEBUG_SAMPLE_PRESETS,
  debugTraceStatusTone,
  defaultSampleForInboundType,
  formatDebugTraceRole,
  isBuiltInSamplePayload,
  samplePresetsForInboundType,
} from "./debug-samples.js";

describe("debug-samples", () => {
  it("provides presets scoped to each canonical inbound type", () => {
    expect(samplePresetsForInboundType("hl7v2").map((p) => p.id)).toEqual(["hl7-adt", "hl7-oru"]);
    expect(samplePresetsForInboundType("HL7V2").map((p) => p.id)).toEqual(["hl7-adt", "hl7-oru"]);
    expect(samplePresetsForInboundType("fhir").map((p) => p.id)).toEqual(["fhir-patient", "fhir-observation"]);
    expect(samplePresetsForInboundType("json").map((p) => p.id)).toEqual(["json-admit", "json-lab"]);
    expect(samplePresetsForInboundType("xml").map((p) => p.id)).toEqual(["xml-clinical", "xml-soap"]);
    expect(samplePresetsForInboundType("dicom").map((p) => p.id)).toEqual(["dicom-ct"]);
    expect(samplePresetsForInboundType("raw").map((p) => p.id)).toEqual(["raw-text"]);
    expect(samplePresetsForInboundType("unknown-format").map((p) => p.id)).toEqual(["raw-text"]);

    const adt = DEBUG_SAMPLE_PRESETS.find((p) => p.id === "hl7-adt")!;
    expect(adt.payload).toContain("MSH|");
    expect(adt.payload).toContain("ADT^A01");

    const fhir = DEBUG_SAMPLE_PRESETS.find((p) => p.id === "fhir-patient")!;
    expect(JSON.parse(fhir.payload)).toMatchObject({ resourceType: "Patient" });

    const xml = DEBUG_SAMPLE_PRESETS.find((p) => p.id === "xml-clinical")!;
    expect(xml.payload).toContain("<ClinicalMessage");
  });

  it("maps debug trace statuses to semantic badge tones", () => {
    expect(debugTraceStatusTone("completed")).toBe("ok");
    expect(debugTraceStatusTone("EXECUTED")).toBe("ok");
    expect(debugTraceStatusTone("ACCEPTED")).toBe("ok");
    expect(debugTraceStatusTone("TRANSFORMED")).toBe("ok");
    expect(debugTraceStatusTone("SIMULATED_SENT")).toBe("ok");
    expect(debugTraceStatusTone("PASSED")).toBe("ok");
    expect(debugTraceStatusTone("sent")).toBe("ok");
    expect(debugTraceStatusTone("filtered")).toBe("warn");
    expect(debugTraceStatusTone("FILTERED")).toBe("warn");
    expect(debugTraceStatusTone("skipped")).toBe("warn");
    expect(debugTraceStatusTone("paused")).toBe("warn");
    expect(debugTraceStatusTone("error")).toBe("err");
    expect(debugTraceStatusTone("FAILED")).toBe("err");
    expect(debugTraceStatusTone("nack")).toBe("err");
    expect(debugTraceStatusTone("running")).toBe("info");
    expect(debugTraceStatusTone("")).toBe("info");
  });

  it("formats debug trace roles including indexed arrow steps", () => {
    expect(formatDebugTraceRole("filter:0")).toBe("Filter #1");
    expect(formatDebugTraceRole("filter:2")).toBe("Filter #3");
    expect(formatDebugTraceRole("transformer:0")).toBe("Transformer #1");
    expect(formatDebugTraceRole("transformer:1")).toBe("Transformer #2");
    expect(formatDebugTraceRole("filter")).toBe("Filter");
    expect(formatDebugTraceRole("transformer")).toBe("Transformer");
    expect(formatDebugTraceRole("response_transformer")).toBe("Response Transformer");
    expect(formatDebugTraceRole("preprocess")).toBe("Preprocess");
    expect(formatDebugTraceRole("postprocess")).toBe("Postprocess");
    expect(formatDebugTraceRole("on_deploy")).toBe("On Deploy");
    expect(formatDebugTraceRole("source")).toBe("Source");
    expect(formatDebugTraceRole("dest")).toBe("Destination");
    expect(formatDebugTraceRole("parse")).toBe("Parse");
    expect(formatDebugTraceRole("encode")).toBe("Encode");
    expect(formatDebugTraceRole("custom_stage")).toBe("Custom Stage");
    expect(formatDebugTraceRole("")).toBe("Step");
  });

  it("returns default sample payloads for every canonical inbound type", () => {
    expect(defaultSampleForInboundType("hl7v2")).toContain("MSH|");
    expect(defaultSampleForInboundType("HL7V2")).toContain("MSH|");
    expect(JSON.parse(defaultSampleForInboundType("json"))).toMatchObject({
      event: "ADT^A01",
      patient: { mrn: "MRN10482" },
    });
    expect(defaultSampleForInboundType("xml")).toContain("<ClinicalMessage");
    expect(JSON.parse(defaultSampleForInboundType("fhir"))).toMatchObject({
      resourceType: "Patient",
    });
    expect(JSON.parse(defaultSampleForInboundType("dicom"))).toMatchObject({
      "00080060": { vr: "CS", Value: ["CT"] },
    });
    expect(defaultSampleForInboundType("raw")).toContain("Sample raw text");
    expect(defaultSampleForInboundType("unknown-format")).toBe(defaultSampleForInboundType("raw"));
  });

  it("detects empty, built-in, and newline-normalized sample payloads", () => {
    expect(isBuiltInSamplePayload("")).toBe(true);
    expect(isBuiltInSamplePayload("   \n\t  ")).toBe(true);

    for (const preset of DEBUG_SAMPLE_PRESETS) {
      expect(isBuiltInSamplePayload(preset.payload)).toBe(true);
    }
    for (const dt of ["hl7v2", "json", "xml", "fhir", "dicom", "raw"]) {
      expect(isBuiltInSamplePayload(defaultSampleForInboundType(dt))).toBe(true);
    }

    const textareaNormalizedHl7 = defaultSampleForInboundType("hl7v2").replace(/\r/g, "\n");
    expect(isBuiltInSamplePayload(textareaNormalizedHl7)).toBe(true);

    expect(isBuiltInSamplePayload('{"custom": true}')).toBe(false);
    expect(isBuiltInSamplePayload("MSH|^~\\&|CUSTOM|APP|R|F|2026||ADT^A08|9|P|2.5.1")).toBe(false);
  });
});
