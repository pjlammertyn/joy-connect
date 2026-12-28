// SPDX-License-Identifier: MPL-2.0

export interface DebugSamplePreset {
  id: string;
  label: string;
  inboundType: string;
  payload: string;
}

export const DEBUG_SAMPLE_PRESETS: readonly DebugSamplePreset[] = [
  {
    id: "hl7-adt",
    label: "ADT^A01",
    inboundType: "hl7v2",
    payload:
      "MSH|^~\\&|HIS|MAIN|JOY_CONNECT|LAB|20261212120000||ADT^A01|MSG0001|P|2.5.1\r" +
      "EVN|A01|20261212120000\r" +
      "PID|1||MRN10482||Doe^Jane||19850505|F|||123 Main St^^Brussels^^1000^BE\r" +
      "PV1|1|I|ER^101^1\r",
  },
  {
    id: "hl7-oru",
    label: "ORU^R01",
    inboundType: "hl7v2",
    payload:
      "MSH|^~\\&|LAB|MAIN|JOY_CONNECT|EHR|20261212121500||ORU^R01|MSG0002|P|2.5.1\r" +
      "PID|1||MRN10482||Doe^Jane||19850505|F\r" +
      "OBR|1|ORD100|RES100|CBC^Complete Blood Count^LN\r" +
      "OBX|1|NM|718-7^Hemoglobin^LN||13.8|g/dL|12.0-16.0|N|||F\r",
  },
  {
    id: "fhir-patient",
    label: "FHIR Patient",
    inboundType: "fhir",
    payload: JSON.stringify(
      {
        resourceType: "Patient",
        id: "pat-10482",
        identifier: [{ system: "urn:oid:mrn", value: "MRN10482" }],
        name: [{ family: "Doe", given: ["Jane"] }],
        gender: "female",
        birthDate: "1985-05-05",
      },
      null,
      2,
    ),
  },
  {
    id: "fhir-observation",
    label: "FHIR Observation",
    inboundType: "fhir",
    payload: JSON.stringify(
      {
        resourceType: "Observation",
        id: "obs-718-7",
        status: "final",
        code: {
          coding: [{ system: "http://loinc.org", code: "718-7", display: "Hemoglobin" }],
        },
        subject: { reference: "Patient/pat-10482" },
        valueQuantity: { value: 13.8, unit: "g/dL" },
      },
      null,
      2,
    ),
  },
  {
    id: "json-admit",
    label: "Patient Admit JSON",
    inboundType: "json",
    payload: JSON.stringify(
      {
        event: "ADT^A01",
        messageId: "MSG0004",
        patient: {
          mrn: "MRN10482",
          firstName: "Jane",
          lastName: "Doe",
          dob: "1985-05-05",
          gender: "F",
        },
        visit: {
          ward: "ER",
          room: "101",
        },
      },
      null,
      2,
    ),
  },
  {
    id: "json-lab",
    label: "Lab Result JSON",
    inboundType: "json",
    payload: JSON.stringify(
      {
        event: "ORU^R01",
        messageId: "MSG0005",
        patientMrn: "MRN10482",
        orderId: "ORD100",
        observations: [
          { code: "718-7", name: "Hemoglobin", value: 13.8, unit: "g/dL", flag: "N" },
        ],
      },
      null,
      2,
    ),
  },
  {
    id: "xml-clinical",
    label: "Clinical XML",
    inboundType: "xml",
    payload:
      `<?xml version="1.0" encoding="UTF-8"?>\n` +
      `<ClinicalMessage type="ADT^A01" id="MSG0003">\n` +
      `  <Patient id="MRN10482">\n` +
      `    <Name><Family>Doe</Family><Given>Jane</Given></Name>\n` +
      `    <Gender>F</Gender>\n` +
      `    <BirthDate>1985-05-05</BirthDate>\n` +
      `  </Patient>\n` +
      `</ClinicalMessage>\n`,
  },
  {
    id: "xml-soap",
    label: "SOAP Envelope XML",
    inboundType: "xml",
    payload:
      `<?xml version="1.0" encoding="UTF-8"?>\n` +
      `<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">\n` +
      `  <soapenv:Body>\n` +
      `    <PatientAdmit messageId="MSG0006">\n` +
      `      <MRN>MRN10482</MRN>\n` +
      `      <FamilyName>Doe</FamilyName>\n` +
      `      <GivenName>Jane</GivenName>\n` +
      `    </PatientAdmit>\n` +
      `  </soapenv:Body>\n` +
      `</soapenv:Envelope>\n`,
  },
  {
    id: "dicom-ct",
    label: "DICOM CT Metadata",
    inboundType: "dicom",
    payload: JSON.stringify(
      {
        "00080060": { vr: "CS", Value: ["CT"] },
        "00100010": { vr: "PN", Value: [{ Alphabetic: "Doe^Jane" }] },
        "00100020": { vr: "LO", Value: ["MRN10482"] },
        "0020000D": { vr: "UI", Value: ["1.2.826.0.1.3680043.2.1125.1"] },
      },
      null,
      2,
    ),
  },
  {
    id: "raw-text",
    label: "Plain Text Sample",
    inboundType: "raw",
    payload: "Sample raw text payload for Joy Connect dry-run.\n",
  },
];

function normalizeSampleText(value: string): string {
  return value.replace(/\r\n?/g, "\n").trim();
}

const BUILT_IN_SAMPLE_NORMALIZED = new Set<string>(
  DEBUG_SAMPLE_PRESETS.map((p) => normalizeSampleText(p.payload)),
);

export function samplePresetsForInboundType(inboundType: string): readonly DebugSamplePreset[] {
  const key = inboundType.trim().toLowerCase();
  const matches = DEBUG_SAMPLE_PRESETS.filter((p) => p.inboundType === key);
  if (matches.length > 0) return matches;
  return DEBUG_SAMPLE_PRESETS.filter((p) => p.inboundType === "raw");
}

export function defaultSampleForInboundType(inboundType: string): string {
  return samplePresetsForInboundType(inboundType)[0].payload;
}

export function isBuiltInSamplePayload(payload: string): boolean {
  const normalized = normalizeSampleText(payload);
  return normalized === "" || BUILT_IN_SAMPLE_NORMALIZED.has(normalized);
}

export function debugTraceStatusTone(status: string): "ok" | "warn" | "err" | "info" {
  switch (status.trim().toLowerCase()) {
    case "ok":
    case "pass":
    case "passed":
    case "completed":
    case "executed":
    case "transformed":
    case "sent":
    case "simulated_sent":
    case "delivered":
    case "accepted":
      return "ok";
    case "filtered":
    case "dropped":
    case "skipped":
    case "paused":
    case "disabled":
      return "warn";
    case "err":
    case "error":
    case "failed":
    case "rejected":
    case "nack":
      return "err";
    default:
      return "info";
  }
}

export function formatDebugTraceRole(role: string): string {
  const trimmed = role.trim();
  if (!trimmed) return "Step";
  const lower = trimmed.toLowerCase();
  if (lower.startsWith("filter:")) {
    const idx = Number(lower.slice("filter:".length));
    if (Number.isInteger(idx) && idx >= 0) {
      return `Filter #${idx + 1}`;
    }
  }
  if (lower.startsWith("transformer:")) {
    const idx = Number(lower.slice("transformer:".length));
    if (Number.isInteger(idx) && idx >= 0) {
      return `Transformer #${idx + 1}`;
    }
  }
  switch (lower) {
    case "filter":
      return "Filter";
    case "transformer":
      return "Transformer";
    case "response_transformer":
      return "Response Transformer";
    case "preprocess":
      return "Preprocess";
    case "postprocess":
      return "Postprocess";
    case "on_deploy":
      return "On Deploy";
    case "on_undeploy":
      return "On Undeploy";
    case "source":
      return "Source";
    case "dest":
      return "Destination";
    case "input":
      return "Input";
    case "output":
      return "Output";
    case "parse":
      return "Parse";
    case "encode":
      return "Encode";
    default:
      return trimmed
        .replace(/[_-]+/g, " ")
        .replace(/\b\w/g, (ch) => ch.toUpperCase());
  }
}
