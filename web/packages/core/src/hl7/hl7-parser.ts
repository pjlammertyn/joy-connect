// SPDX-License-Identifier: MPL-2.0
// Visual HL7 v2.x parser & HL7 2.5 field dictionary (SPEC.md §4.1, §10.3).

export interface HL7Delimiters {
  field: string;
  component: string;
  repetition: string;
  escape: string;
  subcomponent: string;
}

export interface HL7Subcomponent {
  index: number;
  path: string;
  raw: string;
  value: string;
}

export interface HL7Component {
  index: number;
  path: string;
  raw: string;
  value: string;
  subcomponents: HL7Subcomponent[];
}

export interface HL7Repetition {
  index: number;
  path: string;
  raw: string;
  value: string;
  components: HL7Component[];
}

export interface HL7Field {
  index: number;
  path: string;
  name: string;
  raw: string;
  value: string;
  repetitions: HL7Repetition[];
}

export interface HL7Segment {
  index: number;
  occurrence: number;
  name: string;
  raw: string;
  fields: HL7Field[];
}

export interface HL7Message {
  delimiters: HL7Delimiters;
  segments: HL7Segment[];
}

export const HL7_V25_FIELDS: Record<string, string> = {
  "MSH.1": "Field Separator",
  "MSH.2": "Encoding Characters",
  "MSH.3": "Sending Application",
  "MSH.4": "Sending Facility",
  "MSH.5": "Receiving Application",
  "MSH.6": "Receiving Facility",
  "MSH.7": "Date/Time Of Message",
  "MSH.8": "Security",
  "MSH.9": "Message Type",
  "MSH.10": "Message Control ID",
  "MSH.11": "Processing ID",
  "MSH.12": "Version ID",
  "MSH.15": "Accept Acknowledgment Type",
  "MSH.16": "Application Acknowledgment Type",
  "MSH.17": "Country Code",
  "MSH.18": "Character Set",
  "EVN.1": "Event Type Code",
  "EVN.2": "Recorded Date/Time",
  "EVN.4": "Event Reason Code",
  "EVN.5": "Operator ID",
  "PID.1": "Set ID - PID",
  "PID.2": "Patient ID (External)",
  "PID.3": "Patient Identifier List",
  "PID.4": "Alternate Patient ID",
  "PID.5": "Patient Name",
  "PID.6": "Mother's Maiden Name",
  "PID.7": "Date/Time of Birth",
  "PID.8": "Administrative Sex",
  "PID.10": "Race",
  "PID.11": "Patient Address",
  "PID.13": "Phone Number - Home",
  "PID.14": "Phone Number - Business",
  "PID.15": "Primary Language",
  "PID.18": "Patient Account Number",
  "PID.19": "SSN Number",
  "PV1.1": "Set ID - PV1",
  "PV1.2": "Patient Class",
  "PV1.3": "Assigned Patient Location",
  "PV1.4": "Admission Type",
  "PV1.7": "Attending Doctor",
  "PV1.8": "Referring Doctor",
  "PV1.9": "Consulting Doctor",
  "PV1.10": "Hospital Service",
  "PV1.17": "Admitting Doctor",
  "PV1.18": "Patient Type",
  "PV1.19": "Visit Number",
  "PV1.44": "Admit Date/Time",
  "PV1.45": "Discharge Date/Time",
  "NK1.1": "Set ID - NK1",
  "NK1.2": "Name",
  "NK1.3": "Relationship",
  "NK1.4": "Address",
  "NK1.5": "Phone Number",
  "ORC.1": "Order Control",
  "ORC.2": "Placer Order Number",
  "ORC.3": "Filler Order Number",
  "ORC.5": "Order Status",
  "ORC.9": "Date/Time of Transaction",
  "ORC.12": "Ordering Provider",
  "OBR.1": "Set ID - OBR",
  "OBR.2": "Placer Order Number",
  "OBR.3": "Filler Order Number",
  "OBR.4": "Universal Service Identifier",
  "OBR.7": "Observation Date/Time",
  "OBR.16": "Ordering Provider",
  "OBR.18": "Placer Field 1 (Accession)",
  "OBR.25": "Result Status",
  "OBX.1": "Set ID - OBX",
  "OBX.2": "Value Type",
  "OBX.3": "Observation Identifier",
  "OBX.4": "Observation Sub-ID",
  "OBX.5": "Observation Value",
  "OBX.6": "Units",
  "OBX.7": "References Range",
  "OBX.8": "Abnormal Flags",
  "OBX.11": "Observation Result Status",
  "OBX.14": "Date/Time of the Observation",
  "NTE.1": "Set ID - NTE",
  "NTE.2": "Source of Comment",
  "NTE.3": "Comment",
  "AL1.1": "Set ID - AL1",
  "AL1.2": "Allergen Type Code",
  "AL1.3": "Allergen Code/Mnemonic/Description",
  "AL1.4": "Allergy Severity Code",
  "AL1.5": "Allergy Reaction Code",
  "DG1.1": "Set ID - DG1",
  "DG1.3": "Diagnosis Code",
  "DG1.4": "Diagnosis Description",
  "DG1.6": "Diagnosis Type",
  "IN1.1": "Set ID - IN1",
  "IN1.2": "Insurance Plan ID",
  "IN1.3": "Insurance Company ID",
  "IN1.4": "Insurance Company Name",
  "MSA.1": "Acknowledgment Code",
  "MSA.2": "Message Control ID",
  "MSA.3": "Text Message",
  "ERR.1": "Error Code and Location",
  "ERR.3": "HL7 Error Code",
  "ERR.7": "Diagnostic Information",
  "ERR.8": "User Message",
  "SCH.1": "Placer Appointment ID",
  "SCH.2": "Filler Appointment ID",
  "IPC.1": "Accession Identifier",
  "IPC.3": "Study Instance UID",
  "IPC.5": "Scheduled Procedure Step ID",
};

export function isLikelyHL7(raw: string): boolean {
  const s = raw.trimStart();
  if (s.length < 4) return false;
  const head = s.slice(0, 3);
  return (head === "MSH" || head === "FHS" || head === "BHS") && /[^A-Za-z0-9\s]/.test(s[3] ?? "");
}

export function lookupHL7FieldName(segName: string, fieldIndex: number): string {
  return HL7_V25_FIELDS[`${segName}.${fieldIndex}`] ?? "";
}

export function decodeHL7Escapes(raw: string, d: HL7Delimiters): string {
  if (!raw || !raw.includes(d.escape)) return raw;
  const esc = d.escape;
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] !== esc) {
      out += raw[i];
      continue;
    }
    const end = raw.indexOf(esc, i + 1);
    if (end < 0) {
      out += raw.slice(i);
      break;
    }
    const token = raw.slice(i + 1, end);
    if (token === "F") out += d.field;
    else if (token === "S") out += d.component;
    else if (token === "R") out += d.repetition;
    else if (token === "E") out += d.escape;
    else if (token === "T") out += d.subcomponent;
    else if (token === ".br") out += "\n";
    else if (token.startsWith("X") && token.length >= 3 && (token.length - 1) % 2 === 0) {
      const hex = token.slice(1);
      let decoded = "";
      let ok = true;
      for (let h = 0; h < hex.length; h += 2) {
        const b = Number.parseInt(hex.slice(h, h + 2), 16);
        if (Number.isNaN(b)) {
          ok = false;
          break;
        }
        decoded += String.fromCharCode(b);
      }
      out += ok ? decoded : `${esc}${token}${esc}`;
    } else {
      out += `${esc}${token}${esc}`;
    }
    i = end;
  }
  return out;
}

export function parseHL7Message(input: string): HL7Message {
  const delimiters: HL7Delimiters = {
    field: "|",
    component: "^",
    repetition: "~",
    escape: "\\",
    subcomponent: "&",
  };

  const lines = input
    .replace(/\r\n/g, "\r")
    .replace(/\n/g, "\r")
    .split("\r")
    .filter((l) => l.length > 0);

  if (lines.length === 0) {
    return { delimiters, segments: [] };
  }

  const first = lines[0]!;
  if (first.startsWith("MSH") && first.length >= 4) {
    delimiters.field = first[3]!;
    const afterSep = first.slice(4);
    const nextField = afterSep.indexOf(delimiters.field);
    const enc = nextField >= 0 ? afterSep.slice(0, nextField) : afterSep.slice(0, 4);
    if (enc[0]) delimiters.component = enc[0];
    if (enc[1]) delimiters.repetition = enc[1];
    if (enc[2]) delimiters.escape = enc[2];
    if (enc[3]) delimiters.subcomponent = enc[3];
  }

  const totalCounts = new Map<string, number>();
  for (const line of lines) {
    const segName = line.slice(0, 3);
    totalCounts.set(segName, (totalCounts.get(segName) ?? 0) + 1);
  }

  const seenCounts = new Map<string, number>();
  const segments: HL7Segment[] = [];

  lines.forEach((rawLine, idx) => {
    const segName = rawLine.slice(0, 3);
    const occ = (seenCounts.get(segName) ?? 0) + 1;
    seenCounts.set(segName, occ);
    const multi = (totalCounts.get(segName) ?? 1) > 1;
    const segPrefix = multi ? `${segName}[${occ}]` : segName;

    const parts = rawLine.split(delimiters.field);
    const fields: HL7Field[] = [];

    if (segName === "MSH") {
      fields.push({
        index: 1,
        path: `${segPrefix}.1`,
        name: lookupHL7FieldName(segName, 1),
        raw: delimiters.field,
        value: delimiters.field,
        repetitions: [],
      });
      const encRaw = parts[1] ?? "";
      fields.push({
        index: 2,
        path: `${segPrefix}.2`,
        name: lookupHL7FieldName(segName, 2),
        raw: encRaw,
        value: encRaw,
        repetitions: [],
      });
      for (let i = 2; i < parts.length; i++) {
        const fNum = i + 1;
        fields.push(buildField(segName, segPrefix, fNum, parts[i] ?? "", delimiters));
      }
    } else {
      for (let i = 1; i < parts.length; i++) {
        fields.push(buildField(segName, segPrefix, i, parts[i] ?? "", delimiters));
      }
    }

    segments.push({ index: idx, occurrence: occ, name: segName, raw: rawLine, fields });
  });

  return { delimiters, segments };
}

function buildField(
  segName: string,
  segPrefix: string,
  fieldIndex: number,
  rawField: string,
  d: HL7Delimiters,
): HL7Field {
  const fieldPath = `${segPrefix}.${fieldIndex}`;
  const rawReps = rawField === "" ? [] : rawField.split(d.repetition);
  const repetitions: HL7Repetition[] = rawReps.map((repRaw, repIdx) => {
    const repPath = rawReps.length > 1 ? `${fieldPath}[${repIdx + 1}]` : fieldPath;
    const compRawList = repRaw.includes(d.component) || repRaw.includes(d.subcomponent) ? repRaw.split(d.component) : [];
    const components: HL7Component[] = compRawList.map((compRaw, compIdx) => {
      const compPath = `${repPath}.${compIdx + 1}`;
      const subRawList = compRaw.includes(d.subcomponent) ? compRaw.split(d.subcomponent) : [];
      const subcomponents: HL7Subcomponent[] = subRawList.map((subRaw, subIdx) => ({
        index: subIdx + 1,
        path: `${compPath}.${subIdx + 1}`,
        raw: subRaw,
        value: decodeHL7Escapes(subRaw, d),
      }));
      return {
        index: compIdx + 1,
        path: compPath,
        raw: compRaw,
        value: decodeHL7Escapes(compRaw, d),
        subcomponents,
      };
    });
    return {
      index: repIdx + 1,
      path: repPath,
      raw: repRaw,
      value: decodeHL7Escapes(repRaw, d),
      components,
    };
  });

  return {
    index: fieldIndex,
    path: fieldPath,
    name: lookupHL7FieldName(segName, fieldIndex),
    raw: rawField,
    value: decodeHL7Escapes(rawField, d),
    repetitions,
  };
}
