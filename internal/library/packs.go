// SPDX-License-Identifier: MPL-2.0

package library

import (
	"crypto/sha256"
	"encoding/hex"
)

// StdPack describes a built-in read-only std.* Lua library pack shipped with Joy Connect.
type StdPack struct {
	Name        string
	Version     string
	Description string
	Code        string
	TestCode    string
	Doc         string
	SHA256      string
}

var embeddedPacks []StdPack

func init() {
	raw := []StdPack{
		{
			Name:        "std.hl7util",
			Version:     "1.0.0",
			Description: "HL7 v2 demographic extraction and identifier helpers",
			Doc:         "Provides patient_name(msg), patient_mrn(msg), and obx_list(msg).",
			Code: `local M = {}

function M.patient_name(msg)
  if msg == nil or not msg:exists("PID") then return nil end
  local family = msg:get("PID.5.1") or ""
  local given = msg:get("PID.5.2") or ""
  return { family = family, given = given, full = (given ~= "" and (given .. " " .. family) or family) }
end

function M.patient_mrn(msg, authority)
  if msg == nil or not msg:exists("PID") then return nil end
  local raw = msg:get("PID.3.1")
  if raw == nil or raw == "" then return nil end
  local aa = msg:get("PID.3.4") or ""
  if authority ~= nil and authority ~= "" and aa ~= "" and aa ~= authority then
    return nil
  end
  return raw
end

function M.sending_app(msg)
  if msg == nil or not msg:exists("MSH") then return "" end
  return msg:get("MSH.3") or ""
end

return M
`,
			TestCode: `local u = require("std.hl7util")
local raw = "MSH|^~\\&|EHR|FAC|JC|DEST|20260101120000||ADT^A01|1|P|2.5\rPID|1||MRN123^^^HOSP||DOE^JANE||19850412|F\r"
local msg = hl7.parse(raw)
assert(msg ~= nil, "parse hl7")
assert(u.sending_app(msg) == "EHR", "sending_app")
assert(u.patient_mrn(msg) == "MRN123", "patient_mrn")
local nm = u.patient_name(msg)
assert(nm.family == "DOE" and nm.given == "JANE", "patient_name")
`,
		},
		{
			Name:        "std.datefmt",
			Version:     "1.0.0",
			Description: "HL7 TS / ISO 8601 date formatting and normalization helpers",
			Doc:         "Provides hl7_to_iso(ts) for YYYYMMDD[HHMM[SS]] strings.",
			Code: `local M = {}

function M.hl7_to_iso(ts)
  if ts == nil or ts == "" then return nil end
  if #ts < 8 then return nil end
  local y = string.sub(ts, 1, 4)
  local m = string.sub(ts, 5, 6)
  local d = string.sub(ts, 7, 8)
  if #ts >= 14 then
    local hh = string.sub(ts, 9, 10)
    local mm = string.sub(ts, 11, 12)
    local ss = string.sub(ts, 13, 14)
    return y .. "-" .. m .. "-" .. d .. "T" .. hh .. ":" .. mm .. ":" .. ss .. "Z"
  end
  return y .. "-" .. m .. "-" .. d
end

return M
`,
			TestCode: `local d = require("std.datefmt")
assert(d.hl7_to_iso("19850412") == "1985-04-12", "date only")
assert(d.hl7_to_iso("20260101123045") == "2026-01-01T12:30:45Z", "datetime")
`,
		},
		{
			Name:        "std.v2tofhir",
			Version:     "1.0.0",
			Description: "Convert HL7 v2 ADT/ORU messages into FHIR R4 transaction Bundles",
			Doc:         "Provides to_bundle(msg) returning a FHIR R4 Bundle table.",
			Code: `local hl7util = require("std.hl7util")
local datefmt = require("std.datefmt")
local M = {}

local function map_gender(g)
  if g == "M" then return "male" end
  if g == "F" then return "female" end
  if g == "O" then return "other" end
  return "unknown"
end

function M.to_bundle(msg)
  if msg == nil then return nil, "nil message" end
  if not msg:exists("PID") then return nil, "missing PID segment" end

  local mrn = hl7util.patient_mrn(msg) or uuid.v4()
  local nm = hl7util.patient_name(msg) or { family = "", given = "" }
  local dob = datefmt.hl7_to_iso(msg:get("PID.7"))
  local gender = map_gender(msg:get("PID.8"))

  local pat_full_url = "urn:uuid:" .. uuid.v4()
  local pat = {
    resourceType = "Patient",
    identifier = { { system = "urn:joy-connect:mrn", value = mrn } },
    name = { { family = nm.family, given = { nm.given } } },
    gender = gender
  }
  if dob ~= nil then pat.birthDate = dob end

  local entries = {
    {
      fullUrl = pat_full_url,
      resource = pat,
      request = { method = "POST", url = "Patient" }
    }
  }

  if msg:exists("PV1") then
    local class_code = msg:get("PV1.2") or "AMB"
    local enc = {
      resourceType = "Encounter",
      status = "in-progress",
      class = { code = class_code },
      subject = { reference = pat_full_url }
    }
    table.insert(entries, {
      fullUrl = "urn:uuid:" .. uuid.v4(),
      resource = enc,
      request = { method = "POST", url = "Encounter" }
    })
  end

  local obx_count = msg:count("OBX")
  for idx = 1, obx_count do
    local pfx = "OBX[" .. idx .. "]."
    local code = msg:get(pfx .. "3.1") or "unknown"
    local display = msg:get(pfx .. "3.2") or code
    local val = msg:get(pfx .. "5") or ""
    local units = msg:get(pfx .. "6.1") or ""
    local obs = {
      resourceType = "Observation",
      status = "final",
      code = { coding = { { code = code, display = display } } },
      subject = { reference = pat_full_url },
      valueString = val
    }
    local num = tonumber(val)
    if num ~= nil then
      obs.valueString = nil
      obs.valueQuantity = { value = num, unit = units }
    end
    table.insert(entries, {
      fullUrl = "urn:uuid:" .. uuid.v4(),
      resource = obs,
      request = { method = "POST", url = "Observation" }
    })
  end

  return {
    resourceType = "Bundle",
    type = "transaction",
    entry = entries
  }
end

return M
`,
			TestCode: `local conv = require("std.v2tofhir")
local raw = "MSH|^~\\&|LAB|HOSP|JC|DEST|20260101120000||ORU^R01|1|P|2.5\rPID|1||MRN999^^^HOSP||SMITH^ALICE||19900520|F\rPV1|1|I\rOBX|1|NM|718-7^Hemoglobin||13.4|g/dL\r"
local msg = hl7.parse(raw)
local bundle, err = conv.to_bundle(msg)
assert(bundle ~= nil and err == nil, "to_bundle")
assert(bundle.resourceType == "Bundle" and bundle.type == "transaction", "bundle type")
assert(#bundle.entry == 3, "expected Patient + Encounter + Observation entries")
assert(bundle.entry[1].resource.resourceType == "Patient" and bundle.entry[1].resource.gender == "female", "patient")
assert(bundle.entry[3].resource.valueQuantity.value == 13.4, "obx numeric")
`,
		},
	}

	embeddedPacks = make([]StdPack, 0, len(raw))
	for _, p := range raw {
		sum := sha256.Sum256([]byte(p.Code))
		p.SHA256 = hex.EncodeToString(sum[:])
		embeddedPacks = append(embeddedPacks, p)
	}
}

// StdPacks returns copies of all built-in read-only std.* library packs.
func StdPacks() []StdPack {
	out := make([]StdPack, len(embeddedPacks))
	copy(out, embeddedPacks)
	return out
}

// FindStdPack looks up a built-in pack by exact name.
func FindStdPack(name string) (StdPack, bool) {
	for _, p := range embeddedPacks {
		if p.Name == name {
			return p, true
		}
	}
	return StdPack{}, false
}
