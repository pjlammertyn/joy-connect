// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
)

func TestDataTypePropertiesParseAndSerialize(t *testing.T) {
	// 1. HL7 v2 convert_line_breaks=false rejects LF-only; strict property is ignored; outbound segment_delimiter="\n" serializes with LF.
	hl7LF := []byte("MSH|^~\\&|A|B|C|D|20250401||ADT^A01|1|P|2.5.1\rPID|1||MRN1\n")
	if _, err := parsePayloadWithProps(datatype.TypeHL7v2, hl7LF, json.RawMessage(`{"convert_line_breaks":false}`)); err == nil {
		t.Fatal("expected HL7 parse with convert_line_breaks=false to reject LF segment terminator")
	}
	if _, err := parsePayloadWithProps(datatype.TypeHL7v2, hl7LF, json.RawMessage(`{"strict":true}`)); err != nil {
		t.Fatalf("expected legacy strict property to be ignored, got %v", err)
	}
	docHL7, err := parsePayloadWithProps(datatype.TypeHL7v2, hl7LF, json.RawMessage(`{"convert_line_breaks":true}`))
	if err != nil {
		t.Fatalf("lenient HL7 parse failed: %v", err)
	}
	outHL7, err := serializeDocumentWithProps(docHL7, datatype.TypeHL7v2, json.RawMessage(`{"segment_delimiter":"\\n"}`))
	if err != nil {
		t.Fatalf("HL7 serialize with \\n delimiter: %v", err)
	}
	if !strings.Contains(string(outHL7), "\nPID|") {
		t.Fatalf("expected LF segment delimiter in serialized HL7, got %q", outHL7)
	}

	// 2. XML strip_namespaces on parse and outbound serialize.
	nsXML := []byte(`<hl7:Doc xmlns:hl7="urn:hl7-org:v3"><hl7:Id>123</hl7:Id></hl7:Doc>`)
	docXMLStrip, err := parsePayloadWithProps(datatype.TypeXML, nsXML, json.RawMessage(`{"strip_namespaces":true}`))
	if err != nil {
		t.Fatalf("XML parse strip_namespaces: %v", err)
	}
	outXMLStrip, err := docXMLStrip.Serialize()
	if err != nil || strings.Contains(string(outXMLStrip), "xmlns") {
		t.Fatalf("expected XML namespaces stripped on parse, got %s (%v)", outXMLStrip, err)
	}
	docXMLKeep, err := parsePayloadWithProps(datatype.TypeXML, nsXML, nil)
	if err != nil {
		t.Fatalf("XML parse default: %v", err)
	}
	outXMLOutStrip, err := serializeDocumentWithProps(docXMLKeep, datatype.TypeXML, json.RawMessage(`{"strip_namespaces":true}`))
	if err != nil || strings.Contains(string(outXMLOutStrip), "xmlns") {
		t.Fatalf("expected XML namespaces stripped on outbound serialize, got %s (%v)", outXMLOutStrip, err)
	}

	// 3. JSON pretty_print outbound.
	docJSON, err := parsePayloadWithProps(datatype.TypeJSON, []byte(`{"a":1,"b":{"c":2}}`), nil)
	if err != nil {
		t.Fatalf("JSON parse: %v", err)
	}
	outJSON, err := serializeDocumentWithProps(docJSON, datatype.TypeJSON, json.RawMessage(`{"pretty_print":true}`))
	if err != nil || !strings.Contains(string(outJSON), "\n  \"a\": 1") {
		t.Fatalf("expected pretty-printed JSON, got %q (%v)", outJSON, err)
	}

	// 4. FHIR XML inbound + validate_structure + XML outbound.
	fhirXML := []byte(`<?xml version="1.0" encoding="UTF-8"?><Patient xmlns="http://hl7.org/fhir"><id value="p1"/></Patient>`)
	docFHIR, err := parsePayloadWithProps(datatype.TypeFHIR, fhirXML, json.RawMessage(`{"fhir_version":"R4","wire_format":"xml","validate_structure":true}`))
	if err != nil {
		t.Fatalf("FHIR XML parse+validate: %v", err)
	}
	outFHIRXML, err := serializeDocumentWithProps(docFHIR, datatype.TypeFHIR, json.RawMessage(`{"wire_format":"xml"}`))
	if err != nil || !strings.Contains(string(outFHIRXML), "<Patient") {
		t.Fatalf("expected FHIR XML output, got %q (%v)", outFHIRXML, err)
	}
	badObs := []byte(`{"resourceType":"Observation","status":"invalid-status"}`)
	if _, err := parsePayloadWithProps(datatype.TypeFHIR, badObs, json.RawMessage(`{"fhir_version":"R4","validate_structure":true}`)); err == nil {
		t.Fatal("expected FHIR validate_structure to reject invalid Observation.status")
	}

	// 5. DICOM strip_private_tags on parse and outbound serialize.
	dcmJSON := []byte(`{"00100010":{"vr":"PN","Value":[{"Alphabetic":"DOE^J"}]},"00090010":{"vr":"LO","Value":["PRIVATE_CREATOR"]}}`)
	docDCM, err := parsePayloadWithProps(datatype.TypeDICOM, dcmJSON, json.RawMessage(`{"strip_private_tags":true}`))
	if err != nil {
		t.Fatalf("DICOM parse strip_private_tags: %v", err)
	}
	if docDCM.Exists("00090010") {
		t.Fatal("expected private tag 00090010 stripped on parse")
	}
	docDCMKeep, err := dicomdt.ParseJSON(dcmJSON)
	if err != nil {
		t.Fatalf("DICOM ParseJSON: %v", err)
	}
	outDCM, err := serializeDocumentWithProps(docDCMKeep, datatype.TypeDICOM, json.RawMessage(`{"strip_private_tags":true}`))
	if err != nil || strings.Contains(string(outDCM), "00090010") {
		t.Fatalf("expected private tag stripped on outbound serialize, got %s (%v)", outDCM, err)
	}
}
