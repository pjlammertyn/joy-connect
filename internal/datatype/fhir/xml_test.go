// SPDX-License-Identifier: MPL-2.0

package fhir

import (
	"strings"
	"testing"
)

func TestFHIRXMLRoundTripExtensionsNarrativeAndXXERejection(t *testing.T) {
	rawJSON := []byte(`{
		"resourceType":"Patient",
		"id":"pat-xml-1",
		"active":true,
		"birthDate":"1985-06-15",
		"_birthDate":{"extension":[{"url":"http://example.org/ext/approx","valueBoolean":true}]},
		"name":[{"family":"Jansen","given":["Piet","Jan"]}],
		"text":{"status":"generated","div":"<p>Patient Summary</p>"}
	}`)

	doc, err := Parse(rawJSON, ParseOptions{Version: VersionR4})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	xmlBytes, err := ToXML(doc)
	if err != nil {
		t.Fatalf("ToXML: %v", err)
	}
	xmlStr := string(xmlBytes)
	if !strings.Contains(xmlStr, `<Patient xmlns="http://hl7.org/fhir">`) || !strings.Contains(xmlStr, `value="pat-xml-1"`) {
		t.Fatalf("unexpected FHIR XML output: %s", xmlStr)
	}

	roundTrip, err := FromXML(xmlBytes, VersionR4)
	if err != nil {
		t.Fatalf("FromXML: %v", err)
	}
	if roundTrip.ResourceType() != "Patient" || roundTrip.ID() != "pat-xml-1" {
		t.Fatalf("round-trip identity mismatch: type=%q id=%q", roundTrip.ResourceType(), roundTrip.ID())
	}
	if fam, _ := roundTrip.Get("name[0].family"); fam != "Jansen" {
		t.Fatalf("name[0].family = %q, want Jansen", fam)
	}
	if givenCount := roundTrip.Count("name[0].given"); givenCount != 2 {
		t.Fatalf("name[0].given count = %d, want 2", givenCount)
	}
	if extURL, _ := roundTrip.Get("_birthDate.extension[0].url"); extURL != "http://example.org/ext/approx" {
		t.Fatalf("primitive extension lost: %q", extURL)
	}

	// Bundle with embedded resource entry round-trip.
	bundleJSON := []byte(`{"resourceType":"Bundle","type":"collection","entry":[{"resource":{"resourceType":"Observation","id":"obs-1","status":"final"}}]}`)
	bDoc, err := Parse(bundleJSON, ParseOptions{Version: VersionR4})
	if err != nil {
		t.Fatal(err)
	}
	bXML, err := ToXML(bDoc)
	if err != nil {
		t.Fatalf("Bundle ToXML: %v", err)
	}
	if !strings.Contains(string(bXML), "<Observation>") {
		t.Fatalf("expected nested Observation element in Bundle XML: %s", string(bXML))
	}

	// Error paths: nil doc, empty XML, DTD/XXE rejected.
	if _, err := ToXML(nil); err == nil {
		t.Fatal("expected error for nil doc")
	}
	if _, err := FromXML(nil, VersionR4); err == nil {
		t.Fatal("expected error for empty XML")
	}
	xxe := []byte(`<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Patient xmlns="http://hl7.org/fhir"><id value="1"/></Patient>`)
	if _, err := FromXML(xxe, VersionR4); err == nil {
		t.Fatal("expected XXE/DTD rejection")
	}
}
