// SPDX-License-Identifier: MPL-2.0

package fhir

import "testing"

func TestWave4FHIRXMLNCNameValidation(t *testing.T) {
	doc, err := Parse([]byte(`{"resourceType":"Patient","id":"1","bad><key":"x"}`), ParseOptions{Version: VersionR4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ToXML(doc); err == nil {
		t.Fatal("expected error for invalid XML NCName key in FHIR ToXML")
	}

	badRT, err := Parse([]byte(`{"resourceType":"Patient><script","id":"1"}`), ParseOptions{Version: VersionR4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ToXML(badRT); err == nil {
		t.Fatal("expected error for invalid resourceType NCName in FHIR ToXML")
	}
}
