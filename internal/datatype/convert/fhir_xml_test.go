// SPDX-License-Identifier: MPL-2.0

package convert

import (
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/datatype/fhir"
)

func TestFHIRXMLConversionHelpers(t *testing.T) {
	doc, err := fhir.Parse([]byte(`{"resourceType":"Patient","id":"conv-1","active":true}`), fhir.ParseOptions{Version: fhir.VersionR4})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	xmlBytes, err := FHIRToXML(doc)
	if err != nil {
		t.Fatalf("FHIRToXML: %v", err)
	}
	if !strings.Contains(string(xmlBytes), `value="conv-1"`) {
		t.Fatalf("unexpected XML: %s", string(xmlBytes))
	}
	back, err := XMLToFHIR(xmlBytes, fhir.VersionR4)
	if err != nil {
		t.Fatalf("XMLToFHIR: %v", err)
	}
	if back.ID() != "conv-1" {
		t.Fatalf("round-trip ID = %q, want conv-1", back.ID())
	}
}
