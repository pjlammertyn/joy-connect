// SPDX-License-Identifier: MPL-2.0

package convert

import (
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/datatype/hl7v2"
	"github.com/pjlammertyn/joy-connect/internal/datatype/json"
	"github.com/pjlammertyn/joy-connect/internal/datatype/xml"
)

func TestHL7XMLJSONConversions(t *testing.T) {
	rawHL7 := []byte("MSH|^~\\&|SEND|SFAC|RECV|RFAC|20240102030405||ADT^A01^ADT_A01|MSG1|P|2.5.1\rPID|1||12345^^^HOSP^MR||Doe^John\r")
	msg, err := hl7v2.Parse(rawHL7, hl7v2.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}

	xmlDoc, err := HL7ToXML(msg)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := xmlDoc.Get("/HL7Message/PID/PID.5/PID.5.1"); !ok || v != "Doe" {
		t.Fatalf("HL7ToXML PID.5.1 = (%q, %v)", v, ok)
	}

	rtHL7, err := XMLToHL7(xmlDoc)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := rtHL7.Get("PID.5.2"); !ok || v != "John" {
		t.Fatalf("XMLToHL7 PID.5.2 = (%q, %v)", v, ok)
	}

	jsonDoc, err := HL7ToJSON(msg)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := jsonDoc.Get("HL7Message.MSH['MSH.9']['MSH.9.2']"); !ok || v != "A01" {
		t.Fatalf("HL7ToJSON MSH.9.2 = (%q, %v)", v, ok)
	}

	srcXML, err := xml.Parse([]byte(`<obs code="8480-6"><value>120</value></obs>`), datatype.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	jFromXML, err := XMLToJSON(srcXML)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := jFromXML.Get("obs['@code']"); !ok || v != "8480-6" {
		t.Fatalf("XMLToJSON @code = (%q, %v)", v, ok)
	}
	xFromJSON, err := JSONToXML(jFromXML)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := xFromJSON.Get("/obs/@code"); !ok || v != "8480-6" {
		t.Fatalf("JSONToXML @code = (%q, %v)", v, ok)
	}
	jDirect, err := json.Parse([]byte(`{"root":{"@id":"1","#text":"hi"}}`), datatype.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if xDirect, err := JSONToXML(jDirect); err != nil || xDirect == nil {
		t.Fatalf("JSONToXML(jDirect) failed: %v", err)
	}
}
