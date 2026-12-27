// SPDX-License-Identifier: MPL-2.0

package convert

import (
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/datatype/json"
	"github.com/pjlammertyn/joy-connect/internal/datatype/xml"
)

func TestWave4XMLToHL7BoundsAndJSONToXMLNCName(t *testing.T) {
	// Field position > 10,000 rejected.
	dField := &xml.Document{
		Root: &xml.Element{
			Local: "HL7Message",
			Children: []xml.Node{{
				Kind: xml.NodeElement,
				Elem: &xml.Element{
					Local: "PID",
					Children: []xml.Node{{
						Kind: xml.NodeElement,
						Elem: &xml.Element{Local: "PID.10001"},
					}},
				},
			}},
		},
	}
	if _, err := XMLToHL7(dField); err == nil {
		t.Fatal("expected error for field index > 10000")
	}

	// Component position > 1,000 rejected.
	dComp := &xml.Document{
		Root: &xml.Element{
			Local: "HL7Message",
			Children: []xml.Node{{
				Kind: xml.NodeElement,
				Elem: &xml.Element{
					Local: "PID",
					Children: []xml.Node{{
						Kind: xml.NodeElement,
						Elem: &xml.Element{
							Local: "PID.5",
							Children: []xml.Node{{
								Kind: xml.NodeElement,
								Elem: &xml.Element{Local: "PID.5.1001"},
							}},
						},
					}},
				},
			}},
		},
	}
	if _, err := XMLToHL7(dComp); err == nil {
		t.Fatal("expected error for component index > 1000")
	}

	// Subcomponent position > 1,000 rejected.
	dSub := &xml.Document{
		Root: &xml.Element{
			Local: "HL7Message",
			Children: []xml.Node{{
				Kind: xml.NodeElement,
				Elem: &xml.Element{
					Local: "PID",
					Children: []xml.Node{{
						Kind: xml.NodeElement,
						Elem: &xml.Element{
							Local: "PID.5",
							Children: []xml.Node{{
								Kind: xml.NodeElement,
								Elem: &xml.Element{
									Local: "PID.5.1",
									Children: []xml.Node{{
										Kind: xml.NodeElement,
										Elem: &xml.Element{Local: "PID.5.1.1001"},
									}},
								},
							}},
						},
					}},
				},
			}},
		},
	}
	if _, err := XMLToHL7(dSub); err == nil {
		t.Fatal("expected error for subcomponent index > 1000")
	}

	// JSONToXML rejects invalid NCName element and attribute names.
	jd := json.New()
	_ = jd.FromAny(map[string]any{"bad><tag": "x"})
	if _, err := JSONToXML(jd); err == nil {
		t.Fatal("expected error for invalid XML element name in JSONToXML")
	}
	jdAttr := json.New()
	_ = jdAttr.FromAny(map[string]any{"root": map[string]any{"@bad=attr": "1"}})
	if _, err := JSONToXML(jdAttr); err == nil {
		t.Fatal("expected error for invalid XML attribute name in JSONToXML")
	}
}
