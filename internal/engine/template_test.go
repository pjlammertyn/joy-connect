// SPDX-License-Identifier: MPL-2.0

package engine

import "testing"

func TestIsDefaultPayloadTemplateAndRender(t *testing.T) {
	for _, tpl := range []string{"", "   ", "${message.toString()}", " ${message.toString()} "} {
		if !isDefaultPayloadTemplate(tpl) {
			t.Errorf("expected isDefaultPayloadTemplate(%q) = true", tpl)
		}
	}
	for _, tpl := range []string{"WRAP:${message.toString()}", "${flow_map.k}:${message.toString()}", "${message.encoded}", "static"} {
		if isDefaultPayloadTemplate(tpl) {
			t.Errorf("expected isDefaultPayloadTemplate(%q) = false", tpl)
		}
	}

	meta := map[string]string{"source": "EHR"}
	fm := map[string]any{"env": "prod"}

	got := renderConnectorTemplate("[${message.id}|${meta.source}|${flow_map.env}] ${message.toString()}", "MSH|^~\\&", 42, meta, fm)
	want := "[42|EHR|prod] MSH|^~\\&"
	if got != want {
		t.Fatalf("renderConnectorTemplate toString got %q, want %q", got, want)
	}

	gotUnchanged := renderConnectorTemplate("RAW:${message.encoded}", "PAYLOAD", 7, meta, fm)
	if gotUnchanged != "RAW:${message.encoded}" {
		t.Fatalf("expected removed alias to remain untouched, got %q", gotUnchanged)
	}
}
