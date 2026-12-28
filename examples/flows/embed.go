// SPDX-License-Identifier: MPL-2.0

// Package demoflows embeds runnable GitOps YAML demo flows shipped with Joy Connect.
package demoflows

import "embed"

//go:embed *.flow.yaml
var files embed.FS

// DemoFlowSpec identifies one embedded demo flow YAML document.
type DemoFlowSpec struct {
	Slug string
	YAML []byte
}

// All returns the embedded demo flows in display order (sync first, queued second).
func All() []DemoFlowSpec {
	syncYAML, _ := files.ReadFile("demo-hl7-mllp-sync.flow.yaml")
	queuedYAML, _ := files.ReadFile("demo-hl7-mllp-queued.flow.yaml")
	return []DemoFlowSpec{
		{Slug: "demo-hl7-mllp-sync", YAML: syncYAML},
		{Slug: "demo-hl7-mllp-queued", YAML: queuedYAML},
	}
}
