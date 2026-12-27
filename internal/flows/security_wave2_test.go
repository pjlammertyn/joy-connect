// SPDX-License-Identifier: MPL-2.0

package flows

import (
	"os"
	"path/filepath"
	"testing"
)

func TestH14ImportYAMLRejectsSymlinkEscape(t *testing.T) {
	outer := t.TempDir()
	secretPath := filepath.Join(outer, "secret.lua")
	if err := os.WriteFile(secretPath, []byte("function transform(m, c) return m end"), 0o600); err != nil {
		t.Fatal(err)
	}
	baseDir := filepath.Join(outer, "flowdir")
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretPath, filepath.Join(baseDir, "escape.lua")); err != nil {
		t.Fatal(err)
	}

	yamlDoc := []byte(`apiVersion: joy-connect/v1
kind: Flow
metadata:
  name: sym-flow
  enabled: true
spec:
  storage:
    preset: production
  nodes:
    - id: in1
      kind: input
      type: memory
      inbound_type: hl7v2
      outbound_type: hl7v2
      transformer:
        script: file://escape.lua
    - id: out1
      kind: output
      type: noop
      inbound_type: hl7v2
      outbound_type: hl7v2
  edges:
    - from: in1
      to: out1
`)
	if _, err := ImportYAMLFromDir(yamlDoc, baseDir); err == nil {
		t.Fatal("expected symlink escape to be rejected by ImportYAMLFromDir")
	}
}
