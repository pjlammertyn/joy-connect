// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateCycloneDXSBOMFromFilesAndWebLock(t *testing.T) {
	dir := t.TempDir()
	goMod := filepath.Join(dir, "go.mod")
	goSum := filepath.Join(dir, "go.sum")
	depsDoc := filepath.Join(dir, "dependencies.md")
	webLock := filepath.Join(dir, "package-lock.json")

	if err := os.WriteFile(goMod, []byte(`module github.com/pjlammertyn/joy-connect

go 1.26

require (
	github.com/BurntSushi/toml v1.6.0
	go.yaml.in/yaml/v3 v3.0.6
)

require (
	golang.org/x/sys v0.51.0 // indirect
)
`), 0o600); err != nil {
		t.Fatal(err)
	}

	fakeHash := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	if err := os.WriteFile(goSum, []byte(
		"github.com/BurntSushi/toml v1.6.0 h1:"+fakeHash+"\n"+
			"github.com/BurntSushi/toml v1.6.0/go.mod h1:"+fakeHash+"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(depsDoc, []byte(`# Dependencies

## Direct Go Modules (Core)

| Module | Version | Purpose | Licence | Transitive | Added-by |
|---|---|---|---|---|---|
| `+"`github.com/BurntSushi/toml`"+` | v1.6.0 | TOML | MIT | 0 | WP0.2 |
| `+"`go.yaml.in/yaml/v3`"+` | v3.0.6 | YAML | MIT / Apache-2.0 | 0 | WP0.12 |
`), 0o600); err != nil {
		t.Fatal(err)
	}

	webHash := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 64))
	if err := os.WriteFile(webLock, []byte(`{
  "packages": {
    "": { "name": "web", "version": "1.0.0" },
    "node_modules/lit": { "version": "3.3.3", "license": "BSD-3-Clause", "integrity": "sha512-`+webHash+`", "dev": false },
    "node_modules/esbuild": { "version": "0.25.12", "license": "MIT", "dev": true }
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}

	bom, err := Generate(Options{
		GoModPath:   goMod,
		GoSumPath:   goSum,
		DepsDocPath: depsDoc,
		WebLockPath: webLock,
		Name:        "joy-connect-engine",
		Version:     "v1.0.0",
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.5" || bom.Metadata.Component.Version != "v1.0.0" {
		t.Fatalf("unexpected BOM header: %+v", bom)
	}
	// Expect 3 Go modules + 1 runtime npm package (esbuild dev=true excluded) = 4 components.
	if len(bom.Components) != 4 {
		t.Fatalf("expected 4 components (dev npm excluded), got %d: %+v", len(bom.Components), bom.Components)
	}

	var foundTOML, foundLit bool
	for _, c := range bom.Components {
		if c.Name == "github.com/BurntSushi/toml" {
			foundTOML = true
			if len(c.Hashes) != 1 || c.Hashes[0].Alg != "SHA-256" || len(c.Licenses) != 1 || c.Licenses[0].License.ID != "MIT" {
				t.Fatalf("unexpected toml component: %+v", c)
			}
		}
		if c.Name == "lit" {
			foundLit = true
			if !strings.HasPrefix(c.PURL, "pkg:npm/lit@3.3.3") || len(c.Hashes) != 1 || c.Hashes[0].Alg != "SHA-512" {
				t.Fatalf("unexpected lit component: %+v", c)
			}
		}
	}
	if !foundTOML || !foundLit {
		t.Fatalf("missing expected components: toml=%v lit=%v", foundTOML, foundLit)
	}

	// Test CLI run to file and stdout, plus error exits.
	outFile := filepath.Join(dir, "bom.cdx.json")
	var out, errBuf bytes.Buffer
	if code := run([]string{"-gomod", goMod, "-gosum", goSum, "-deps", depsDoc, "-web-lock", webLock, "-out", outFile}, &out, &errBuf); code != 0 {
		t.Fatalf("run -out exit=%d stderr=%s", code, errBuf.String())
	}
	rawOut, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	var parsed CycloneDXBOM
	if err := json.Unmarshal(rawOut, &parsed); err != nil || parsed.BOMFormat != "CycloneDX" {
		t.Fatalf("written SBOM invalid JSON: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-gomod", goMod, "-binary", os.Args[0]}, &out, &errBuf); code != 0 {
		t.Fatalf("run -binary (test exe) exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"SHA-256"`) || !strings.Contains(out.String(), `"go:version"`) {
		t.Fatalf("expected binary SHA-256 and go:version in SBOM output: %s", out.String())
	}

	if code := run([]string{"-unknown-flag"}, &out, &errBuf); code != 2 {
		t.Fatalf("invalid flag exit=%d, want 2", code)
	}
	if code := run([]string{"-gomod", filepath.Join(dir, "missing.mod")}, &out, &errBuf); code != 1 {
		t.Fatalf("missing go.mod exit=%d, want 1", code)
	}
}
