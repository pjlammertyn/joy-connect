// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	fs.SetOutput(stderr)
	goModPath := fs.String("gomod", "go.mod", "path to go.mod")
	goSumPath := fs.String("gosum", "go.sum", "path to go.sum")
	depsDocPath := fs.String("deps", "docs/dependencies.md", "path to docs/dependencies.md")
	webLockPath := fs.String("web-lock", "", "optional path to web/package-lock.json")
	binaryPath := fs.String("binary", "", "optional path to compiled Go binary for buildinfo inspection")
	name := fs.String("name", "joy-connect", "root component name")
	ver := fs.String("version", "dev", "release version")
	outPath := fs.String("out", "", "destination CycloneDX JSON path (default stdout)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	bom, err := Generate(Options{
		GoModPath:   *goModPath,
		GoSumPath:   *goSumPath,
		DepsDocPath: *depsDocPath,
		WebLockPath: *webLockPath,
		BinaryPath:  *binaryPath,
		Name:        *name,
		Version:     *ver,
	})
	if err != nil {
		fmt.Fprintf(stderr, "sbom generation failed: %v\n", err)
		return 1
	}

	data, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "marshal sbom: %v\n", err)
		return 1
	}
	data = append(data, '\n')

	if strings.TrimSpace(*outPath) != "" {
		if err := os.WriteFile(*outPath, data, 0o600); err != nil {
			fmt.Fprintf(stderr, "write %s: %v\n", *outPath, err)
			return 1
		}
		fmt.Fprintf(stdout, "wrote CycloneDX 1.5 SBOM to %s (%d components)\n", *outPath, len(bom.Components))
		return 0
	}
	_, _ = stdout.Write(data)
	return 0
}
