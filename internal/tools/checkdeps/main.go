// SPDX-License-Identifier: MPL-2.0

package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	goModPath := flag.String("gomod", "go.mod", "path to go.mod")
	depsDocPath := flag.String("deps", "docs/dependencies.md", "path to docs/dependencies.md")
	maxDirect := flag.Int("max-direct", 0, "optional maximum allowed direct Go modules (0 = unlimited, allow-list only)")
	flag.Parse()

	rep, err := CheckFiles(*goModPath, *depsDocPath, *maxDirect)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check-deps failed: %v\n", err)
		os.Exit(1)
	}
	if *maxDirect > 0 {
		fmt.Printf("check-deps OK: direct=%d/%d, indirect=%d, total_external=%d\n",
			rep.DirectCount, *maxDirect, rep.IndirectCount, rep.TotalExternal)
		return
	}
	fmt.Printf("check-deps OK: direct=%d, indirect=%d, total_external=%d\n",
		rep.DirectCount, rep.IndirectCount, rep.TotalExternal)
}
