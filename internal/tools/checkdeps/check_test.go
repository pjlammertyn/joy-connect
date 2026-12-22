// SPDX-License-Identifier: MPL-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckDependencies(t *testing.T) {
	validDoc := `# Dependencies

## Direct Go Modules (Core)

| Module | Version | Purpose | Licence | Transitive | Added-by |
|---|---|---|---|---|---|
| ` + "`github.com/BurntSushi/toml`" + ` | v1.4.0 | TOML config parser | MIT | 0 | WP0.2 |
`

	emptyDoc := `# Dependencies

## Direct Go Modules (Core)

| Module | Version | Purpose | Licence | Transitive | Added-by |
|---|---|---|---|---|---|
`

	tests := []struct {
		name         string
		goMod        string
		depsDoc      string
		maxDirect    int
		wantErr      string
		wantDirect   int
		wantIndirect int
	}{
		{
			name: "zero dependencies",
			goMod: `module github.com/pjlammertyn/joy-connect

go 1.24
`,
			depsDoc:      emptyDoc,
			maxDirect:    12,
			wantDirect:   0,
			wantIndirect: 0,
		},
		{
			name: "valid allowed direct dependency",
			goMod: `module github.com/pjlammertyn/joy-connect

go 1.24

require github.com/BurntSushi/toml v1.4.0
`,
			depsDoc:      validDoc,
			maxDirect:    12,
			wantDirect:   1,
			wantIndirect: 0,
		},
		{
			name: "indirect dependencies counted in transitive without failing direct budget",
			goMod: `module github.com/pjlammertyn/joy-connect

go 1.24

require (
	github.com/BurntSushi/toml v1.4.0
)

require (
	example.org/transitive/a v0.1.0 // indirect
	example.org/transitive/b v0.2.0 // indirect
)
`,
			depsDoc:      validDoc,
			maxDirect:    12,
			wantDirect:   1,
			wantIndirect: 2,
		},
		{
			name: "unlisted dummy dependency fails",
			goMod: `module github.com/pjlammertyn/joy-connect

go 1.24

require (
	github.com/BurntSushi/toml v1.4.0
	example.org/dummy/pkg v1.0.0
)
`,
			depsDoc:   validDoc,
			maxDirect: 12,
			wantErr:   "example.org/dummy/pkg",
		},
		{
			name: "version mismatch fails",
			goMod: `module github.com/pjlammertyn/joy-connect

go 1.24

require github.com/BurntSushi/toml v1.5.0
`,
			depsDoc:   validDoc,
			maxDirect: 12,
			wantErr:   "version mismatch",
		},
		{
			name: "stale doc entry absent from go.mod fails",
			goMod: `module github.com/pjlammertyn/joy-connect

go 1.24
`,
			depsDoc:   validDoc,
			maxDirect: 12,
			wantErr:   "not present in go.mod",
		},
		{
			name: "unlimited allow-list mode (maxDirect 0) allows documented modules",
			goMod: `module github.com/pjlammertyn/joy-connect

go 1.26

require (
	example.org/m01 v1.0.0
	example.org/m02 v1.0.0
)
`,
			depsDoc: `# Dependencies
| Module | Version | Purpose | Licence | Transitive | Added-by |
|---|---|---|---|---|---|
| example.org/m01 | v1.0.0 | p1 | MIT | 0 | WP0.1 |
| example.org/m02 | v1.0.0 | p2 | MIT | 0 | WP0.1 |
`,
			maxDirect:    0,
			wantDirect:   2,
			wantIndirect: 0,
		},
		{
			name: "direct budget exceeded fails",
			goMod: `module github.com/pjlammertyn/joy-connect

go 1.24

require (
	example.org/m01 v1.0.0
	example.org/m02 v1.0.0
)
`,
			depsDoc: `# Dependencies
| Module | Version | Purpose | Licence | Transitive | Added-by |
|---|---|---|---|---|---|
| example.org/m01 | v1.0.0 | p1 | MIT | 0 | WP0.1 |
| example.org/m02 | v1.0.0 | p2 | MIT | 0 | WP0.1 |
`,
			maxDirect: 1,
			wantErr:   "exceeds budget",
		},
		{
			name: "missing purpose or licence fails",
			goMod: `module github.com/pjlammertyn/joy-connect

go 1.24

require github.com/BurntSushi/toml v1.4.0
`,
			depsDoc: `# Dependencies
| Module | Version | Purpose | Licence | Transitive | Added-by |
|---|---|---|---|---|---|
| github.com/BurntSushi/toml | v1.4.0 | | MIT | 0 | WP0.2 |
`,
			maxDirect: 12,
			wantErr:   "missing purpose",
		},
		{
			name: "unapproved licence fails",
			goMod: `module github.com/pjlammertyn/joy-connect

go 1.26

require example.org/gplmod v1.0.0
`,
			depsDoc: `# Dependencies
| Module | Version | Purpose | Licence | Transitive | Added-by |
|---|---|---|---|---|---|
| example.org/gplmod | v1.0.0 | test | AGPL-3.0 | 0 | M1 |
`,
			maxDirect: 0,
			wantErr:   "unapproved licence",
		},
		{
			name: "core and extension build-tagged tables both validated",
			goMod: `module github.com/pjlammertyn/joy-connect

go 1.26

require (
	github.com/BurntSushi/toml v1.6.0
	github.com/jackc/pgx/v5 v5.13.0
)
`,
			depsDoc: `# Dependencies

## Direct Go Modules (Core)

| Module | Version | Purpose | Licence | Transitive | Added-by |
|---|---|---|---|---|---|
| ` + "`github.com/BurntSushi/toml`" + ` | v1.6.0 | TOML | MIT | 0 | WP0.2 |

## Extension Go Modules (Build-Tagged)

| Module | Version | Purpose | Licence | Transitive | Build-Tags | Added-by |
|---|---|---|---|---|---|---|
| ` + "`github.com/jackc/pgx/v5`" + ` | v5.13.0 | Postgres | MIT | 3 | ` + "`!slim || db_postgres`" + ` | M7 |
`,
			maxDirect:  0,
			wantDirect: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := CheckReaders(strings.NewReader(tc.goMod), strings.NewReader(tc.depsDoc), tc.maxDirect)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil (report: %+v)", tc.wantErr, rep)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if rep.DirectCount != tc.wantDirect {
				t.Fatalf("DirectCount = %d, want %d", rep.DirectCount, tc.wantDirect)
			}
			if rep.IndirectCount != tc.wantIndirect {
				t.Fatalf("IndirectCount = %d, want %d", rep.IndirectCount, tc.wantIndirect)
			}
		})
	}
}

func TestCheckFilesAndErrors(t *testing.T) {
	dir := t.TempDir()
	modPath := filepath.Join(dir, "go.mod")
	depsPath := filepath.Join(dir, "dependencies.md")

	if err := os.WriteFile(modPath, []byte("module example.org/test\n\ngo 1.24\n\nrequire github.com/BurntSushi/toml v1.6.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(depsPath, []byte("| Module | Version | Purpose | Licence | Transitive | Added-by |\n|---|---|---|---|---|---|\n| github.com/BurntSushi/toml | v1.6.0 | TOML | MIT | 0 | WP0.2 |\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := CheckFiles(modPath, depsPath, 12)
	if err != nil {
		t.Fatalf("CheckFiles: %v", err)
	}
	if rep.DirectCount != 1 || rep.TotalExternal != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	if _, err := CheckFiles(filepath.Join(dir, "missing.mod"), depsPath, 12); err == nil {
		t.Fatal("expected error for missing go.mod")
	}
	if _, err := CheckFiles(modPath, filepath.Join(dir, "missing.md"), 12); err == nil {
		t.Fatal("expected error for missing deps doc")
	}
	if _, err := CheckReaders(strings.NewReader("module x\n"), strings.NewReader(""), -1); err == nil {
		t.Fatal("expected error for maxDirect < 0")
	}
	if _, _, err := ParseGoMod(strings.NewReader("require (\n\texample.org/a v1.0.0\n")); err == nil {
		t.Fatal("expected error for unclosed require block")
	}
	if _, _, err := ParseGoMod(strings.NewReader("require badline\n")); err == nil {
		t.Fatal("expected error for malformed require line")
	}
}
