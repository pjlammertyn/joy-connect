// SPDX-License-Identifier: MPL-2.0

// Command checkdeps enforces SPEC §2.2 supply-chain rules against go.mod and docs/dependencies.md.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// ModuleReq represents a module requirement parsed from go.mod.
type ModuleReq struct {
	Path     string
	Version  string
	Indirect bool
}

// DepRecord represents a row in docs/dependencies.md.
type DepRecord struct {
	Module     string
	Version    string
	Purpose    string
	Licence    string
	Transitive string
	AddedBy    string
}

// Report summarizes dependency counts after validation succeeds.
type Report struct {
	DirectCount   int
	IndirectCount int
	TotalExternal int
}

// CheckFiles loads go.mod and docs/dependencies.md from disk and validates them.
func CheckFiles(goModPath, depsDocPath string, maxDirect int) (*Report, error) {
	modFile, err := os.Open(goModPath) // #nosec G304 -- CLI dev-tool input file path
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", goModPath, err)
	}
	defer modFile.Close()

	depsFile, err := os.Open(depsDocPath) // #nosec G304 -- CLI dev-tool input file path
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", depsDocPath, err)
	}
	defer depsFile.Close()

	return CheckReaders(modFile, depsFile, maxDirect)
}

// CheckReaders validates direct modules, versions, optional budget (when maxDirect > 0), and documentation completeness.
func CheckReaders(goMod, depsDoc io.Reader, maxDirect int) (*Report, error) {
	if maxDirect < 0 {
		return nil, fmt.Errorf("maxDirect must be >= 0, got %d", maxDirect)
	}

	direct, indirect, err := ParseGoMod(goMod)
	if err != nil {
		return nil, fmt.Errorf("parse go.mod: %w", err)
	}

	records, err := ParseDependenciesDoc(depsDoc)
	if err != nil {
		return nil, fmt.Errorf("parse dependencies doc: %w", err)
	}

	var problems []string
	if maxDirect > 0 && len(direct) > maxDirect {
		problems = append(problems, fmt.Sprintf("direct dependency count %d exceeds budget %d", len(direct), maxDirect))
	}

	seen := make(map[string]struct{}, len(direct))
	for _, req := range direct {
		seen[req.Path] = struct{}{}
		rec, ok := records[req.Path]
		if !ok {
			problems = append(problems, fmt.Sprintf("direct dependency %q (%s) is not documented in docs/dependencies.md", req.Path, req.Version))
			continue
		}
		if rec.Version != req.Version {
			problems = append(problems, fmt.Sprintf("dependency %q version mismatch: go.mod has %s, docs/dependencies.md has %s", req.Path, req.Version, rec.Version))
		}
		if strings.TrimSpace(rec.Purpose) == "" {
			problems = append(problems, fmt.Sprintf("dependency %q is missing purpose in docs/dependencies.md", req.Path))
		}
		if strings.TrimSpace(rec.Licence) == "" {
			problems = append(problems, fmt.Sprintf("dependency %q is missing licence in docs/dependencies.md", req.Path))
		} else if !isApprovedLicence(rec.Licence) {
			problems = append(problems, fmt.Sprintf("dependency %q has unapproved licence %q in docs/dependencies.md", req.Path, rec.Licence))
		}
	}

	var stale []string
	for mod := range records {
		if _, ok := seen[mod]; !ok {
			stale = append(stale, mod)
		}
	}
	sort.Strings(stale)
	for _, mod := range stale {
		problems = append(problems, fmt.Sprintf("documented dependency %q is not present in go.mod", mod))
	}

	if len(problems) > 0 {
		return nil, errors.New(strings.Join(problems, "; "))
	}

	return &Report{
		DirectCount:   len(direct),
		IndirectCount: len(indirect),
		TotalExternal: len(direct) + len(indirect),
	}, nil
}

// ParseGoMod extracts direct and indirect module requirements from a go.mod stream.
func ParseGoMod(r io.Reader) (direct, indirect []ModuleReq, err error) {
	scanner := bufio.NewScanner(r)
	inRequire := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}

		if inRequire {
			if line == ")" || strings.HasPrefix(line, ")") {
				inRequire = false
				continue
			}
			req, ok, parseErr := parseRequireLine(line)
			if parseErr != nil {
				return nil, nil, parseErr
			}
			if ok {
				if req.Indirect {
					indirect = append(indirect, req)
				} else {
					direct = append(direct, req)
				}
			}
			continue
		}

		if strings.HasPrefix(line, "require") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "require"))
			if strings.HasPrefix(rest, "(") {
				inRequire = true
				continue
			}
			req, ok, parseErr := parseRequireLine(rest)
			if parseErr != nil {
				return nil, nil, parseErr
			}
			if ok {
				if req.Indirect {
					indirect = append(indirect, req)
				} else {
					direct = append(direct, req)
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	if inRequire {
		return nil, nil, errors.New("unclosed require block")
	}
	return direct, indirect, nil
}

func parseRequireLine(line string) (ModuleReq, bool, error) {
	code, comment, hasComment := strings.Cut(line, "//")
	code = strings.TrimSpace(code)
	if code == "" {
		return ModuleReq{}, false, nil
	}
	fields := strings.Fields(code)
	if len(fields) < 2 {
		return ModuleReq{}, false, fmt.Errorf("malformed require line %q", line)
	}
	isIndirect := hasComment && strings.Contains(comment, "indirect")
	return ModuleReq{
		Path:     fields[0],
		Version:  fields[1],
		Indirect: isIndirect,
	}, true, nil
}

// ParseDependenciesDoc parses the Markdown table of direct Go modules.
func ParseDependenciesDoc(r io.Reader) (map[string]DepRecord, error) {
	scanner := bufio.NewScanner(r)
	records := make(map[string]DepRecord)
	inTable := false
	headerSeen := false

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "|") {
			if inTable && line == "" {
				inTable = false
				headerSeen = false
			}
			continue
		}

		cells := splitMarkdownRow(line)
		if len(cells) < 5 {
			continue
		}

		if !headerSeen {
			if strings.EqualFold(cells[0], "Module") && strings.EqualFold(cells[1], "Version") {
				inTable = true
				headerSeen = true
			}
			continue
		}

		if !inTable {
			continue
		}

		// Skip markdown separator row (|---|---|...)
		if isSeparatorRow(cells) {
			continue
		}

		mod := cleanCell(cells[0])
		if mod == "" {
			continue
		}
		var addedBy string
		if len(cells) >= 6 {
			addedBy = cleanCell(cells[5])
		}
		records[mod] = DepRecord{
			Module:     mod,
			Version:    cleanCell(cells[1]),
			Purpose:    cleanCell(cells[2]),
			Licence:    cleanCell(cells[3]),
			Transitive: cleanCell(cells[4]),
			AddedBy:    addedBy,
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return records, nil
}

func splitMarkdownRow(line string) []string {
	trimmed := strings.TrimSpace(line)
	trimmed = strings.TrimPrefix(trimmed, "|")
	trimmed = strings.TrimSuffix(trimmed, "|")
	parts := strings.Split(trimmed, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func isSeparatorRow(cells []string) bool {
	for _, c := range cells {
		stripped := strings.Trim(c, "-: ")
		if stripped != "" {
			return false
		}
	}
	return true
}

func cleanCell(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "`")
	return strings.TrimSpace(s)
}

func isApprovedLicence(raw string) bool {
	parts := strings.Split(raw, "/")
	found := false
	for _, p := range parts {
		lic := strings.ToUpper(strings.TrimSpace(p))
		if lic == "" {
			continue
		}
		found = true
		switch lic {
		case "MIT", "APACHE-2.0", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "MPL-2.0", "ISC", "ZLIB", "UNLICENSE":
		default:
			return false
		}
	}
	return found
}
