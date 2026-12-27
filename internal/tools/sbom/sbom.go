// SPDX-License-Identifier: MPL-2.0

// Command sbom generates deterministic CycloneDX 1.5 JSON SBOMs from go.mod, go.sum,
// docs/dependencies.md, optional web/package-lock.json, and optional compiled Go binaries
// using only the Go standard library (SPEC §2.2, §12.3).
package main

import (
	"bufio"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
)

// Options configures SBOM generation inputs.
type Options struct {
	GoModPath   string
	GoSumPath   string
	DepsDocPath string
	WebLockPath string
	BinaryPath  string
	Name        string
	Version     string
}

// CycloneDXBOM represents a CycloneDX 1.5 JSON Software Bill of Materials.
type CycloneDXBOM struct {
	BOMFormat   string         `json:"bomFormat"`
	SpecVersion string         `json:"specVersion"`
	Version     int            `json:"version"`
	Metadata    BOMMetadata    `json:"metadata"`
	Components  []BOMComponent `json:"components"`
}

// BOMMetadata identifies the root application component and generator tool.
type BOMMetadata struct {
	Tools     []BOMTool    `json:"tools"`
	Component BOMComponent `json:"component"`
}

// BOMTool identifies the SBOM generator.
type BOMTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// BOMComponent describes one dependency or root artifact in CycloneDX format.
type BOMComponent struct {
	Type       string          `json:"type"`
	BOMRef     string          `json:"bom-ref,omitempty"`
	Name       string          `json:"name"`
	Version    string          `json:"version"`
	PURL       string          `json:"purl,omitempty"`
	Scope      string          `json:"scope,omitempty"`
	Licenses   []BOMLicenseRef `json:"licenses,omitempty"`
	Hashes     []BOMHash       `json:"hashes,omitempty"`
	Properties []BOMProperty   `json:"properties,omitempty"`
}

// BOMLicenseRef wraps a CycloneDX license expression/ID.
type BOMLicenseRef struct {
	License BOMLicense `json:"license"`
}

// BOMLicense carries an SPDX license identifier or name.
type BOMLicense struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// BOMHash carries an algorithm + digest pair.
type BOMHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

// BOMProperty attaches key/value metadata.
type BOMProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Generate builds a deterministic CycloneDX 1.5 JSON BOM from opts.
func Generate(opts Options) (*CycloneDXBOM, error) {
	if strings.TrimSpace(opts.GoModPath) == "" {
		return nil, fmt.Errorf("gomod path is required")
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = "joy-connect"
	}
	ver := strings.TrimSpace(opts.Version)
	if ver == "" {
		ver = "dev"
	}

	goModBytes, err := os.ReadFile(opts.GoModPath)
	if err != nil {
		return nil, fmt.Errorf("read go.mod: %w", err)
	}
	direct, indirect := parseGoModReqs(string(goModBytes))

	licMap := map[string]string{}
	if strings.TrimSpace(opts.DepsDocPath) != "" {
		if rawDeps, rErr := os.ReadFile(opts.DepsDocPath); rErr == nil {
			licMap = parseDocLicenses(string(rawDeps))
		}
	}

	sumHashes := map[string]string{}
	if strings.TrimSpace(opts.GoSumPath) != "" {
		if rawSum, rErr := os.ReadFile(opts.GoSumPath); rErr == nil {
			sumHashes = parseGoSumHashes(string(rawSum))
		}
	}

	rootComp := BOMComponent{
		Type:    "application",
		BOMRef:  name + "@" + ver,
		Name:    name,
		Version: ver,
		Licenses: []BOMLicenseRef{
			{License: BOMLicense{ID: "MPL-2.0"}},
		},
	}

	type modKey struct {
		path    string
		version string
		scope   string
	}
	var goMods []modKey

	if strings.TrimSpace(opts.BinaryPath) != "" {
		binHash, err := fileSHA256(opts.BinaryPath)
		if err != nil {
			return nil, fmt.Errorf("hash binary: %w", err)
		}
		rootComp.Hashes = append(rootComp.Hashes, BOMHash{Alg: "SHA-256", Content: binHash})

		bi, err := buildinfo.ReadFile(opts.BinaryPath)
		if err != nil {
			return nil, fmt.Errorf("read Go buildinfo from %s: %w", opts.BinaryPath, err)
		}
		directSet := make(map[string]bool, len(direct))
		for p := range direct {
			directSet[p] = true
		}
		for _, dep := range bi.Deps {
			if dep == nil || dep.Path == "" {
				continue
			}
			sc := "optional"
			if directSet[dep.Path] {
				sc = "required"
			}
			goMods = append(goMods, modKey{path: dep.Path, version: dep.Version, scope: sc})
		}
		rootComp.Properties = append(rootComp.Properties, BOMProperty{Name: "go:version", Value: bi.GoVersion})
	} else {
		for p, v := range direct {
			goMods = append(goMods, modKey{path: p, version: v, scope: "required"})
		}
		for p, v := range indirect {
			goMods = append(goMods, modKey{path: p, version: v, scope: "optional"})
		}
	}

	components := make([]BOMComponent, 0, len(goMods))
	for _, m := range goMods {
		purl := goModulePURL(m.path, m.version)
		comp := BOMComponent{
			Type:    "library",
			BOMRef:  purl,
			Name:    m.path,
			Version: m.version,
			PURL:    purl,
			Scope:   m.scope,
		}
		if lic, ok := licMap[m.path]; ok && lic != "" {
			comp.Licenses = splitLicenses(lic)
		}
		if h, ok := sumHashes[m.path+"@"+m.version]; ok && h != "" {
			comp.Hashes = []BOMHash{{Alg: "SHA-256", Content: h}}
		}
		components = append(components, comp)
	}

	if strings.TrimSpace(opts.WebLockPath) != "" {
		webComps, err := parseWebLockComponents(opts.WebLockPath)
		if err != nil {
			return nil, fmt.Errorf("parse web lockfile: %w", err)
		}
		components = append(components, webComps...)
	}

	sort.Slice(components, func(i, j int) bool {
		if components[i].PURL != components[j].PURL {
			return components[i].PURL < components[j].PURL
		}
		return components[i].Name < components[j].Name
	})

	return &CycloneDXBOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.5",
		Version:     1,
		Metadata: BOMMetadata{
			Tools: []BOMTool{{
				Vendor:  "Joy Connect",
				Name:    "joy-connect-sbom",
				Version: ver,
			}},
			Component: rootComp,
		},
		Components: components,
	}, nil
}

func parseGoModReqs(content string) (direct, indirect map[string]string) {
	direct = make(map[string]string)
	indirect = make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(content))
	inBlock := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if inBlock {
			if strings.HasPrefix(line, ")") {
				inBlock = false
				continue
			}
			recordGoModLine(line, direct, indirect)
			continue
		}
		if strings.HasPrefix(line, "require") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "require"))
			if strings.HasPrefix(rest, "(") {
				inBlock = true
				continue
			}
			recordGoModLine(rest, direct, indirect)
		}
	}
	return direct, indirect
}

func recordGoModLine(line string, direct, indirect map[string]string) {
	code, comment, hasComment := strings.Cut(line, "//")
	fields := strings.Fields(strings.TrimSpace(code))
	if len(fields) < 2 {
		return
	}
	if hasComment && strings.Contains(comment, "indirect") {
		indirect[fields[0]] = fields[1]
	} else {
		direct[fields[0]] = fields[1]
	}
}

func parseGoSumHashes(content string) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		mod, ver, h := fields[0], fields[1], fields[2]
		if strings.HasSuffix(ver, "/go.mod") {
			continue
		}
		if strings.HasPrefix(h, "h1:") {
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "h1:")); err == nil && len(raw) == 32 {
				out[mod+"@"+ver] = hex.EncodeToString(raw)
			}
		}
	}
	return out
}

func parseDocLicenses(content string) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(content))
	inTable := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "|") {
			if line == "" {
				inTable = false
			}
			continue
		}
		parts := strings.Split(strings.Trim(line, "|"), "|")
		if len(parts) < 4 {
			continue
		}
		for i := range parts {
			parts[i] = strings.TrimSpace(strings.Trim(strings.TrimSpace(parts[i]), "`"))
		}
		if strings.EqualFold(parts[0], "Module") && strings.EqualFold(parts[1], "Version") {
			inTable = true
			continue
		}
		if !inTable || strings.Trim(parts[0], "-: ") == "" {
			continue
		}
		out[parts[0]] = parts[3]
	}
	return out
}

func parseWebLockComponents(lockPath string) ([]BOMComponent, error) {
	raw, err := os.ReadFile(lockPath) // #nosec G304 -- CLI build-tool lockfile path
	if err != nil {
		return nil, err
	}
	var doc struct {
		Packages map[string]struct {
			Version   string `json:"version"`
			License   string `json:"license"`
			Integrity string `json:"integrity"`
			Dev       bool   `json:"dev"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var comps []BOMComponent
	for k, pkg := range doc.Packages {
		if k == "" || pkg.Dev || pkg.Version == "" {
			continue
		}
		pkgName := strings.TrimPrefix(k, "node_modules/")
		if idx := strings.LastIndex(pkgName, "node_modules/"); idx >= 0 {
			pkgName = pkgName[idx+len("node_modules/"):]
		}
		purl := "pkg:npm/" + url.PathEscape(pkgName) + "@" + url.PathEscape(pkg.Version)
		c := BOMComponent{
			Type:    "library",
			BOMRef:  purl,
			Name:    pkgName,
			Version: pkg.Version,
			PURL:    purl,
			Scope:   "required",
		}
		if pkg.License != "" {
			c.Licenses = splitLicenses(pkg.License)
		}
		if strings.HasPrefix(pkg.Integrity, "sha512-") {
			if rawH, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(pkg.Integrity, "sha512-")); err == nil {
				c.Hashes = []BOMHash{{Alg: "SHA-512", Content: hex.EncodeToString(rawH)}}
			}
		}
		comps = append(comps, c)
	}
	return comps, nil
}

func goModulePURL(modPath, ver string) string {
	parts := strings.Split(modPath, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return "pkg:golang/" + strings.Join(parts, "/") + "@" + url.PathEscape(ver)
}

func splitLicenses(raw string) []BOMLicenseRef {
	var out []BOMLicenseRef
	for _, p := range strings.Split(raw, "/") {
		id := strings.TrimSpace(p)
		if id != "" {
			out = append(out, BOMLicenseRef{License: BOMLicense{ID: id}})
		}
	}
	return out
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- CLI build-tool artifact path
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
