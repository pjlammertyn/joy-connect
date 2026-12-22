// SPDX-License-Identifier: MPL-2.0

// Package version holds build-time version metadata stamped via -ldflags.
package version

import (
	"database/sql"
	"fmt"
	"runtime"
	"sort"
)

// Build-time variables populated via -ldflags "-X ...".
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

// Info describes the binary build metadata.
type Info struct {
	Component  string   `json:"component"`
	Variant    string   `json:"variant"`
	Version    string   `json:"version"`
	Commit     string   `json:"commit"`
	BuildDate  string   `json:"build_date"`
	GoVersion  string   `json:"go_version"`
	OS         string   `json:"os"`
	Arch       string   `json:"arch"`
	SQLDrivers []string `json:"sql_drivers,omitempty"`
}

// Get returns the build metadata for the named component.
func Get(component string) Info {
	drivers := sql.Drivers()
	sort.Strings(drivers)
	return Info{
		Component:  component,
		Variant:    Variant,
		Version:    Version,
		Commit:     Commit,
		BuildDate:  BuildDate,
		GoVersion:  runtime.Version(),
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		SQLDrivers: drivers,
	}
}

// String formats Info as a single human-readable line.
func (i Info) String() string {
	return fmt.Sprintf("%s %s [%s] (commit %s, built %s, %s %s/%s)",
		i.Component, i.Version, i.Variant, i.Commit, i.BuildDate, i.GoVersion, i.OS, i.Arch)
}
