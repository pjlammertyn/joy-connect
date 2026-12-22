// SPDX-License-Identifier: MPL-2.0

package modules

import (
	"database/sql"
	"slices"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/version"
)

func TestRegisteredSQLDriversMatchBuildVariant(t *testing.T) {
	drivers := sql.Drivers()
	if !slices.Contains(drivers, "sqlite") {
		t.Fatalf("expected pure-Go sqlite driver always registered, got %v", drivers)
	}
	if version.Variant == "slim" {
		for _, ext := range []string{"pgx", "mysql", "sqlserver"} {
			if slices.Contains(drivers, ext) {
				t.Fatalf("slim variant must not register external driver %q, got %v", ext, drivers)
			}
		}
		return
	}
	for _, ext := range []string{"pgx", "mysql", "sqlserver"} {
		if !slices.Contains(drivers, ext) {
			t.Fatalf("default variant expected external driver %q registered, got %v", ext, drivers)
		}
	}
}
