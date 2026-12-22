//go:build slim && !db_postgres

// SPDX-License-Identifier: MPL-2.0

package sqlite

import (
	"context"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func openPostgres(_ context.Context, _ Options) (*Store, error) {
	return nil, errs.New(errs.KindNotImplemented, "postgres_excluded_slim",
		"PostgreSQL backend is excluded from slim builds (rebuild with -tags db_postgres or use the default binary)")
}
