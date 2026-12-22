// SPDX-License-Identifier: MPL-2.0

//go:build !slim || db_postgres

package modules

import _ "github.com/jackc/pgx/v5/stdlib"
