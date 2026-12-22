// SPDX-License-Identifier: MPL-2.0

//go:build !slim || db_mysql

package modules

import _ "github.com/go-sql-driver/mysql"
