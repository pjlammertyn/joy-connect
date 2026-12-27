// SPDX-License-Identifier: MPL-2.0

//go:build !slim || db_mysql

package modules

import (
	"fmt"

	"github.com/go-sql-driver/mysql"
)

func formatMySQLDSN(user, pass, host string, port int, database string, encryptDisabled bool) (string, error) {
	cfg := mysql.NewConfig()
	cfg.User = user
	cfg.Passwd = pass
	cfg.Net = "tcp"
	cfg.Addr = fmt.Sprintf("%s:%d", host, port)
	cfg.DBName = database
	cfg.ParseTime = true
	if encryptDisabled {
		cfg.TLSConfig = "false"
	} else {
		cfg.TLSConfig = "true"
	}
	return cfg.FormatDSN(), nil
}
