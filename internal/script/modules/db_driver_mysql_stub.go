// SPDX-License-Identifier: MPL-2.0

//go:build slim && !db_mysql

package modules

import "fmt"

func formatMySQLDSN(_, _, _ string, _ int, _ string, _ bool) (string, error) {
	return "", fmt.Errorf("mysql driver is disabled in slim build")
}
