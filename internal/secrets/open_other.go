//go:build !unix

// SPDX-License-Identifier: MPL-2.0

package secrets

import "os"

func openNoFollow(path string) (*os.File, error) {
	return os.Open(path)
}
