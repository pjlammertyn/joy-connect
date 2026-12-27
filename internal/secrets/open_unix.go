//go:build unix

// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"os"
	"syscall"
)

func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- operator-configured secret file opened with O_NOFOLLOW
}
