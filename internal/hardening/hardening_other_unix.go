// SPDX-License-Identifier: MPL-2.0

//go:build !windows && !linux

package hardening

import (
	"fmt"
	"os"
	"runtime/debug"
	"syscall"
)

// HardenProcess disables core dumps, sets umask(0077), and silences Go tracebacks by default.
func HardenProcess() error {
	var zero syscall.Rlimit
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &zero); err != nil {
		return fmt.Errorf("disable core dumps (RLIMIT_CORE=0): %w", err)
	}
	syscall.Umask(0o077)
	if os.Getenv("GOTRACEBACK") == "" {
		debug.SetTraceback("none")
	}
	return nil
}
