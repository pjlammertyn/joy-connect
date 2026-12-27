// SPDX-License-Identifier: MPL-2.0

//go:build linux

package hardening

import (
	"fmt"
	"os"
	"runtime/debug"
	"syscall"
)

const prSetDumpable = 4

// HardenProcess disables core dumps, blocks same-UID ptrace/proc mem reads via
// PR_SET_DUMPABLE=0, sets umask(0077), and silences Go tracebacks by default.
func HardenProcess() error {
	var zero syscall.Rlimit
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &zero); err != nil {
		return fmt.Errorf("disable core dumps (RLIMIT_CORE=0): %w", err)
	}
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetDumpable, 0, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("disable process dumpable (PR_SET_DUMPABLE=0): %w", errno)
	}
	syscall.Umask(0o077)
	if os.Getenv("GOTRACEBACK") == "" {
		debug.SetTraceback("none")
	}
	return nil
}
