// SPDX-License-Identifier: MPL-2.0

//go:build !windows

package hardening

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// CheckFilePermissions verifies path exists, matches wantDir, and has no group/other access bits.
func CheckFilePermissions(path string, wantDir bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return errs.Wrap(errs.KindNotFound, "path_not_found", fmt.Sprintf("stat %q", path), err)
	}
	if wantDir && !info.IsDir() {
		return errs.New(errs.KindValidation, "expected_directory", fmt.Sprintf("%q must be a directory", path))
	}
	if !wantDir && !info.Mode().IsRegular() {
		return errs.New(errs.KindValidation, "expected_regular_file", fmt.Sprintf("%q must be a regular file", path))
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return errs.New(errs.KindValidation, "insecure_permissions", fmt.Sprintf("%q has overly permissive mode %04o; expected no group/other access", path, perm))
	}
	return nil
}

// NotifyReloadSignals invokes onReload when SIGHUP is received until ctx is cancelled.
func NotifyReloadSignals(ctx context.Context, onReload func()) {
	if onReload == nil {
		return
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				onReload()
			}
		}
	}()
}
