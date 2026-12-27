// SPDX-License-Identifier: MPL-2.0

//go:build windows

package main

import (
	"context"

	"github.com/pjlammertyn/joy-connect/internal/hardening"
)

type daclEntry = hardening.DACLEntry

const traverseOnlyMask = uint32(0x00100000 | 0x00000020)

func hardenProcess() error {
	return hardening.HardenProcess()
}

func checkFilePermissions(path string, wantDir bool) error {
	return hardening.CheckFilePermissions(path, wantDir)
}

func validateWindowsDACLEntries(path string, entries []daclEntry, currentUserSID string) error {
	return hardening.ValidateWindowsDACLEntries(path, entries, currentUserSID)
}

func isAllowedWindowsSID(sid, currentUserSID string) bool {
	return hardening.IsAllowedWindowsSID(sid, currentUserSID)
}

func notifyReloadSignals(ctx context.Context, onReload func()) {
	hardening.NotifyReloadSignals(ctx, onReload)
}
