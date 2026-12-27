// SPDX-License-Identifier: MPL-2.0

//go:build !windows

package main

import (
	"context"

	"github.com/pjlammertyn/joy-connect/internal/hardening"
)

func hardenProcess() error {
	return hardening.HardenProcess()
}

func checkFilePermissions(path string, wantDir bool) error {
	return hardening.CheckFilePermissions(path, wantDir)
}

func notifyReloadSignals(ctx context.Context, onReload func()) {
	hardening.NotifyReloadSignals(ctx, onReload)
}
