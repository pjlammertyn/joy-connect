//go:build wasm

// SPDX-License-Identifier: MPL-2.0

package script

func initSandbox(_ EngineOptions, _ *Engine) (scriptSandbox, error) {
	return nil, nil
}
