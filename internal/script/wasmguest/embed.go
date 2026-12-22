//go:build !wasm

// SPDX-License-Identifier: MPL-2.0

// Package wasmguest embeds the pure-Go WASI reactor hosting gopher-lua.
package wasmguest

import _ "embed"

// GuestWASM holds the compiled GOOS=wasip1 GOARCH=wasm reactor module.
//
//go:embed guest.wasm
var GuestWASM []byte
