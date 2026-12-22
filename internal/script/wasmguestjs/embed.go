//go:build !wasm && (!slim || js)

// SPDX-License-Identifier: MPL-2.0

// Package wasmguestjs embeds the pure-Go WASI reactor hosting dop251/goja (ES5.1+ JS).
package wasmguestjs

import _ "embed"

// GuestJSWASM holds the compiled GOOS=wasip1 GOARCH=wasm JS reactor module.
//
//go:embed guest_js.wasm
var GuestJSWASM []byte
