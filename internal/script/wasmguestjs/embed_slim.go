//go:build !wasm && slim && !js

// SPDX-License-Identifier: MPL-2.0

// Package wasmguestjs embeds the pure-Go WASI reactor hosting dop251/goja (excluded in slim builds).
package wasmguestjs

// GuestJSWASM is nil in slim builds when `-tags js` is not enabled.
var GuestJSWASM []byte
