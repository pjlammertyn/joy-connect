// SPDX-License-Identifier: MPL-2.0

//go:build !slim

package version

// Variant identifies the build variant ("default" includes default external SQL drivers; "slim" omits them).
const Variant = "default"
