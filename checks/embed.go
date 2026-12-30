// SPDX-License-Identifier: Apache-2.0

// Package checksdata embeds the reviewed built-in check YAML files.
package checksdata

import "embed"

// FS holds all built-in check YAML files.
//
//go:embed *.yaml
var FS embed.FS
