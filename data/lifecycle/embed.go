// SPDX-License-Identifier: Apache-2.0

// Package lifecycledata embeds dated database release lifecycle YAML files.
package lifecycledata

import "embed"

// FS holds all embedded lifecycle YAML files.
//
//go:embed *.yaml
var FS embed.FS
