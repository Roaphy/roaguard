// SPDX-License-Identifier: Apache-2.0

// Package schemas embeds roaguard JSON Schema documents.
package schemas

import "embed"

// FS holds all embedded JSON Schema documents.
//
//go:embed *.json
var FS embed.FS
