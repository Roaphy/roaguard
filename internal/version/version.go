// SPDX-License-Identifier: Apache-2.0

// Package version holds build-time version metadata for roaguard.
package version

import "fmt"

// Version, Commit, and Date are overridden via -ldflags at release build time.
var (
	Version = "0.0.0-dev"
	Commit  = "none"
	Date    = "unknown"
)

// String returns a single-line human-readable version identifier.
func String() string {
	return fmt.Sprintf("roaguard %s (commit %s, built %s, ui=%s)", Version, Commit, Date, UI)
}
