// SPDX-License-Identifier: Apache-2.0

package main

import (
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/reportload"
)

// renderReport renders res in format and returns the canonical scan digest.
// It delegates to reportload so live scans, API downloads, and the
// `roaguard report` CLI all share one rendering path.
func renderReport(format string, res core.ScanResult) ([]byte, string, error) {
	return reportload.Render(format, res)
}
