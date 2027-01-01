// SPDX-License-Identifier: Apache-2.0

// Package jsonreport renders deterministic, defense-in-depth redacted JSON
// scan reports conforming to schemas/report.schema.json.
package jsonreport

import (
	"encoding/json"
	"fmt"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/report/reportutil"
)

// Marshal returns canonical indented JSON with scan_digest_sha256 embedded.
// It defensively sorts targets and findings, re-applies Layer-2 redaction to
// every finding's evidence, and enforces status invariants before encoding.
func Marshal(res core.ScanResult) ([]byte, error) {
	out, _, err := reportutil.PrepareWithDigest(res)
	if err != nil {
		return nil, err
	}
	indented, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal indented report: %w", err)
	}
	return append(indented, '\n'), nil
}

// WriteFile atomically writes the JSON report to path with mode 0600.
func WriteFile(path string, res core.ScanResult) error {
	data, err := Marshal(res)
	if err != nil {
		return err
	}
	return reportutil.WriteFileAtomic(path, data)
}
