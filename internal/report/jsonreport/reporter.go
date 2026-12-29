// SPDX-License-Identifier: Apache-2.0

// Package jsonreport renders deterministic, defense-in-depth redacted JSON
// scan reports conforming to schemas/report.schema.json.
package jsonreport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/evidence"
)

// Marshal returns canonical indented JSON with scan_digest_sha256 embedded.
// It defensively sorts targets and findings, re-applies Layer-2 redaction to
// every finding's evidence, and enforces status invariants before encoding.
func Marshal(res core.ScanResult) ([]byte, error) {
	redactor := evidence.NewRedactor()
	out := core.ScanResult{
		SchemaVersion:           core.SchemaVersion,
		RoaguardVersion:         res.RoaguardVersion,
		ScanID:                  res.ScanID,
		StartedAt:               res.StartedAt.UTC(),
		FinishedAt:              res.FinishedAt.UTC(),
		TLSVerificationDisabled: res.TLSVerificationDisabled,
		CustomChecksEnabled:     res.CustomChecksEnabled,
		Targets:                 make([]core.TargetInfo, len(res.Targets)),
		Findings:                make([]core.Finding, len(res.Findings)),
	}
	copy(out.Targets, res.Targets)
	sort.Slice(out.Targets, func(i, j int) bool {
		return out.Targets[i].Name < out.Targets[j].Name
	})

	for i, f := range res.Findings {
		copied := f
		if len(f.RedactedEvidence) > 0 {
			san := redactor.SanitizePreservingAllowed(f.RedactedEvidence)
			copied.RedactedEvidence = san.Rows
		}
		hasEvidence := copied.Status != core.StatusPass || len(copied.RedactedEvidence) > 0 || copied.Kind == core.KindLifecycle || copied.Kind == core.KindAdvisory || copied.Kind == core.KindManual || copied.Kind == core.KindHost || copied.Reason != ""
		st, ec, reason, label := core.EnforceInvariants(copied.Kind, copied.Status, hasEvidence, copied.ErrorClass, copied.Reason)
		copied.Status = st
		copied.ErrorClass = ec
		copied.Reason = reason
		copied.AdvisoryLabel = label
		copied.References = append([]string(nil), f.References...)
		copied.BenchmarkRef = append([]string(nil), f.BenchmarkRef...)
		out.Findings[i] = copied
	}
	sort.Slice(out.Findings, func(i, j int) bool {
		if out.Findings[i].Target != out.Findings[j].Target {
			return out.Findings[i].Target < out.Findings[j].Target
		}
		return out.Findings[i].CheckID < out.Findings[j].CheckID
	})

	canonical, err := json.Marshal(out)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical report: %w", err)
	}
	sum := sha256.Sum256(canonical)
	out.ScanDigestSHA256 = hex.EncodeToString(sum[:])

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
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".roaguard-report-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp report file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = os.Remove(tmpName)
	}
	if chErr := tmp.Chmod(0o600); chErr != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("chmod temp report file: %w", chErr)
	}
	if _, wErr := tmp.Write(data); wErr != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp report file: %w", wErr)
	}
	if cErr := tmp.Close(); cErr != nil {
		cleanup()
		return fmt.Errorf("close temp report file: %w", cErr)
	}
	if rErr := os.Rename(tmpName, path); rErr != nil {
		cleanup()
		return fmt.Errorf("rename report file: %w", rErr)
	}
	return nil
}
