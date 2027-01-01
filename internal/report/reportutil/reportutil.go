// SPDX-License-Identifier: Apache-2.0

// Package reportutil contains shared report preparation, digest, and atomic
// file-writing helpers used by every report format.
package reportutil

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

// Prepare returns a deterministic copy of res with sorted targets and
// findings, re-applied Layer-2 evidence redaction, and enforced status
// invariants. No report format may render the original unsanitized result.
func Prepare(res core.ScanResult) core.ScanResult {
	redactor := evidence.NewRedactor()
	out := core.ScanResult{
		SchemaVersion:              core.SchemaVersion,
		RoaguardVersion:            res.RoaguardVersion,
		ScanID:                     res.ScanID,
		StartedAt:                  res.StartedAt.UTC(),
		FinishedAt:                 res.FinishedAt.UTC(),
		TLSVerificationDisabled:    res.TLSVerificationDisabled,
		CustomChecksEnabled:        res.CustomChecksEnabled,
		ReadWriteCredentialWarning: res.ReadWriteCredentialWarning,
		Targets:                    make([]core.TargetInfo, len(res.Targets)),
		Findings:                   make([]core.Finding, len(res.Findings)),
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
		if f.Waiver != nil {
			w := *f.Waiver
			copied.Waiver = &w
		} else {
			copied.Waiver = nil
		}
		out.Findings[i] = copied
	}
	sort.Slice(out.Findings, func(i, j int) bool {
		if out.Findings[i].Target != out.Findings[j].Target {
			return out.Findings[i].Target < out.Findings[j].Target
		}
		return out.Findings[i].CheckID < out.Findings[j].CheckID
	})
	return out
}

// Digest computes the canonical scan digest for res exactly as the JSON
// reporter does: SHA-256 over canonical JSON of the prepared result with the
// digest field omitted.
func Digest(res core.ScanResult) (string, error) {
	out := Prepare(res)
	canonical, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("marshal canonical report: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// PrepareWithDigest returns the prepared result and its canonical digest.
func PrepareWithDigest(res core.ScanResult) (core.ScanResult, string, error) {
	out := Prepare(res)
	canonical, err := json.Marshal(out)
	if err != nil {
		return core.ScanResult{}, "", fmt.Errorf("marshal canonical report: %w", err)
	}
	sum := sha256.Sum256(canonical)
	out.ScanDigestSHA256 = hex.EncodeToString(sum[:])
	return out, out.ScanDigestSHA256, nil
}

// WriteFileAtomic atomically writes data to path with mode 0600. It writes to
// a temporary file in the same directory, syncs permissions, closes, and
// renames into place so readers never observe a partial report.
func WriteFileAtomic(path string, data []byte) error {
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
