// SPDX-License-Identifier: Apache-2.0

// Package reportload reconstructs a core.ScanResult from persisted store
// records and renders it in a supported format. The HTTP download endpoint
// and the `roaguard report` CLI both use it, so their bytes are identical.
package reportload

import (
	"context"
	"fmt"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/report/htmlreport"
	"github.com/Roaphy/roaguard/internal/report/jsonreport"
	"github.com/Roaphy/roaguard/internal/report/reportutil"
	"github.com/Roaphy/roaguard/internal/report/sarifreport"
	"github.com/Roaphy/roaguard/internal/store"
)

// Load reconstructs the ScanResult for scanID from the store.
func Load(ctx context.Context, repo store.Repository, scanID string) (core.ScanResult, error) {
	if repo == nil {
		return core.ScanResult{}, fmt.Errorf("reportload: repository is nil")
	}
	rec, err := repo.GetScan(ctx, scanID)
	if err != nil {
		return core.ScanResult{}, fmt.Errorf("load scan %q: %w", scanID, err)
	}
	findings, err := repo.ListFindings(ctx, scanID)
	if err != nil {
		return core.ScanResult{}, fmt.Errorf("load findings for scan %q: %w", scanID, err)
	}
	targets := rec.Targets
	if targets == nil {
		targets = []core.TargetInfo{}
	}
	if findings == nil {
		findings = []core.Finding{}
	}
	result := core.ScanResult{
		SchemaVersion:           core.SchemaVersion,
		RoaguardVersion:         rec.RoaguardVersion,
		ScanID:                  rec.ScanID,
		StartedAt:               rec.StartedAt,
		FinishedAt:              rec.FinishedAt,
		TLSVerificationDisabled: rec.TLSVerificationDisabled,
		CustomChecksEnabled:     rec.CustomChecksEnabled,
		ScanDigestSHA256:        rec.ScanDigestSHA256,
		Targets:                 targets,
		Findings:                findings,
	}
	// Re-derive the read-write credential stamp from stored target modes so
	// CLI/API re-renders of a full-mode ProxySQL scan stay identical.
	for _, t := range targets {
		if t.Engine == "proxysql" && t.Mode == core.ModeFull {
			result.ReadWriteCredentialWarning = core.ReadWriteCredentialWarningText
			break
		}
	}
	return result, nil
}

// ContentType returns the MIME type for a report format.
func ContentType(format string) string {
	switch format {
	case "html":
		return "text/html; charset=utf-8"
	case "sarif":
		return "application/sarif+json"
	default:
		return "application/json"
	}
}

// Render renders res in format and returns the bytes and canonical digest.
func Render(format string, res core.ScanResult) ([]byte, string, error) {
	var marshal func(core.ScanResult) ([]byte, error)
	switch format {
	case "json":
		marshal = jsonreport.Marshal
	case "html":
		marshal = htmlreport.Marshal
	case "sarif":
		marshal = sarifreport.Marshal
	default:
		return nil, "", fmt.Errorf("unsupported report format %q (want json, html, or sarif)", format)
	}
	data, err := marshal(res)
	if err != nil {
		return nil, "", fmt.Errorf("marshal %s report: %w", format, err)
	}
	digest, err := reportutil.Digest(res)
	if err != nil {
		return nil, "", err
	}
	if digest == "" {
		return nil, "", fmt.Errorf("report digest is missing")
	}
	return data, digest, nil
}

// RenderStored loads scanID from repo and renders it in format.
func RenderStored(ctx context.Context, repo store.Repository, scanID, format string) ([]byte, string, error) {
	res, err := Load(ctx, repo, scanID)
	if err != nil {
		return nil, "", err
	}
	return Render(format, res)
}
