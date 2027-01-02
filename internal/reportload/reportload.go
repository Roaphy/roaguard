// SPDX-License-Identifier: Apache-2.0

// Package reportload reconstructs a core.ScanResult from persisted store
// records and renders it in a supported format. The HTTP download endpoint
// and the `roaguard report` CLI both use it, so their bytes are identical.
package reportload

import (
	"context"
	"fmt"
	"time"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/report/htmlreport"
	"github.com/Roaphy/roaguard/internal/report/jsonreport"
	"github.com/Roaphy/roaguard/internal/report/reportutil"
	"github.com/Roaphy/roaguard/internal/report/sarifreport"
	"github.com/Roaphy/roaguard/internal/store"
)

// Load reconstructs the ScanResult for scanID from the store, evaluating
// waivers against the current UTC time.
func Load(ctx context.Context, repo store.Repository, scanID string) (core.ScanResult, error) {
	return LoadAt(ctx, repo, scanID, time.Now().UTC())
}

// LoadAt reconstructs the ScanResult for scanID from the store and applies
// waivers that are active at now. Expired waivers are ignored, so the stored
// FAIL status is reported again automatically.
func LoadAt(ctx context.Context, repo store.Repository, scanID string, now time.Time) (core.ScanResult, error) {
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
	waivers, err := repo.ListWaivers(ctx)
	if err != nil {
		return core.ScanResult{}, fmt.Errorf("load waivers for scan %q: %w", scanID, err)
	}
	findings = ApplyWaivers(findings, waivers, now)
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
	// CLI/API re-renders of a full-mode ProxySQL/Sentinel scan stay identical.
	for _, t := range targets {
		if warning := core.ReadWriteCredentialWarning(t.Engine, t.Mode); warning != "" {
			result.ReadWriteCredentialWarning = warning
			break
		}
	}
	return result, nil
}

// ApplyWaivers returns a copy of findings where FAIL findings matching an
// active waiver are marked WAIVED and annotated with the waiver metadata.
// Passed, manual, skipped, error, and already-waived findings are unchanged.
// Active waivers are never hidden from reports; they only change the reported
// verdict while unexpired.
func ApplyWaivers(findings []core.Finding, waivers []store.WaiverRecord, now time.Time) []core.Finding {
	out := make([]core.Finding, len(findings))
	copy(out, findings)
	for i := range out {
		if out[i].Status != core.StatusFail {
			continue
		}
		waiver, ok := ActiveWaiver(waivers, out[i].Target, out[i].CheckID, now)
		if !ok {
			continue
		}
		out[i].Status = core.StatusWaived
		out[i].Waiver = &core.WaiverAnnotation{
			ID:        waiver.ID,
			Owner:     waiver.Owner,
			Reason:    waiver.Reason,
			ExpiresAt: waiver.ExpiresAt.UTC(),
		}
	}
	return out
}

// ActiveWaiver returns the unexpired waiver for target+checkID that expires
// farthest in the future (deterministic tie-break by ID). Expired waivers are
// ignored; callers report the stored FAIL status again.
func ActiveWaiver(waivers []store.WaiverRecord, target, checkID string, now time.Time) (store.WaiverRecord, bool) {
	var best store.WaiverRecord
	found := false
	for _, w := range waivers {
		if w.Target != target || w.CheckID != checkID {
			continue
		}
		if !now.Before(w.ExpiresAt) {
			continue
		}
		if !found || w.ExpiresAt.After(best.ExpiresAt) || (w.ExpiresAt.Equal(best.ExpiresAt) && w.ID < best.ID) {
			best = w
			found = true
		}
	}
	return best, found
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

// RenderStored loads scanID from repo and renders it in format, evaluating
// waivers against the current UTC time.
func RenderStored(ctx context.Context, repo store.Repository, scanID, format string) ([]byte, string, error) {
	return RenderStoredAt(ctx, repo, scanID, format, time.Now().UTC())
}

// RenderStoredAt loads scanID from repo and renders it in format, evaluating
// waivers against now.
func RenderStoredAt(ctx context.Context, repo store.Repository, scanID, format string, now time.Time) ([]byte, string, error) {
	res, err := LoadAt(ctx, repo, scanID, now)
	if err != nil {
		return nil, "", err
	}
	return Render(format, res)
}
