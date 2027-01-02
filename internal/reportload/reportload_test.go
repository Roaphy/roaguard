// SPDX-License-Identifier: Apache-2.0

package reportload_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/reportload"
	"github.com/Roaphy/roaguard/internal/store"
)

func seedWaiverScan(t *testing.T, target core.TargetInfo) *store.MemStore {
	t.Helper()
	ctx := context.Background()
	mem := store.NewMemStore(nil)
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	if err := mem.SaveScan(ctx, store.ScanRecord{
		ScanID: "scan-w-1", RoaguardVersion: "v0.1.0-dev",
		StartedAt: now, FinishedAt: now.Add(time.Minute),
		Targets: []core.TargetInfo{target},
	}); err != nil {
		t.Fatal(err)
	}
	findings := []core.Finding{
		{
			CheckID: "RG-MY-TLS-001", Target: target.Name, Title: "TLS required",
			Severity: core.SeverityHigh, Domain: "tls", Kind: core.KindConfig,
			Status: core.StatusFail, Reason: "TLS is off", Remediation: "Enable TLS.",
		},
		{
			CheckID: "RG-MY-TLS-002", Target: target.Name, Title: "Other check",
			Severity: core.SeverityLow, Domain: "tls", Kind: core.KindConfig,
			Status: core.StatusPass, Reason: "ok", Remediation: "None.",
		},
	}
	if err := mem.SaveFindings(ctx, "scan-w-1", findings); err != nil {
		t.Fatal(err)
	}
	return mem
}

func TestWaiversApplyActiveAndExpireToFail(t *testing.T) {
	ctx := context.Background()
	target := core.TargetInfo{Name: "db1", Engine: "mysql", Flavor: "mysql", Mode: core.ModeDefault, Version: "8.0.36", TLSVerified: true}
	mem := seedWaiverScan(t, target)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	if err := mem.CreateWaiver(ctx, store.WaiverRecord{
		ID: "waiver-1", Target: "db1", CheckID: "RG-MY-TLS-001", Owner: "dba-team",
		Reason: "tracked in CHG-42", ExpiresAt: now.Add(time.Hour), CreatedAt: now, CreatedBy: "admin",
	}); err != nil {
		t.Fatal(err)
	}

	active, err := reportload.LoadAt(ctx, mem, "scan-w-1", now)
	if err != nil {
		t.Fatal(err)
	}
	var waived *core.Finding
	for i := range active.Findings {
		if active.Findings[i].CheckID == "RG-MY-TLS-001" {
			waived = &active.Findings[i]
		}
	}
	if waived == nil || waived.Status != core.StatusWaived || waived.Waiver == nil {
		t.Fatalf("active waiver finding = %+v", waived)
	}
	if waived.Waiver.Owner != "dba-team" || waived.Waiver.Reason != "tracked in CHG-42" {
		t.Fatalf("waiver annotation = %+v", waived.Waiver)
	}

	// Reports stay visible as WAIVED with the annotation in all three formats.
	jsonBytes, _, err := reportload.Render("json", active)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Findings []struct {
			CheckID string `json:"check_id"`
			Status  string `json:"status"`
			Waiver  *struct {
				Owner  string `json:"owner"`
				Reason string `json:"reason"`
			} `json:"waiver"`
		} `json:"findings"`
	}
	if err = json.Unmarshal(jsonBytes, &parsed); err != nil {
		t.Fatal(err)
	}
	sawWaived := false
	for _, f := range parsed.Findings {
		if f.CheckID == "RG-MY-TLS-001" {
			sawWaived = f.Status == "WAIVED" && f.Waiver != nil && f.Waiver.Owner == "dba-team"
		}
	}
	if !sawWaived {
		t.Fatalf("JSON report lacks WAIVED finding annotation: %s", jsonBytes)
	}
	htmlBytes, _, err := reportload.Render("html", active)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(htmlBytes), "WAIVED by dba-team") || !strings.Contains(string(htmlBytes), "st-waived") {
		t.Fatalf("HTML report lacks WAIVED annotation")
	}
	sarifBytes, _, err := reportload.Render("sarif", active)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sarifBytes), `"status": "WAIVED"`) || !strings.Contains(string(sarifBytes), `"waiver_owner": "dba-team"`) {
		t.Fatalf("SARIF report lacks WAIVED annotation")
	}

	// After expiry the same stored scan reports FAIL again with no waiver.
	expired, err := reportload.LoadAt(ctx, mem, "scan-w-1", now.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range expired.Findings {
		if f.CheckID == "RG-MY-TLS-001" {
			if f.Status != core.StatusFail {
				t.Fatalf("expired waiver status = %s, want FAIL", f.Status)
			}
			if f.Waiver != nil {
				t.Fatalf("expired waiver annotation still present: %+v", f.Waiver)
			}
		}
	}
}

func TestApplyWaiversOnlySuppressesFailFindings(t *testing.T) {
	const target = "db1"
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	statuses := []core.Status{
		core.StatusFail, core.StatusError, core.StatusManual, core.StatusSkipped, core.StatusPass,
	}
	findings := make([]core.Finding, 0, len(statuses))
	waivers := make([]store.WaiverRecord, 0, len(statuses))
	for i, status := range statuses {
		checkID := fmt.Sprintf("RG-TEST-%03d", i)
		findings = append(findings, core.Finding{
			CheckID: checkID, Target: target, Title: "check " + checkID,
			Severity: core.SeverityHigh, Domain: "test", Kind: core.KindConfig,
			Status: status, Reason: "test", Remediation: "fix",
		})
		waivers = append(waivers, store.WaiverRecord{
			ID: fmt.Sprintf("waiver-%d", i), Target: target, CheckID: checkID,
			Owner: "dba-team", Reason: "accepted", ExpiresAt: now.Add(time.Hour), CreatedAt: now,
		})
	}

	out := reportload.ApplyWaivers(findings, waivers, now)
	if len(out) != len(findings) {
		t.Fatalf("ApplyWaivers changed finding count: %d -> %d", len(findings), len(out))
	}
	for i, got := range out {
		want := statuses[i]
		if want == core.StatusFail {
			if got.Status != core.StatusWaived || got.Waiver == nil {
				t.Fatalf("FAIL finding %s = status %s waiver %+v, want WAIVED with annotation", got.CheckID, got.Status, got.Waiver)
			}
			if got.Waiver.Owner != "dba-team" || got.Waiver.Reason != "accepted" {
				t.Fatalf("waiver annotation = %+v", got.Waiver)
			}
			continue
		}
		if got.Status != want || got.Waiver != nil {
			t.Fatalf("non-FAIL finding %s (status %s) was changed by waiver: status=%s waiver=%+v", got.CheckID, want, got.Status, got.Waiver)
		}
	}
	// Explicitly assert an ERROR finding is never masked as WAIVED.
	if out[1].Status != core.StatusError || out[1].Status == core.StatusWaived || out[1].Waiver != nil {
		t.Fatalf("ERROR finding masked by active waiver: %+v", out[1])
	}
	if findings[0].Status != core.StatusFail || findings[0].Waiver != nil {
		t.Fatalf("ApplyWaivers mutated input finding: %+v", findings[0])
	}
}

func TestProxySQLFullWarningSurvivesRender(t *testing.T) {
	ctx := context.Background()
	target := core.TargetInfo{Name: "proxy1", Engine: "proxysql", Mode: core.ModeFull, Version: "3.0.7", TLSVerified: true}
	mem := seedWaiverScan(t, target)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	res, err := reportload.LoadAt(ctx, mem, "scan-w-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if res.ReadWriteCredentialWarning != core.ReadWriteCredentialWarningText {
		t.Fatalf("warning = %q", res.ReadWriteCredentialWarning)
	}
	for _, format := range []string{"json", "html", "sarif"} {
		data, _, rerr := reportload.Render(format, res)
		if rerr != nil {
			t.Fatalf("%s render: %v", format, rerr)
		}
		if !strings.Contains(string(data), core.ReadWriteCredentialWarningText) {
			t.Fatalf("%s report dropped read_write_credential_warning", format)
		}
	}
}

func TestSentinelFullWarningSurvivesRender(t *testing.T) {
	ctx := context.Background()
	target := core.TargetInfo{Name: "sentinel1", Engine: "sentinel", Mode: core.ModeFull, Version: "8.2.1", TLSVerified: true}
	mem := seedWaiverScan(t, target)
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	res, err := reportload.LoadAt(ctx, mem, "scan-w-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if res.ReadWriteCredentialWarning != core.SentinelReadWriteCredentialWarningText {
		t.Fatalf("warning = %q", res.ReadWriteCredentialWarning)
	}
	for _, format := range []string{"json", "html", "sarif"} {
		data, _, rerr := reportload.Render(format, res)
		if rerr != nil {
			t.Fatalf("%s render: %v", format, rerr)
		}
		if !strings.Contains(string(data), core.SentinelReadWriteCredentialWarningText) {
			t.Fatalf("%s report dropped read_write_credential_warning", format)
		}
	}
	// Default-mode sentinel scans must not carry the stamp.
	res2 := res
	res2.ReadWriteCredentialWarning = ""
	if got := core.ReadWriteCredentialWarning("sentinel", core.ModeDefault); got != "" {
		t.Fatalf("default-mode sentinel warning = %q, want empty", got)
	}
	_ = res2
}
