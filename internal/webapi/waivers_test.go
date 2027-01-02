// SPDX-License-Identifier: Apache-2.0

package webapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/store"
)

const waiverTestCheck = "RG-MY-TLS-001"

func seedWaiverAPIScan(t *testing.T, env *testEnv, now time.Time, target core.TargetInfo) {
	t.Helper()
	ctx := context.Background()
	if err := env.store.SaveScan(ctx, store.ScanRecord{
		ScanID: "scan-waiver-1", RoaguardVersion: "v0.1.0",
		StartedAt: now, FinishedAt: now.Add(time.Minute),
		Targets: []core.TargetInfo{target},
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.store.SaveFindings(ctx, "scan-waiver-1", []core.Finding{
		{
			CheckID: waiverTestCheck, Target: target.Name, Title: "TLS required",
			Severity: core.SeverityHigh, Domain: "tls", Kind: core.KindConfig,
			Status: core.StatusFail, Reason: "TLS is off", Remediation: "Enable TLS.",
		},
		{
			CheckID: "RG-MY-TLS-002", Target: target.Name, Title: "Other check",
			Severity: core.SeverityLow, Domain: "tls", Kind: core.KindConfig,
			Status: core.StatusPass, Reason: "ok", Remediation: "None.",
		},
	}); err != nil {
		t.Fatal(err)
	}
}

type waiverView struct {
	ID        string    `json:"id"`
	Target    string    `json:"target"`
	CheckID   string    `json:"check_id"`
	Owner     string    `json:"owner"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
	Active    bool      `json:"active"`
}

type reportFindingView struct {
	CheckID string `json:"check_id"`
	Status  string `json:"status"`
	Waiver  *struct {
		Owner  string `json:"owner"`
		Reason string `json:"reason"`
	} `json:"waiver"`
}

type scanCountsView struct {
	Pass    int `json:"pass"`
	Fail    int `json:"fail"`
	Waived  int `json:"waived"`
	Manual  int `json:"manual"`
	Skipped int `json:"skipped"`
	Error   int `json:"error"`
}

type scanSummaryView struct {
	ScanID  string          `json:"scan_id"`
	Status  string          `json:"status"`
	Counts  *scanCountsView `json:"counts"`
	Find    int             `json:"findings"`
	Warning string          `json:"read_write_credential_warning"`
}

func TestWaiverLifecycleAuditAndExpiry(t *testing.T) {
	env := newTestEnv(t, false, nil)
	now := time.Now().UTC().Truncate(time.Second)
	clock := now
	env.srv.cfg.Now = func() time.Time { return clock }
	cookie, csrf := env.setupAndLogin(t)
	headers := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}

	resp, data := doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/targets",
		map[string]any{"name": "db1", "engine": "mysql", "host": "127.0.0.1", "port": 3306, "username": "scanner"}, headers)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create target %d %s", resp.StatusCode, data)
	}
	seedWaiverAPIScan(t, env, now, core.TargetInfo{
		Name: "db1", Engine: "mysql", Flavor: "mysql", Mode: core.ModeDefault, Version: "8.0.36", TLSVerified: true,
	})

	base := map[string]any{
		"target": "db1", "check_id": waiverTestCheck, "owner": "dba-team",
		"reason": "tracked in CHG-42",
	}
	// Mandatory expiry and future date validation.
	resp, _ = doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/waivers", base, headers)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing expiry status %d, want 400", resp.StatusCode)
	}
	past := map[string]any{"target": "db1", "check_id": waiverTestCheck, "owner": "dba-team", "reason": "old", "expires_at": clock.Add(-time.Hour).Format(time.RFC3339)}
	resp, _ = doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/waivers", past, headers)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("past expiry status %d, want 400", resp.StatusCode)
	}
	resp, _ = doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/waivers",
		map[string]any{"target": "db1", "check_id": waiverTestCheck, "owner": "", "reason": "x", "expires_at": clock.Add(time.Hour).Format(time.RFC3339)}, headers)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing owner status %d, want 400", resp.StatusCode)
	}

	expires := clock.Add(time.Hour).Format(time.RFC3339)
	valid := map[string]any{
		"target": "db1", "check_id": waiverTestCheck, "owner": "dba-team",
		"reason": "tracked in CHG-42", "expires_at": expires,
	}
	resp, data = doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/waivers", valid, headers)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create waiver %d %s", resp.StatusCode, data)
	}
	var created waiverView
	if err := json.Unmarshal(data, &created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.ID, "waiver-") || !created.Active {
		t.Fatalf("created waiver = %+v", created)
	}
	// One active waiver per target+check.
	resp, _ = doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/waivers", valid, headers)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate waiver status %d, want 409", resp.StatusCode)
	}

	// Active waiver marks the FAIL finding WAIVED in reports and scan counts.
	resp, data = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/scans/scan-waiver-1/report?format=json", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("report status %d %s", resp.StatusCode, data)
	}
	var report struct {
		Findings []reportFindingView `json:"findings"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	waivedSeen := false
	for _, f := range report.Findings {
		if f.CheckID == waiverTestCheck {
			waivedSeen = f.Status == "WAIVED" && f.Waiver != nil && f.Waiver.Owner == "dba-team" && f.Waiver.Reason == "tracked in CHG-42"
		}
	}
	if !waivedSeen {
		t.Fatalf("report did not annotate WAIVED finding: %s", data)
	}
	// The finding remains visible (2 findings total), never hidden.
	resp, data = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/scans", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list scans status %d", resp.StatusCode)
	}
	var listed []scanSummaryView
	if err := json.Unmarshal(data, &listed); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, scan := range listed {
		if scan.ScanID != "scan-waiver-1" {
			continue
		}
		found = true
		if scan.Counts == nil || scan.Find != 2 || scan.Counts.Waived != 1 || scan.Counts.Fail != 0 {
			t.Fatalf("active-waiver scan summary = %+v counts=%+v", scan, scan.Counts)
		}
	}
	if !found {
		t.Fatalf("seeded scan missing from /api/v1/scans: %+v", listed)
	}

	resp, data = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/waivers", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list waivers status %d", resp.StatusCode)
	}
	var waivers []waiverView
	if err := json.Unmarshal(data, &waivers); err != nil {
		t.Fatal(err)
	}
	if len(waivers) != 1 || !waivers[0].Active {
		t.Fatalf("listed waivers = %+v", waivers)
	}

	// Advancing the clock past expiry restores FAIL automatically.
	clock = clock.Add(2 * time.Hour)
	resp, data = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/scans/scan-waiver-1/report?format=json", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expired report status %d", resp.StatusCode)
	}
	report.Findings = nil
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	for _, f := range report.Findings {
		if f.CheckID == waiverTestCheck && (f.Status != "FAIL" || f.Waiver != nil) {
			t.Fatalf("expired waiver finding = %+v, want FAIL without waiver", f)
		}
	}
	_, data = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/scans", nil, map[string]string{"Cookie": cookie})
	listed = nil
	if err := json.Unmarshal(data, &listed); err != nil {
		t.Fatal(err)
	}
	for _, scan := range listed {
		if scan.ScanID == "scan-waiver-1" && (scan.Counts == nil || scan.Counts.Waived != 0 || scan.Counts.Fail != 1) {
			t.Fatalf("expired-waiver scan counts = %+v", scan.Counts)
		}
	}
	_, data = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/waivers", nil, map[string]string{"Cookie": cookie})
	waivers = nil
	if err := json.Unmarshal(data, &waivers); err != nil {
		t.Fatal(err)
	}
	if len(waivers) != 1 || waivers[0].Active {
		t.Fatalf("expired waiver still active: %+v", waivers)
	}

	// Delete is audited; a second delete is 404.
	resp, _ = doJSON(t, env.client, "DELETE", env.ts.URL+"/api/v1/waivers/"+created.ID, nil, headers)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete waiver status %d, want 204", resp.StatusCode)
	}
	resp, _ = doJSON(t, env.client, "DELETE", env.ts.URL+"/api/v1/waivers/"+created.ID, nil, headers)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second delete status %d, want 404", resp.StatusCode)
	}
	events, err := env.store.ListAuditEvents(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	sawCreate, sawDelete := false, false
	for _, ev := range events {
		if ev.Action == "waiver.create" && strings.Contains(ev.Detail, "target=db1") && strings.Contains(ev.Detail, "owner=dba-team") {
			sawCreate = true
		}
		if ev.Action == "waiver.delete" && strings.Contains(ev.Detail, "target=db1") && strings.Contains(ev.Detail, "check="+waiverTestCheck) {
			sawDelete = true
		}
	}
	if !sawCreate || !sawDelete {
		t.Fatalf("audit events missing waiver.create/delete: create=%v delete=%v", sawCreate, sawDelete)
	}
	if err := env.store.VerifyAuditChain(context.Background()); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
}

func TestParseWaiverExpiry(t *testing.T) {
	day, err := parseWaiverExpiry("2027-02-01")
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2027, 2, 2, 0, 0, 0, 0, time.UTC)
	if !day.Equal(want) {
		t.Fatalf("date-only expiry = %s, want %s (active through 2027-02-01 UTC)", day, want)
	}
	ts, err := parseWaiverExpiry("2027-02-01T12:30:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if !ts.Equal(time.Date(2027, 2, 1, 12, 30, 0, 0, time.UTC)) {
		t.Fatalf("RFC3339 expiry = %s", ts)
	}
	if _, err := parseWaiverExpiry(""); err == nil {
		t.Fatal("empty expiry accepted")
	}
}

func TestEnginesMetaAndGrantsCoverM6aEngines(t *testing.T) {
	env := newTestEnv(t, false, nil)
	cookie, _ := env.setupAndLogin(t)
	resp, data := doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/meta/engines", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("meta status %d %s", resp.StatusCode, data)
	}
	var meta struct {
		Engines []struct {
			Engine                     string   `json:"engine"`
			Flavors                    []string `json:"flavors"`
			DefaultPort                int      `json:"default_port"`
			GrantModes                 []string `json:"grant_modes"`
			GrantPath                  string   `json:"grant_path"`
			ReadWriteCredentialWarning string   `json:"read_write_credential_warning"`
		} `json:"engines"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	byEngine := map[string]int{}
	for i, item := range meta.Engines {
		byEngine[item.Engine] = i
	}
	for _, want := range []string{"mysql", "postgresql", "mariadb", "proxysql", "mongodb", "redis", "valkey", "sentinel"} {
		if _, ok := byEngine[want]; !ok {
			t.Fatalf("meta engines missing %q: %+v", want, meta.Engines)
		}
	}
	mariadb := meta.Engines[byEngine["mariadb"]]
	if mariadb.DefaultPort != 3306 || len(mariadb.GrantModes) == 0 || mariadb.GrantPath == "" {
		t.Fatalf("mariadb meta = %+v", mariadb)
	}
	proxysql := meta.Engines[byEngine["proxysql"]]
	if proxysql.DefaultPort != 6032 || !strings.Contains(proxysql.ReadWriteCredentialWarning, "read-write credentials") {
		t.Fatalf("proxysql meta = %+v", proxysql)
	}
	if got := meta.Engines[byEngine["mongodb"]].DefaultPort; got != 27017 {
		t.Fatalf("mongodb default_port = %d, want 27017", got)
	}
	if got := meta.Engines[byEngine["redis"]].DefaultPort; got != 6379 {
		t.Fatalf("redis default_port = %d, want 6379", got)
	}
	if got := meta.Engines[byEngine["valkey"]].DefaultPort; got != 6379 {
		t.Fatalf("valkey default_port = %d, want 6379", got)
	}
	if got := meta.Engines[byEngine["sentinel"]].DefaultPort; got != 26379 {
		t.Fatalf("sentinel default_port = %d, want 26379", got)
	}
	if sentinel := meta.Engines[byEngine["sentinel"]]; !strings.Contains(sentinel.ReadWriteCredentialWarning, "SENTINEL CONFIG") {
		t.Fatalf("sentinel meta missing read-write credential warning: %+v", sentinel)
	}
	if mysql := meta.Engines[byEngine["mysql"]]; mysql.ReadWriteCredentialWarning != "" {
		t.Fatalf("mysql unexpectedly has read-write warning: %q", mysql.ReadWriteCredentialWarning)
	}
	for _, item := range meta.Engines {
		for _, mode := range item.GrantModes {
			url := env.ts.URL + "/api/v1/grants/" + item.Engine + "?mode=" + mode
			resp, data := doJSON(t, env.client, "GET", url, nil, map[string]string{"Cookie": cookie})
			if resp.StatusCode != http.StatusOK || len(data) == 0 {
				t.Fatalf("grant %s/%s status %d len %d", item.Engine, mode, resp.StatusCode, len(data))
			}
		}
	}
}

func TestCompletedLiveJobIncludesSummaryCounts(t *testing.T) {
	env := newTestEnv(t, false, nil)
	cookie, csrf := env.setupAndLogin(t)
	headers := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
	resp, data := doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/targets",
		map[string]any{"name": "db1", "engine": "mysql", "host": "127.0.0.1", "port": 3306, "username": "scanner"}, headers)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create target %d %s", resp.StatusCode, data)
	}
	resp, data = doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/scans",
		map[string]any{"targets": []string{"db1"}}, headers)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start scan %d %s", resp.StatusCode, data)
	}
	var started struct {
		ScanID string `json:"scan_id"`
	}
	if err := json.Unmarshal(data, &started); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(8 * time.Second)
	var got scanSummaryView
	for {
		resp, data = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/scans/"+started.ScanID, nil, map[string]string{"Cookie": cookie})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("get scan status %d %s", resp.StatusCode, data)
		}
		got = scanSummaryView{}
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status == "completed" {
			break
		}
		if got.Status == "error" || got.Status == "aborted" {
			t.Fatalf("scan ended with %q: %s", got.Status, data)
		}
		if time.Now().After(deadline) {
			t.Fatalf("scan did not complete in time: %s", data)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got.Counts == nil {
		t.Fatalf("completed live job has no counts: %s", data)
	}
	sum := got.Counts.Pass + got.Counts.Fail + got.Counts.Waived + got.Counts.Manual + got.Counts.Skipped + got.Counts.Error
	if sum != got.Find || got.Find == 0 {
		t.Fatalf("live job counts sum %d != findings %d (counts=%+v)", sum, got.Find, got.Counts)
	}
	// Same summary is present directly on GET /api/v1/scans while the job is live.
	_, data = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/scans", nil, map[string]string{"Cookie": cookie})
	var listed []scanSummaryView
	if err := json.Unmarshal(data, &listed); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, scan := range listed {
		if scan.ScanID == started.ScanID {
			found = true
			if scan.Counts == nil || scan.Find != got.Find {
				t.Fatalf("list summary for live job = %+v", scan)
			}
		}
	}
	if !found {
		t.Fatalf("completed live job missing from /api/v1/scans: %+v", listed)
	}
}

func TestScanListReturnsSummaryOnlyNoFindingBodies(t *testing.T) {
	env := newTestEnv(t, false, nil)
	cookie, _ := env.setupAndLogin(t)
	now := time.Now().UTC()
	seedWaiverAPIScan(t, env, now, core.TargetInfo{
		Name: "db1", Engine: "mysql", Flavor: "mysql", Mode: core.ModeDefault, Version: "8.0.36", TLSVerified: true,
	})
	resp, data := doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/scans", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list scans status %d", resp.StatusCode)
	}
	var raw []map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 1 {
		t.Fatalf("list scans returned %d items, want 1: %s", len(raw), data)
	}
	item := raw[0]
	if _, ok := item["findings"].(float64); !ok {
		t.Fatalf("/api/v1/scans findings must be a summary count, got %T: %s", item["findings"], data)
	}
	allowed := map[string]bool{
		"scan_id": true, "status": true, "targets": true, "started_at": true, "finished_at": true,
		"roaguard_version": true, "findings": true, "counts": true, "scan_digest_sha256": true,
		"read_write_credential_warning": true,
	}
	for key := range item {
		if !allowed[key] {
			t.Fatalf("/api/v1/scans leaks non-summary field %q: %s", key, data)
		}
	}
	for _, leaked := range []string{"TLS required", "TLS is off", "Enable TLS.", waiverTestCheck, "RG-MY-TLS-002"} {
		if strings.Contains(string(data), leaked) {
			t.Fatalf("/api/v1/scans payload contains finding body text %q: %s", leaked, data)
		}
	}
	// Full findings stay available from the report endpoint used by detail views.
	resp, data = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/scans/scan-waiver-1/report?format=json", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("report status %d", resp.StatusCode)
	}
	var report struct {
		Findings []reportFindingView `json:"findings"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 2 {
		t.Fatalf("report findings = %d, want 2 (full findings must remain on detail/report)", len(report.Findings))
	}
}

func TestProxySQLFullWarningInAPISummaryAndReport(t *testing.T) {
	env := newTestEnv(t, false, nil)
	cookie, _ := env.setupAndLogin(t)
	now := time.Now().UTC()
	seedWaiverAPIScan(t, env, now, core.TargetInfo{
		Name: "proxy1", Engine: "proxysql", Mode: core.ModeFull, Version: "3.0.7", TLSVerified: true,
	})
	resp, data := doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/scans/scan-waiver-1/report?format=json", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("report status %d", resp.StatusCode)
	}
	var report struct {
		Warning string `json:"read_write_credential_warning"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Warning != core.ReadWriteCredentialWarningText {
		t.Fatalf("report warning = %q", report.Warning)
	}
	_, data = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/scans/scan-waiver-1", nil, map[string]string{"Cookie": cookie})
	var single scanSummaryView
	if err := json.Unmarshal(data, &single); err != nil {
		t.Fatal(err)
	}
	if single.Warning != core.ReadWriteCredentialWarningText {
		t.Fatalf("scan summary warning = %q", single.Warning)
	}
	_, data = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/scans", nil, map[string]string{"Cookie": cookie})
	var listed []scanSummaryView
	if err := json.Unmarshal(data, &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].Warning != core.ReadWriteCredentialWarningText {
		t.Fatalf("scan list warning missing: %+v", listed)
	}
}
