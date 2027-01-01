// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/store"
	"github.com/Roaphy/roaguard/internal/store/sqlite"
	"github.com/Roaphy/roaguard/internal/webapi"
)

func TestServeValidationNonLoopbackRequiresTLS(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runServeWith([]string{"--db", "x.db", "--allowlist", "a.yaml", "--listen", "0.0.0.0:8787"},
		&stdout, &stderr, func(ctx context.Context, sig ...os.Signal) (context.Context, context.CancelFunc) {
			return context.Background(), func() {}
		})
	if code != exitUsage {
		t.Fatalf("code %d, want usage; stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "requires --tls-cert") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestIsLoopbackListen(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8787": true, "127.0.0.5:8787": true, "[::1]:8787": true,
		"localhost:8787": true, "0.0.0.0:8787": false, "192.168.1.10:8787": false,
	} {
		if got := isLoopbackListen(addr); got != want {
			t.Errorf("%s = %v, want %v", addr, got, want)
		}
	}
}

// TestReportCLIByteIdenticalToAPI proves the M5a requirement: CLI
// `roaguard report` output is byte-for-byte identical to the HTTP download
// for the same stored scan and format.
func TestReportCLIByteIdenticalToAPI(t *testing.T) {
	dir := retryTempDir(t)
	dbPath := filepath.Join(dir, "roaguard.db")

	st, err := sqlite.Open(dbPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	if err := st.SaveScan(ctx, store.ScanRecord{
		ScanID: "scan-cli-1", RoaguardVersion: "0.0.0-dev", StartedAt: now, FinishedAt: now.Add(time.Minute),
		Targets: []core.TargetInfo{{Name: "db1", Engine: "mysql", Version: "8.0.36"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveFindings(ctx, "scan-cli-1", []core.Finding{{
		CheckID: "RG-MY-TLS-001", Target: "db1", Title: "Require secure transport", Severity: core.SeverityHigh,
		Domain: "tls", Kind: core.KindConfig, Status: core.StatusPass, Reason: "ON", Remediation: "Enable TLS.",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	for _, format := range []string{"json", "html", "sarif"} {
		outPath := filepath.Join(dir, "report-"+format+".out")
		var stdout, stderr bytes.Buffer
		code := runReport([]string{"--db", dbPath, "--scan-id", "scan-cli-1", "--format", format, "--out", outPath}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("%s: runReport code %d stderr=%s", format, code, stderr.String())
		}
		cliBytes, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}

		apiBytes := apiReportBytes(t, dbPath, format)
		if !bytes.Equal(cliBytes, apiBytes) {
			t.Fatalf("%s: CLI/API bytes differ (%d vs %d bytes)", format, len(cliBytes), len(apiBytes))
		}
	}
}

func apiReportBytes(t *testing.T, dbPath, format string) []byte {
	t.Helper()
	st, err := sqlite.Open(dbPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	allowlist := &netguard.Allowlist{SchemaVersion: 1, AllowedCIDRs: []string{"127.0.0.0/8"}, AllowedPorts: []int{3306}, AllowLoopback: true}
	if cerr := allowlist.Compile(); cerr != nil {
		t.Fatal(cerr)
	}
	srv, err := webapi.New(webapi.Config{
		Store: st, Allowlist: allowlist,
		Collectors:         map[string]collector.Collector{"mysql": collector.NewFakeCollector("mysql")},
		PasswordIterations: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	defer func() { _ = st.Close() }()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	token, ok := srv.SetupToken()
	type apiResponse struct {
		StatusCode int
		cookies    []*http.Cookie
	}
	post := func(path string, body any, headers map[string]string) (*apiResponse, []byte) {
		data, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", ts.URL+path, strings.NewReader(string(data)))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, rerr := ts.Client().Do(req)
		if rerr != nil {
			t.Fatal(rerr)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return &apiResponse{StatusCode: resp.StatusCode, cookies: resp.Cookies()}, b
	}
	if ok {
		resp, _ := post("/api/v1/auth/setup", map[string]any{"setup_token": token, "password": "correct-horse-12"}, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("setup %d", resp.StatusCode)
		}
	}
	resp, _ := post("/api/v1/auth/login", map[string]any{"username": "admin", "password": "correct-horse-12"}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %d", resp.StatusCode)
	}
	var cookie string
	for _, c := range resp.cookies {
		cookie = c.Name + "=" + c.Value
	}
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/scans/scan-cli-1/report?format="+format, nil)
	req.Header.Set("Cookie", cookie)
	resp2, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp2.Body.Close() }()
	data, _ := io.ReadAll(resp2.Body)
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("api report %s status %d body %s", format, resp2.StatusCode, data)
	}
	return data
}
