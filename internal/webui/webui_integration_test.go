// SPDX-License-Identifier: Apache-2.0

//go:build webui

package webui_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/lifecycle"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/store"
	"github.com/Roaphy/roaguard/internal/version"
	"github.com/Roaphy/roaguard/internal/webapi"
	"github.com/Roaphy/roaguard/internal/webui"
)

var externalRefRe = regexp.MustCompile(`(?i)(src|href)\s*=\s*["']https?://|url\(\s*["']?https?://|@import\s+["']https?://|//cdn\.|fonts\.googleapis|fonts\.gstatic`)

// consumedResponse is a fully-read, closed HTTP response (bodyclose-clean).
type consumedResponse struct {
	StatusCode int
	Header     http.Header
	cookies    []*http.Cookie
}

func (r *consumedResponse) Cookies() []*http.Cookie { return r.cookies }

func consume(resp *http.Response) (*consumedResponse, []byte) {
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return &consumedResponse{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), cookies: resp.Cookies()}, body
}

func fetch(t *testing.T, client *http.Client, url string, headers map[string]string) (*consumedResponse, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }() // consume() also closes; double-close is harmless
	return consume(resp)
}

// TestEmbeddedBundleIsAirGappedAndStrictCSP runs against the real Vite
// dist/ output embedded via -tags webui.
func TestEmbeddedBundleIsAirGappedAndStrictCSP(t *testing.T) {
	if version.UI != "embedded" {
		t.Fatalf("version.UI = %q, want embedded under -tags webui", version.UI)
	}
	handler := webui.Handler()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status %d", rec.Code)
	}
	index := rec.Body.String()
	if !strings.Contains(index, `id="root"`) {
		t.Fatalf("index.html missing root mount:\n%s", index)
	}
	// Every asset referenced by index.html must be same-origin and exist.
	assetRefs := regexp.MustCompile(`(?:src|href)="([^"]+)"`).FindAllStringSubmatch(index, -1)
	if len(assetRefs) == 0 {
		t.Fatal("index.html references no assets")
	}
	for _, m := range assetRefs {
		ref := m[1]
		if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "//") {
			t.Fatalf("external asset reference %q in index.html", ref)
		}
		assetRec := httptest.NewRecorder()
		handler.ServeHTTP(assetRec, httptest.NewRequest(http.MethodGet, ref, nil))
		if assetRec.Code != http.StatusOK {
			t.Fatalf("asset %q status %d", ref, assetRec.Code)
		}
		if externalRefRe.MatchString(assetRec.Body.String()) {
			t.Fatalf("asset %q contains an external URL reference", ref)
		}
	}
	if externalRefRe.MatchString(index) {
		t.Fatal("index.html contains an external URL reference")
	}
}

func TestEmbeddedConsoleWithRealRouterStrictCSP(t *testing.T) {
	reg, err := checks.LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	lc, err := lifecycle.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	allowlist := &netguard.Allowlist{SchemaVersion: 1, AllowedCIDRs: []string{"127.0.0.0/8"}, AllowedPorts: []int{3306}, AllowLoopback: true}
	if cerr := allowlist.Compile(); cerr != nil {
		t.Fatal(cerr)
	}
	mem := store.NewMemStore(nil)
	srv, err := webapi.New(webapi.Config{
		WebUI: webui.Handler(), Store: mem, Allowlist: allowlist,
		Collectors:         map[string]collector.Collector{"mysql": collector.NewFakeCollector("mysql")},
		Registry:           reg,
		Lifecycle:          lc,
		PasswordIterations: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := ts.Client()

	// Console root served by the real router with strict CSP (no unsafe-inline).
	resp, body := fetch(t, client, ts.URL+"/", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status %d", resp.StatusCode)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("CSP %q missing script-src 'self'", csp)
	}
	if strings.Contains(csp, "'unsafe-inline'") {
		t.Fatalf("CSP %q must not contain 'unsafe-inline'", csp)
	}
	if !strings.Contains(string(body), `id="root"`) {
		t.Fatalf("console index not served at /:\n%s", body[:min(200, len(body))])
	}

	// Auth flow through the same router (cookie + CSRF, no query tokens).
	token, ok := srv.SetupToken()
	if !ok {
		t.Fatal("setup token unavailable")
	}
	post := func(path string, payload any, headers map[string]string) (*consumedResponse, []byte) {
		data, _ := json.Marshal(payload)
		req, err := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(string(data)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }() // consume() also closes; double-close is harmless
		return consume(r)
	}
	r, _ := post("/api/v1/auth/setup", map[string]any{"setup_token": token, "password": "correct-horse-12"}, nil)
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("setup %d", r.StatusCode)
	}
	r, data := post("/api/v1/auth/login", map[string]any{"username": "admin", "password": "correct-horse-12"}, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("login %d %s", r.StatusCode, data)
	}
	var cookie string
	for _, c := range r.Cookies() {
		cookie = c.Name + "=" + c.Value
	}
	if cookie == "" {
		t.Fatal("login set no session cookie")
	}
	// Authenticated API still works behind the embedded console router.
	r, _ = fetch(t, client, ts.URL+"/api/v1/targets", map[string]string{"Cookie": cookie})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET targets %d", r.StatusCode)
	}

	// Unknown API routes return the JSON 404 envelope, never index.html.
	r, data = fetch(t, client, ts.URL+"/api/v1/does-not-exist", map[string]string{"Cookie": cookie})
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown API route %d, want 404", r.StatusCode)
	}
	if ct := r.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") || !strings.Contains(string(data), "not_found") {
		t.Fatalf("unknown API route ct=%q body=%s", ct, data)
	}

	// Missing bundle assets are a real 404, not the SPA index.
	assetRec := httptest.NewRecorder()
	webui.Handler().ServeHTTP(assetRec, httptest.NewRequest(http.MethodGet, "/assets/missing.js", nil))
	if assetRec.Code != http.StatusNotFound {
		t.Fatalf("missing asset status %d, want 404", assetRec.Code)
	}
}
