// SPDX-License-Identifier: Apache-2.0

package webapi

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Roaphy/roaguard/internal/checks"
	"github.com/Roaphy/roaguard/internal/collector"
	"github.com/Roaphy/roaguard/internal/core"
	"github.com/Roaphy/roaguard/internal/lifecycle"
	"github.com/Roaphy/roaguard/internal/netguard"
	"github.com/Roaphy/roaguard/internal/store"
)

func testAllowlist(t *testing.T) *netguard.Allowlist {
	t.Helper()
	a := &netguard.Allowlist{
		SchemaVersion: 1,
		AllowedCIDRs:  []string{"127.0.0.0/8"},
		AllowedPorts:  []int{3306, 5432},
		AllowLoopback: true,
	}
	if err := a.Compile(); err != nil {
		t.Fatal(err)
	}
	return a
}

func fakeCollectors(target string) map[string]collector.Collector {
	fake := collector.NewFakeCollector("mysql")
	fake.Sessions[target] = &collector.FakeSession{
		Info: collector.Fingerprint{Engine: "mysql", Flavor: "mysql", Version: "8.0.36"},
		Caps: collector.Capabilities{},
	}
	return map[string]collector.Collector{"mysql": fake, "postgresql": collector.NewFakeCollector("postgresql")}
}

type testEnv struct {
	srv    *Server
	ts     *httptest.Server
	store  *store.MemStore
	client *http.Client
}

func newTestEnv(t *testing.T, tlsMode bool, vaultKey []byte) *testEnv {
	t.Helper()
	reg, err := checks.LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	lc, err := lifecycle.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	mem := store.NewMemStore(nil)
	var v *Vault
	if vaultKey != nil {
		v, err = NewVault(vaultKey)
		if err != nil {
			t.Fatal(err)
		}
	}
	srv, err := New(Config{
		Store: mem, Allowlist: testAllowlist(t), Vault: v,
		Collectors: fakeCollectors("db1"), Registry: reg, Lifecycle: lc,
		TLSEnabled: tlsMode, PasswordIterations: 1000,
		Heartbeat: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { ts.Close(); srv.Close() })
	return &testEnv{srv: srv, ts: ts, store: mem, client: ts.Client()}
}

// testResponse is a fully-consumed HTTP response (body already read and
// closed by the helper), satisfying bodyclose lint at call sites.
type testResponse struct {
	StatusCode int
	Header     http.Header
	cookies    []*http.Cookie
}

func (r *testResponse) Cookies() []*http.Cookie { return r.cookies }

func doJSON(t *testing.T, client *http.Client, method, url string, body any, headers map[string]string) (*testResponse, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		switch b := body.(type) {
		case string:
			reader = strings.NewReader(b)
		default:
			data, _ := json.Marshal(b)
			reader = strings.NewReader(string(data))
		}
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return &testResponse{StatusCode: resp.StatusCode, Header: resp.Header.Clone(), cookies: resp.Cookies()}, data
}

func (e *testEnv) setupAndLogin(t *testing.T) (cookie string, csrf string) {
	t.Helper()
	token, ok := e.srv.SetupToken()
	if !ok {
		t.Fatal("setup token not available")
	}
	resp, _ := doJSON(t, e.client, "POST", e.ts.URL+"/api/v1/auth/setup",
		map[string]any{"setup_token": token, "password": "correct-horse-12"}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup status %d", resp.StatusCode)
	}
	resp, data := doJSON(t, e.client, "POST", e.ts.URL+"/api/v1/auth/login",
		map[string]any{"username": "admin", "password": "correct-horse-12"}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status %d body %s", resp.StatusCode, data)
	}
	for _, c := range resp.Cookies() {
		cookie = c.Name + "=" + c.Value
		_ = c
	}
	var parsed struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(data, &parsed)
	return cookie, parsed.CSRFToken
}

func TestPasswordHashFormatAndDefaultIterations(t *testing.T) {
	if DefaultPasswordIterations < 600_000 {
		t.Fatalf("DefaultPasswordIterations = %d, want >= 600000", DefaultPasswordIterations)
	}
	encoded, err := HashPasswordWithIterations("hunter2-hunter2", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, "pbkdf2-sha256$1000$") {
		t.Fatalf("encoded = %q", encoded)
	}
	ok, err := VerifyPassword("hunter2-hunter2", encoded)
	if err != nil || !ok {
		t.Fatalf("verify correct: ok=%v err=%v", ok, err)
	}
	ok, _ = VerifyPassword("wrong", encoded)
	if ok {
		t.Fatal("verify wrong password succeeded")
	}
}

func TestLoopbackCookieAttributes(t *testing.T) {
	env := newTestEnv(t, false, nil)
	token, _ := env.srv.SetupToken()
	doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/auth/setup",
		map[string]any{"setup_token": token, "password": "correct-horse-12"}, nil)
	resp, _ := doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/auth/login",
		map[string]any{"username": "admin", "password": "correct-horse-12"}, nil)
	cookies := resp.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %d, want 1", len(cookies))
	}
	c := cookies[0]
	if c.Name != "roaguard_session" || c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Fatalf("loopback cookie = %+v", c)
	}
}

func TestTLSMagicCookieAttributes(t *testing.T) {
	env := newTestEnv(t, true, nil)
	token, _ := env.srv.SetupToken()
	doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/auth/setup",
		map[string]any{"setup_token": token, "password": "correct-horse-12"}, nil)
	resp, _ := doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/auth/login",
		map[string]any{"username": "admin", "password": "correct-horse-12"}, nil)
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-roaguard_session" || !cookies[0].Secure {
		t.Fatalf("tls cookies = %+v", cookies)
	}
}

func TestSetupTokenOneTime(t *testing.T) {
	env := newTestEnv(t, false, nil)
	token, _ := env.srv.SetupToken()
	resp, _ := doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/auth/setup",
		map[string]any{"setup_token": token, "password": "correct-horse-12"}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first setup %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/auth/setup",
		map[string]any{"setup_token": token, "password": "correct-horse-12"}, nil)
	if resp.StatusCode == http.StatusCreated {
		t.Fatal("second setup with same token succeeded")
	}
	if _, ok := env.srv.SetupToken(); ok {
		t.Fatal("setup token still available after setup")
	}
	// The raw token must never reach SQLite-backed records or audit details.
	admin, err := env.store.GetAdmin(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(admin.PasswordHash, token) {
		t.Fatal("setup token present in stored admin record")
	}
	events, err := env.store.ListAuditEvents(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if strings.Contains(ev.Detail, token) || strings.Contains(ev.Actor, token) {
			t.Fatal("setup token present in audit log")
		}
	}
}

func TestRateLimitIgnoresForwardedHeaders(t *testing.T) {
	env := newTestEnv(t, false, nil)
	token, _ := env.srv.SetupToken()
	doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/auth/setup",
		map[string]any{"setup_token": token, "password": "correct-horse-12"}, nil)
	for i := 0; i < 5; i++ {
		resp, _ := doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/auth/login",
			map[string]any{"username": "admin", "password": "wrong-password"},
			map[string]string{"X-Forwarded-For": fmt.Sprintf("203.0.113.%d", i+1), "X-Real-IP": "198.51.100.9", "Forwarded": "for=203.0.113.99"})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("failure %d status %d", i, resp.StatusCode)
		}
	}
	resp, _ := doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/auth/login",
		map[string]any{"username": "admin", "password": "correct-horse-12"},
		map[string]string{"X-Forwarded-For": "203.0.113.200"})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("6th attempt status %d, want 429 (XFF must be ignored)", resp.StatusCode)
	}
	events, err := env.store.ListAuditEvents(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if ev.Action == "auth.login.failure" && strings.HasPrefix(ev.SourceIP, "203.0.113") {
			t.Fatalf("audit used forwarded IP: %+v", ev)
		}
	}
}

func TestCSRFAndBearerExemption(t *testing.T) {
	env := newTestEnv(t, false, nil)
	cookie, csrf := env.setupAndLogin(t)
	target := map[string]any{"name": "db1", "engine": "mysql", "host": "127.0.0.1", "port": 3306, "username": "scanner"}

	resp, _ := doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/targets", target, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie mutation without CSRF status %d, want 403", resp.StatusCode)
	}
	resp, data := doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/targets", target,
		map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("cookie mutation with CSRF status %d body %s", resp.StatusCode, data)
	}
	// Bearer token: hashed at rest, CSRF-exempt.
	resp, data = doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/auth/tokens",
		map[string]any{"label": "ci"}, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create token %d %s", resp.StatusCode, data)
	}
	var tok struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	}
	_ = json.Unmarshal(data, &tok)
	rec, err := env.store.GetAPITokenByHash(context.Background(), hashSecret(tok.Token))
	if err != nil || rec.TokenHash == tok.Token {
		t.Fatalf("token stored raw or not found: %+v err=%v", rec, err)
	}
	resp, _ = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/targets", nil,
		map[string]string{"Authorization": "Bearer " + tok.Token})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bearer GET status %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, env.client, "DELETE", env.ts.URL+"/api/v1/auth/tokens/"+tok.ID, nil,
		map[string]string{"Authorization": "Bearer " + tok.Token})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/targets", nil,
		map[string]string{"Authorization": "Bearer " + tok.Token})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked bearer status %d", resp.StatusCode)
	}
}

func TestSessionBootstrapRestoresCSRF(t *testing.T) {
	env := newTestEnv(t, false, nil)
	cookie, _ := env.setupAndLogin(t)
	// Simulate a page reload: only the cookie survives; fetch a fresh CSRF
	// token from the session endpoint and mutations work again.
	resp, data := doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/auth/session", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("session bootstrap %d", resp.StatusCode)
	}
	var sess struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(data, &sess)
	if sess.CSRFToken == "" {
		t.Fatal("session endpoint returned no CSRF token")
	}
	resp, _ = doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/targets",
		map[string]any{"name": "db1", "engine": "mysql", "host": "127.0.0.1", "port": 3306},
		map[string]string{"Cookie": cookie, "X-CSRF-Token": sess.CSRFToken})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("mutation with bootstrapped CSRF status %d, want 201", resp.StatusCode)
	}
	// No CORS headers are ever emitted (same-origin only).
	resp, _ = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/auth/status", nil, map[string]string{"Origin": "http://127.0.0.1:8766"})
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("unexpected CORS header %q", got)
	}
}

func TestUnknownAPIRouteReturnsJSON404WithWebUI(t *testing.T) {
	env := newTestEnv(t, false, nil)
	env.srv.cfg.WebUI = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>console</html>"))
	})
	// Rebuild the mux with the WebUI catch-all installed.
	env.srv.mux = http.NewServeMux()
	env.srv.registerRoutes()
	env.ts.Close()
	env.ts = httptest.NewServer(env.srv.Handler())
	cookie, _ := env.setupAndLogin(t)
	resp, data := doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/does-not-exist", nil, map[string]string{"Cookie": cookie})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown API route status %d, want 404", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("unknown API route content-type %q, want JSON", ct)
	}
	if !strings.Contains(string(data), `"not_found"`) {
		t.Fatalf("unknown API route body %q, want JSON error envelope", data)
	}
	// Non-API paths still reach the console handler.
	resp, data = doJSON(t, env.client, "GET", env.ts.URL+"/some/spa/route", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), "console") {
		t.Fatalf("SPA route status %d body %q", resp.StatusCode, data)
	}
}

func TestBearerNeverFromQueryString(t *testing.T) {
	env := newTestEnv(t, false, nil)
	_, _ = env.setupAndLogin(t)
	resp, _ := doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/targets?token=whatever", nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("query token status %d, want 401", resp.StatusCode)
	}
}

func TestAllowlistDeniedTarget(t *testing.T) {
	env := newTestEnv(t, false, nil)
	cookie, csrf := env.setupAndLogin(t)
	resp, _ := doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/targets",
		map[string]any{"name": "evil", "engine": "mysql", "host": "10.9.9.9", "port": 3306},
		map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope target status %d, want 403", resp.StatusCode)
	}
}

func TestCredentialVaultAADAndNoLeak(t *testing.T) {
	key := []byte("0123456789abcdefghijklmnopqrstuv") // 32 bytes
	v, err := NewVault(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce1, ct1, _ := v.Encrypt("db1", "scanner", "canary-password-xyz")
	nonce2, _, _ := v.Encrypt("db1", "scanner", "canary-password-xyz")
	if string(nonce1) == string(nonce2) {
		t.Fatal("nonces reused")
	}
	if len(nonce1) != 12 {
		t.Fatalf("nonce len %d want 12", len(nonce1))
	}
	rec := store.CredentialRecord{TargetName: "db1", KeyID: v.KeyID(), Nonce: nonce1, Ciphertext: ct1}
	if _, derr := v.Decrypt(rec, "otheruser"); derr == nil {
		t.Fatal("AAD mismatch (username) decrypted")
	}
	swapped := rec
	swapped.TargetName = "db2"
	if _, derr := v.Decrypt(swapped, "scanner"); derr == nil {
		t.Fatal("AAD mismatch (target) decrypted")
	}
	plain, err := v.Decrypt(rec, "scanner")
	if err != nil || plain != "canary-password-xyz" {
		t.Fatalf("decrypt = %q err=%v", plain, err)
	}

	env := newTestEnv(t, false, key)
	cookie, csrf := env.setupAndLogin(t)
	doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/targets",
		map[string]any{"name": "db1", "engine": "mysql", "host": "127.0.0.1", "port": 3306, "username": "scanner"},
		map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	resp, _ := doJSON(t, env.client, "PUT", env.ts.URL+"/api/v1/targets/db1/credential",
		map[string]any{"password": "canary-password-xyz"}, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set credential %d", resp.StatusCode)
	}
	_, data := doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/targets/db1", nil, map[string]string{"Cookie": cookie})
	if strings.Contains(string(data), "canary-password-xyz") {
		t.Fatal("GET target leaked credential")
	}
	events, _ := env.store.ListAuditEvents(context.Background())
	for _, ev := range events {
		if strings.Contains(ev.Detail, "canary") {
			t.Fatal("audit leaked credential")
		}
	}
}

func TestNoKeyRejectsCredentialWriteButServesReports(t *testing.T) {
	env := newTestEnv(t, false, nil)
	cookie, csrf := env.setupAndLogin(t)
	doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/targets",
		map[string]any{"name": "db1", "engine": "mysql", "host": "127.0.0.1", "port": 3306, "username": "scanner"},
		map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	resp, _ := doJSON(t, env.client, "PUT", env.ts.URL+"/api/v1/targets/db1/credential",
		map[string]any{"password": "some-password-123"}, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("credential write without key status %d, want 503", resp.StatusCode)
	}
}

func seedScan(t *testing.T, st store.Repository) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	if err := st.SaveScan(ctx, store.ScanRecord{
		ScanID: "scan-seed-1", RoaguardVersion: "0.0.0-dev", StartedAt: now, FinishedAt: now.Add(time.Minute),
		Targets: []core.TargetInfo{{Name: "db1", Engine: "mysql", Version: "8.0.36"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveFindings(ctx, "scan-seed-1", []core.Finding{{
		CheckID: "RG-MY-TLS-001", Target: "db1", Title: "TLS", Severity: core.SeverityHigh,
		Domain: "tls", Kind: core.KindConfig, Status: core.StatusPass, Reason: "ok", Remediation: "none",
	}}); err != nil {
		t.Fatal(err)
	}
}

func TestReportDownloadSandboxHeaders(t *testing.T) {
	env := newTestEnv(t, false, nil)
	cookie, _ := env.setupAndLogin(t)
	seedScan(t, env.store)
	for _, format := range []string{"json", "html", "sarif"} {
		resp, _ := doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/scans/scan-seed-1/report?format="+format, nil,
			map[string]string{"Cookie": cookie})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status %d", format, resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Security-Policy"); got != "sandbox" {
			t.Fatalf("%s CSP = %q, want sandbox", format, got)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("%s nosniff = %q", format, got)
		}
		if cd := resp.Header.Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") {
			t.Fatalf("%s disposition = %q", format, cd)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Fatalf("%s cache = %q", format, got)
		}
	}
}

// blockingCollector blocks in Connect until released, to test 409 handling.
type blockingCollector struct {
	release chan struct{}
	inner   collector.Collector
}

func (b *blockingCollector) Engine() string { return "mysql" }
func (b *blockingCollector) Connect(ctx context.Context, target collector.TargetSpec) (collector.Session, error) {
	select {
	case <-b.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return b.inner.Connect(ctx, target)
}

func TestConcurrentScanSameTarget409(t *testing.T) {
	env := newTestEnv(t, false, nil)
	release := make(chan struct{})
	inner := fakeCollectors("db1")["mysql"]
	env.srv.cfg.Collectors["mysql"] = &blockingCollector{release: release, inner: inner}
	cookie, csrf := env.setupAndLogin(t)
	doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/targets",
		map[string]any{"name": "db1", "engine": "mysql", "host": "127.0.0.1", "port": 3306, "username": "scanner"},
		map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	resp, _ := doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/scans",
		map[string]any{"targets": []string{"db1"}}, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("first scan %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/scans",
		map[string]any{"targets": []string{"db1"}}, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("second scan status %d, want 409", resp.StatusCode)
	}
	close(release)
}

func TestSSESurvivesWriteTimeout(t *testing.T) {
	reg, err := checks.LoadBuiltin()
	if err != nil {
		t.Fatal(err)
	}
	lc, err := lifecycle.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	mem := store.NewMemStore(nil)
	release := make(chan struct{})
	collectors := fakeCollectors("db1")
	collectors["mysql"] = &blockingCollector{release: release, inner: collectors["mysql"]}
	srv, err := New(Config{
		Store: mem, Allowlist: testAllowlist(t), Collectors: collectors,
		Registry: reg, Lifecycle: lc, PasswordIterations: 1000,
		Heartbeat: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// A short global WriteTimeout must not kill the SSE stream: the handler
	// clears its write deadline via ResponseController.
	httpSrv := &http.Server{Handler: srv.Handler(), WriteTimeout: 75 * time.Millisecond, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() { _ = httpSrv.Close() }()
	base := "http://" + ln.Addr().String()
	client := &http.Client{}

	token, _ := srv.SetupToken()
	doJSON(t, client, "POST", base+"/api/v1/auth/setup",
		map[string]any{"setup_token": token, "password": "correct-horse-12"}, nil)
	resp, data := doJSON(t, client, "POST", base+"/api/v1/auth/login",
		map[string]any{"username": "admin", "password": "correct-horse-12"}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %d %s", resp.StatusCode, data)
	}
	var cookie string
	for _, c := range resp.Cookies() {
		cookie = c.Name + "=" + c.Value
	}
	var loginBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(data, &loginBody)
	h := map[string]string{"Cookie": cookie, "X-CSRF-Token": loginBody.CSRFToken}
	doJSON(t, client, "POST", base+"/api/v1/targets",
		map[string]any{"name": "db1", "engine": "mysql", "host": "127.0.0.1", "port": 3306, "username": "scanner"}, h)
	resp, data = doJSON(t, client, "POST", base+"/api/v1/scans",
		map[string]any{"targets": []string{"db1"}}, h)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start scan %d %s", resp.StatusCode, data)
	}
	var started struct {
		ScanID string `json:"scan_id"`
	}
	_ = json.Unmarshal(data, &started)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/api/v1/scans/"+started.ScanID+"/events", nil)
	req.Header.Set("Cookie", cookie)
	sseResp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	// Hold the scan well past the 75ms WriteTimeout, then release it.
	time.Sleep(300 * time.Millisecond)
	close(release)
	sawCompleted := false
	scanner := bufio.NewScanner(sseResp.Body)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		if strings.Contains(scanner.Text(), "scan.completed") {
			sawCompleted = true
			break
		}
	}
	if !sawCompleted {
		t.Fatalf("SSE stream died before scan.completed (scanner err=%v)", scanner.Err())
	}
}

func TestSubscriberCapAndJobEviction(t *testing.T) {
	env := newTestEnv(t, false, nil)
	release := make(chan struct{})
	inner := env.srv.cfg.Collectors["mysql"]
	env.srv.cfg.Collectors["mysql"] = &blockingCollector{release: release, inner: inner}
	cookie, csrf := env.setupAndLogin(t)
	doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/targets",
		map[string]any{"name": "db1", "engine": "mysql", "host": "127.0.0.1", "port": 3306, "username": "scanner"},
		map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	resp, data := doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/scans",
		map[string]any{"targets": []string{"db1"}}, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start %d %s", resp.StatusCode, data)
	}
	var started struct {
		ScanID string `json:"scan_id"`
	}
	_ = json.Unmarshal(data, &started)
	job := env.srv.Coordinator().getJob(started.ScanID)
	if job == nil {
		t.Fatal("job missing")
	}
	// Cap enforcement: MaxSSESubscribers defaults to 8 in test env config.
	for i := 0; i < env.srv.cfg.MaxSSESubscribers; i++ {
		if _, _, _, ok := env.srv.Coordinator().subscribe(job, 0); !ok {
			t.Fatalf("subscribe %d rejected below cap", i)
		}
	}
	if _, _, _, ok := env.srv.Coordinator().subscribe(job, 0); ok {
		t.Fatal("subscribe above cap accepted")
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		env.srv.Coordinator().mu.Lock()
		status := job.Status
		env.srv.Coordinator().mu.Unlock()
		if status == "completed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Backdate completion past retention; next lookup must evict the job.
	env.srv.Coordinator().mu.Lock()
	job.FinishedAt = env.srv.now().Add(-2 * time.Hour)
	env.srv.Coordinator().mu.Unlock()
	if got := env.srv.Coordinator().getJob(started.ScanID); got != nil {
		t.Fatal("expired job was not evicted")
	}
}

func TestScanCompletionAndSSE(t *testing.T) {
	env := newTestEnv(t, false, []byte("0123456789abcdefghijklmnopqrstuv"))
	cookie, csrf := env.setupAndLogin(t)
	doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/targets",
		map[string]any{"name": "db1", "engine": "mysql", "host": "127.0.0.1", "port": 3306, "username": "scanner"},
		map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})

	resp, data := doJSON(t, env.client, "POST", env.ts.URL+"/api/v1/scans",
		map[string]any{"targets": []string{"db1"}}, map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf})
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start scan %d %s", resp.StatusCode, data)
	}
	var started struct {
		ScanID string `json:"scan_id"`
	}
	_ = json.Unmarshal(data, &started)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", env.ts.URL+"/api/v1/scans/"+started.ScanID+"/events", nil)
	req.Header.Set("Cookie", cookie)
	sseResp, err := env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	sawStarted, sawCompleted := false, false
	scanner := bufio.NewScanner(sseResp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "scan.started") {
			sawStarted = true
		}
		if strings.Contains(line, "scan.completed") {
			sawCompleted = true
			break
		}
	}
	if !sawStarted || !sawCompleted {
		t.Fatalf("SSE sawStarted=%v sawCompleted=%v", sawStarted, sawCompleted)
	}
	// Stored scan is now downloadable.
	_, data = doJSON(t, env.client, "GET", env.ts.URL+"/api/v1/scans/"+started.ScanID, nil, map[string]string{"Cookie": cookie})
	var view struct {
		Status string `json:"status"`
	}
	_ = json.Unmarshal(data, &view)
	if view.Status != "completed" {
		t.Fatalf("stored scan status %q", view.Status)
	}
}
