// SPDX-License-Identifier: Apache-2.0

//go:build webui

package webapi_test

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/Roaphy/roaguard/internal/version"
	"github.com/Roaphy/roaguard/internal/webui"
)

var (
	inlineStyleAttrRe = regexp.MustCompile(`(?i)\bstyle\s*=\s*["'{]`)
	unsafeCSPRe       = regexp.MustCompile(`'unsafe-inline'|dangerouslySetInnerHTML`)
	externalAssetRe   = regexp.MustCompile(`(?i)(src|href)\s*=\s*["']https?://|url\(\s*["']?https?://|@import\s+["']https?://|//cdn\.|fonts\.googleapis|fonts\.gstatic`)
)

// repoRoot returns the module root from this test file's location.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(file)))
}

// TestM5cSourcesHaveNoInlineStylesOrUnsafeHTML guards the CSP contract at the
// source level: no style={{}} props, no inline style attributes in HTML, and
// no dangerouslySetInnerHTML or 'unsafe-inline' in the console sources.
func TestM5cSourcesHaveNoInlineStylesOrUnsafeHTML(t *testing.T) {
	root := repoRoot(t)
	webSrc := filepath.Join(root, "web", "src")
	checked := 0
	err := filepath.WalkDir(webSrc, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".ts", ".tsx", ".css", ".html":
		default:
			return nil
		}
		content, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		checked++
		text := string(content)
		if inlineStyleAttrRe.MatchString(text) {
			t.Errorf("%s contains an inline style attribute or style={{}} prop", path)
		}
		if unsafeCSPRe.MatchString(text) {
			t.Errorf("%s contains unsafe inline HTML/CSP tokens", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	indexBytes, err := os.ReadFile(filepath.Join(root, "web", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	checked++
	if inlineStyleAttrRe.MatchString(string(indexBytes)) || strings.Contains(strings.ToLower(string(indexBytes)), "<style") {
		t.Error("web/index.html contains an inline style")
	}
	if checked < 10 {
		t.Fatalf("only %d web source files checked; source guard did not scan the console", checked)
	}
}

// TestWebUINoticesIncludeFullOFL guards SIL OFL 1.1 compliance: the web
// notices file must carry the full license text for both bundled fonts, not
// only an SPDX tag or a pointer to a separate file.
func TestWebUINoticesIncludeFullOFL(t *testing.T) {
	root := repoRoot(t)
	content, err := os.ReadFile(filepath.Join(root, "THIRD_PARTY_NOTICES_WEBUI"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(content)
	for _, want := range []string{
		"Inter Variable", "JetBrains Mono",
		"SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007",
		"PREAMBLE", "PERMISSION AND CONDITIONS", "PERMISSION & CONDITIONS",
		"TERMINATION", "DISCLAIMER",
		"THE FONT SOFTWARE IS PROVIDED \"AS IS\"",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("THIRD_PARTY_NOTICES_WEBUI missing %q", want)
		}
	}
	if got := strings.Count(text, "SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007"); got < 2 {
		t.Errorf("THIRD_PARTY_NOTICES_WEBUI has %d full OFL headers, want 2", got)
	}
}

// TestEmbeddedM5cAssetsStayAirGapped verifies that the embedded bundle used
// with -tags webui remains ui=embedded, exposes only same-origin assets, and
// ships no inline style tags or external asset URLs.
func TestEmbeddedM5cAssetsStayAirGapped(t *testing.T) {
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
		t.Fatalf("index.html missing root mount")
	}
	lowerIndex := strings.ToLower(index)
	if strings.Contains(lowerIndex, "<style") || inlineStyleAttrRe.MatchString(index) {
		t.Fatal("index.html contains inline style markup")
	}
	if externalAssetRe.MatchString(index) {
		t.Fatal("index.html references an external asset URL")
	}
	// Every manifest asset (script, stylesheet, favicon) must resolve to a
	// same-origin 200 and must not contain external asset references or inline
	// style attributes.
	assetRefs := regexp.MustCompile(`(?:src|href)="([^"]+)"`).FindAllStringSubmatch(index, -1)
	if len(assetRefs) == 0 {
		t.Fatal("index.html references no assets")
	}
	visited := map[string]bool{}
	for _, match := range assetRefs {
		ref := match[1]
		if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "//") {
			t.Fatalf("external asset reference %q in index.html", ref)
		}
		if visited[ref] {
			continue
		}
		visited[ref] = true
		assetRec := httptest.NewRecorder()
		handler.ServeHTTP(assetRec, httptest.NewRequest(http.MethodGet, ref, nil))
		if assetRec.Code != http.StatusOK {
			t.Fatalf("asset %q status %d", ref, assetRec.Code)
		}
		body := assetRec.Body.String()
		if externalAssetRe.MatchString(body) {
			t.Fatalf("asset %q contains an external asset URL", ref)
		}
		lowerRef := strings.ToLower(ref)
		if strings.HasSuffix(lowerRef, ".html") {
			if strings.Contains(strings.ToLower(body), "<style") || inlineStyleAttrRe.MatchString(body) {
				t.Fatalf("asset %q contains inline style markup", ref)
			}
		}
	}
}
