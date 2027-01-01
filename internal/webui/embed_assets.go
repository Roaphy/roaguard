// SPDX-License-Identifier: Apache-2.0

//go:build webui

// Package webui embeds the built M5b console (Vite output in dist/) into
// release binaries built with -tags webui.
package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var distFS embed.FS

// Assets returns the embedded production bundle.
func Assets() (fs.FS, error) {
	return fs.Sub(distFS, "dist")
}

type spaHandler struct {
	root fs.FS
	file http.Handler
}

// Handler serves the embedded console with SPA fallback to index.html.
func Handler() http.Handler {
	sub, err := Assets()
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "web assets unavailable", http.StatusInternalServerError)
		})
	}
	return &spaHandler{root: sub, file: http.FileServer(http.FS(sub))}
}

func (h *spaHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if clean == "" {
		clean = "index.html"
	}
	if strings.HasPrefix(clean, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	info, err := fs.Stat(h.root, clean)
	if err == nil && !info.IsDir() {
		h.file.ServeHTTP(w, r)
		return
	}
	if err != nil {
		// Missing files with an extension (including bundle assets) are a
		// real 404 — never serve index.html in their place.
		if strings.HasPrefix(clean, "assets/") || path.Ext(clean) != "" {
			http.NotFound(w, r)
			return
		}
	}
	// SPA fallback: serve index.html for client-side routes.
	r.URL.Path = "/index.html"
	h.file.ServeHTTP(w, r)
}
