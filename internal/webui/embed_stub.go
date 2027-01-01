// SPDX-License-Identifier: Apache-2.0

//go:build !webui

// Package webui provides the stub console handler for plain (untagged) Go
// builds so `go test ./...` and `go build` never need Node or dist/.
// Release binaries are built with -tags webui (see embed_assets.go) and
// report ui=embedded via internal/version.
package webui

import (
	"io/fs"
	"net/http"
	"testing/fstest"
)

// Assets returns a stub asset tree (no console) for untagged builds.
func Assets() (fs.FS, error) {
	return fstest.MapFS{
		"index.html": {Data: []byte("roaguard console not embedded in this build (build with -tags webui)")},
	}, nil
}

// Handler serves the stub message at the console root.
func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("roaguard console not embedded in this build (build with -tags webui)\n"))
	})
}
