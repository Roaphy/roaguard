# SPDX-License-Identifier: Apache-2.0
# Build and local check targets for RoaGuard.

VERSION ?= $(shell git describe --tags --abbrev=0 2>/dev/null || echo 0.0.0-dev)
COMMIT ?= $(shell git rev-parse HEAD 2>/dev/null || echo none)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X 'github.com/Roaphy/roaguard/internal/version.Version=$(VERSION)' -X 'github.com/Roaphy/roaguard/internal/version.Commit=$(COMMIT)' -X 'github.com/Roaphy/roaguard/internal/version.Date=$(BUILD_DATE)'

.PHONY: build build-webui build-webui-linux test fmt vet clean

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/roaguard ./cmd/roaguard

# Release console build: pinned npm install, embedded Vite bundle, tagged Go
# build, and a hard assertion that the binary is not stub-only (ui=embedded).
build-webui:
	cd web && npm ci && npm audit --audit-level=high && npm run build
	@mkdir -p bin
	CGO_ENABLED=0 go build -tags webui -trimpath -ldflags "$(LDFLAGS)" -o bin/roaguard ./cmd/roaguard
	@bin/roaguard version | grep -q 'ui=embedded' || (echo "error: release binary must report ui=embedded" && exit 1)

# Static Linux (amd64) dogfood binary with the embedded console, for running
# against live MySQL 8.0.31 / 8.0.30-class targets before M6.
build-webui-linux:
	cd web && npm ci && npm audit --audit-level=high && npm run build
	@mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags webui -trimpath -ldflags "$(LDFLAGS)" -o dist/roaguard-linux-amd64 ./cmd/roaguard
	@echo "built dist/roaguard-linux-amd64 (static, ui=embedded)"

test:
	go test ./...

fmt:
	gofmt -l cmd internal

vet:
	go vet ./...

clean:
	rm -rf bin
