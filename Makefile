# SPDX-License-Identifier: Apache-2.0
# Build and local check targets for RoaGuard.

VERSION ?= $(shell git describe --tags --abbrev=0 2>/dev/null || echo 0.0.0-dev)
COMMIT ?= $(shell git rev-parse HEAD 2>/dev/null || echo none)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X 'github.com/Roaphy/roaguard/internal/version.Version=$(VERSION)' -X 'github.com/Roaphy/roaguard/internal/version.Commit=$(COMMIT)' -X 'github.com/Roaphy/roaguard/internal/version.Date=$(BUILD_DATE)'

.PHONY: build test fmt vet clean

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/roaguard ./cmd/roaguard

test:
	go test ./...

fmt:
	gofmt -l cmd internal

vet:
	go vet ./...

clean:
	rm -rf bin
