# SPDX-License-Identifier: MPL-2.0
# Joy Connect reproducible build, verification, and supply-chain targets (docs/dependencies.md, docs/operations.md).

MODULE     := $(shell go list -m)
VERSION    ?= dev
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LDFLAGS    := -s -w -X $(MODULE)/internal/version.Version=$(VERSION) -X $(MODULE)/internal/version.Commit=$(COMMIT) -X $(MODULE)/internal/version.BuildDate=$(BUILD_DATE)

.PHONY: all check-deps fmt vet test test-slim test-interop bench-quick build build-slim package-mllp-proxy build-wasm-guest build-wasm-guest-js build-wasm-guests sbom verify-release

all: check-deps vet test build

fmt:
	gofmt -s -w .

check-deps:
	go mod verify
	go run -mod=readonly ./internal/tools/checkdeps -gomod go.mod -deps docs/dependencies.md

vet: build-wasm-guests
	CGO_ENABLED=0 go vet -mod=readonly ./...

test: build-wasm-guests
	CGO_ENABLED=0 go test -mod=readonly -count=1 ./...

test-slim: build-wasm-guest
	CGO_ENABLED=0 go test -mod=readonly -tags slim -count=1 ./internal/script/modules ./internal/version ./cmd/joy-connect-engine

test-interop: build-wasm-guests
	CGO_ENABLED=0 go test -mod=readonly -tags interop -count=1 -v ./test/interop

bench-quick: build-wasm-guests
	CGO_ENABLED=0 go run -mod=readonly ./cmd/joy-connect-bench all --quick --json --check-targets

build-wasm-guest:
	GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -mod=readonly -tags slim -buildmode=c-shared -trimpath -ldflags="-s -w" -o internal/script/wasmguest/guest.wasm ./internal/script/wasmguest

build-wasm-guest-js:
	GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -mod=readonly -buildmode=c-shared -trimpath -ldflags="-s -w" -o internal/script/wasmguestjs/guest_js.wasm ./internal/script/wasmguestjs

build-wasm-guests: build-wasm-guest build-wasm-guest-js

build: build-wasm-guests
	mkdir -p dist
	CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags "$(LDFLAGS)" -o dist/joy-connect-engine ./cmd/joy-connect-engine
	CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags "$(LDFLAGS)" -o dist/joy-connect-designer ./cmd/joy-connect-designer
	CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags "$(LDFLAGS)" -o dist/joy-connect-viewer ./cmd/joy-connect-viewer
	CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags "$(LDFLAGS)" -o dist/joy-connect-mllp-proxy ./cmd/joy-connect-mllp-proxy
	CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags "$(LDFLAGS)" -o dist/joy-connect-allinone ./cmd/joy-connect-allinone

package-mllp-proxy: build
	$(eval PROXY_GOOS := $(shell go env GOOS))
	$(eval PROXY_GOARCH := $(shell go env GOARCH))
	CGO_ENABLED=0 go run -mod=readonly ./internal/tools/pkgproxy \
		-binary dist/joy-connect-mllp-proxy \
		-config configs/mllp-proxy.example.toml \
		-license LICENSE \
		-systemd deploy/systemd/joy-connect-mllp-proxy.service \
		-windows-script deploy/windows/install-service.ps1 \
		-goos $(PROXY_GOOS) \
		-goarch $(PROXY_GOARCH) \
		-version "$(VERSION)" \
		-out "dist/joy-connect-mllp-proxy-$(VERSION)-$(PROXY_GOOS)-$(PROXY_GOARCH).zip"

build-slim: build-wasm-guest
	mkdir -p dist
	CGO_ENABLED=0 go build -mod=readonly -trimpath -tags slim -ldflags "$(LDFLAGS)" -o dist/joy-connect-engine-slim ./cmd/joy-connect-engine

sbom: build build-slim
	CGO_ENABLED=0 go run -mod=readonly ./internal/tools/sbom -gomod go.mod -gosum go.sum -deps docs/dependencies.md -web-lock web/package-lock.json -binary dist/joy-connect-engine -name joy-connect-engine -version "$(VERSION)" -out dist/joy-connect-engine.cdx.json
	CGO_ENABLED=0 go run -mod=readonly ./internal/tools/sbom -gomod go.mod -gosum go.sum -deps docs/dependencies.md -binary dist/joy-connect-engine-slim -name joy-connect-engine-slim -version "$(VERSION)" -out dist/joy-connect-engine-slim.cdx.json

verify-release: check-deps vet test test-slim bench-quick sbom
