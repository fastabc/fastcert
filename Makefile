.PHONY: check-root-deps check-module-layout check-root-platforms check-source-release \
	vet-all test-root test-submodules test-dns test-cli test-pebble test-all \
	build-cli dist dist-verify bench tidy test-https check-https-deps \
	test-https-consumer test-source-consumers check-feature-deps check-module-minimum \
	https-release-check https-release-consumer-check

GO ?= go
GOPROXY ?= direct
GOPRIVATE ?= github.com/fastabc/*
VERSION ?= dev
DIST_DIR ?= $(CURDIR)/dist
CROSS_TARGETS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64
SOURCE_MODULE ?= https
SUBMODULES := $(patsubst %/go.mod,%,$(wildcard */go.mod */*/go.mod */*/*/go.mod))
# Special tag suites and Pebble are explicit, not tested twice by enumeration.
BASIC_SUBMODULES := $(filter-out https dns/libdns dns/lego cmd/fastcert test/pebble,$(SUBMODULES))
GOENV = GOWORK=off GOPRIVATE="$(GOPRIVATE)" GOPROXY="$(GOPROXY)" GOTOOLCHAIN=local
GORUN = $(GOENV) "$(GO)"

check-root-deps:
	$(GOENV) GO="$(GO)" ./scripts/check-root-deps.sh

check-module-layout:
	$(GOENV) GO="$(GO)" python3 scripts/check-module-manifests.py local

check-root-platforms:
	$(GOENV) GO="$(GO)" ./scripts/check-root-platforms.sh $(CROSS_TARGETS)

check-feature-deps:
	$(GOENV) GO="$(GO)" ./scripts/check-feature-deps.sh

# Exercise each module with the exact declared toolchain, not whichever Go is
# on PATH. Optional feature matrices are also covered by test-submodules.
check-module-minimum:
	@set -eu; min=$$("$(GO)" env GOVERSION); min=$${min#go}; \
	matched=0; for mod in . $(SUBMODULES); do \
		test "$$(awk '$$1 == "go" {print $$2;exit}' "$$mod/go.mod")" = "$$min" || continue; \
		matched=1; echo "minimum go$$min: $$mod"; \
		$(GORUN) -C "$$mod" vet -mod=readonly ./...; \
		if [ "$$mod" = "test/pebble" ]; then \
			cli_go=$$(awk '$$1 == "go" {print $$2;exit}' cmd/fastcert/go.mod); \
			$(GORUN) -C "$$mod" test -mod=readonly -race -count=1 -exec "env GOTOOLCHAIN=go$$cli_go" ./...; \
		else \
			$(GORUN) -C "$$mod" test -mod=readonly -race -count=1 ./...; \
		fi; \
	done; test "$$matched" = 1

vet-all:
	$(GORUN) vet ./...
	@for mod in $(SUBMODULES); do \
		echo "=== vet $$mod ==="; \
		$(GORUN) -C "$$mod" vet ./... || exit 1; \
	done

test-root: check-root-deps
	$(GORUN) vet ./...
	$(GORUN) test -race -count=1 ./...

# These modules require Go 1.25.5, 1.26 or 1.27.5 per their own manifests.
test-submodules: check-module-layout test-https test-dns test-cli
	@for mod in $(BASIC_SUBMODULES); do \
		echo "=== test $$mod ==="; \
		$(GORUN) -C "$$mod" vet ./... && $(GORUN) -C "$$mod" test -race -count=1 ./... || exit 1; \
	done

# Default and tagged DNS implementations, tested once per configuration.
test-dns:
	$(GORUN) -C dns/libdns run ./internal/genall -check
	@for tags in "" all_dns; do \
		echo "=== dns/libdns tags='$$tags' ==="; \
		$(GORUN) -C dns/libdns vet -tags "$$tags" ./... && \
		$(GORUN) -C dns/libdns test -race -count=1 -tags "$$tags" ./... || exit 1; \
	done
	@for tags in "" lego_dns_curated "lego_dnslight lego_dns_cloudflare"; do \
		echo "=== dns/lego tags='$$tags' ==="; \
		$(GORUN) -C dns/lego vet -tags "$$tags" ./... && \
		$(GORUN) -C dns/lego test -race -count=1 -tags "$$tags" ./... || exit 1; \
	done

test-cli: check-feature-deps
	@for tags in "" fastcert_lite; do \
		echo "=== cmd/fastcert tags='$$tags' ==="; \
		$(GORUN) -C cmd/fastcert vet -tags "$$tags" ./... && \
		$(GORUN) -C cmd/fastcert test -race -count=1 -tags "$$tags" ./... || exit 1; \
	done

check-https-deps:
	$(GOENV) GO="$(GO)" ./scripts/check-https-deps.sh

test-https: check-https-deps
	@for tags in "" fastcert_acme fastcert_acme,dns_cloudflare fastcert_acme,dns_tencentcloud fastcert_acme,dns_cloudflare,dns_tencentcloud; do \
		echo "=== https tags='$$tags' ==="; \
		$(GORUN) -C https vet -tags "$$tags" ./... && \
		$(GORUN) -C https test -race -count=1 -tags "$$tags" ./... || exit 1; \
	done

# Local-source application proof, versus a synthetic source-module archive
# rehearsal with fresh caches and no replacements.
test-https-consumer:
	$(GOENV) GO="$(GO)" ./scripts/verify-https-consumer.sh local

test-source-consumers:
	$(GOENV) GO="$(GO)" ./scripts/verify-source-consumers.sh

# Static actual source manifest gate, intentionally separate from candidate
# rehearsals and checkout-backed CLI archive packaging.
check-source-release:
	$(GOENV) GO="$(GO)" python3 scripts/check-module-manifests.py release "$(SOURCE_MODULE)"

https-release-check:
	$(GOENV) GO="$(GO)" ./scripts/check-https-release.sh

https-release-consumer-check:
	$(GOENV) GO="$(GO)" ./scripts/verify-https-consumer.sh "$(HTTPS_RELEASE)"

build-cli:
	$(GORUN) -C cmd/fastcert build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o ../../bin/fastcert .

dist:
	VERSION="$(VERSION)" DIST_DIR="$(DIST_DIR)" $(GOENV) GO="$(GO)" bash scripts/build-release.sh

dist-verify:
	@cd "$(DIST_DIR)" && if command -v sha256sum >/dev/null 2>&1; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi

# Pebble is an independent end-to-end module and is included once in test-all.
test-pebble:
	$(GORUN) -C test/pebble test -race -count=1 -v ./...

test-all: test-root test-submodules test-pebble

bench:
	$(GORUN) test -run '^$$' -bench . -benchmem ./tlsstore/... ./scripts/testdata/sni .

tidy:
	$(GORUN) mod tidy
	@for mod in $(SUBMODULES); do \
		$(GORUN) -C "$$mod" mod tidy || exit 1; \
	done
