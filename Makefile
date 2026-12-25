.DEFAULT_GOAL := test-root
.PHONY: help check test-tools check-root-deps check-module-layout check-root-platforms \
	vet-all test-root test-submodules test-dns test-cli test-pebble test-all test-workspace test-candidate \
	build-cli dist dist-verify bench tidy tidy-check test-https check-https-deps \
	test-https-consumer check-feature-deps check-module-minimum module-matrix \
	fastrelease-check fastrelease-plan fastrelease-status fastrelease-prefetch fastrelease-candidate fastrelease-verify

GO ?= go
PYTHON ?= python3
GOPROXY ?= direct
GOPRIVATE ?= github.com/fastabc/*
VERSION ?= dev
DIST_DIR ?= $(CURDIR)/dist
CROSS_TARGETS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64
CANDIDATE_VERSION ?= $(if $(filter dev,$(VERSION)),v0.0.0-dryrun,$(VERSION))
DIST_VERSION ?= $(if $(filter dev,$(VERSION)),v0.0.0-dryrun,$(VERSION))
FASTRELEASE ?= fastrelease
FASTRELEASE_POLICY_PATH ?= tools/release-policy.json
FASTRELEASE_VERSION ?= $(if $(filter dev,$(VERSION)),auto,$(VERSION))
FASTRELEASE_TARGET ?=
GOENV = GOWORK=off GOPRIVATE="$(GOPRIVATE)" GOPROXY="$(GOPROXY)" GOTOOLCHAIN=local
GORUN = $(GOENV) "$(GO)"
TOOL = $(GOENV) GO="$(GO)" PYTHONDONTWRITEBYTECODE=1 "$(PYTHON)" -B tools/fastcert.py

help:
	@cat tools/README.md

check: check-module-layout test-tools

test-tools:
	$(GOENV) GO="$(GO)" PYTHONDONTWRITEBYTECODE=1 "$(PYTHON)" -B -m unittest discover -s tools/tests -v

module-matrix:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" modules --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)"

check-module-layout:
	$(TOOL) modules check

check-root-deps:
	$(TOOL) check root-deps

check-root-platforms:
	$(TOOL) check root-platforms $(CROSS_TARGETS)

check-feature-deps:
	$(TOOL) check feature-deps

check-https-deps:
	$(TOOL) check https-deps

check-module-minimum:
	$(TOOL) check module-minimum

vet-all:
	$(TOOL) check vet-all

test-root:
	$(TOOL) check test-root

test-submodules:
	$(TOOL) check test-submodules

test-dns:
	$(TOOL) check test-dns

test-cli:
	$(TOOL) check test-cli

test-https:
	$(TOOL) check test-https

test-pebble:
	$(TOOL) check test-pebble

test-all:
	$(TOOL) check test-all

# Local source proof and independent no-replace rehearsal remain distinct.
test-https-consumer:
	$(TOOL) check consumer --mode local --component https

test-workspace:
	$(TOOL) candidate run "$(CANDIDATE_VERSION)" -- $(MAKE) test-all

test-candidate:
	$(TOOL) check consumer --mode candidate --version "$(CANDIDATE_VERSION)" --component all

build-cli:
	$(GORUN) -C cmd/fastcert build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o ../../bin/fastcert .

dist:
	$(TOOL) dist build --version "$(DIST_VERSION)" --output "$(DIST_DIR)"

dist-verify:
	$(TOOL) dist verify --output "$(DIST_DIR)"

bench:
	$(GORUN) test -run '^$$' -bench . -benchmem ./tlsstore/... ./tools/testdata/sni .

# Preparing real future module pins is an explicit write operation.
tidy:
	@test "$(VERSION)" != dev || { echo 'Specify VERSION=vX.Y.Z for candidate manifest preparation' >&2; exit 2; }
	$(TOOL) candidate prepare "$(VERSION)"

tidy-check:
	@test "$(VERSION)" != dev || { echo 'Specify VERSION=vX.Y.Z for candidate tidy check' >&2; exit 2; }
	$(TOOL) candidate tidy-check "$(VERSION)"

# Read-only release gates via fastrelease (reads committed HEAD policy).
fastrelease-check:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" check --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		$(if $(FASTRELEASE_TARGET),--target "$(FASTRELEASE_TARGET)") \
		$(if $(filter 1,$(PUBLISHED)),--published --version "$(VERSION)",$(if $(filter 1,$(RELEASE_CHECK)),--strict --version "$(FASTRELEASE_VERSION)"))

fastrelease-plan:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" plan --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		--version "$(FASTRELEASE_VERSION)" $(if $(FASTRELEASE_TARGET),--target "$(FASTRELEASE_TARGET)")

fastrelease-status:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" status --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		--version "$(FASTRELEASE_VERSION)" $(if $(FASTRELEASE_TARGET),--target "$(FASTRELEASE_TARGET)")

fastrelease-prefetch:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" prefetch --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		$(if $(FASTRELEASE_TARGET),--target "$(FASTRELEASE_TARGET)",--match-go) --network --go "$(GO)"

fastrelease-candidate:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" candidate --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		--version "$(FASTRELEASE_VERSION)" $(if $(FASTRELEASE_TARGET),--target "$(FASTRELEASE_TARGET)",--match-go) \
		--trust-fixtures --go "$(GO)"

fastrelease-verify:
	@GOWORK=off GOTOOLCHAIN=local "$(FASTRELEASE)" verify --repo . --policy-path "$(FASTRELEASE_POLICY_PATH)" \
		--version "$(VERSION)" $(if $(FASTRELEASE_TARGET),--target "$(FASTRELEASE_TARGET)",--match-go) \
		--published --network --trust-fixtures --go "$(GO)"
