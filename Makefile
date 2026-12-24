.PHONY: check-zero-deps vet-all test-root test-submodules test-pebble test-all build-cli dist dist-verify bench tidy test-https check-https-deps test-https-consumer https-release-check https-release-consumer-check

GOPROXY ?= direct
GOPRIVATE ?= github.com/fastabc/*
VERSION ?= dev
SUBMODULES := $(patsubst %/go.mod,%,$(wildcard */go.mod */*/go.mod */*/*/go.mod))

check-zero-deps:
	@set -eu; mods="$$(GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go list -m -f '{{.Path}}' all)"; \
	expected="$$(printf '%s\n' github.com/fastabc/fastcert github.com/fastabc/fastkit)"; \
	if [ "$$mods" != "$$expected" ]; then printf 'unexpected core dependencies:\n%s\n' "$$mods" >&2; exit 1; fi

vet-all:
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go vet ./...
	@for mod in $(SUBMODULES); do \
		echo "=== vet $$mod ==="; \
		(cd $$mod && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go vet ./...) || exit 1; \
	done

test-root: check-zero-deps
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go vet ./...
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go test -race -count=1 ./...

test-submodules: test-https
	@for mod in $(SUBMODULES); do \
		echo "=== test $$mod ==="; \
		(cd $$mod && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go vet ./... && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go test -race -count=1 ./...) || exit 1; \
	done
	@if [ -f dns/libdns/go.mod ]; then \
		echo "=== test dns/libdns -tags all_dns ==="; \
		(cd dns/libdns && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go test -race -count=1 -tags all_dns ./...) || exit 1; \
		mods="$$(GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go -C dns/libdns list -m all)" || exit 1; \
		if printf '%s\n' "$$mods" | grep -E 'aws-sdk-go-v2|google\.golang\.org/api'; then \
			echo "ERROR: heavy cloud SDK leaked into dns/libdns"; \
			exit 1; \
		fi; \
	fi
	@if [ -f dns/lego/go.mod ]; then \
		echo "=== verify dns/lego default build has zero vendor SDKs ==="; \
		mods="$$(GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go -C dns/lego list -deps .)" || exit 1; \
		if printf '%s\n' "$$mods" | grep -E 'alibabacloud-go|bce-sdk-go|softlayer-go|tencentcloud-sdk-go|govultr'; then \
			echo "ERROR: vendor SDK leaked into default dns/lego build"; \
			exit 1; \
		fi; \
		echo "=== test dns/lego -tags lego_dns_curated ==="; \
		(cd dns/lego && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go test -race -count=1 -tags lego_dns_curated ./...) || exit 1; \
		echo "=== test dns/lego -tags lego_dnslight,lego_dns_cloudflare ==="; \
		(cd dns/lego && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go test -race -count=1 -tags "lego_dnslight lego_dns_cloudflare" ./...) || exit 1; \
	fi

	@if [ -f cmd/fastcert/go.mod ]; then \
		echo "=== test cmd/fastcert -tags fastcert_lite ==="; \
		(cd cmd/fastcert && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go test -race -count=1 -tags fastcert_lite ./...) || exit 1; \
	fi

# The root must never import the optional HTTPS runtime. Validate its public
# consumer independently, including all supported feature-tag combinations.
check-https-deps:
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) ./scripts/check-https-deps.sh

test-https: check-https-deps
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go -C https vet ./...
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go -C https test -race -count=1 ./...
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go -C https vet -tags fastcert_acme,dns_cloudflare,dns_tencentcloud ./...
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go -C https test -race -count=1 -tags fastcert_acme ./...
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go -C https test -race -count=1 -tags fastcert_acme,dns_cloudflare,dns_tencentcloud ./...

test-https-consumer:
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) ./scripts/verify-https-consumer.sh local

# Source-tag gates intentionally separate from checkout-backed CLI packaging.
https-release-check:
	./scripts/check-https-release.sh

https-release-consumer-check:
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) ./scripts/verify-https-consumer.sh "$(HTTPS_RELEASE)"

build-cli:
	cd cmd/fastcert && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o ../../bin/fastcert .

dist:
	VERSION=$(VERSION) GOPROXY=$(GOPROXY) GOPRIVATE=$(GOPRIVATE) bash scripts/build-release.sh

dist-verify:
	@cd dist && if command -v sha256sum >/dev/null 2>&1; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi

test-pebble:
	cd test/pebble && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go test -race -count=1 -v ./...

test-all: test-root test-submodules

bench:
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go test -run '^$$' -bench . -benchmem ./tlsstore/... .

tidy:
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go mod tidy
	@for mod in $(SUBMODULES); do \
		(cd $$mod && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go mod tidy) || exit 1; \
	done
