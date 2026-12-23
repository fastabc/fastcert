.PHONY: check-zero-deps vet-all test-root test-submodules test-pebble test-all bench tidy

GOPROXY ?= direct
GOPRIVATE ?= github.com/fastabc/*
SUBMODULES := $(patsubst %/go.mod,%,$(wildcard */go.mod */*/go.mod */*/*/go.mod))

check-zero-deps:
	@mods="$$(GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go list -m all)"; \
	echo "$$mods"; \
	count="$$(echo "$$mods" | wc -l | tr -d ' ')"; \
	if [ "$$count" -ne 2 ]; then \
		echo "ERROR: root module must have zero third-party deps (expected 2 lines, got $$count)"; \
		exit 1; \
	fi

vet-all:
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go vet ./...
	@for mod in $(SUBMODULES); do \
		echo "=== vet $$mod ==="; \
		(cd $$mod && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go vet ./...) || exit 1; \
	done

test-root: check-zero-deps
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go vet ./...
	GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go test -race -count=1 ./...

test-submodules:
	@for mod in $(SUBMODULES); do \
		echo "=== test $$mod ==="; \
		(cd $$mod && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go vet ./... && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go test -race -count=1 ./...) || exit 1; \
	done
	@if [ -f dns/libdns/go.mod ]; then \
		echo "=== test dns/libdns -tags all_dns ==="; \
		(cd dns/libdns && GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go test -race -count=1 -tags all_dns ./...) || exit 1; \
		if GOWORK=off GOPRIVATE=$(GOPRIVATE) GOPROXY=$(GOPROXY) go -C dns/libdns list -m all | grep -E 'aws-sdk-go-v2|google\.golang\.org/api'; then \
			echo "ERROR: heavy cloud SDK leaked into dns/libdns"; \
			exit 1; \
		fi; \
	fi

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
