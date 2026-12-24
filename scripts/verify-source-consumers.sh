#!/usr/bin/env bash
# Independent source-module rehearsal, never a tag or network release.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
GO="${GO:-go}"
export GO GOWORK=off GOTOOLCHAIN=local
original_cache="$("$GO" env GOMODCACHE)"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/fastcert-source-consumer.XXXXXXXX")"
cleanup() { chmod -R u+w "$scratch"; rm -rf "$scratch"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
version="$(python3 "$repo/scripts/assemble-source-proxy.py" "$repo" "$scratch/proxy" "$original_cache")"
export GOPROXY="$(python3 -c 'from pathlib import Path; import sys; print(Path(sys.argv[1]).resolve().as_uri())' "$scratch/proxy")"
export GONOPROXY=none GOPRIVATE=""
# Synthetic versions alone cannot exist in public sumdb. All real dependency
# checksums come from existing tracked manifests; no global setting changed.
export GONOSUMDB=github.com/fastabc/fastcert,github.com/fastabc/fastcert/*
# A missing real checksum is an offline-rehearsal failure, not permission
# to query a public checksum service. Every real checksum is verified below.
export GOSUMDB="sum.golang.org http://127.0.0.1:0"
unset GOFLAGS
for name in root https; do
    mkdir "$scratch/$name"
    cd "$scratch/$name"
    export GOMODCACHE="$scratch/modcache-$name"
    cp "$scratch/trusted.go.sum" go.sum
    "$GO" mod init "example.test/fastcert-$name"
    if [[ "$name" == root ]]; then
        cp "$repo/scripts/testdata/root_consumer_test.go" .
        module_dir="$repo"
    else
        cp "$repo/https/examples/server/main.go" "$repo/https/examples/server/main_test.go" "$repo/https/examples/server/proxy.json" .
        module_dir="$repo/https"
    fi
    module="$(awk '$1 == "module" {print $2; exit}' "$module_dir/go.mod")"
    minimum="$(awk '$1 == "go" {print $2; exit}' "$module_dir/go.mod")"
    "$GO" mod edit "-go=$minimum" "-require=$module@$version"
    "$GO" mod tidy "-go=$minimum"
    "$GO" mod verify
    python3 -c '
import sys
trusted=set(open(sys.argv[1]).read().splitlines())
for line in open("go.sum"):
    fields=line.split()
    if not fields:
        continue
    if fields[0]=="github.com/fastabc/fastcert" or fields[0].startswith("github.com/fastabc/fastcert/"):
        if fields[1].split("/")[0]!=sys.argv[2]:
            raise SystemExit("unexpected synthetic checksum version")
    elif line.strip() not in trusted:
        raise SystemExit("unseeded real dependency checksum: "+fields[0])
' "$scratch/trusted.go.sum" "$version"
    if grep -Eq '^[[:space:]]*(replace|exclude)([[:space:]]|$)' go.mod; then
        echo "consumer has dependency overrides" >&2
        exit 1
    fi
    mods="$("$GO" list -mod=readonly -m -f '{{.Path}} {{.Version}}' all)"
    printf '%s\n' "$mods" | awk -v name="$name" -v version="$version" '
        $1=="github.com/fastabc/fastkit" { kit=1 }
        $1 ~ /^github[.]com\/fastabc\/fastcert(\/|$)/ { if ($2!=version) bad=1; seen[$1]=1 }
        name=="root" && $1 !~ /^(example[.]test\/fastcert-root|github[.]com\/fastabc\/fast(cert|kit))$/ { bad=1 }
        END {
            if (!kit || !seen["github.com/fastabc/fastcert"]) bad=1
            if (name=="https" && (!seen["github.com/fastabc/fastcert/https"] || !seen["github.com/fastabc/fastcert/issuer/xacme"] || !seen["github.com/fastabc/fastcert/dns/prop"] || !seen["github.com/fastabc/fastcert/dns/libdns"])) bad=1
            exit bad
        }'
    if [[ "$name" == root ]]; then
        "$GO" test -race -count=1 -mod=readonly .
    else
        for tags in "" fastcert_acme fastcert_acme,dns_cloudflare fastcert_acme,dns_tencentcloud fastcert_acme,dns_cloudflare,dns_tencentcloud; do
            echo "source consumer: https tags=${tags:-default}"
            CGO_ENABLED=0 "$GO" build -trimpath -mod=readonly -tags "$tags" -o consumer .
            ./consumer -config proxy.json -check
            "$GO" test -mod=readonly -race -count=1 -tags "$tags" .
        done
    fi
    echo "independent $name source consumer passed: $version"
done
