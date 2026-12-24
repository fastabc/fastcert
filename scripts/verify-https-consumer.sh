#!/usr/bin/env bash
# A distinct application module using the public HTTPS API. In local mode
# the dependency wiring is explicit. Release mode accepts only a deliberate
# version and independently resolves it with normal checksum verification.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
GO="${GO:-go}"
export GOWORK=off GOTOOLCHAIN=local
[[ $# == 1 ]] || { echo "usage: $0 local|vX.Y.Z" >&2; exit 2; }
mode="$1"
if [[ "$mode" != local ]]; then
  [[ "$mode" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.+-]+)?$ && "$mode" != v0.0.0 && "$mode" != *-testrelease* ]] || exit 2
  [[ "$("$GO" env GOSUMDB)" != off ]] || { echo "normal trusted checksum policy required" >&2; exit 2; }
fi
scratch="$(mktemp -d "${TMPDIR:-/tmp}/fastcert-https-consumer.XXXXXXXX")"
cleanup() { chmod -R u+w "$scratch"; rm -rf "$scratch"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
cp "$repo/https/examples/server/main.go" "$repo/https/examples/server/main_test.go" "$scratch/"
cp "$repo/https/examples/server/proxy.json" "$scratch/"
unset GOFLAGS
cd "$scratch"
"$GO" mod init example.test/https-consumer
if [[ "$mode" == local ]]; then
  "$GO" mod edit -require=github.com/fastabc/fastcert/https@v0.0.0
  for sub in . https issuer/xacme dns/prop dns/libdns; do
    mod=github.com/fastabc/fastcert
    [[ "$sub" == . ]] || mod="$mod/$sub"
    "$GO" mod edit "-replace=$mod=$repo/$sub"
  done
else
  export GOMODCACHE="$scratch/modcache"
  "$GO" mod edit "-require=github.com/fastabc/fastcert/https@$mode"
fi
"$GO" mod tidy
"$GO" mod verify
for tags in "" fastcert_acme fastcert_acme,dns_cloudflare fastcert_acme,dns_tencentcloud fastcert_acme,dns_cloudflare,dns_tencentcloud; do
  CGO_ENABLED=0 "$GO" build -mod=readonly -tags "$tags" -trimpath -o consumer .
  ./consumer -config proxy.json -check
  "$GO" test -mod=readonly -race -count=1 -tags "$tags" .
  "$GO" version -m consumer
done
