#!/bin/sh
# Compile root production and test packages at the declared minimum Go.
# Non-native artifacts are never executed.
set -eu
cd "$(dirname "$0")/.."
GO="${GO:-go}"
export GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
supported="$("$GO" tool dist list)"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/fastcert-root-platforms.XXXXXXXX")"
trap 'rm -rf "$scratch"' EXIT
trap 'exit 130' INT TERM
[ "$#" -gt 0 ] || set -- linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64
for target do
    if ! printf '%s\n' "$supported" | grep -Fxq "$target"; then
        echo "unsupported target: $target" >&2
        exit 2
    fi
    export GOOS="${target%/*}" GOARCH="${target#*/}"
    echo "root compile-only: $target"
    out="$(mktemp -d "$scratch/target.XXXXXXXX")"
    "$GO" build -mod=readonly ./...
    "$GO" test -mod=readonly -c -o "$out/" ./...
    rm -rf "$out"
done
