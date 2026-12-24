#!/bin/sh
# Exact module identities plus the complete production/test import closure.
set -eu
cd "$(dirname "$0")/.."
GO="${GO:-go}"
export GOWORK=off
mods="$("$GO" list -mod=readonly -m -f '{{.Path}}' all)"
expected="$(printf '%s\n' github.com/fastabc/fastcert github.com/fastabc/fastkit)"
if [ "$mods" != "$expected" ]; then
    printf 'unexpected core dependency graph:\n%s\n' "$mods" >&2
    exit 1
fi
deps="$("$GO" list -mod=readonly -deps -test -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./...)"
printf '%s\n' "$deps" | awk '
{ sub(/ \[.*$/, "", $0) }
NF && $0 !~ /^github[.]com\/fastabc\/fast(cert|kit)(\/|[_.]test$|$)/ { print; bad=1 }
END { exit bad }'
