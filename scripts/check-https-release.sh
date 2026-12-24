#!/bin/sh
# Source modules, not the existing CLI packaging from the checkout.
set -eu
cd "$(dirname "$0")/.."
for mod in . issuer/xacme dns/prop dns/libdns https; do
    f="$mod/go.mod"
    if grep -En '^[[:space:]]*(replace|exclude)([[:space:]]|$)|github[.]com/fastabc/[^ ]+[[:space:]]+v0[.]0[.]0([[:space:]]|$)|github[.]com/fastabc/[^ ]+[[:space:]]+v[0-9.]+-testrelease' "$f"; then
        echo "$f: source release requires immutable dependency versions without development overrides" >&2
        exit 1
    fi
done
