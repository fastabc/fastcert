#!/bin/sh
# Production and test package closure for each supported build-tag set.
# A module graph can still contain tagged, unused requirements.
set -eu
cd "$(dirname "$0")/../https"
GO="${GO:-go}"
export GOWORK=off
for tags in "" fastcert_acme fastcert_acme,dns_cloudflare fastcert_acme,dns_tencentcloud fastcert_acme,dns_cloudflare,dns_tencentcloud; do
    printf 'HTTPS package boundary tags=%s\n' "${tags:-default}"
    deps="$("$GO" list -mod=readonly -tags "$tags" -deps -test -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./...)"
    printf '%s\n' "$deps" | awk -v tags="$tags" '
    BEGIN { acme=tags!=""; cfExpected=index(tags,"dns_cloudflare")!=0; tcExpected=index(tags,"dns_tencentcloud")!=0; dns=cfExpected || tcExpected }
    { sub(/ \[.*$/, "", $0) }
    !NF { next }
    $0=="github.com/fastabc/fastcert/tlsstore" { store=1 }
    $0=="github.com/fastabc/fastcert/issuer/xacme" { issuer=1 }
    $0=="github.com/libdns/cloudflare" { cf=1 }
    $0=="github.com/libdns/tencentcloud" { tc=1 }
    $0 ~ /^github[.]com\/fastabc\/(fastcert\/(https|tlsstore)|fastkit)(\/|[_.]test$|$)/ { next }
    !acme { print; bad=1; next }
    $0 ~ /^github[.]com\/fastabc\/fastcert\/(dns\/libdns|dns\/prop)(\/|$)/ { if (!dns) { print; bad=1 }; next }
    $0 ~ /^github[.]com\/fastabc\/fastcert\/dns\// { print; bad=1; next }
    $0=="github.com/fastabc/fastcert" || $0 ~ /^github[.]com\/fastabc\/fastcert\/issuer\/xacme(\/|$)/ { next }
    $0 ~ /^golang[.]org\/x\/(crypto|sys)(\/|$)/ { next }
    # miekg/dns selects these socket packages on some platforms.
    # Keep x/net out of the non-DNS closure, and admit only these paths.
    $0 ~ /^golang[.]org\/x\/net\/(bpf|internal\/(iana|socket)|ipv4|ipv6)$/ { if (!dns) { print; bad=1 }; next }
    $0 ~ /^github[.]com\/libdns\/cloudflare(\/|$)/ { if (!cfExpected) { print; bad=1 }; next }
    $0 ~ /^github[.]com\/libdns\/tencentcloud(\/|$)/ { if (!tcExpected) { print; bad=1 }; next }
    $0 ~ /^github[.]com\/(libdns\/libdns|miekg\/dns)(\/|$)/ { if (!dns) { print; bad=1 }; next }
    { print; bad=1 }
    END {
        if (!store || !!issuer!=acme || !!cf!=cfExpected || !!tc!=tcExpected) {
            print "missing or unexpected verified feature imports"; bad=1
        }
        exit bad
    }'
done
