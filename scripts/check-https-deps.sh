#!/bin/sh
# Check imported Go packages, independently of the optional module graph.
set -eu
cd "$(dirname "$0")/../https"
GO="${GO:-go}"
export GOWORK=off
deps="$("$GO" list -deps .)"
printf '%s\n' "$deps" | awk '
$0 == "github.com/fastabc/fastcert/tlsstore" { store=1 }
/^github[.]com\/fastabc\// && $0 !~ /^github[.]com\/fastabc\/(fastcert\/(https|tlsstore)|fastkit)(\/|$)/ { print; bad=1 }
/^(github[.]com\/(libdns|go-acme)|golang[.]org\/x\/crypto\/acme)(\/|$)/ { print; bad=1 }
END { if (!store) print "missing verified TLS store"; exit (bad || !store) }'
deps="$("$GO" list -tags fastcert_acme -deps .)"
printf '%s\n' "$deps" | awk '
$0 == "github.com/fastabc/fastcert/issuer/xacme" { issuer=1 }
/^github[.]com\/fastabc\// && $0 !~ /^github[.]com\/fastabc\/(fastcert|fastkit)(\/|$)/ { print; bad=1 }
/^github[.]com\/libdns\// && $0 !~ /^github[.]com\/libdns\/libdns(\/|$)/ { print; bad=1 }
END { if (!issuer) print "missing optional ACME issuer"; exit (bad || !issuer) }'
deps="$("$GO" list -tags fastcert_acme,dns_cloudflare,dns_tencentcloud -deps .)"
printf '%s\n' "$deps" | awk '
$0 == "github.com/libdns/cloudflare" { cf=1 }
$0 == "github.com/libdns/tencentcloud" { tc=1 }
/^github[.]com\/fastabc\// && $0 !~ /^github[.]com\/fastabc\/(fastcert|fastkit)(\/|$)/ { print; bad=1 }
/^github[.]com\/libdns\// && $0 !~ /^github[.]com\/libdns\/(libdns|cloudflare|tencentcloud)(\/|$)/ { print; bad=1 }
END { if (!cf || !tc) print "missing selected DNS provider"; exit (bad || !cf || !tc) }'
