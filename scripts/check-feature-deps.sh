#!/bin/sh
# Optional DNS and CLI provider families must not leak into light builds.
set -eu
cd "$(dirname "$0")/.."
GO="${GO:-go}"
export GOWORK=off
heavy='github[.]com/(aws/aws-sdk-go(-v2)?|aws/smithy-go|Azure/azure-sdk-for-go|AzureAD/microsoft-authentication-library-for-go|oracle/oci-go-sdk|linode/linodego|netlify/open-api|libdns/(route53|azure|googleclouddns|oraclecloud|linode|netlify))([/[:space:]]|$)|google[.]golang[.]org/api([/[:space:]]|$)|cloud[.]google[.]com/go/dns([/[:space:]]|$)|github[.]com/fastabc/fastcert/dns/libdns/(route53|azure|googleclouddns|oraclecloud|linode|netlify)([/[:space:]]|$)'
reject() {
    if printf '%s\n' "$1" | grep -E "$2"; then
        printf '%s\n' "unexpected dependency in $3" >&2
        exit 1
    fi
}
mods="$("$GO" -C dns/libdns list -mod=readonly -m all)"
reject "$mods" "$heavy" dns/libdns
deps="$("$GO" -C dns/libdns list -mod=readonly -tags all_dns -deps -test ./...)"
reject "$deps" "$heavy" 'dns/libdns all_dns'
deps="$("$GO" -C dns/lego list -mod=readonly -deps ./...)"
reject "$deps" 'github[.]com/go-acme/lego/v5/providers/dns/|alibabacloud-go|bce-sdk-go|softlayer-go|tencentcloud-sdk-go|govultr|aws-sdk-go|azure-sdk-for-go|oci-go-sdk' 'dns/lego default'
# CLI internal tests intentionally instantiate provider registries. Binary
# purity is measured from the production main import closure, not those tests.
for tags in "" fastcert_lite; do
    deps="$("$GO" -C cmd/fastcert list -mod=readonly -tags "$tags" -deps .)"
    reject "$deps" 'github[.]com/fastabc/fastcert/(issuer/lego|dns/lego)(/|$)|github[.]com/go-acme/lego' "CLI ${tags:-full}"
    if [ "$tags" ]; then
        reject "$deps" "$heavy" 'CLI lite'
    else
        for provider in route53 azure googleclouddns oraclecloud linode netlify; do
            if ! printf '%s\n' "$deps" | grep -Fxq "github.com/fastabc/fastcert/dns/libdns/$provider"; then
                printf 'full CLI missing provider %s\n' "$provider" >&2
                exit 1
            fi
        done
    fi
done
echo "DNS/CLI provider feature boundaries verified"
