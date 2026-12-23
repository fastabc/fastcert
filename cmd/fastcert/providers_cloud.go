//go:build !fastcert_lite

package main

import (
	"github.com/fastabc/fastcert/dns/libdns/azure"
	"github.com/fastabc/fastcert/dns/libdns/googleclouddns"
	"github.com/fastabc/fastcert/dns/libdns/linode"
	"github.com/fastabc/fastcert/dns/libdns/netlify"
	"github.com/fastabc/fastcert/dns/libdns/oraclecloud"
	"github.com/fastabc/fastcert/dns/libdns/route53"
)

func registerCloudProviders() {
	azure.Register()
	googleclouddns.Register()
	linode.Register()
	netlify.Register()
	oraclecloud.Register()
	route53.Register()
}
