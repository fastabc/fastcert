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

func registerCloudProviders() error {
	for _, register := range []func() error{azure.Register, googleclouddns.Register, linode.Register, netlify.Register, oraclecloud.Register, route53.Register} {
		if err := register(); err != nil {
			return err
		}
	}
	return nil
}
