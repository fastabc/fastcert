//go:build !windows

package libdns

import "github.com/miekg/dns"

func systemZoneResolvers() []string {
	config, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	return trustedResolverEndpoints(config.Servers)
}
