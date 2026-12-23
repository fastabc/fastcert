//go:build all_dns || dns_rfc2136

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/rfc2136"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "rfc2136",
		DisplayName: "RFC 2136 (TSIG)",
		Aliases:     []string{"bind", "tsig"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "key_name", Label: "TSIG Key Name", Required: true},
			{Key: "key_alg", Label: "TSIG Algorithm"},
			{Key: "key", Label: "TSIG Secret", Secret: true, Required: true},
			{Key: "server", Label: "Nameserver", Required: true},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&rfc2136.Provider{
			KeyName: credential(creds, "key_name"),
			KeyAlg:  credential(creds, "key_alg", "tsig_algorithm"),
			Key:     credential(creds, "key", "tsig_secret", "secret"),
			Server:  credential(creds, "server", "nameserver"),
		})
	})
}
