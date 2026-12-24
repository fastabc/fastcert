//go:build all_dns || dns_rfc2136

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/rfc2136"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "rfc2136",
		DisplayName: "RFC 2136 (TSIG)",
		Aliases:     []string{"bind", "tsig"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "key_name", Label: "TSIG Key Name", Required: true, EnvFallback: "RFC2136_TSIG_KEY"},
			{Key: "key_alg", Default: "hmac-sha256.", Description: "TSIG algorithm; defaults to HMAC-SHA256.", Aliases: []string{"tsig_algorithm"}, Label: "TSIG Algorithm", EnvFallback: "RFC2136_TSIG_ALGORITHM"},
			{Key: "key", Aliases: []string{"tsig_secret", "secret"}, Label: "TSIG Secret", Secret: true, Required: true, EnvFallback: "RFC2136_TSIG_SECRET"},
			{Key: "server", Aliases: []string{"nameserver"}, Label: "Nameserver", Required: true, EnvFallback: "RFC2136_NAMESERVER"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&rfc2136.Provider{
			KeyName: credential(creds, "key_name"),
			KeyAlg:  credential(creds, "key_alg", "tsig_algorithm"),
			Key:     credential(creds, "key", "tsig_secret", "secret"),
			Server:  credential(creds, "server", "nameserver"),
		}, WithExactCleanup())
	})
}
