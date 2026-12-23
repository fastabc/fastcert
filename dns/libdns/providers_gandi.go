//go:build all_dns || dns_gandi

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/gandi"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "gandi",
		DisplayName: "Gandi LiveDNS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "bearer_token", Label: "Bearer Token", Secret: true, Required: true, EnvFallback: "GANDI_BEARER_TOKEN"},
			{Key: "sharing_id", Label: "Sharing ID", EnvFallback: "GANDI_SHARING_ID"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&gandi.Provider{
			BearerToken: credential(creds, "bearer_token", "api_token", "token"),
			SharingId:   credential(creds, "sharing_id", "sharingId"),
		})
	})
}
