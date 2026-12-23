//go:build all_dns || dns_edgeone

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/edgeone"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "edgeone",
		DisplayName: "Tencent Cloud EdgeOne",
		Aliases:     []string{"tencent_edgeone", "edge_one"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "secret_id", Label: "Secret ID", Required: true, EnvFallback: "EDGEONE_SECRET_ID"},
			{Key: "secret_key", Label: "Secret Key", Secret: true, Required: true, EnvFallback: "EDGEONE_SECRET_KEY"},
			{Key: "session_token", Label: "Session Token", Secret: true, EnvFallback: "EDGEONE_SESSION_TOKEN"},
			{Key: "region", Label: "Region", EnvFallback: "EDGEONE_REGION"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&edgeone.Provider{
			SecretId:     credential(creds, "secret_id", "secretId"),
			SecretKey:    credential(creds, "secret_key", "secretKey"),
			SessionToken: credential(creds, "session_token", "token"),
			Region:       credential(creds, "region"),
		})
	})
}
