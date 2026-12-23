//go:build all_dns || dns_tencentcloud

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/tencentcloud"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "tencentcloud",
		DisplayName: "Tencent Cloud DNS",
		Aliases:     []string{"tencent_cloud", "dnspod"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "secret_id", Label: "Secret ID", Required: true},
			{Key: "secret_key", Label: "Secret Key", Secret: true, Required: true},
			{Key: "session_token", Label: "Session Token", Secret: true},
			{Key: "region", Label: "Region"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&tencentcloud.Provider{
			SecretId:     credential(creds, "secret_id", "secretId"),
			SecretKey:    credential(creds, "secret_key", "secretKey"),
			SessionToken: credential(creds, "session_token", "token"),
			Region:       credential(creds, "region"),
		})
	})
}
