//go:build all_dns || dns_tencentcloud

package libdns

import (
	"time"

	"github.com/fastabc/fastcert"
	"github.com/libdns/tencentcloud"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "tencentcloud",
		DisplayName: "Tencent Cloud DNS",
		Aliases:     []string{"tencent_cloud", "dnspod"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "secret_id", Aliases: []string{"secretId"}, Label: "Secret ID", Required: true, EnvFallback: "TENCENTCLOUD_SECRET_ID"},
			{Key: "secret_key", Aliases: []string{"secretKey"}, Label: "Secret Key", Secret: true, Required: true, EnvFallback: "TENCENTCLOUD_SECRET_KEY"},
			{Key: "session_token", Aliases: []string{"token"}, Label: "Session Token", Secret: true, EnvFallback: "TENCENTCLOUD_SESSION_TOKEN"},
			{Key: "region", Label: "Region", EnvFallback: "TENCENTCLOUD_REGION"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&tencentcloud.Provider{
			SecretId:     credential(creds, "secret_id", "secretId"),
			SecretKey:    credential(creds, "secret_key", "secretKey"),
			SessionToken: credential(creds, "session_token", "token"),
			Region:       credential(creds, "region"),
		}, WithMinTTL(600*time.Second))
	})
}
