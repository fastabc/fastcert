//go:build all_dns || dns_alidns

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/alidns"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "alidns",
		DisplayName: "Aliyun DNS",
		Aliases:     []string{"alicloud", "aliyun"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "access_key_id", Aliases: []string{"accessKeyID", "accessKeyId"}, Label: "Access Key ID", Secret: false, Required: true, EnvFallback: "ALICLOUD_ACCESS_KEY"},
			{Key: "access_key_secret", Aliases: []string{"accessKeySecret"}, Label: "Access Key Secret", Secret: true, Required: true, EnvFallback: "ALICLOUD_SECRET_KEY"},
			{Key: "region_id", Aliases: []string{"region", "regionID"}, Label: "Region ID", EnvFallback: "ALICLOUD_REGION_ID"},
			{Key: "security_token", Aliases: []string{"session_token", "token"}, Label: "Security Token", Secret: true, EnvFallback: "ALICLOUD_SECURITY_TOKEN"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&alidns.Provider{CredentialInfo: alidns.CredentialInfo{
			AccessKeyID:     credential(creds, "access_key_id", "accessKeyID", "accessKeyId"),
			AccessKeySecret: credential(creds, "access_key_secret", "accessKeySecret"),
			RegionID:        credential(creds, "region_id", "region", "regionID"),
			SecurityToken:   credential(creds, "security_token", "session_token", "token"),
		}})
	})
}
