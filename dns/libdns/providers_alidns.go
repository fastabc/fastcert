//go:build all_dns || dns_alidns

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/alidns"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "alidns",
		DisplayName: "Aliyun DNS",
		Aliases:     []string{"alicloud", "aliyun"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "access_key_id", Label: "Access Key ID", Secret: false, Required: true},
			{Key: "access_key_secret", Label: "Access Key Secret", Secret: true, Required: true},
			{Key: "region_id", Label: "Region ID"},
			{Key: "security_token", Label: "Security Token", Secret: true},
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
