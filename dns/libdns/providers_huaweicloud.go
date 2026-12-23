//go:build all_dns || dns_huaweicloud

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/huaweicloud"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "huaweicloud",
		DisplayName: "Huawei Cloud DNS",
		Aliases:     []string{"huawei", "huawei_cloud"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "access_key_id", Label: "Access Key ID", Required: true, EnvFallback: "HUAWEICLOUD_ACCESS_KEY_ID"},
			{Key: "secret_access_key", Label: "Secret Access Key", Secret: true, Required: true, EnvFallback: "HUAWEICLOUD_SECRET_ACCESS_KEY"},
			{Key: "region_id", Label: "Region ID", EnvFallback: "HUAWEICLOUD_REGION"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&huaweicloud.Provider{
			AccessKeyId:     credential(creds, "access_key_id", "accessKeyId", "accessKeyID"),
			SecretAccessKey: credential(creds, "secret_access_key", "secretAccessKey"),
			RegionId:        credential(creds, "region_id", "region", "regionId"),
		})
	})
}
