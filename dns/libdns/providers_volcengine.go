//go:build all_dns || dns_volcengine

package libdns

import (
	"strconv"

	"github.com/fastabc/fastcert"
	"github.com/libdns/volcengine"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "volcengine",
		DisplayName: "Volcengine DNS",
		Aliases:     []string{"volc", "volc_engine", "bytedance"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "access_key_id", Aliases: []string{"accessKeyID", "accessKeyId"}, Label: "Access Key ID", Required: true, EnvFallback: "VOLC_ACCESSKEY"},
			{Key: "access_key_secret", Aliases: []string{"accessKeySecret", "secret_access_key"}, Label: "Access Key Secret", Secret: true, Required: true, EnvFallback: "VOLC_SECRETKEY"},
			{Key: "region_id", Aliases: []string{"region", "regionID"}, Label: "Region ID", EnvFallback: "VOLC_REGION"},
			{Key: "zid", Type: "integer", Description: "Optional numeric zone ID.", Label: "Zone ID (ZID)", EnvFallback: "VOLC_ZID"},
			{Key: "zone", Label: "Zone", EnvFallback: "VOLC_ZONE"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		zid, _ := strconv.ParseInt(credential(creds, "zid"), 10, 64)
		return NewProvider(&volcengine.Provider{
			CredentialInfo: volcengine.CredentialInfo{
				AccessKeyID:     credential(creds, "access_key_id", "accessKeyID", "accessKeyId"),
				AccessKeySecret: credential(creds, "access_key_secret", "accessKeySecret", "secret_access_key"),
				RegionID:        credential(creds, "region_id", "region", "regionID"),
			},
			ZID:  zid,
			Zone: credential(creds, "zone"),
		})
	})
}
