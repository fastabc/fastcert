//go:build all_dns || dns_cloudns

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/cloudns"
)

func init() {
	mustRegister(fastcert.DNSProviderDescriptor{
		Name:        "cloudns",
		DisplayName: "ClouDNS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "auth_id", Aliases: []string{"authId"}, Label: "Auth ID", EnvFallback: "CLOUDNS_AUTH_ID"},
			{Key: "sub_auth_id", Aliases: []string{"subAuthId"}, Label: "Sub Auth ID", EnvFallback: "CLOUDNS_SUB_AUTH_ID"},
			{Key: "sub_auth_user", Aliases: []string{"subAuthUser"}, Label: "Sub Auth User", EnvFallback: "CLOUDNS_SUB_AUTH_USER"},
			{Key: "auth_password", Aliases: []string{"password"}, Label: "Auth Password", Secret: true, Required: true, EnvFallback: "CLOUDNS_AUTH_PASSWORD"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return NewProvider(&cloudns.Provider{
			AuthId:       credential(creds, "auth_id", "authId"),
			SubAuthId:    credential(creds, "sub_auth_id", "subAuthId"),
			SubAuthUser:  credential(creds, "sub_auth_user", "subAuthUser"),
			AuthPassword: credential(creds, "auth_password", "password"),
		})
	})
}
