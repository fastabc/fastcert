//go:build all_dns || dns_cloudns

package libdns

import (
	"github.com/fastabc/fastcert"
	"github.com/libdns/cloudns"
)

func init() {
	Register(fastcert.DNSProviderDescriptor{
		Name:        "cloudns",
		DisplayName: "ClouDNS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "auth_id", Label: "Auth ID", EnvFallback: "CLOUDNS_AUTH_ID"},
			{Key: "sub_auth_id", Label: "Sub Auth ID", EnvFallback: "CLOUDNS_SUB_AUTH_ID"},
			{Key: "sub_auth_user", Label: "Sub Auth User", EnvFallback: "CLOUDNS_SUB_AUTH_USER"},
			{Key: "auth_password", Label: "Auth Password", Secret: true, Required: true, EnvFallback: "CLOUDNS_AUTH_PASSWORD"},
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
