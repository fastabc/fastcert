// Package all registers all 26 lightweight built-in libdns DNS-01 providers
// unconditionally without requiring -tags all_dns.
//
// Callers that want per-provider binary trimming should import
// github.com/fastabc/fastcert/dns/libdns directly with -tags dns_<name> instead.
package all

import (
	"strconv"
	"strings"

	"github.com/fastabc/fastcert"
	clibdns "github.com/fastabc/fastcert/dns/libdns"
	"github.com/libdns/acmedns"
	"github.com/libdns/alidns"
	"github.com/libdns/cloudflare"
	"github.com/libdns/cloudns"
	"github.com/libdns/duckdns"
	"github.com/libdns/dynv6"
	"github.com/libdns/easydns"
	"github.com/libdns/edgeone"
	"github.com/libdns/gandi"
	"github.com/libdns/godaddy"
	"github.com/libdns/he"
	"github.com/libdns/hetzner"
	"github.com/libdns/huaweicloud"
	"github.com/libdns/ionos"
	"github.com/libdns/namecheap"
	"github.com/libdns/namesilo"
	"github.com/libdns/netcup"
	"github.com/libdns/porkbun"
	"github.com/libdns/powerdns"
	"github.com/libdns/rfc2136"
	spaceship "github.com/libdns/spaceship"
	"github.com/libdns/tencentcloud"
	"github.com/libdns/unifi"
	"github.com/libdns/vercel"
	"github.com/libdns/volcengine"
	"github.com/libdns/westcn"
)

func cred(creds map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(creds[k]); v != "" {
			return v
		}
	}
	return ""
}

// Register adds all 26 lightweight built-in libdns providers to the dns/libdns registry.
func Register() {
	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "acmedns",
		DisplayName: "acme-dns",
		Aliases:     []string{"acme_dns"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "username", Label: "Username", Required: true, EnvFallback: "ACME_DNS_USERNAME"},
			{Key: "password", Label: "Password", Secret: true, Required: true, EnvFallback: "ACME_DNS_PASSWORD"},
			{Key: "subdomain", Label: "Subdomain", Required: true, EnvFallback: "ACME_DNS_SUBDOMAIN"},
			{Key: "server_url", Label: "Server URL", Required: true, EnvFallback: "ACME_DNS_API_BASE"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&acmedns.Provider{
			Username:  cred(creds, "username", "user"),
			Password:  cred(creds, "password"),
			Subdomain: cred(creds, "subdomain"),
			ServerURL: cred(creds, "server_url", "endpoint"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "alidns",
		DisplayName: "Aliyun DNS",
		Aliases:     []string{"alicloud", "aliyun"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "access_key_id", Label: "Access Key ID", Secret: false, Required: true, EnvFallback: "ALICLOUD_ACCESS_KEY"},
			{Key: "access_key_secret", Label: "Access Key Secret", Secret: true, Required: true, EnvFallback: "ALICLOUD_SECRET_KEY"},
			{Key: "region_id", Label: "Region ID", EnvFallback: "ALICLOUD_REGION_ID"},
			{Key: "security_token", Label: "Security Token", Secret: true, EnvFallback: "ALICLOUD_SECURITY_TOKEN"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&alidns.Provider{CredentialInfo: alidns.CredentialInfo{
			AccessKeyID:     cred(creds, "access_key_id", "accessKeyID", "accessKeyId"),
			AccessKeySecret: cred(creds, "access_key_secret", "accessKeySecret"),
			RegionID:        cred(creds, "region_id", "region", "regionID"),
			SecurityToken:   cred(creds, "security_token", "session_token", "token"),
		}})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "cloudflare",
		DisplayName: "Cloudflare",
		Aliases:     []string{"cf"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Label: "API Token", Secret: true, Required: true, EnvFallback: "CLOUDFLARE_DNS_API_TOKEN"},
			{Key: "zone_token", Label: "Zone Token", Secret: true, EnvFallback: "CLOUDFLARE_ZONE_API_TOKEN"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&cloudflare.Provider{
			APIToken:  cred(creds, "api_token", "auth_token", "token"),
			ZoneToken: cred(creds, "zone_token"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "cloudns",
		DisplayName: "ClouDNS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "auth_id", Label: "Auth ID", EnvFallback: "CLOUDNS_AUTH_ID"},
			{Key: "sub_auth_id", Label: "Sub Auth ID", EnvFallback: "CLOUDNS_SUB_AUTH_ID"},
			{Key: "sub_auth_user", Label: "Sub Auth User", EnvFallback: "CLOUDNS_SUB_AUTH_USER"},
			{Key: "auth_password", Label: "Auth Password", Secret: true, Required: true, EnvFallback: "CLOUDNS_AUTH_PASSWORD"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&cloudns.Provider{
			AuthId:       cred(creds, "auth_id", "authId"),
			SubAuthId:    cred(creds, "sub_auth_id", "subAuthId"),
			SubAuthUser:  cred(creds, "sub_auth_user", "subAuthUser"),
			AuthPassword: cred(creds, "auth_password", "password"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "duckdns",
		DisplayName: "DuckDNS",
		Aliases:     []string{"duck_dns"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Label: "API Token", Secret: true, Required: true, EnvFallback: "DUCKDNS_TOKEN"},
			{Key: "override_domain", Label: "Override Domain", EnvFallback: "DUCKDNS_OVERRIDE_DOMAIN"},
			{Key: "resolver", Label: "Resolver", EnvFallback: "DUCKDNS_RESOLVER"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&duckdns.Provider{
			APIToken:       cred(creds, "api_token", "token"),
			OverrideDomain: cred(creds, "override_domain"),
			Resolver:       cred(creds, "resolver"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "dynv6",
		DisplayName: "dynv6",
		Fields: []fastcert.DNSCredentialField{
			{Key: "token", Label: "API Token", Secret: true, Required: true, EnvFallback: "DYNV6_HTTP_TOKEN"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&dynv6.Provider{
			Token: cred(creds, "token", "api_token"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "easydns",
		DisplayName: "easyDNS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Label: "API Token", Secret: true, Required: true, EnvFallback: "EASYDNS_TOKEN"},
			{Key: "api_key", Label: "API Key", Secret: true, Required: true, EnvFallback: "EASYDNS_KEY"},
			{Key: "api_url", Label: "API URL", EnvFallback: "EASYDNS_ENDPOINT"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&easydns.Provider{
			APIToken: cred(creds, "api_token", "token"),
			APIKey:   cred(creds, "api_key"),
			APIUrl:   cred(creds, "api_url"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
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
		return clibdns.NewProvider(&edgeone.Provider{
			SecretId:     cred(creds, "secret_id", "secretId"),
			SecretKey:    cred(creds, "secret_key", "secretKey"),
			SessionToken: cred(creds, "session_token", "token"),
			Region:       cred(creds, "region"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "gandi",
		DisplayName: "Gandi LiveDNS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "bearer_token", Label: "Bearer Token", Secret: true, Required: true, EnvFallback: "GANDI_BEARER_TOKEN"},
			{Key: "sharing_id", Label: "Sharing ID", EnvFallback: "GANDI_SHARING_ID"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&gandi.Provider{
			BearerToken: cred(creds, "bearer_token", "api_token", "token"),
			SharingId:   cred(creds, "sharing_id", "sharingId"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "godaddy",
		DisplayName: "GoDaddy",
		Aliases:     []string{"go_daddy"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Label: "API Token", Secret: true, Required: true, EnvFallback: "GODADDY_API_TOKEN"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&godaddy.Provider{
			APIToken: cred(creds, "api_token", "token"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "he",
		DisplayName: "Hurricane Electric",
		Aliases:     []string{"hurricane", "hurricane_electric"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Label: "DDNS API Key", Secret: true, Required: true, EnvFallback: "HURRICANE_API_KEY"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&he.Provider{
			APIKey: cred(creds, "api_key", "token"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "hetzner",
		DisplayName: "Hetzner DNS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "auth_api_token", Label: "Auth API Token", Secret: true, Required: true, EnvFallback: "HETZNER_API_KEY"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(hetzner.New(cred(creds, "auth_api_token", "api_token", "token")))
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "huaweicloud",
		DisplayName: "Huawei Cloud DNS",
		Aliases:     []string{"huawei", "huawei_cloud"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "access_key_id", Label: "Access Key ID", Required: true, EnvFallback: "HUAWEICLOUD_ACCESS_KEY_ID"},
			{Key: "secret_access_key", Label: "Secret Access Key", Secret: true, Required: true, EnvFallback: "HUAWEICLOUD_SECRET_ACCESS_KEY"},
			{Key: "region_id", Label: "Region ID", EnvFallback: "HUAWEICLOUD_REGION"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&huaweicloud.Provider{
			AccessKeyId:     cred(creds, "access_key_id", "accessKeyId", "accessKeyID"),
			SecretAccessKey: cred(creds, "secret_access_key", "secretAccessKey"),
			RegionId:        cred(creds, "region_id", "region", "regionId"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "ionos",
		DisplayName: "IONOS",
		Fields: []fastcert.DNSCredentialField{
			{Key: "auth_api_token", Label: "Auth API Token", Secret: true, Required: true, EnvFallback: "IONOS_API_KEY"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&ionos.Provider{
			AuthAPIToken: cred(creds, "auth_api_token", "api_token", "token"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "namecheap",
		DisplayName: "Namecheap",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Label: "API Key", Secret: true, Required: true, EnvFallback: "NAMECHEAP_API_KEY"},
			{Key: "user", Label: "API User", Required: true, EnvFallback: "NAMECHEAP_API_USER"},
			{Key: "api_endpoint", Label: "API Endpoint", EnvFallback: "NAMECHEAP_API_ENDPOINT"},
			{Key: "client_ip", Label: "Client IP", EnvFallback: "NAMECHEAP_CLIENT_IP"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&namecheap.Provider{
			APIKey:      cred(creds, "api_key", "apiKey"),
			User:        cred(creds, "user", "username"),
			APIEndpoint: cred(creds, "api_endpoint", "endpoint"),
			ClientIP:    cred(creds, "client_ip", "clientIP"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "namesilo",
		DisplayName: "NameSilo",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_token", Label: "API Token", Secret: true, Required: true, EnvFallback: "NAMESILO_API_KEY"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&namesilo.Provider{
			APIToken: cred(creds, "api_token", "api_key", "token"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "netcup",
		DisplayName: "netcup",
		Fields: []fastcert.DNSCredentialField{
			{Key: "customer_number", Label: "Customer Number", Required: true, EnvFallback: "NETCUP_CUSTOMER_NUMBER"},
			{Key: "api_key", Label: "API Key", Required: true, EnvFallback: "NETCUP_API_KEY"},
			{Key: "api_password", Label: "API Password", Secret: true, Required: true, EnvFallback: "NETCUP_API_PASSWORD"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&netcup.Provider{
			CustomerNumber: cred(creds, "customer_number", "customer_id"),
			APIKey:         cred(creds, "api_key"),
			APIPassword:    cred(creds, "api_password", "password"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "porkbun",
		DisplayName: "Porkbun",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Label: "API Key", Required: true, EnvFallback: "PORKBUN_API_KEY"},
			{Key: "api_secret_key", Label: "API Secret Key", Secret: true, Required: true, EnvFallback: "PORKBUN_SECRET_API_KEY"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&porkbun.Provider{
			APIKey:       cred(creds, "api_key", "apiKey"),
			APISecretKey: cred(creds, "api_secret_key", "apiSecretKey", "secret_key"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "powerdns",
		DisplayName: "PowerDNS",
		Aliases:     []string{"pdns"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "server_url", Label: "Server URL", Required: true, EnvFallback: "PDNS_API_URL"},
			{Key: "server_id", Label: "Server ID", EnvFallback: "PDNS_SERVER_ID"},
			{Key: "api_token", Label: "API Token", Secret: true, Required: true, EnvFallback: "PDNS_API_KEY"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&powerdns.Provider{
			ServerURL: cred(creds, "server_url", "api_url"),
			ServerID:  cred(creds, "server_id"),
			APIToken:  cred(creds, "api_token", "api_key", "token"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "rfc2136",
		DisplayName: "RFC 2136 (TSIG)",
		Aliases:     []string{"bind", "tsig"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "key_name", Label: "TSIG Key Name", Required: true, EnvFallback: "RFC2136_TSIG_KEY"},
			{Key: "key_alg", Label: "TSIG Algorithm", EnvFallback: "RFC2136_TSIG_ALGORITHM"},
			{Key: "key", Label: "TSIG Secret", Secret: true, Required: true, EnvFallback: "RFC2136_TSIG_SECRET"},
			{Key: "server", Label: "Nameserver", Required: true, EnvFallback: "RFC2136_NAMESERVER"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&rfc2136.Provider{
			KeyName: cred(creds, "key_name"),
			KeyAlg:  cred(creds, "key_alg", "tsig_algorithm"),
			Key:     cred(creds, "key", "tsig_secret", "secret"),
			Server:  cred(creds, "server", "nameserver"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "spaceship",
		DisplayName: "Spaceship",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Label: "API Key", Required: true, EnvFallback: "SPACESHIP_API_KEY"},
			{Key: "api_secret", Label: "API Secret", Secret: true, Required: true, EnvFallback: "SPACESHIP_API_SECRET"},
			{Key: "base_url", Label: "Base URL", EnvFallback: "SPACESHIP_BASE_URL"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&spaceship.Provider{
			APIKey:    cred(creds, "api_key", "apiKey"),
			APISecret: cred(creds, "api_secret", "apiSecret", "secret_key"),
			BaseURL:   cred(creds, "base_url"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "tencentcloud",
		DisplayName: "Tencent Cloud DNS",
		Aliases:     []string{"tencent_cloud", "dnspod"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "secret_id", Label: "Secret ID", Required: true, EnvFallback: "TENCENTCLOUD_SECRET_ID"},
			{Key: "secret_key", Label: "Secret Key", Secret: true, Required: true, EnvFallback: "TENCENTCLOUD_SECRET_KEY"},
			{Key: "session_token", Label: "Session Token", Secret: true, EnvFallback: "TENCENTCLOUD_SESSION_TOKEN"},
			{Key: "region", Label: "Region", EnvFallback: "TENCENTCLOUD_REGION"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&tencentcloud.Provider{
			SecretId:     cred(creds, "secret_id", "secretId"),
			SecretKey:    cred(creds, "secret_key", "secretKey"),
			SessionToken: cred(creds, "session_token", "token"),
			Region:       cred(creds, "region"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "unifi",
		DisplayName: "UniFi Network",
		Fields: []fastcert.DNSCredentialField{
			{Key: "api_key", Label: "API Key", Secret: true, Required: true, EnvFallback: "UNIFI_API_KEY"},
			{Key: "site_id", Label: "Site ID", Required: true, EnvFallback: "UNIFI_SITE_ID"},
			{Key: "base_url", Label: "Base URL", Required: true, EnvFallback: "UNIFI_BASE_URL"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&unifi.Provider{
			ApiKey:  cred(creds, "api_key", "apiKey", "token"),
			SiteId:  cred(creds, "site_id", "siteId"),
			BaseUrl: cred(creds, "base_url", "baseUrl", "server_url"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "vercel",
		DisplayName: "Vercel",
		Fields: []fastcert.DNSCredentialField{
			{Key: "auth_api_token", Label: "API Token", Secret: true, Required: true, EnvFallback: "VERCEL_API_TOKEN"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&vercel.Provider{
			AuthAPIToken: cred(creds, "auth_api_token", "api_token", "token"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "volcengine",
		DisplayName: "Volcengine DNS",
		Aliases:     []string{"volc", "volc_engine", "bytedance"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "access_key_id", Label: "Access Key ID", Required: true, EnvFallback: "VOLC_ACCESSKEY"},
			{Key: "access_key_secret", Label: "Access Key Secret", Secret: true, Required: true, EnvFallback: "VOLC_SECRETKEY"},
			{Key: "region_id", Label: "Region ID", EnvFallback: "VOLC_REGION"},
			{Key: "zid", Label: "Zone ID (ZID)", EnvFallback: "VOLC_ZID"},
			{Key: "zone", Label: "Zone", EnvFallback: "VOLC_ZONE"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		zid, _ := strconv.ParseInt(cred(creds, "zid"), 10, 64)
		return clibdns.NewProvider(&volcengine.Provider{
			CredentialInfo: volcengine.CredentialInfo{
				AccessKeyID:     cred(creds, "access_key_id", "accessKeyID", "accessKeyId"),
				AccessKeySecret: cred(creds, "access_key_secret", "accessKeySecret", "secret_access_key"),
				RegionID:        cred(creds, "region_id", "region", "regionID"),
			},
			ZID:  zid,
			Zone: cred(creds, "zone"),
		})
	})

	clibdns.Register(fastcert.DNSProviderDescriptor{
		Name:        "westcn",
		DisplayName: "West.cn",
		Aliases:     []string{"west_cn", "west"},
		Fields: []fastcert.DNSCredentialField{
			{Key: "username", Label: "Username", Required: true, EnvFallback: "WESTCN_USERNAME"},
			{Key: "api_password", Label: "API Password", Secret: true, Required: true, EnvFallback: "WESTCN_API_PASSWORD"},
		},
	}, func(creds map[string]string) (fastcert.DNSProvider, error) {
		return clibdns.NewProvider(&westcn.Provider{
			Username:    cred(creds, "username", "user"),
			APIPassword: cred(creds, "api_password", "password"),
		})
	})
}
