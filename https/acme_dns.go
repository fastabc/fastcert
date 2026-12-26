//go:build fastcert_acme && (dns_cloudflare || dns_tencentcloud || all_dns)

package https

import (
	"errors"
	"slices"
	"strings"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/prop"
	"github.com/fastabc/fastkit/jsonx"
)

func (a ACMEConfig) dnsDriver() (fastcert.DNSProvider, error) {
	raw, e := readPrivateSecret(a.DNSCredentialsFile)
	if e != nil {
		return nil, errors.New("https: unreadable private DNS credentials file")
	}
	defer clear(raw)
	var creds map[string]string
	if e := jsonx.DecodeBytes(raw, 64<<10, &creds, jsonx.Options{
		RequireObject: true,
		RejectNull:    true,
		DuplicateKeys: jsonx.Exact,
		MaxDepth:      4,
	}); e != nil {
		return nil, errors.New("https: DNS credentials must be a strict JSON string object")
	}
	for k, v := range creds {
		if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			return nil, errors.New("https: invalid DNS credential field")
		}
	}
	for _, desc := range libdns.Descriptors() {
		if desc.Name != a.DNSProvider {
			continue
		}
		driver, e := libdns.New(a.DNSProvider, creds)
		if e != nil {
			return nil, errors.New("https: invalid DNS credential settings")
		}
		return servingDNSDriver{DNSProvider: driver}, nil
	}
	return nil, errors.New("https: DNS provider not compiled")
}
func supportedServingDNS(name string) bool {
	return (name == "cloudflare" || name == "tencentcloud") && slices.Contains(libdns.ProviderNames(), name)
}
func dnsPropagator() fastcert.DNSPropagator { return prop.New() }
