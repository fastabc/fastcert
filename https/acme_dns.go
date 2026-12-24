//go:build fastcert_acme && (dns_cloudflare || dns_tencentcloud || all_dns)

package https

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/dns/libdns"
	"github.com/fastabc/fastcert/dns/prop"
)

func (a ACMEConfig) dnsDriver() (fastcert.DNSProvider, error) {
	raw, e := readPrivateSecret(a.DNSCredentialsFile)
	if e != nil {
		return nil, errors.New("https: unreadable private DNS credentials file")
	}
	defer clear(raw)
	dec := json.NewDecoder(bytes.NewReader(raw))
	creds := map[string]string{}
	first, e := dec.Token()
	if e != nil || first != json.Delim('{') {
		return nil, errors.New("https: DNS credentials must be a JSON string object")
	}
	for dec.More() {
		k, e := dec.Token()
		name, ok := k.(string)
		if e != nil || !ok {
			return nil, errors.New("https: invalid DNS credential key")
		}
		if _, dup := creds[name]; dup {
			return nil, errors.New("https: duplicate DNS credential key")
		}
		var v string
		if e = dec.Decode(&v); e != nil || strings.TrimSpace(v) == "" {
			return nil, errors.New("https: invalid DNS credential field")
		}
		creds[name] = v
	}
	if _, e = dec.Token(); e != nil {
		return nil, errors.New("https: invalid DNS credentials")
	}
	if _, e = dec.Token(); e != io.EOF {
		return nil, errors.New("https: trailing DNS credential data")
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
