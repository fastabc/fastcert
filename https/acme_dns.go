//go:build fastcert_acme

package https

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/dns/libdns"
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
		known := map[string]bool{}
		for _, f := range desc.Fields {
			known[f.Key] = true
			if f.Required && creds[f.Key] == "" {
				return nil, errors.New("https: missing required DNS credential")
			}
		}
		for k := range creds {
			if !known[k] {
				return nil, errors.New("https: unknown DNS credential field")
			}
		}
		driver, e := libdns.New(a.DNSProvider, creds)
		if e != nil {
			return nil, errors.New("https: invalid DNS credential settings")
		}
		return servingDNSDriver{DNSProvider: driver}, nil
	}
	return nil, errors.New("https: DNS provider not compiled")
}
func supportedServingDNS(name string) bool { return name == "cloudflare" || name == "tencentcloud" }

// Both supported libdns drivers are stateless. Return no provider diagnostics that might include auth/requests.
type servingDNSDriver struct{ fastcert.DNSProvider }

func (d servingDNSDriver) Present(ctx context.Context, t fastcert.DNSTarget) error {
	t.TTL = 600 // supported on basic DNSPod plans; do not depend on premium sub-minute TTL.
	if err := d.DNSProvider.Present(ctx, t); err != nil {
		return errors.New("https: DNS challenge publication failed")
	}
	return nil
}
func (d servingDNSDriver) CleanUp(ctx context.Context, t fastcert.DNSTarget) error {
	if err := d.DNSProvider.CleanUp(ctx, t); err != nil {
		return errors.New("https: DNS challenge cleanup failed")
	}
	return nil
}
