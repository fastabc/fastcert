// Package issuerconfig shares provider-independent input checks between ACME adapters.
package issuerconfig

import (
	"crypto"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strings"

	"github.com/fastabc/fastkit/netx"
	"github.com/fastabc/fastkit/netx/ssrf"
)

// Inputs validates the values required before the adapter performs discovery.
// A nil client must not silently fall back to an unguarded default client.
func Inputs(key any, directory string, client *http.Client, allowHTTP bool) (crypto.Signer, string, error) {
	signer, ok := key.(crypto.Signer)
	if !ok || signer == nil || nilSigner(signer) {
		return nil, "", errors.New("ACME account signer is required")
	}
	if client == nil {
		return nil, "", errors.New("ACME HTTP client is required")
	}
	directory = strings.TrimSpace(directory)
	if err := Endpoint(directory, allowHTTP); err != nil {
		return nil, "", err
	}
	return signer, directory, nil
}

func nilSigner(s crypto.Signer) bool {
	v := reflect.ValueOf(s)
	switch v.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Chan, reflect.Func:
		return v.IsNil()
	}
	return false
}

// DirectoryEndpoints requires all three URLs used in the issuance flow. Do not
// create a session that only fails later during registration or ordering.
func DirectoryEndpoints(allowHTTP bool, newNonce, newAccount, newOrder string) error {
	for _, raw := range []string{newNonce, newAccount, newOrder} {
		if err := Endpoint(raw, allowHTTP); err != nil {
			return err
		}
	}
	return nil
}

// Endpoint checks wire syntax and transport scheme without choosing which
// hosts the caller may reach. The supplied HTTP client's dial policy controls
// address authorization, including loopback/private test servers.
func Endpoint(raw string, allowHTTP bool) error {
	for i := range len(raw) {
		if raw[i] <= ' ' || raw[i] >= 0x7f || raw[i] == '\\' {
			return ssrf.ErrInvalidURL
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || strings.Contains(raw, "#") {
		return ssrf.ErrInvalidURL
	}
	if _, err := netx.ParseAuthority(u.Host, netx.AuthorityOptions{}); err != nil {
		return ssrf.ErrInvalidURL
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowHTTP {
			return nil
		}
		return ssrf.ErrBlockedDestination
	default:
		return ssrf.ErrInvalidURL
	}
}

// EABKey decodes an optional external account binding without including
// credentials in errors. CA consoles emit both base64 alphabets with and without padding.
func EABKey(kid, hmac string) ([]byte, error) {
	if kid == "" && hmac == "" {
		return nil, nil
	}
	if strings.TrimSpace(kid) == "" || strings.TrimSpace(kid) != kid || strings.TrimSpace(hmac) == "" {
		return nil, errors.New("incomplete or invalid ACME external account binding")
	}
	hmac = strings.TrimSpace(hmac)
	for _, encoding := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := encoding.DecodeString(hmac); err == nil && len(b) > 0 {
			return b, nil
		}
	}
	return nil, errors.New("invalid ACME external account binding key")
}
