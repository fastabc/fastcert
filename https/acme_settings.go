//go:build fastcert_acme

package https

import (
	"crypto/x509"
	"errors"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/cryptox"
)

func (a ACMEConfig) challenge() string {
	if a.Challenge == "" {
		return fastcert.ChallengeHTTP01
	}
	return a.Challenge
}
func (a ACMEConfig) httpListen() string {
	if a.HTTPListen == "" {
		return "0.0.0.0:80"
	}
	return a.HTTPListen
}
func (a ACMEConfig) directory() string {
	if a.DirectoryURL == "" {
		return fastcert.LetsEncryptProductionURL
	}
	return a.DirectoryURL
}
func (a ACMEConfig) localCA() bool {
	u, e := url.Parse(a.DirectoryURL)
	return allowLocalTestCA && a.DirectoryCAFile != "" && e == nil && u.Scheme == "https" && net.ParseIP(u.Hostname()).IsLoopback()
}
func validateACMESyntax(c Config, origins Origins) error {
	a := c.ACME
	if a == nil {
		return errors.New("https: tls.acme settings required")
	}
	hosts := origins.Hosts()
	if len(hosts) == 0 {
		return errors.New("https: ACME requires an explicit DNS allowlist")
	}
	for _, host := range hosts {
		if !validACMEHost(host) {
			return errors.New("https: ACME requires concrete DNS names, not wildcards or IPs")
		}
	}
	addr, e := mail.ParseAddress(a.Email)
	if e != nil || addr.Address != a.Email || !a.AcceptTerms {
		return errors.New("https: ACME requires email and explicit accept_terms")
	}
	if !filepath.IsAbs(a.StateDir) || !filepath.IsAbs(a.SealKeyFile) || (a.DirectoryCAFile != "" && !filepath.IsAbs(a.DirectoryCAFile)) {
		return errors.New("https: ACME state and key/trust files need absolute paths")
	}
	u, e := url.Parse(a.directory())
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return errors.New("https: invalid HTTPS ACME directory")
	}
	if (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()) && !a.localCA() {
		return errors.New("https: loopback ACME directory disabled")
	}
	switch a.challenge() {
	case fastcert.ChallengeHTTP01:
		addr, e := netip.ParseAddrPort(a.httpListen())
		if e != nil || addr.Port() == 0 {
			return errors.New("https: HTTP-01 listen must be an explicit IP:port")
		}
	case fastcert.ChallengeTLSALPN01:
	case fastcert.ChallengeDNS01:
		// The shared libdns provider discovers the authoritative zone for
		// each challenge if no explicit override was supplied. Syntax validation
		// remains offline, and an override must cover all configured hosts.
		if a.DNSZone != "" {
			zones, _, e := fastcert.NormalizeTargets([]string{a.DNSZone}, nil)
			if e != nil || len(zones) != 1 || zones[0] != a.DNSZone || strings.Contains(a.DNSZone, "*") {
				return errors.New("https: invalid canonical dns_zone override")
			}
			for _, host := range hosts {
				if host != a.DNSZone && !strings.HasSuffix(host, "."+a.DNSZone) {
					return errors.New("https: every ACME domain must belong to the configured DNS zone")
				}
			}
		}
		if !supportedServingDNS(a.DNSProvider) || !filepath.IsAbs(a.DNSCredentialsFile) {
			return errors.New("https: DNS-01 requires a compiled canonical provider and absolute credentials file")
		}
	default:
		return errors.New("https: unsupported ACME challenge")
	}
	if a.challenge() != fastcert.ChallengeDNS01 && (a.DNSProvider != "" || a.DNSCredentialsFile != "" || a.DNSZone != "") {
		return errors.New("https: DNS credentials are only valid with dns-01")
	}
	if a.challenge() != fastcert.ChallengeHTTP01 && a.HTTPListen != "" {
		return errors.New("https: http_listen is only valid with http-01")
	}
	return nil
}

// validACMEHost admits only canonical concrete names. The whitelist itself is
// normalized once by Origins; stored names are checked again before reuse.
func validACMEHost(host string) bool {
	names, ips, err := fastcert.NormalizeTargets([]string{host}, nil)
	return err == nil && len(names) == 1 && names[0] == host && len(ips) == 0 && strings.Contains(host, ".") && !strings.Contains(host, "*") && net.ParseIP(host) == nil
}

// validateACME verifies operator inputs without acquiring an issuer lock, creating
// state, checking DNS or contacting a CA. Cold start is a valid configuration.
func validateACME(c Config, origins Origins) error {
	inputs, e := readACMEInputs(c, origins)
	clear(inputs.key[:])
	return e
}

type acmeInputs struct {
	key                   [32]byte
	roots, directoryRoots *x509.CertPool
}

func readACMEInputs(c Config, origins Origins) (out acmeInputs, err error) {
	if err = validateACMESyntax(c, origins); err != nil {
		return out, err
	}
	a := c.ACME
	st, e := os.Lstat(a.StateDir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownsACMEState(st) {
		return out, errors.New("https: ACME state_dir must be pre-created, mode 0700 and owned by the effective service user")
	}
	if out.roots, e = loadTrustRoots(c.CAFile); e != nil {
		return out, e
	}
	if out.directoryRoots, e = loadTrustRoots(a.DirectoryCAFile); e != nil {
		return out, e
	}
	if a.challenge() == fastcert.ChallengeDNS01 {
		if _, e = a.dnsDriver(); e != nil {
			return out, e
		}
	}
	out.key, e = cryptox.ReadKey32File(a.SealKeyFile)
	if e != nil {
		return out, errors.New("https: seal_key_file must be owner-only with a non-zero 32-byte raw, hex, or base64 key")
	}
	return out, nil
}
