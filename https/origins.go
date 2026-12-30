package https

import (
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/fastabc/fastkit/netx"
)

// Origins is an immutable, canonical whitelist of HTTPS origins and their
// unique TLS server names. Its zero value contains no allowed origins. Use
// NewOrigins once at the configuration boundary, and share the result.
type Origins struct {
	values, hosts  []string
	authorityHosts map[string]string
	hostSet        map[string]struct{}
}

// MaxOrigins bounds explicit whitelists, including distinct ports on a host.
const MaxOrigins = 64

// NewOrigins canonicalizes 1–MaxOrigins exact HTTPS origins, refusing duplicates after
// normalization. No paths (including "/"), query, fragment, userinfo, wildcard,
// escaped hosts, ambiguous numeric hostnames or non-HTTPS schemes are accepted.
func NewOrigins(values []string) (Origins, error) {
	if len(values) == 0 || len(values) > MaxOrigins {
		return Origins{}, errors.New("https: configure 1–64 HTTPS origins")
	}
	o := Origins{authorityHosts: make(map[string]string, len(values)), hostSet: map[string]struct{}{}}
	for _, v := range values {
		authority, host, ok := parseOrigin(v)
		if !ok {
			return Origins{}, errors.New("https: expected an exact HTTPS origin")
		}
		if _, duplicate := o.authorityHosts[authority]; duplicate {
			return Origins{}, errors.New("https: duplicate HTTPS origin after normalization")
		}
		o.authorityHosts[authority] = host
		o.values = append(o.values, "https://"+authority)
		if _, exists := o.hostSet[host]; !exists {
			o.hostSet[host] = struct{}{}
			o.hosts = append(o.hosts, host)
		}
	}
	return o, nil
}

// Values returns a copy of the canonical origins in configured order.
func (o Origins) Values() []string { return slices.Clone(o.values) }

// Hosts returns a copy of unique canonical, unbracketed TLS hostnames.
func (o Origins) Hosts() []string { return slices.Clone(o.hosts) }

// MatchAuthority checks the actual HTTP Host (or HTTP/2 :authority), without
// using any forwarded headers. Port 443 and an omitted port are equivalent.
// Returns the exact canonical HTTPS origin and its unbracketed TLS hostname.
func (o Origins) MatchAuthority(raw string) (origin, host string, ok bool) {
	authority, _, valid := parseAuthority(raw)
	if !valid {
		return "", "", false
	}
	host, ok = o.authorityHosts[authority]
	if !ok {
		return "", "", false
	}
	return "https://" + authority, host, true
}

// MatchOrigin checks a browser Origin or other exact HTTPS origin.
func (o Origins) MatchOrigin(raw string) (string, bool) {
	authority, _, ok := parseOrigin(raw)
	if !ok {
		return "", false
	}
	if _, known := o.authorityHosts[authority]; !known {
		return "", false
	}
	return "https://" + authority, true
}

// AllowsHost reports whether the exact DNS/IP TLS name is listed. This check
// intentionally ignores HTTPS port; certificate policies apply to each host.
func (o Origins) AllowsHost(raw string) bool {
	host, ok := canonicalHost(raw)
	if !ok {
		return false
	}
	_, allowed := o.hostSet[host]
	return allowed
}

func (o Origins) hostForSNI(raw string) (string, bool) {
	if raw == "" && len(o.hosts) == 1 {
		if _, err := netip.ParseAddr(o.hosts[0]); err == nil {
			return o.hosts[0], true
		}
	}
	host, ok := canonicalHost(raw)
	if !ok {
		return "", false
	}
	_, ok = o.hostSet[host]
	return host, ok
}

func parseOrigin(v string) (authority, host string, ok bool) {
	if !strings.HasPrefix(v, "https://") {
		return "", "", false
	}
	return parseAuthority(strings.TrimPrefix(v, "https://"))
}

// SNI names are unbracketed hostnames, never HTTP authorities with a port.
func canonicalHost(raw string) (string, bool) {
	if strings.HasPrefix(raw, "[") {
		return "", false
	}
	a, err := netx.ParseAuthority(raw, netx.AuthorityOptions{AllowBareIPv6: true})
	if err != nil || a.ExplicitPort {
		return "", false
	}
	return a.Host, true
}

func parseAuthority(raw string) (authority, host string, ok bool) {
	a, err := netx.ParseAuthority(raw, netx.AuthorityOptions{DefaultPort: 443, AllowLeadingZeroPort: true})
	return a.Canonical, a.Host, err == nil
}
