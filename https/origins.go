package https

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/fastabc/fastkit/tlsstore"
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

func canonicalHost(host string) (string, bool) {
	if !tlsstore.ValidServerName(host) {
		return "", false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String(), true
	}
	// WHATWG clients can interpret numeric DNS labels as IPv4 literals, even
	// in abbreviated, octal or hex notation. Accept only standard IP syntax.
	last := host[strings.LastIndex(host, ".")+1:]
	if numericLabel(last) || hexNumericLabel(last) {
		return "", false
	}
	return strings.ToLower(host), true
}
func hexNumericLabel(v string) bool {
	if !strings.HasPrefix(strings.ToLower(v), "0x") {
		return false
	}
	for i := 2; i < len(v); i++ {
		c := v[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
func numericLabel(v string) bool {
	if v == "" {
		return false
	}
	for i := range len(v) {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// parseAuthority is deliberately independent of URL parser's lenient host
// syntax and yields a single canonical spelling. Only IPv6 uses brackets.
func parseAuthority(raw string) (authority, host string, ok bool) {
	if raw == "" || len(raw) > 260 {
		return "", "", false
	}
	name, port := raw, ""
	bracketed := strings.HasPrefix(raw, "[")
	if bracketed {
		end := strings.IndexByte(raw, ']')
		if end < 0 {
			return "", "", false
		}
		name = raw[1:end]
		tail := raw[end+1:]
		if tail != "" {
			if !strings.HasPrefix(tail, ":") {
				return "", "", false
			}
			port = tail[1:]
			if port == "" {
				return "", "", false
			}
		}
		if ip, err := netip.ParseAddr(name); err != nil || !ip.Is6() || ip.Zone() != "" {
			return "", "", false
		}
	} else {
		if strings.ContainsAny(raw, "[]") {
			return "", "", false
		}
		if colon := strings.IndexByte(raw, ':'); colon >= 0 {
			name, port = raw[:colon], raw[colon+1:]
			if port == "" {
				return "", "", false
			}
		}
	}
	host, ok = canonicalHost(name)
	if !ok {
		return "", "", false
	}
	authority = host
	if bracketed {
		authority = "[" + host + "]"
	}
	// A colon outside brackets always introduces a port, never raw IPv6.
	if port != "" {
		if !numericLabel(port) {
			return "", "", false
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", "", false
		}
		if n != 443 {
			authority = net.JoinHostPort(host, strconv.FormatUint(n, 10))
		}
	}
	return authority, host, true
}
