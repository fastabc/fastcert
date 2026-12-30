package libdns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"
)

const (
	zoneDiscoveryTimeout = 8 * time.Second
	zoneQueryTimeout     = 1500 * time.Millisecond
)

// validDNSName accepts canonical, absolute ASCII DNS names. A DNS challenge
// may have underscore labels, but the root and escaped/wildcard owners are
// not valid mutable targets. IDNs must already be in their DNS A-label form.
func validDNSName(name string) bool {
	if name == "" || len(name) > 254 || !strings.HasSuffix(name, ".") {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_') {
				return false
			}
		}
	}
	return true
}

func validAutoZone(zone string) bool {
	// Public-suffix/TLD and root zone answers are never safe defaults. An
	// intentionally hosted single-label zone requires an explicit override.
	if !validDNSName(zone) || strings.Count(zone, ".") < 2 {
		return false
	}
	name := strings.TrimSuffix(zone, ".")
	suffix, icann := publicsuffix.PublicSuffix(name)
	return !icann || suffix != name
}

func containsDNSName(zone, owner string) bool {
	return owner == zone || strings.HasSuffix(owner, "."+zone)
}

func discoverSystemZone(ctx context.Context, owner string) (string, error) {
	return discoverZone(ctx, owner, systemZoneResolvers())
}

func trustedResolverEndpoints(servers []string) []string {
	var result []string
	for _, raw := range servers {
		ip, err := netip.ParseAddr(raw)
		// IPv4 link-local resolvers are used by cloud networks. Trust them only
		// when the OS configured them, always on port 53. Scoped IPv6 requires
		// an interface-aware resolver, which this default path does not model.
		ip = ip.Unmap()
		if err != nil || ip.IsUnspecified() || ip.IsMulticast() || (ip.Is6() && ip.IsLinkLocalUnicast()) || ip.Zone() != "" {
			continue
		}
		endpoint := net.JoinHostPort(ip.String(), "53")
		if !slices.Contains(result, endpoint) {
			result = append(result, endpoint)
		}
		if len(result) == 4 {
			break
		}
	}
	return result
}

// discoverZone asks only the configured recursive DNS servers, without
// guessing a registrable domain or following aliases. It walks labels only
// after an unambiguous, successful recursive response lacking SOA evidence.
func discoverZone(ctx context.Context, owner string, resolvers []string) (string, error) {
	if !validDNSName(owner) || len(resolvers) == 0 {
		return "", errors.New("no suitable DNS zone resolver")
	}
	ctx, cancel := context.WithTimeout(ctx, zoneDiscoveryTimeout)
	defer cancel()
	for name := owner; name != ""; {
		var response *dns.Msg
		for _, resolver := range resolvers {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			r, err := queryZoneSOA(ctx, resolver, name)
			// Retry the same owner on another configured resolver only when the
			// server cannot answer. Never walk up or ignore conflicting evidence.
			if err != nil || r == nil || r.Rcode == dns.RcodeServerFailure || r.Rcode == dns.RcodeRefused {
				continue
			}
			response = r
			break
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if response == nil {
			return "", errors.New("DNS zone lookup failed")
		}
		zone, err := responseZone(response, name)
		if err != nil || zone != "" {
			return zone, err
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return "", errors.New("authoritative DNS zone not found")
}

func queryZoneSOA(ctx context.Context, resolver, name string) (*dns.Msg, error) {
	request := new(dns.Msg)
	request.SetQuestion(name, dns.TypeSOA)
	client := &dns.Client{Net: "udp", Timeout: zoneQueryTimeout}
	ctx, cancel := context.WithTimeout(ctx, 2*zoneQueryTimeout)
	defer cancel()
	rsp, err := exchangeZoneSOA(ctx, client, request, resolver)
	if err != nil {
		return nil, err
	}
	if rsp != nil && rsp.Truncated {
		client.Net = "tcp"
		rsp, err = exchangeZoneSOA(ctx, client, request, resolver)
	}
	return rsp, err
}

func exchangeZoneSOA(ctx context.Context, client *dns.Client, request *dns.Msg, resolver string) (*dns.Msg, error) {
	conn, err := client.DialContext(ctx, resolver)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	response, _, err := client.ExchangeWithConnContext(ctx, request, conn)
	return response, err
}

// responseZone trusts a boundary only if the recursive reply carries an
// exact SOA answer or a negative-answer SOA enclosing the queried name. A
// transport/referral/alias error cannot safely justify climbing to its parent.
func responseZone(rsp *dns.Msg, name string) (string, error) {
	fail := func() (string, error) { return "", errors.New("inconclusive DNS SOA response") }
	if rsp == nil || !rsp.Response || rsp.Opcode != dns.OpcodeQuery || rsp.Truncated || len(rsp.Question) != 1 ||
		(!rsp.RecursionAvailable && !rsp.Authoritative) {
		return fail()
	}
	q := rsp.Question[0]
	if !strings.EqualFold(q.Name, name) || q.Qtype != dns.TypeSOA || q.Qclass != dns.ClassINET ||
		(rsp.Rcode != dns.RcodeSuccess && rsp.Rcode != dns.RcodeNameError) {
		return fail()
	}
	var zone string
	for _, rr := range rsp.Answer {
		soa, ok := rr.(*dns.SOA)
		if !ok || rsp.Rcode != dns.RcodeSuccess || soa.Hdr.Class != dns.ClassINET ||
			!strings.EqualFold(soa.Hdr.Name, name) {
			return fail()
		}
		zone = name
	}
	var nsOwners []string
	for _, rr := range rsp.Ns {
		switch rec := rr.(type) {
		case *dns.SOA:
			candidate := normalizeZone(rec.Hdr.Name)
			if rec.Hdr.Class != dns.ClassINET || !validDNSName(candidate) || !containsDNSName(candidate, name) ||
				(zone != "" && zone != candidate) {
				return fail()
			}
			zone = candidate
		case *dns.NS:
			owner := normalizeZone(rec.Hdr.Name)
			if rec.Hdr.Class != dns.ClassINET || !validDNSName(owner) || !containsDNSName(owner, name) {
				return fail()
			}
			nsOwners = append(nsOwners, owner)
		}
	}
	if zone != "" {
		// A type-1 negative response can carry NS records for its SOA
		// apex. A different NS owner is not corroboration: in particular,
		// it may identify a closer delegation than the purported zone.
		if !validAutoZone(zone) || slices.ContainsFunc(nsOwners, func(ns string) bool { return ns != zone }) {
			return fail()
		}
		return zone, nil
	}
	if len(nsOwners) != 0 || rsp.Rcode != dns.RcodeSuccess {
		return fail()
	}
	return "", nil
}
