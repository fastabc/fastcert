package prop

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/miekg/dns"
)

func (r *runState) findZoneByFQDN(ctx context.Context, fqdn string) (string, error) {
	name := strings.ToLower(dns.Fqdn(fqdn))
	for name != "" && name != "." {
		walk := false
		for _, resolver := range r.recursive {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			rsp, _, err := r.query(ctx, resolver, name, dns.TypeSOA, true)
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if errors.Is(err, errDNSReplyMismatch) {
				return "", err
			}
			if err != nil || rsp == nil || rsp.Rcode == dns.RcodeServerFailure || rsp.Rcode == dns.RcodeRefused {
				continue
			}
			zone, ok := propagationSOA(rsp, name)
			if !ok {
				return "", fmt.Errorf("dnsprop: inconclusive authoritative zone for %s", name)
			}
			if zone != "" {
				return zone, nil
			}
			walk = true
			break
		}
		// Only confirmed NOERROR/NODATA permits walking to the parent.
		if !walk {
			break
		}
		_, name, _ = strings.Cut(name, ".")
	}
	return "", fmt.Errorf("dnsprop: unable to locate authoritative zone for %s", fqdn)
}

// propagationSOA accepts an exact positive answer or a negative answer carrying
// its enclosing authority. Alias/referral and contradictory replies are not zone evidence.
func propagationSOA(msg *dns.Msg, name string) (string, bool) {
	if msg.Truncated || (!msg.RecursionAvailable && !msg.Authoritative) ||
		(msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError) {
		return "", false
	}
	var zone string
	for _, rr := range msg.Answer {
		soa, ok := rr.(*dns.SOA)
		if !ok || soa.Hdr.Class != dns.ClassINET || msg.Rcode != dns.RcodeSuccess || !sameDNSName(soa.Hdr.Name, name) {
			return "", false
		}
		zone = name
	}
	var nsOwner string
	for _, rr := range msg.Ns {
		switch rec := rr.(type) {
		case *dns.SOA:
			owner := strings.ToLower(dns.Fqdn(rec.Hdr.Name))
			if owner == "." || rec.Hdr.Class != dns.ClassINET || !dns.IsSubDomain(owner, name) || (zone != "" && zone != owner) {
				return "", false
			}
			zone = owner
		case *dns.NS:
			owner := strings.ToLower(dns.Fqdn(rec.Hdr.Name))
			if rec.Hdr.Class != dns.ClassINET || (nsOwner != "" && nsOwner != owner) {
				return "", false
			}
			nsOwner = owner
		}
	}
	return zone, (nsOwner == "" || nsOwner == zone) && (zone != "" || msg.Rcode == dns.RcodeSuccess)
}

func sameDNSName(left, right string) bool {
	return strings.EqualFold(dns.Fqdn(left), dns.Fqdn(right))
}

func matchingDNS01TXT(rsp *dns.Msg, effective, value string) bool {
	if rsp == nil || rsp.Rcode != dns.RcodeSuccess || rsp.Truncated {
		return false
	}
	for _, rr := range rsp.Answer {
		if txt, ok := rr.(*dns.TXT); ok && txt.Hdr.Class == dns.ClassINET && sameDNSName(txt.Hdr.Name, effective) && strings.Join(txt.Txt, "") == value {
			return true
		}
	}
	return false
}

func (r *runState) observeTXT(zone, nameserver, source string, family fastcert.DNSAddressFamily, owner, expected string, rsp *dns.Msg, err error) (matched, transportErr bool) {
	status := fastcert.DNSCheckStatusMatch
	switch {
	case err != nil || rsp == nil || rsp.Truncated:
		status = fastcert.DNSCheckStatusTransportError
	case rsp.Rcode == dns.RcodeNameError:
		status = fastcert.DNSCheckStatusNegative
	case rsp.Rcode != dns.RcodeSuccess:
		status = fastcert.DNSCheckStatusTransportError
	case source == "authoritative" && !rsp.Authoritative:
		status = fastcert.DNSCheckStatusMismatch
	case !matchingDNS01TXT(rsp, owner, expected):
		status = fastcert.DNSCheckStatusNegative
		for _, rr := range rsp.Answer {
			if txt, ok := rr.(*dns.TXT); ok && sameDNSName(txt.Hdr.Name, owner) {
				status = fastcert.DNSCheckStatusMismatch
				break
			}
		}
	}
	if r.observe != nil {
		r.observe(fastcert.DNSCheck{
			Zone:          strings.TrimSuffix(zone, "."),
			Nameserver:    strings.TrimSuffix(nameserver, "."),
			Status:        status,
			Source:        source,
			AddressFamily: family,
			CheckedAt:     time.Now().UTC(),
		})
	}
	return status == fastcert.DNSCheckStatusMatch, status == fastcert.DNSCheckStatusTransportError
}

func (r *runState) discoverAuthoritative(ctx context.Context, target fastcert.DNSTarget) (string, []string) {
	if r.cachedZone != "" && len(r.cachedServers) > 0 {
		return r.cachedZone, r.cachedServers
	}
	var zone string
	if z := strings.TrimSpace(target.Zone); z != "" {
		zFQDN := strings.ToLower(dns.Fqdn(z))
		effFQDN := strings.ToLower(dns.Fqdn(target.EffectiveFQDN))
		if effFQDN == zFQDN || strings.HasSuffix(effFQDN, "."+zFQDN) {
			zone = zFQDN
		}
	}
	if zone == "" {
		var err error
		zone, err = r.findZoneByFQDN(ctx, target.EffectiveFQDN)
		if err != nil || zone == "" {
			return "", nil
		}
	}
	var servers []string
	for _, resolver := range r.recursive {
		rsp, _, err := r.query(ctx, resolver, zone, dns.TypeNS, true)
		if err != nil || rsp == nil || rsp.Rcode != dns.RcodeSuccess || rsp.Truncated {
			continue
		}
		for _, rr := range rsp.Answer {
			if ns, ok := rr.(*dns.NS); ok && ns.Hdr.Class == dns.ClassINET && sameDNSName(ns.Hdr.Name, zone) {
				name := strings.ToLower(dns.Fqdn(ns.Ns))
				if !slices.Contains(servers, name) {
					servers = append(servers, name)
				}
			}
		}
		if len(servers) > 0 {
			break
		}
	}
	if len(servers) > 0 {
		r.cachedZone = zone
		r.cachedServers = servers
		r.cachedNSAddrs = make(map[string][]string, len(servers))
	}
	return zone, servers
}

func (r *runState) clearDiscoveryCache() {
	r.cachedZone = ""
	r.cachedServers = nil
	r.cachedNSAddrs = nil
}

func (r *runState) ready(ctx context.Context, target fastcert.DNSTarget) (bool, int, int) {
	if len(r.recursive) == 0 || target.FQDN == "" || target.EffectiveFQDN == "" || target.Value == "" {
		return false, 0, 0
	}
	recursiveOK := true
	if r.mode == fastcert.DNSPropagationAuthoritativeAndRecursive {
		for _, resolver := range r.recursive {
			rsp, fam, err := r.query(ctx, resolver, target.FQDN, dns.TypeTXT, true)
			host, _, _ := net.SplitHostPort(resolver)
			matched, _ := r.observeTXT("", strings.Trim(host, "[]"), "recursive", fam, target.EffectiveFQDN, target.Value, rsp, err)
			if !matched {
				recursiveOK = false
			}
		}
	}

	zone, servers := r.discoverAuthoritative(ctx, target)
	if zone == "" || len(servers) == 0 {
		return false, 0, 0
	}

	matchedNS := 0
	transportFailures := 0
	for _, ns := range servers {
		addresses := r.cachedNSAddrs[ns]
		if len(addresses) == 0 {
			addresses = r.resolveNSAddresses(ctx, ns)
			if len(addresses) > 0 && r.cachedNSAddrs != nil {
				r.cachedNSAddrs[ns] = addresses
			}
		}
		found := false
		allTransportErr := len(addresses) > 0
		for _, server := range addresses {
			if ctx.Err() != nil {
				return false, matchedNS, len(servers)
			}
			rsp, fam, err := r.query(ctx, server, target.EffectiveFQDN, dns.TypeTXT, false)
			matched, tErr := r.observeTXT(zone, ns, "authoritative", fam, target.EffectiveFQDN, target.Value, rsp, err)
			if !tErr {
				allTransportErr = false
			}
			if matched {
				found = true
				break
			}
		}
		if found {
			matchedNS++
		} else if len(addresses) == 0 {
			transportFailures++
			if r.observe != nil {
				fam := fastcert.DNSFamilySystem
				if r.stack == fastcert.NetworkStackIPv4Only {
					fam = fastcert.DNSFamilyIPv4
				} else if r.stack == fastcert.NetworkStackIPv6Only {
					fam = fastcert.DNSFamilyIPv6
				}
				r.observe(fastcert.DNSCheck{
					Zone:          strings.TrimSuffix(zone, "."),
					Nameserver:    strings.TrimSuffix(ns, "."),
					Source:        "authoritative",
					AddressFamily: fam,
					Status:        fastcert.DNSCheckStatusTransportError,
					CheckedAt:     time.Now().UTC(),
				})
			}
		} else if allTransportErr {
			transportFailures++
		}
	}
	// Refresh discovery when any authoritative nameserver is entirely
	// unreachable. A surviving sibling must not pin stale NS addresses.
	if transportFailures > 0 {
		r.clearDiscoveryCache()
	}
	return recursiveOK && matchedNS == len(servers), matchedNS, len(servers)
}
