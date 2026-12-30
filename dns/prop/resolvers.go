package prop

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/netx/ssrf"
	"github.com/miekg/dns"
)

var (
	fallbackIPv4Resolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	fallbackIPv6Resolvers = []string{"[2606:4700:4700::1111]:53", "[2001:4860:4860::8888]:53"}
)

func normalizeResolverEndpoint(raw, defaultPort string) (string, netip.Addr, string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", netip.Addr{}, "", false
	}
	if defaultPort == "" {
		defaultPort = "53"
	}
	host, port := s, defaultPort
	if h, prt, err := net.SplitHostPort(s); err == nil {
		host, port = h, prt
	}
	host = strings.Trim(host, "[]")
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.IsUnspecified() || ip.Zone() != "" {
		return "", netip.Addr{}, "", false
	}
	ip = ip.Unmap()
	return net.JoinHostPort(ip.String(), port), ip, port, true
}

func allowedCustomResolver(ip netip.Addr, port string, allowLocal bool) bool {
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.Zone() != "" {
		return false
	}
	if !allowLocal {
		if ip.IsLoopback() || port != "53" {
			return false
		}
	}
	return true
}

func filterAndOrderResolvers(endpoints []string, defaultPort string, stack fastcert.NetworkStack, check func(netip.Addr, string) bool) []string {
	var v4, v6 []string
	firstIs6 := false
	seen := 0
	for _, raw := range endpoints {
		ep, ip, port, ok := normalizeResolverEndpoint(raw, defaultPort)
		if !ok {
			continue
		}
		if check != nil && !check(ip, port) {
			continue
		}
		if seen == 0 && ip.Is6() {
			firstIs6 = true
		}
		seen++
		if ip.Is4() {
			if !slices.Contains(v4, ep) {
				v4 = append(v4, ep)
			}
		} else if ip.Is6() {
			if !slices.Contains(v6, ep) {
				v6 = append(v6, ep)
			}
		}
	}
	switch stack {
	case fastcert.NetworkStackIPv4Only:
		return v4
	case fastcert.NetworkStackIPv6Only:
		return v6
	case fastcert.NetworkStackIPv4Prefer:
		return append(v4, v6...)
	default:
		if firstIs6 {
			return interleaveStrings(v6, v4)
		}
		return interleaveStrings(v4, v6)
	}
}

func interleaveStrings(primary, secondary []string) []string {
	out := make([]string, 0, len(primary)+len(secondary))
	for i := 0; i < len(primary) || i < len(secondary); i++ {
		if i < len(primary) {
			out = append(out, primary[i])
		}
		if i < len(secondary) {
			out = append(out, secondary[i])
		}
	}
	return out
}

func resolveRecursiveNameservers(custom []string, stack fastcert.NetworkStack, allowLocal bool) ([]string, error) {
	if len(custom) > 0 {
		list := filterAndOrderResolvers(custom, "53", stack, func(ip netip.Addr, port string) bool {
			return allowedCustomResolver(ip, port, allowLocal)
		})
		if len(list) == 0 {
			return nil, &fastcert.DiagnosticError{
				Detail: "custom recursive nameservers are invalid or blocked by resolver policy",
				Err:    fastcert.ErrValidation,
			}
		}
		return list, nil
	}
	if cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil && len(cfg.Servers) > 0 {
		if list := filterAndOrderResolvers(cfg.Servers, cfg.Port, stack, nil); len(list) > 0 {
			return list, nil
		}
	}
	switch stack {
	case fastcert.NetworkStackIPv4Only:
		return slices.Clone(fallbackIPv4Resolvers), nil
	case fastcert.NetworkStackIPv6Only:
		return slices.Clone(fallbackIPv6Resolvers), nil
	case fastcert.NetworkStackIPv4Prefer:
		return append(slices.Clone(fallbackIPv4Resolvers), fallbackIPv6Resolvers...), nil
	default:
		return interleaveStrings(fallbackIPv4Resolvers, fallbackIPv6Resolvers), nil
	}
}

func addressFamilyForEndpoint(endpoint string) fastcert.DNSAddressFamily {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		host = endpoint
	}
	host = strings.Trim(host, "[]")
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Unmap().Is4() {
			return fastcert.DNSFamilyIPv4
		}
		if ip.Unmap().Is6() {
			return fastcert.DNSFamilyIPv6
		}
	}
	return fastcert.DNSFamilySystem
}

func (r *runState) networksForEndpoint(endpoint string) (udpNet, tcpNet string, family fastcert.DNSAddressFamily) {
	family = addressFamilyForEndpoint(endpoint)
	switch {
	case family == fastcert.DNSFamilyIPv4 || r.stack == fastcert.NetworkStackIPv4Only:
		return "udp4", "tcp4", fastcert.DNSFamilyIPv4
	case family == fastcert.DNSFamilyIPv6 || r.stack == fastcert.NetworkStackIPv6Only:
		return "udp6", "tcp6", fastcert.DNSFamilyIPv6
	default:
		return "udp", "tcp", fastcert.DNSFamilySystem
	}
}

var errDNSReplyMismatch = errors.New("dnsprop: response does not match question")

// DNS answers are meaningful only in the context of the matching question.
// miekg/dns correlates transport IDs; also check the DNS envelope before
// using any SOA, NS, address or TXT records as propagation evidence.
func matchesQuestion(rsp, req *dns.Msg) bool {
	if rsp == nil || !rsp.Response || rsp.Id != req.Id || rsp.Opcode != req.Opcode || len(rsp.Question) != 1 {
		return false
	}
	got, want := rsp.Question[0], req.Question[0]
	return got.Qclass == want.Qclass && got.Qtype == want.Qtype && sameDNSName(got.Name, want.Name)
}

func (r *runState) query(ctx context.Context, server, name string, typ uint16, recursive bool) (*dns.Msg, fastcert.DNSAddressFamily, error) {
	msg := new(dns.Msg).SetQuestion(dns.Fqdn(name), typ)
	msg.SetEdns0(4096, false)
	msg.RecursionDesired = recursive
	udpNet, tcpNet, fam := r.networksForEndpoint(server)
	if err := ctx.Err(); err != nil {
		return nil, fam, err
	}
	rsp, err := r.exchange(ctx, msg, server, udpNet)
	if err == nil && rsp != nil && rsp.Truncated && ctx.Err() == nil {
		rsp, err = r.exchange(ctx, msg, server, tcpNet)
	}
	if ctx.Err() != nil {
		return nil, fam, ctx.Err()
	}
	if err == nil && !matchesQuestion(rsp, msg) {
		return nil, fam, errDNSReplyMismatch
	}
	return rsp, fam, err
}

func (r *runState) resolverPort() string {
	if r.allowLocalNS && len(r.recursive) > 0 {
		if _, port, err := net.SplitHostPort(r.recursive[0]); err == nil && port != "" {
			return port
		}
	}
	return "53"
}

func (r *runState) resolveNSAddresses(ctx context.Context, ns string) []string {
	var raw []string
	wantV4 := r.stack != fastcert.NetworkStackIPv6Only
	wantV6 := r.stack != fastcert.NetworkStackIPv4Only
	policy := ssrf.Policy{AllowLoopback: r.allowLocalNS}
	port := r.resolverPort()

	for _, resolver := range r.recursive {
		if ctx.Err() != nil {
			break
		}
		if wantV4 {
			if rsp, _, err := r.query(ctx, resolver, ns, dns.TypeA, true); err == nil && rsp != nil && rsp.Rcode == dns.RcodeSuccess && !rsp.Truncated {
				for _, rr := range rsp.Answer {
					if a, ok := rr.(*dns.A); ok && a.Hdr.Class == dns.ClassINET && sameDNSName(a.Hdr.Name, ns) {
						if ip, ok := netip.AddrFromSlice(a.A.To4()); ok && ssrf.ValidateAddr(ip, policy, r.allowLocalNS) == nil {
							raw = append(raw, net.JoinHostPort(ip.String(), port))
						}
					}
				}
			}
		}
		if wantV6 {
			if rsp, _, err := r.query(ctx, resolver, ns, dns.TypeAAAA, true); err == nil && rsp != nil && rsp.Rcode == dns.RcodeSuccess && !rsp.Truncated {
				for _, rr := range rsp.Answer {
					if aaaa, ok := rr.(*dns.AAAA); ok && aaaa.Hdr.Class == dns.ClassINET && sameDNSName(aaaa.Hdr.Name, ns) {
						if ip, ok := netip.AddrFromSlice(aaaa.AAAA); ok && ip.Is6() && ssrf.ValidateAddr(ip, policy, r.allowLocalNS) == nil {
							raw = append(raw, net.JoinHostPort(ip.String(), port))
						}
					}
				}
			}
		}
		if len(raw) > 0 {
			break
		}
	}
	return filterAndOrderResolvers(raw, port, r.stack, nil)
}
