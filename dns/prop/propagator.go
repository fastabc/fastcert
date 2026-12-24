// Package prop implements an engine-agnostic DNS-01 TXT propagation checker
// backed by miekg/dns and fastkit/netx/ssrf.
package prop

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/netx/ssrf"
	"github.com/miekg/dns"
)

var errDNSNotPropagated = errors.New("dnsprop: DNS-01 TXT record not yet propagated")

var (
	fallbackIPv4Resolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	fallbackIPv6Resolvers = []string{"[2606:4700:4700::1111]:53", "[2001:4860:4860::8888]:53"}
)

const (
	defaultDNSQueryTimeout  = 3 * time.Second
	defaultPropagationDelay = 15 * time.Second
)

// Option configures a Propagator.
type Option func(*Propagator)

// WithAllowLoopbackResolvers allows querying loopback authoritative NS addresses (tests only).
func WithAllowLoopbackResolvers(allow bool) Option {
	return func(p *Propagator) { p.allowLocalNS = allow }
}

// WithQueryTimeout sets the per-DNS-exchange timeout.
func WithQueryTimeout(d time.Duration) Option {
	return func(p *Propagator) {
		if d > 0 {
			p.queryTimeout = d
		}
	}
}

// Propagator implements fastcert.DNSPropagator using direct authoritative NS checks
// (default) with optional recursive checks and delay-only mode.
type Propagator struct {
	allowLocalNS bool
	queryTimeout time.Duration
	exchange     dnsExchangeFunc
}

var _ fastcert.DNSPropagator = (*Propagator)(nil)

// New creates a Propagator.
func New(opts ...Option) *Propagator {
	p := &Propagator{
		queryTimeout: defaultDNSQueryTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	if p.exchange == nil {
		p.exchange = p.exchangeDNS
	}
	return p
}

// Wait blocks until target.Value is visible according to opts or timeout expires.
func (p *Propagator) Wait(ctx context.Context, target fastcert.DNSTarget, opts fastcert.DNSPropagationOptions) error {
	stack, ok := fastcert.NormalizeNetworkStack(string(opts.NetworkStack))
	if !ok {
		stack = fastcert.NetworkStackAuto
	}
	mode, ok := fastcert.NormalizeDNSPropagationMode(string(opts.PropagationMode))
	if !ok {
		mode = fastcert.DNSPropagationAuthoritativeOnly
	}
	runner := &runState{
		parent:       p,
		stack:        stack,
		mode:         mode,
		recursive:    resolveRecursiveNameservers(opts.RecursiveNameservers, stack),
		allowLocalNS: p.allowLocalNS,
		exchange:     p.exchange,
	}
	runner.apex = runner.findZoneByFQDN
	return runner.wait(ctx, target, opts.Timeout, opts.PollingInterval, opts.PropagationDelay, opts.Report, opts.Progress)
}

func (p *Propagator) exchangeDNS(ctx context.Context, request *dns.Msg, server, network string) (*dns.Msg, error) {
	c := dns.Client{Net: network, Timeout: p.queryTimeout}
	response, _, err := c.ExchangeContext(ctx, request, server)
	return response, err
}

type dnsExchangeFunc func(ctx context.Context, request *dns.Msg, server, network string) (*dns.Msg, error)

type runState struct {
	parent       *Propagator
	stack        fastcert.NetworkStack
	mode         fastcert.DNSPropagationMode
	recursive    []string
	apex         func(context.Context, string) (string, error)
	exchange     dnsExchangeFunc
	observe      func(fastcert.DNSCheck)
	allowLocalNS bool
}

func normalizeResolverEndpoint(raw, defaultPort string) (string, netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", netip.Addr{}, false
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
		return "", netip.Addr{}, false
	}
	ip = ip.Unmap()
	return net.JoinHostPort(ip.String(), port), ip, true
}

func filterAndOrderResolvers(endpoints []string, defaultPort string, stack fastcert.NetworkStack) []string {
	var v4, v6 []string
	firstIs6 := false
	seen := 0
	for _, raw := range endpoints {
		ep, ip, ok := normalizeResolverEndpoint(raw, defaultPort)
		if !ok {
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

func resolveRecursiveNameservers(custom []string, stack fastcert.NetworkStack) []string {
	if len(custom) > 0 {
		if list := filterAndOrderResolvers(custom, "53", stack); len(list) > 0 {
			return list
		}
	}
	if cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf"); err == nil && len(cfg.Servers) > 0 {
		if list := filterAndOrderResolvers(cfg.Servers, cfg.Port, stack); len(list) > 0 {
			return list
		}
	}
	switch stack {
	case fastcert.NetworkStackIPv4Only:
		return slices.Clone(fallbackIPv4Resolvers)
	case fastcert.NetworkStackIPv6Only:
		return slices.Clone(fallbackIPv6Resolvers)
	case fastcert.NetworkStackIPv4Prefer:
		return append(slices.Clone(fallbackIPv4Resolvers), fallbackIPv6Resolvers...)
	default:
		return interleaveStrings(fallbackIPv4Resolvers, fallbackIPv6Resolvers)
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

func (r *runState) query(ctx context.Context, server, name string, typ uint16, recursive bool) (*dns.Msg, fastcert.DNSAddressFamily, error) {
	msg := new(dns.Msg).SetQuestion(dns.Fqdn(name), typ)
	msg.SetEdns0(4096, false)
	msg.RecursionDesired = recursive
	udpNet, tcpNet, fam := r.networksForEndpoint(server)
	rsp, err := r.exchange(ctx, msg, server, udpNet)
	if err == nil && rsp != nil && rsp.Truncated {
		rsp, err = r.exchange(ctx, msg, server, tcpNet)
	}
	return rsp, fam, err
}

func (r *runState) findZoneByFQDN(ctx context.Context, fqdn string) (string, error) {
	name := strings.ToLower(dns.Fqdn(fqdn))
	for {
		if name == "" || name == "." {
			break
		}
		for _, resolver := range r.recursive {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			rsp, _, err := r.query(ctx, resolver, name, dns.TypeSOA, true)
			if err != nil || rsp == nil {
				continue
			}
			if rsp.Rcode == dns.RcodeSuccess {
				hasCNAME := false
				for _, rr := range rsp.Answer {
					if _, ok := rr.(*dns.CNAME); ok {
						hasCNAME = true
						break
					}
				}
				if !hasCNAME {
					for _, rr := range rsp.Answer {
						if soa, ok := rr.(*dns.SOA); ok {
							return strings.ToLower(dns.Fqdn(soa.Hdr.Name)), nil
						}
					}
					for _, rr := range rsp.Ns {
						if soa, ok := rr.(*dns.SOA); ok {
							return strings.ToLower(dns.Fqdn(soa.Hdr.Name)), nil
						}
					}
				}
			} else if rsp.Rcode == dns.RcodeNameError {
				for _, rr := range rsp.Ns {
					if soa, ok := rr.(*dns.SOA); ok {
						return strings.ToLower(dns.Fqdn(soa.Hdr.Name)), nil
					}
				}
			}
		}
		idx := strings.IndexByte(name, '.')
		if idx < 0 || idx+1 >= len(name) {
			break
		}
		name = name[idx+1:]
	}
	return "", fmt.Errorf("dnsprop: unable to locate authoritative zone for %s", fqdn)
}

func sameDNSName(left, right string) bool {
	return strings.EqualFold(dns.Fqdn(left), dns.Fqdn(right))
}

func matchingDNS01TXT(rsp *dns.Msg, effective, value string) bool {
	if rsp == nil || rsp.Rcode != dns.RcodeSuccess || rsp.Truncated {
		return false
	}
	for _, rr := range rsp.Answer {
		if txt, ok := rr.(*dns.TXT); ok && sameDNSName(txt.Hdr.Name, effective) && strings.Join(txt.Txt, "") == value {
			return true
		}
	}
	return false
}

func (r *runState) observeTXT(zone, nameserver, source string, family fastcert.DNSAddressFamily, owner, expected string, rsp *dns.Msg, err error) bool {
	status := "match"
	switch {
	case err != nil || rsp == nil || rsp.Truncated:
		status = "transport_error"
	case rsp.Rcode == dns.RcodeNameError:
		status = "negative"
	case rsp.Rcode != dns.RcodeSuccess:
		status = "transport_error"
	case source == "authoritative" && !rsp.Authoritative:
		status = "mismatch"
	case !matchingDNS01TXT(rsp, owner, expected):
		status = "negative"
		for _, rr := range rsp.Answer {
			if txt, ok := rr.(*dns.TXT); ok && sameDNSName(txt.Hdr.Name, owner) {
				status = "mismatch"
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
	return status == "match"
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
					if a, ok := rr.(*dns.A); ok && sameDNSName(a.Hdr.Name, ns) {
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
					if aaaa, ok := rr.(*dns.AAAA); ok && sameDNSName(aaaa.Hdr.Name, ns) {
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
	return filterAndOrderResolvers(raw, port, r.stack)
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
			if !r.observeTXT("", strings.Trim(host, "[]"), "recursive", fam, target.EffectiveFQDN, target.Value, rsp, err) {
				recursiveOK = false
			}
		}
	}

	zone, err := r.apex(ctx, target.EffectiveFQDN)
	if err != nil || zone == "" {
		return false, 0, 0
	}
	var servers []string
	for _, resolver := range r.recursive {
		rsp, _, err := r.query(ctx, resolver, zone, dns.TypeNS, true)
		if err != nil || rsp == nil || rsp.Rcode != dns.RcodeSuccess || rsp.Truncated {
			continue
		}
		for _, rr := range rsp.Answer {
			if ns, ok := rr.(*dns.NS); ok && sameDNSName(ns.Hdr.Name, zone) {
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
	if len(servers) == 0 {
		return false, 0, 0
	}

	matchedNS := 0
	for _, ns := range servers {
		addresses := r.resolveNSAddresses(ctx, ns)
		found := false
		for _, server := range addresses {
			if ctx.Err() != nil {
				return false, matchedNS, len(servers)
			}
			rsp, fam, err := r.query(ctx, server, target.EffectiveFQDN, dns.TypeTXT, false)
			if r.observeTXT(zone, ns, "authoritative", fam, target.EffectiveFQDN, target.Value, rsp, err) {
				found = true
				break
			}
		}
		if found {
			matchedNS++
		} else if len(addresses) == 0 && r.observe != nil {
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
				Status:        "transport_error",
				CheckedAt:     time.Now().UTC(),
			})
		}
	}
	return recursiveOK && matchedNS == len(servers), matchedNS, len(servers)
}

func (r *runState) wait(ctx context.Context, target fastcert.DNSTarget, timeout, interval, delay time.Duration, report func(fastcert.DNSCheck), progress func(int, string, []fastcert.DNSCheck)) error {
	if r.mode == fastcert.DNSPropagationDelayOnly {
		if delay <= 0 {
			delay = defaultPropagationDelay
		}
		if timeout > 0 && delay > timeout {
			return &fastcert.DiagnosticError{
				Detail: "DNS-01 propagation delay exceeds its timeout; the required wait cannot complete",
				Err:    fastcert.ErrValidation,
			}
		}
		if progress != nil {
			progress(1, fmt.Sprintf("Waiting %s before CA validation (delay-only mode)", delay.Round(time.Second)), nil)
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return ctx.Err()
		}
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	if interval <= 0 {
		interval = 2 * time.Second
	}
	var latestChecks []fastcert.DNSCheck
	r.observe = func(check fastcert.DNSCheck) {
		updated := false
		for i, prev := range latestChecks {
			if prev.Source == check.Source && prev.Nameserver == check.Nameserver {
				latestChecks[i] = check
				updated = true
				break
			}
		}
		if !updated && len(latestChecks) < 12 {
			latestChecks = append(latestChecks, check)
		}
		if report != nil {
			report(check)
		}
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	round := 0
	for {
		round++
		if ctx.Err() == nil {
			ok, matched, total := r.ready(ctx, target)
			if progress != nil {
				summary := fmt.Sprintf("Round %d: authoritative NS %d/%d matched (%s, %s)", round, matched, total, r.mode, r.stack)
				if total == 0 {
					summary = fmt.Sprintf("Round %d: awaiting zone/NS discovery (%s)", round, r.stack)
				}
				progress(round, summary, slices.Clone(latestChecks))
			}
			if ok {
				return nil
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			if err := parent.Err(); err != nil {
				return err
			}
			return &fastcert.DiagnosticError{
				Detail: fmt.Sprintf("DNS-01 TXT record not visible within timeout (mode=%s, stack=%s)", r.mode, r.stack),
				Err:    errDNSNotPropagated,
			}
		case <-timer.C:
		}
	}
}
