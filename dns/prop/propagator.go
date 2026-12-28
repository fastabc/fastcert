// Package prop implements an engine-agnostic DNS-01 TXT propagation checker
// backed by miekg/dns and fastkit/netx/ssrf.
package prop

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/miekg/dns"
)

var errDNSNotPropagated = errors.New("dnsprop: DNS-01 TXT record not yet propagated")

const (
	defaultDNSQueryTimeout  = 3 * time.Second
	defaultPropagationDelay = 15 * time.Second
)

// Option configures a Propagator.
type Option func(*Propagator)

// WithAllowLoopbackResolvers allows querying loopback and non-53 resolvers (tests only).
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
		return fmt.Errorf("%w: invalid DNS propagation network stack", fastcert.ErrValidation)
	}
	mode, ok := fastcert.NormalizeDNSPropagationMode(string(opts.PropagationMode))
	if !ok {
		return fmt.Errorf("%w: invalid DNS propagation mode", fastcert.ErrValidation)
	}
	if mode == fastcert.DNSPropagationDelayOnly {
		return waitPropagationDelay(ctx, opts.Timeout, opts.PropagationDelay, opts.Progress)
	}
	recursive, err := resolveRecursiveNameservers(opts.RecursiveNameservers, stack, p.allowLocalNS)
	if err != nil {
		return err
	}
	runner := &runState{
		parent:       p,
		stack:        stack,
		mode:         mode,
		recursive:    recursive,
		allowLocalNS: p.allowLocalNS,
		exchange:     p.exchange,
	}
	runner.apex = runner.findZoneByFQDN
	return runner.wait(ctx, target, opts.Timeout, opts.PollingInterval, opts.Report, opts.Progress)
}

func (p *Propagator) exchangeDNS(ctx context.Context, request *dns.Msg, server, network string) (*dns.Msg, error) {
	c := dns.Client{Net: network, Timeout: p.queryTimeout}
	conn, err := c.DialContext(ctx, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// miekg/dns observes context deadlines, but an explicit cancellation
	// cannot otherwise interrupt an already-blocked socket read.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	response, _, err := c.ExchangeWithConnContext(ctx, request, conn)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return response, err
}

type dnsExchangeFunc func(ctx context.Context, request *dns.Msg, server, network string) (*dns.Msg, error)

type runState struct {
	parent        *Propagator
	stack         fastcert.NetworkStack
	mode          fastcert.DNSPropagationMode
	recursive     []string
	apex          func(context.Context, string) (string, error)
	exchange      dnsExchangeFunc
	observe       func(fastcert.DNSCheck)
	allowLocalNS  bool
	cachedZone    string
	cachedServers []string
	cachedNSAddrs map[string][]string
}

func waitPropagationDelay(ctx context.Context, timeout, delay time.Duration, progress func(int, string, []fastcert.DNSCheck)) error {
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

func (r *runState) wait(ctx context.Context, target fastcert.DNSTarget, timeout, interval time.Duration, report func(fastcert.DNSCheck), progress func(int, string, []fastcert.DNSCheck)) error {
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
			if progress != nil && ctx.Err() == nil {
				summary := fmt.Sprintf("Round %d: authoritative NS %d/%d matched (%s, %s)", round, matched, total, r.mode, r.stack)
				if total == 0 {
					summary = fmt.Sprintf("Round %d: awaiting zone/NS discovery (%s)", round, r.stack)
				}
				progress(round, summary, slices.Clone(latestChecks))
			}
			if ok && ctx.Err() == nil {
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
