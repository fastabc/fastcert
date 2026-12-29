// Package libdns adapts libdns RecordAppender/RecordDeleter providers to
// fastcert.DNSProvider. Heavy cloud SDK providers (azure, googleclouddns,
// linode, netlify, oraclecloud, route53) live in separate nested submodules so
// lightweight builds stay small.
package libdns

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/libdns/libdns"
)

// Provider implements fastcert.DNSProvider atop a stateless libdns driver.
type Provider struct {
	appender     libdns.RecordAppender
	deleter      libdns.RecordDeleter
	zone         string
	zoneResolver func(context.Context, string) (string, error)
	zoneLister   libdns.ZoneLister
	explicitZone bool
	exactCleanup bool
	minTTL       time.Duration
}

var _ fastcert.DNSProvider = (*Provider)(nil)
var _ fastcert.DNSCleanupProvider = (*Provider)(nil)

// Option configures a Provider adapter.
type Option func(*Provider)

// WithZone sets a default DNS zone when target.Zone is empty.
func WithZone(zone string) Option {
	return func(p *Provider) {
		p.zone = normalizeZone(zone)
	}
}

// DefaultZone reports the host-configured DNS zone, without a trailing dot.
// It does not consult the resolver or driver; an empty string means none was set.
func (p *Provider) DefaultZone() string {
	if p.zone == "." { // An invalid explicit root is not an absent default.
		return p.zone
	}
	return strings.TrimSuffix(p.zone, ".")
}

// WithZoneResolver overrides SOA discovery for a host's trusted resolver or
// split DNS environment. The argument is the canonical effective owner FQDN.
// The host must return a verified authoritative zone, not a guessed suffix.
func WithZoneResolver(resolve func(context.Context, string) (string, error)) Option {
	return func(p *Provider) {
		if resolve != nil {
			p.zoneResolver = resolve
		}
	}
}

// WithExplicitZone disables automatic zone discovery for drivers whose
// credential-specific vendor routing cannot be inferred from DNS SOA records.
func WithExplicitZone() Option { return func(p *Provider) { p.explicitZone = true } }

// WithExactCleanup opts a verified driver into restart recovery. Use only
// when its deletion is exact and idempotent and errors are reliably reported.
func WithExactCleanup() Option { return func(p *Provider) { p.exactCleanup = true } }

// WithMinTTL enforces a minimum TXT record TTL in seconds for DNS providers
// whose basic plans reject shorter values (for example DNSPod's 600s floor).
func WithMinTTL(d time.Duration) Option {
	return func(p *Provider) {
		if d > 0 {
			p.minTTL = d
		}
	}
}

// ExactCleanup reports an explicit host guarantee, not a guess about SDK state.
func (p *Provider) ExactCleanup() bool { return p.exactCleanup }

// PrepareTarget resolves and pins the exact zone before the durable write
// checkpoint. Explicit target.Zone overrides WithZone; discovery is used only
// when neither is supplied. Explicit zones never trigger network operations.
func (p *Provider) PrepareTarget(ctx context.Context, target fastcert.DNSTarget) (fastcert.DNSTarget, error) {
	if err := ctx.Err(); err != nil {
		return fastcert.DNSTarget{}, err
	}
	if strings.TrimSpace(target.Zone) == "" {
		target.Zone = p.zone
	}
	if strings.TrimSpace(target.Zone) == "" {
		if p.explicitZone {
			return fastcert.DNSTarget{}, zoneError("explicit DNS zone is required for this provider")
		}
		owner, err := effectiveOwner(target)
		if err != nil {
			return fastcert.DNSTarget{}, err
		}
		discoveryCtx, cancel := context.WithTimeout(ctx, zoneDiscoveryTimeout)
		defer cancel()
		resolved, err := p.zoneResolver(discoveryCtx, owner)
		if timeout := zoneContextError(ctx, discoveryCtx); timeout != nil {
			return fastcert.DNSTarget{}, timeout
		}
		if err != nil {
			return fastcert.DNSTarget{}, zoneError("unable to discover authoritative DNS zone; configure DNS zone explicitly")
		}
		if !validAutoZone(normalizeZone(resolved)) {
			return fastcert.DNSTarget{}, zoneError("unable to discover authoritative DNS zone; configure DNS zone explicitly")
		}
		target.Zone = resolved
		zone, _, err := splitZoneAndName(target)
		if err != nil {
			return fastcert.DNSTarget{}, err
		}
		err = p.confirmZone(discoveryCtx, zone)
		if timeout := zoneContextError(ctx, discoveryCtx); timeout != nil {
			return fastcert.DNSTarget{}, timeout
		}
		if err != nil {
			return fastcert.DNSTarget{}, err
		}
	}
	zone, _, err := splitZoneAndName(target)
	if err != nil {
		return fastcert.DNSTarget{}, err
	}
	target.Zone = strings.TrimSuffix(zone, ".")
	if p.minTTL > 0 {
		if minSec := int(p.minTTL / time.Second); target.TTL < minSec {
			target.TTL = minSec
		}
	}
	return target, nil
}

func zoneContextError(parent, discovery context.Context) error {
	if err := parent.Err(); err != nil {
		return err
	}
	if discovery.Err() != nil {
		return zoneError("DNS zone discovery timed out; configure DNS zone explicitly")
	}
	return nil
}

// confirmZone checks available zones when the driver offers that read-only
// capability. Listing never implies that writes are authorized.
func (p *Provider) confirmZone(ctx context.Context, zone string) error {
	if p.zoneLister == nil {
		return nil
	}
	zones, err := p.zoneLister.ListZones(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return zoneError("unable to confirm DNS zone with provider; configure DNS zone explicitly")
	}
	for _, candidate := range zones {
		if normalizeZone(candidate.Name) == zone {
			return nil
		}
	}
	return zoneError("discovered DNS zone is not listed by provider; configure DNS zone explicitly")
}

// NewProvider wraps any value implementing both libdns.RecordAppender and libdns.RecordDeleter.
func NewProvider(drv any, opts ...Option) (*Provider, error) {
	if nilDriver(drv) {
		return nil, errors.New("libdns: provider driver is nil")
	}
	app, ok1 := drv.(libdns.RecordAppender)
	del, ok2 := drv.(libdns.RecordDeleter)
	if !ok1 || !ok2 {
		return nil, errors.New("libdns: driver must implement libdns.RecordAppender and libdns.RecordDeleter")
	}
	p := &Provider{appender: app, deleter: del, zoneResolver: discoverSystemZone}
	p.zoneLister, _ = drv.(libdns.ZoneLister)
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	return p, nil
}

func nilDriver(drv any) bool {
	if drv == nil {
		return true
	}
	v := reflect.ValueOf(drv)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// Present appends a TXT record without overwriting sibling TXT records sharing
// the same owner name. Call PrepareTarget first when neither target.Zone
// nor a fixed WithZone default is available.
func (p *Provider) Present(ctx context.Context, target fastcert.DNSTarget) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(target.Zone) == "" {
		target.Zone = p.zone
	}
	zone, relName, err := splitZoneAndName(target)
	if err != nil {
		return err
	}
	ttl := time.Duration(target.TTL) * time.Second
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	if p.minTTL > 0 && ttl < p.minTTL {
		ttl = p.minTTL
	}
	if target.Value == "" {
		return errors.New("libdns: DNS TXT value is required")
	}
	_, err = p.appender.AppendRecords(ctx, zone, []libdns.Record{
		libdns.TXT{
			Name: relName,
			TTL:  ttl,
			Text: target.Value,
		},
	})
	return err
}

// CleanUp deletes only the exact TXT value created by Present, using its
// pinned zone or deterministic WithZone default. It must never rediscover DNS routing.
func (p *Provider) CleanUp(ctx context.Context, target fastcert.DNSTarget) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(target.Zone) == "" {
		target.Zone = p.zone
	}
	zone, relName, err := splitZoneAndName(target)
	if err != nil {
		return err
	}
	if target.Value == "" {
		return errors.New("libdns: exact DNS TXT value is required")
	}
	deleted, err := p.deleter.DeleteRecords(ctx, zone, []libdns.Record{
		libdns.TXT{Name: relName, Text: target.Value},
	})
	if err == nil && len(deleted) == 0 && !p.exactCleanup {
		return errors.New("libdns: cleanup result unconfirmed")
	}
	return err
}

func normalizeZone(z string) string {
	s := strings.ToLower(strings.TrimSpace(z))
	if s == "" {
		return ""
	}
	if !strings.HasSuffix(s, ".") {
		s += "."
	}
	return s
}

func zoneError(detail string) error {
	return &fastcert.DiagnosticError{Detail: "libdns: " + detail, Err: fastcert.ErrValidation}
}

func effectiveOwner(target fastcert.DNSTarget) (string, error) {
	raw := target.EffectiveFQDN
	if strings.TrimSpace(raw) == "" {
		raw = target.FQDN
	}
	owner := normalizeZone(raw)
	if !validDNSName(owner) {
		return "", zoneError("invalid DNS challenge owner")
	}
	return owner, nil
}

func splitZoneAndName(target fastcert.DNSTarget) (zone, relName string, err error) {
	fqdn, err := effectiveOwner(target)
	if err != nil {
		return "", "", err
	}
	zone = normalizeZone(target.Zone)
	if zone == "" {
		return "", "", zoneError("DNS zone is required; prepare the target before mutating DNS")
	}
	if !validDNSName(zone) {
		return "", "", zoneError("invalid DNS zone")
	}
	if !containsDNSName(zone, fqdn) {
		return "", "", zoneError("challenge owner is outside configured DNS zone")
	}
	relName = libdns.RelativeName(fqdn, zone)
	if relName == "" {
		relName = "@"
	}
	return zone, relName, nil
}
