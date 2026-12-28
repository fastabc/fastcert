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

// PrepareTarget resolves the actual configured zone before the write
// checkpoint. Do not guess the zone from the last two domain labels.
func (p *Provider) PrepareTarget(target fastcert.DNSTarget) (fastcert.DNSTarget, error) {
	zone, _, err := splitZoneAndName(target, p.zone)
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
	p := &Provider{appender: app, deleter: del}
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

// Present appends a TXT record without overwriting sibling TXT records sharing the same owner name.
func (p *Provider) Present(ctx context.Context, target fastcert.DNSTarget) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	zone, relName, err := splitZoneAndName(target, p.zone)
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

// CleanUp deletes only the exact TXT value created by Present.
func (p *Provider) CleanUp(ctx context.Context, target fastcert.DNSTarget) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	zone, relName, err := splitZoneAndName(target, p.zone)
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

func splitZoneAndName(target fastcert.DNSTarget, defaultZone string) (zone, relName string, err error) {
	fqdn := strings.ToLower(strings.TrimSpace(target.EffectiveFQDN))
	if fqdn == "" {
		fqdn = strings.ToLower(strings.TrimSpace(target.FQDN))
	}
	if fqdn == "" {
		return "", "", &fastcert.DiagnosticError{Detail: "libdns: target FQDN is empty", Err: fastcert.ErrValidation}
	}
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	zone = normalizeZone(target.Zone)
	if zone == "" {
		zone = defaultZone
	}
	if zone == "" {
		return "", "", &fastcert.DiagnosticError{Detail: "libdns: explicit DNS zone is required", Err: fastcert.ErrValidation}
	}
	if fqdn != zone && !strings.HasSuffix(fqdn, "."+zone) {
		return "", "", &fastcert.DiagnosticError{Detail: "libdns: challenge owner is outside configured DNS zone", Err: fastcert.ErrValidation}
	}
	relName = libdns.RelativeName(fqdn, zone)
	if relName == "" {
		relName = "@"
	}
	return zone, relName, nil
}
