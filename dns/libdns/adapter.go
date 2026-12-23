// Package libdns adapts libdns RecordAppender/RecordDeleter providers to
// fastcert.DNSProvider. Heavy cloud SDK providers (route53, googleclouddns)
// live in separate nested submodules so lightweight builds stay small.
package libdns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/libdns/libdns"
)

// Provider implements fastcert.DNSProvider atop a stateless libdns driver.
type Provider struct {
	appender libdns.RecordAppender
	deleter  libdns.RecordDeleter
	zone     string
}

var _ fastcert.DNSProvider = (*Provider)(nil)

// Option configures a Provider adapter.
type Option func(*Provider)

// WithZone sets a default DNS zone when target.Zone is empty.
func WithZone(zone string) Option {
	return func(p *Provider) {
		p.zone = normalizeZone(zone)
	}
}

// NewProvider wraps any value implementing both libdns.RecordAppender and libdns.RecordDeleter.
func NewProvider(drv any, opts ...Option) (*Provider, error) {
	if drv == nil {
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

// Present appends a TXT record without overwriting sibling TXT records sharing the same owner name.
func (p *Provider) Present(ctx context.Context, target fastcert.DNSTarget) error {
	zone, relName, err := splitZoneAndName(target, p.zone)
	if err != nil {
		return err
	}
	ttl := time.Duration(target.TTL) * time.Second
	if ttl <= 0 {
		ttl = 60 * time.Second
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
	zone, relName, err := splitZoneAndName(target, p.zone)
	if err != nil {
		return err
	}
	_, err = p.deleter.DeleteRecords(ctx, zone, []libdns.Record{
		libdns.TXT{
			Name: relName,
			Text: target.Value,
		},
	})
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
		return "", "", errors.New("libdns: target FQDN is empty")
	}
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	zone = normalizeZone(target.Zone)
	if zone == "" {
		zone = defaultZone
	}
	if zone == "" {
		// Derive apex fallback as last two labels when caller omitted zone.
		cleanDom := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(target.Domain)), "*."), ".")
		parts := strings.Split(cleanDom, ".")
		if len(parts) >= 2 {
			zone = strings.Join(parts[len(parts)-2:], ".") + "."
		} else {
			return "", "", fmt.Errorf("libdns: unable to determine zone for %q", fqdn)
		}
	}
	relName = libdns.RelativeName(fqdn, zone)
	if relName == "" {
		relName = "@"
	}
	return zone, relName, nil
}
