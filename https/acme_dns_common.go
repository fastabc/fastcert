//go:build fastcert_acme

package https

import (
	"context"
	"errors"

	"github.com/fastabc/fastcert"
)

// Vendor adapters require conservative cleanup. Do not claim exact replay solely
// because a driver is stateless; preserve validated target routing and redact errors.
type servingDNSDriver struct{ fastcert.DNSProvider }

func (d servingDNSDriver) Present(ctx context.Context, t fastcert.DNSTarget) error {
	t.TTL = 600 // supported on basic DNSPod plans; do not depend on premium sub-minute TTL.
	if err := d.DNSProvider.Present(ctx, t); err != nil {
		return errors.New("https: DNS challenge publication failed")
	}
	return nil
}
func (d servingDNSDriver) CleanUp(ctx context.Context, t fastcert.DNSTarget) error {
	if err := d.DNSProvider.CleanUp(ctx, t); err != nil {
		return errors.New("https: DNS challenge cleanup failed")
	}
	return nil
}

func (d servingDNSDriver) ExactCleanup() bool {
	p, ok := d.DNSProvider.(fastcert.DNSCleanupProvider)
	return ok && p.ExactCleanup()
}
func (d servingDNSDriver) PrepareTarget(ctx context.Context, t fastcert.DNSTarget) (fastcert.DNSTarget, error) {
	p, ok := d.DNSProvider.(fastcert.DNSCleanupProvider)
	if !ok {
		return t, nil
	}
	t, err := p.PrepareTarget(ctx, t)
	if err != nil {
		if ctx.Err() != nil {
			return fastcert.DNSTarget{}, ctx.Err()
		}
		return fastcert.DNSTarget{}, errors.New("https: cannot resolve or validate DNS challenge zone")
	}
	t.TTL = 600
	return t, nil
}
