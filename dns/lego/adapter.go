// Package lego adapts lego v5 challenge.Provider DNS-01 drivers to fastcert.DNSProvider.
package lego

import (
	"context"
	"fmt"
	"reflect"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/go-acme/lego/v5/challenge"
)

// Lego DNS challenge providers consume Domain, Token and KeyAuth; the last
// two are not stored in the crash cleanup ledger. Require the original process
// for cleanup instead of inferring recovery capability from provider names.
type providerAdapter struct {
	inner challenge.Provider
}

var (
	_ fastcert.DNSProvider            = providerAdapter{}
	_ fastcert.DNSStatefulProvider    = providerAdapter{}
	_ fastcert.DNSPropagationProvider = providerAdapter{}
)

func (a providerAdapter) Present(ctx context.Context, target fastcert.DNSTarget) error {
	return a.inner.Present(ctx, target.Domain, target.Token, target.KeyAuth)
}

func (a providerAdapter) CleanUp(ctx context.Context, target fastcert.DNSTarget) error {
	return a.inner.CleanUp(ctx, target.Domain, target.Token, target.KeyAuth)
}

func (a providerAdapter) StatefulOnly() bool { return true }

func (a providerAdapter) PropagationWindow() (time.Duration, time.Duration) {
	if tp, ok := a.inner.(challenge.ProviderTimeout); ok {
		return tp.Timeout()
	}
	return 0, 0
}

// WrapChallengeProvider adapts a lego challenge.Provider to fastcert.DNSProvider.
func WrapChallengeProvider(p challenge.Provider) (fastcert.DNSProvider, error) {
	if isNilChallengeProvider(p) {
		return nil, fmt.Errorf("%w: lego challenge provider cannot be nil", fastcert.ErrValidation)
	}
	return providerAdapter{inner: p}, nil
}

func isNilChallengeProvider(p challenge.Provider) bool {
	if p == nil {
		return true
	}
	v := reflect.ValueOf(p)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

func wrapFactory[P challenge.Provider](create func() (P, error)) fastcert.DNSProviderFactory {
	return func(map[string]string) (fastcert.DNSProvider, error) {
		p, err := create()
		if err != nil {
			return nil, err
		}
		return WrapChallengeProvider(p)
	}
}
