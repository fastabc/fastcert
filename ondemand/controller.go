// Package ondemand provides fail-closed On-Demand TLS certificate admission
// control, SSRF-safe ask_url checks, singleflight deduplication, negative caching,
// and dynamic token-bucket rate limiting.
package ondemand

import (
	"context"
	"crypto/tls"
	"errors"
	"sync"
	"time"

	"github.com/fastabc/fastcert/internal/ondemandhost"
	"github.com/fastabc/fastkit/netx/ssrf"
	"github.com/fastabc/fastkit/syncx"
)

// Sentinel errors returned by Controller.
var (
	ErrMissingGuard  = errors.New("ondemand: at least one of Decider, AllowedDomains, or AskURL is required")
	ErrDenied        = errors.New("ondemand: hostname denied by admission guard")
	ErrRateLimited   = errors.New("ondemand: issuance rate limit exceeded")
	ErrMissingIssuer = errors.New("ondemand: issue callback is not configured")
)

// Decider approves or denies on-demand issuance for a normalized serverName.
type Decider interface {
	Allow(ctx context.Context, serverName string) error
}

// IssuerFunc obtains or issues a certificate for a normalized serverName.
type IssuerFunc func(ctx context.Context, serverName string) (*tls.Certificate, error)

// Config configures a Controller. Choose either a custom Decider or the built-in
// AllowedDomains / AskURL policy; when both built-ins are set, both must allow.
type Config struct {
	Decider            Decider
	AllowedDomains     []string
	AskURL             string
	AskPolicy          ssrf.Policy
	AskTimeout         time.Duration
	RateLimitRPS       float64
	RateLimitBurst     int
	NegativeCacheTTL   time.Duration
	MaxNegativeEntries int
	// LookupExisting receives the normalized ServerName, preserving the other hello fields.
	LookupExisting func(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
	Issue          IssuerFunc
	Now            func() time.Time
}

// Controller gates dynamic TLS certificate issuance during TLS handshakes.
type Controller struct {
	decider        Decider
	lookupExisting func(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
	issue          IssuerFunc
	flight         syncx.Singleflight[string, *tls.Certificate]
	bucket         *syncx.TokenBucket
	negTTL         time.Duration
	maxNeg         int
	nowFn          func() time.Time

	negMu sync.Mutex
	neg   map[string]time.Time
}

// New validates Config (fail-closed if no admission guard is configured) and returns a Controller.
func New(cfg Config) (*Controller, error) {
	decider := cfg.Decider
	if decider != nil && (len(cfg.AllowedDomains) != 0 || cfg.AskURL != "") {
		return nil, errors.New("ondemand: Decider cannot be combined with AllowedDomains or AskURL")
	}
	if decider == nil {
		var err error
		decider, err = NewAskClient(cfg.AskURL, cfg.AllowedDomains, cfg.AskPolicy, cfg.AskTimeout)
		if err != nil {
			return nil, err
		}
	}
	if cfg.Issue == nil {
		return nil, ErrMissingIssuer
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	negTTL := cfg.NegativeCacheTTL
	if negTTL <= 0 {
		negTTL = 2 * time.Minute
	}
	maxNeg := cfg.MaxNegativeEntries
	if maxNeg <= 0 {
		maxNeg = 4096
	}
	var bucket *syncx.TokenBucket
	if cfg.RateLimitRPS > 0 {
		burst := cfg.RateLimitBurst
		if burst <= 0 {
			burst = 1
		}
		bucket = syncx.NewTokenBucket(cfg.RateLimitRPS, burst, nowFn())
	}
	return &Controller{
		decider:        decider,
		lookupExisting: cfg.LookupExisting,
		issue:          cfg.Issue,
		bucket:         bucket,
		negTTL:         negTTL,
		maxNeg:         maxNeg,
		nowFn:          nowFn,
		neg:            make(map[string]time.Time),
	}, nil
}

// GetCertificate resolves an existing certificate or performs guarded, deduplicated,
// rate-limited on-demand issuance for hello.ServerName.
func (c *Controller) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello == nil {
		return nil, ErrDenied
	}
	host, _, ok := ondemandhost.Parse(hello.ServerName)
	if !ok {
		return nil, ErrDenied
	}
	if c.lookupExisting != nil && hello.ServerName != host {
		// Preserve the caller-owned handshake and its context/transport metadata.
		normalized := *hello
		normalized.ServerName = host
		hello = &normalized
	}
	if c.lookupExisting != nil {
		if cert, err := c.lookupExisting(hello); err == nil && cert != nil {
			return cert, nil
		}
	}
	if c.isNegativelyCached(host) {
		return nil, ErrDenied
	}
	ctx := hello.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cert, _, err := c.flight.Do(ctx, host, func(fctx context.Context) (*tls.Certificate, error) {
		if c.lookupExisting != nil {
			if existing, lerr := c.lookupExisting(hello); lerr == nil && existing != nil {
				return existing, nil
			}
		}
		if c.isNegativelyCached(host) {
			return nil, ErrDenied
		}
		if err := c.decider.Allow(fctx, host); err != nil {
			c.recordNegative(host)
			return nil, errors.Join(ErrDenied, err)
		}
		if c.bucket != nil && !c.bucket.AllowAt(c.nowFn()) {
			return nil, ErrRateLimited
		}
		issued, err := c.issue(fctx, host)
		if err != nil {
			c.recordNegative(host)
			return nil, err
		}
		c.clearNegative(host)
		return issued, nil
	})
	return cert, err
}

func (c *Controller) isNegativelyCached(host string) bool {
	now := c.nowFn()
	c.negMu.Lock()
	defer c.negMu.Unlock()
	exp, ok := c.neg[host]
	if !ok {
		return false
	}
	if !now.Before(exp) {
		delete(c.neg, host)
		return false
	}
	return true
}

func (c *Controller) recordNegative(host string) {
	now := c.nowFn()
	c.negMu.Lock()
	defer c.negMu.Unlock()
	if len(c.neg) >= c.maxNeg {
		for k, exp := range c.neg {
			if !now.Before(exp) {
				delete(c.neg, k)
			}
		}
		if len(c.neg) >= c.maxNeg {
			for k := range c.neg {
				delete(c.neg, k)
				break
			}
		}
	}
	c.neg[host] = now.Add(c.negTTL)
}

func (c *Controller) clearNegative(host string) {
	c.negMu.Lock()
	delete(c.neg, host)
	c.negMu.Unlock()
}
