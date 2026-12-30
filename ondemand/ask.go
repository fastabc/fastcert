package ondemand

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fastabc/fastcert/internal/ondemandhost"
	"github.com/fastabc/fastkit/domainmatch"
	"github.com/fastabc/fastkit/netx/ssrf"
)

// AskClient validates candidate SNI hostnames against an allowlist and/or an
// SSRF-guarded HTTP ask_url endpoint (?domain=<host>).
type AskClient struct {
	endpoint       *url.URL
	allowedDomains []string
	httpClient     *http.Client
}

// NewAskClient validates the admission policy without network I/O. At least one
// allowlist pattern or an ask endpoint is required. Redirects are disabled.
func NewAskClient(endpoint string, allowed []string, policy ssrf.Policy, timeout time.Duration) (*AskClient, error) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" && len(allowed) == 0 {
		return nil, ErrMissingGuard
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	p := policy
	p.Timeout = timeout
	p.MaxRedirects = 0
	normAllowed := make([]string, len(allowed))
	for i, a := range allowed {
		a = strings.TrimSpace(a)
		if suffix, wildcard := strings.CutPrefix(a, "*."); wildcard {
			host, ip, ok := ondemandhost.Parse(suffix)
			if !ok || ip || !strings.Contains(host, ".") {
				return nil, errors.New("ondemand: invalid wildcard allowlist pattern")
			}
			normAllowed[i] = "*." + host
		} else {
			host, _, ok := ondemandhost.Parse(a)
			if !ok {
				return nil, errors.New("ondemand: invalid allowlist hostname")
			}
			normAllowed[i] = host
		}
	}
	c := &AskClient{allowedDomains: normAllowed}
	if endpoint != "" {
		if err := ssrf.ValidateURL(endpoint, p); err != nil {
			return nil, errors.New("ondemand: invalid or blocked ask endpoint")
		}
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, errors.New("ondemand: invalid ask endpoint")
		}
		c.endpoint, c.httpClient = u, ssrf.NewHTTPClient(p)
	}
	return c, nil
}

// Allow checks allowedDomains (when set) and queries endpoint (when set).
func (c *AskClient) Allow(ctx context.Context, serverName string) error {
	if c == nil || c.endpoint == nil && len(c.allowedDomains) == 0 {
		return ErrMissingGuard
	}
	host, _, ok := ondemandhost.Parse(serverName)
	if !ok {
		return errors.New("ondemand: invalid server name")
	}
	if len(c.allowedDomains) > 0 && !domainmatch.MatchWildcardAny(c.allowedDomains, host) {
		return errors.New("ondemand: domain not in allowlist")
	}
	if c.endpoint == nil {
		return nil
	}
	u := *c.endpoint // each request owns its query
	q := u.Query()
	q.Set("domain", host)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return errors.New("ondemand: ask check failed")
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errors.New("ondemand: ask denied")
	}
	return nil
}
