package ondemand

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fastabc/fastkit/domainmatch"
	"github.com/fastabc/fastkit/netx/ssrf"
)

// AskClient validates candidate SNI hostnames against an allowlist and/or an
// SSRF-guarded HTTP ask_url endpoint (?domain=<host>).
type AskClient struct {
	endpoint       string
	allowedDomains []string
	httpClient     *http.Client
}

// NewAskClient constructs an AskClient using fastkit/netx/ssrf with redirects disabled.
func NewAskClient(endpoint string, allowed []string, policy ssrf.Policy, timeout time.Duration) *AskClient {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	p := policy
	p.Timeout = timeout
	p.MaxRedirects = 0
	normAllowed := make([]string, 0, len(allowed))
	for _, a := range allowed {
		if n := domainmatch.NormalizeDomain(a); n != "" {
			normAllowed = append(normAllowed, n)
		}
	}
	return &AskClient{
		endpoint:       strings.TrimSpace(endpoint),
		allowedDomains: normAllowed,
		httpClient:     ssrf.NewHTTPClient(p),
	}
}

// Allow checks allowedDomains (when set) and queries endpoint (when set).
func (c *AskClient) Allow(ctx context.Context, serverName string) error {
	host := domainmatch.NormalizeDomain(domainmatch.StripAuthority(serverName))
	if host == "" {
		return errors.New("ondemand: empty server name")
	}
	if len(c.allowedDomains) > 0 && !domainmatch.MatchWildcardAny(c.allowedDomains, host) {
		return errors.New("ondemand: domain not in allowlist")
	}
	if c.endpoint == "" {
		return nil
	}
	u, err := url.Parse(c.endpoint)
	if err != nil {
		return errors.New("ondemand: invalid ask endpoint")
	}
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
