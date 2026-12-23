// Package lego implements fastcert.Issuer and fastcert.Session atop lego v5.
package lego

import (
	"context"
	"crypto"
	"errors"
	"net/http"
	"strings"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/netx/ssrf"
	"github.com/go-acme/lego/v5/acme/api"
)

// Option configures an Issuer.
type Option func(*Issuer)

// WithUserAgent sets the ACME HTTP User-Agent header.
func WithUserAgent(ua string) Option {
	return func(i *Issuer) { i.userAgent = strings.TrimSpace(ua) }
}

// WithAllowInsecureHTTP allows plain http:// ACME directory endpoints (tests only).
func WithAllowInsecureHTTP(allow bool) Option {
	return func(i *Issuer) { i.allowHTTP = allow }
}

// WithNetworkStack locks outbound IP family preference at the host level.
func WithNetworkStack(stack fastcert.NetworkStack) Option {
	return func(i *Issuer) {
		if norm, ok := fastcert.NormalizeNetworkStack(string(stack)); ok {
			i.hostStack = norm
		}
	}
}

// Issuer opens lego v5 ACME v2 sessions using Manager's guarded HTTP client.
type Issuer struct {
	userAgent string
	allowHTTP bool
	hostStack fastcert.NetworkStack
}

var (
	_ fastcert.Issuer             = (*Issuer)(nil)
	_ fastcert.NetworkStackIssuer = (*Issuer)(nil)
)

// NewIssuer constructs a lego v5 compatibility issuer.
func NewIssuer(opts ...Option) *Issuer {
	iss := &Issuer{userAgent: "fastcert/lego"}
	for _, opt := range opts {
		if opt != nil {
			opt(iss)
		}
	}
	return iss
}

// NetworkStackPolicy implements fastcert.NetworkStackIssuer.
func (i *Issuer) NetworkStackPolicy() (fastcert.NetworkStack, bool) {
	if i.hostStack != "" {
		return i.hostStack, true
	}
	return fastcert.NetworkStackAuto, false
}

// Open validates directory endpoints and returns a Session backed by lego/v5.
func (i *Issuer) Open(ctx context.Context, in fastcert.AccountInput, httpClient *http.Client) (fastcert.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	signer, ok := in.Key.(crypto.Signer)
	if !ok || signer == nil {
		return nil, errors.New("lego: account crypto.Signer key is required")
	}
	dirURL := strings.TrimSpace(in.DirectoryURL)
	if dirURL == "" {
		return nil, errors.New("lego: directory URL is required")
	}
	if !i.allowHTTP && !strings.HasPrefix(dirURL, "https://") {
		return nil, ssrf.ErrBlockedDestination
	}
	var client http.Client
	if httpClient != nil {
		client = *httpClient
	}
	core, err := api.New(&client, i.userAgent, dirURL, in.AccountID, signer)
	if err != nil {
		return nil, err
	}
	dir := core.GetDirectory()
	for _, ep := range []string{dir.NewNonceURL, dir.NewAccountURL, dir.NewOrderURL} {
		if ep != "" && !i.allowHTTP && !strings.HasPrefix(ep, "https://") {
			return nil, ssrf.ErrBlockedDestination
		}
	}
	return &session{core: core, in: in}, nil
}
