// Package lego implements fastcert.Issuer and fastcert.Session atop lego v5.
package lego

import (
	"context"
	"crypto"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"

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
	// lego's constructor discovers the directory using context.Background.
	// Bind only that phase to Open's context without replacing the guarded
	// transport or making later session requests depend on the startup context.
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	discovery := &directoryTransport{base: base}
	discovery.startup.Store(&ctx)
	client.Transport = discovery
	core, err := api.New(&client, i.userAgent, dirURL, in.AccountID, signer)
	discovery.startup.Store(nil)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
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

// directoryTransport supplements the per-request HTTP context only while
// discovering the directory. Keep cancellation alive until the response body
// has been read/closed, not merely until its headers arrive.
type directoryTransport struct {
	base    http.RoundTripper
	startup atomic.Pointer[context.Context]
}

func (t *directoryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	parent := t.startup.Load()
	if parent == nil {
		return t.base.RoundTrip(req)
	}
	if err := (*parent).Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(*parent, cancel)
	finish := func() { stop(); cancel() }
	resp, err := t.base.RoundTrip(req.WithContext(ctx))
	if err != nil || resp == nil || resp.Body == nil {
		finish()
		return resp, err
	}
	resp.Body = &directoryBody{ReadCloser: resp.Body, finish: finish}
	return resp, nil
}

type directoryBody struct {
	io.ReadCloser
	finish func()
}

func (b *directoryBody) Close() error {
	defer b.finish()
	return b.ReadCloser.Close()
}
