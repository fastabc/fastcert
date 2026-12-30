// Package acmex implements fastcert.Issuer and fastcert.Session atop
// golang.org/x/crypto/acme with support for multi-SAN orders, RFC 8738 IP SANs,
// ACME issuance profiles, and EAB.
package acmex

import (
	"context"
	"net/http"
	"strings"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastcert/internal/issuerconfig"
	"golang.org/x/crypto/acme"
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

// Issuer opens golang.org/x/crypto/acme sessions using Manager's guarded HTTP client.
type Issuer struct {
	userAgent string
	allowHTTP bool
}

var _ fastcert.Issuer = (*Issuer)(nil)

// NewIssuer constructs a lightweight ACME v2 issuer backed by x/crypto/acme.
func NewIssuer(opts ...Option) *Issuer {
	iss := &Issuer{userAgent: "fastcert/acmex"}
	for _, opt := range opts {
		if opt != nil {
			opt(iss)
		}
	}
	return iss
}

// Open validates directory endpoints, discovers CA metadata, and returns a Session.
func (i *Issuer) Open(ctx context.Context, in fastcert.AccountInput, httpClient *http.Client) (fastcert.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	signer, dirURL, err := issuerconfig.Inputs(in.Key, in.DirectoryURL, httpClient, i.allowHTTP)
	if err != nil {
		return nil, err
	}
	client := &acme.Client{
		Key:          signer,
		HTTPClient:   httpClient,
		DirectoryURL: dirURL,
		UserAgent:    i.userAgent,
	}
	if in.AccountID != "" {
		client.KID = acme.KeyID(in.AccountID)
	}
	dir, err := client.Discover(ctx)
	if err != nil {
		return nil, translateError(ctx, err)
	}
	if err := issuerconfig.DirectoryEndpoints(i.allowHTTP, dir.NonceURL, dir.RegURL, dir.OrderURL); err != nil {
		return nil, err
	}
	return &session{
		client: client,
		dir:    dir,
		in:     in,
		certs:  make(map[string][]byte),
	}, nil
}
