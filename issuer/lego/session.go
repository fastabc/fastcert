package lego

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/fastabc/fastcert"
	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
)

type session struct {
	core *api.Core
	in   fastcert.AccountInput
}

var _ fastcert.Session = (*session)(nil)
var _ fastcert.OrderPreparer = (*session)(nil)

func (s *session) EnsureAccount(ctx context.Context) (string, error) {
	account := legoacme.Account{TermsOfServiceAgreed: true}
	if email := strings.TrimSpace(s.in.Email); email != "" {
		account.Contact = []string{"mailto:" + email}
	}
	var err error
	if s.in.EABKID != "" || s.in.EABHMAC != "" {
		if s.in.EABKID == "" || s.in.EABHMAC == "" {
			return "", errors.New("lego: incomplete EAB credentials")
		}
		hmac, decodeErr := normalizeEABHMAC(s.in.EABHMAC)
		if decodeErr != nil {
			return "", fmt.Errorf("lego: invalid EAB HMAC key: %w", decodeErr)
		}
		_, err = s.core.Accounts.NewEAB(ctx, account, s.in.EABKID, hmac)
	} else {
		_, err = s.core.Accounts.New(ctx, account)
	}
	if err != nil {
		return "", sessionError(err)
	}
	kid := s.core.GetKID()
	if kid == "" {
		return "", errors.New("lego: missing account URL")
	}
	return kid, nil
}

func (s *session) orderProfile(req fastcert.OrderRequest) (string, error) {
	profiles := slices.Collect(maps.Keys(s.core.GetDirectory().Meta.Profiles))
	return fastcert.ResolveOrderProfile(req.Profile, len(req.IPs) > 0, profiles)
}

func (s *session) PrepareOrder(req fastcert.OrderRequest) error {
	_, err := s.orderProfile(req)
	return err
}

func (s *session) NewOrder(ctx context.Context, req fastcert.OrderRequest) (fastcert.Order, error) {
	profile, err := s.orderProfile(req)
	if err != nil {
		return fastcert.Order{}, err
	}
	var opts *api.OrderOptions
	if profile != "" {
		opts = &api.OrderOptions{Profile: profile}
	}
	targets := make([]string, 0, len(req.Domains)+len(req.IPs))
	targets = append(targets, req.Domains...)
	targets = append(targets, req.IPs...)
	remote, err := s.core.Orders.New(ctx, targets, opts)
	if err != nil {
		return fastcert.Order{}, sessionError(err)
	}
	return toOrder(remote), nil
}

func (s *session) GetOrder(ctx context.Context, orderURL string) (fastcert.Order, error) {
	remote, err := s.core.Orders.Get(ctx, orderURL)
	if err != nil {
		return fastcert.Order{}, sessionError(err)
	}
	return toOrder(remote), nil
}

func (s *session) GetAuthorization(ctx context.Context, authURL string) (fastcert.Authorization, error) {
	auth, err := s.core.Authorizations.Get(ctx, authURL)
	if err != nil {
		return fastcert.Authorization{}, sessionError(err)
	}
	out := fastcert.Authorization{
		URL:        authURL,
		Identifier: auth.Identifier.Value,
		Type:       auth.Identifier.Type,
		Wildcard:   auth.Wildcard,
		Status:     auth.Status,
		Challenges: make([]fastcert.Challenge, 0, len(auth.Challenges)),
	}
	for _, ch := range auth.Challenges {
		keyAuth, err := s.core.GetKeyAuthorization(ch.Token)
		if err != nil {
			return fastcert.Authorization{}, fmt.Errorf("lego: compute challenge key authorization: %w", err)
		}
		out.Challenges = append(out.Challenges, fastcert.Challenge{
			Problem:          problem(ch.Error),
			Type:             ch.Type,
			URL:              ch.URL,
			Token:            ch.Token,
			KeyAuthorization: keyAuth,
			Status:           ch.Status,
		})
	}
	return out, nil
}

func (s *session) AcceptChallenge(ctx context.Context, challengeURL string) error {
	_, err := s.core.Challenges.New(ctx, challengeURL)
	return sessionError(err)
}

func (s *session) FinalizeOrder(ctx context.Context, finalizeURL string, csrDER []byte) (fastcert.Order, error) {
	remote, err := s.core.Orders.UpdateForCSR(ctx, finalizeURL, csrDER)
	if err != nil {
		return fastcert.Order{}, sessionError(err)
	}
	return toOrder(remote), nil
}

func (s *session) DownloadCertificate(ctx context.Context, certURL string) ([]byte, error) {
	raw, err := s.core.Certificates.Get(ctx, certURL, true)
	if err != nil {
		return nil, sessionError(err)
	}
	if raw == nil || len(raw.Cert) == 0 {
		return nil, errors.New("lego: certificate bundle unavailable")
	}
	return raw.Cert, nil
}

func problem(p *legoacme.ProblemDetails) *fastcert.CAProblem {
	if p == nil {
		return nil
	}
	detail := strings.TrimSpace(p.Detail)
	if len(p.SubProblems) > 0 {
		parts := make([]string, 0, len(p.SubProblems)+1)
		if detail != "" {
			parts = append(parts, detail)
		}
		for _, sub := range p.SubProblems {
			if d := strings.TrimSpace(sub.Detail); d != "" {
				if sub.Identifier.Value != "" {
					parts = append(parts, sub.Identifier.Value+": "+d)
				} else {
					parts = append(parts, d)
				}
			}
		}
		detail = strings.Join(parts, "; ")
	}
	return &fastcert.CAProblem{
		Kind:       strings.TrimPrefix(p.Type, "urn:ietf:params:acme:error:"),
		Detail:     fastcert.SanitizeDiagnosticDetail(detail),
		Status:     p.HTTPStatus,
		RetryAfter: p.RetryAfter,
	}
}

func sessionError(err error) error {
	var p *legoacme.ProblemDetails
	if errors.As(err, &p) {
		return problem(p)
	}
	return err
}

func toOrder(o legoacme.ExtendedOrder) fastcert.Order {
	return fastcert.Order{
		Problem:        problem(o.Error),
		Location:       o.Location,
		Status:         o.Status,
		Authorizations: o.Authorizations,
		FinalizeURL:    o.Finalize,
		CertificateURL: o.Certificate,
		RetryAfter:     o.RetryAfter,
	}
}

func normalizeEABHMAC(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty HMAC key")
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return base64.RawURLEncoding.EncodeToString(b), nil
		}
	}
	return "", errors.New("not valid base64")
}
