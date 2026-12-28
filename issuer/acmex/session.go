package acmex

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fastabc/fastcert"
	"github.com/fastabc/fastkit/httpx"
	"golang.org/x/crypto/acme"
)

type session struct {
	client *acme.Client
	dir    acme.Directory
	in     fastcert.AccountInput

	mu           sync.Mutex
	certs        map[string][]byte
	orderByFinal map[string]string
}

var _ fastcert.Session = (*session)(nil)
var _ fastcert.OrderPreparer = (*session)(nil)

func (s *session) EnsureAccount(ctx context.Context) (string, error) {
	acct := &acme.Account{}
	if email := strings.TrimSpace(s.in.Email); email != "" {
		acct.Contact = []string{"mailto:" + email}
	}
	if s.in.EABKID != "" || s.in.EABHMAC != "" {
		if s.in.EABKID == "" || s.in.EABHMAC == "" {
			return "", errors.New("acmex: incomplete EAB credentials")
		}
		keyBytes, err := decodeEABKey(s.in.EABHMAC)
		if err != nil {
			return "", fmt.Errorf("acmex: invalid EAB HMAC key: %w", err)
		}
		acct.ExternalAccountBinding = &acme.ExternalAccountBinding{
			KID: s.in.EABKID,
			Key: keyBytes,
		}
	}
	reg, err := s.client.Register(ctx, acct, acme.AcceptTOS)
	if errors.Is(err, acme.ErrAccountAlreadyExists) {
		// x/crypto records the Location of an existing account even when
		// returning ErrAccountAlreadyExists. Recover missing metadata explicitly.
		if s.client.KID != "" {
			return string(s.client.KID), nil
		}
		reg, err = s.client.GetReg(ctx, "")
	}
	if err != nil {
		return "", translateError(ctx, err)
	}
	if reg == nil || reg.URI == "" {
		return "", errors.New("acmex: missing account URL")
	}
	return reg.URI, nil
}

func (s *session) orderProfile(req fastcert.OrderRequest) (string, error) {
	profiles := make([]string, 0, len(s.dir.Profiles))
	for name := range s.dir.Profiles {
		profiles = append(profiles, string(name))
	}
	return fastcert.ResolveOrderProfile(req.Profile, len(req.IPs) > 0, profiles)
}

func (s *session) PrepareOrder(req fastcert.OrderRequest) error {
	_, err := s.orderProfile(req)
	return err
}

func (s *session) NewOrder(ctx context.Context, req fastcert.OrderRequest) (fastcert.Order, error) {
	ids := make([]acme.AuthzID, 0, len(req.Domains)+len(req.IPs))
	for _, d := range req.Domains {
		ids = append(ids, acme.AuthzID{Type: "dns", Value: d})
	}
	for _, ip := range req.IPs {
		ids = append(ids, acme.AuthzID{Type: "ip", Value: ip})
	}
	profile, err := s.orderProfile(req)
	if err != nil {
		return fastcert.Order{}, err
	}
	var orderOpts []acme.OrderOption
	if profile != "" {
		orderOpts = append(orderOpts, acme.WithOrderIssuanceProfile(acme.ProfileName(profile)))
	}
	order, err := s.client.AuthorizeOrder(ctx, ids, orderOpts...)
	if err != nil {
		return fastcert.Order{}, translateError(ctx, err)
	}
	s.rememberOrder(order)
	return toOrder(order), nil
}

func (s *session) GetOrder(ctx context.Context, orderURL string) (fastcert.Order, error) {
	order, err := s.client.GetOrder(ctx, orderURL)
	if err != nil {
		return fastcert.Order{}, translateError(ctx, err)
	}
	s.rememberOrder(order)
	return toOrder(order), nil
}

func (s *session) rememberOrder(o *acme.Order) {
	if o == nil || o.FinalizeURL == "" || o.URI == "" {
		return
	}
	s.mu.Lock()
	if s.orderByFinal == nil {
		s.orderByFinal = make(map[string]string)
	}
	s.orderByFinal[o.FinalizeURL] = o.URI
	s.mu.Unlock()
}

func (s *session) GetAuthorization(ctx context.Context, authURL string) (fastcert.Authorization, error) {
	auth, err := s.client.GetAuthorization(ctx, authURL)
	if err != nil {
		return fastcert.Authorization{}, translateError(ctx, err)
	}
	out := fastcert.Authorization{
		URL:        auth.URI,
		Identifier: auth.Identifier.Value,
		Type:       auth.Identifier.Type,
		Wildcard:   auth.Wildcard,
		Status:     auth.Status,
		Challenges: make([]fastcert.Challenge, 0, len(auth.Challenges)),
	}
	if out.URL == "" {
		out.URL = authURL
	}
	for _, ch := range auth.Challenges {
		if ch == nil {
			continue
		}
		keyAuth, err := s.client.HTTP01ChallengeResponse(ch.Token)
		if err != nil {
			return fastcert.Authorization{}, fmt.Errorf("acmex: compute challenge key authorization: %w", err)
		}
		var prob *fastcert.CAProblem
		if ch.Error != nil {
			var ae *acme.Error
			if errors.As(ch.Error, &ae) {
				prob = translateProblem(ae)
			} else {
				prob = &fastcert.CAProblem{Detail: fastcert.SanitizeDiagnosticDetail(ch.Error.Error())}
			}
		}
		out.Challenges = append(out.Challenges, fastcert.Challenge{
			Problem:          prob,
			Type:             ch.Type,
			URL:              ch.URI,
			Token:            ch.Token,
			KeyAuthorization: keyAuth,
			Status:           ch.Status,
		})
	}
	return out, nil
}

func (s *session) AcceptChallenge(ctx context.Context, challengeURL string) error {
	_, err := s.client.Accept(ctx, &acme.Challenge{URI: challengeURL})
	return translateError(ctx, err)
}

func (s *session) FinalizeOrder(ctx context.Context, finalizeURL string, csrDER []byte) (fastcert.Order, error) {
	s.mu.Lock()
	orderURL := s.orderByFinal[finalizeURL]
	s.mu.Unlock()
	var (
		der     [][]byte
		certURL string
		err     error
	)
	if orderURL != "" {
		der, certURL, err = s.client.CreateCertFromOrder(ctx, &acme.Order{
			URI:         orderURL,
			FinalizeURL: finalizeURL,
		}, csrDER, true)
	} else {
		der, certURL, err = s.client.CreateOrderCert(ctx, finalizeURL, csrDER, true)
	}
	if err != nil {
		// x/crypto's internal poll reports an invalid order as OrderError.
		// Only the exact known order's terminal rejection is conclusive.
		var terminal *acme.OrderError
		if orderURL != "" && errors.As(err, &terminal) && terminal != nil &&
			terminal.OrderURL == orderURL && terminal.Status == acme.StatusInvalid {
			return fastcert.Order{
				Location: orderURL, Status: acme.StatusInvalid,
				Problem: translateProblem(terminal.Problem),
			}, nil
		}
		// CreateCertFromOrder returns the certificate URL even if retrieving
		// the already-issued chain failed. Keep that evidence with the error.
		if certURL != "" {
			return fastcert.Order{Location: orderURL, Status: acme.StatusValid, CertificateURL: certURL}, translateError(ctx, err)
		}
		return fastcert.Order{}, translateError(ctx, err)
	}
	var chainPEM []byte
	for _, raw := range der {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})...)
	}
	if certURL == "" {
		certURL = "inline://" + finalizeURL
	}
	s.mu.Lock()
	s.certs[certURL] = chainPEM
	s.mu.Unlock()
	return fastcert.Order{
		Status:         acme.StatusValid,
		CertificateURL: certURL,
	}, nil
}

func (s *session) DownloadCertificate(ctx context.Context, certURL string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	cached := bytes.Clone(s.certs[certURL])
	s.mu.Unlock()
	if len(cached) > 0 {
		return cached, nil // FinalizeOrder already obtained this exact chain.
	}
	if certURL == "" || strings.HasPrefix(certURL, "inline://") {
		return nil, errors.New("acmex: certificate bundle unavailable")
	}
	der, err := s.client.FetchCert(ctx, certURL, true)
	if err != nil {
		return nil, translateError(ctx, err)
	}
	if len(der) == 0 {
		return nil, errors.New("acmex: certificate bundle unavailable")
	}
	var chainPEM []byte
	for _, raw := range der {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})...)
	}
	return chainPEM, nil
}

func toOrder(o *acme.Order) fastcert.Order {
	if o == nil {
		return fastcert.Order{}
	}
	return fastcert.Order{
		Problem:        translateProblem(o.Error),
		Location:       o.URI,
		Status:         o.Status,
		Authorizations: append([]string(nil), o.AuthzURLs...),
		FinalizeURL:    o.FinalizeURL,
		CertificateURL: o.CertURL,
	}
}

func translateError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	var ae *acme.Error
	if errors.As(err, &ae) {
		return translateProblem(ae)
	}
	if errors.Is(err, acme.ErrNoAccount) {
		return &fastcert.CAProblem{Kind: "accountDoesNotExist", Detail: "ACME account not found", Status: 400}
	}
	// x/crypto can format response-body read errors without wrapping their
	// underlying cause. Preserve an observed cancellation for callers, but
	// retain definitive CA problem responses above even at a deadline.
	if cause := ctx.Err(); cause != nil && !errors.Is(err, cause) {
		return errors.Join(err, cause)
	}
	return err
}

func translateProblem(ae *acme.Error) *fastcert.CAProblem {
	if ae == nil {
		return nil
	}
	return translateProblemAt(ae, time.Now())
}

func translateProblemAt(ae *acme.Error, now time.Time) *fastcert.CAProblem {
	if ae == nil {
		return nil
	}
	var retryAfter time.Duration
	if values := ae.Header.Values(http.CanonicalHeaderKey("Retry-After")); len(values) == 1 {
		retryAfter, _ = httpx.ParseRetryAfter(values[0], now)
	}
	kind := strings.TrimPrefix(ae.ProblemType, "urn:ietf:params:acme:error:")
	kind = strings.TrimPrefix(kind, "urn:acme:error:")
	return &fastcert.CAProblem{
		Kind:       kind,
		Detail:     fastcert.SanitizeDiagnosticDetail(ae.Detail),
		Status:     ae.StatusCode,
		RetryAfter: retryAfter,
	}
}

func decodeEABKey(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty HMAC key")
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not valid base64")
}
